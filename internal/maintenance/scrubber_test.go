package maintenance

import (
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func assertMetricsContain(t *testing.T, env *maintenanceTestEnv, wants ...string) {
	t.Helper()
	prom := prometheusText(t, env.metricsR)
	for _, want := range wants {
		if !strings.Contains(prom, want) {
			t.Errorf("metrics missing %q:\n%s", want, prom)
		}
	}
}

func rewriteFileWithMtimeShift(t *testing.T, p string, data []byte, shift time.Duration) {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("Stat %s: %v", p, err)
	}
	if err := os.WriteFile(p, data, layout.FileMode); err != nil {
		t.Fatalf("WriteFile %s: %v", p, err)
	}
	mt := info.ModTime().Add(shift)
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatalf("Chtimes %s: %v", p, err)
	}
}

func TestScrubberCASValidCorruptedMissingAndHealed(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)
	env.casAct.MustCreateBucket("scrub-cas", storage.StorageCAS)

	validData := []byte("healthy-cas-blob-payload")
	corruptData := []byte("corrupted-cas-blob-payload")
	missingData := []byte("missing-cas-blob-payload")
	env.casAct.MustPut("scrub-cas", "valid.bin", validData)
	env.casAct.MustPut("scrub-cas", "corrupt.bin", corruptData)
	env.casAct.MustPut("scrub-cas", "missing.bin", missingData)

	corruptSHA := sha256Hex(corruptData)
	corruptPath := filepath.Join(env.dirs.CASBlobsDir(), corruptSHA[:2], corruptSHA)
	corruptReadOnlyFile(t, corruptPath)

	missingSHA := sha256Hex(missingData)
	if err := layout.RemoveReadOnly(filepath.Join(env.dirs.CASBlobsDir(), missingSHA[:2], missingSHA)); err != nil {
		t.Fatalf("RemoveReadOnly(missing): %v", err)
	}

	scrubber := NewScrubber(ScrubberConfig{CAS: env.casB, Metrics: env.metricsR})
	report, err := scrubber.Run(env.ctx)
	if err != nil || report.BlobsChecked != 3 || report.BlobsValid != 1 || report.BlobsCorrupted != 1 || report.BlobsMissing != 1 {
		t.Fatalf("first Scrubber.Run = (%+v, %v)", report, err)
	}
	if env.metricsR.ScrubberLastRun() == nil {
		t.Fatal("expected ScrubberLastRun recorded")
	}
	assertMetricsContain(t, env, "snowy_integrity_corrupted_blobs 2", "snowy_integrity_corrupted_objects 2")

	for _, k := range []string{"corrupt.bin", "missing.bin"} {
		_, getErr := env.casB.GetObject(env.ctx, storage.GetObjectInput{Bucket: "scrub-cas", Key: k})
		storagetest.AssertErrIs(t, getErr, storage.ErrCorruptedObject, "GetObject("+k+")")
	}
	if got, _ := env.casAct.MustGet("scrub-cas", "valid.bin"); !bytes.Equal(got, validData) {
		t.Fatalf("valid.bin body mismatch")
	}

	// Restoring the corrupted disk file heals corrupted_at = NULL on the next scrub.
	restoreReadOnlyFile(t, corruptPath, corruptData)
	report2, err := scrubber.Run(env.ctx)
	if err != nil || report2.BlobsHealed != 1 || report2.BlobsValid != 2 || report2.BlobsMissing != 1 {
		t.Fatalf("second Scrubber.Run = (%+v, %v)", report2, err)
	}
	if got, _ := env.casAct.MustGet("scrub-cas", "corrupt.bin"); !bytes.Equal(got, corruptData) {
		t.Fatalf("healed body mismatch")
	}
	assertMetricsContain(t, env, "snowy_integrity_corrupted_blobs 1")
}

func TestScrubberFiletreeDetectsBitRotAndSkipsOutOfBandEdits(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)
	env.ftAct.MustCreateBucket("scrub-ft", storage.StorageFiletree)

	files := map[string][]byte{
		"healthy.txt":     []byte("intact-filetree-bytes"),
		"bitrot.txt":      []byte("silent-bitrot-payload"),
		"oob-mtime.txt":   []byte("same-length-new-mtime"),
		"oob-size.txt":    []byte("different-size-payload"),
		"oob-deleted.txt": []byte("deleted-out-of-band"),
	}
	for k, data := range files {
		env.ftAct.MustPut("scrub-ft", k, data)
	}

	bucketDir := filepath.Join(env.dirs.BucketsDir, "scrub-ft")
	rotBytes := bytes.Clone(files["bitrot.txt"])
	rotBytes[0] ^= 0xff
	rewriteFileWithMtimeShift(t, filepath.Join(bucketDir, "bitrot.txt"), rotBytes, 0)

	mtimeBytes := bytes.Clone(files["oob-mtime.txt"])
	mtimeBytes[0] ^= 0xff
	rewriteFileWithMtimeShift(t, filepath.Join(bucketDir, "oob-mtime.txt"), mtimeBytes, 10*time.Second)

	rewriteFileWithMtimeShift(t, filepath.Join(bucketDir, "oob-size.txt"), append(bytes.Clone(files["oob-size.txt"]), []byte("-extra")...), 0)
	if err := os.Remove(filepath.Join(bucketDir, "oob-deleted.txt")); err != nil {
		t.Fatalf("Remove oob-deleted.txt: %v", err)
	}

	scrubber := NewScrubber(ScrubberConfig{Filetree: env.ftB, Metrics: env.metricsR})
	report, err := scrubber.Run(env.ctx)
	if err != nil || report.ObjectsChecked != 2 || report.ObjectsValid != 1 || report.ObjectsCorrupted != 1 || report.ObjectsSkipped != 3 {
		t.Fatalf("filetree Scrubber.Run = (%+v, %v)", report, err)
	}

	type objState struct {
		Key         string     `db:"key"`
		CorruptedAt *time.Time `db:"corrupted_at"`
	}
	rows, err := db.Select[objState](env.ctx, "SELECT key, corrupted_at FROM objects ORDER BY key ASC")
	if err != nil {
		t.Fatalf("select objects: %v", err)
	}
	for _, row := range rows {
		if (row.CorruptedAt != nil) != (row.Key == "bitrot.txt") {
			t.Errorf("object %q corrupted = %v, want %v", row.Key, row.CorruptedAt != nil, row.Key == "bitrot.txt")
		}
	}

	_, rotErr := env.ftB.GetObject(env.ctx, storage.GetObjectInput{Bucket: "scrub-ft", Key: "bitrot.txt"})
	storagetest.AssertErrIs(t, rotErr, storage.ErrCorruptedObject, "GetObject(bitrot.txt)")
	assertMetricsContain(t, env, "snowy_integrity_corrupted_objects 1", "snowy_integrity_corrupted_blobs 0")
}

func TestScrubberOrdersByOldestLastVerifiedAtNullsFirst(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)
	env.casAct.MustCreateBucket("order-cas", storage.StorageCAS)
	env.ftAct.MustCreateBucket("order-ft", storage.StorageFiletree)

	for _, k := range []string{"b1", "b2", "b3"} {
		env.casAct.MustPut("order-cas", k, []byte("payload-"+k))
	}
	env.ftAct.MustPut("order-ft", "ft-old", []byte("payload-ft-oldest"))

	base := time.Now().UTC().Truncate(time.Second)
	tMinus3h, tMinus2h, tMinus1h := base.Add(-3*time.Hour), base.Add(-2*time.Hour), base.Add(-1*time.Hour)
	shaB1 := sha256Hex([]byte("payload-b1"))
	shaB2 := sha256Hex([]byte("payload-b2"))
	shaB3 := sha256Hex([]byte("payload-b3"))

	// Expected order: b2 (NULL) -> ft-old (T-3h) -> b3 (T-2h) -> b1 (T-1h).
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{"UPDATE blobs SET last_verified_at = ? WHERE sha256 = ?", []any{tMinus1h, shaB1}},
		{"UPDATE blobs SET last_verified_at = NULL WHERE sha256 = ?", []any{shaB2}},
		{"UPDATE blobs SET last_verified_at = ? WHERE sha256 = ?", []any{tMinus2h, shaB3}},
		{"UPDATE objects SET last_verified_at = ? WHERE key = 'ft-old'", []any{tMinus3h}},
	} {
		if _, err := db.Exec(env.ctx, stmt.query, stmt.args...); err != nil {
			t.Fatalf("exec %q: %v", stmt.query, err)
		}
	}

	scrubber := NewScrubber(ScrubberConfig{CAS: env.casB, Filetree: env.ftB, MaxItemsPerRun: 1})

	// Run 1: b2 (NULLS FIRST).
	if r, err := scrubber.Run(env.ctx); err != nil || r.BlobsChecked != 1 || r.ObjectsChecked != 0 {
		t.Fatalf("Run 1 = (%+v, %v)", r, err)
	}
	if ts, err := db.SelectOne[*time.Time](env.ctx, "SELECT last_verified_at FROM blobs WHERE sha256 = ?", shaB2); err != nil || ts == nil {
		t.Fatalf("b2 last_verified_at = (%v, %v), want non-nil", ts, err)
	}

	// Run 2: ft-old (T-3h).
	if r, err := scrubber.Run(env.ctx); err != nil || r.ObjectsChecked != 1 || r.BlobsChecked != 0 {
		t.Fatalf("Run 2 = (%+v, %v)", r, err)
	}
	if ts, err := db.SelectOne[*time.Time](env.ctx, "SELECT last_verified_at FROM objects WHERE key = 'ft-old'"); err != nil || ts == nil || !ts.After(tMinus3h) {
		t.Fatalf("ft-old last_verified_at = (%v, %v), want > T-3h", ts, err)
	}

	// Run 3: b3 (T-2h); b1 stays at T-1h.
	if r, err := scrubber.Run(env.ctx); err != nil || r.BlobsChecked != 1 || r.ObjectsChecked != 0 {
		t.Fatalf("Run 3 = (%+v, %v)", r, err)
	}
	if ts, err := db.SelectOne[*time.Time](env.ctx, "SELECT last_verified_at FROM blobs WHERE sha256 = ?", shaB3); err != nil || ts == nil || !ts.After(tMinus2h) {
		t.Fatalf("b3 last_verified_at = (%v, %v), want > T-2h", ts, err)
	}
	if ts, err := db.SelectOne[*time.Time](env.ctx, "SELECT last_verified_at FROM blobs WHERE sha256 = ?", shaB1); err != nil || ts == nil || !ts.Equal(tMinus1h) {
		t.Fatalf("b1 last_verified_at = (%v, %v), want T-1h", ts, err)
	}
}

func TestScrubberBudgetPacingAndCancellation(t *testing.T) {
	t.Parallel()
	if got := BytesPerSecond(0, time.Minute); got != 0 {
		t.Fatalf("BytesPerSecond(0, 1m) = %v, want 0", got)
	}
	if got := BytesPerSecond(100*(1<<20), time.Minute); math.Abs(got-float64(100*(1<<20))/60.0) > 0.01 {
		t.Fatalf("BytesPerSecond(100MiB, 1m) = %v", got)
	}

	env := newMaintenanceTestEnv(t)
	env.casAct.MustCreateBucket("pace-cas", storage.StorageCAS)
	env.casAct.MustPut("pace-cas", "blob.bin", bytes.Repeat([]byte("A"), 2500))

	// Unlimited budget performs zero sleeps.
	unlimited := NewScrubber(ScrubberConfig{CAS: env.casB, BudgetBytesPerSec: 0})
	unlimited.sleepFn = func(_ context.Context, d time.Duration) error {
		t.Fatalf("unexpected sleep %v with unlimited budget", d)
		return nil
	}
	if _, err := unlimited.Run(env.ctx); err != nil {
		t.Fatalf("unlimited Scrubber.Run: %v", err)
	}

	// Finite budget sleeps exactly 2.5s on virtual clock.
	virtualNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var totalSlept time.Duration
	paced := NewScrubber(ScrubberConfig{CAS: env.casB, BudgetBytesPerSec: 1000})
	paced.nowFn = func() time.Time { return virtualNow }
	paced.sleepFn = func(_ context.Context, d time.Duration) error {
		totalSlept += d
		virtualNow = virtualNow.Add(d)
		return nil
	}
	report, err := paced.Run(env.ctx)
	if err != nil || report.BytesRead != 2500 || totalSlept != 2500*time.Millisecond {
		t.Fatalf("paced Run = (%+v, slept=%v, err=%v)", report, totalSlept, err)
	}

	// Real sleep honors context cancellation promptly.
	slow := NewScrubber(ScrubberConfig{CAS: env.casB, BudgetBytesPerSec: 10})
	cancelCtx, cancel := context.WithTimeout(env.ctx, 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = slow.Run(cancelCtx)
	storagetest.AssertErrIs(t, err, context.DeadlineExceeded, "slow Scrubber.Run")
	if time.Since(start) > 2*time.Second {
		t.Fatalf("slow Scrubber.Run took %v to cancel", time.Since(start))
	}
}

func TestCASScrubberDoesNotClobberConcurrentHealing(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)
	env.casAct.MustCreateBucket("heal-race-cas", storage.StorageCAS)

	payload := []byte("cas-payload-healed-mid-scrub")
	env.casAct.MustPut("heal-race-cas", "doc.bin", payload)

	shaHex := sha256Hex(payload)
	blobPath := filepath.Join(env.dirs.CASBlobsDir(), shaHex[:2], shaHex)
	corruptReadOnlyFile(t, blobPath)

	oldTS := time.Now().UTC().Add(-10 * time.Minute)
	if _, err := db.Exec(env.ctx, "UPDATE blobs SET corrupted_at = ?, updated_at = ? WHERE sha256 = ?", oldTS, oldTS, shaHex); err != nil {
		t.Fatalf("backdate blob row: %v", err)
	}
	cands, err := env.casB.ListBlobsForScrub(env.ctx, time.Now().UTC(), nil, 0, false, 10)
	if err != nil || len(cands) != 1 {
		t.Fatalf("ListBlobsForScrub = (%+v, %v), want 1", cands, err)
	}

	healedDuringPace := false
	res, err := env.casB.VerifyBlobForScrub(env.ctx, cands[0], func(ctx context.Context, _ int64) error {
		if healedDuringPace {
			return nil
		}
		healedDuringPace = true
		_, putErr := env.casB.PutObject(ctx, storage.PutObjectInput{
			Bucket: "heal-race-cas", Key: "doc.bin",
			ContentLength: int64(len(payload)), Body: bytes.NewReader(payload),
		})
		return putErr
	})
	if err != nil || !healedDuringPace || res.Outcome != cas.ScrubOutcomeSkipped {
		t.Fatalf("VerifyBlobForScrub = (res=%+v healed=%v err=%v), want skipped", res, healedDuringPace, err)
	}

	if corruptedAt, err := db.SelectOne[*time.Time](env.ctx, "SELECT corrupted_at FROM blobs WHERE sha256 = ?", shaHex); err != nil || corruptedAt != nil {
		t.Fatalf("healed blob corrupted_at = (%v, %v), want nil", corruptedAt, err)
	}
	if got, _ := env.casAct.MustGet("heal-race-cas", "doc.bin"); !bytes.Equal(got, payload) {
		t.Fatalf("GetObject after concurrent heal mismatch")
	}
}
