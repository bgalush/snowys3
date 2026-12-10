package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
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
)

func TestScrubberCASValidCorruptedMissingAndHealed(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)

	if _, err := env.casB.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "scrub-cas",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	validData := []byte("healthy-cas-blob-payload")
	corruptData := []byte("corrupted-cas-blob-payload")
	missingData := []byte("missing-cas-blob-payload")

	for _, item := range []struct {
		key  string
		data []byte
	}{
		{"valid.bin", validData},
		{"corrupt.bin", corruptData},
		{"missing.bin", missingData},
	} {
		if _, err := env.casB.PutObject(env.ctx, storage.PutObjectInput{
			Bucket:        "scrub-cas",
			Key:           item.key,
			ContentLength: int64(len(item.data)),
			Body:          bytes.NewReader(item.data),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", item.key, err)
		}
	}

	corruptSHA := sha256Hex(corruptData)
	corruptPath := filepath.Join(env.dirs.CASBlobsDir(), corruptSHA[:2], corruptSHA)
	corruptReadOnlyFile(t, corruptPath)

	missingSHA := sha256Hex(missingData)
	missingPath := filepath.Join(env.dirs.CASBlobsDir(), missingSHA[:2], missingSHA)
	if err := layout.RemoveReadOnly(missingPath); err != nil {
		t.Fatalf("RemoveReadOnly(missing): %v", err)
	}

	scrubber := NewScrubber(ScrubberConfig{
		CAS:     env.casB,
		Metrics: env.metricsR,
	})

	report, err := scrubber.Run(env.ctx)
	if err != nil {
		t.Fatalf("Scrubber.Run: %v", err)
	}
	if report.BlobsChecked != 3 || report.BlobsValid != 1 || report.BlobsCorrupted != 1 || report.BlobsMissing != 1 {
		t.Fatalf("unexpected scrub report: %+v", report)
	}
	if env.metricsR.ScrubberLastRun() == nil {
		t.Fatal("expected ScrubberLastRun to be recorded on metrics registry")
	}

	prom := prometheusText(t, env.metricsR)
	for _, want := range []string{
		"snowy_integrity_corrupted_blobs 2",
		"snowy_integrity_corrupted_objects 2",
	} {
		if !strings.Contains(prom, want) {
			t.Errorf("metrics missing %q:\n%s", want, prom)
		}
	}

	// Corrupted and missing objects fail GetObject with ErrCorruptedObject; valid object succeeds.
	if _, err := env.casB.GetObject(env.ctx, storage.GetObjectInput{Bucket: "scrub-cas", Key: "corrupt.bin"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject(corrupt.bin) err = %v, want ErrCorruptedObject", err)
	}
	if _, err := env.casB.GetObject(env.ctx, storage.GetObjectInput{Bucket: "scrub-cas", Key: "missing.bin"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject(missing.bin) err = %v, want ErrCorruptedObject", err)
	}
	validOut, err := env.casB.GetObject(env.ctx, storage.GetObjectInput{Bucket: "scrub-cas", Key: "valid.bin"})
	if err != nil {
		t.Fatalf("GetObject(valid.bin): %v", err)
	}
	gotValid, _ := io.ReadAll(validOut.Body)
	_ = validOut.Body.Close()
	if !bytes.Equal(gotValid, validData) {
		t.Fatalf("valid.bin body = %q, want %q", gotValid, validData)
	}

	// Restoring the corrupted disk file causes the next scrub run to heal corrupted_at = NULL.
	restoreReadOnlyFile(t, corruptPath, corruptData)
	report2, err := scrubber.Run(env.ctx)
	if err != nil {
		t.Fatalf("second Scrubber.Run: %v", err)
	}
	if report2.BlobsHealed != 1 || report2.BlobsValid != 2 || report2.BlobsMissing != 1 {
		t.Fatalf("unexpected second scrub report: %+v", report2)
	}

	healedOut, err := env.casB.GetObject(env.ctx, storage.GetObjectInput{Bucket: "scrub-cas", Key: "corrupt.bin"})
	if err != nil {
		t.Fatalf("GetObject(corrupt.bin after heal): %v", err)
	}
	gotHealed, _ := io.ReadAll(healedOut.Body)
	_ = healedOut.Body.Close()
	if !bytes.Equal(gotHealed, corruptData) {
		t.Fatalf("healed body = %q, want %q", gotHealed, corruptData)
	}

	prom2 := prometheusText(t, env.metricsR)
	if !strings.Contains(prom2, "snowy_integrity_corrupted_blobs 1") {
		t.Errorf("expected corrupted blobs gauge to drop to 1 after heal:\n%s", prom2)
	}
}

func TestScrubberFiletreeDetectsBitRotAndSkipsOutOfBandEdits(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)

	if _, err := env.ftB.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "scrub-ft",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket filetree: %v", err)
	}

	files := map[string][]byte{
		"healthy.txt":     []byte("intact-filetree-bytes"),
		"bitrot.txt":      []byte("silent-bitrot-payload"),
		"oob-mtime.txt":   []byte("same-length-new-mtime"),
		"oob-size.txt":    []byte("different-size-payload"),
		"oob-deleted.txt": []byte("deleted-out-of-band"),
	}
	for k, data := range files {
		if _, err := env.ftB.PutObject(env.ctx, storage.PutObjectInput{
			Bucket:        "scrub-ft",
			Key:           k,
			ContentLength: int64(len(data)),
			Body:          bytes.NewReader(data),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", k, err)
		}
	}

	bucketDir := filepath.Join(env.dirs.BucketsDir, "scrub-ft")

	// 1. bitrot.txt: corrupt 1 byte while preserving exact size AND mtime.
	rotPath := filepath.Join(bucketDir, "bitrot.txt")
	rotInfo, err := os.Stat(rotPath)
	if err != nil {
		t.Fatalf("Stat bitrot.txt: %v", err)
	}
	rotBytes := bytes.Clone(files["bitrot.txt"])
	rotBytes[0] ^= 0xff
	if err := os.WriteFile(rotPath, rotBytes, layout.FileMode); err != nil {
		t.Fatalf("WriteFile bitrot.txt: %v", err)
	}
	if err := os.Chtimes(rotPath, rotInfo.ModTime(), rotInfo.ModTime()); err != nil {
		t.Fatalf("Chtimes bitrot.txt: %v", err)
	}

	// 2. oob-mtime.txt: same size, modified content, DIFFERENT mtime -> skip (do NOT flag bit-rot).
	mtimePath := filepath.Join(bucketDir, "oob-mtime.txt")
	mtimeInfo, err := os.Stat(mtimePath)
	if err != nil {
		t.Fatalf("Stat oob-mtime.txt: %v", err)
	}
	mtimeBytes := bytes.Clone(files["oob-mtime.txt"])
	mtimeBytes[0] ^= 0xff
	if err := os.WriteFile(mtimePath, mtimeBytes, layout.FileMode); err != nil {
		t.Fatalf("WriteFile oob-mtime.txt: %v", err)
	}
	shifted := mtimeInfo.ModTime().Add(10 * time.Second)
	if err := os.Chtimes(mtimePath, shifted, shifted); err != nil {
		t.Fatalf("Chtimes oob-mtime.txt: %v", err)
	}

	// 3. oob-size.txt: DIFFERENT size, restored mtime -> skip (do NOT flag bit-rot).
	sizePath := filepath.Join(bucketDir, "oob-size.txt")
	sizeInfo, err := os.Stat(sizePath)
	if err != nil {
		t.Fatalf("Stat oob-size.txt: %v", err)
	}
	if err := os.WriteFile(sizePath, append(bytes.Clone(files["oob-size.txt"]), []byte("-extra")...), layout.FileMode); err != nil {
		t.Fatalf("WriteFile oob-size.txt: %v", err)
	}
	if err := os.Chtimes(sizePath, sizeInfo.ModTime(), sizeInfo.ModTime()); err != nil {
		t.Fatalf("Chtimes oob-size.txt: %v", err)
	}

	// 4. oob-deleted.txt: deleted out-of-band -> skip (do NOT flag bit-rot).
	if err := os.Remove(filepath.Join(bucketDir, "oob-deleted.txt")); err != nil {
		t.Fatalf("Remove oob-deleted.txt: %v", err)
	}

	scrubber := NewScrubber(ScrubberConfig{
		Filetree: env.ftB,
		Metrics:  env.metricsR,
	})
	report, err := scrubber.Run(env.ctx)
	if err != nil {
		t.Fatalf("Scrubber.Run: %v", err)
	}
	if report.ObjectsChecked != 2 || report.ObjectsValid != 1 || report.ObjectsCorrupted != 1 || report.ObjectsSkipped != 3 {
		t.Fatalf("unexpected filetree scrub report: %+v", report)
	}

	// Verify ONLY bitrot.txt is flagged corrupted in SQLite.
	type objState struct {
		Key         string     `db:"key"`
		CorruptedAt *time.Time `db:"corrupted_at"`
	}
	rows, err := db.Select[objState](env.ctx, "SELECT key, corrupted_at FROM objects ORDER BY key ASC")
	if err != nil {
		t.Fatalf("select objects: %v", err)
	}
	for _, row := range rows {
		wantCorrupt := row.Key == "bitrot.txt"
		gotCorrupt := row.CorruptedAt != nil
		if gotCorrupt != wantCorrupt {
			t.Errorf("object %q corrupted = %v, want %v", row.Key, gotCorrupt, wantCorrupt)
		}
	}

	if _, err := env.ftB.GetObject(env.ctx, storage.GetObjectInput{Bucket: "scrub-ft", Key: "bitrot.txt"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject(bitrot.txt) err = %v, want ErrCorruptedObject", err)
	}

	prom := prometheusText(t, env.metricsR)
	for _, want := range []string{
		"snowy_integrity_corrupted_objects 1",
		"snowy_integrity_corrupted_blobs 0",
	} {
		if !strings.Contains(prom, want) {
			t.Errorf("metrics missing %q:\n%s", want, prom)
		}
	}
}

func TestScrubberOrdersByOldestLastVerifiedAtNullsFirst(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)

	if _, err := env.casB.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "order-cas",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket cas: %v", err)
	}
	if _, err := env.ftB.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "order-ft",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket ft: %v", err)
	}

	for _, k := range []string{"b1", "b2", "b3"} {
		body := []byte("payload-" + k)
		if _, err := env.casB.PutObject(env.ctx, storage.PutObjectInput{
			Bucket:        "order-cas",
			Key:           k,
			ContentLength: int64(len(body)),
			Body:          bytes.NewReader(body),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", k, err)
		}
	}
	ftBody := []byte("payload-ft-oldest")
	if _, err := env.ftB.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "order-ft",
		Key:           "ft-old",
		ContentLength: int64(len(ftBody)),
		Body:          bytes.NewReader(ftBody),
	}); err != nil {
		t.Fatalf("PutObject(ft-old): %v", err)
	}

	base := time.Now().UTC().Truncate(time.Second)
	tMinus3h := base.Add(-3 * time.Hour)
	tMinus2h := base.Add(-2 * time.Hour)
	tMinus1h := base.Add(-1 * time.Hour)

	shaB1 := sha256Hex([]byte("payload-b1"))
	shaB2 := sha256Hex([]byte("payload-b2"))
	shaB3 := sha256Hex([]byte("payload-b3"))

	// Order should be: b2 (NULL) -> ft-old (T-3h) -> b3 (T-2h) -> b1 (T-1h).
	if _, err := db.Exec(env.ctx, "UPDATE blobs SET last_verified_at = ? WHERE sha256 = ?", tMinus1h, shaB1); err != nil {
		t.Fatalf("update b1: %v", err)
	}
	if _, err := db.Exec(env.ctx, "UPDATE blobs SET last_verified_at = NULL WHERE sha256 = ?", shaB2); err != nil {
		t.Fatalf("update b2: %v", err)
	}
	if _, err := db.Exec(env.ctx, "UPDATE blobs SET last_verified_at = ? WHERE sha256 = ?", tMinus2h, shaB3); err != nil {
		t.Fatalf("update b3: %v", err)
	}
	if _, err := db.Exec(env.ctx, "UPDATE objects SET last_verified_at = ? WHERE key = 'ft-old'", tMinus3h); err != nil {
		t.Fatalf("update ft-old: %v", err)
	}

	scrubber := NewScrubber(ScrubberConfig{
		CAS:            env.casB,
		Filetree:       env.ftB,
		MaxItemsPerRun: 1,
	})

	// Run 1: must pick b2 (NULLS FIRST).
	r1, err := scrubber.Run(env.ctx)
	if err != nil || r1.BlobsChecked != 1 || r1.ObjectsChecked != 0 {
		t.Fatalf("Run 1 = (%+v, %v), want 1 CAS blob", r1, err)
	}
	b2Verified, err := db.SelectOne[*time.Time](env.ctx, "SELECT last_verified_at FROM blobs WHERE sha256 = ?", shaB2)
	if err != nil || b2Verified == nil {
		t.Fatalf("expected b2 last_verified_at to be populated after Run 1, got %v (err=%v)", b2Verified, err)
	}

	// Run 2: must pick ft-old (T-3h, older than b3's T-2h).
	r2, err := scrubber.Run(env.ctx)
	if err != nil || r2.ObjectsChecked != 1 || r2.BlobsChecked != 0 {
		t.Fatalf("Run 2 = (%+v, %v), want 1 filetree object", r2, err)
	}
	ftVerified, err := db.SelectOne[*time.Time](env.ctx, "SELECT last_verified_at FROM objects WHERE key = 'ft-old'")
	if err != nil || ftVerified == nil || !ftVerified.After(tMinus3h) {
		t.Fatalf("expected ft-old last_verified_at > T-3h after Run 2, got %v (err=%v)", ftVerified, err)
	}

	// Run 3: must pick b3 (T-2h, older than b1's T-1h).
	r3, err := scrubber.Run(env.ctx)
	if err != nil || r3.BlobsChecked != 1 || r3.ObjectsChecked != 0 {
		t.Fatalf("Run 3 = (%+v, %v), want 1 CAS blob", r3, err)
	}
	b3Verified, err := db.SelectOne[*time.Time](env.ctx, "SELECT last_verified_at FROM blobs WHERE sha256 = ?", shaB3)
	if err != nil || b3Verified == nil || !b3Verified.After(tMinus2h) {
		t.Fatalf("expected b3 last_verified_at > T-2h after Run 3, got %v (err=%v)", b3Verified, err)
	}
	b1Verified, err := db.SelectOne[*time.Time](env.ctx, "SELECT last_verified_at FROM blobs WHERE sha256 = ?", shaB1)
	if err != nil || b1Verified == nil || !b1Verified.Equal(tMinus1h) {
		t.Fatalf("expected b1 last_verified_at to remain T-1h after Run 3, got %v (err=%v)", b1Verified, err)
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
	if _, err := env.casB.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "pace-cas",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	payload := bytes.Repeat([]byte("A"), 2500)
	if _, err := env.casB.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "pace-cas",
		Key:           "blob.bin",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	// Unlimited budget (0) performs zero sleeps.
	unlimited := NewScrubber(ScrubberConfig{
		CAS:               env.casB,
		BudgetBytesPerSec: 0,
	})
	unlimited.sleepFn = func(_ context.Context, d time.Duration) error {
		t.Fatalf("unexpected sleep %v with unlimited budget", d)
		return nil
	}
	if _, err := unlimited.Run(env.ctx); err != nil {
		t.Fatalf("unlimited Scrubber.Run: %v", err)
	}

	// Finite budget (1000 B/s over 2500 B) sleeps 2.5s on a virtual clock.
	virtualNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var totalSlept time.Duration
	paced := NewScrubber(ScrubberConfig{
		CAS:               env.casB,
		BudgetBytesPerSec: 1000,
	})
	paced.nowFn = func() time.Time { return virtualNow }
	paced.sleepFn = func(_ context.Context, d time.Duration) error {
		totalSlept += d
		virtualNow = virtualNow.Add(d)
		return nil
	}
	report, err := paced.Run(env.ctx)
	if err != nil {
		t.Fatalf("paced Scrubber.Run: %v", err)
	}
	if report.BytesRead != 2500 {
		t.Fatalf("BytesRead = %d, want 2500", report.BytesRead)
	}
	if totalSlept != 2500*time.Millisecond {
		t.Fatalf("totalSlept = %v, want 2.5s", totalSlept)
	}

	// Real sleep honors context cancellation promptly without blocking for the full budget duration.
	slow := NewScrubber(ScrubberConfig{
		CAS:               env.casB,
		BudgetBytesPerSec: 10, // 2500 bytes would take 250 seconds if uncanceled
	})
	cancelCtx, cancel := context.WithTimeout(env.ctx, 30*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = slow.Run(cancelCtx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow Scrubber.Run err = %v, want DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("slow Scrubber.Run took %v to cancel, expected prompt cancellation", elapsed)
	}
}

func TestCASScrubberDoesNotClobberConcurrentHealing(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)

	if _, err := env.casB.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "heal-race-cas",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	payload := []byte("cas-payload-healed-mid-scrub")
	if _, err := env.casB.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "heal-race-cas",
		Key:           "doc.bin",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	// Corrupt disk blob bytes and backdate blobs.updated_at so the concurrent healing upload
	// cleanly advances updated_at even within fast tests.
	blobPath := filepath.Join(env.dirs.CASBlobsDir(), shaHex[:2], shaHex)
	if err := os.Chmod(blobPath, layout.FileMode); err != nil {
		t.Fatalf("Chmod writable: %v", err)
	}
	corrupt := bytes.Clone(payload)
	corrupt[0] ^= 0xff
	if err := os.WriteFile(blobPath, corrupt, layout.FileMode); err != nil {
		t.Fatalf("WriteFile corrupt: %v", err)
	}
	if err := os.Chmod(blobPath, 0o444); err != nil {
		t.Fatalf("Chmod readonly: %v", err)
	}

	oldTS := time.Now().UTC().Add(-10 * time.Minute)
	if _, err := db.Exec(env.ctx, "UPDATE blobs SET corrupted_at = ?, updated_at = ? WHERE sha256 = ?", oldTS, oldTS, shaHex); err != nil {
		t.Fatalf("backdate blob row: %v", err)
	}

	cands, err := env.casB.ListBlobsForScrub(env.ctx, time.Now().UTC(), nil, 0, false, 10)
	if err != nil || len(cands) != 1 {
		t.Fatalf("ListBlobsForScrub = (%+v, %v), want 1 candidate", cands, err)
	}

	// Simulate a concurrent healing PutObject landing while the scrubber is mid-hash
	// on the previously corrupted file.
	healedDuringPace := false
	res, err := env.casB.VerifyBlobForScrub(env.ctx, cands[0], func(ctx context.Context, _ int64) error {
		if healedDuringPace {
			return nil
		}
		healedDuringPace = true
		_, putErr := env.casB.PutObject(ctx, storage.PutObjectInput{
			Bucket:        "heal-race-cas",
			Key:           "doc.bin",
			ContentLength: int64(len(payload)),
			Body:          bytes.NewReader(payload),
		})
		return putErr
	})
	if err != nil {
		t.Fatalf("VerifyBlobForScrub: %v", err)
	}
	if !healedDuringPace {
		t.Fatal("expected pace hook to trigger concurrent healing PutObject")
	}
	if res.Outcome != cas.ScrubOutcomeSkipped {
		t.Fatalf("VerifyBlobForScrub outcome = %q (reason=%q), want skipped", res.Outcome, res.Reason)
	}

	// Verify the healed blob row stays healthy (corrupted_at IS NULL) and GetObject succeeds.
	corruptedAt, err := db.SelectOne[*time.Time](env.ctx, "SELECT corrupted_at FROM blobs WHERE sha256 = ?", shaHex)
	if err != nil || corruptedAt != nil {
		t.Fatalf("expected healed blob corrupted_at=nil, got %v (err=%v)", corruptedAt, err)
	}
	out, err := env.casB.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "heal-race-cas",
		Key:    "doc.bin",
	})
	if err != nil {
		t.Fatalf("GetObject after concurrent heal: %v", err)
	}
	defer func() { _ = out.Body.Close() }()
	got, err := io.ReadAll(out.Body)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("GetObject body = (%q, %v), want %q", got, err, payload)
	}
}
