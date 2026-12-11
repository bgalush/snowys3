package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

type maintenanceTestEnv struct {
	ctx      context.Context
	dirs     layout.Dirs
	gate     *sqlitex.WriterGate
	casB     *cas.Backend
	ftB      *filetree.FiletreeBackend
	casAct   storagetest.Actions
	ftAct    storagetest.Actions
	metricsR *metrics.Registry
}

func newMaintenanceTestEnv(t *testing.T) *maintenanceTestEnv {
	t.Helper()
	env := storagetest.NewDBEnv(t)
	casB, err := cas.New(cas.Config{Dirs: env.Dirs, Gate: env.Gate, Quota: env.Quota, DevMode: true})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftB, err := filetree.New(filetree.Config{Dirs: env.Dirs, Gate: env.Gate, Quota: env.Quota, DevMode: true})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	return &maintenanceTestEnv{
		ctx:      env.Ctx,
		dirs:     env.Dirs,
		gate:     env.Gate,
		casB:     casB,
		ftB:      ftB,
		casAct:   storagetest.NewActions(t, env.Ctx, casB),
		ftAct:    storagetest.NewActions(t, env.Ctx, ftB),
		metricsR: metrics.NewRegistry(),
	}
}

func writeFileWithMtime(t *testing.T, p string, data []byte, mode os.FileMode, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), layout.DirMode); err != nil {
		t.Fatalf("MkdirAll(%s): %v", p, err)
	}
	if err := os.WriteFile(p, data, layout.FileMode); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
	if err := os.Chtimes(p, mtime, mtime); err != nil {
		t.Fatalf("Chtimes(%s): %v", p, err)
	}
	if mode != 0 && mode != layout.FileMode {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatalf("Chmod(%s): %v", p, err)
		}
	}
}

func mustChtimes(t *testing.T, p string, mt time.Time) {
	t.Helper()
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatalf("Chtimes(%s): %v", p, err)
	}
}

func assertPathExists(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("expected path %s to exist: %v", p, err)
	}
}

func assertPathMissing(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected path %s to be removed, stat err = %v", p, err)
	}
}

func TestSweeperCleansPreBootCASStagingAndPreservesActiveAndPostBoot(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)
	watermark := env.casB.BootWatermark()
	preBoot, postBoot := watermark.Add(-time.Hour), watermark.Add(time.Minute)

	crashedPath := filepath.Join(env.dirs.CASStagingDir(), "put-crashed.tmp")
	activePath := filepath.Join(env.dirs.CASStagingDir(), "put-active.tmp")
	postBootPath := filepath.Join(env.dirs.CASStagingDir(), "put-postboot.tmp")
	writeFileWithMtime(t, crashedPath, []byte("crashed"), layout.FileMode, preBoot)
	writeFileWithMtime(t, activePath, []byte("active"), layout.FileMode, preBoot)
	writeFileWithMtime(t, postBootPath, []byte("postboot"), layout.FileMode, postBoot)

	untrack := env.casB.TrackStaging(activePath)
	defer untrack()

	sweeper := NewSweeper(SweeperConfig{CAS: env.casB, Filetree: env.ftB})
	if r, err := sweeper.Run(env.ctx); err != nil || r.CASStagingFilesRemoved != 1 {
		t.Fatalf("first Sweeper.Run = (%+v, %v), want CASStagingFilesRemoved=1", r, err)
	}
	assertPathMissing(t, crashedPath)
	assertPathExists(t, activePath)
	assertPathExists(t, postBootPath)

	untrack()
	if r, err := sweeper.Run(env.ctx); err != nil || r.CASStagingFilesRemoved != 1 {
		t.Fatalf("second Sweeper.Run = (%+v, %v), want CASStagingFilesRemoved=1", r, err)
	}
	assertPathMissing(t, activePath)
	assertPathExists(t, postBootPath)
}

func seedCASOrphansAndPinned(t *testing.T, env *maintenanceTestEnv, preBoot, postBoot time.Time) (orphanDisk, postBootBlob, orphanRow, orphanRowSHA, liveBlob, partBlob, pinnedBlob string, pinnedData []byte, pinnedOut storage.GetObjectOutput) {
	t.Helper()
	env.casAct.MustCreateBucket("sweep-cas", storage.StorageCAS)

	liveData := []byte("live-object-data")
	env.casAct.MustPut("sweep-cas", "live.txt", liveData)
	liveSHA := sha256Hex(liveData)
	liveBlob = filepath.Join(env.dirs.CASBlobsDir(), liveSHA[:2], liveSHA)
	mustChtimes(t, liveBlob, preBoot)

	up, err := env.casB.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{Bucket: "sweep-cas", Key: "mp.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	partData := []byte("active-multipart-part-data")
	if _, err := env.casB.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket: "sweep-cas", Key: "mp.bin", UploadID: up.UploadID, PartNumber: 1,
		ContentLength: int64(len(partData)), Body: bytes.NewReader(partData),
	}); err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	partSHA := sha256Hex(partData)
	partBlob = filepath.Join(env.dirs.CASBlobsDir(), partSHA[:2], partSHA)
	mustChtimes(t, partBlob, preBoot)

	// Unreferenced disk-only pre-boot blob vs post-boot blob.
	orphanDiskSHA := sha256Hex([]byte("unreferenced-disk-blob"))
	orphanDisk = filepath.Join(env.dirs.CASBlobsDir(), orphanDiskSHA[:2], orphanDiskSHA)
	writeFileWithMtime(t, orphanDisk, []byte("unreferenced-disk-blob"), 0o444, preBoot)

	postBootSHA := sha256Hex([]byte("post-boot-disk-blob"))
	postBootBlob = filepath.Join(env.dirs.CASBlobsDir(), postBootSHA[:2], postBootSHA)
	writeFileWithMtime(t, postBootBlob, []byte("post-boot-disk-blob"), 0o444, postBoot)

	// Zero-ref SQLite blobs row + disk file.
	orphanRowData := []byte("zero-ref-db-row-blob")
	orphanRowSHA = sha256Hex(orphanRowData)
	orphanRow = filepath.Join(env.dirs.CASBlobsDir(), orphanRowSHA[:2], orphanRowSHA)
	writeFileWithMtime(t, orphanRow, orphanRowData, 0o444, preBoot)
	now := time.Now().UTC()
	if _, err := db.Exec(env.ctx, `
		INSERT INTO blobs (sha256, size, stored_size, encoding, storage_key, created_at, updated_at)
		VALUES (?, ?, ?, 'raw', ?, ?, ?)
	`, orphanRowSHA, len(orphanRowData), len(orphanRowData), orphanRowSHA[:2]+"/"+orphanRowSHA, now, now); err != nil {
		t.Fatalf("insert orphan blob row: %v", err)
	}

	// Active pinned reader whose object row vanishes before sweep.
	pinnedData = []byte("currently-streaming-pinned-blob")
	env.casAct.MustPut("sweep-cas", "pinned.txt", pinnedData)
	pinnedSHA := sha256Hex(pinnedData)
	pinnedBlob = filepath.Join(env.dirs.CASBlobsDir(), pinnedSHA[:2], pinnedSHA)
	mustChtimes(t, pinnedBlob, preBoot)
	pinnedOut, err = env.casB.GetObject(env.ctx, storage.GetObjectInput{Bucket: "sweep-cas", Key: "pinned.txt"})
	if err != nil {
		t.Fatalf("GetObject pinned: %v", err)
	}
	if _, err := db.Exec(env.ctx, "DELETE FROM objects WHERE key = 'pinned.txt'"); err != nil {
		_ = pinnedOut.Body.Close()
		t.Fatalf("delete pinned object row: %v", err)
	}
	return
}

func TestSweeperCleansUnreferencedCASBlobsAndPreservesLiveAndPinned(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)
	watermark := env.casB.BootWatermark()
	orphanDisk, postBootBlob, orphanRow, orphanRowSHA, liveBlob, partBlob, pinnedBlob, pinnedData, pinnedOut :=
		seedCASOrphansAndPinned(t, env, watermark.Add(-time.Hour), watermark.Add(time.Minute))

	report, err := NewSweeper(SweeperConfig{CAS: env.casB, Filetree: env.ftB}).Run(env.ctx)
	if err != nil {
		_ = pinnedOut.Body.Close()
		t.Fatalf("Sweeper.Run: %v", err)
	}
	if report.CASBlobFilesRemoved != 1 || report.CASBlobRowsRemoved != 1 {
		t.Fatalf("Sweeper report = %+v, want filesRemoved=1 rowsRemoved=1", report)
	}
	assertPathMissing(t, orphanDisk)
	assertPathMissing(t, orphanRow)
	for _, keep := range []string{postBootBlob, liveBlob, partBlob, pinnedBlob} {
		assertPathExists(t, keep)
	}
	if exists, err := db.SelectOne[int](env.ctx, "SELECT EXISTS(SELECT 1 FROM blobs WHERE sha256 = ?)", orphanRowSHA); err != nil || exists != 0 {
		t.Fatalf("orphan blob row exists = (%d, %v), want 0", exists, err)
	}

	// Active reader finishes reading pinned blob; Close() releases pin and unlinks file.
	gotPinned := storagetest.ReadAllAndClose(t, pinnedOut.Body)
	if !bytes.Equal(gotPinned, pinnedData) {
		t.Fatalf("pinned body mismatch")
	}
	assertPathMissing(t, pinnedBlob)

	if gotLive, _ := env.casAct.MustGet("sweep-cas", "live.txt"); string(gotLive) != "live-object-data" {
		t.Fatalf("live body = %q", gotLive)
	}
}

func TestSweeperCleansFiletreePreBootStagingAndPreservesActiveUploads(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)
	watermark := env.casB.BootWatermark()
	preBoot, postBoot := watermark.Add(-time.Hour), watermark.Add(time.Minute)
	env.ftAct.MustCreateBucket("sweep-ft", storage.StorageFiletree)

	up, err := env.ftB.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{Bucket: "sweep-ft", Key: "assembled.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	part1Data := []byte("active-filetree-part-1")
	part1, err := env.ftB.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket: "sweep-ft", Key: "assembled.bin", UploadID: up.UploadID, PartNumber: 1,
		ContentLength: int64(len(part1Data)), Body: bytes.NewReader(part1Data),
	})
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	stagingDir := filepath.Join(env.dirs.BucketsDir, "sweep-ft", ".snowy-staging")
	activeMPDir := filepath.Join(stagingDir, "mp-"+up.UploadID)
	activePartPath := filepath.Join(activeMPDir, "1.part")
	mustChtimes(t, activePartPath, preBoot)

	stalePartTmp := filepath.Join(activeMPDir, "2.crashed.tmp")
	freshPartTmp := filepath.Join(activeMPDir, "2.inflight.tmp")
	crashedPutTmp := filepath.Join(stagingDir, "put-crashed.tmp")
	activePutTmp := filepath.Join(stagingDir, "put-postboot.tmp")
	writeFileWithMtime(t, stalePartTmp, []byte("stale-tmp"), layout.FileMode, preBoot)
	writeFileWithMtime(t, freshPartTmp, []byte("fresh-tmp"), layout.FileMode, postBoot)
	writeFileWithMtime(t, crashedPutTmp, []byte("crashed-put"), layout.FileMode, preBoot)
	writeFileWithMtime(t, activePutTmp, []byte("active-put"), layout.FileMode, postBoot)

	orphanMPDir := filepath.Join(stagingDir, "mp-orphaned-upload-id")
	writeFileWithMtime(t, filepath.Join(orphanMPDir, "1.part"), []byte("orphan"), layout.FileMode, preBoot)
	mustChtimes(t, orphanMPDir, preBoot)

	freshMPDir := filepath.Join(stagingDir, "mp-just-started")
	freshMPPart := filepath.Join(freshMPDir, "1.part")
	writeFileWithMtime(t, freshMPPart, []byte("fresh"), layout.FileMode, postBoot)
	mustChtimes(t, freshMPDir, postBoot)

	report, err := NewSweeper(SweeperConfig{CAS: env.casB, Filetree: env.ftB, BootWatermark: watermark}).Run(env.ctx)
	if err != nil || report.FiletreeStagingFilesRemoved != 2 || report.FiletreeStagingDirsRemoved != 1 {
		t.Fatalf("Sweeper.Run = (%+v, %v), want files=2 dirs=1", report, err)
	}
	for _, gone := range []string{crashedPutTmp, stalePartTmp, orphanMPDir} {
		assertPathMissing(t, gone)
	}
	for _, keep := range []string{activePutTmp, activePartPath, freshPartTmp, freshMPPart} {
		assertPathExists(t, keep)
	}

	completed, err := env.ftB.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket: "sweep-ft", Key: "assembled.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: part1.ETag}},
	})
	if err != nil || completed.Size != int64(len(part1Data)) {
		t.Fatalf("CompleteMultipartUpload = (%+v, %v)", completed, err)
	}
}

func TestSweeperRespectsContextCancellation(t *testing.T) {
	t.Parallel()
	env := newMaintenanceTestEnv(t)
	ctx, cancel := context.WithCancel(env.ctx)
	cancel()
	_, err := NewSweeper(SweeperConfig{CAS: env.casB, Filetree: env.ftB}).Run(ctx)
	storagetest.AssertErrIs(t, err, context.Canceled, "Sweeper.Run canceled")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func corruptReadOnlyFile(t *testing.T, p string) {
	t.Helper()
	if err := os.Chmod(p, layout.FileMode); err != nil {
		t.Fatalf("Chmod writable %s: %v", p, err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile %s: %v", p, err)
	}
	if len(data) == 0 {
		data = []byte("x")
	} else {
		data[0] ^= 0xff
	}
	restoreReadOnlyFile(t, p, data)
}

func restoreReadOnlyFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.Chmod(p, layout.FileMode); err != nil {
		t.Fatalf("Chmod writable %s: %v", p, err)
	}
	if err := os.WriteFile(p, data, layout.FileMode); err != nil {
		t.Fatalf("WriteFile %s: %v", p, err)
	}
	if err := os.Chmod(p, 0o444); err != nil {
		t.Fatalf("Chmod readonly %s: %v", p, err)
	}
}

func prometheusText(t *testing.T, reg *metrics.Registry) string {
	t.Helper()
	var buf strings.Builder
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	return buf.String()
}
