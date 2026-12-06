package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type maintenanceTestEnv struct {
	ctx      context.Context
	dirs     layout.Dirs
	gate     *sqlitex.WriterGate
	casB     *cas.Backend
	ftB      *filetree.FiletreeBackend
	metricsR *metrics.Registry
}

func newMaintenanceTestEnv(t *testing.T) *maintenanceTestEnv {
	t.Helper()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())
	if err := app.Call(ctx, console.New(nil, io.Discard, io.Discard), "migrate", "--force"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})

	casB, err := cas.New(cas.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftB, err := filetree.New(filetree.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}

	return &maintenanceTestEnv{
		ctx:      ctx,
		dirs:     dirs,
		gate:     gate,
		casB:     casB,
		ftB:      ftB,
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
	env := newMaintenanceTestEnv(t)
	watermark := env.casB.BootWatermark()
	preBoot := watermark.Add(-time.Hour)
	postBoot := watermark.Add(time.Minute)

	crashedPath := filepath.Join(env.dirs.CASStagingDir(), "put-crashed.tmp")
	activePath := filepath.Join(env.dirs.CASStagingDir(), "put-active.tmp")
	postBootPath := filepath.Join(env.dirs.CASStagingDir(), "put-postboot.tmp")

	writeFileWithMtime(t, crashedPath, []byte("crashed"), layout.FileMode, preBoot)
	writeFileWithMtime(t, activePath, []byte("active"), layout.FileMode, preBoot)
	writeFileWithMtime(t, postBootPath, []byte("postboot"), layout.FileMode, postBoot)

	untrack := env.casB.TrackStaging(activePath)
	defer untrack()

	sweeper := NewSweeper(SweeperConfig{
		CAS:      env.casB,
		Filetree: env.ftB,
	})

	report, err := sweeper.Run(env.ctx)
	if err != nil {
		t.Fatalf("Sweeper.Run: %v", err)
	}
	if report.CASStagingFilesRemoved != 1 {
		t.Fatalf("CASStagingFilesRemoved = %d, want 1", report.CASStagingFilesRemoved)
	}

	assertPathMissing(t, crashedPath)
	assertPathExists(t, activePath)
	assertPathExists(t, postBootPath)

	// Releasing the StagingRegistry tracking allows subsequent sweep to reap the pre-boot temp file.
	untrack()
	report2, err := sweeper.Run(env.ctx)
	if err != nil {
		t.Fatalf("second Sweeper.Run: %v", err)
	}
	if report2.CASStagingFilesRemoved != 1 {
		t.Fatalf("second CASStagingFilesRemoved = %d, want 1", report2.CASStagingFilesRemoved)
	}
	assertPathMissing(t, activePath)
	assertPathExists(t, postBootPath)
}

func TestSweeperCleansUnreferencedCASBlobsAndPreservesLiveAndPinned(t *testing.T) {
	env := newMaintenanceTestEnv(t)
	watermark := env.casB.BootWatermark()
	preBoot := watermark.Add(-time.Hour)
	postBoot := watermark.Add(time.Minute)

	if _, err := env.casB.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "sweep-cas",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	liveData := []byte("live-object-data")
	if _, err := env.casB.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "sweep-cas",
		Key:           "live.txt",
		ContentLength: int64(len(liveData)),
		Body:          bytes.NewReader(liveData),
	}); err != nil {
		t.Fatalf("PutObject live: %v", err)
	}
	liveSHA := sha256Hex(liveData)
	liveBlobPath := filepath.Join(env.dirs.CASBlobsDir(), liveSHA[:2], liveSHA)
	if err := os.Chtimes(liveBlobPath, preBoot, preBoot); err != nil {
		t.Fatalf("Chtimes live blob: %v", err)
	}

	// Active multipart upload part blob (must never be removed).
	up, err := env.casB.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "sweep-cas",
		Key:    "mp.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	partData := []byte("active-multipart-part-data")
	if _, err := env.casB.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "sweep-cas",
		Key:           "mp.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(partData)),
		Body:          bytes.NewReader(partData),
	}); err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	partSHA := sha256Hex(partData)
	partBlobPath := filepath.Join(env.dirs.CASBlobsDir(), partSHA[:2], partSHA)
	if err := os.Chtimes(partBlobPath, preBoot, preBoot); err != nil {
		t.Fatalf("Chtimes part blob: %v", err)
	}

	// Unreferenced pre-boot read-only CAS blob file (no SQLite row).
	orphanDiskSHA := sha256Hex([]byte("unreferenced-disk-blob"))
	orphanDiskPath := filepath.Join(env.dirs.CASBlobsDir(), orphanDiskSHA[:2], orphanDiskSHA)
	writeFileWithMtime(t, orphanDiskPath, []byte("unreferenced-disk-blob"), 0o444, preBoot)

	// Unreferenced post-boot CAS blob file (newer than BootWatermark -> must be skipped).
	postBootBlobSHA := sha256Hex([]byte("post-boot-disk-blob"))
	postBootBlobPath := filepath.Join(env.dirs.CASBlobsDir(), postBootBlobSHA[:2], postBootBlobSHA)
	writeFileWithMtime(t, postBootBlobPath, []byte("post-boot-disk-blob"), 0o444, postBoot)

	// Zero-reference SQLite blobs row + disk file (simulating crash between object delete & eager unlink).
	orphanRowData := []byte("zero-ref-db-row-blob")
	orphanRowSHA := sha256Hex(orphanRowData)
	orphanRowPath := filepath.Join(env.dirs.CASBlobsDir(), orphanRowSHA[:2], orphanRowSHA)
	writeFileWithMtime(t, orphanRowPath, orphanRowData, 0o444, preBoot)
	now := time.Now().UTC()
	if _, err := db.Exec(env.ctx, `
		INSERT INTO blobs (sha256, size, stored_size, encoding, storage_key, created_at, updated_at)
		VALUES (?, ?, ?, 'raw', ?, ?, ?)
	`, orphanRowSHA, len(orphanRowData), len(orphanRowData), orphanRowSHA[:2]+"/"+orphanRowSHA, now, now); err != nil {
		t.Fatalf("insert orphan blob row: %v", err)
	}

	// Pinned blob whose object reference vanishes while an active reader holds a pin.
	pinnedData := []byte("currently-streaming-pinned-blob")
	if _, err := env.casB.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "sweep-cas",
		Key:           "pinned.txt",
		ContentLength: int64(len(pinnedData)),
		Body:          bytes.NewReader(pinnedData),
	}); err != nil {
		t.Fatalf("PutObject pinned: %v", err)
	}
	pinnedSHA := sha256Hex(pinnedData)
	pinnedBlobPath := filepath.Join(env.dirs.CASBlobsDir(), pinnedSHA[:2], pinnedSHA)
	if err := os.Chtimes(pinnedBlobPath, preBoot, preBoot); err != nil {
		t.Fatalf("Chtimes pinned blob: %v", err)
	}
	getOut, err := env.casB.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "sweep-cas",
		Key:    "pinned.txt",
	})
	if err != nil {
		t.Fatalf("GetObject pinned: %v", err)
	}
	// Remove object metadata without eager unlink so the blobs row has zero refs while reader holds a pin.
	if _, err := db.Exec(env.ctx, "DELETE FROM objects WHERE key = 'pinned.txt'"); err != nil {
		_ = getOut.Body.Close()
		t.Fatalf("delete pinned object row: %v", err)
	}

	sweeper := NewSweeper(SweeperConfig{
		CAS:      env.casB,
		Filetree: env.ftB,
	})
	report, err := sweeper.Run(env.ctx)
	if err != nil {
		_ = getOut.Body.Close()
		t.Fatalf("Sweeper.Run: %v", err)
	}

	if report.CASBlobFilesRemoved != 1 {
		t.Errorf("CASBlobFilesRemoved = %d, want 1", report.CASBlobFilesRemoved)
	}
	if report.CASBlobRowsRemoved != 1 {
		t.Errorf("CASBlobRowsRemoved = %d, want 1", report.CASBlobRowsRemoved)
	}

	assertPathMissing(t, orphanDiskPath)
	assertPathMissing(t, orphanRowPath)
	assertPathExists(t, postBootBlobPath)
	assertPathExists(t, liveBlobPath)
	assertPathExists(t, partBlobPath)
	assertPathExists(t, pinnedBlobPath)

	// Verify zero-ref DB row was deleted.
	orphanRowExists, err := db.SelectOne[int](env.ctx, "SELECT EXISTS(SELECT 1 FROM blobs WHERE sha256 = ?)", orphanRowSHA)
	if err != nil || orphanRowExists != 0 {
		t.Fatalf("orphan blob row still exists = %d, err = %v", orphanRowExists, err)
	}

	// Active reader still reads full pinned payload, and closing releases the pin and unlinks the blob.
	gotPinned, err := io.ReadAll(getOut.Body)
	closeErr := getOut.Body.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("read/close pinned body: readErr=%v closeErr=%v", err, closeErr)
	}
	if !bytes.Equal(gotPinned, pinnedData) {
		t.Fatalf("pinned body = %q, want %q", gotPinned, pinnedData)
	}
	assertPathMissing(t, pinnedBlobPath)

	// Live object still readable.
	liveOut, err := env.casB.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "sweep-cas",
		Key:    "live.txt",
	})
	if err != nil {
		t.Fatalf("GetObject live after sweep: %v", err)
	}
	defer func() { _ = liveOut.Body.Close() }()
	gotLive, err := io.ReadAll(liveOut.Body)
	if err != nil || !bytes.Equal(gotLive, liveData) {
		t.Fatalf("live body = %q (err=%v), want %q", gotLive, err, liveData)
	}
}

func TestSweeperCleansFiletreePreBootStagingAndPreservesActiveUploads(t *testing.T) {
	env := newMaintenanceTestEnv(t)
	watermark := env.casB.BootWatermark()
	preBoot := watermark.Add(-time.Hour)
	postBoot := watermark.Add(time.Minute)

	if _, err := env.ftB.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "sweep-ft",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket filetree: %v", err)
	}

	// Start active multipart upload and upload part 1.
	up, err := env.ftB.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "sweep-ft",
		Key:    "assembled.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	part1Data := []byte("active-filetree-part-1")
	part1, err := env.ftB.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "sweep-ft",
		Key:           "assembled.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(part1Data)),
		Body:          bytes.NewReader(part1Data),
	})
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	stagingDir := filepath.Join(env.dirs.BucketsDir, "sweep-ft", ".snowy-staging")

	// Backdate active upload's committed part to pre-boot -> MUST remain preserved because upload is in SQLite.
	activeMPDir := filepath.Join(stagingDir, "mp-"+up.UploadID)
	activePartPath := filepath.Join(activeMPDir, "1.part")
	if err := os.Chtimes(activePartPath, preBoot, preBoot); err != nil {
		t.Fatalf("Chtimes active part: %v", err)
	}
	// Crashed pre-boot temp file inside active multipart dir -> MUST be removed.
	stalePartTmp := filepath.Join(activeMPDir, "2.crashed.tmp")
	writeFileWithMtime(t, stalePartTmp, []byte("stale-tmp"), layout.FileMode, preBoot)
	// Post-boot in-flight temp file inside active multipart dir -> MUST be preserved.
	freshPartTmp := filepath.Join(activeMPDir, "2.inflight.tmp")
	writeFileWithMtime(t, freshPartTmp, []byte("fresh-tmp"), layout.FileMode, postBoot)

	// Pre-boot crashed put temp file -> MUST be removed.
	crashedPutTmp := filepath.Join(stagingDir, "put-crashed.tmp")
	writeFileWithMtime(t, crashedPutTmp, []byte("crashed-put"), layout.FileMode, preBoot)

	// Post-boot active put temp file -> MUST be preserved.
	activePutTmp := filepath.Join(stagingDir, "put-postboot.tmp")
	writeFileWithMtime(t, activePutTmp, []byte("active-put"), layout.FileMode, postBoot)

	// Pre-boot orphan multipart directory (not in SQLite) -> MUST be removed.
	orphanMPDir := filepath.Join(stagingDir, "mp-orphaned-upload-id")
	orphanMPPart := filepath.Join(orphanMPDir, "1.part")
	writeFileWithMtime(t, orphanMPPart, []byte("orphan-part"), layout.FileMode, preBoot)
	if err := os.Chtimes(orphanMPDir, preBoot, preBoot); err != nil {
		t.Fatalf("Chtimes orphan mp dir: %v", err)
	}

	// Post-boot untracked multipart directory -> MUST be preserved.
	freshMPDir := filepath.Join(stagingDir, "mp-just-started")
	freshMPPart := filepath.Join(freshMPDir, "1.part")
	writeFileWithMtime(t, freshMPPart, []byte("fresh-part"), layout.FileMode, postBoot)
	if err := os.Chtimes(freshMPDir, postBoot, postBoot); err != nil {
		t.Fatalf("Chtimes fresh mp dir: %v", err)
	}

	sweeper := NewSweeper(SweeperConfig{
		CAS:           env.casB,
		Filetree:      env.ftB,
		BootWatermark: watermark,
	})
	report, err := sweeper.Run(env.ctx)
	if err != nil {
		t.Fatalf("Sweeper.Run: %v", err)
	}
	if report.FiletreeStagingFilesRemoved != 2 {
		t.Errorf("FiletreeStagingFilesRemoved = %d, want 2", report.FiletreeStagingFilesRemoved)
	}
	if report.FiletreeStagingDirsRemoved != 1 {
		t.Errorf("FiletreeStagingDirsRemoved = %d, want 1", report.FiletreeStagingDirsRemoved)
	}

	assertPathMissing(t, crashedPutTmp)
	assertPathMissing(t, stalePartTmp)
	assertPathMissing(t, orphanMPDir)

	assertPathExists(t, activePutTmp)
	assertPathExists(t, activePartPath)
	assertPathExists(t, freshPartTmp)
	assertPathExists(t, freshMPPart)

	// Active multipart upload still completes cleanly!
	completed, err := env.ftB.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "sweep-ft",
		Key:      "assembled.bin",
		UploadID: up.UploadID,
		Parts:    []storage.CompletePart{{PartNumber: 1, ETag: part1.ETag}},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload after sweep: %v", err)
	}
	if completed.Size != int64(len(part1Data)) {
		t.Fatalf("completed.Size = %d, want %d", completed.Size, len(part1Data))
	}
}

func TestSweeperRespectsContextCancellation(t *testing.T) {
	env := newMaintenanceTestEnv(t)
	sweeper := NewSweeper(SweeperConfig{
		CAS:      env.casB,
		Filetree: env.ftB,
	})

	ctx, cancel := context.WithCancel(env.ctx)
	cancel()

	_, err := sweeper.Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Sweeper.Run canceled err = %v, want context.Canceled", err)
	}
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
	if err := os.WriteFile(p, data, layout.FileMode); err != nil {
		t.Fatalf("WriteFile corrupted %s: %v", p, err)
	}
	if err := os.Chmod(p, 0o444); err != nil {
		t.Fatalf("Chmod readonly %s: %v", p, err)
	}
}

func restoreReadOnlyFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.Chmod(p, layout.FileMode); err != nil {
		t.Fatalf("Chmod writable %s: %v", p, err)
	}
	if err := os.WriteFile(p, data, layout.FileMode); err != nil {
		t.Fatalf("WriteFile restored %s: %v", p, err)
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
