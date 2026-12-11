package restore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/vectors"
)

func seedVectorIndex(t *testing.T, mgr *vectors.Manager, ref vectors.BucketRef) {
	t.Helper()
	ctx := context.Background()
	if _, err := mgr.CreateIndex(ctx, ref, vectors.CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: vectors.MetricCosine}); err != nil {
		t.Fatalf("CreateIndex(%s): %v", ref.Name, err)
	}
	if _, err := mgr.PutVectors(ctx, ref, "default", []vectors.VectorInput{{Key: ref.Name + "#0", Vector: []float32{1, 0}}}); err != nil {
		t.Fatalf("PutVectors(%s): %v", ref.Name, err)
	}
}

func assertJSONLogMatch(t *testing.T, rawLogs, runID string, wantPruned, wantPreserved int) {
	t.Helper()
	for line := range strings.SplitSeq(strings.TrimSpace(rawLogs), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal slog JSON line %q: %v", line, err)
		}
		if rec["run_id"] == runID && rec["pruned_vector_indexes"] == float64(wantPruned) && rec["preserved_vector_indexes"] == float64(wantPreserved) {
			return
		}
	}
	t.Fatalf("expected run_id-correlated vector reconciliation log, got:\n%s", rawLogs)
}

func assertLiveBucketPreserved(t *testing.T, dirs layout.Dirs, bucketName string) {
	t.Helper()
	reApp, reCtx, reStore := setupMigratedStore(t, layout.Dirs{
		DataDir:    dirs.DataDir,
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
		BackupDir:  dirs.BackupDir,
		VectorsDir: filepath.Join(t.TempDir(), "unused-vectors"),
	})
	defer func() { _ = reApp.Close() }()
	if _, err := reStore.GetBucket(reCtx, bucketName); err != nil {
		t.Fatalf("bucket %q should remain untouched after failed restore: %v", bucketName, err)
	}
}

func TestRestoreReconcilesVectorIndexesAndLogsRunID(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	f := newRestoreFixture(t, layout.Options{
		DataDir:    filepath.Join(base, "data"),
		VectorsDir: filepath.Join(base, "nvme-vectors"),
	})
	surviving := f.mustCreateBucket("surviving", storage.StorageCAS)
	ephem := f.mustCreateBucket("ephem", storage.StorageMemory)
	snapPath := f.mustSnapshot()
	postSnap := f.mustCreateBucket("post-snapshot", storage.StorageCAS)
	f.mustClose()

	vecMgr, err := vectors.NewManager(vectors.Config{
		VectorsDBPath:    f.dirs.VectorsDBPath(),
		EnsureVectorsDir: f.dirs.EnsureVectorsDir,
	})
	if err != nil {
		t.Fatalf("vectors.NewManager: %v", err)
	}
	survivingRef := vectors.BucketRef{ID: surviving.ID, Name: surviving.Name, StorageType: storage.StorageCAS}
	postSnapRef := vectors.BucketRef{ID: postSnap.ID, Name: postSnap.Name, StorageType: storage.StorageCAS}
	staleMemIDRef := vectors.BucketRef{ID: ephem.ID, Name: ephem.Name, StorageType: storage.StorageCAS}
	for _, ref := range []vectors.BucketRef{survivingRef, postSnapRef, staleMemIDRef} {
		seedVectorIndex(t, vecMgr, ref)
	}
	if err := vecMgr.Close(context.Background()); err != nil {
		t.Fatalf("vecMgr.Close: %v", err)
	}

	var logBuf bytes.Buffer
	const runID = "restore-vec-test-run"
	summary, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: snapPath,
		Dirs:         f.dirs,
		RunID:        runID,
		Logger:       slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.PrunedVectorIndexes != 2 || summary.PreservedVectorIndexes != 1 || !strings.Contains(summary.String(), "Pruned vector indexes:    2") {
		t.Fatalf("unexpected vector reconcile summary: %+v\n%s", summary, summary.String())
	}

	// Copying vectors.sqlite alone (no -wal/-shm) verifies WAL checkpoint durability.
	rawVecDB, err := os.ReadFile(f.dirs.VectorsDBPath())
	if err != nil {
		t.Fatalf("ReadFile(vectors.sqlite): %v", err)
	}
	standaloneCopy := filepath.Join(t.TempDir(), "vectors-standalone.sqlite")
	if err := os.WriteFile(standaloneCopy, rawVecDB, 0o600); err != nil {
		t.Fatalf("WriteFile(standaloneCopy): %v", err)
	}
	reopened, err := vectors.NewManager(vectors.Config{VectorsDBPath: standaloneCopy})
	if err != nil {
		t.Fatalf("reopen vectors.sqlite copy: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close(context.Background()) })

	if idx, err := reopened.GetIndex(context.Background(), survivingRef, "default"); err != nil || idx.VectorCount != 1 {
		t.Fatalf("surviving index = %+v (err=%v), want count=1", idx, err)
	}
	if _, err := reopened.GetIndex(context.Background(), postSnapRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
		t.Fatalf("post-snapshot index err = %v, want ErrIndexNotFound", err)
	}
	if _, err := reopened.GetIndex(context.Background(), staleMemIDRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
		t.Fatalf("stale memory-ID index err = %v, want ErrIndexNotFound", err)
	}
	assertJSONLogMatch(t, logBuf.String(), runID, 2, 1)
}

func TestRestoreRejectsFutureVectorsLayoutVersion(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("snap-bkt", storage.StorageCAS)
	snapPath := f.mustSnapshot()
	f.mustCreateBucket("live-only", storage.StorageCAS)
	f.mustClose()

	if err := os.MkdirAll(f.dirs.VectorsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(VectorsDir): %v", err)
	}
	if err := os.WriteFile(filepath.Join(f.dirs.VectorsDir, layout.VersionMarkerFile), []byte(`{"version":2}`+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(marker): %v", err)
	}

	if _, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs}); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("restore.Run err = %v, want ErrUnsupportedLayoutVersion", err)
	}
	assertLiveBucketPreserved(t, f.dirs, "live-only")
}

func TestRestorePreservesLazyVectorsAbsence(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("plain-bkt", storage.StorageCAS)
	snapPath := f.mustSnapshotAndClose()

	summary, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.PrunedVectorIndexes != 0 || summary.PreservedVectorIndexes != 0 {
		t.Fatalf("expected zero vector reconcile counts, got %+v", summary)
	}
	if _, err := os.Stat(f.dirs.VectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected lazy VectorsDir %s not to be created, err=%v", f.dirs.VectorsDir, err)
	}
}

func TestRestoreCorruptVectorsDBFailsAtomically(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("snap-bkt", storage.StorageCAS)
	snapPath := f.mustSnapshot()
	f.mustCreateBucket("live-only", storage.StorageCAS)
	f.mustClose()

	if err := os.MkdirAll(f.dirs.VectorsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(VectorsDir): %v", err)
	}
	corruptBytes := []byte("this is definitely not a valid sqlite database file!")
	if err := os.WriteFile(f.dirs.VectorsDBPath(), corruptBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(corrupt vectors.sqlite): %v", err)
	}

	summary, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
	if err == nil || summary.BackupPath != "" {
		t.Fatalf("expected failure before backup on corrupt vectors.sqlite, got summary=%+v err=%v", summary, err)
	}
	if got, readErr := os.ReadFile(f.dirs.VectorsDBPath()); readErr != nil || !bytes.Equal(got, corruptBytes) {
		t.Fatalf("live vectors.sqlite modified unexpectedly: len=%d err=%v", len(got), readErr)
	}
	f.assertNoStagedTempFiles("", f.dirs.VectorsDir)
	assertLiveBucketPreserved(t, f.dirs, "live-only")
}

func TestRestoreRejectsSymlinkedVectorsDBAndSidecars(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	f := newRestoreFixture(t)
	f.mustCreateBucket("snap-bkt", storage.StorageCAS)
	snapPath := f.mustSnapshotAndClose()
	liveBefore := f.mustReadLiveDB()

	if err := os.MkdirAll(f.dirs.VectorsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(VectorsDir): %v", err)
	}
	outsideFile := filepath.Join(t.TempDir(), "outside.sqlite")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	for _, suffix := range []string{"", "-wal", "-shm"} {
		linkPath := f.dirs.VectorsDBPath() + suffix
		if err := os.Symlink(outsideFile, linkPath); err != nil {
			t.Fatalf("Symlink(%s): %v", linkPath, err)
		}
		_, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
		_ = os.Remove(linkPath)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("symlink vectors.sqlite%s: err = %v, want 'not a regular file'", suffix, err)
		}
		f.assertLiveDBUnchanged(liveBefore)
	}
}
