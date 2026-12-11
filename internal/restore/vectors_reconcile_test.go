package restore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/vectors"
)

func TestRestoreReconcilesVectorIndexesAndLogsRunID(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	customVectorsDir := filepath.Join(base, "nvme-vectors")
	dirs, err := layout.Resolve(layout.Options{
		DataDir:    filepath.Join(base, "data"),
		VectorsDir: customVectorsDir,
	})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}

	app, ctx, store := setupMigratedStore(t, dirs)

	// Snapshot-era buckets: "surviving" (cas) and "ephem" (memory).
	surviving, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "surviving",
		StorageType: storage.StorageCAS,
	})
	if err != nil {
		t.Fatalf("CreateBucket(surviving): %v", err)
	}
	ephem, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "ephem",
		StorageType: storage.StorageMemory,
	})
	if err != nil {
		t.Fatalf("CreateBucket(ephem): %v", err)
	}

	// Take snapshot containing only surviving + ephem.
	backupMgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	snap, err := backupMgr.Create(ctx)
	if err != nil {
		t.Fatalf("backupMgr.Create: %v", err)
	}
	snapPath := filepath.Join(dirs.BackupDir, snap.Name)

	// Post-snapshot bucket created later (will become orphaned after restore).
	postSnap, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "post-snapshot",
		StorageType: storage.StorageCAS,
	})
	if err != nil {
		t.Fatalf("CreateBucket(post-snapshot): %v", err)
	}

	if err := app.Close(); err != nil {
		t.Fatalf("app.Close: %v", err)
	}

	// Populate persistent vectors.sqlite with:
	// 1. Surviving bucket index (must be preserved with its vector items).
	// 2. Post-snapshot bucket index (must be pruned).
	// 3. Mismatched bucket_name for surviving's ID? No, test mismatched name on ephem's ID
	//    (memory bucket must NOT own persistent vectors) and an unused bucket ID.
	vecMgr, err := vectors.NewManager(vectors.Config{
		VectorsDBPath:    dirs.VectorsDBPath(),
		EnsureVectorsDir: dirs.EnsureVectorsDir,
	})
	if err != nil {
		t.Fatalf("vectors.NewManager: %v", err)
	}

	survivingRef := vectors.BucketRef{ID: surviving.ID, Name: surviving.Name, StorageType: storage.StorageCAS}
	postSnapRef := vectors.BucketRef{ID: postSnap.ID, Name: postSnap.Name, StorageType: storage.StorageCAS}
	// Simulate stale persistent row claiming ephem's ID as CAS (e.g. ID reuse/mismatch).
	staleMemIDRef := vectors.BucketRef{ID: ephem.ID, Name: ephem.Name, StorageType: storage.StorageCAS}

	for _, ref := range []vectors.BucketRef{survivingRef, postSnapRef, staleMemIDRef} {
		if _, err := vecMgr.CreateIndex(context.Background(), ref, vectors.CreateIndexInput{
			Name:           "default",
			Dimension:      2,
			DistanceMetric: vectors.MetricCosine,
		}); err != nil {
			t.Fatalf("CreateIndex(%s): %v", ref.Name, err)
		}
		if _, err := vecMgr.PutVectors(context.Background(), ref, "default", []vectors.VectorInput{
			{Key: ref.Name + "#0", Vector: []float32{1, 0}},
		}); err != nil {
			t.Fatalf("PutVectors(%s): %v", ref.Name, err)
		}
	}
	if err := vecMgr.Close(context.Background()); err != nil {
		t.Fatalf("vecMgr.Close: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	const runID = "restore-vec-test-run"

	summary, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: snapPath,
		Dirs:         dirs,
		RunID:        runID,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.PrunedVectorIndexes != 2 {
		t.Fatalf("PrunedVectorIndexes = %d, want 2", summary.PrunedVectorIndexes)
	}
	if summary.PreservedVectorIndexes != 1 {
		t.Fatalf("PreservedVectorIndexes = %d, want 1", summary.PreservedVectorIndexes)
	}
	if !strings.Contains(summary.String(), "Pruned vector indexes:    2") {
		t.Fatalf("Summary.String() missing pruned vector indexes:\n%s", summary.String())
	}

	// Verify WAL was checkpointed so copying vectors.sqlite alone preserves all surviving data.
	standaloneCopy := filepath.Join(t.TempDir(), "vectors-standalone.sqlite")
	rawVecDB, err := os.ReadFile(dirs.VectorsDBPath())
	if err != nil {
		t.Fatalf("ReadFile(vectors.sqlite): %v", err)
	}
	if err := os.WriteFile(standaloneCopy, rawVecDB, 0o600); err != nil {
		t.Fatalf("WriteFile(standaloneCopy): %v", err)
	}

	reopened, err := vectors.NewManager(vectors.Config{VectorsDBPath: standaloneCopy})
	if err != nil {
		t.Fatalf("reopen vectors.sqlite copy: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close(context.Background()) })

	idx, err := reopened.GetIndex(context.Background(), survivingRef, "default")
	if err != nil {
		t.Fatalf("surviving index should be preserved: %v", err)
	}
	if idx.VectorCount != 1 {
		t.Fatalf("surviving vector_count = %d, want 1", idx.VectorCount)
	}
	if _, err := reopened.GetIndex(context.Background(), postSnapRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
		t.Fatalf("post-snapshot index err = %v, want ErrIndexNotFound", err)
	}
	if _, err := reopened.GetIndex(context.Background(), staleMemIDRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
		t.Fatalf("stale memory-ID persistent index err = %v, want ErrIndexNotFound", err)
	}

	// Verify structured logs carry the restore run_id and reconciled counts.
	foundVecLog := false
	for line := range strings.SplitSeq(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal slog JSON line %q: %v", line, err)
		}
		if rec["run_id"] == runID && rec["pruned_vector_indexes"] == float64(2) && rec["preserved_vector_indexes"] == float64(1) {
			foundVecLog = true
		}
	}
	if !foundVecLog {
		t.Fatalf("expected run_id-correlated vector reconciliation log, got:\n%s", logBuf.String())
	}
}

func TestRestoreRejectsFutureVectorsLayoutVersionAndPreservesLazyAbsence(t *testing.T) {
	t.Parallel()

	t.Run("unsupported vectors layout version fails fast without touching live DB", func(t *testing.T) {
		t.Parallel()
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{Name: "snap-bkt", StorageType: storage.StorageCAS}); err != nil {
			t.Fatalf("CreateBucket(snap-bkt): %v", err)
		}
		backupMgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
		if err != nil {
			t.Fatalf("backups.New: %v", err)
		}
		snap, err := backupMgr.Create(ctx)
		if err != nil {
			t.Fatalf("backupMgr.Create: %v", err)
		}
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{Name: "live-only", StorageType: storage.StorageCAS}); err != nil {
			t.Fatalf("CreateBucket(live-only): %v", err)
		}
		if err := app.Close(); err != nil {
			t.Fatalf("app.Close: %v", err)
		}

		// Stamp unsupported version 2 marker inside vectors/.
		if err := os.MkdirAll(dirs.VectorsDir, 0o700); err != nil {
			t.Fatalf("MkdirAll(VectorsDir): %v", err)
		}
		markerPath := filepath.Join(dirs.VectorsDir, layout.VersionMarkerFile)
		if err := os.WriteFile(markerPath, []byte(`{"version":2}`+"\n"), 0o600); err != nil {
			t.Fatalf("WriteFile(marker): %v", err)
		}

		_, err = restore.Run(context.Background(), restore.Options{
			SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
			Dirs:         dirs,
		})
		if !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
			t.Fatalf("restore.Run err = %v, want ErrUnsupportedLayoutVersion", err)
		}

		// Verify live DB still has live-only bucket untouched.
		reApp, reCtx, reStore := setupMigratedStore(t, layout.Dirs{
			DataDir:    dirs.DataDir,
			DBDir:      dirs.DBDir,
			CASDir:     dirs.CASDir,
			BucketsDir: dirs.BucketsDir,
			BackupDir:  dirs.BackupDir,
			VectorsDir: filepath.Join(t.TempDir(), "unused-vectors"),
		})
		defer func() { _ = reApp.Close() }()
		if _, err := reStore.GetBucket(reCtx, "live-only"); err != nil {
			t.Fatalf("live-only bucket should remain untouched after failed restore: %v", err)
		}
	})

	t.Run("restore without vectors dir preserves lazy absence", func(t *testing.T) {
		t.Parallel()
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{Name: "plain-bkt", StorageType: storage.StorageCAS}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		backupMgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
		if err != nil {
			t.Fatalf("backups.New: %v", err)
		}
		snap, err := backupMgr.Create(ctx)
		if err != nil {
			t.Fatalf("backupMgr.Create: %v", err)
		}
		if err := app.Close(); err != nil {
			t.Fatalf("app.Close: %v", err)
		}

		summary, err := restore.Run(context.Background(), restore.Options{
			SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
			Dirs:         dirs,
		})
		if err != nil {
			t.Fatalf("restore.Run: %v", err)
		}
		if summary.PrunedVectorIndexes != 0 || summary.PreservedVectorIndexes != 0 {
			t.Fatalf("expected zero vector reconcile counts, got %+v", summary)
		}
		if _, err := os.Stat(dirs.VectorsDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected lazy VectorsDir %s not to be created during restore, err=%v", dirs.VectorsDir, err)
		}
	})

	t.Run("corrupt vectors.sqlite fails before modifying live snowy.sqlite and cleans staged files", func(t *testing.T) {
		t.Parallel()
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{Name: "snap-bkt", StorageType: storage.StorageCAS}); err != nil {
			t.Fatalf("CreateBucket(snap-bkt): %v", err)
		}
		backupMgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
		if err != nil {
			t.Fatalf("backups.New: %v", err)
		}
		snap, err := backupMgr.Create(ctx)
		if err != nil {
			t.Fatalf("backupMgr.Create: %v", err)
		}
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{Name: "live-only", StorageType: storage.StorageCAS}); err != nil {
			t.Fatalf("CreateBucket(live-only): %v", err)
		}
		if err := app.Close(); err != nil {
			t.Fatalf("app.Close: %v", err)
		}

		// Plant a corrupted vectors.sqlite file.
		if err := os.MkdirAll(dirs.VectorsDir, 0o700); err != nil {
			t.Fatalf("MkdirAll(VectorsDir): %v", err)
		}
		corruptBytes := []byte("this is definitely not a valid sqlite database file!")
		if err := os.WriteFile(dirs.VectorsDBPath(), corruptBytes, 0o600); err != nil {
			t.Fatalf("WriteFile(corrupt vectors.sqlite): %v", err)
		}

		summary, err := restore.Run(context.Background(), restore.Options{
			SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
			Dirs:         dirs,
		})
		if err == nil {
			t.Fatal("expected restore.Run to fail on corrupt vectors.sqlite")
		}
		if summary.BackupPath != "" {
			t.Fatalf("expected no pre-restore backup before vectors validation, got %q", summary.BackupPath)
		}

		// Live vectors.sqlite must remain untouched and no staged temp files should linger.
		gotCorrupt, readErr := os.ReadFile(dirs.VectorsDBPath())
		if readErr != nil || !bytes.Equal(gotCorrupt, corruptBytes) {
			t.Fatalf("live vectors.sqlite modified unexpectedly: len=%d, err=%v", len(gotCorrupt), readErr)
		}
		for _, dir := range []string{dirs.DBDir, dirs.VectorsDir} {
			entries, readDirErr := os.ReadDir(dir)
			if readDirErr != nil {
				t.Fatalf("ReadDir(%s): %v", dir, readDirErr)
			}
			for _, e := range entries {
				if strings.Contains(e.Name(), ".restore.") {
					t.Fatalf("stale staged temp file left in %s: %s", dir, e.Name())
				}
			}
		}

		// Live snowy.sqlite must still contain live-only bucket completely untouched.
		reApp, reCtx, reStore := setupMigratedStore(t, layout.Dirs{
			DataDir:    dirs.DataDir,
			DBDir:      dirs.DBDir,
			CASDir:     dirs.CASDir,
			BucketsDir: dirs.BucketsDir,
			BackupDir:  dirs.BackupDir,
			VectorsDir: filepath.Join(t.TempDir(), "unused-vectors"),
		})
		defer func() { _ = reApp.Close() }()
		if _, err := reStore.GetBucket(reCtx, "live-only"); err != nil {
			t.Fatalf("live-only bucket should remain untouched after failed restore: %v", err)
		}
	})
}
