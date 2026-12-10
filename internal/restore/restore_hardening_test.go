package restore_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

func TestRestoreSchemaVersionDowngradeAndForeignKeyValidation(t *testing.T) {
	t.Parallel()

	t.Run("rejects snapshot with newer PRAGMA user_version without touching live DB", func(t *testing.T) {
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "live-intact",
			StorageType: storage.StorageCAS,
		}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
		if err != nil {
			t.Fatalf("backups.New: %v", err)
		}
		snap, err := mgr.Create(ctx)
		if err != nil {
			t.Fatalf("mgr.Create: %v", err)
		}
		_ = app.Close()

		liveBefore, err := os.ReadFile(dirs.DBPath())
		if err != nil {
			t.Fatalf("read live db: %v", err)
		}

		snapPath := filepath.Join(dirs.BackupDir, snap.Name)
		snapDB, err := sql.Open("sqlite", snapPath)
		if err != nil {
			t.Fatalf("sql.Open snapshot: %v", err)
		}
		if _, err := snapDB.Exec("PRAGMA user_version = 99"); err != nil {
			_ = snapDB.Close()
			t.Fatalf("set future user_version: %v", err)
		}
		_ = snapDB.Close()

		_, err = restore.Run(context.Background(), restore.Options{
			SnapshotFile: snapPath,
			Dirs:         dirs,
		})
		if !errors.Is(err, restore.ErrUnsupportedSchemaVersion) {
			t.Fatalf("restore.Run(user_version=99) err = %v, want ErrUnsupportedSchemaVersion", err)
		}

		liveAfter, err := os.ReadFile(dirs.DBPath())
		if err != nil {
			t.Fatalf("read live db after failure: %v", err)
		}
		if !bytes.Equal(liveBefore, liveAfter) {
			t.Fatal("live snowy.sqlite was modified after user_version downgrade rejection")
		}
	})

	t.Run("rejects snapshot with unknown future migration row", func(t *testing.T) {
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, _ := setupMigratedStore(t, dirs)
		mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
		if err != nil {
			t.Fatalf("backups.New: %v", err)
		}
		snap, err := mgr.Create(ctx)
		if err != nil {
			t.Fatalf("mgr.Create: %v", err)
		}
		_ = app.Close()

		snapPath := filepath.Join(dirs.BackupDir, snap.Name)
		snapDB, err := sql.Open("sqlite", snapPath)
		if err != nil {
			t.Fatalf("sql.Open snapshot: %v", err)
		}
		if _, err := snapDB.Exec("INSERT INTO migrations (migration, batch) VALUES ('9999_future_v2_feature', 2)"); err != nil {
			_ = snapDB.Close()
			t.Fatalf("insert future migration row: %v", err)
		}
		_ = snapDB.Close()

		_, err = restore.Run(context.Background(), restore.Options{
			SnapshotFile: snapPath,
			Dirs:         dirs,
		})
		if !errors.Is(err, restore.ErrUnsupportedSchemaVersion) {
			t.Fatalf("restore.Run(future migration) err = %v, want ErrUnsupportedSchemaVersion", err)
		}
	})

	t.Run("rejects snapshot missing migrations table or carrying incompatible pre-v1 migrations", func(t *testing.T) {
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, _ := setupMigratedStore(t, dirs)
		mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
		if err != nil {
			t.Fatalf("backups.New: %v", err)
		}
		snap, err := mgr.Create(ctx)
		if err != nil {
			t.Fatalf("mgr.Create: %v", err)
		}
		_ = app.Close()

		baseSnapPath := filepath.Join(dirs.BackupDir, snap.Name)
		rawSnap, err := os.ReadFile(baseSnapPath)
		if err != nil {
			t.Fatalf("read snap: %v", err)
		}

		// Case 1: Missing migrations table.
		noMigPath := filepath.Join(t.TempDir(), "no-migrations.sqlite")
		if err := os.WriteFile(noMigPath, rawSnap, 0o600); err != nil {
			t.Fatalf("write no-migrations snap: %v", err)
		}
		noMigDB, err := sql.Open("sqlite", noMigPath)
		if err != nil {
			t.Fatalf("open noMigDB: %v", err)
		}
		if _, err := noMigDB.Exec("DROP TABLE migrations"); err != nil {
			_ = noMigDB.Close()
			t.Fatalf("drop migrations: %v", err)
		}
		_ = noMigDB.Close()

		if _, err := restore.Run(context.Background(), restore.Options{
			SnapshotFile: noMigPath,
			Dirs:         dirs,
		}); !errors.Is(err, restore.ErrUnsupportedSchemaVersion) {
			t.Fatalf("restore.Run(missing migrations) err = %v, want ErrUnsupportedSchemaVersion", err)
		}

		// Case 2: Incompatible pre-v1 migration history with user_version=0.
		preV1Path := filepath.Join(t.TempDir(), "pre-v1.sqlite")
		if err := os.WriteFile(preV1Path, rawSnap, 0o600); err != nil {
			t.Fatalf("write pre-v1 snap: %v", err)
		}
		preV1DB, err := sql.Open("sqlite", preV1Path)
		if err != nil {
			t.Fatalf("open preV1DB: %v", err)
		}
		if _, err := preV1DB.Exec("PRAGMA user_version = 0; DELETE FROM migrations; INSERT INTO migrations (migration, batch) VALUES ('0001_01_01_000000_create_framework_tables', 1)"); err != nil {
			_ = preV1DB.Close()
			t.Fatalf("seed pre-v1 migrations: %v", err)
		}
		_ = preV1DB.Close()

		if _, err := restore.Run(context.Background(), restore.Options{
			SnapshotFile: preV1Path,
			Dirs:         dirs,
		}); !errors.Is(err, restore.ErrUnsupportedSchemaVersion) {
			t.Fatalf("restore.Run(pre-v1 migrations) err = %v, want ErrUnsupportedSchemaVersion", err)
		}

		// Case 3: Baseline already recorded in migrations table but user_version=0 (stale/inconsistent header).
		staleVerPath := filepath.Join(t.TempDir(), "stale-version.sqlite")
		if err := os.WriteFile(staleVerPath, rawSnap, 0o600); err != nil {
			t.Fatalf("write stale-version snap: %v", err)
		}
		staleDB, err := sql.Open("sqlite", staleVerPath)
		if err != nil {
			t.Fatalf("open staleDB: %v", err)
		}
		if _, err := staleDB.Exec("PRAGMA user_version = 0"); err != nil {
			_ = staleDB.Close()
			t.Fatalf("set user_version=0: %v", err)
		}
		_ = staleDB.Close()

		if _, err := restore.Run(context.Background(), restore.Options{
			SnapshotFile: staleVerPath,
			Dirs:         dirs,
		}); !errors.Is(err, restore.ErrUnsupportedSchemaVersion) {
			t.Fatalf("restore.Run(inconsistent user_version=0) err = %v, want ErrUnsupportedSchemaVersion", err)
		}
	})

	t.Run("rejects snapshot failing PRAGMA foreign_key_check without touching live DB", func(t *testing.T) {
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "fk-live",
			StorageType: storage.StorageCAS,
		}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
		if err != nil {
			t.Fatalf("backups.New: %v", err)
		}
		snap, err := mgr.Create(ctx)
		if err != nil {
			t.Fatalf("mgr.Create: %v", err)
		}
		_ = app.Close()

		liveBefore, err := os.ReadFile(dirs.DBPath())
		if err != nil {
			t.Fatalf("read live db: %v", err)
		}

		// Inject a dangling object row pointing at a nonexistent bucket_id=99999 with FK off.
		snapPath := filepath.Join(dirs.BackupDir, snap.Name)
		snapDB, err := sql.Open("sqlite", snapPath)
		if err != nil {
			t.Fatalf("sql.Open snapshot: %v", err)
		}
		if _, err := snapDB.Exec("PRAGMA foreign_keys = OFF"); err != nil {
			_ = snapDB.Close()
			t.Fatalf("disable FKs: %v", err)
		}
		if _, err := snapDB.Exec(`
			INSERT INTO objects (bucket_id, key, version_id, is_latest, size, etag, created_at, updated_at)
			VALUES (99999, 'orphan.bin', 'null', 1, 10, 'etag', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`); err != nil {
			_ = snapDB.Close()
			t.Fatalf("insert dangling object: %v", err)
		}
		_ = snapDB.Close()

		_, err = restore.Run(context.Background(), restore.Options{
			SnapshotFile: snapPath,
			Dirs:         dirs,
		})
		if !errors.Is(err, restore.ErrForeignKeyViolation) {
			t.Fatalf("restore.Run(FK violation) err = %v, want ErrForeignKeyViolation", err)
		}

		liveAfter, err := os.ReadFile(dirs.DBPath())
		if err != nil {
			t.Fatalf("read live db after FK failure: %v", err)
		}
		if !bytes.Equal(liveBefore, liveAfter) {
			t.Fatal("live snowy.sqlite was modified despite foreign_key_check failure")
		}
	})

	t.Run("rejects unsupported on-disk layout version", func(t *testing.T) {
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, _ := setupMigratedStore(t, dirs)
		mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
		if err != nil {
			t.Fatalf("backups.New: %v", err)
		}
		snap, err := mgr.Create(ctx)
		if err != nil {
			t.Fatalf("mgr.Create: %v", err)
		}
		_ = app.Close()

		if err := os.WriteFile(filepath.Join(dirs.CASDir, layout.VersionMarkerFile), []byte("{\"version\":2}\n"), 0o600); err != nil {
			t.Fatalf("write v2 marker: %v", err)
		}

		_, err = restore.Run(context.Background(), restore.Options{
			SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
			Dirs:         dirs,
		})
		if !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
			t.Fatalf("restore.Run(layout v2) err = %v, want ErrUnsupportedLayoutVersion", err)
		}
	})
}

func TestRestoreCorruptFallbackPreservesWALAndSHMSidecars(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	app, ctx, _ := setupMigratedStore(t, dirs)
	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	snap, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("mgr.Create: %v", err)
	}
	_ = app.Close()

	// Replace live snowy.sqlite with corrupt bytes alongside synthetic -wal and -shm sidecars.
	corruptMain := []byte("corrupt-live-db-bytes")
	corruptWAL := []byte("uncheckpointed-wal-sidecar-bytes")
	corruptSHM := []byte("shm-index-sidecar-bytes")
	if err := os.WriteFile(dirs.DBPath(), corruptMain, 0o600); err != nil {
		t.Fatalf("write corrupt main: %v", err)
	}
	if err := os.WriteFile(dirs.DBPath()+"-wal", corruptWAL, 0o600); err != nil {
		t.Fatalf("write corrupt wal: %v", err)
	}
	if err := os.WriteFile(dirs.DBPath()+"-shm", corruptSHM, 0o600); err != nil {
		t.Fatalf("write corrupt shm: %v", err)
	}

	summary, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
		Dirs:         dirs,
	})
	if err != nil {
		t.Fatalf("restore.Run over corrupt live DB + sidecars: %v", err)
	}
	if summary.BackupPath == "" {
		t.Fatal("expected non-empty BackupPath")
	}

	for _, tc := range []struct {
		suffix string
		want   []byte
	}{
		{"", corruptMain},
		{"-wal", corruptWAL},
		{"-shm", corruptSHM},
	} {
		path := summary.BackupPath + tc.suffix
		got, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("read fallback backup %s: %v", path, readErr)
		}
		if !bytes.Equal(got, tc.want) {
			t.Fatalf("fallback backup %s = %q, want %q", path, string(got), string(tc.want))
		}
		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(path)
			if statErr != nil {
				t.Fatalf("stat %s: %v", path, statErr)
			}
			if info.Mode().Perm() != layout.FileMode {
				t.Fatalf("fallback backup %s perm = %#o, want %#o", path, info.Mode().Perm(), layout.FileMode)
			}
		}
	}
}

func TestRestoreReconcilesStagedCopyBeforeSwapLeavingLiveDBUntouchedOnFailure(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	app, ctx, store := setupMigratedStore(t, dirs)
	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "ft-reconcile-fail",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	snap, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("mgr.Create: %v", err)
	}

	// Add a live-only bucket after snapshot so we can prove live DB stays intact if reconciliation fails!
	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "must-remain-live",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket live-only: %v", err)
	}
	if _, err := db.Exec(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatalf("checkpoint live db: %v", err)
	}
	_ = app.Close()

	liveBefore, err := os.ReadFile(dirs.DBPath())
	if err != nil {
		t.Fatalf("read live db: %v", err)
	}

	// Replace the filetree bucket directory with a regular file so filetreescan fails during reconciliation.
	bktPath := filepath.Join(dirs.BucketsDir, "ft-reconcile-fail")
	if err := os.RemoveAll(bktPath); err != nil {
		t.Fatalf("remove ft dir: %v", err)
	}
	if err := os.WriteFile(bktPath, []byte("not-a-directory"), 0o600); err != nil {
		t.Fatalf("write file collision at bucket root: %v", err)
	}

	_, err = restore.Run(context.Background(), restore.Options{
		SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
		Dirs:         dirs,
	})
	if err == nil {
		t.Fatal("expected reconciliation failure when filetree bucket root is a regular file")
	}

	// Verify live DB bytes are 100% untouched and still contain must-remain-live!
	liveAfter, err := os.ReadFile(dirs.DBPath())
	if err != nil {
		t.Fatalf("read live db after failure: %v", err)
	}
	if !bytes.Equal(liveBefore, liveAfter) {
		t.Fatal("live snowy.sqlite was modified even though staged reconciliation failed")
	}

	// Verify zero leftover staged temp files remain in DBDir.
	entries, err := os.ReadDir(dirs.DBDir)
	if err != nil {
		t.Fatalf("ReadDir(DBDir): %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "snowy.sqlite.restore.") {
			t.Fatalf("leftover staged temp file %q after failed reconciliation", e.Name())
		}
	}
}

func TestRestoreClearsStaleFiletreeChecksumsObjectPartsAndQueuedJobsWorkflows(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	app, ctx, store := setupMigratedStore(t, dirs)
	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "ft-checksums",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Complete a 2-part multipart upload to filetree so objects has checksum_* and object_parts rows.
	up, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket:            "ft-checksums",
		Key:               "archive.bin",
		ChecksumAlgorithm: storage.ChecksumCRC32C,
		ChecksumType:      storage.ChecksumTypeComposite,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	p1Data := bytes.Repeat([]byte("a"), 5*1024*1024)
	p2Data := []byte("part-two-payload")
	p1, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "ft-checksums",
		Key:           "archive.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(p1Data)),
		Body:          bytes.NewReader(p1Data),
		Checksum:      storage.ChecksumSpec{Algorithm: storage.ChecksumCRC32C},
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	p2, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "ft-checksums",
		Key:           "archive.bin",
		UploadID:      up.UploadID,
		PartNumber:    2,
		ContentLength: int64(len(p2Data)),
		Body:          bytes.NewReader(p2Data),
		Checksum:      storage.ChecksumSpec{Algorithm: storage.ChecksumCRC32C},
	})
	if err != nil {
		t.Fatalf("UploadPart 2: %v", err)
	}
	if _, err := store.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "ft-checksums",
		Key:      "archive.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: p1.ETag, ChecksumValue: p1.Checksum.Value},
			{PartNumber: 2, ETag: p2.ETag, ChecksumValue: p2.Checksum.Value},
		},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	// Seed stale queued jobs and workflow_runs rows prior to snapshot!
	now := time.Now().UTC()
	if _, err := db.Exec(ctx, `
		INSERT INTO jobs (queue, payload, attempts, available_at, created_at)
		VALUES ('default', '{"job":"stale-1"}', 0, ?, ?), ('default', '{"job":"stale-2"}', 1, ?, ?)
	`, now, now, now, now); err != nil {
		t.Fatalf("seed stale jobs: %v", err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO workflow_runs (id, workflow, input, context, connection, queue, status, unique_key, created_at)
		VALUES ('run-stale-1', 'filetree.scan_bucket', '{}', '{}', 'database', 'default', 'running', 'filetree-scan:1:ft-checksums', ?)
	`, now); err != nil {
		t.Fatalf("seed stale workflow_run: %v", err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO workflow_steps (run_id, kind, name, status, tries, started_at)
		VALUES ('run-stale-1', 'step', 'scan-page-0', 'running', 1, ?)
	`, now); err != nil {
		t.Fatalf("seed stale workflow_step: %v", err)
	}

	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	snap, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("mgr.Create: %v", err)
	}
	_ = app.Close()

	// Modify the filetree file out-of-band on disk after snapshot!
	newContent := []byte("edited-out-of-band-after-snapshot")
	targetFile := filepath.Join(dirs.BucketsDir, "ft-checksums", "archive.bin")
	if err := os.WriteFile(targetFile, newContent, 0o600); err != nil {
		t.Fatalf("overwrite archive.bin out-of-band: %v", err)
	}

	summary, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
		Dirs:         dirs,
	})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.UpdatedFiletreeObjects != 1 {
		t.Fatalf("UpdatedFiletreeObjects = %d, want 1", summary.UpdatedFiletreeObjects)
	}
	if summary.ClearedJobs != 2 || summary.ClearedWorkflowRuns != 1 {
		t.Fatalf("ClearedJobs=%d ClearedWorkflowRuns=%d, want 2 and 1", summary.ClearedJobs, summary.ClearedWorkflowRuns)
	}

	// Open restored DB and verify stale checksum_* & object_parts were cleared, and jobs/workflow_runs are empty!
	checkDB, err := sql.Open("sqlite", dirs.DBPath())
	if err != nil {
		t.Fatalf("open restored db: %v", err)
	}
	defer func() { _ = checkDB.Close() }()

	var (
		objID    int64
		size     int64
		alg      sql.NullString
		ctype    sql.NullString
		cval     sql.NullString
		etag     string
		userVer  int
		partCnt  int
		jobCnt   int
		wfRunCnt int
		wfStpCnt int
	)
	if err := checkDB.QueryRow(`
		SELECT id, size, etag, checksum_algorithm, checksum_type, checksum_value
		FROM objects WHERE key = 'archive.bin'
	`).Scan(&objID, &size, &etag, &alg, &ctype, &cval); err != nil {
		t.Fatalf("query restored object: %v", err)
	}
	if size != int64(len(newContent)) || etag != md5Hex(newContent) {
		t.Fatalf("restored object size=%d etag=%q, want size=%d etag=%q", size, etag, len(newContent), md5Hex(newContent))
	}
	if alg.Valid || ctype.Valid || cval.Valid {
		t.Fatalf("expected stale checksum columns cleared to NULL, got alg=%v type=%v val=%v", alg, ctype, cval)
	}
	if err := checkDB.QueryRow("SELECT COUNT(*) FROM object_parts WHERE object_id = ?", objID).Scan(&partCnt); err != nil {
		t.Fatalf("count object_parts: %v", err)
	}
	if partCnt != 0 {
		t.Fatalf("stale object_parts count = %d, want 0", partCnt)
	}
	if err := checkDB.QueryRow("SELECT COUNT(*) FROM jobs").Scan(&jobCnt); err != nil {
		t.Fatalf("count jobs: %v", err)
	}
	if err := checkDB.QueryRow("SELECT COUNT(*) FROM workflow_runs").Scan(&wfRunCnt); err != nil {
		t.Fatalf("count workflow_runs: %v", err)
	}
	if err := checkDB.QueryRow("SELECT COUNT(*) FROM workflow_steps").Scan(&wfStpCnt); err != nil {
		t.Fatalf("count workflow_steps: %v", err)
	}
	if jobCnt != 0 || wfRunCnt != 0 || wfStpCnt != 0 {
		t.Fatalf("expected stale queue/workflow tables empty, got jobs=%d runs=%d steps=%d", jobCnt, wfRunCnt, wfStpCnt)
	}
	if err := checkDB.QueryRow("PRAGMA user_version").Scan(&userVer); err != nil {
		t.Fatalf("PRAGMA user_version: %v", err)
	}
	if userVer != migrations.SchemaVersion {
		t.Fatalf("restored PRAGMA user_version = %d, want %d", userVer, migrations.SchemaVersion)
	}
}
