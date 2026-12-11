package restore_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

func TestRestoreRejectsInvalidSchemaAndFKSnapshots(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("live-intact", storage.StorageCAS)
	baseSnap := f.mustSnapshotAndClose()
	liveBefore := f.mustReadLiveDB()

	cases := []struct {
		name    string
		sql     string
		wantErr error
	}{
		{"newer PRAGMA user_version", "PRAGMA user_version = 99", restore.ErrUnsupportedSchemaVersion},
		{"unknown future migration row", "INSERT INTO migrations (migration, batch) VALUES ('9999_future_v2_feature', 2)", restore.ErrUnsupportedSchemaVersion},
		{"missing migrations table", "DROP TABLE migrations", restore.ErrUnsupportedSchemaVersion},
		{"pre-v1 migration history with user_version=0", "PRAGMA user_version = 0; DELETE FROM migrations; INSERT INTO migrations (migration, batch) VALUES ('0001_01_01_000000_create_framework_tables', 1)", restore.ErrUnsupportedSchemaVersion},
		{"baseline recorded with stale user_version=0", "PRAGMA user_version = 0", restore.ErrUnsupportedSchemaVersion},
		{"PRAGMA foreign_key_check violation", "PRAGMA foreign_keys = OFF; INSERT INTO objects (bucket_id, key, version_id, is_latest, size, etag, created_at, updated_at) VALUES (99999, 'orphan.bin', 'null', 1, 10, 'etag', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)", restore.ErrForeignKeyViolation},
	}

	for _, tc := range cases {
		tampered := cloneAndTamperSnapshot(t, baseSnap, "tampered.sqlite", tc.sql)
		if _, err := restore.Run(context.Background(), restore.Options{SnapshotFile: tampered, Dirs: f.dirs}); !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: restore.Run err = %v, want %v", tc.name, err, tc.wantErr)
		}
		f.assertLiveDBUnchanged(liveBefore)
	}
}

func TestRestoreRejectsUnsupportedLayoutVersion(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	snapPath := f.mustSnapshotAndClose()

	if err := os.WriteFile(filepath.Join(f.dirs.CASDir, layout.VersionMarkerFile), []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write v2 marker: %v", err)
	}
	if _, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs}); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("restore.Run(layout v2) err = %v, want ErrUnsupportedLayoutVersion", err)
	}
}

func TestRestoreCorruptFallbackPreservesWALAndSHMSidecars(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	snapPath := f.mustSnapshotAndClose()

	corruptFiles := []struct {
		suffix string
		data   []byte
	}{
		{"", []byte("corrupt-live-db-bytes")},
		{"-wal", []byte("uncheckpointed-wal-sidecar-bytes")},
		{"-shm", []byte("shm-index-sidecar-bytes")},
	}
	for _, cf := range corruptFiles {
		if err := os.WriteFile(f.dirs.DBPath()+cf.suffix, cf.data, 0o600); err != nil {
			t.Fatalf("write corrupt%s: %v", cf.suffix, err)
		}
	}

	summary, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
	if err != nil || summary.BackupPath == "" {
		t.Fatalf("restore.Run = (%+v, %v)", summary, err)
	}
	for _, cf := range corruptFiles {
		path := summary.BackupPath + cf.suffix
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, cf.data) {
			t.Fatalf("fallback backup %s mismatch (err=%v): got %q", path, err, got)
		}
		if runtime.GOOS != "windows" {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != layout.FileMode {
				t.Fatalf("fallback backup %s perm = %#o (err=%v), want %#o", path, info.Mode().Perm(), err, layout.FileMode)
			}
		}
	}
}

func TestRestoreReconcilesStagedCopyBeforeSwapLeavingLiveDBUntouchedOnFailure(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("ft-reconcile-fail", storage.StorageFiletree)
	snapPath := f.mustSnapshot()

	f.mustCreateBucket("must-remain-live", storage.StorageCAS)
	if _, err := db.Exec(f.ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatalf("checkpoint live db: %v", err)
	}
	f.mustClose()
	liveBefore := f.mustReadLiveDB()

	// Replace filetree bucket dir with a regular file so filetreescan fails during reconciliation.
	bktPath := filepath.Join(f.dirs.BucketsDir, "ft-reconcile-fail")
	if err := os.RemoveAll(bktPath); err != nil {
		t.Fatalf("remove ft dir: %v", err)
	}
	if err := os.WriteFile(bktPath, []byte("not-a-directory"), 0o600); err != nil {
		t.Fatalf("write file collision: %v", err)
	}

	if _, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs}); err == nil {
		t.Fatal("expected reconciliation failure when filetree bucket root is a regular file")
	}
	f.assertLiveDBUnchanged(liveBefore)
	f.assertNoStagedTempFiles("")
}

func TestRestoreClearsStaleFiletreeChecksumsObjectPartsAndQueuedJobsWorkflows(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("ft-checksums", storage.StorageFiletree)

	// 1-part small multipart upload populates checksum_* and object_parts without a 5 MiB allocation.
	up, err := f.store.CreateMultipartUpload(f.ctx, storage.CreateMultipartUploadInput{
		Bucket:            "ft-checksums",
		Key:               "archive.bin",
		ChecksumAlgorithm: storage.ChecksumCRC32C,
		ChecksumType:      storage.ChecksumTypeComposite,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	p1Data := []byte("small-part-1-dat")
	p1, err := f.store.UploadPart(f.ctx, storage.UploadPartInput{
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
	if _, err := f.store.CompleteMultipartUpload(f.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "ft-checksums",
		Key:      "archive.bin",
		UploadID: up.UploadID,
		Parts:    []storage.CompletePart{{PartNumber: 1, ETag: p1.ETag, ChecksumValue: p1.Checksum.Value}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	// Verify pre-restore snapshot actually populated checksum_* and object_parts!
	preParts, err := db.SelectOne[int](f.ctx, "SELECT COUNT(*) FROM object_parts")
	if err != nil || preParts != 1 {
		t.Fatalf("pre-restore object_parts count = %d (err=%v), want 1", preParts, err)
	}
	preAlg, err := db.SelectOne[string](f.ctx, "SELECT COALESCE(checksum_algorithm, '') FROM objects WHERE key = 'archive.bin'")
	if err != nil || preAlg == "" {
		t.Fatalf("pre-restore checksum_algorithm = %q (err=%v), want populated", preAlg, err)
	}

	now := time.Now().UTC()
	if _, err := db.Exec(f.ctx, `INSERT INTO jobs (queue, payload, attempts, available_at, created_at) VALUES ('default', '{"job":"stale-1"}', 0, ?, ?), ('default', '{"job":"stale-2"}', 1, ?, ?)`, now, now, now, now); err != nil {
		t.Fatalf("seed stale jobs: %v", err)
	}
	if _, err := db.Exec(f.ctx, `INSERT INTO workflow_runs (id, workflow, input, context, connection, queue, status, unique_key, created_at) VALUES ('run-stale-1', 'filetree.scan_bucket', '{}', '{}', 'database', 'default', 'running', 'filetree-scan:1:ft-checksums', ?)`, now); err != nil {
		t.Fatalf("seed stale workflow_run: %v", err)
	}
	if _, err := db.Exec(f.ctx, `INSERT INTO workflow_steps (run_id, kind, name, status, tries, started_at) VALUES ('run-stale-1', 'step', 'scan-page-0', 'running', 1, ?)`, now); err != nil {
		t.Fatalf("seed stale workflow_step: %v", err)
	}
	snapPath := f.mustSnapshotAndClose()

	// Modify filetree file out-of-band after snapshot.
	newContent := []byte("edited-out-of-band-after-snapshot")
	if err := os.WriteFile(filepath.Join(f.dirs.BucketsDir, "ft-checksums", "archive.bin"), newContent, 0o600); err != nil {
		t.Fatalf("overwrite archive.bin: %v", err)
	}

	summary, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.UpdatedFiletreeObjects != 1 || summary.ClearedJobs != 2 || summary.ClearedWorkflowRuns != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	checkDB, err := sql.Open("sqlite", f.dirs.DBPath())
	if err != nil {
		t.Fatalf("open restored db: %v", err)
	}
	defer func() { _ = checkDB.Close() }()

	var objID, size int64
	var etag string
	var alg, ctype, cval sql.NullString
	if err := checkDB.QueryRow(`SELECT id, size, etag, checksum_algorithm, checksum_type, checksum_value FROM objects WHERE key = 'archive.bin'`).Scan(&objID, &size, &etag, &alg, &ctype, &cval); err != nil {
		t.Fatalf("query restored object: %v", err)
	}
	if size != int64(len(newContent)) || etag != md5Hex(newContent) || alg.Valid || ctype.Valid || cval.Valid {
		t.Fatalf("restored object mismatch: size=%d etag=%q alg=%v type=%v val=%v", size, etag, alg, ctype, cval)
	}
	assertRowCount(t, checkDB, "SELECT COUNT(*) FROM object_parts WHERE object_id = ?", 0, objID)
	assertRowCount(t, checkDB, "SELECT COUNT(*) FROM jobs", 0)
	assertRowCount(t, checkDB, "SELECT COUNT(*) FROM workflow_runs", 0)
	assertRowCount(t, checkDB, "SELECT COUNT(*) FROM workflow_steps", 0)
	assertRowCount(t, checkDB, "PRAGMA user_version", migrations.SchemaVersion)
}
