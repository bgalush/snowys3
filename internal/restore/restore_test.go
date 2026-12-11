package restore_test

import (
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

	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

func TestRestoreLockEnforcementAndInvalidSnapshotsDoNotTouchLiveDB(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("live-marker", storage.StorageCAS)
	validSnapPath := f.mustSnapshotAndClose()

	// Holding snowy.lock blocks restore.Run when LockHeld=false.
	lock, err := layout.AcquireLock(f.dirs.LockPath())
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	if _, err := restore.Run(context.Background(), restore.Options{SnapshotFile: validSnapPath, Dirs: f.dirs}); !errors.Is(err, layout.ErrLocked) {
		_ = lock.Release()
		t.Fatalf("expected layout.ErrLocked while lock held, got %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release lock: %v", err)
	}

	origLiveBytes := f.mustReadLiveDB()
	validSnapBytes, err := os.ReadFile(validSnapPath)
	if err != nil || len(validSnapBytes) < 4096 {
		t.Fatalf("read validSnap: len=%d err=%v", len(validSnapBytes), err)
	}

	badSnaps := []struct {
		name       string
		build      func(t *testing.T) string
		wantSubstr string
	}{
		{
			name: "non-SQLite garbage",
			build: func(t *testing.T) string {
				p := filepath.Join(t.TempDir(), "garbage.sqlite")
				if err := os.WriteFile(p, []byte("not a sqlite file at all"), 0o600); err != nil {
					t.Fatalf("write garbage: %v", err)
				}
				return p
			},
		},
		{
			name: "foreign SQLite missing SnowyS3 tables",
			build: func(t *testing.T) string {
				p := filepath.Join(t.TempDir(), "foreign.sqlite")
				conn, err := sql.Open("sqlite", p)
				if err != nil {
					t.Fatalf("open foreign: %v", err)
				}
				if _, err := conn.Exec("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)"); err != nil {
					_ = conn.Close()
					t.Fatalf("create unrelated: %v", err)
				}
				_ = conn.Close()
				return p
			},
			wantSubstr: "missing required SnowyS3 tables",
		},
		{
			name: "corrupted page-1 header",
			build: func(t *testing.T) string {
				p := filepath.Join(t.TempDir(), "corrupt.sqlite")
				corrupt := append([]byte(nil), validSnapBytes...)
				for i := 100; i < 256; i++ {
					corrupt[i] ^= 0xff
				}
				if err := os.WriteFile(p, corrupt, 0o600); err != nil {
					t.Fatalf("write corrupt: %v", err)
				}
				return p
			},
		},
		{
			name: "truncated SQLite file",
			build: func(t *testing.T) string {
				p := filepath.Join(t.TempDir(), "truncated.sqlite")
				if err := os.WriteFile(p, validSnapBytes[:len(validSnapBytes)/2], 0o600); err != nil {
					t.Fatalf("write truncated: %v", err)
				}
				return p
			},
		},
	}

	for _, tc := range badSnaps {
		_, err := restore.Run(context.Background(), restore.Options{SnapshotFile: tc.build(t), Dirs: f.dirs})
		if err == nil {
			t.Fatalf("%s: expected restore error, got nil", tc.name)
		}
		if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
			t.Fatalf("%s: err = %v, want substring %q", tc.name, err, tc.wantSubstr)
		}
	}

	f.assertLiveDBUnchanged(origLiveBytes)
	f.assertNoStagedTempFiles("")
}

func TestRestorePreRestoreBackupCapturesWALAndQuotedPath(t *testing.T) {
	t.Parallel()
	// Single quote in DataDir verifies VACUUM INTO SQL path escaping alongside WAL capture.
	f := newRestoreFixture(t, layout.Options{DataDir: filepath.Join(t.TempDir(), "restore'quoted'dir")})
	f.mustCreateBucket("before-snap", storage.StorageCAS)
	snapPath := f.mustSnapshot()

	// Disable WAL autocheckpoint and capture live main + uncheckpointed -wal to simulate unclean crash.
	if _, err := db.Exec(f.ctx, "PRAGMA wal_autocheckpoint = 0"); err != nil {
		t.Fatalf("disable wal_autocheckpoint: %v", err)
	}
	f.mustCreateBucket("post-snap-only", storage.StorageCAS)

	walBytes, err := os.ReadFile(f.dirs.DBPath() + "-wal")
	if err != nil || len(walBytes) == 0 {
		t.Fatalf("expected non-empty live -wal before close, err=%v len=%d", err, len(walBytes))
	}
	mainBytes := f.mustReadLiveDB()
	f.mustClose()

	if err := os.WriteFile(f.dirs.DBPath(), mainBytes, 0o600); err != nil {
		t.Fatalf("restore pre-close main db: %v", err)
	}
	if err := os.WriteFile(f.dirs.DBPath()+"-wal", walBytes, 0o600); err != nil {
		t.Fatalf("write uncheckpointed wal: %v", err)
	}
	_ = os.Remove(f.dirs.DBPath() + "-shm")

	lock, err := layout.AcquireLock(f.dirs.LockPath())
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	defer func() { _ = lock.Release() }()

	summary, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: snapPath,
		Dirs:         f.dirs,
		LockHeld:     true,
	})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if !strings.Contains(filepath.Base(summary.BackupPath), ".pre-restore.") {
		t.Fatalf("unexpected BackupPath %q", summary.BackupPath)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(summary.BackupPath); err != nil || info.Mode().Perm() != layout.FileMode {
			t.Fatalf("BackupPath stat err=%v perm=%#o", err, info.Mode().Perm())
		}
	}

	bakDB, err := sql.Open("sqlite", summary.BackupPath)
	if err != nil {
		t.Fatalf("open bakDB: %v", err)
	}
	defer func() { _ = bakDB.Close() }()
	assertRowCount(t, bakDB, "SELECT COUNT(*) FROM buckets WHERE name = 'post-snap-only'", 1)
}

type fullReconcilePayloads struct {
	casKeep, casDrop, casDeadPart, casPartialP1, casPartialP2, casAlivePart []byte
	ftUnchanged, ftMissing, ftModOld, ftModNew, ftAddedJSON                 []byte
	ftDeadPart, ftAlivePart                                                 []byte
	casPartialUpID, ftDeadUpID                                              string
}

func seedFullReconcileFixture(t *testing.T, f *restoreFixture) fullReconcilePayloads {
	t.Helper()
	p := fullReconcilePayloads{
		casKeep:      []byte("cas-keep-payload"),
		casDrop:      []byte("cas-missing-blob-payload"),
		casDeadPart:  []byte("cas-dead-mp-part-data"),
		casPartialP1: []byte("cas-partial-mp-part1"),
		casPartialP2: []byte("cas-partial-mp-part2-drop"),
		casAlivePart: []byte("cas-alive-mp-part1"),
		ftUnchanged:  []byte("filetree-unchanged"),
		ftMissing:    []byte("filetree-missing"),
		ftModOld:     []byte("filetree-mod-old"),
		ftModNew:     []byte("filetree-modified-new-contents!"),
		ftAddedJSON:  []byte(`{"restored":true}`),
		ftDeadPart:   []byte("ft-dead-part"),
		ftAlivePart:  []byte("ft-alive-part"),
	}

	// 1. Memory bucket with stale persisted rows + dirty counters.
	memBkt := f.mustCreateBucket("mem-bkt", storage.StorageMemory)
	now := time.Now().UTC()
	if err := db.Table("objects").Insert(f.ctx, db.Values{
		"bucket_id": memBkt.ID, "key": "stale-mem-obj", "version_id": "null", "is_latest": true,
		"size": 123, "etag": "deadbeef", "content_type": "text/plain", "user_metadata": "{}",
		"created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatalf("insert stale mem object: %v", err)
	}
	if err := db.Table("multipart_uploads").Insert(f.ctx, db.Values{
		"upload_id": "stale-mem-up", "bucket_id": memBkt.ID, "key": "stale-mem-mp",
		"content_type": "application/octet-stream", "user_metadata": "{}", "staged_bytes": 456,
		"expires_at": now.Add(24 * time.Hour), "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatalf("insert stale mem upload: %v", err)
	}
	if _, err := db.Exec(f.ctx, "UPDATE buckets SET logical_bytes = 579, object_count = 1, dirty_scan = 1 WHERE id = ?", memBkt.ID); err != nil {
		t.Fatalf("dirty mem bucket: %v", err)
	}

	// 2. CAS bucket objects & multiparts.
	f.mustCreateBucket("cas-bkt", storage.StorageCAS)
	f.mustPut("cas-bkt", "keep.txt", p.casKeep)
	f.mustPut("cas-bkt", "drop.txt", p.casDrop)
	f.mustStartMultipart("cas-bkt", "dead-mp.bin", p.casDeadPart)
	p.casPartialUpID = f.mustStartMultipart("cas-bkt", "partial-mp.bin", p.casPartialP1, p.casPartialP2)
	f.mustStartMultipart("cas-bkt", "alive-mp.bin", p.casAlivePart)

	// 3. Filetree bucket with corrupted/dirty flags + multiparts, plus disappearing ft-gone bucket.
	ftBkt := f.mustCreateBucket("ft-bkt", storage.StorageFiletree)
	f.mustPut("ft-bkt", "unchanged.txt", p.ftUnchanged)
	f.mustPut("ft-bkt", "missing.txt", p.ftMissing)
	f.mustPut("ft-bkt", "modified.txt", p.ftModOld)
	if _, err := db.Exec(f.ctx, "UPDATE objects SET corrupted_at = ? WHERE bucket_id = ? AND key = 'modified.txt'", now, ftBkt.ID); err != nil {
		t.Fatalf("flag modified.txt corrupted: %v", err)
	}
	if _, err := db.Exec(f.ctx, "UPDATE buckets SET dirty_scan = 1 WHERE id = ?", ftBkt.ID); err != nil {
		t.Fatalf("flag ft-bkt dirty_scan: %v", err)
	}
	p.ftDeadUpID = f.mustStartMultipart("ft-bkt", "ft-dead.bin", p.ftDeadPart)
	f.mustStartMultipart("ft-bkt", "ft-alive.bin", p.ftAlivePart)

	f.mustCreateBucket("ft-gone", storage.StorageFiletree)
	f.mustPut("ft-gone", "orphan.txt", []byte("gone"))
	return p
}

func applyPostSnapshotDrift(t *testing.T, dirs layout.Dirs, p fullReconcilePayloads) {
	t.Helper()
	for _, payload := range [][]byte{p.casDrop, p.casDeadPart, p.casPartialP2} {
		sum := sha256Hex(payload)
		if err := layout.RemoveReadOnly(filepath.Join(dirs.CASBlobsDir(), sum[:2], sum)); err != nil {
			t.Fatalf("remove CAS blob %s: %v", sum, err)
		}
	}

	ftDir := filepath.Join(dirs.BucketsDir, "ft-bkt")
	if err := os.Remove(filepath.Join(ftDir, "missing.txt")); err != nil {
		t.Fatalf("remove ft missing.txt: %v", err)
	}
	modPath := filepath.Join(ftDir, "modified.txt")
	if err := os.WriteFile(modPath, p.ftModNew, 0o600); err != nil {
		t.Fatalf("modify modified.txt: %v", err)
	}
	futureTime := time.Now().UTC().Add(5 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(modPath, futureTime, futureTime); err != nil {
		t.Fatalf("chtimes modified.txt: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ftDir, "nested"), 0o700); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ftDir, "nested", "added.json"), p.ftAddedJSON, 0o600); err != nil {
		t.Fatalf("write added.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ftDir, ".snowy-reserved"), []byte("skip"), 0o600); err != nil {
		t.Fatalf("write .snowy-reserved: %v", err)
	}
	outsideTarget := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideTarget, []byte("outside"), 0o600); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	if err := os.Symlink(outsideTarget, filepath.Join(ftDir, "symlink.txt")); err != nil && runtime.GOOS != "windows" {
		t.Fatalf("create symlink: %v", err)
	}
	if err := os.Remove(filepath.Join(ftDir, ".snowy-staging", "mp-"+p.ftDeadUpID, "1.part")); err != nil {
		t.Fatalf("remove ft dead part: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(dirs.BucketsDir, "ft-gone")); err != nil {
		t.Fatalf("remove ft-gone dir: %v", err)
	}
}

func assertReconciledMemory(t *testing.T, ctx context.Context, store *storage.Store) {
	t.Helper()
	gotMem, err := store.GetBucket(ctx, "mem-bkt")
	if err != nil || gotMem.LogicalBytes != 0 || gotMem.ObjectCount != 0 || gotMem.DirtyScan {
		t.Fatalf("mem-bkt = %+v (err=%v), want zeroed non-dirty counters", gotMem, err)
	}
}

func assertReconciledCAS(t *testing.T, ctx context.Context, store *storage.Store, p fullReconcilePayloads) {
	t.Helper()
	gotCAS, err := store.GetBucket(ctx, "cas-bkt")
	wantBytes := int64(len(p.casKeep) + len(p.casPartialP1) + len(p.casAlivePart))
	if err != nil || gotCAS.LogicalBytes != wantBytes || gotCAS.ObjectCount != 1 {
		t.Fatalf("cas-bkt = (bytes=%d count=%d err=%v), want (%d, 1)", gotCAS.LogicalBytes, gotCAS.ObjectCount, err, wantBytes)
	}
	if _, err := store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "cas-bkt", Key: "keep.txt"}); err != nil {
		t.Fatalf("HeadObject cas keep.txt: %v", err)
	}
	if _, err := store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "cas-bkt", Key: "drop.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("HeadObject cas drop.txt err = %v, want ErrNoSuchKey", err)
	}
	parts, err := store.ListParts(ctx, storage.ListPartsInput{Bucket: "cas-bkt", Key: "partial-mp.bin", UploadID: p.casPartialUpID})
	if err != nil || len(parts.Parts) != 1 || parts.Parts[0].PartNumber != 1 {
		t.Fatalf("cas partial upload parts = %+v, err = %v", parts, err)
	}
}

func assertReconciledFiletree(t *testing.T, ctx context.Context, store *storage.Store, p fullReconcilePayloads) {
	t.Helper()
	gotFT, err := store.GetBucket(ctx, "ft-bkt")
	wantBytes := int64(len(p.ftUnchanged) + len(p.ftModNew) + len(p.ftAddedJSON) + len(p.ftAlivePart))
	if err != nil || gotFT.LogicalBytes != wantBytes || gotFT.ObjectCount != 3 || gotFT.DirtyScan {
		t.Fatalf("ft-bkt = (bytes=%d count=%d dirty=%v err=%v), want (%d, 3, false)", gotFT.LogicalBytes, gotFT.ObjectCount, gotFT.DirtyScan, err, wantBytes)
	}

	modObj, err := store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ft-bkt", Key: "modified.txt"})
	if err != nil || modObj.Size != int64(len(p.ftModNew)) || modObj.ETag != md5Hex(p.ftModNew) || modObj.SHA256 == nil || *modObj.SHA256 != sha256Hex(p.ftModNew) || modObj.CorruptedAt != nil {
		t.Fatalf("modified.txt mismatch: %+v (err=%v)", modObj, err)
	}
	addedObj, err := store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ft-bkt", Key: "nested/added.json"})
	if err != nil || addedObj.Size != int64(len(p.ftAddedJSON)) || addedObj.ETag != md5Hex(p.ftAddedJSON) || addedObj.SHA256 == nil || *addedObj.SHA256 != sha256Hex(p.ftAddedJSON) || !strings.HasPrefix(addedObj.ContentType, "application/json") {
		t.Fatalf("nested/added.json mismatch: %+v (err=%v)", addedObj, err)
	}
	for _, absent := range []string{"missing.txt", "symlink.txt", ".snowy-reserved"} {
		if _, err := store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ft-bkt", Key: absent}); err == nil {
			t.Errorf("expected key %q to be absent after restore", absent)
		}
	}
	gotGone, err := store.GetBucket(ctx, "ft-gone")
	if err != nil || gotGone.LogicalBytes != 0 || gotGone.ObjectCount != 0 {
		t.Fatalf("ft-gone = (%d, %d, err=%v), want (0, 0)", gotGone.LogicalBytes, gotGone.ObjectCount, err)
	}
}

func TestRestoreFullReconciliationAcrossMemoryCASAndFiletree(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	payloads := seedFullReconcileFixture(t, f)
	snapPath := f.mustSnapshotAndClose()
	applyPostSnapshotDrift(t, f.dirs, payloads)

	summary, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.PrunedBlobs != 3 || summary.PrunedObjects != 4 || summary.PrunedUploads != 3 ||
		summary.IndexedFiletreeObjects != 1 || summary.UpdatedFiletreeObjects != 1 ||
		summary.ResetMemoryBuckets != 1 || summary.ReconciledBuckets != 4 {
		t.Fatalf("unexpected summary counts: %+v", summary)
	}
	if !strings.Contains(summary.String(), "Restore completed successfully.") {
		t.Errorf("unexpected summary.String(): %s", summary.String())
	}

	app2, ctx2, store2 := setupMigratedStore(t, f.dirs)
	defer func() { _ = app2.Close() }()
	assertReconciledMemory(t, ctx2, store2)
	assertReconciledCAS(t, ctx2, store2, payloads)
	assertReconciledFiletree(t, ctx2, store2, payloads)
}

func TestRestoreRejectsTamperedTraversalMetadata(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("safe-ft", storage.StorageFiletree)
	upID := f.mustStartMultipart("safe-ft", "part.bin")
	baseSnap := f.mustSnapshotAndClose()

	cases := []struct {
		name       string
		sql        string
		args       []any
		wantSubstr string
	}{
		{"traversal bucket name", "UPDATE buckets SET name = '../escape' WHERE name = 'safe-ft'", nil, "invalid filetree bucket name"},
		{"traversal upload_id", "UPDATE multipart_uploads SET upload_id = '../../escape' WHERE upload_id = ?", []any{upID}, "invalid multipart upload_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := cloneAndTamperSnapshot(t, baseSnap, "tampered.sqlite", tc.sql, tc.args...)
			if _, err := restore.Run(context.Background(), restore.Options{SnapshotFile: tampered, Dirs: f.dirs}); err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("restore.Run err = %v, want substring %q", err, tc.wantSubstr)
			}
		})
	}
}

func TestRestorePrunesSymlinkedCASBlob(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	f := newRestoreFixture(t)
	f.mustCreateBucket("cas-sym", storage.StorageCAS)
	payload := []byte("symlink-escaped-blob-payload")
	f.mustPut("cas-sym", "sym.bin", payload)
	snapPath := f.mustSnapshotAndClose()

	outsideFile := filepath.Join(t.TempDir(), "outside-secret.txt")
	if err := os.WriteFile(outsideFile, payload, 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	sha := sha256Hex(payload)
	blobPath := filepath.Join(f.dirs.CASBlobsDir(), sha[:2], sha)
	if err := layout.RemoveReadOnly(blobPath); err != nil {
		t.Fatalf("remove blob: %v", err)
	}
	if err := os.Symlink(outsideFile, blobPath); err != nil {
		t.Fatalf("symlink blob: %v", err)
	}

	summary, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.PrunedBlobs != 1 || summary.PrunedObjects != 1 {
		t.Fatalf("expected symlink CAS blob and object pruned, got %+v", summary)
	}
}

func TestRestoreIgnoresPlantedRestoreTmpSymlink(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	f := newRestoreFixture(t)
	f.mustCreateBucket("symlink-guard-bkt", storage.StorageCAS)
	snapPath := f.mustSnapshotAndClose()

	sentinelPath := filepath.Join(t.TempDir(), "sentinel.txt")
	const sentinelContent = "do-not-truncate-sentinel"
	if err := os.WriteFile(sentinelPath, []byte(sentinelContent), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	if err := os.Symlink(sentinelPath, filepath.Join(f.dirs.DBDir, "snowy.sqlite.restore.tmp")); err != nil {
		t.Fatalf("symlink restore.tmp: %v", err)
	}
	// Corrupt live DB to also exercise raw-copy fallback with O_EXCL.
	if err := os.WriteFile(f.dirs.DBPath(), []byte("corrupted-live-db"), layout.FileMode); err != nil {
		t.Fatalf("corrupt live db: %v", err)
	}

	summary, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
	if err != nil || summary.BackupPath == "" {
		t.Fatalf("restore.Run = (%+v, %v), want backup path", summary, err)
	}
	gotSentinel, err := os.ReadFile(sentinelPath)
	if err != nil || string(gotSentinel) != sentinelContent {
		t.Fatalf("sentinel modified through symlink: %q (err=%v)", string(gotSentinel), err)
	}
	f.assertNoStagedTempFiles("snowy.sqlite.restore.tmp")
}

func TestRestoreReconcilesVersionedCASQuotasAndPromotesLatest(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	f.mustCreateBucket("ver-cas", storage.StorageCAS)
	if err := f.store.SetBucketVersioning(f.ctx, "ver-cas", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	v1 := f.mustPut("ver-cas", "doc.txt", []byte("hello"))
	v2 := f.mustPut("ver-cas", "doc.txt", []byte("world!!"))
	f.mustPut("ver-cas", "gone.txt", []byte("temp"))
	if _, err := f.store.DeleteObject(f.ctx, storage.DeleteObjectInput{Bucket: "ver-cas", Key: "gone.txt"}); err != nil {
		t.Fatalf("DeleteObject gone.txt: %v", err)
	}

	snapPath := f.mustSnapshot()
	v2StorageKey, err := db.SelectOne[string](f.ctx, `
		SELECT b.storage_key FROM blobs b
		JOIN object_segments os ON os.blob_id = b.id
		JOIN objects o ON o.id = os.object_id
		WHERE o.version_id = ?
	`, v2.VersionID)
	if err != nil {
		t.Fatalf("lookup v2 blob storage_key: %v", err)
	}
	f.mustClose()

	if err := os.Remove(filepath.Join(f.dirs.CASBlobsDir(), v2StorageKey)); err != nil {
		t.Fatalf("remove v2 CAS blob: %v", err)
	}

	summary, err := restore.Run(context.Background(), restore.Options{SnapshotFile: snapPath, Dirs: f.dirs})
	if err != nil || summary.PrunedObjects != 1 {
		t.Fatalf("restore.Run = (%+v, %v), want PrunedObjects=1", summary, err)
	}

	app2, ctx2, store2 := setupMigratedStore(t, f.dirs)
	defer func() { _ = app2.Close() }()

	gotDoc, err := store2.GetObject(ctx2, storage.GetObjectInput{Bucket: "ver-cas", Key: "doc.txt"})
	if err != nil {
		t.Fatalf("GetObject doc.txt: %v", err)
	}
	_ = gotDoc.Body.Close()
	if gotDoc.Object.VersionID != v1.VersionID || !gotDoc.Object.IsLatest {
		t.Fatalf("promoted doc.txt = (%q, %v), want (%q, true)", gotDoc.Object.VersionID, gotDoc.Object.IsLatest, v1.VersionID)
	}
	bkt, err := store2.GetBucket(ctx2, "ver-cas")
	if err != nil || bkt.LogicalBytes != 9 || bkt.ObjectCount != 3 {
		t.Fatalf("reconciled ver-cas counters = (%d, %d, err=%v), want (9, 3)", bkt.LogicalBytes, bkt.ObjectCount, err)
	}
}
