package restore_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/backups"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/services"
)

func setupMigratedStore(t *testing.T, dirs layout.Dirs) (*laravel.App, context.Context, *storage.Store) {
	t.Helper()
	app, err := bootstrap.New(bootstrap.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       dirs.DataDir,
			DBDir:         dirs.DBDir,
			CASDir:        dirs.CASDir,
			BucketsDir:    dirs.BucketsDir,
			BackupDir:     dirs.BackupDir,
			VectorsDir:    dirs.VectorsDir,
			SQLiteSyncOff: true,
			TemplateDB:    testutil.MustTemplateDBBytes(t),
		},
	})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	ctx := app.Context(context.Background())
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		_ = app.Close()
		t.Fatal("expected services.Store from bootstrapped app")
	}
	return app, ctx, svc.Store
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func md5Hex(b []byte) string {
	sum := md5.Sum(b)
	return hex.EncodeToString(sum[:])
}

func TestRestoreLockEnforcementAndInvalidSnapshotsDoNotTouchLiveDB(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	conn, ctx, store := setupMigratedStore(t, dirs)
	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "live-marker",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Create a valid snapshot for the lock check test.
	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	validSnap, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("mgr.Create: %v", err)
	}
	validSnapPath := filepath.Join(dirs.BackupDir, validSnap.Name)

	if err := conn.Close(); err != nil {
		t.Fatalf("close live db: %v", err)
	}

	// 1. Holding snowy.lock blocks restore.Run when LockHeld=false.
	lock, err := layout.AcquireLock(dirs.LockPath())
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	_, err = restore.Run(context.Background(), restore.Options{
		SnapshotFile: validSnapPath,
		Dirs:         dirs,
	})
	if !errors.Is(err, layout.ErrLocked) {
		_ = lock.Release()
		t.Fatalf("expected layout.ErrLocked while lock held, got %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release lock: %v", err)
	}

	// Capture live DB bytes before invalid snapshot attempts.
	origLiveBytes, err := os.ReadFile(dirs.DBPath())
	if err != nil {
		t.Fatalf("read live db: %v", err)
	}

	// 2. Non-SQLite garbage file fails without touching live DB or leaving .restore.tmp.
	garbageSnap := filepath.Join(t.TempDir(), "garbage.sqlite")
	if err := os.WriteFile(garbageSnap, []byte("not a sqlite file at all"), 0o600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	if _, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: garbageSnap,
		Dirs:         dirs,
	}); err == nil {
		t.Fatal("expected error restoring non-SQLite snapshot")
	}

	// 3. Valid SQLite DB missing SnowyS3 tables fails without touching live DB.
	foreignSnap := filepath.Join(t.TempDir(), "foreign.sqlite")
	foreignDB, err := sql.Open("sqlite", foreignSnap)
	if err != nil {
		t.Fatalf("open foreign db: %v", err)
	}
	if _, err := foreignDB.Exec("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)"); err != nil {
		_ = foreignDB.Close()
		t.Fatalf("create unrelated table: %v", err)
	}
	_ = foreignDB.Close()
	if _, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: foreignSnap,
		Dirs:         dirs,
	}); err == nil || !strings.Contains(err.Error(), "missing required SnowyS3 tables") {
		t.Fatalf("expected missing required tables error, got %v", err)
	}

	// 4. Corrupted SQLite snapshot (mutated page-1 B-tree header & cell pointers) fails PRAGMA integrity_check.
	corruptSnap := filepath.Join(t.TempDir(), "corrupt.sqlite")
	snapBytes, err := os.ReadFile(validSnapPath)
	if err != nil {
		t.Fatalf("read validSnap: %v", err)
	}
	if len(snapBytes) < 4096 {
		t.Fatalf("unexpected tiny snapshot size %d", len(snapBytes))
	}
	for i := 100; i < 256; i++ {
		snapBytes[i] ^= 0xff
	}
	if err := os.WriteFile(corruptSnap, snapBytes, 0o600); err != nil {
		t.Fatalf("write corrupt snap: %v", err)
	}
	if _, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: corruptSnap,
		Dirs:         dirs,
	}); err == nil {
		t.Fatal("expected integrity check failure for corrupted snapshot")
	}

	// 5. Truncated SQLite snapshot also fails validation without touching live DB.
	truncSnap := filepath.Join(t.TempDir(), "truncated.sqlite")
	origSnap, err := os.ReadFile(validSnapPath)
	if err != nil {
		t.Fatalf("read validSnap for truncation: %v", err)
	}
	if err := os.WriteFile(truncSnap, origSnap[:len(origSnap)/2], 0o600); err != nil {
		t.Fatalf("write truncated snap: %v", err)
	}
	if _, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: truncSnap,
		Dirs:         dirs,
	}); err == nil {
		t.Fatal("expected integrity check failure for truncated snapshot")
	}

	// Verify live DB bytes are completely untouched and no .restore.tmp remains.
	afterLiveBytes, err := os.ReadFile(dirs.DBPath())
	if err != nil {
		t.Fatalf("read live db after failed restores: %v", err)
	}
	if !bytes.Equal(origLiveBytes, afterLiveBytes) {
		t.Fatal("live snowy.sqlite was modified despite invalid snapshot failures")
	}
	if _, err := os.Stat(dirs.DBPath() + ".restore.tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .restore.tmp cleanup after failed restore, stat err = %v", err)
	}
}

func TestRestorePreRestoreBackupCapturesWALAndHandlesCorruptLiveDB(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	conn, ctx, store := setupMigratedStore(t, dirs)
	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "before-snap",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket before-snap: %v", err)
	}

	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	snap, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("mgr.Create: %v", err)
	}
	snapPath := filepath.Join(dirs.BackupDir, snap.Name)

	// Add a post-snapshot bucket in live DB with WAL autocheckpoint disabled, then copy live
	// snowy.sqlite + snowy.sqlite-wal while open to simulate a crash with uncheckpointed WAL frames!
	if _, err := db.Exec(ctx, "PRAGMA wal_autocheckpoint = 0"); err != nil {
		t.Fatalf("disable wal_autocheckpoint: %v", err)
	}
	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "post-snap-only",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket post-snap-only: %v", err)
	}
	walBytes, err := os.ReadFile(dirs.DBPath() + "-wal")
	if err != nil || len(walBytes) == 0 {
		t.Fatalf("expected non-empty live -wal before close, err=%v len=%d", err, len(walBytes))
	}
	mainBytes, err := os.ReadFile(dirs.DBPath())
	if err != nil {
		t.Fatalf("read live main db before close: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close conn: %v", err)
	}

	// Overwrite with the pre-close main + uncheckpointed -wal pair (no -shm) to simulate an unclean crash.
	if err := os.WriteFile(dirs.DBPath(), mainBytes, 0o600); err != nil {
		t.Fatalf("restore pre-close main db: %v", err)
	}
	if err := os.WriteFile(dirs.DBPath()+"-wal", walBytes, 0o600); err != nil {
		t.Fatalf("write uncheckpointed wal: %v", err)
	}
	_ = os.Remove(dirs.DBPath() + "-shm")

	// Restore with caller-held lock (LockHeld: true).
	lock, err := layout.AcquireLock(dirs.LockPath())
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	defer func() { _ = lock.Release() }()

	summary, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: snapPath,
		Dirs:         dirs,
		LockHeld:     true,
	})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.BackupPath == "" {
		t.Fatal("expected non-empty pre-restore BackupPath")
	}
	if !strings.Contains(filepath.Base(summary.BackupPath), ".pre-restore.") {
		t.Fatalf("unexpected BackupPath %q", summary.BackupPath)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(summary.BackupPath)
		if err != nil {
			t.Fatalf("stat BackupPath: %v", err)
		}
		if perm := info.Mode().Perm(); perm != layout.FileMode {
			t.Fatalf("pre-restore backup perm = %#o, want %#o", perm, layout.FileMode)
		}
	}

	// Verify the pre-restore backup contains post-snap-only while restored DB only has before-snap.
	bakDB, err := sql.Open("sqlite", summary.BackupPath)
	if err != nil {
		t.Fatalf("open bakDB: %v", err)
	}
	defer func() { _ = bakDB.Close() }()
	var postSnapCount int
	if err := bakDB.QueryRow("SELECT COUNT(*) FROM buckets WHERE name = 'post-snap-only'").Scan(&postSnapCount); err != nil {
		t.Fatalf("query bakDB: %v", err)
	}
	if postSnapCount != 1 {
		t.Fatalf("pre-restore backup post-snap-only count = %d, want 1", postSnapCount)
	}

	// Corrupt live DB completely and ensure restore STILL succeeds via raw-copy fallback!
	if err := os.WriteFile(dirs.DBPath(), []byte("totally-corrupted-live-sqlite"), 0o600); err != nil {
		t.Fatalf("corrupt live db: %v", err)
	}
	summary2, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: snapPath,
		Dirs:         dirs,
		LockHeld:     true,
	})
	if err != nil {
		t.Fatalf("restore.Run over corrupted live DB failed: %v", err)
	}
	if summary2.BackupPath == "" || summary2.BackupPath == summary.BackupPath {
		t.Fatalf("expected distinct BackupPath on second restore, got %q", summary2.BackupPath)
	}
	rawBak, err := os.ReadFile(summary2.BackupPath)
	if err != nil {
		t.Fatalf("read raw fallback backup: %v", err)
	}
	if string(rawBak) != "totally-corrupted-live-sqlite" {
		t.Fatalf("fallback pre-restore backup content mismatch: %q", string(rawBak))
	}
}

func TestRestoreFullReconciliationAcrossMemoryCASAndFiletree(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	conn, ctx, store := setupMigratedStore(t, dirs)

	// 1. Memory bucket with stale persisted objects & uploads simulated in SQLite.
	memBkt, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "mem-bkt",
		StorageType: storage.StorageMemory,
	})
	if err != nil {
		t.Fatalf("CreateBucket mem-bkt: %v", err)
	}
	now := time.Now().UTC()
	if err := db.Table("objects").Insert(ctx, db.Values{
		"bucket_id":     memBkt.ID,
		"key":           "stale-mem-obj",
		"version_id":    "null",
		"is_latest":     true,
		"size":          123,
		"etag":          "deadbeef",
		"content_type":  "text/plain",
		"user_metadata": "{}",
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatalf("insert stale memory object: %v", err)
	}
	if err := db.Table("multipart_uploads").Insert(ctx, db.Values{
		"upload_id":     "stale-mem-up",
		"bucket_id":     memBkt.ID,
		"key":           "stale-mem-mp",
		"content_type":  "application/octet-stream",
		"user_metadata": "{}",
		"staged_bytes":  456,
		"expires_at":    now.Add(24 * time.Hour),
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatalf("insert stale memory upload: %v", err)
	}
	if _, err := db.Exec(ctx, "UPDATE buckets SET logical_bytes = 579, object_count = 1, dirty_scan = 1 WHERE id = ?", memBkt.ID); err != nil {
		t.Fatalf("dirty mem bucket counters: %v", err)
	}

	// 2. CAS bucket with live object, missing-blob object, dead upload, partial upload, and healthy upload.
	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "cas-bkt",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket cas-bkt: %v", err)
	}
	casKeepData := []byte("cas-keep-payload")
	casDropData := []byte("cas-missing-blob-payload")
	casDeadPartData := []byte("cas-dead-mp-part-data")
	casPartialP1Data := []byte("cas-partial-mp-part1")
	casPartialP2Data := []byte("cas-partial-mp-part2-drop")
	casAlivePartData := []byte("cas-alive-mp-part1")

	if _, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "cas-bkt",
		Key:           "keep.txt",
		ContentLength: int64(len(casKeepData)),
		Body:          bytes.NewReader(casKeepData),
	}); err != nil {
		t.Fatalf("PutObject cas keep: %v", err)
	}
	if _, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "cas-bkt",
		Key:           "drop.txt",
		ContentLength: int64(len(casDropData)),
		Body:          bytes.NewReader(casDropData),
	}); err != nil {
		t.Fatalf("PutObject cas drop: %v", err)
	}

	casDeadUp, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "cas-bkt", Key: "dead-mp.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload cas dead: %v", err)
	}
	if _, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "cas-bkt",
		Key:           "dead-mp.bin",
		UploadID:      casDeadUp.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(casDeadPartData)),
		Body:          bytes.NewReader(casDeadPartData),
	}); err != nil {
		t.Fatalf("UploadPart cas dead: %v", err)
	}

	casPartialUp, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "cas-bkt", Key: "partial-mp.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload cas partial: %v", err)
	}
	if _, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "cas-bkt",
		Key:           "partial-mp.bin",
		UploadID:      casPartialUp.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(casPartialP1Data)),
		Body:          bytes.NewReader(casPartialP1Data),
	}); err != nil {
		t.Fatalf("UploadPart cas partial p1: %v", err)
	}
	if _, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "cas-bkt",
		Key:           "partial-mp.bin",
		UploadID:      casPartialUp.UploadID,
		PartNumber:    2,
		ContentLength: int64(len(casPartialP2Data)),
		Body:          bytes.NewReader(casPartialP2Data),
	}); err != nil {
		t.Fatalf("UploadPart cas partial p2: %v", err)
	}

	casAliveUp, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "cas-bkt", Key: "alive-mp.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload cas alive: %v", err)
	}
	if _, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "cas-bkt",
		Key:           "alive-mp.bin",
		UploadID:      casAliveUp.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(casAlivePartData)),
		Body:          bytes.NewReader(casAlivePartData),
	}); err != nil {
		t.Fatalf("UploadPart cas alive: %v", err)
	}

	// 3. Filetree bucket with unchanged, deleted, modified (+corrupted_at), untracked, symlink, and multiparts.
	ftBkt, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "ft-bkt",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket ft-bkt: %v", err)
	}
	ftUnchangedData := []byte("filetree-unchanged")
	ftMissingData := []byte("filetree-missing")
	ftModOldData := []byte("filetree-mod-old")
	ftModNewData := []byte("filetree-modified-new-contents!")
	ftAddedJSON := []byte(`{"restored":true}`)
	ftDeadPartData := []byte("ft-dead-part")
	ftAlivePartData := []byte("ft-alive-part")

	if _, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ft-bkt",
		Key:           "unchanged.txt",
		ContentLength: int64(len(ftUnchangedData)),
		Body:          bytes.NewReader(ftUnchangedData),
	}); err != nil {
		t.Fatalf("PutObject ft unchanged: %v", err)
	}
	if _, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ft-bkt",
		Key:           "missing.txt",
		ContentLength: int64(len(ftMissingData)),
		Body:          bytes.NewReader(ftMissingData),
	}); err != nil {
		t.Fatalf("PutObject ft missing: %v", err)
	}
	if _, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ft-bkt",
		Key:           "modified.txt",
		ContentLength: int64(len(ftModOldData)),
		Body:          bytes.NewReader(ftModOldData),
	}); err != nil {
		t.Fatalf("PutObject ft modified: %v", err)
	}
	// Mark modified.txt corrupted_at and bucket dirty_scan=1 in snapshot so restore must clear both.
	if _, err := db.Exec(ctx, "UPDATE objects SET corrupted_at = ? WHERE bucket_id = ? AND key = 'modified.txt'", now, ftBkt.ID); err != nil {
		t.Fatalf("flag modified.txt corrupted: %v", err)
	}
	if _, err := db.Exec(ctx, "UPDATE buckets SET dirty_scan = 1 WHERE id = ?", ftBkt.ID); err != nil {
		t.Fatalf("flag ft-bkt dirty_scan: %v", err)
	}

	ftDeadUp, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "ft-bkt", Key: "ft-dead.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload ft dead: %v", err)
	}
	if _, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "ft-bkt",
		Key:           "ft-dead.bin",
		UploadID:      ftDeadUp.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(ftDeadPartData)),
		Body:          bytes.NewReader(ftDeadPartData),
	}); err != nil {
		t.Fatalf("UploadPart ft dead: %v", err)
	}

	ftAliveUp, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "ft-bkt", Key: "ft-alive.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload ft alive: %v", err)
	}
	if _, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "ft-bkt",
		Key:           "ft-alive.bin",
		UploadID:      ftAliveUp.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(ftAlivePartData)),
		Body:          bytes.NewReader(ftAlivePartData),
	}); err != nil {
		t.Fatalf("UploadPart ft alive: %v", err)
	}

	// 4. Filetree bucket whose entire directory will disappear before restore.
	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "ft-gone",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket ft-gone: %v", err)
	}
	if _, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ft-gone",
		Key:           "orphan.txt",
		ContentLength: 4,
		Body:          strings.NewReader("gone"),
	}); err != nil {
		t.Fatalf("PutObject ft-gone: %v", err)
	}

	// Take online SQLite snapshot before post-snapshot disk mutations!
	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	snapInfo, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("mgr.Create: %v", err)
	}
	snapPath := filepath.Join(dirs.BackupDir, snapInfo.Name)

	if err := conn.Close(); err != nil {
		t.Fatalf("close initial db: %v", err)
	}

	// Simulate post-snapshot disk drift:
	// - Remove 3 CAS blobs (drop.txt, dead-mp part, partial-mp part 2).
	for _, payload := range [][]byte{casDropData, casDeadPartData, casPartialP2Data} {
		sum := sha256Hex(payload)
		blobFile := filepath.Join(dirs.CASBlobsDir(), sum[:2], sum)
		if err := layout.RemoveReadOnly(blobFile); err != nil {
			t.Fatalf("remove CAS blob %s: %v", sum, err)
		}
	}

	// - Mutate ft-bkt on disk: delete missing.txt, modify modified.txt, add nested/added.json,
	//   add ignored symlink & .snowy file, delete ft-dead-mp part 1.
	ftDir := filepath.Join(dirs.BucketsDir, "ft-bkt")
	if err := os.Remove(filepath.Join(ftDir, "missing.txt")); err != nil {
		t.Fatalf("remove ft missing.txt: %v", err)
	}
	modPath := filepath.Join(ftDir, "modified.txt")
	if err := os.WriteFile(modPath, ftModNewData, 0o600); err != nil {
		t.Fatalf("modify modified.txt: %v", err)
	}
	futureTime := time.Now().UTC().Add(5 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(modPath, futureTime, futureTime); err != nil {
		t.Fatalf("chtimes modified.txt: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ftDir, "nested"), 0o700); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ftDir, "nested", "added.json"), ftAddedJSON, 0o600); err != nil {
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
	if err := os.Remove(filepath.Join(ftDir, ".snowy-staging", "mp-"+ftDeadUp.UploadID, "1.part")); err != nil {
		t.Fatalf("remove ft dead part: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(dirs.BucketsDir, "ft-gone")); err != nil {
		t.Fatalf("remove ft-gone dir: %v", err)
	}

	// Execute offline restore!
	summary, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: snapPath,
		Dirs:         dirs,
	})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}

	// Verify Summary counts!
	// PrunedBlobs = 3 (drop.txt, dead-mp, partial-mp p2)
	// PrunedObjects = 4 (mem stale + cas drop + ft missing + ft-gone orphan)
	// PrunedUploads = 3 (mem stale + cas dead + ft dead)
	// IndexedFiletreeObjects = 1 (nested/added.json)
	// UpdatedFiletreeObjects = 1 (modified.txt)
	// ResetMemoryBuckets = 1 (mem-bkt)
	// ReconciledBuckets = 4 (mem-bkt, cas-bkt, ft-bkt, ft-gone)
	if summary.PrunedBlobs != 3 {
		t.Errorf("PrunedBlobs = %d, want 3", summary.PrunedBlobs)
	}
	if summary.PrunedObjects != 4 {
		t.Errorf("PrunedObjects = %d, want 4", summary.PrunedObjects)
	}
	if summary.PrunedUploads != 3 {
		t.Errorf("PrunedUploads = %d, want 3", summary.PrunedUploads)
	}
	if summary.IndexedFiletreeObjects != 1 {
		t.Errorf("IndexedFiletreeObjects = %d, want 1", summary.IndexedFiletreeObjects)
	}
	if summary.UpdatedFiletreeObjects != 1 {
		t.Errorf("UpdatedFiletreeObjects = %d, want 1", summary.UpdatedFiletreeObjects)
	}
	if summary.ResetMemoryBuckets != 1 {
		t.Errorf("ResetMemoryBuckets = %d, want 1", summary.ResetMemoryBuckets)
	}
	if summary.ReconciledBuckets != 4 {
		t.Errorf("ReconciledBuckets = %d, want 4", summary.ReconciledBuckets)
	}
	if !strings.Contains(summary.String(), "Restore completed successfully.") {
		t.Errorf("unexpected summary.String(): %s", summary.String())
	}

	// Re-open restored DB with real storage backends and verify live reads + exact quota counters!
	conn2, ctx2, store2 := setupMigratedStore(t, dirs)
	defer func() { _ = conn2.Close() }()

	// Memory bucket kept with zeroed counters.
	gotMem, err := store2.GetBucket(ctx2, "mem-bkt")
	if err != nil {
		t.Fatalf("GetBucket mem-bkt: %v", err)
	}
	if gotMem.LogicalBytes != 0 || gotMem.ObjectCount != 0 || gotMem.DirtyScan {
		t.Fatalf("mem-bkt counters = (%d, %d, %v), want (0, 0, false)", gotMem.LogicalBytes, gotMem.ObjectCount, gotMem.DirtyScan)
	}

	// CAS bucket exact quota + readable objects + surviving partial/alive uploads.
	gotCAS, err := store2.GetBucket(ctx2, "cas-bkt")
	if err != nil {
		t.Fatalf("GetBucket cas-bkt: %v", err)
	}
	wantCASBytes := int64(len(casKeepData) + len(casPartialP1Data) + len(casAlivePartData))
	if gotCAS.LogicalBytes != wantCASBytes || gotCAS.ObjectCount != 1 {
		t.Fatalf("cas-bkt counters = (bytes=%d, count=%d), want (%d, 1)", gotCAS.LogicalBytes, gotCAS.ObjectCount, wantCASBytes)
	}
	if _, err := store2.HeadObject(ctx2, storage.HeadObjectInput{Bucket: "cas-bkt", Key: "keep.txt"}); err != nil {
		t.Fatalf("HeadObject cas keep.txt: %v", err)
	}
	if _, err := store2.HeadObject(ctx2, storage.HeadObjectInput{Bucket: "cas-bkt", Key: "drop.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("HeadObject cas drop.txt err = %v, want ErrNoSuchKey", err)
	}
	partialParts, err := store2.ListParts(ctx2, storage.ListPartsInput{Bucket: "cas-bkt", Key: "partial-mp.bin", UploadID: casPartialUp.UploadID})
	if err != nil || len(partialParts.Parts) != 1 || partialParts.Parts[0].PartNumber != 1 {
		t.Fatalf("cas partial upload parts = %+v, err = %v, want only part 1", partialParts, err)
	}

	// Filetree bucket exact quota, re-hashed modified object, indexed added.json, pruned missing/symlink/.snowy.
	gotFT, err := store2.GetBucket(ctx2, "ft-bkt")
	if err != nil {
		t.Fatalf("GetBucket ft-bkt: %v", err)
	}
	wantFTBytes := int64(len(ftUnchangedData) + len(ftModNewData) + len(ftAddedJSON) + len(ftAlivePartData))
	if gotFT.LogicalBytes != wantFTBytes || gotFT.ObjectCount != 3 || gotFT.DirtyScan {
		t.Fatalf("ft-bkt counters = (bytes=%d, count=%d, dirty=%v), want (%d, 3, false)", gotFT.LogicalBytes, gotFT.ObjectCount, gotFT.DirtyScan, wantFTBytes)
	}

	modObj, err := store2.HeadObject(ctx2, storage.HeadObjectInput{Bucket: "ft-bkt", Key: "modified.txt"})
	if err != nil {
		t.Fatalf("HeadObject modified.txt: %v", err)
	}
	if modObj.Size != int64(len(ftModNewData)) || modObj.ETag != md5Hex(ftModNewData) || modObj.SHA256 == nil || *modObj.SHA256 != sha256Hex(ftModNewData) || modObj.CorruptedAt != nil {
		t.Fatalf("modified.txt metadata mismatch: %+v", modObj)
	}

	addedObj, err := store2.HeadObject(ctx2, storage.HeadObjectInput{Bucket: "ft-bkt", Key: "nested/added.json"})
	if err != nil {
		t.Fatalf("HeadObject nested/added.json: %v", err)
	}
	if addedObj.Size != int64(len(ftAddedJSON)) || addedObj.ETag != md5Hex(ftAddedJSON) || addedObj.SHA256 == nil || *addedObj.SHA256 != sha256Hex(ftAddedJSON) {
		t.Fatalf("nested/added.json metadata mismatch: %+v", addedObj)
	}
	if !strings.HasPrefix(addedObj.ContentType, "application/json") {
		t.Fatalf("nested/added.json ContentType = %q, want application/json", addedObj.ContentType)
	}

	for _, absentKey := range []string{"missing.txt", "symlink.txt", ".snowy-reserved"} {
		if _, err := store2.HeadObject(ctx2, storage.HeadObjectInput{Bucket: "ft-bkt", Key: absentKey}); err == nil {
			t.Errorf("expected key %q to be absent after restore", absentKey)
		}
	}

	// Missing filetree bucket dir had its objects pruned and counters zeroed.
	gotGone, err := store2.GetBucket(ctx2, "ft-gone")
	if err != nil {
		t.Fatalf("GetBucket ft-gone: %v", err)
	}
	if gotGone.LogicalBytes != 0 || gotGone.ObjectCount != 0 {
		t.Fatalf("ft-gone counters = (%d, %d), want (0, 0)", gotGone.LogicalBytes, gotGone.ObjectCount)
	}
}

func TestRestoreSecurityContainmentAndQuotedPath(t *testing.T) {
	t.Parallel()
	t.Run("rejects tampered snapshot with traversal filetree bucket name", func(t *testing.T) {
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "safe-ft",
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
		_ = app.Close()

		snapPath := filepath.Join(dirs.BackupDir, snap.Name)
		snapDB, err := sql.Open("sqlite", snapPath)
		if err != nil {
			t.Fatalf("sql.Open snapshot: %v", err)
		}
		if _, err := snapDB.Exec("UPDATE buckets SET name = '../escape' WHERE name = 'safe-ft'"); err != nil {
			_ = snapDB.Close()
			t.Fatalf("tamper bucket name: %v", err)
		}
		_ = snapDB.Close()

		_, err = restore.Run(context.Background(), restore.Options{
			SnapshotFile: snapPath,
			Dirs:         dirs,
		})
		if err == nil || !strings.Contains(err.Error(), "invalid filetree bucket name") {
			t.Fatalf("restore.Run err = %v, want invalid filetree bucket name error", err)
		}
	})

	t.Run("rejects tampered snapshot with traversal filetree upload_id", func(t *testing.T) {
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "ft-up",
			StorageType: storage.StorageFiletree,
		}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		up, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
			Bucket: "ft-up",
			Key:    "part.bin",
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload: %v", err)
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

		snapPath := filepath.Join(dirs.BackupDir, snap.Name)
		snapDB, err := sql.Open("sqlite", snapPath)
		if err != nil {
			t.Fatalf("sql.Open snapshot: %v", err)
		}
		if _, err := snapDB.Exec("UPDATE multipart_uploads SET upload_id = '../../escape' WHERE upload_id = ?", up.UploadID); err != nil {
			_ = snapDB.Close()
			t.Fatalf("tamper upload_id: %v", err)
		}
		_ = snapDB.Close()

		_, err = restore.Run(context.Background(), restore.Options{
			SnapshotFile: snapPath,
			Dirs:         dirs,
		})
		if err == nil || !strings.Contains(err.Error(), "invalid multipart upload_id") {
			t.Fatalf("restore.Run err = %v, want invalid multipart upload_id error", err)
		}
	})

	t.Run("prunes CAS blob replaced by symlink outside cas blobs dir", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "cas-sym",
			StorageType: storage.StorageCAS,
		}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		payload := []byte("symlink-escaped-blob-payload")
		if _, err := store.PutObject(ctx, storage.PutObjectInput{
			Bucket:        "cas-sym",
			Key:           "sym.bin",
			ContentLength: int64(len(payload)),
			Body:          bytes.NewReader(payload),
		}); err != nil {
			t.Fatalf("PutObject: %v", err)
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

		// Replace the real CAS blob with a symlink pointing outside CASBlobsDir.
		outsideFile := filepath.Join(t.TempDir(), "outside-secret.txt")
		if err := os.WriteFile(outsideFile, payload, 0o600); err != nil {
			t.Fatalf("write outside file: %v", err)
		}
		sha := sha256Hex(payload)
		blobPath := filepath.Join(dirs.CASBlobsDir(), sha[:2], sha)
		if err := layout.RemoveReadOnly(blobPath); err != nil {
			t.Fatalf("remove blob: %v", err)
		}
		if err := os.Symlink(outsideFile, blobPath); err != nil {
			t.Fatalf("symlink blob: %v", err)
		}

		summary, err := restore.Run(context.Background(), restore.Options{
			SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
			Dirs:         dirs,
		})
		if err != nil {
			t.Fatalf("restore.Run: %v", err)
		}
		if summary.PrunedBlobs != 1 || summary.PrunedObjects != 1 {
			t.Fatalf("expected symlink CAS blob and object to be pruned, got summary=%+v", summary)
		}
	})

	t.Run("pre-restore backup succeeds with single quote in db dir path", func(t *testing.T) {
		base := filepath.Join(t.TempDir(), "restore'quoted'dir")
		dirs, err := layout.Resolve(layout.Options{DataDir: base})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "quoted-bkt",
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

		summary, err := restore.Run(context.Background(), restore.Options{
			SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
			Dirs:         dirs,
		})
		if err != nil {
			t.Fatalf("restore.Run in quoted dir: %v", err)
		}
		if summary.BackupPath == "" {
			t.Fatalf("expected pre-restore backup path, got %+v", summary)
		}
	})

	t.Run("planted restore.tmp symlink does not truncate outside target file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		app, ctx, store := setupMigratedStore(t, dirs)
		if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "symlink-guard-bkt",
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

		sentinelPath := filepath.Join(t.TempDir(), "sentinel.txt")
		const sentinelContent = "do-not-truncate-sentinel"
		if err := os.WriteFile(sentinelPath, []byte(sentinelContent), 0o600); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
		plantedLink := filepath.Join(dirs.DBDir, "snowy.sqlite.restore.tmp")
		if err := os.Symlink(sentinelPath, plantedLink); err != nil {
			t.Fatalf("symlink restore.tmp: %v", err)
		}

		// Also corrupt live snowy.sqlite to exercise the raw-copy fallback into dbRoot with O_EXCL.
		if err := os.WriteFile(dirs.DBPath(), []byte("corrupted-live-db"), layout.FileMode); err != nil {
			t.Fatalf("corrupt live db: %v", err)
		}

		summary, err := restore.Run(context.Background(), restore.Options{
			SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
			Dirs:         dirs,
		})
		if err != nil {
			t.Fatalf("restore.Run with planted symlink: %v", err)
		}
		if summary.BackupPath == "" {
			t.Fatalf("expected fallback pre-restore backup path, got %+v", summary)
		}

		gotSentinel, err := os.ReadFile(sentinelPath)
		if err != nil {
			t.Fatalf("read sentinel: %v", err)
		}
		if string(gotSentinel) != sentinelContent {
			t.Fatalf("sentinel file modified through symlink: got %q, want %q", string(gotSentinel), sentinelContent)
		}

		// Ensure no restore.*.tmp staging files leaked inside DBDir.
		entries, err := os.ReadDir(dirs.DBDir)
		if err != nil {
			t.Fatalf("ReadDir(DBDir): %v", err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "snowy.sqlite.restore.") && e.Name() != "snowy.sqlite.restore.tmp" {
				t.Errorf("unexpected leftover restore temp file %q in DBDir", e.Name())
			}
		}
	})
}

func TestRestoreReconcilesVersionedCASQuotasAndPromotesLatest(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	app, ctx, store := setupMigratedStore(t, dirs)

	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "ver-cas",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := store.SetBucketVersioning(ctx, "ver-cas", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	// Put v1 (5 bytes) and v2 (7 bytes) for doc.txt, plus a delete marker for gone.txt (0 bytes).
	v1, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ver-cas",
		Key:           "doc.txt",
		ContentLength: 5,
		Body:          strings.NewReader("hello"),
	})
	if err != nil {
		t.Fatalf("PutObject v1: %v", err)
	}
	v2, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ver-cas",
		Key:           "doc.txt",
		ContentLength: 7,
		Body:          strings.NewReader("world!!"),
	})
	if err != nil {
		t.Fatalf("PutObject v2: %v", err)
	}
	if _, err := store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ver-cas",
		Key:           "gone.txt",
		ContentLength: 4,
		Body:          strings.NewReader("temp"),
	}); err != nil {
		t.Fatalf("PutObject gone.txt: %v", err)
	}
	if _, err := store.DeleteObject(ctx, storage.DeleteObjectInput{
		Bucket: "ver-cas",
		Key:    "gone.txt",
	}); err != nil {
		t.Fatalf("DeleteObject gone.txt: %v", err)
	}

	// Snapshot, then remove v2's CAS blob file from disk to test pruning + promotion of v1!
	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	snap, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("mgr.Create: %v", err)
	}

	v2StorageKey, err := db.SelectOne[string](ctx, `
		SELECT b.storage_key
		FROM blobs b
		JOIN object_segments os ON os.blob_id = b.id
		JOIN objects o ON o.id = os.object_id
		WHERE o.version_id = ?
	`, v2.VersionID)
	if err != nil {
		t.Fatalf("lookup v2 blob storage_key: %v", err)
	}
	_ = app.Close()

	if err := os.Remove(filepath.Join(dirs.CASBlobsDir(), v2StorageKey)); err != nil {
		t.Fatalf("remove v2 CAS blob: %v", err)
	}

	summary, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: filepath.Join(dirs.BackupDir, snap.Name),
		Dirs:         dirs,
	})
	if err != nil {
		t.Fatalf("restore.Run: %v", err)
	}
	if summary.PrunedObjects != 1 {
		t.Fatalf("PrunedObjects = %d, want 1 (missing v2)", summary.PrunedObjects)
	}

	// Re-open store and verify:
	// 1. v1 was promoted to is_latest=1 (GetObject without versionId returns "hello").
	// 2. Bucket counters count ALL remaining rows: doc.txt(v1: 5B) + gone.txt(v1: 4B) + gone.txt(dm: 0B) = 9B, 3 objects!
	app2, ctx2, store2 := setupMigratedStore(t, dirs)
	defer func() { _ = app2.Close() }()

	gotDoc, err := store2.GetObject(ctx2, storage.GetObjectInput{Bucket: "ver-cas", Key: "doc.txt"})
	if err != nil {
		t.Fatalf("GetObject doc.txt after restore promotion: %v", err)
	}
	_ = gotDoc.Body.Close()
	if gotDoc.Object.VersionID != v1.VersionID || !gotDoc.Object.IsLatest {
		t.Fatalf("promoted doc.txt = (version=%q isLatest=%v), want (%q true)", gotDoc.Object.VersionID, gotDoc.Object.IsLatest, v1.VersionID)
	}

	bkt, err := store2.GetBucket(ctx2, "ver-cas")
	if err != nil {
		t.Fatalf("GetBucket ver-cas: %v", err)
	}
	if bkt.LogicalBytes != 9 || bkt.ObjectCount != 3 {
		t.Fatalf("reconciled ver-cas counters = (bytes=%d count=%d), want (9, 3)", bkt.LogicalBytes, bkt.ObjectCount)
	}
}
