package filetreescan

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag verification in tests
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type scanHarness struct {
	ctx  context.Context
	dirs layout.Dirs
	gate *sqlitex.WriterGate
	fb   *filetree.FiletreeBackend
}

func newScanHarness(t *testing.T) *scanHarness {
	t.Helper()

	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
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
	fb, err := filetree.New(filetree.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}

	return &scanHarness{
		ctx:  ctx,
		dirs: dirs,
		gate: gate,
		fb:   fb,
	}
}

func writeDiskFile(t *testing.T, dirs layout.Dirs, bucket, relKey string, data []byte) string {
	t.Helper()
	full := filepath.Join(dirs.BucketsDir, bucket, filepath.FromSlash(relKey))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func TestDryRunStatOnlyDiffAndSafety(t *testing.T) {
	h := newScanHarness(t)

	bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "photos",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Put 3 tracked objects via FiletreeBackend.
	for _, tc := range []struct {
		key  string
		body string
	}{
		{"keep.txt", "unchanged-body"},
		{"modify.txt", "original-body"},
		{"deleted-on-disk.txt", "gone-soon"},
	} {
		if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        bkt.Name,
			Key:           tc.key,
			Body:          strings.NewReader(tc.body),
			ContentLength: int64(len(tc.body)),
		}); err != nil {
			t.Fatalf("PutObject %s: %v", tc.key, err)
		}
	}

	// Modify one file out of band (different size and newer mtime).
	modPath := writeDiskFile(t, h.dirs, bkt.Name, "modify.txt", []byte("modified-body-longer"))
	future := time.Now().UTC().Add(5 * time.Second)
	if err := os.Chtimes(modPath, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	// Delete one file out of band.
	if err := os.Remove(filepath.Join(h.dirs.BucketsDir, bkt.Name, "deleted-on-disk.txt")); err != nil {
		t.Fatalf("remove: %v", err)
	}

	// Add two untracked files (one nested), plus staging/hidden .snowy files and symlinks that must be skipped.
	writeDiskFile(t, h.dirs, bkt.Name, "new/pic.json", []byte(`{"ok":true}`))
	writeDiskFile(t, h.dirs, bkt.Name, "raw-no-ext", []byte("12345"))
	writeDiskFile(t, h.dirs, bkt.Name, ".snowy-staging/put-in-flight.tmp", []byte("staging"))
	writeDiskFile(t, h.dirs, bkt.Name, ".snowy-meta/ignore.txt", []byte("ignored"))

	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(h.dirs.BucketsDir, bkt.Name, "escape-link.txt")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "nested.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write outside dir: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(h.dirs.BucketsDir, bkt.Name, "escape-dir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	// Mark bucket dirty to confirm DryRun does not mutate SQLite.
	if err := MarkBucketDirty(h.ctx, h.gate, bkt.ID); err != nil {
		t.Fatalf("MarkBucketDirty: %v", err)
	}

	dryRes, err := DryRun(h.ctx, h.dirs, bkt.Name, true)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	wantDiskBytes := int64(len("unchanged-body") + len("modified-body-longer") + len(`{"ok":true}`) + len("12345"))
	if dryRes.Bucket != bkt.Name || !dryRes.Prune {
		t.Fatalf("unexpected dry-run metadata: %+v", dryRes)
	}
	if dryRes.Added != 2 || dryRes.Modified != 1 || dryRes.Missing != 1 {
		t.Fatalf("unexpected dry-run counts: got %+v, want added=2 modified=1 missing=1", dryRes)
	}
	if dryRes.TotalDiskFiles != 4 || dryRes.TotalDiskBytes != wantDiskBytes {
		t.Fatalf("unexpected disk totals: got files=%d bytes=%d, want files=4 bytes=%d", dryRes.TotalDiskFiles, dryRes.TotalDiskBytes, wantDiskBytes)
	}

	// Confirm ZERO SQLite mutations occurred during DryRun.
	objCount, err := db.SelectOne[int64](h.ctx, "SELECT COUNT(*) FROM objects WHERE bucket_id = ?", bkt.ID)
	if err != nil || objCount != 3 {
		t.Fatalf("expected 3 SQLite object rows unchanged after DryRun, got %d (err=%v)", objCount, err)
	}
	afterBkt, err := h.fb.GetBucket(h.ctx, bkt.Name)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if !afterBkt.DirtyScan {
		t.Fatal("expected DryRun to leave dirty_scan=true untouched")
	}

	// Invalid, missing, and non-filetree buckets return expected errors.
	if _, err := DryRun(h.ctx, h.dirs, "Bad_Bucket", false); !errors.Is(err, storage.ErrInvalidBucketName) {
		t.Fatalf("expected ErrInvalidBucketName, got %v", err)
	}
	if _, err := DryRun(h.ctx, h.dirs, "missing-bucket", false); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("expected ErrNoSuchBucket, got %v", err)
	}
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(h.ctx, db.Values{
		"name":         "cas-bucket",
		"storage_type": string(storage.StorageCAS),
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert cas bucket: %v", err)
	}
	if _, err := DryRun(h.ctx, h.dirs, "cas-bucket", false); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("expected ErrConflict for cas bucket, got %v", err)
	}
}

func TestListProcessPruneAndReconcileLifecycle(t *testing.T) {
	h := newScanHarness(t)

	// Configure a strict bucket quota so we can verify over-quota out-of-band indexing.
	bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "media",
		StorageType: storage.StorageFiletree,
		MaxBytes:    20,
		MaxObjects:  2,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Put one normal S3 object with custom metadata and content-type, and one object we'll delete on disk.
	if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           "docs/readme.txt",
		Body:          strings.NewReader("v1"),
		ContentLength: 2,
		ContentType:   "text/x-custom",
		UserMetadata:  map[string]string{"author": "alice"},
	}); err != nil {
		t.Fatalf("PutObject readme: %v", err)
	}
	if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           "stale.bin",
		Body:          strings.NewReader("old"),
		ContentLength: 3,
	}); err != nil {
		t.Fatalf("PutObject stale: %v", err)
	}

	// Create a multipart upload with staged_bytes so ReconcileBucketCounters includes it.
	mp, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
		Bucket: bkt.Name,
		Key:    "upload.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if _, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket:        bkt.Name,
		Key:           "upload.bin",
		UploadID:      mp.UploadID,
		PartNumber:    1,
		Body:          strings.NewReader("part-1"),
		ContentLength: 6,
	}); err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	// Out-of-band modifications:
	// 1. Delete stale.bin on disk
	if err := os.Remove(filepath.Join(h.dirs.BucketsDir, bkt.Name, "stale.bin")); err != nil {
		t.Fatalf("remove stale.bin: %v", err)
	}
	// 2. Add two large out-of-band files pushing bucket way past max_bytes=20 and max_objects=2.
	payloadA := bytes.Repeat([]byte("A"), 32)
	payloadB := []byte(`{"hello":"world"}`)
	writeDiskFile(t, h.dirs, bkt.Name, "oob/bigfile", payloadA)
	writeDiskFile(t, h.dirs, bkt.Name, "oob/meta.json", payloadB)
	// 3. Add symlink + .snowy file that must be excluded.
	writeDiskFile(t, h.dirs, bkt.Name, ".snowy-tmp/hidden.txt", []byte("nope"))
	if err := os.Symlink("/etc/hosts", filepath.Join(h.dirs.BucketsDir, bkt.Name, "hosts-link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := MarkBucketDirty(h.ctx, h.gate, bkt.ID); err != nil {
		t.Fatalf("MarkBucketDirty: %v", err)
	}

	keys, err := ListCandidateKeys(h.ctx, h.dirs, bkt.Name)
	if err != nil {
		t.Fatalf("ListCandidateKeys: %v", err)
	}
	wantKeys := []string{"docs/readme.txt", "oob/bigfile", "oob/meta.json"}
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("ListCandidateKeys = %v, want %v", keys, wantKeys)
	}

	// Process batch: docs/readme.txt must be skipped (unchanged, not re-hashed),
	// oob/bigfile and oob/meta.json must be hashed and indexed even though over quota.
	batchRes, err := ProcessBatch(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, keys)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if batchRes.Added != 2 || batchRes.Modified != 0 || batchRes.Unchanged != 1 || batchRes.Skipped != 0 {
		t.Fatalf("unexpected first ProcessBatch result: %+v", batchRes)
	}
	wantBytesRead := int64(len(payloadA) + len(payloadB))
	if batchRes.BytesRead != wantBytesRead {
		t.Fatalf("BytesRead = %d, want %d (unchanged file must not be hashed)", batchRes.BytesRead, wantBytesRead)
	}

	// Verify exact digests and inferred content types.
	bigObj, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "oob/bigfile"})
	if err != nil {
		t.Fatalf("HeadObject oob/bigfile: %v", err)
	}
	wantMD5 := md5.Sum(payloadA) // #nosec G401 -- S3 ETag test assertion
	wantSHA := sha256.Sum256(payloadA)
	if bigObj.ETag != hex.EncodeToString(wantMD5[:]) || bigObj.SHA256 == nil || *bigObj.SHA256 != hex.EncodeToString(wantSHA[:]) {
		t.Fatalf("digest mismatch: etag=%s sha256=%v", bigObj.ETag, bigObj.SHA256)
	}
	if bigObj.ContentType != storage.DefaultContentType {
		t.Fatalf("extensionless ContentType = %q, want %q", bigObj.ContentType, storage.DefaultContentType)
	}

	jsonObj, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "oob/meta.json"})
	if err != nil {
		t.Fatalf("HeadObject oob/meta.json: %v", err)
	}
	if !strings.HasPrefix(jsonObj.ContentType, "application/json") {
		t.Fatalf("json ContentType = %q, want application/json*", jsonObj.ContentType)
	}

	// Re-running ProcessBatch on the same unchanged keys hashes zero bytes.
	secondBatch, err := ProcessBatch(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, keys)
	if err != nil {
		t.Fatalf("second ProcessBatch: %v", err)
	}
	if secondBatch.Added != 0 || secondBatch.Modified != 0 || secondBatch.Unchanged != 3 || secondBatch.BytesRead != 0 {
		t.Fatalf("expected unchanged zero-read batch, got %+v", secondBatch)
	}

	// Mark docs/readme.txt corrupted_at without changing size/mtime -> scan MUST re-hash and heal it,
	// preserving custom content_type and user_metadata.
	if _, err := db.Exec(h.ctx, "UPDATE objects SET corrupted_at = ? WHERE bucket_id = ? AND key = ?", time.Now().UTC(), bkt.ID, "docs/readme.txt"); err != nil {
		t.Fatalf("set corrupted_at: %v", err)
	}
	healBatch, err := ProcessBatch(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, []string{"docs/readme.txt"})
	if err != nil {
		t.Fatalf("heal ProcessBatch: %v", err)
	}
	if healBatch.Modified != 1 || healBatch.BytesRead != 2 {
		t.Fatalf("expected corrupted object to be re-hashed and modified, got %+v", healBatch)
	}
	healedObj, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "docs/readme.txt"})
	if err != nil {
		t.Fatalf("HeadObject healed readme: %v", err)
	}
	if healedObj.CorruptedAt != nil || healedObj.ContentType != "text/x-custom" || healedObj.UserMetadata["author"] != "alice" {
		t.Fatalf("healed object metadata lost or still corrupted: %+v", healedObj)
	}

	// PruneMissing removes stale.bin.
	pruned, err := PruneMissing(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name)
	if err != nil {
		t.Fatalf("PruneMissing: %v", err)
	}
	if pruned != 1 {
		t.Fatalf("PruneMissing = %d, want 1", pruned)
	}

	// ReconcileBucketCounters computes exact logical_bytes (live objects + staged multipart) and clears dirty_scan.
	counters, err := ReconcileBucketCounters(h.ctx, h.gate, bkt.ID)
	if err != nil {
		t.Fatalf("ReconcileBucketCounters: %v", err)
	}
	wantLogical := int64(2 + len(payloadA) + len(payloadB) + 6)
	if counters.ObjectCount != 3 || counters.LogicalBytes != wantLogical {
		t.Fatalf("ReconcileBucketCounters = %+v, want count=3 logical_bytes=%d", counters, wantLogical)
	}

	reconciledBkt, err := h.fb.GetBucket(h.ctx, bkt.Name)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if reconciledBkt.DirtyScan || reconciledBkt.ObjectCount != 3 || reconciledBkt.LogicalBytes != wantLogical {
		t.Fatalf("unexpected bucket state after reconcile: %+v", reconciledBkt)
	}

	// Over-quota bucket: out-of-band file is readable over S3, new PutObject fails with ErrQuotaExceeded,
	// and deleting the over-quota file succeeds.
	got, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: bkt.Name, Key: "oob/bigfile"})
	if err != nil {
		t.Fatalf("GetObject over-quota file: %v", err)
	}
	data, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if !bytes.Equal(data, payloadA) {
		t.Fatalf("GetObject content mismatch")
	}

	_, putErr := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           "blocked.txt",
		Body:          strings.NewReader("x"),
		ContentLength: 1,
	})
	if !errors.Is(putErr, storage.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on over-quota bucket, got %v", putErr)
	}

	if _, err := h.fb.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bkt.Name, Key: "oob/bigfile"}); err != nil {
		t.Fatalf("DeleteObject over-quota file: %v", err)
	}
}

func TestSingleFileHelpersAndScanBucket(t *testing.T) {
	h := newScanHarness(t)

	bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "watch-bkt",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// IndexSingleFile: new file -> added.
	writeDiskFile(t, h.dirs, bkt.Name, "sub/hello.txt", []byte("hello"))
	res, err := IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "sub/hello.txt")
	if err != nil {
		t.Fatalf("IndexSingleFile add: %v", err)
	}
	if res.Action != FileActionAdded || res.Size != 5 || res.BytesRead != 5 {
		t.Fatalf("unexpected add result: %+v", res)
	}

	// Unchanged -> skipped re-hash (BytesRead == 0).
	res, err = IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "sub/hello.txt")
	if err != nil {
		t.Fatalf("IndexSingleFile unchanged: %v", err)
	}
	if res.Action != FileActionUnchanged || res.BytesRead != 0 {
		t.Fatalf("unexpected unchanged result: %+v", res)
	}

	// Modified -> re-hashed and updated.
	modPath := writeDiskFile(t, h.dirs, bkt.Name, "sub/hello.txt", []byte("hello-world"))
	future := time.Now().UTC().Add(2 * time.Second)
	if err := os.Chtimes(modPath, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	res, err = IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "sub/hello.txt")
	if err != nil {
		t.Fatalf("IndexSingleFile modify: %v", err)
	}
	if res.Action != FileActionModified || res.Size != 11 || res.BytesRead != 11 {
		t.Fatalf("unexpected modify result: %+v", res)
	}

	// Missing and invalid paths.
	res, err = IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "does/not/exist.txt")
	if err != nil || res.Action != FileActionMissing {
		t.Fatalf("expected missing action, got %+v (err=%v)", res, err)
	}
	res, err = IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, ".snowy-staging/tmp.part")
	if err != nil || res.Action != FileActionSkipped {
		t.Fatalf("expected skipped action for .snowy path, got %+v (err=%v)", res, err)
	}
	res, err = IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "sub")
	if err != nil || res.Action != FileActionSkipped {
		t.Fatalf("expected skipped action for directory, got %+v (err=%v)", res, err)
	}

	// DeleteSingleFile removes row and updates bucket counters.
	deleted, err := DeleteSingleFile(h.ctx, h.gate, bkt.ID, "sub/hello.txt")
	if err != nil || !deleted {
		t.Fatalf("DeleteSingleFile = (%v, %v), want (true, nil)", deleted, err)
	}
	deletedAgain, err := DeleteSingleFile(h.ctx, h.gate, bkt.ID, "sub/hello.txt")
	if err != nil || deletedAgain {
		t.Fatalf("second DeleteSingleFile = (%v, %v), want (false, nil)", deletedAgain, err)
	}
	afterDel, err := h.fb.GetBucket(h.ctx, bkt.Name)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if afterDel.ObjectCount != 0 || afterDel.LogicalBytes != 0 {
		t.Fatalf("expected zero counters after DeleteSingleFile, got %+v", afterDel)
	}

	// ScanBucket convenience catch-up helper.
	writeDiskFile(t, h.dirs, bkt.Name, "a.txt", []byte("alpha"))
	scanRes, err := ScanBucket(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, true)
	if err != nil {
		t.Fatalf("ScanBucket: %v", err)
	}
	if scanRes.Added != 2 || scanRes.ObjectCount != 2 || scanRes.LogicalBytes != 16 {
		// sub/hello.txt is still on disk (11 bytes) + a.txt (5 bytes) = 16 bytes.
		t.Fatalf("unexpected ScanBucket result: %+v", scanRes)
	}

	// DeletePath removes a whole directory subtree without touching sibling prefixes (including %/_ literals).
	writeDiskFile(t, h.dirs, bkt.Name, "dir_100%/a.txt", []byte("one"))
	writeDiskFile(t, h.dirs, bkt.Name, "dir_100%/nested/b.txt", []byte("two2"))
	writeDiskFile(t, h.dirs, bkt.Name, "dirX1000/keep.txt", []byte("keep!"))
	if _, err := ScanBucket(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, false); err != nil {
		t.Fatalf("ScanBucket before DeletePath: %v", err)
	}

	removed, err := DeletePath(h.ctx, h.gate, bkt.ID, "dir_100%")
	if err != nil || removed != 2 {
		t.Fatalf("DeletePath dir_100%% = (%d, %v), want (2, nil)", removed, err)
	}
	if _, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "dirX1000/keep.txt"}); err != nil {
		t.Fatalf("expected sibling dirX1000/keep.txt untouched, got err=%v", err)
	}
	afterPathDel, err := h.fb.GetBucket(h.ctx, bkt.Name)
	if err != nil {
		t.Fatalf("GetBucket after DeletePath: %v", err)
	}
	if afterPathDel.ObjectCount != 3 || afterPathDel.LogicalBytes != 21 {
		t.Fatalf("unexpected counters after DeletePath: %+v (want count=3 bytes=21)", afterPathDel)
	}
}

func TestEdgeCasesMissingBucketDirSymlinkRootEmptyFileAndDedup(t *testing.T) {
	h := newScanHarness(t)

	bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "edge-bkt",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Empty 0-byte file and duplicate/invalid keys in ProcessBatch.
	writeDiskFile(t, h.dirs, bkt.Name, "empty.bin", nil)
	batchRes, err := ProcessBatch(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, []string{
		"empty.bin",
		"empty.bin",
		"../escape.txt",
		".snowy-staging/tmp",
	})
	if err != nil {
		t.Fatalf("ProcessBatch edge: %v", err)
	}
	if batchRes.Added != 1 || batchRes.Skipped != 2 || batchRes.BytesRead != 0 {
		t.Fatalf("unexpected edge batch result: %+v", batchRes)
	}

	// Remove the entire bucket directory on disk; DryRun reports missing=1, ListCandidateKeys=[], PruneMissing=1.
	if err := os.RemoveAll(filepath.Join(h.dirs.BucketsDir, bkt.Name)); err != nil {
		t.Fatalf("remove bucket dir: %v", err)
	}
	dryRes, err := DryRun(h.ctx, h.dirs, bkt.Name, true)
	if err != nil {
		t.Fatalf("DryRun missing dir: %v", err)
	}
	if dryRes.TotalDiskFiles != 0 || dryRes.Missing != 1 {
		t.Fatalf("unexpected DryRun missing dir result: %+v", dryRes)
	}
	keys, err := ListCandidateKeys(h.ctx, h.dirs, bkt.Name)
	if err != nil || len(keys) != 0 {
		t.Fatalf("ListCandidateKeys missing dir = (%v, %v), want empty", keys, err)
	}
	pruned, err := PruneMissing(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneMissing missing dir = (%d, %v), want (1, nil)", pruned, err)
	}

	// Replace bucket directory with a symlink to outside dir -> rejected with ErrConflict.
	if err := os.Symlink(t.TempDir(), filepath.Join(h.dirs.BucketsDir, bkt.Name)); err != nil {
		t.Fatalf("symlink bucket root: %v", err)
	}
	if _, err := DryRun(h.ctx, h.dirs, bkt.Name, false); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("expected ErrConflict for symlink bucket root, got %v", err)
	}
	if _, err := ListCandidateKeys(h.ctx, h.dirs, bkt.Name); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("expected ErrConflict from ListCandidateKeys for symlink bucket root, got %v", err)
	}
}

func TestCommitHashedCandidatesOptimisticGuardPreventsClobberAndResurrection(t *testing.T) {
	h := newScanHarness(t)

	bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "race-guard-ft",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// 1. Concurrent S3 overwrite during hashing: scanner holds stale preExisting snapshot.
	v1 := []byte("version-one-bytes")
	if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           "overwritten.txt",
		ContentLength: int64(len(v1)),
		Body:          bytes.NewReader(v1),
	}); err != nil {
		t.Fatalf("PutObject v1: %v", err)
	}
	preOverwritten, err := selectTrackedObjectOptional(h.ctx, bkt.ID, "overwritten.txt")
	if err != nil || preOverwritten == nil {
		t.Fatalf("select preOverwritten: (%v, %v)", preOverwritten, err)
	}

	// Concurrent S3 PutObject updates overwritten.txt to v2 while scanner is hashing stale bytes.
	v2 := []byte("version-two-newer-payload!")
	if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           "overwritten.txt",
		ContentLength: int64(len(v2)),
		Body:          bytes.NewReader(v2),
	}); err != nil {
		t.Fatalf("PutObject v2: %v", err)
	}

	// 2. Concurrent S3 delete during hashing: scanner holds preExisting row before DeleteObject.
	delBody := []byte("deleted-mid-hash")
	if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           "deleted.txt",
		ContentLength: int64(len(delBody)),
		Body:          bytes.NewReader(delBody),
	}); err != nil {
		t.Fatalf("PutObject deleted.txt: %v", err)
	}
	preDeleted, err := selectTrackedObjectOptional(h.ctx, bkt.ID, "deleted.txt")
	if err != nil || preDeleted == nil {
		t.Fatalf("select preDeleted: (%v, %v)", preDeleted, err)
	}
	if _, err := h.fb.DeleteObject(h.ctx, storage.DeleteObjectInput{
		Bucket: bkt.Name,
		Key:    "deleted.txt",
	}); err != nil {
		t.Fatalf("DeleteObject deleted.txt: %v", err)
	}

	// 3. Concurrent S3 create on a previously untracked key (PreExisting == nil, now exists in DB).
	createdBody := []byte("created-by-s3-mid-hash")
	if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           "raced-new.txt",
		ContentLength: int64(len(createdBody)),
		Body:          bytes.NewReader(createdBody),
	}); err != nil {
		t.Fatalf("PutObject raced-new.txt: %v", err)
	}

	staleMtime := time.Now().UTC().Add(-time.Hour).UnixNano()
	commitRes, err := commitHashedCandidates(h.ctx, h.gate, bkt.ID, []hashedCandidate{
		{
			Key:         "overwritten.txt",
			Size:        int64(len(v1)),
			MtimeNs:     staleMtime,
			MD5Hex:      md5Hex(v1),
			SHA256Hex:   sha256Hex(v1),
			ContentType: "text/plain",
			PreExisting: preOverwritten,
		},
		{
			Key:         "deleted.txt",
			Size:        int64(len(delBody)),
			MtimeNs:     staleMtime,
			MD5Hex:      md5Hex(delBody),
			SHA256Hex:   sha256Hex(delBody),
			ContentType: "text/plain",
			PreExisting: preDeleted,
		},
		{
			Key:         "raced-new.txt",
			Size:        4,
			MtimeNs:     staleMtime,
			MD5Hex:      md5Hex([]byte("old!")),
			SHA256Hex:   sha256Hex([]byte("old!")),
			ContentType: "text/plain",
			PreExisting: nil,
		},
	})
	if err != nil {
		t.Fatalf("commitHashedCandidates: %v", err)
	}
	if commitRes.Skipped != 3 || commitRes.Added != 0 || commitRes.Modified != 0 {
		t.Fatalf("expected all 3 raced candidates skipped, got %+v", commitRes)
	}

	// Verify overwritten.txt kept v2 metadata.
	gotOverwritten, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "overwritten.txt"})
	if err != nil || gotOverwritten.Size != int64(len(v2)) || gotOverwritten.ETag != md5Hex(v2) {
		t.Fatalf("overwritten.txt clobbered: obj=%+v err=%v", gotOverwritten, err)
	}
	// Verify deleted.txt was NOT resurrected as a ghost row.
	if _, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "deleted.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("deleted.txt unexpectedly resurrected, err=%v", err)
	}
	// Verify raced-new.txt kept S3 PutObject metadata.
	gotNew, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "raced-new.txt"})
	if err != nil || gotNew.Size != int64(len(createdBody)) || gotNew.ETag != md5Hex(createdBody) {
		t.Fatalf("raced-new.txt clobbered: obj=%+v err=%v", gotNew, err)
	}
}

func md5Hex(b []byte) string {
	sum := md5.Sum(b) // #nosec G401 -- S3 ETag test helper
	return hex.EncodeToString(sum[:])
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestHashCandidateOnceRetriesAtomicRenameWithIdenticalSizeAndMtime(t *testing.T) {
	h := newScanHarness(t)

	bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "inode-swap-ft",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	fixedTime := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	v1 := []byte("alpha-1111")
	v2 := []byte("bravo-2222") // identical length (10 bytes)

	target := writeDiskFile(t, h.dirs, bkt.Name, "swap.txt", v1)
	if err := os.Chtimes(target, fixedTime, fixedTime); err != nil {
		t.Fatalf("chtimes v1: %v", err)
	}

	root, err := openBucketRoot(h.dirs.BucketsDir, bkt.Name)
	if err != nil {
		t.Fatalf("openBucketRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// Simulate an atomic rename replacement with identical size and identical mtime mid-hash.
	staging := filepath.Join(h.dirs.BucketsDir, bkt.Name, ".snowy-swap.tmp")
	_, status, written, retry, err := hashCandidateOnceHooked(h.ctx, root, "swap.txt", func() {
		if wErr := os.WriteFile(staging, v2, 0o600); wErr != nil {
			t.Errorf("write staging: %v", wErr)
			return
		}
		if cErr := os.Chtimes(staging, fixedTime, fixedTime); cErr != nil {
			t.Errorf("chtimes staging: %v", cErr)
			return
		}
		if rErr := os.Rename(staging, target); rErr != nil {
			t.Errorf("rename staging -> target: %v", rErr)
		}
	})
	if err != nil {
		t.Fatalf("hashCandidateOnceHooked error: %v", err)
	}
	if !retry || status != FileActionSkipped || written != int64(len(v1)) {
		t.Fatalf("expected retry=true status=skipped on same-size/mtime inode swap, got status=%q written=%d retry=%v", status, written, retry)
	}

	// Next attempt hashes the new inode cleanly.
	cand, status, written, retry, err := hashCandidateOnce(h.ctx, root, "swap.txt")
	if err != nil {
		t.Fatalf("second hashCandidateOnce error: %v", err)
	}
	if retry || status != FileActionAdded || written != int64(len(v2)) || cand.MD5Hex != md5Hex(v2) {
		t.Fatalf("expected clean hash of v2, got cand=%+v status=%q written=%d retry=%v", cand, status, written, retry)
	}
}

func TestIntermediateSymlinkPrunedAndSkipped(t *testing.T) {
	h := newScanHarness(t)

	bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "mid-symlink-ft",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           "nested/dir/file.txt",
		Body:          strings.NewReader("tracked-data"),
		ContentLength: 12,
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	// Replace intermediate directory "nested/dir" with a symlink pointing to an outside dir
	// that contains an identically named "file.txt".
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "file.txt"), []byte("escaped-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	dirPath := filepath.Join(h.dirs.BucketsDir, bkt.Name, "nested", "dir")
	if err := os.RemoveAll(dirPath); err != nil {
		t.Fatalf("remove nested/dir: %v", err)
	}
	if err := os.Symlink(outsideDir, dirPath); err != nil {
		t.Fatalf("symlink nested/dir: %v", err)
	}

	// IndexSingleFile MUST skip paths traversing an intermediate symlink.
	idxRes, err := IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "nested/dir/file.txt")
	if err != nil {
		t.Fatalf("IndexSingleFile through symlink dir: %v", err)
	}
	if idxRes.Action != FileActionSkipped || idxRes.BytesRead != 0 {
		t.Fatalf("expected FileActionSkipped with 0 bytes read, got %+v", idxRes)
	}

	// PruneMissing MUST treat keys under a symlinked intermediate directory as missing and prune them.
	pruned, err := PruneMissing(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name)
	if err != nil {
		t.Fatalf("PruneMissing: %v", err)
	}
	if pruned != 1 {
		t.Fatalf("PruneMissing = %d, want 1", pruned)
	}
	if _, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "nested/dir/file.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("expected nested/dir/file.txt pruned from SQLite, got err=%v", err)
	}
}

func TestListCandidateKeysPageExactASCIIOrderAndBoundaries(t *testing.T) {
	h := newScanHarness(t)

	bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "paged-order-ft",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Include names that stress ASCII ordering around '/' (0x2F): '-' (0x2D) < '.' (0x2E) < '/' (0x2F) < '0' (0x30).
	files := []string{
		"a-1",
		"a.txt",
		"a/1.txt",
		"a/b-1",
		"a/b.txt",
		"a/b/c.txt",
		"a/b0",
		"a0",
		"z/deep/leaf.bin",
	}
	for _, k := range files {
		writeDiskFile(t, h.dirs, bkt.Name, k, []byte("x"))
	}
	// Plant excluded entries (.snowy* and symlinked dir/file).
	writeDiskFile(t, h.dirs, bkt.Name, ".snowy-staging/tmp", []byte("skip"))
	writeDiskFile(t, h.dirs, bkt.Name, "a/.snowy-hidden/tmp", []byte("skip"))
	if err := os.Symlink(t.TempDir(), filepath.Join(h.dirs.BucketsDir, bkt.Name, "a", "symdir")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	want, err := ListCandidateKeys(h.ctx, h.dirs, bkt.Name)
	if err != nil {
		t.Fatalf("ListCandidateKeys: %v", err)
	}
	if !slices.Equal(want, files) {
		t.Fatalf("ListCandidateKeys = %v, want %v", want, files)
	}

	// Test page sizes 1, 2, 3 (exact divisor of 9), 4, and 9 (exact full count).
	for _, pageSize := range []int{1, 2, 3, 4, 9, 20} {
		var collected []string
		cursor := ""
		pages := 0
		for {
			page, hasMore, pageErr := ListCandidateKeysPage(h.ctx, h.dirs, bkt.Name, cursor, pageSize)
			if pageErr != nil {
				t.Fatalf("pageSize=%d page %d: %v", pageSize, pages, pageErr)
			}
			pages++
			if len(page) > pageSize {
				t.Fatalf("pageSize=%d returned %d keys", pageSize, len(page))
			}
			if len(page) == 0 && hasMore {
				t.Fatalf("pageSize=%d returned empty page with hasMore=true", pageSize)
			}
			collected = append(collected, page...)
			if len(page) > 0 {
				cursor = page[len(page)-1]
			}
			if !hasMore {
				break
			}
		}
		if !slices.Equal(collected, want) {
			t.Fatalf("pageSize=%d collected %v, want %v", pageSize, collected, want)
		}
		wantPages := (len(want) + pageSize - 1) / pageSize
		if pages != wantPages {
			t.Fatalf("pageSize=%d took %d pages, want %d (no extra empty trailing page)", pageSize, pages, wantPages)
		}
	}
}

func TestOutOfBandModificationClearsStaleChecksumsAndObjectParts(t *testing.T) {
	for _, mode := range []string{"scan", "watch-single"} {
		t.Run(mode, func(t *testing.T) {
			h := newScanHarness(t)

			bkt, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        "oob-inval-" + mode,
				StorageType: storage.StorageFiletree,
			})
			if err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// Complete a 2-part checksummed multipart upload with tags and HTTP headers.
			up, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
				Bucket:            bkt.Name,
				Key:               "mp-edited.bin",
				ContentType:       "application/octet-stream",
				CacheControl:      "max-age=600",
				Tags:              map[string]string{"env": "prod"},
				ChecksumAlgorithm: storage.ChecksumCRC64NVME,
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}

			p1Data := bytes.Repeat([]byte("P"), storage.MinMultipartPartSize)
			p2Data := []byte("tail-data")
			p1, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
				Bucket:        bkt.Name,
				Key:           "mp-edited.bin",
				UploadID:      up.UploadID,
				PartNumber:    1,
				ContentLength: int64(len(p1Data)),
				Body:          bytes.NewReader(p1Data),
			})
			if err != nil {
				t.Fatalf("UploadPart 1: %v", err)
			}
			p2, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
				Bucket:        bkt.Name,
				Key:           "mp-edited.bin",
				UploadID:      up.UploadID,
				PartNumber:    2,
				ContentLength: int64(len(p2Data)),
				Body:          bytes.NewReader(p2Data),
			})
			if err != nil {
				t.Fatalf("UploadPart 2: %v", err)
			}
			completed, err := h.fb.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
				Bucket:   bkt.Name,
				Key:      "mp-edited.bin",
				UploadID: up.UploadID,
				Parts: []storage.CompletePart{
					{PartNumber: 1, ETag: p1.ETag},
					{PartNumber: 2, ETag: p2.ETag},
				},
			})
			if err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			if completed.PartsCount != 2 || !completed.Checksum.Algorithm.Valid() {
				t.Fatalf("completed multipart = parts:%d checksum:%+v, want 2 parts and checksum", completed.PartsCount, completed.Checksum)
			}

			// Modify the underlying POSIX file out-of-band on disk with new content and future mtime.
			newContent := []byte("edited-out-of-band-content")
			fullPath := filepath.Join(h.dirs.BucketsDir, bkt.Name, "mp-edited.bin")
			if err := os.WriteFile(fullPath, newContent, 0o600); err != nil {
				t.Fatalf("out-of-band WriteFile: %v", err)
			}
			future := time.Now().UTC().Add(2 * time.Minute)
			if err := os.Chtimes(fullPath, future, future); err != nil {
				t.Fatalf("Chtimes: %v", err)
			}

			if mode == "scan" {
				res, sErr := ScanBucket(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, false)
				if sErr != nil {
					t.Fatalf("ScanBucket: %v", sErr)
				}
				if res.Modified != 1 {
					t.Fatalf("ScanBucket.Modified = %d, want 1", res.Modified)
				}
			} else {
				res, iErr := IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "mp-edited.bin")
				if iErr != nil {
					t.Fatalf("IndexSingleFile: %v", iErr)
				}
				if res.Action != FileActionModified {
					t.Fatalf("IndexSingleFile.Action = %q, want modified", res.Action)
				}
			}

			// Verify stale checksum_* columns and object_parts rows were cleared while tags/headers were preserved!
			headAfter, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "mp-edited.bin"})
			if err != nil {
				t.Fatalf("HeadObject after oob edit: %v", err)
			}
			if headAfter.Checksum != (storage.ChecksumValues{}) {
				t.Fatalf("HeadObject checksum after oob edit = %+v, want empty", headAfter.Checksum)
			}
			if headAfter.PartsCount != 0 {
				t.Fatalf("HeadObject PartsCount after oob edit = %d, want 0", headAfter.PartsCount)
			}
			if headAfter.Size != int64(len(newContent)) || headAfter.ETag != md5Hex(newContent) {
				t.Fatalf("HeadObject size/etag = (%d, %q), want (%d, %q)", headAfter.Size, headAfter.ETag, len(newContent), md5Hex(newContent))
			}
			if headAfter.CacheControl != "max-age=600" || headAfter.TagCount != 1 {
				t.Fatalf("expected HTTP headers and tags preserved, got cacheControl=%q tagCount=%d", headAfter.CacheControl, headAfter.TagCount)
			}

			partsAfter, err := h.fb.ListObjectParts(h.ctx, storage.ListObjectPartsInput{Bucket: bkt.Name, Key: "mp-edited.bin"})
			if err != nil {
				t.Fatalf("ListObjectParts after oob edit: %v", err)
			}
			if partsAfter.TotalPartsCount != 0 || len(partsAfter.Parts) != 0 {
				t.Fatalf("ListObjectParts after oob edit = %+v, want 0 parts", partsAfter)
			}

			// Part 2 must now fail with ErrInvalidRange (no stale part boundary served!).
			if _, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: bkt.Name, Key: "mp-edited.bin", PartNumber: 2}); !errors.Is(err, storage.ErrInvalidRange) {
				t.Fatalf("GetObject(partNumber=2) after oob edit err = %v, want ErrInvalidRange", err)
			}

			// SQLite table check: 0 rows in object_parts for this object.
			partRowCount, err := db.SelectOne[int](h.ctx, "SELECT COUNT(*) FROM object_parts WHERE object_id = ?", headAfter.ID)
			if err != nil {
				t.Fatalf("count object_parts: %v", err)
			}
			if partRowCount != 0 {
				t.Fatalf("SQLite object_parts count = %d, want 0", partRowCount)
			}
		})
	}
}
