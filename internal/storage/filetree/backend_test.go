package filetree

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag verification in tests
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type testHarness struct {
	ctx  context.Context
	dirs layout.Dirs
	gate *sqlitex.WriterGate
	qm   *quota.Manager
	fb   *FiletreeBackend
}

func openMigratedTestApp(t *testing.T, dataDir string) (context.Context, layout.Dirs) {
	t.Helper()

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
	return ctx, dirs
}

func newTestHarness(t *testing.T, devMode bool, quotaCfg ...quota.Config) *testHarness {
	t.Helper()

	ctx, dirs := openMigratedTestApp(t, t.TempDir())
	gate := sqlitex.NewWriterGate()

	var qcfg quota.Config
	if len(quotaCfg) > 0 {
		qcfg = quotaCfg[0]
	}
	if qcfg.DBDir == "" {
		qcfg.DBDir = dirs.DBDir
	}
	if qcfg.CASDir == "" {
		qcfg.CASDir = dirs.CASDir
	}
	if qcfg.BucketsDir == "" {
		qcfg.BucketsDir = dirs.BucketsDir
	}
	qm := quota.NewManager(qcfg)

	fb, err := New(Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: devMode,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}

	return &testHarness{
		ctx:  ctx,
		dirs: dirs,
		gate: gate,
		qm:   qm,
		fb:   fb,
	}
}

func putBytes(t *testing.T, fb *FiletreeBackend, ctx context.Context, bucket, key string, data []byte, cond storage.Preconditions) (storage.Object, error) {
	t.Helper()
	return fb.PutObject(ctx, storage.PutObjectInput{
		Bucket:        bucket,
		Key:           key,
		ContentLength: int64(len(data)),
		Body:          bytes.NewReader(data),
		ContentType:   "application/octet-stream",
		Preconditions: cond,
	})
}

func readAllBody(t *testing.T, rc io.ReadCloser) []byte {
	t.Helper()
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return b
}

func md5Hex(data []byte) string {
	sum := md5.Sum(data) // #nosec G401 -- S3 ETag requires MD5
	return hex.EncodeToString(sum[:])
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func assertStagingClean(t *testing.T, bucketDir string) {
	t.Helper()
	staging := filepath.Join(bucketDir, stagingDirName)
	entries, err := os.ReadDir(staging)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", staging, err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected clean .snowy-staging, found %v", names)
	}
}

func TestBucketLifecycleAndStagingExclusion(t *testing.T) {
	h := newTestHarness(t, false)

	// Invalid bucket name & invalid storage types.
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "snowy"}); !errors.Is(err, storage.ErrInvalidBucketName) {
		t.Fatalf("CreateBucket(snowy) err = %v, want ErrInvalidBucketName", err)
	}
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "photos", StorageType: "tape"}); !errors.Is(err, storage.ErrInvalidStorageType) {
		t.Fatalf("CreateBucket(tape) err = %v, want ErrInvalidStorageType", err)
	}
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "photos", StorageType: storage.StorageCAS}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("CreateBucket(cas) err = %v, want ErrConflict", err)
	}

	b, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "photos",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket(photos): %v", err)
	}
	if b.StorageType != storage.StorageFiletree {
		t.Fatalf("StorageType = %q, want filetree", b.StorageType)
	}

	// Duplicate bucket rejected.
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "photos"}); !errors.Is(err, storage.ErrBucketAlreadyExists) {
		t.Fatalf("duplicate CreateBucket err = %v, want ErrBucketAlreadyExists", err)
	}

	// Non-filetree bucket in SQLite rejected by FiletreeBackend with ErrConflict.
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(h.ctx, db.Values{
		"name":         "cas-bucket",
		"storage_type": "cas",
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert cas bucket: %v", err)
	}
	if _, err := h.fb.GetBucket(h.ctx, "cas-bucket"); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("GetBucket(cas-bucket) err = %v, want ErrConflict", err)
	}

	// Verify .snowy-staging exists on disk and is hidden from ListObjectsV2.
	stagingInfo, err := os.Stat(filepath.Join(h.dirs.BucketsDir, "photos", stagingDirName))
	if err != nil || !stagingInfo.IsDir() {
		t.Fatalf("expected .snowy-staging dir, err=%v", err)
	}

	payload := []byte("hello posix filetree")
	obj, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "photos",
		Key:           "2026/trip.txt",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		ContentType:   "text/plain",
		UserMetadata:  map[string]string{"X-Amz-Meta-Camera": "fujifilm"},
	})
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if obj.ETag != md5Hex(payload) {
		t.Fatalf("ETag = %q, want %q", obj.ETag, md5Hex(payload))
	}
	if obj.SHA256 == nil || *obj.SHA256 != sha256Hex(payload) {
		t.Fatalf("SHA256 = %v, want %q", obj.SHA256, sha256Hex(payload))
	}
	if obj.UserMetadata["camera"] != "fujifilm" {
		t.Fatalf("UserMetadata = %#v, want camera=fujifilm", obj.UserMetadata)
	}

	diskBytes, err := os.ReadFile(filepath.Join(h.dirs.BucketsDir, "photos", "2026", "trip.txt"))
	if err != nil || !bytes.Equal(diskBytes, payload) {
		t.Fatalf("on-disk payload mismatch: err=%v got=%q", err, diskBytes)
	}

	listOut, err := h.fb.ListObjectsV2(h.ctx, storage.ListObjectsInput{Bucket: "photos"})
	if err != nil {
		t.Fatalf("ListObjectsV2: %v", err)
	}
	if len(listOut.Contents) != 1 || listOut.Contents[0].Key != "2026/trip.txt" {
		t.Fatalf("ListObjectsV2 contents = %#v", listOut.Contents)
	}

	// DeleteBucket fails while object exists.
	if err := h.fb.DeleteBucket(h.ctx, "photos"); !errors.Is(err, storage.ErrBucketNotEmpty) {
		t.Fatalf("DeleteBucket non-empty err = %v, want ErrBucketNotEmpty", err)
	}

	if _, err := h.fb.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: "photos", Key: "2026/trip.txt"}); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}

	// Empty parent directory "2026" must be pruned, while bucket root and .snowy-staging remain.
	if _, err := os.Stat(filepath.Join(h.dirs.BucketsDir, "photos", "2026")); !os.IsNotExist(err) {
		t.Fatalf("expected parent dir 2026 to be pruned, stat err=%v", err)
	}

	// Multipart upload blocks DeleteBucket too.
	up, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
		Bucket: "photos",
		Key:    "mp.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if err := h.fb.DeleteBucket(h.ctx, "photos"); !errors.Is(err, storage.ErrBucketNotEmpty) {
		t.Fatalf("DeleteBucket with upload err = %v, want ErrBucketNotEmpty", err)
	}
	if err := h.fb.AbortMultipartUpload(h.ctx, storage.AbortMultipartUploadInput{
		Bucket:   "photos",
		Key:      "mp.bin",
		UploadID: up.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}

	if err := h.fb.DeleteBucket(h.ctx, "photos"); err != nil {
		t.Fatalf("DeleteBucket empty: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.dirs.BucketsDir, "photos")); !os.IsNotExist(err) {
		t.Fatalf("expected bucket dir removed after DeleteBucket, stat err=%v", err)
	}
}

func TestSymlinkEscapeAndNameTooLong(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "sec"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	outsideDir := t.TempDir()
	secretPath := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	bucketDir := filepath.Join(h.dirs.BucketsDir, "sec")
	if err := os.Symlink(secretPath, filepath.Join(bucketDir, "escape.txt")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(bucketDir, "dirlink")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	// PutObject through symlink escape must reject with ErrInvalidKey and leave external file untouched.
	if _, err := putBytes(t, h.fb, h.ctx, "sec", "escape.txt", []byte("pwned"), storage.Preconditions{}); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("PutObject(escape.txt) err = %v, want ErrInvalidKey", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "sec", "dirlink/secret.txt", []byte("pwned"), storage.Preconditions{}); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("PutObject(dirlink/secret.txt) err = %v, want ErrInvalidKey", err)
	}
	gotSecret, err := os.ReadFile(secretPath)
	if err != nil || string(gotSecret) != "top-secret" {
		t.Fatalf("external secret modified! got=%q err=%v", gotSecret, err)
	}

	// Even if a SQLite row pointed to an escaped symlink, GetObject and HeadObject must reject with ErrInvalidKey.
	now := time.Now().UTC()
	if err := db.Table("objects").Insert(h.ctx, db.Values{
		"bucket_id":  1,
		"key":        "escape.txt",
		"size":       10,
		"etag":       "abc",
		"created_at": now,
		"updated_at": now,
	}); err != nil {
		t.Fatalf("insert escape row: %v", err)
	}
	if _, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "sec", Key: "escape.txt"}); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("GetObject(escape.txt) err = %v, want ErrInvalidKey", err)
	}
	if _, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: "sec", Key: "escape.txt"}); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("HeadObject(escape.txt) err = %v, want ErrInvalidKey", err)
	}

	// ENAMETOOLONG must map to ErrInvalidKey.
	tooLongKey := strings.Repeat("x", 5000)
	if _, err := putBytes(t, h.fb, h.ctx, "sec", tooLongKey, []byte("abc"), storage.Preconditions{}); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("PutObject(5000 chars) err = %v, want ErrInvalidKey", err)
	}
}

func TestFileVsDirectoryConflicts(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "conf"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// 1. File "a" exists -> PutObject("a/b") -> ErrConflict, "a" intact.
	if _, err := putBytes(t, h.fb, h.ctx, "conf", "a", []byte("file-a"), storage.Preconditions{}); err != nil {
		t.Fatalf("PutObject(a): %v", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "conf", "a/b", []byte("child"), storage.Preconditions{}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("PutObject(a/b) err = %v, want ErrConflict", err)
	}
	if _, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{Bucket: "conf", Key: "a/b"}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("CreateMultipartUpload(a/b) err = %v, want ErrConflict", err)
	}
	got, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "conf", Key: "a"})
	if err != nil {
		t.Fatalf("GetObject(a): %v", err)
	}
	if body := readAllBody(t, got.Body); string(body) != "file-a" {
		t.Fatalf("file a corrupted: %q", body)
	}

	// 2. "dir/child" exists -> PutObject("dir") & DeleteObject("dir") -> ErrConflict.
	if _, err := putBytes(t, h.fb, h.ctx, "conf", "dir/child", []byte("child-data"), storage.Preconditions{}); err != nil {
		t.Fatalf("PutObject(dir/child): %v", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "conf", "dir", []byte("overwrite-dir"), storage.Preconditions{}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("PutObject(dir) err = %v, want ErrConflict", err)
	}
	if _, err := h.fb.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: "conf", Key: "dir"}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("DeleteObject(dir) err = %v, want ErrConflict", err)
	}

	// 3. RenameObject targeting an existing directory returns 409 Conflict immediately without backing up dir.
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket:    "conf",
		SourceKey: "a",
		DestKey:   "dir",
	}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("RenameObject(a -> dir) err = %v, want ErrConflict", err)
	}
	// RenameObject targeting a path under an existing regular file returns 409 Conflict.
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket:    "conf",
		SourceKey: "dir/child",
		DestKey:   "a/sub",
	}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("RenameObject(dir/child -> a/sub) err = %v, want ErrConflict", err)
	}

	assertStagingClean(t, filepath.Join(h.dirs.BucketsDir, "conf"))
}

func TestCorruptedAndMissingFileOnDisk(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "corrupt"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	if _, err := putBytes(t, h.fb, h.ctx, "corrupt", "gone.txt", []byte("bye"), storage.Preconditions{}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if err := os.Remove(filepath.Join(h.dirs.BucketsDir, "corrupt", "gone.txt")); err != nil {
		t.Fatalf("os.Remove: %v", err)
	}

	if _, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "corrupt", Key: "gone.txt"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject missing file err = %v, want ErrCorruptedObject", err)
	}
	if _, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: "corrupt", Key: "gone.txt"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("HeadObject missing file err = %v, want ErrCorruptedObject", err)
	}

	if _, err := putBytes(t, h.fb, h.ctx, "corrupt", "bitrot.txt", []byte("good"), storage.Preconditions{}); err != nil {
		t.Fatalf("PutObject(bitrot): %v", err)
	}
	if _, err := db.Exec(h.ctx, "UPDATE objects SET corrupted_at = ? WHERE key = ?", time.Now().UTC(), "bitrot.txt"); err != nil {
		t.Fatalf("set corrupted_at: %v", err)
	}
	if _, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "corrupt", Key: "bitrot.txt"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject corrupted row err = %v, want ErrCorruptedObject", err)
	}
}

func TestConcurrentPerKeyLockingAndPreconditions(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "race"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	const workers = 12
	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins atomic.Int32
	var precondFails atomic.Int32
	var winnerPayload []byte
	var winMu sync.Mutex

	for i := range workers {
		wg.Go(func() {
			<-start
			payload := fmt.Appendf(nil, "worker-%02d-payload", i)
			_, err := putBytes(t, h.fb, h.ctx, "race", "contested.txt", payload, storage.Preconditions{IfNoneMatch: "*"})
			if err == nil {
				wins.Add(1)
				winMu.Lock()
				winnerPayload = payload
				winMu.Unlock()
				return
			}
			if errors.Is(err, storage.ErrPreconditionFailed) {
				precondFails.Add(1)
				return
			}
			t.Errorf("unexpected error from worker %d: %v", i, err)
		})
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || precondFails.Load() != workers-1 {
		t.Fatalf("wins=%d precondFails=%d, want 1 and %d", wins.Load(), precondFails.Load(), workers-1)
	}

	got, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "race", Key: "contested.txt"})
	if err != nil {
		t.Fatalf("GetObject(contested.txt): %v", err)
	}
	gotBytes := readAllBody(t, got.Body)
	if !bytes.Equal(gotBytes, winnerPayload) || got.Object.ETag != md5Hex(winnerPayload) {
		t.Fatalf("winner mismatch: got=%q etag=%q want=%q", gotBytes, got.Object.ETag, winnerPayload)
	}

	// Verify If-Match, If-None-Match (read 304 vs write 412), If-Modified-Since, If-Unmodified-Since.
	if _, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{
		Bucket:        "race",
		Key:           "contested.txt",
		Preconditions: storage.Preconditions{IfNoneMatch: `"` + got.Object.ETag + `"`},
	}); !errors.Is(err, storage.ErrNotModified) {
		t.Fatalf("GetObject IfNoneMatch err = %v, want ErrNotModified", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "race", "contested.txt", []byte("wrong-etag"), storage.Preconditions{IfMatch: "deadbeef"}); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("PutObject wrong IfMatch err = %v, want ErrPreconditionFailed", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "race", "contested.txt", []byte("right-etag"), storage.Preconditions{IfMatch: got.Object.ETag}); err != nil {
		t.Fatalf("PutObject matching IfMatch err = %v", err)
	}

	// Hammer concurrent unconditional PutObject + RenameObject + DeleteObject on nested keys under -race.
	var opsWG sync.WaitGroup
	for w := range 6 {
		opsWG.Go(func() {
			for step := range 10 {
				key := fmt.Sprintf("dir/k-%d", step%3)
				data := fmt.Appendf(nil, "w%d-s%d", w, step)
				_, _ = putBytes(t, h.fb, h.ctx, "race", key, data, storage.Preconditions{})
				if step%2 == 0 {
					_, _ = h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
						Bucket:    "race",
						SourceKey: key,
						DestKey:   fmt.Sprintf("dir/moved-%d", step%2),
					})
				} else {
					_, _ = h.fb.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: "race", Key: key})
				}
			}
		})
	}
	opsWG.Wait()
	assertStagingClean(t, filepath.Join(h.dirs.BucketsDir, "race"))
}

func TestMultipartAssemblyValidationAndCleanup(t *testing.T) {
	h := newTestHarness(t, false)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "mp-bucket"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	up, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
		Bucket:       "mp-bucket",
		Key:          "big/archive.bin",
		ContentType:  "application/x-tar",
		UserMetadata: map[string]string{"owner": "ben"},
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	part1 := bytes.Repeat([]byte("A"), storage.MinMultipartPartSize)
	part2Unused := bytes.Repeat([]byte("U"), 1024)
	part3 := []byte("tail-bytes-12345")

	// Reject out-of-range part numbers.
	if _, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID, PartNumber: 0,
		ContentLength: 1, Body: bytes.NewReader([]byte("x")),
	}); !errors.Is(err, storage.ErrInvalidPart) {
		t.Fatalf("UploadPart(0) err = %v, want ErrInvalidPart", err)
	}
	if _, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID, PartNumber: 10001,
		ContentLength: 1, Body: bytes.NewReader([]byte("x")),
	}); !errors.Is(err, storage.ErrInvalidPart) {
		t.Fatalf("UploadPart(10001) err = %v, want ErrInvalidPart", err)
	}

	p1, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID, PartNumber: 1,
		ContentLength: int64(len(part1)), Body: bytes.NewReader(part1),
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	// Upload part 2, then overwrite part 2 to verify staged_bytes + bak cleanup.
	if _, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID, PartNumber: 2,
		ContentLength: 10, Body: bytes.NewReader([]byte("0123456789")),
	}); err != nil {
		t.Fatalf("UploadPart 2 initial: %v", err)
	}
	p2, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID, PartNumber: 2,
		ContentLength: int64(len(part2Unused)), Body: bytes.NewReader(part2Unused),
	})
	if err != nil {
		t.Fatalf("UploadPart 2 overwrite: %v", err)
	}
	p3, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID, PartNumber: 3,
		ContentLength: int64(len(part3)), Body: bytes.NewReader(part3),
	})
	if err != nil {
		t.Fatalf("UploadPart 3: %v", err)
	}

	// ListParts pagination.
	max2 := 2
	lp1, err := h.fb.ListParts(h.ctx, storage.ListPartsInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID, MaxParts: &max2,
	})
	if err != nil || !lp1.IsTruncated || len(lp1.Parts) != 2 || lp1.NextPartNumberMarker != 2 {
		t.Fatalf("ListParts page 1 = %+v, err=%v", lp1, err)
	}
	lp2, err := h.fb.ListParts(h.ctx, storage.ListPartsInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID, PartNumberMarker: lp1.NextPartNumberMarker, MaxParts: &max2,
	})
	if err != nil || lp2.IsTruncated || len(lp2.Parts) != 1 || lp2.Parts[0].PartNumber != 3 {
		t.Fatalf("ListParts page 2 = %+v, err=%v", lp2, err)
	}

	// Validation errors: EntityTooSmall (part 2 < 5 MiB used as non-final), InvalidPartOrder, ETag mismatch.
	if _, err := h.fb.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 2, ETag: p2.ETag},
			{PartNumber: 3, ETag: p3.ETag},
		},
	}); !errors.Is(err, storage.ErrEntityTooSmall) {
		t.Fatalf("CompleteMultipartUpload small non-final err = %v, want ErrEntityTooSmall", err)
	}
	if _, err := h.fb.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 3, ETag: p3.ETag},
			{PartNumber: 1, ETag: p1.ETag},
		},
	}); !errors.Is(err, storage.ErrInvalidPartOrder) {
		t.Fatalf("CompleteMultipartUpload non-ascending err = %v, want ErrInvalidPartOrder", err)
	}
	if _, err := h.fb.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: "00000000000000000000000000000000"},
			{PartNumber: 3, ETag: p3.ETag},
		},
	}); !errors.Is(err, storage.ErrInvalidPart) {
		t.Fatalf("CompleteMultipartUpload bad ETag err = %v, want ErrInvalidPart", err)
	}

	// Complete using [1, 3] (leaving part 2 unused -> must be cleaned up & logical_bytes adjusted).
	obj, err := h.fb.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bucket",
		Key:      "big/archive.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: `"` + p1.ETag + `"`},
			{PartNumber: 3, ETag: p3.ETag},
		},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	wantBytes := append(append([]byte(nil), part1...), part3...)
	wantETag, _ := storage.ComputeMultipartETag([]string{p1.ETag, p3.ETag})
	if obj.ETag != wantETag || obj.Size != int64(len(wantBytes)) {
		t.Fatalf("completed obj mismatch: size=%d (want %d) etag=%q (want %q)", obj.Size, len(wantBytes), obj.ETag, wantETag)
	}
	if obj.SHA256 == nil || *obj.SHA256 != sha256Hex(wantBytes) {
		t.Fatalf("completed SHA256 mismatch: %v", obj.SHA256)
	}

	gotOut, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "mp-bucket", Key: "big/archive.bin"})
	if err != nil {
		t.Fatalf("GetObject completed: %v", err)
	}
	if gotData := readAllBody(t, gotOut.Body); !bytes.Equal(gotData, wantBytes) {
		t.Fatalf("concatenated data mismatch: len=%d want=%d", len(gotData), len(wantBytes))
	}

	b, err := h.fb.GetBucket(h.ctx, "mp-bucket")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if b.LogicalBytes != int64(len(wantBytes)) || b.ObjectCount != 1 {
		t.Fatalf("bucket counters = (%d, %d), want (%d, 1)", b.LogicalBytes, b.ObjectCount, len(wantBytes))
	}
	assertStagingClean(t, filepath.Join(h.dirs.BucketsDir, "mp-bucket"))
}

func TestRenameObjectRollbackAndDirtyScanFallback(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "ren"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	srcData := []byte("source-payload")
	dstData := []byte("destination-original-payload")
	if _, err := putBytes(t, h.fb, h.ctx, "ren", "nested/src.txt", srcData, storage.Preconditions{}); err != nil {
		t.Fatalf("put src: %v", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "ren", "dst.txt", dstData, storage.Preconditions{}); err != nil {
		t.Fatalf("put dst: %v", err)
	}

	// Self-rename is precondition-checked no-op.
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket: "ren", SourceKey: "nested/src.txt", DestKey: "nested/src.txt",
		SourcePreconditions: storage.Preconditions{IfMatch: md5Hex(srcData)},
	}); err != nil {
		t.Fatalf("self-rename: %v", err)
	}
	// Cross-bucket & versionId rejected.
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket: "ren", SourceBucket: "other", SourceKey: "nested/src.txt", DestKey: "x.txt",
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("cross-bucket rename err = %v, want ErrInvalidArgument", err)
	}
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket: "ren", SourceKey: "nested/src.txt", DestKey: "x.txt", SourceVersionID: "v1",
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("versionId rename err = %v, want ErrInvalidArgument", err)
	}

	// 1. Inject SQLite failure via real SQLite trigger on objects UPDATE (both new target & overwrite target).
	if _, err := db.Exec(h.ctx, `
		CREATE TRIGGER fail_object_rename_update
		BEFORE UPDATE ON objects
		BEGIN
			SELECT RAISE(ABORT, 'injected sqlite commit failure');
		END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	// Rollback when renaming onto new key.
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket: "ren", SourceKey: "nested/src.txt", DestKey: "fresh/moved.txt",
	}); err == nil {
		t.Fatal("expected RenameObject to fail due to SQLite trigger")
	}
	if got, err := os.ReadFile(filepath.Join(h.dirs.BucketsDir, "ren", "nested", "src.txt")); err != nil || !bytes.Equal(got, srcData) {
		t.Fatalf("src not rolled back cleanly: err=%v data=%q", err, got)
	}
	if _, err := os.Stat(filepath.Join(h.dirs.BucketsDir, "ren", "fresh", "moved.txt")); !os.IsNotExist(err) {
		t.Fatalf("new dst should not exist after rollback, stat err=%v", err)
	}

	// Rollback when renaming onto existing regular file dst.txt.
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket: "ren", SourceKey: "nested/src.txt", DestKey: "dst.txt",
	}); err == nil {
		t.Fatal("expected RenameObject overwrite to fail due to SQLite trigger")
	}
	if got, err := os.ReadFile(filepath.Join(h.dirs.BucketsDir, "ren", "nested", "src.txt")); err != nil || !bytes.Equal(got, srcData) {
		t.Fatalf("src not rolled back on overwrite: err=%v data=%q", err, got)
	}
	if got, err := os.ReadFile(filepath.Join(h.dirs.BucketsDir, "ren", "dst.txt")); err != nil || !bytes.Equal(got, dstData) {
		t.Fatalf("dst backup not restored on overwrite: err=%v data=%q", err, got)
	}
	assertStagingClean(t, filepath.Join(h.dirs.BucketsDir, "ren"))

	b, err := h.fb.GetBucket(h.ctx, "ren")
	if err != nil || b.DirtyScan {
		t.Fatalf("expected dirty_scan=false after clean rollback, got %v (err=%v)", b.DirtyScan, err)
	}

	// Drop trigger and test dirty_scan fallback when reverse rename fails (with canceled ctx!).
	if _, err := db.Exec(h.ctx, "DROP TRIGGER fail_object_rename_update"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	h.fb.testBeforeRenameCommit = func(context.Context) error {
		return errors.New("injected hook failure")
	}
	h.fb.testFailReverseRename = true

	cancelCtx, cancel := context.WithCancel(h.ctx)
	cancel()
	_ = cancelCtx
	// Use live ctx for SQLite write up to hook, or cancel right inside hook:
	cctx, ccancel := context.WithCancel(h.ctx)
	h.fb.testBeforeRenameCommit = func(context.Context) error {
		ccancel()
		return errors.New("injected hook failure with canceled ctx")
	}
	if _, err := h.fb.RenameObject(cctx, storage.RenameObjectInput{
		Bucket: "ren", SourceKey: "nested/src.txt", DestKey: "dst.txt",
	}); err == nil {
		t.Fatal("expected RenameObject to fail")
	}
	b, err = h.fb.GetBucket(h.ctx, "ren")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if !b.DirtyScan {
		t.Fatal("expected buckets.dirty_scan = true after failed rollback")
	}

	// Reset hooks and verify clean overwrite rename + parent dir pruning.
	h.fb.testBeforeRenameCommit = nil
	h.fb.testFailReverseRename = false
	if _, err := putBytes(t, h.fb, h.ctx, "ren", "nested/src2.txt", []byte("v2"), storage.Preconditions{}); err != nil {
		t.Fatalf("put src2: %v", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "ren", "target/final.txt", []byte("old-target"), storage.Preconditions{}); err != nil {
		t.Fatalf("put target: %v", err)
	}
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket: "ren", SourceKey: "nested/src2.txt", DestKey: "target/final.txt",
	}); err != nil {
		t.Fatalf("RenameObject clean overwrite: %v", err)
	}
	if _, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: "ren", Key: "nested/src2.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("expected old key missing, got err=%v", err)
	}
}

func TestCopyObjectUploadPartCopyAndListing(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "srcb"}); err != nil {
		t.Fatalf("CreateBucket(srcb): %v", err)
	}
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "dstb", MaxObjects: 2}); err != nil {
		t.Fatalf("CreateBucket(dstb): %v", err)
	}

	keys := []string{"a/1.txt", "a/2.txt", "a0.txt", "b.txt"}
	for _, k := range keys {
		if _, err := putBytes(t, h.fb, h.ctx, "srcb", k, []byte("payload-"+k), storage.Preconditions{}); err != nil {
			t.Fatalf("put %s: %v", k, err)
		}
	}

	// Listing with Delimiter="/" and MaxKeys=1 across pages must not skip a0.txt or duplicate a/.
	max1 := 1
	p1, err := h.fb.ListObjectsV2(h.ctx, storage.ListObjectsInput{Bucket: "srcb", Delimiter: "/", MaxKeys: &max1})
	if err != nil || !p1.IsTruncated || len(p1.CommonPrefixes) != 1 || p1.CommonPrefixes[0].Prefix != "a/" {
		t.Fatalf("page1 = %+v, err=%v", p1, err)
	}
	p2, err := h.fb.ListObjectsV2(h.ctx, storage.ListObjectsInput{Bucket: "srcb", Delimiter: "/", ContinuationToken: p1.NextContinuationToken, MaxKeys: &max1})
	if err != nil || !p2.IsTruncated || len(p2.Contents) != 1 || p2.Contents[0].Key != "a0.txt" {
		t.Fatalf("page2 = %+v, err=%v", p2, err)
	}
	p3, err := h.fb.ListObjectsV2(h.ctx, storage.ListObjectsInput{Bucket: "srcb", Delimiter: "/", ContinuationToken: p2.NextContinuationToken, MaxKeys: &max1})
	if err != nil || p3.IsTruncated || len(p3.Contents) != 1 || p3.Contents[0].Key != "b.txt" {
		t.Fatalf("page3 = %+v, err=%v", p3, err)
	}

	// CopyObject into dstb (accepting SourceVersionID="null", returning ErrNoSuchVersion on non-"null") + Range GET + 0-byte Range GET 416.
	if _, err := h.fb.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "srcb", SourceKey: "a/1.txt", SourceVersionID: "v1",
		DestBucket: "dstb", DestKey: "copied.txt",
	}); !errors.Is(err, storage.ErrNoSuchVersion) {
		t.Fatalf("CopyObject(SourceVersionID=v1) err = %v, want ErrNoSuchVersion", err)
	}
	if _, err := h.fb.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "srcb", SourceKey: "a/1.txt", SourceVersionID: "null",
		DestBucket: "dstb", DestKey: "copied.txt",
	}); err != nil {
		t.Fatalf("CopyObject(SourceVersionID=null): %v", err)
	}
	rangeOut, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{
		Bucket: "dstb", Key: "copied.txt",
		Range: &storage.ByteRange{Start: 0, End: 6},
	})
	if err != nil || rangeOut.StatusCode != http.StatusPartialContent {
		t.Fatalf("Range GET = %+v, err=%v", rangeOut, err)
	}
	if b := readAllBody(t, rangeOut.Body); string(b) != "payload" {
		t.Fatalf("Range GET body = %q, want payload", b)
	}

	// 0-byte object rejects Range GET with 416 InvalidRange.
	if _, err := putBytes(t, h.fb, h.ctx, "dstb", "empty.txt", nil, storage.Preconditions{}); err != nil {
		t.Fatalf("put empty: %v", err)
	}
	if _, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{
		Bucket: "dstb", Key: "empty.txt",
		Range: &storage.ByteRange{Start: 0, End: 0},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("0-byte Range GET err = %v, want ErrInvalidRange", err)
	}

	// MaxObjects=2 ceiling hit by new CopyObject, but overwrite succeeds.
	if _, err := h.fb.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "srcb", SourceKey: "b.txt",
		DestBucket: "dstb", DestKey: "third.txt",
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("CopyObject over max_objects err = %v, want ErrQuotaExceeded", err)
	}

	// UploadPartCopy with range + SourceVersionID="null" + suffix/open-ended range rejection.
	up, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
		Bucket: "dstb", Key: "copied.txt",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if _, err := h.fb.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket: "srcb", SourceKey: "a/1.txt", SourceVersionID: "v1",
		DestBucket: "dstb", DestKey: "copied.txt",
		UploadID: up.UploadID, PartNumber: 1,
	}); !errors.Is(err, storage.ErrNoSuchVersion) {
		t.Fatalf("UploadPartCopy(SourceVersionID=v1) err = %v, want ErrNoSuchVersion", err)
	}
	if _, err := h.fb.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket: "srcb", SourceKey: "a/1.txt",
		DestBucket: "dstb", DestKey: "copied.txt",
		UploadID: up.UploadID, PartNumber: 1,
		CopySourceRange: &storage.ByteRange{Suffix: 3, End: -1},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("UploadPartCopy(suffix range) err = %v, want ErrInvalidRange", err)
	}
	if _, err := h.fb.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket: "srcb", SourceKey: "a/1.txt",
		DestBucket: "dstb", DestKey: "copied.txt",
		UploadID: up.UploadID, PartNumber: 1,
		CopySourceRange: &storage.ByteRange{Start: 0, End: -1},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("UploadPartCopy(open-ended range) err = %v, want ErrInvalidRange", err)
	}
	part, err := h.fb.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket: "srcb", SourceKey: "a/1.txt", SourceVersionID: "null",
		DestBucket: "dstb", DestKey: "copied.txt",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 8, End: 14},
	})
	if err != nil {
		t.Fatalf("UploadPartCopy: %v", err)
	}
	if _, err := h.fb.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
		Bucket: "dstb", Key: "copied.txt", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: part.ETag}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload overwrite at max_objects: %v", err)
	}
	finalOut, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "dstb", Key: "copied.txt"})
	if err != nil {
		t.Fatalf("GetObject copied.txt: %v", err)
	}
	if data := readAllBody(t, finalOut.Body); string(data) != "a/1.txt" {
		t.Fatalf("UploadPartCopy result = %q, want a/1.txt", data)
	}

	// MaxKeys = 0 returns empty non-truncated output.
	zero := 0
	zOut, err := h.fb.ListObjectsV2(h.ctx, storage.ListObjectsInput{Bucket: "srcb", MaxKeys: &zero})
	if err != nil || zOut.IsTruncated || zOut.KeyCount != 0 {
		t.Fatalf("MaxKeys=0 out = %+v, err=%v", zOut, err)
	}
}

func TestQuotaAndListMultipartUploads(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:       "qbucket",
		MaxBytes:   100,
		MaxObjects: 1,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Unknown-length upload exceeding max_bytes aborts mid-stream and cleans up staging.
	if _, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "qbucket",
		Key:           "too-big.bin",
		ContentLength: -1,
		Body:          bytes.NewReader(bytes.Repeat([]byte("z"), 150)),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("unknown-length over max_bytes err = %v, want ErrQuotaExceeded", err)
	}
	assertStagingClean(t, filepath.Join(h.dirs.BucketsDir, "qbucket"))

	// Write 60-byte object (hits max_objects = 1).
	if _, err := putBytes(t, h.fb, h.ctx, "qbucket", "k1.bin", bytes.Repeat([]byte("a"), 60), storage.Preconditions{}); err != nil {
		t.Fatalf("put k1: %v", err)
	}
	// New key fails max_objects.
	if _, err := putBytes(t, h.fb, h.ctx, "qbucket", "k2.bin", []byte("x"), storage.Preconditions{}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("new key at max_objects err = %v, want ErrQuotaExceeded", err)
	}
	// Overwrite existing key succeeds at max_objects = 1 and at exact max_bytes = 100 ceiling.
	if _, err := putBytes(t, h.fb, h.ctx, "qbucket", "k1.bin", bytes.Repeat([]byte("c"), 100), storage.Preconditions{}); err != nil {
		t.Fatalf("overwrite to exact 100B ceiling err = %v", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "qbucket", "k1.bin", bytes.Repeat([]byte("d"), 100), storage.Preconditions{}); err != nil {
		t.Fatalf("overwrite 100B at 100B ceiling err = %v", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "qbucket", "k1.bin", bytes.Repeat([]byte("e"), 101), storage.Preconditions{}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("overwrite 101B at 100B ceiling err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "qbucket", "k1.bin", bytes.Repeat([]byte("b"), 40), storage.Preconditions{}); err != nil {
		t.Fatalf("overwrite at max_objects err = %v", err)
	}
	// RenameObject succeeds at max_objects = 1.
	if _, err := h.fb.RenameObject(h.ctx, storage.RenameObjectInput{
		Bucket: "qbucket", SourceKey: "k1.bin", DestKey: "k1-renamed.bin",
	}); err != nil {
		t.Fatalf("RenameObject at max_objects err = %v", err)
	}

	// ListMultipartUploads pagination & delimiter grouping.
	for _, k := range []string{"dir/u1", "dir/u2", "z/u3"} {
		if _, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
			Bucket: "qbucket", Key: k,
		}); err != nil {
			t.Fatalf("CreateMultipartUpload(%s): %v", k, err)
		}
	}
	max1 := 1
	u1, err := h.fb.ListMultipartUploads(h.ctx, storage.ListMultipartUploadsInput{
		Bucket: "qbucket", Delimiter: "/", MaxUploads: &max1,
	})
	if err != nil || !u1.IsTruncated || len(u1.CommonPrefixes) != 1 || u1.CommonPrefixes[0].Prefix != "dir/" {
		t.Fatalf("ListMultipartUploads p1 = %+v, err=%v", u1, err)
	}
	u2, err := h.fb.ListMultipartUploads(h.ctx, storage.ListMultipartUploadsInput{
		Bucket: "qbucket", Delimiter: "/", KeyMarker: u1.NextKeyMarker, UploadIDMarker: u1.NextUploadIDMarker, MaxUploads: &max1,
	})
	if err != nil || u2.IsTruncated || len(u2.CommonPrefixes) != 1 || u2.CommonPrefixes[0].Prefix != "z/" {
		t.Fatalf("ListMultipartUploads p2 = %+v, err=%v", u2, err)
	}
}

func TestFiletreeSymlinkBucketRootRejected(t *testing.T) {
	h := newTestHarness(t, true)
	outsideDir := t.TempDir()
	sentinel := filepath.Join(outsideDir, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFile sentinel: %v", err)
	}
	if err := os.MkdirAll(h.dirs.BucketsDir, layout.DirMode); err != nil {
		t.Fatalf("MkdirAll buckets: %v", err)
	}

	// 1. Pre-existing symlink at buckets/<name> must be rejected by CreateBucket.
	symCreate := filepath.Join(h.dirs.BucketsDir, "sym-create")
	if err := os.Symlink(outsideDir, symCreate); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "sym-create",
		StorageType: storage.StorageFiletree,
	}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("CreateBucket on symlink err = %v, want ErrConflict", err)
	}
	if _, err := h.fb.GetBucket(h.ctx, "sym-create"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("rolled-back bucket lookup err = %v, want ErrNoSuchBucket", err)
	}

	// 2. Replacing an existing bucket directory with a symlink must be rejected on operations.
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "sym-swap", StorageType: storage.StorageFiletree}); err != nil {
		t.Fatalf("CreateBucket sym-swap: %v", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "sym-swap", "sentinel.txt", []byte("orig"), storage.Preconditions{}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	swapPath := filepath.Join(h.dirs.BucketsDir, "sym-swap")
	if err := os.RemoveAll(swapPath); err != nil {
		t.Fatalf("RemoveAll swapPath: %v", err)
	}
	if err := os.Symlink(outsideDir, swapPath); err != nil {
		t.Fatalf("Symlink swapPath: %v", err)
	}

	if _, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "sym-swap", Key: "sentinel.txt"}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("GetObject via symlinked bucket root err = %v, want ErrConflict", err)
	}
	if _, err := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: "sym-swap", Key: "sentinel.txt"}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("HeadObject via symlinked bucket root err = %v, want ErrConflict", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "sym-swap", "escape.txt", []byte("bad"), storage.Preconditions{}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("PutObject via symlinked bucket root err = %v, want ErrConflict", err)
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "escape.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlinked bucket root wrote outside target dir!")
	}
}

func TestFiletreeMultipartCompletionQuotaAndFailedPartPreservation(t *testing.T) {
	// DiskMaxBytes fits part 1 (5 MiB) + part 2 (64B), but NOT an additional 5 MiB + 64B concatenated temp file.
	diskCap := int64(storage.MinMultipartPartSize) + 1024
	h := newTestHarness(t, true, quota.Config{DiskMaxBytes: diskCap})
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "mp-cap", StorageType: storage.StorageFiletree}); err != nil {
		t.Fatalf("CreateBucket mp-cap: %v", err)
	}

	up, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-cap",
		Key:    "big.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	part1 := bytes.Repeat([]byte("1"), storage.MinMultipartPartSize)
	p1, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket:        "mp-cap",
		Key:           "big.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(part1)),
		Body:          bytes.NewReader(part1),
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}

	// A failed part 2 (short body mismatch) must preserve previously committed part 1.
	if _, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket:        "mp-cap",
		Key:           "big.bin",
		UploadID:      up.UploadID,
		PartNumber:    2,
		ContentLength: 64,
		Body:          bytes.NewReader([]byte("too-short")),
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("UploadPart 2 short body err = %v, want ErrInvalidArgument", err)
	}

	part2 := bytes.Repeat([]byte("2"), 64)
	p2, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket:        "mp-cap",
		Key:           "big.bin",
		UploadID:      up.UploadID,
		PartNumber:    2,
		ContentLength: int64(len(part2)),
		Body:          bytes.NewReader(part2),
	})
	if err != nil {
		t.Fatalf("UploadPart 2 valid: %v", err)
	}

	// Completing requires temporary concatenation of 5 MiB + 64B, exceeding DiskMaxBytes.
	if _, err := h.fb.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-cap",
		Key:      "big.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: p1.ETag},
			{PartNumber: 2, ETag: p2.ETag},
		},
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("CompleteMultipartUpload over DiskMaxBytes err = %v, want ErrQuotaExceeded", err)
	}

	// Verify part 1 and part 2 are still intact on disk so aborting cleans up cleanly.
	if err := h.fb.AbortMultipartUpload(h.ctx, storage.AbortMultipartUploadInput{
		Bucket:   "mp-cap",
		Key:      "big.bin",
		UploadID: up.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	assertStagingClean(t, filepath.Join(h.dirs.BucketsDir, "mp-cap"))

	// Now verify that when DiskMaxBytes allows temp concatenation, failed part 2 does NOT break completion.
	h2 := newTestHarness(t, true, quota.Config{DiskMaxBytes: 3 * int64(storage.MinMultipartPartSize)})
	if _, err := h2.fb.CreateBucket(h2.ctx, storage.CreateBucketInput{Name: "mp-ok", StorageType: storage.StorageFiletree}); err != nil {
		t.Fatalf("CreateBucket mp-ok: %v", err)
	}
	up2, err := h2.fb.CreateMultipartUpload(h2.ctx, storage.CreateMultipartUploadInput{Bucket: "mp-ok", Key: "ok.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload h2: %v", err)
	}
	p1Ok, err := h2.fb.UploadPart(h2.ctx, storage.UploadPartInput{
		Bucket: "mp-ok", Key: "ok.bin", UploadID: up2.UploadID, PartNumber: 1,
		ContentLength: int64(len(part1)), Body: bytes.NewReader(part1),
	})
	if err != nil {
		t.Fatalf("UploadPart 1 h2: %v", err)
	}
	if _, err := h2.fb.UploadPart(h2.ctx, storage.UploadPartInput{
		Bucket: "mp-ok", Key: "ok.bin", UploadID: up2.UploadID, PartNumber: 2,
		ContentLength: 64, Body: bytes.NewReader([]byte("short")),
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("UploadPart 2 fail h2 err = %v, want ErrInvalidArgument", err)
	}
	p2Ok, err := h2.fb.UploadPart(h2.ctx, storage.UploadPartInput{
		Bucket: "mp-ok", Key: "ok.bin", UploadID: up2.UploadID, PartNumber: 2,
		ContentLength: int64(len(part2)), Body: bytes.NewReader(part2),
	})
	if err != nil {
		t.Fatalf("UploadPart 2 retry h2: %v", err)
	}
	if _, err := h2.fb.CompleteMultipartUpload(h2.ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-ok", Key: "ok.bin", UploadID: up2.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: p1Ok.ETag}, {PartNumber: 2, ETag: p2Ok.ETag}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload h2 after failed part retry: %v", err)
	}
}

type blockingReader struct {
	first    []byte
	rest     []byte
	sentInit bool
	started  chan struct{}
	release  <-chan struct{}
	offset   int
}

func (r *blockingReader) Read(p []byte) (int, error) {
	if !r.sentInit {
		r.sentInit = true
		n := copy(p, r.first)
		r.first = r.first[n:]
		if len(r.first) == 0 {
			close(r.started)
			<-r.release
		}
		return n, nil
	}
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	if r.offset >= len(r.rest) {
		return 0, io.EOF
	}
	n := copy(p, r.rest[r.offset:])
	r.offset += n
	return n, nil
}

func TestFiletreeConcurrentOverlappingUploadPartNoDeadlock(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "mp-race"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	up, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-race",
		Key:    "overlap.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	partAFirst := []byte("AAAA")
	partARest := bytes.Repeat([]byte("A"), storage.MinMultipartPartSize-len(partAFirst))
	partB := bytes.Repeat([]byte("B"), storage.MinMultipartPartSize)
	part2Data := []byte("tail-part-2")

	slowReader := &blockingReader{
		first:   partAFirst,
		rest:    partARest,
		started: started,
		release: release,
	}

	type uploadRes struct {
		part storage.MultipartPart
		err  error
	}
	aDone := make(chan uploadRes, 1)
	go func() {
		p, uErr := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
			Bucket:        "mp-race",
			Key:           "overlap.bin",
			UploadID:      up.UploadID,
			PartNumber:    1,
			ContentLength: storage.MinMultipartPartSize,
			Body:          slowReader,
		})
		aDone <- uploadRes{part: p, err: uErr}
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first UploadPart to begin streaming")
	}

	// While goroutine A is mid-stream on part 1 of uploadID, overlapping retries
	// on part 1 AND parallel uploads on part 2 of the SAME uploadID MUST complete
	// without deadlocking on uploadLock.
	bDone := make(chan uploadRes, 1)
	go func() {
		p, uErr := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
			Bucket:        "mp-race",
			Key:           "overlap.bin",
			UploadID:      up.UploadID,
			PartNumber:    1,
			ContentLength: int64(len(partB)),
			Body:          bytes.NewReader(partB),
		})
		bDone <- uploadRes{part: p, err: uErr}
	}()

	select {
	case resB := <-bDone:
		if resB.err != nil {
			close(release)
			t.Fatalf("overlapping UploadPart 1 (B) failed: %v", resB.err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("deadlock: overlapping UploadPart 1 blocked while first UploadPart was streaming")
	}

	part2, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket:        "mp-race",
		Key:           "overlap.bin",
		UploadID:      up.UploadID,
		PartNumber:    2,
		ContentLength: int64(len(part2Data)),
		Body:          bytes.NewReader(part2Data),
	})
	if err != nil {
		close(release)
		t.Fatalf("parallel UploadPart 2 failed: %v", err)
	}

	close(release)
	resA := <-aDone
	if resA.err != nil {
		t.Fatalf("first UploadPart 1 (A) failed after release: %v", resA.err)
	}

	// Completing with the last-committed part 1 (A) + part 2 succeeds and preserves exact bytes.
	if _, err := h.fb.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-race",
		Key:      "overlap.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: resA.part.ETag},
			{PartNumber: 2, ETag: part2.ETag},
		},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	got, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "mp-race", Key: "overlap.bin"})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	defer func() { _ = got.Body.Close() }()
	gotBytes, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	wantBytes := append(bytes.Repeat([]byte("A"), storage.MinMultipartPartSize), part2Data...)
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("assembled object length=%d mismatch want=%d", len(gotBytes), len(wantBytes))
	}
}

func TestFiletreeListObjectsV2DelimiterStartAfterCommonPrefix(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "delim-ft"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	for _, k := range []string{"asdf", "boo/bar", "boo/baz/xyzzy", "cquux/bla", "cquux/thud"} {
		if _, err := putBytes(t, h.fb, h.ctx, "delim-ft", k, []byte(k), storage.Preconditions{}); err != nil {
			t.Fatalf("putBytes(%s): %v", k, err)
		}
	}
	maxOne := 1
	p, err := h.fb.ListObjectsV2(h.ctx, storage.ListObjectsInput{
		Bucket:     "delim-ft",
		Delimiter:  "/",
		StartAfter: "boo/",
		MaxKeys:    &maxOne,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 StartAfter=boo/: %v", err)
	}
	if p.IsTruncated || len(p.Contents) != 0 || len(p.CommonPrefixes) != 1 || p.CommonPrefixes[0].Prefix != "cquux/" {
		t.Fatalf("ListObjectsV2 StartAfter=boo/ = %+v, want [cquux/] non-truncated", p)
	}
}

func TestFiletreeConcurrentOverlappingPutObjectNoDeadlock(t *testing.T) {
	h := newTestHarness(t, true)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "put-race"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := putBytes(t, h.fb, h.ctx, "put-race", "dual.bin", []byte("init"), storage.Preconditions{}); err != nil {
		t.Fatalf("seed PutObject: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	bFirst := []byte("BBBB")
	bRest := bytes.Repeat([]byte("B"), 1024-len(bFirst))
	aBody := bytes.Repeat([]byte("A"), 1024)

	slowB := &blockingReader{
		first:   bFirst,
		rest:    bRest,
		started: started,
		release: release,
	}

	bDone := make(chan error, 1)
	go func() {
		_, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        "put-race",
			Key:           "dual.bin",
			ContentLength: 1024,
			Body:          slowB,
		})
		bDone <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first PutObject to begin streaming")
	}

	// Overlapping PutObject on the SAME key must complete while the first is mid-stream.
	aDone := make(chan error, 1)
	go func() {
		_, err := h.fb.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        "put-race",
			Key:           "dual.bin",
			ContentLength: int64(len(aBody)),
			Body:          bytes.NewReader(aBody),
		})
		aDone <- err
	}()

	select {
	case err := <-aDone:
		if err != nil {
			close(release)
			t.Fatalf("overlapping PutObject (A) failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("deadlock: overlapping PutObject blocked while first PutObject was streaming")
	}

	close(release)
	if err := <-bDone; err != nil {
		t.Fatalf("first PutObject (B) failed after release: %v", err)
	}

	got, err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: "put-race", Key: "dual.bin"})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	defer func() { _ = got.Body.Close() }()
	data, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(data, bytes.Repeat([]byte("B"), 1024)) {
		t.Fatalf("final object bytes corrupted: len=%d", len(data))
	}
}
