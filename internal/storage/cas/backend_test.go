package cas_test

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag verification requires MD5
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

type testEnv struct {
	ctx     context.Context
	dirs    layout.Dirs
	gate    *sqlitex.WriterGate
	quota   *quota.Manager
	backend *cas.Backend
}

func newTestEnv(t *testing.T, devMode bool, quotaCfg *quota.Config) *testEnv {
	t.Helper()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	_, ctx := testutil.OpenMigratedApp(t, dirs.DataDir, dirs.DBPath())
	gate := sqlitex.NewWriterGate()

	cfg := quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	}
	if quotaCfg != nil {
		cfg = *quotaCfg
		if cfg.DBDir == "" {
			cfg.DBDir = dirs.DBDir
		}
		if cfg.CASDir == "" {
			cfg.CASDir = dirs.CASDir
		}
		if cfg.BucketsDir == "" {
			cfg.BucketsDir = dirs.BucketsDir
		}
	}
	qm := quota.NewManager(cfg)

	be, err := cas.New(cas.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: devMode,
	})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}

	return &testEnv{
		ctx:     ctx,
		dirs:    dirs,
		gate:    gate,
		quota:   qm,
		backend: be,
	}
}

func mustCreateBucket(t *testing.T, env *testEnv, name string, maxBytes, maxObjects int64) storage.Bucket {
	t.Helper()
	b, err := env.backend.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        name,
		StorageType: storage.StorageCAS,
		MaxBytes:    maxBytes,
		MaxObjects:  maxObjects,
	})
	if err != nil {
		t.Fatalf("CreateBucket(%q): %v", name, err)
	}
	return b
}

func readAllBody(t *testing.T, rc io.ReadCloser) []byte {
	t.Helper()
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	return data
}

func countDiskBlobs(t *testing.T, blobsDir string) map[string]os.FileInfo {
	t.Helper()
	found := make(map[string]os.FileInfo)
	err := filepath.WalkDir(blobsDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(blobsDir, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		found[filepath.ToSlash(rel)] = info
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", blobsDir, err)
	}
	return found
}

func assertStagingEmpty(t *testing.T, stagingDir string) {
	t.Helper()
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", stagingDir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("staging dir %s has %d leftover entries", stagingDir, len(entries))
	}
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func md5HexBytes(data []byte) string {
	sum := md5.Sum(data) // #nosec G401 -- S3 ETag test
	return hex.EncodeToString(sum[:])
}

func TestBucketLifecycleStagingRegistryAndErrors(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)

	if env.backend.Kind() != storage.StorageCAS {
		t.Fatalf("Kind() = %q, want cas", env.backend.Kind())
	}
	if env.backend.BootWatermark().IsZero() {
		t.Fatal("BootWatermark() is zero")
	}

	tmpPath := filepath.Join(env.dirs.CASStagingDir(), "put-test.tmp")
	untrack := env.backend.TrackStaging(tmpPath)
	if !env.backend.IsStagingActive(tmpPath) {
		t.Fatal("expected TrackStaging path to be active")
	}
	untrack()
	untrack() // idempotent
	if env.backend.IsStagingActive(tmpPath) {
		t.Fatal("expected untrack to clear staging active status")
	}

	if _, err := env.backend.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "snowy",
		StorageType: storage.StorageCAS,
	}); !errors.Is(err, storage.ErrInvalidBucketName) {
		t.Fatalf("reserved bucket name err = %v, want ErrInvalidBucketName", err)
	}
	if _, err := env.backend.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "bad-type",
		StorageType: storage.StorageType("tape"),
	}); !errors.Is(err, storage.ErrInvalidStorageType) {
		t.Fatalf("invalid storage type err = %v, want ErrInvalidStorageType", err)
	}
	if _, err := env.backend.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "mem-bucket",
		StorageType: storage.StorageMemory,
	}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("non-cas storage type err = %v, want ErrConflict", err)
	}

	mustCreateBucket(t, env, "alpha", 0, 0)
	if _, err := env.backend.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "alpha",
		StorageType: storage.StorageCAS,
	}); !errors.Is(err, storage.ErrBucketAlreadyExists) {
		t.Fatalf("duplicate bucket err = %v, want ErrBucketAlreadyExists", err)
	}

	// Bucket with object cannot be deleted.
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "alpha",
		Key:           "file.txt",
		ContentLength: 3,
		Body:          bytes.NewReader([]byte("abc")),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if err := env.backend.DeleteBucket(env.ctx, "alpha"); !errors.Is(err, storage.ErrBucketNotEmpty) {
		t.Fatalf("DeleteBucket with object err = %v, want ErrBucketNotEmpty", err)
	}

	// Delete object, then create multipart upload -> DeleteBucket still returns ErrBucketNotEmpty.
	if _, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{Bucket: "alpha", Key: "file.txt"}); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	up, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "alpha",
		Key:    "mp.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if err := env.backend.DeleteBucket(env.ctx, "alpha"); !errors.Is(err, storage.ErrBucketNotEmpty) {
		t.Fatalf("DeleteBucket with multipart upload err = %v, want ErrBucketNotEmpty", err)
	}

	if err := env.backend.AbortMultipartUpload(env.ctx, storage.AbortMultipartUploadInput{
		Bucket:   "alpha",
		Key:      "mp.bin",
		UploadID: up.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	if err := env.backend.DeleteBucket(env.ctx, "alpha"); err != nil {
		t.Fatalf("DeleteBucket empty err = %v", err)
	}
	if _, err := env.backend.GetBucket(env.ctx, "alpha"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("GetBucket after delete err = %v, want ErrNoSuchBucket", err)
	}
}

func TestPutGetDedup0400AndEagerUnlink(t *testing.T) {
	t.Parallel()

	// Test with DevMode: false to exercise Sync + SyncDir durability paths.
	env := newTestEnv(t, false, nil)
	mustCreateBucket(t, env, "bucket-a", 0, 0)
	mustCreateBucket(t, env, "bucket-b", 0, 0)

	payload := []byte("hello content-addressable storage world!")
	wantSHA := sha256HexBytes(payload)
	wantMD5 := md5HexBytes(payload)
	wantKey := wantSHA[:2] + "/" + wantSHA

	objA, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "bucket-a",
		Key:           "dir/hello.txt",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		ContentType:   "",
		UserMetadata:  map[string]string{"X-Amz-Meta-Author": "Alice"},
	})
	if err != nil {
		t.Fatalf("PutObject A: %v", err)
	}
	if objA.ETag != wantMD5 || objA.SHA256 == nil || *objA.SHA256 != wantSHA {
		t.Fatalf("unexpected digest metadata: etag=%q sha256=%v", objA.ETag, objA.SHA256)
	}
	if objA.ContentType != storage.DefaultContentType || objA.UserMetadata["author"] != "Alice" {
		t.Fatalf("unexpected object metadata: ct=%q meta=%v", objA.ContentType, objA.UserMetadata)
	}

	// Verify 0400 blob file mode on disk and empty staging dir.
	diskBlobs := countDiskBlobs(t, env.dirs.CASBlobsDir())
	if len(diskBlobs) != 1 || diskBlobs[wantKey] == nil {
		t.Fatalf("disk blobs = %v, want only %s", diskBlobs, wantKey)
	}
	if runtime.GOOS != "windows" && diskBlobs[wantKey].Mode().Perm() != 0o400 {
		t.Fatalf("blob mode = %o, want 0400", diskBlobs[wantKey].Mode().Perm())
	}
	assertStagingEmpty(t, env.dirs.CASStagingDir())

	// Upload identical bytes into bucket-b -> cross-bucket dedup.
	objB, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "bucket-b",
		Key:           "copy.txt",
		ContentLength: -1, // unknown/chunked length
		Body:          bytes.NewReader(payload),
		ContentType:   "text/plain",
	})
	if err != nil {
		t.Fatalf("PutObject B: %v", err)
	}
	if objB.Size != int64(len(payload)) {
		t.Fatalf("objB.Size = %d, want %d", objB.Size, len(payload))
	}
	if blobCount, err := db.SelectOne[int](env.ctx, "SELECT COUNT(*) FROM blobs"); err != nil || blobCount != 1 {
		t.Fatalf("blobs count = %d (err=%v), want 1", blobCount, err)
	}

	// Delete bucket-a object -> blob must remain intact on disk for bucket-b.
	if _, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{Bucket: "bucket-a", Key: "dir/hello.txt"}); err != nil {
		t.Fatalf("DeleteObject A: %v", err)
	}
	if _, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "bucket-a", Key: "dir/hello.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("GetObject A after delete err = %v, want ErrNoSuchKey", err)
	}
	gotB, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "bucket-b", Key: "copy.txt"})
	if err != nil {
		t.Fatalf("GetObject B: %v", err)
	}
	if gotData := readAllBody(t, gotB.Body); !bytes.Equal(gotData, payload) {
		t.Fatalf("GetObject B data mismatch")
	}
	if len(countDiskBlobs(t, env.dirs.CASBlobsDir())) != 1 {
		t.Fatal("shared blob should still exist on disk")
	}

	// Failed WriteGateCommit cleanup: If-None-Match: * on existing key with brand-new payload
	// must NOT leave an unreferenced blob file or blobs row on disk.
	newPayload := []byte("brand new payload that fails precondition")
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "bucket-b",
		Key:           "copy.txt",
		ContentLength: int64(len(newPayload)),
		Body:          bytes.NewReader(newPayload),
		Preconditions: storage.Preconditions{IfNoneMatch: "*"},
	}); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("PutObject If-None-Match:* err = %v, want ErrPreconditionFailed", err)
	}
	if len(countDiskBlobs(t, env.dirs.CASBlobsDir())) != 1 {
		t.Fatal("failed WriteGateCommit leaked blob file on disk")
	}
	if blobCount, err := db.SelectOne[int](env.ctx, "SELECT COUNT(*) FROM blobs"); err != nil || blobCount != 1 {
		t.Fatalf("blobs count after failed WriteGateCommit = %d (err=%v), want 1", blobCount, err)
	}

	// Overwrite bucket-b with different payload -> old shared blob eagerly unlinked.
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "bucket-b",
		Key:           "copy.txt",
		ContentLength: int64(len(newPayload)),
		Body:          bytes.NewReader(newPayload),
	}); err != nil {
		t.Fatalf("PutObject overwrite B: %v", err)
	}
	newSHA := sha256HexBytes(newPayload)
	diskAfterOverwrite := countDiskBlobs(t, env.dirs.CASBlobsDir())
	if len(diskAfterOverwrite) != 1 || diskAfterOverwrite[newSHA[:2]+"/"+newSHA] == nil {
		t.Fatalf("expected only new blob after overwrite, got %v", diskAfterOverwrite)
	}

	// Delete final reference -> 0 blobs on disk and in SQLite.
	if _, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{Bucket: "bucket-b", Key: "copy.txt"}); err != nil {
		t.Fatalf("DeleteObject B: %v", err)
	}
	if len(countDiskBlobs(t, env.dirs.CASBlobsDir())) != 0 {
		t.Fatal("expected 0 blobs on disk after deleting final object")
	}
	if blobCount, err := db.SelectOne[int](env.ctx, "SELECT COUNT(*) FROM blobs"); err != nil || blobCount != 0 {
		t.Fatalf("blobs count after deleting final object = %d, want 0", blobCount)
	}
	bInfo, err := env.backend.GetBucket(env.ctx, "bucket-b")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bInfo.LogicalBytes != 0 || bInfo.ObjectCount != 0 {
		t.Fatalf("bucket-b counters = (%d, %d), want (0, 0)", bInfo.LogicalBytes, bInfo.ObjectCount)
	}
}

func TestZeroByteObjectAndDiscontinuousRangeReads(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "range-bucket", 0, 0)

	// Zero-byte object.
	zeroObj, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "range-bucket",
		Key:           "empty.bin",
		ContentLength: 0,
		Body:          bytes.NewReader(nil),
	})
	if err != nil {
		t.Fatalf("PutObject 0-byte: %v", err)
	}
	if zeroObj.SHA256 == nil || *zeroObj.SHA256 != storage.EmptySHA256 || zeroObj.ETag != storage.EmptyMD5 {
		t.Fatalf("unexpected 0-byte digests: sha=%v etag=%q", zeroObj.SHA256, zeroObj.ETag)
	}

	getEmpty, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "range-bucket", Key: "empty.bin"})
	if err != nil {
		t.Fatalf("GetObject 0-byte: %v", err)
	}
	if getEmpty.StatusCode != http.StatusOK || len(readAllBody(t, getEmpty.Body)) != 0 {
		t.Fatalf("unexpected 0-byte GetObject output: status=%d", getEmpty.StatusCode)
	}

	for _, br := range []storage.ByteRange{
		{Start: 0, End: 0},
		{Start: 0, End: -1},
		{Suffix: 1, End: -1},
	} {
		rCopy := br
		if _, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
			Bucket: "range-bucket",
			Key:    "empty.bin",
			Range:  &rCopy,
		}); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("GetObject 0-byte with range %+v err = %v, want ErrInvalidRange", br, err)
		}
	}

	// Discontinuous Range GETs on single-blob object + BlobStore.OpenRange.
	data := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "range-bucket",
		Key:           "xorb.bin",
		ContentLength: int64(len(data)),
		Body:          bytes.NewReader(data),
	}); err != nil {
		t.Fatalf("PutObject xorb: %v", err)
	}

	ranges := []struct {
		br   storage.ByteRange
		want string
		hdr  string
	}{
		{br: storage.ByteRange{Start: 0, End: 3}, want: "0123", hdr: "bytes 0-3/36"},
		{br: storage.ByteRange{Start: 20, End: 25}, want: "KLMNOP", hdr: "bytes 20-25/36"},
		{br: storage.ByteRange{Start: 32, End: -1}, want: "WXYZ", hdr: "bytes 32-35/36"},
		{br: storage.ByteRange{Suffix: 5, End: -1}, want: "VWXYZ", hdr: "bytes 31-35/36"},
	}
	for _, tc := range ranges {
		br := tc.br
		out, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
			Bucket: "range-bucket",
			Key:    "xorb.bin",
			Range:  &br,
		})
		if err != nil {
			t.Fatalf("GetObject range %+v: %v", tc.br, err)
		}
		if out.StatusCode != http.StatusPartialContent || out.ContentRange == nil || out.ContentRange.ContentRangeHeader() != tc.hdr {
			t.Fatalf("unexpected range metadata: status=%d cr=%v", out.StatusCode, out.ContentRange)
		}
		if got := string(readAllBody(t, out.Body)); got != tc.want {
			t.Fatalf("range %+v got %q, want %q", tc.br, got, tc.want)
		}
	}

	// Direct BlobStore.OpenRange test.
	sha := sha256HexBytes(data)
	blob := storage.Blob{
		SHA256:     sha,
		Size:       int64(len(data)),
		StoredSize: int64(len(data)),
		Encoding:   "raw",
		StorageKey: sha[:2] + "/" + sha,
	}
	rc, err := env.backend.OpenRange(env.ctx, blob, 10, 6)
	if err != nil {
		t.Fatalf("OpenRange: %v", err)
	}
	if got := string(readAllBody(t, rc)); got != "ABCDEF" {
		t.Fatalf("OpenRange got %q, want ABCDEF", got)
	}
	if _, err := env.backend.OpenRange(env.ctx, blob, 35, 5); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("OpenRange out-of-bounds err = %v, want ErrInvalidRange", err)
	}
}

func TestMultipartLifecycleBoundsAndCleanup(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "mp-bucket", 0, 1)

	// Upload initial object so max_objects=1 is at ceiling; overwrite via multipart should succeed.
	initData := []byte("initial-object")
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "mp-bucket",
		Key:           "obj.bin",
		ContentLength: int64(len(initData)),
		Body:          bytes.NewReader(initData),
	}); err != nil {
		t.Fatalf("PutObject init: %v", err)
	}

	up, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket:       "mp-bucket",
		Key:          "obj.bin",
		ContentType:  "application/x-test",
		UserMetadata: map[string]string{"part": "multi"},
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	// Part number bounds: 0 and 10001 rejected with ErrInvalidPart.
	for _, badPart := range []int{0, -1, 10001} {
		if _, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
			Bucket:        "mp-bucket",
			Key:           "obj.bin",
			UploadID:      up.UploadID,
			PartNumber:    badPart,
			ContentLength: 1,
			Body:          bytes.NewReader([]byte("x")),
		}); !errors.Is(err, storage.ErrInvalidPart) {
			t.Fatalf("UploadPart(%d) err = %v, want ErrInvalidPart", badPart, err)
		}
	}

	// Upload a 1 MiB part 1 (too small for non-final!) and replace it with 5 MiB part 1;
	// also upload an unused part 3 that must be eagerly unlinked on completion.
	smallPart := bytes.Repeat([]byte("s"), 1<<20)
	p1Small, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "mp-bucket",
		Key:           "obj.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(smallPart)),
		Body:          bytes.NewReader(smallPart),
	})
	if err != nil {
		t.Fatalf("UploadPart 1 small: %v", err)
	}

	part2Data := []byte("tail-part-2")
	p2, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "mp-bucket",
		Key:           "obj.bin",
		UploadID:      up.UploadID,
		PartNumber:    2,
		ContentLength: int64(len(part2Data)),
		Body:          bytes.NewReader(part2Data),
	})
	if err != nil {
		t.Fatalf("UploadPart 2: %v", err)
	}

	// Non-final part < 5 MiB must fail CompleteMultipartUpload with ErrEntityTooSmall.
	if _, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bucket",
		Key:      "obj.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: p1Small.ETag},
			{PartNumber: 2, ETag: p2.ETag},
		},
	}); !errors.Is(err, storage.ErrEntityTooSmall) {
		t.Fatalf("CompleteMultipartUpload small non-final part err = %v, want ErrEntityTooSmall", err)
	}

	// Replace part 1 with >= 5 MiB payload -> old smallPart blob must be eagerly unlinked.
	part1Data := bytes.Repeat([]byte("A"), storage.MinMultipartPartSize)
	part1Data[len(part1Data)-1] = 'Z'
	p1, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "mp-bucket",
		Key:           "obj.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(part1Data)),
		Body:          bytes.NewReader(part1Data),
	})
	if err != nil {
		t.Fatalf("UploadPart 1 5MiB: %v", err)
	}
	smallSHA := sha256HexBytes(smallPart)
	if countDiskBlobs(t, env.dirs.CASBlobsDir())[smallSHA[:2]+"/"+smallSHA] != nil {
		t.Fatal("replaced part 1 small blob was not eagerly unlinked")
	}

	// Upload unused part 3.
	unusedData := []byte("unused-part-3-data")
	if _, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "mp-bucket",
		Key:           "obj.bin",
		UploadID:      up.UploadID,
		PartNumber:    3,
		ContentLength: int64(len(unusedData)),
		Body:          bytes.NewReader(unusedData),
	}); err != nil {
		t.Fatalf("UploadPart 3: %v", err)
	}

	// ListParts pagination.
	maxOne := 1
	lp1, err := env.backend.ListParts(env.ctx, storage.ListPartsInput{
		Bucket:   "mp-bucket",
		Key:      "obj.bin",
		UploadID: up.UploadID,
		MaxParts: &maxOne,
	})
	if err != nil || !lp1.IsTruncated || len(lp1.Parts) != 1 || lp1.Parts[0].PartNumber != 1 {
		t.Fatalf("ListParts page 1 = %+v (err=%v)", lp1, err)
	}

	// Out-of-order and ETag mismatch errors.
	if _, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bucket",
		Key:      "obj.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 2, ETag: p2.ETag},
			{PartNumber: 1, ETag: p1.ETag},
		},
	}); !errors.Is(err, storage.ErrInvalidPartOrder) {
		t.Fatalf("descending part order err = %v, want ErrInvalidPartOrder", err)
	}
	if _, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bucket",
		Key:      "obj.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: "00000000000000000000000000000000"},
			{PartNumber: 2, ETag: p2.ETag},
		},
	}); !errors.Is(err, storage.ErrInvalidPart) {
		t.Fatalf("bad ETag err = %v, want ErrInvalidPart", err)
	}

	// Complete using parts 1 and 2 (omitting part 3, overwriting initData).
	completed, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bucket",
		Key:      "obj.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: `"` + p1.ETag + `"`},
			{PartNumber: 2, ETag: p2.ETag},
		},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	wantETag, _ := storage.ComputeMultipartETag([]string{p1.ETag, p2.ETag})
	if completed.ETag != wantETag || completed.SHA256 != nil || completed.Size != int64(len(part1Data)+len(part2Data)) {
		t.Fatalf("unexpected completed object: %+v", completed)
	}

	// Overwritten initData blob AND unused part 3 blob must both be eagerly unlinked!
	diskBlobs := countDiskBlobs(t, env.dirs.CASBlobsDir())
	if len(diskBlobs) != 2 {
		t.Fatalf("expected 2 live blobs after complete, got %d (%v)", len(diskBlobs), diskBlobs)
	}
	bInfo, err := env.backend.GetBucket(env.ctx, "mp-bucket")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bInfo.LogicalBytes != completed.Size || bInfo.ObjectCount != 1 {
		t.Fatalf("bucket counters = (%d, %d), want (%d, 1)", bInfo.LogicalBytes, bInfo.ObjectCount, completed.Size)
	}

	// Range GET spanning the boundary between part 1 and part 2!
	crossStart := int64(len(part1Data) - 4)
	crossEnd := crossStart + 9
	crossRange := storage.ByteRange{Start: crossStart, End: crossEnd}
	gotCross, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "mp-bucket",
		Key:    "obj.bin",
		Range:  &crossRange,
	})
	if err != nil {
		t.Fatalf("GetObject cross-part range: %v", err)
	}
	if got := string(readAllBody(t, gotCross.Body)); got != "AAAZtail-p" {
		t.Fatalf("cross-part slice = %q, want %q", got, "AAAZtail-p")
	}

	// New key multipart completion at max_objects=1 ceiling must fail ErrQuotaExceeded.
	upNew, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-bucket",
		Key:    "over-limit.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload new key: %v", err)
	}
	pNew, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "mp-bucket",
		Key:           "over-limit.bin",
		UploadID:      upNew.UploadID,
		PartNumber:    1,
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("12345")),
	})
	if err != nil {
		t.Fatalf("UploadPart over-limit: %v", err)
	}
	if _, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bucket",
		Key:      "over-limit.bin",
		UploadID: upNew.UploadID,
		Parts:    []storage.CompletePart{{PartNumber: 1, ETag: pNew.ETag}},
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("CompleteMultipartUpload new key at max_objects err = %v, want ErrQuotaExceeded", err)
	}

	// AbortMultipartUpload must release staged_bytes and unlink part blob.
	if err := env.backend.AbortMultipartUpload(env.ctx, storage.AbortMultipartUploadInput{
		Bucket:   "mp-bucket",
		Key:      "over-limit.bin",
		UploadID: upNew.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	bInfo, _ = env.backend.GetBucket(env.ctx, "mp-bucket")
	if bInfo.LogicalBytes != completed.Size {
		t.Fatalf("LogicalBytes after abort = %d, want %d", bInfo.LogicalBytes, completed.Size)
	}
	if len(countDiskBlobs(t, env.dirs.CASBlobsDir())) != 2 {
		t.Fatal("aborted part blob was not unlinked")
	}
}

func TestZeroCopyCopyObjectAndUploadPartCopy(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "src", 0, 0)
	mustCreateBucket(t, env, "dst", 0, 0)

	// Create non-CAS bucket directly in SQLite to verify ErrConflict on cross-kind copy.
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(env.ctx, db.Values{
		"name":         "mem-only",
		"storage_type": "memory",
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert memory bucket: %v", err)
	}

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "src",
		Key:           "source.bin",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		ContentType:   "application/octet-stream",
		UserMetadata:  map[string]string{"k": "v"},
	}); err != nil {
		t.Fatalf("PutObject src: %v", err)
	}
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "src",
		Key:           "empty.bin",
		ContentLength: 0,
		Body:          bytes.NewReader(nil),
	}); err != nil {
		t.Fatalf("PutObject empty: %v", err)
	}

	// Cross-kind CopyObject rejected with ErrConflict.
	if _, err := env.backend.CopyObject(env.ctx, storage.CopyObjectInput{
		SourceBucket: "src",
		SourceKey:    "source.bin",
		DestBucket:   "mem-only",
		DestKey:      "x",
	}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("cross-kind CopyObject err = %v, want ErrConflict", err)
	}

	// Zero-copy CopyObject.
	copied, err := env.backend.CopyObject(env.ctx, storage.CopyObjectInput{
		SourceBucket:    "src",
		SourceKey:       "source.bin",
		DestBucket:      "dst",
		DestKey:         "copied.bin",
		ReplaceMetadata: true,
		ContentType:     "text/plain",
		UserMetadata:    map[string]string{"copied": "yes"},
	})
	if err != nil {
		t.Fatalf("CopyObject: %v", err)
	}
	if copied.Size != int64(len(payload)) || copied.ContentType != "text/plain" || copied.UserMetadata["copied"] != "yes" {
		t.Fatalf("unexpected copied object: %+v", copied)
	}
	if blobCount, err := db.SelectOne[int](env.ctx, "SELECT COUNT(*) FROM blobs"); err != nil || blobCount != 2 {
		t.Fatalf("blobs count after zero-copy = %d, want 2", blobCount)
	}

	// UploadPartCopy with sub-range slicing (blob_offset != 0) + 0-byte source handling.
	up, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "dst",
		Key:    "assembled.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	// 0-byte source with non-nil CopySourceRange -> ErrInvalidRange.
	if _, err := env.backend.UploadPartCopy(env.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "src",
		SourceKey:       "empty.bin",
		DestBucket:      "dst",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 0, End: 0},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("UploadPartCopy 0-byte with range err = %v, want ErrInvalidRange", err)
	}

	// Upload a >=5 MiB part 1 so we can combine with a sliced UploadPartCopy part 2.
	p1Buf := bytes.Repeat([]byte("P"), storage.MinMultipartPartSize)
	p1, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "dst",
		Key:           "assembled.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(p1Buf)),
		Body:          bytes.NewReader(p1Buf),
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}

	subRange := storage.ByteRange{Start: 10, End: 19} // "abcdefghij"
	p2, err := env.backend.UploadPartCopy(env.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "src",
		SourceKey:       "source.bin",
		DestBucket:      "dst",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      2,
		CopySourceRange: &subRange,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy subRange: %v", err)
	}
	if len(p2.ETag) != 32 || p2.Size != 10 || p2.BlobOffset != 10 {
		t.Fatalf("unexpected UploadPartCopy part: %+v", p2)
	}

	if _, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "dst",
		Key:      "assembled.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: p1.ETag},
			{PartNumber: 2, ETag: p2.ETag},
		},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload after UploadPartCopy: %v", err)
	}

	tailRange := storage.ByteRange{Start: int64(len(p1Buf)), End: -1}
	gotTail, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "dst",
		Key:    "assembled.bin",
		Range:  &tailRange,
	})
	if err != nil {
		t.Fatalf("GetObject tail: %v", err)
	}
	if got := string(readAllBody(t, gotTail.Body)); got != "abcdefghij" {
		t.Fatalf("UploadPartCopy sliced tail = %q, want %q", got, "abcdefghij")
	}

	// CopyObject from multipart assembled.bin -> UploadPartCopy slicing across boundary!
	up2, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "dst",
		Key:    "sliced-from-mp.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload 2: %v", err)
	}
	crossRange := storage.ByteRange{Start: int64(len(p1Buf) - 3), End: int64(len(p1Buf) + 4)} // "PPPabcde"
	cpCross, err := env.backend.UploadPartCopy(env.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "dst",
		SourceKey:       "assembled.bin",
		DestBucket:      "dst",
		DestKey:         "sliced-from-mp.bin",
		UploadID:        up2.UploadID,
		PartNumber:      1,
		CopySourceRange: &crossRange,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy multi-segment cross: %v", err)
	}
	if _, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "dst",
		Key:      "sliced-from-mp.bin",
		UploadID: up2.UploadID,
		Parts:    []storage.CompletePart{{PartNumber: 1, ETag: cpCross.ETag}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload 2: %v", err)
	}
	gotMultiSlice, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "dst",
		Key:    "sliced-from-mp.bin",
	})
	if err != nil {
		t.Fatalf("GetObject sliced-from-mp: %v", err)
	}
	if got := string(readAllBody(t, gotMultiSlice.Body)); got != "PPPabcde" {
		t.Fatalf("sliced-from-mp got %q, want %q", got, "PPPabcde")
	}
}

func TestRenameObjectPreconditionsAndOverwrite(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "ren", 0, 2)

	srcObj, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "ren",
		Key:           "a.txt",
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("alpha")),
	})
	if err != nil {
		t.Fatalf("PutObject a: %v", err)
	}
	dstOld, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "ren",
		Key:           "b.txt",
		ContentLength: 7,
		Body:          bytes.NewReader([]byte("bravo77")),
	})
	if err != nil {
		t.Fatalf("PutObject b: %v", err)
	}

	// Reject ?versionId= and cross-bucket.
	if _, err := env.backend.RenameObject(env.ctx, storage.RenameObjectInput{
		Bucket:          "ren",
		SourceKey:       "a.txt",
		SourceVersionID: "v1",
		DestKey:         "c.txt",
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("RenameObject versionId err = %v, want ErrInvalidArgument", err)
	}
	if _, err := env.backend.RenameObject(env.ctx, storage.RenameObjectInput{
		Bucket:       "ren",
		SourceBucket: "other",
		SourceKey:    "a.txt",
		DestKey:      "c.txt",
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("RenameObject cross-bucket err = %v, want ErrInvalidArgument", err)
	}

	// Self-rename with preconditions.
	if _, err := env.backend.RenameObject(env.ctx, storage.RenameObjectInput{
		Bucket:              "ren",
		SourceKey:           "a.txt",
		DestKey:             "a.txt",
		DestPreconditions:   storage.Preconditions{IfNoneMatch: "*"},
		SourcePreconditions: storage.Preconditions{IfMatch: srcObj.ETag},
	}); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("self-rename IfNoneMatch:* err = %v, want ErrPreconditionFailed", err)
	}
	selfRes, err := env.backend.RenameObject(env.ctx, storage.RenameObjectInput{
		Bucket:              "ren",
		SourceKey:           "a.txt",
		DestKey:             "a.txt",
		SourcePreconditions: storage.Preconditions{IfMatch: srcObj.ETag},
	})
	if err != nil || selfRes.Key != "a.txt" {
		t.Fatalf("self-rename failed: obj=%+v err=%v", selfRes, err)
	}

	// Overwrite b.txt at max_objects=2 ceiling -> succeeds, decrements object_count to 1,
	// updates logical_bytes to 5, and eagerly unlinks bravo77 blob.
	if _, err := env.backend.RenameObject(env.ctx, storage.RenameObjectInput{
		Bucket:            "ren",
		SourceKey:         "a.txt",
		DestKey:           "b.txt",
		DestPreconditions: storage.Preconditions{IfMatch: dstOld.ETag},
	}); err != nil {
		t.Fatalf("RenameObject overwrite: %v", err)
	}

	if _, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "ren", Key: "a.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("old key a.txt still exists: err=%v", err)
	}
	gotB, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "ren", Key: "b.txt"})
	if err != nil {
		t.Fatalf("GetObject b.txt: %v", err)
	}
	if string(readAllBody(t, gotB.Body)) != "alpha" {
		t.Fatal("renamed b.txt content mismatch")
	}
	bInfo, _ := env.backend.GetBucket(env.ctx, "ren")
	if bInfo.LogicalBytes != 5 || bInfo.ObjectCount != 1 {
		t.Fatalf("bucket counters = (%d, %d), want (5, 1)", bInfo.LogicalBytes, bInfo.ObjectCount)
	}
	if len(countDiskBlobs(t, env.dirs.CASBlobsDir())) != 1 {
		t.Fatal("overwritten dest blob was not eagerly unlinked on RenameObject")
	}
}

func TestCorruptedBlobHealingAndMissingBlobDetection(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "heal", 0, 0)

	valid := []byte("healthy payload bytes")
	sha := sha256HexBytes(valid)
	storageKey := sha[:2] + "/" + sha
	blobPath := filepath.Join(env.dirs.CASBlobsDir(), filepath.FromSlash(storageKey))

	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "heal",
		Key:           "doc.txt",
		ContentLength: int64(len(valid)),
		Body:          bytes.NewReader(valid),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	// Simulate silent bit-rot flagged by background scrubber.
	if err := os.Chmod(blobPath, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := os.WriteFile(blobPath, []byte("CORRUPTED!!!!!!!!!!!!"), 0o444); err != nil {
		t.Fatalf("corrupt file: %v", err)
	}
	if _, err := db.Exec(env.ctx, "UPDATE blobs SET corrupted_at = ? WHERE sha256 = ?", time.Now().UTC(), sha); err != nil {
		t.Fatalf("flag corrupted_at: %v", err)
	}

	if _, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "heal", Key: "doc.txt"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject corrupted err = %v, want ErrCorruptedObject", err)
	}
	if _, err := env.backend.HeadObject(env.ctx, storage.HeadObjectInput{Bucket: "heal", Key: "doc.txt"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("HeadObject corrupted err = %v, want ErrCorruptedObject", err)
	}

	// Re-uploading valid payload heals both the physical file and corrupted_at.
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "heal",
		Key:           "doc2.txt",
		ContentLength: int64(len(valid)),
		Body:          bytes.NewReader(valid),
	}); err != nil {
		t.Fatalf("PutObject heal: %v", err)
	}

	got1, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "heal", Key: "doc.txt"})
	if err != nil {
		t.Fatalf("GetObject healed doc.txt: %v", err)
	}
	if !bytes.Equal(readAllBody(t, got1.Body), valid) {
		t.Fatal("healed doc.txt did not return valid bytes")
	}

	// Deleting physical blob file on disk -> ErrCorruptedObject; re-upload heals it.
	if err := layout.RemoveReadOnly(blobPath); err != nil {
		t.Fatalf("RemoveReadOnly: %v", err)
	}
	if _, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "heal", Key: "doc.txt"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject missing file err = %v, want ErrCorruptedObject", err)
	}
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "heal",
		Key:           "doc3.txt",
		ContentLength: int64(len(valid)),
		Body:          bytes.NewReader(valid),
	}); err != nil {
		t.Fatalf("PutObject heal missing file: %v", err)
	}
	gotAfterMissing, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{Bucket: "heal", Key: "doc.txt"})
	if err != nil {
		t.Fatalf("GetObject after missing file heal: %v", err)
	}
	if !bytes.Equal(readAllBody(t, gotAfterMissing.Body), valid) {
		t.Fatal("healed missing file did not return valid bytes")
	}
}

func TestListObjectsV2CollateBinaryAndDelimiter(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "list-b", 0, 0)

	keys := []string{
		"a/1",
		"a/2",
		"a/3",
		"a0",
		"b",
		"percent%key_1",
		"percentXkey_2",
		"Z-upper",
		"a-lower",
	}
	for _, k := range keys {
		if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
			Bucket:        "list-b",
			Key:           k,
			ContentLength: 1,
			Body:          bytes.NewReader([]byte("x")),
		}); err != nil {
			t.Fatalf("PutObject(%q): %v", k, err)
		}
	}

	// Prefix containing SQL LIKE metacharacters '%' and '_' must match literally and case-sensitively.
	prefOut, err := env.backend.ListObjectsV2(env.ctx, storage.ListObjectsInput{
		Bucket: "list-b",
		Prefix: "percent%k",
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 percent prefix: %v", err)
	}
	if len(prefOut.Contents) != 1 || prefOut.Contents[0].Key != "percent%key_1" {
		t.Fatalf("percent prefix contents = %v, want [percent%%key_1]", prefOut.Contents)
	}

	// Verify UTF-8 COLLATE BINARY order ('Z' < 'a').
	allOut, err := env.backend.ListObjectsV2(env.ctx, storage.ListObjectsInput{
		Bucket:     "list-b",
		StartAfter: "Y",
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 StartAfter: %v", err)
	}
	if len(allOut.Contents) != len(keys) || allOut.Contents[0].Key != "Z-upper" {
		t.Fatalf("expected Z-upper first after Y, got %v", allOut.Contents)
	}

	// Delimiter grouping with MaxKeys=1 must NOT duplicate "a/" and must NOT skip sibling "a0".
	maxOne := 1
	p1, err := env.backend.ListObjectsV2(env.ctx, storage.ListObjectsInput{
		Bucket:     "list-b",
		Delimiter:  "/",
		StartAfter: "a-lower",
		MaxKeys:    &maxOne,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 page 1: %v", err)
	}
	if !p1.IsTruncated || len(p1.CommonPrefixes) != 1 || p1.CommonPrefixes[0].Prefix != "a/" || p1.NextContinuationToken != "a/3" {
		t.Fatalf("unexpected page 1: %+v", p1)
	}

	// ContinuationToken takes precedence over StartAfter ("z").
	p2, err := env.backend.ListObjectsV2(env.ctx, storage.ListObjectsInput{
		Bucket:            "list-b",
		Delimiter:         "/",
		StartAfter:        "z",
		ContinuationToken: p1.NextContinuationToken,
		MaxKeys:           &maxOne,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 page 2: %v", err)
	}
	if !p2.IsTruncated || len(p2.Contents) != 1 || p2.Contents[0].Key != "a0" {
		t.Fatalf("expected a0 on page 2, got %+v", p2)
	}

	// StartAfter equal to a CommonPrefix ("a/") must skip all keys under "a/" and advance to "a0".
	pAfterCP, err := env.backend.ListObjectsV2(env.ctx, storage.ListObjectsInput{
		Bucket:     "list-b",
		Delimiter:  "/",
		StartAfter: "a/",
		MaxKeys:    &maxOne,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 StartAfter=a/: %v", err)
	}
	if !pAfterCP.IsTruncated || len(pAfterCP.CommonPrefixes) != 0 || len(pAfterCP.Contents) != 1 || pAfterCP.Contents[0].Key != "a0" {
		t.Fatalf("StartAfter=a/ got %+v, want [a0]", pAfterCP)
	}

	// MaxKeys=0 returns empty non-truncated output.
	zero := 0
	p0, err := env.backend.ListObjectsV2(env.ctx, storage.ListObjectsInput{Bucket: "list-b", MaxKeys: &zero})
	if err != nil || p0.IsTruncated || p0.KeyCount != 0 {
		t.Fatalf("MaxKeys=0 got %+v (err=%v)", p0, err)
	}
}

func TestConcurrentDedupVsEagerUnlinkAndPreconditions(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "race-a", 0, 0)
	mustCreateBucket(t, env, "race-b", 0, 0)

	shared := bytes.Repeat([]byte("race-dedup-payload-"), 256)
	const workers = 16

	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			bucket := "race-a"
			if id%2 == 1 {
				bucket = "race-b"
			}
			key := fmt.Sprintf("k-%d", id%4)
			for iter := range 10 {
				if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
					Bucket:        bucket,
					Key:           key,
					ContentLength: int64(len(shared)),
					Body:          bytes.NewReader(shared),
				}); err != nil {
					t.Errorf("PutObject(%s/%s): %v", bucket, key, err)
					return
				}
				if iter%3 == 0 {
					if _, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{
						Bucket: bucket,
						Key:    key,
					}); err != nil {
						t.Errorf("DeleteObject(%s/%s): %v", bucket, key, err)
						return
					}
				}
			}
		}(i)
	}
	wg.Wait()

	// Clean up any remaining keys and verify zero leaked blobs/rows/staging files.
	for _, bName := range []string{"race-a", "race-b"} {
		list, err := env.backend.ListObjectsV2(env.ctx, storage.ListObjectsInput{Bucket: bName})
		if err != nil {
			t.Fatalf("ListObjectsV2(%s): %v", bName, err)
		}
		for _, obj := range list.Contents {
			if _, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{Bucket: bName, Key: obj.Key}); err != nil {
				t.Fatalf("cleanup DeleteObject(%s/%s): %v", bName, obj.Key, err)
			}
		}
	}

	if blobs := countDiskBlobs(t, env.dirs.CASBlobsDir()); len(blobs) != 0 {
		t.Fatalf("leaked disk blobs after concurrent dedup/unlink: %v", blobs)
	}
	if n, err := db.SelectOne[int](env.ctx, "SELECT COUNT(*) FROM blobs"); err != nil || n != 0 {
		t.Fatalf("leaked db blobs = %d (err=%v)", n, err)
	}
	assertStagingEmpty(t, env.dirs.CASStagingDir())

	// Concurrent If-None-Match: * race -> exactly 1 succeeds, rest get ErrPreconditionFailed.
	start := make(chan struct{})
	var wins atomic.Int32
	var precondErrs atomic.Int32
	var wg2 sync.WaitGroup
	for i := range 8 {
		wg2.Add(1)
		go func(id int) {
			defer wg2.Done()
			<-start
			body := fmt.Appendf(nil, "winner-%d", id)
			_, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
				Bucket:        "race-a",
				Key:           "create-once",
				ContentLength: int64(len(body)),
				Body:          bytes.NewReader(body),
				Preconditions: storage.Preconditions{IfNoneMatch: "*"},
			})
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, storage.ErrPreconditionFailed):
				precondErrs.Add(1)
			default:
				t.Errorf("unexpected If-None-Match err: %v", err)
			}
		}(i)
	}
	close(start)
	wg2.Wait()

	if wins.Load() != 1 || precondErrs.Load() != 7 {
		t.Fatalf("If-None-Match race wins=%d precondErrs=%d, want 1 and 7", wins.Load(), precondErrs.Load())
	}
}

func TestQuotaAndDiskFloorIntegration(t *testing.T) {
	t.Parallel()

	freeMap := map[string]int64{
		"db":  5000,
		"cas": 5000,
	}
	var mu sync.Mutex
	env := newTestEnv(t, true, &quota.Config{
		DiskMinFreeBytes: 1000,
		FreeSpaceFunc: func(dir string) (int64, error) {
			mu.Lock()
			defer mu.Unlock()
			if filepath.Base(dir) == "db" {
				return freeMap["db"], nil
			}
			return freeMap["cas"], nil
		},
	})
	mustCreateBucket(t, env, "q-bucket", 50, 1)

	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "q-bucket",
		Key:           "k1",
		ContentLength: 20,
		Body:          bytes.NewReader(bytes.Repeat([]byte("1"), 20)),
	}); err != nil {
		t.Fatalf("PutObject k1: %v", err)
	}

	// Unknown-length overwrite exceeding max_bytes (20B existing -> 60B new > 50B ceiling) aborts mid-stream cleanly.
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "q-bucket",
		Key:           "k1",
		ContentLength: -1,
		Body:          bytes.NewReader(bytes.Repeat([]byte("2"), 60)),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("unknown-length quota overrun err = %v, want ErrQuotaExceeded", err)
	}
	assertStagingEmpty(t, env.dirs.CASStagingDir())

	// Disk free-space floor -> 507 InsufficientStorage, while DeleteObject still succeeds.
	mu.Lock()
	freeMap["db"] = 900
	mu.Unlock()
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "q-bucket",
		Key:           "k1",
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("12345")),
	}); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("PutObject below disk floor err = %v, want ErrInsufficientStorage", err)
	}
	if _, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{Bucket: "q-bucket", Key: "k1"}); err != nil {
		t.Fatalf("DeleteObject below disk floor should succeed, got %v", err)
	}
}

type chunkGateReader struct {
	chunks      [][]byte
	idx         int
	beforeChunk int
	onGate      func()
	release     <-chan struct{}
	gatedOnce   bool
}

func (r *chunkGateReader) Read(p []byte) (int, error) {
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	if !r.gatedOnce && r.idx == r.beforeChunk {
		r.gatedOnce = true
		if r.onGate != nil {
			r.onGate()
		}
		if r.release != nil {
			<-r.release
		}
	}
	n := copy(p, r.chunks[r.idx])
	r.chunks[r.idx] = r.chunks[r.idx][n:]
	if len(r.chunks[r.idx]) == 0 {
		r.idx++
	}
	return n, nil
}

func TestConcurrentPutObjectAndCopyObjectMaxBytes(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "src-cap", 0, 0)
	mustCreateBucket(t, env, "dst-cap", 100, 0)

	srcPayload := bytes.Repeat([]byte("S"), 60)
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "src-cap",
		Key:           "sixty",
		ContentLength: 60,
		Body:          bytes.NewReader(srcPayload),
	}); err != nil {
		t.Fatalf("PutObject source: %v", err)
	}

	reservedAndReading := make(chan struct{})
	releasePut := make(chan struct{})
	putErrCh := make(chan error, 1)

	go func() {
		_, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
			Bucket:        "dst-cap",
			Key:           "put-sixty",
			ContentLength: 60,
			Body: &chunkGateReader{
				chunks:      [][]byte{bytes.Repeat([]byte("P"), 60)},
				beforeChunk: 0,
				onGate:      func() { close(reservedAndReading) },
				release:     releasePut,
			},
		})
		putErrCh <- err
	}()

	<-reservedAndReading

	// CopyObject (60B) while 60B PutObject is in flight on MaxBytes=100 must fail ErrQuotaExceeded.
	_, copyErr := env.backend.CopyObject(env.ctx, storage.CopyObjectInput{
		SourceBucket: "src-cap",
		SourceKey:    "sixty",
		DestBucket:   "dst-cap",
		DestKey:      "copied-sixty",
	})
	close(releasePut)
	putErr := <-putErrCh

	if !errors.Is(copyErr, storage.ErrQuotaExceeded) {
		t.Fatalf("CopyObject during 60B in-flight PutObject err = %v, want ErrQuotaExceeded", copyErr)
	}
	if putErr != nil {
		t.Fatalf("PutObject err = %v, want nil", putErr)
	}

	bkt, err := env.backend.GetBucket(env.ctx, "dst-cap")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bkt.LogicalBytes != 60 || bkt.LogicalBytes > bkt.MaxBytes {
		t.Fatalf("dst-cap LogicalBytes = %d (MaxBytes=%d), want 60", bkt.LogicalBytes, bkt.MaxBytes)
	}
}

func TestConcurrentUnknownLengthPutAndUploadPartCopyMaxBytes(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "src-mp", 0, 0)
	mustCreateBucket(t, env, "dst-mp", 100, 0)

	srcPayload := bytes.Repeat([]byte("C"), 60)
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "src-mp",
		Key:           "sixty",
		ContentLength: 60,
		Body:          bytes.NewReader(srcPayload),
	}); err != nil {
		t.Fatalf("PutObject source: %v", err)
	}

	// Case 1: Unknown-length PutObject streams 30B first, UploadPartCopy (60B) commits cleanly
	// (30 + 60 = 90 <= 100), then PutObject's second 30B chunk sees updated commitSeq and aborts
	// with ErrQuotaExceeded so LogicalBytes stays <= 100.
	up1, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "dst-mp",
		Key:    "mp-obj",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload 1: %v", err)
	}

	chunk0Consumed := make(chan struct{})
	releaseChunk1 := make(chan struct{})
	putErrCh := make(chan error, 1)

	go func() {
		_, putErr := env.backend.PutObject(env.ctx, storage.PutObjectInput{
			Bucket:        "dst-mp",
			Key:           "unknown-put",
			ContentLength: -1,
			Body: &chunkGateReader{
				chunks: [][]byte{
					bytes.Repeat([]byte("A"), 30),
					bytes.Repeat([]byte("B"), 30),
				},
				beforeChunk: 1,
				onGate:      func() { close(chunk0Consumed) },
				release:     releaseChunk1,
			},
		})
		putErrCh <- putErr
	}()

	<-chunk0Consumed

	if _, err := env.backend.UploadPartCopy(env.ctx, storage.UploadPartCopyInput{
		SourceBucket: "src-mp",
		SourceKey:    "sixty",
		DestBucket:   "dst-mp",
		DestKey:      "mp-obj",
		UploadID:     up1.UploadID,
		PartNumber:   1,
	}); err != nil {
		close(releaseChunk1)
		t.Fatalf("UploadPartCopy (60B with 30B in-flight): %v", err)
	}

	close(releaseChunk1)
	putErr := <-putErrCh
	if !errors.Is(putErr, storage.ErrQuotaExceeded) {
		t.Fatalf("unknown-length PutObject after 60B UploadPartCopy err = %v, want ErrQuotaExceeded", putErr)
	}

	bkt, err := env.backend.GetBucket(env.ctx, "dst-mp")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bkt.LogicalBytes != 60 || bkt.LogicalBytes > bkt.MaxBytes {
		t.Fatalf("dst-mp LogicalBytes = %d (MaxBytes=%d), want 60", bkt.LogicalBytes, bkt.MaxBytes)
	}

	// Clean up upload1 and verify Case 2: 50B unknown-length in-flight blocks 60B UploadPartCopy.
	if err := env.backend.AbortMultipartUpload(env.ctx, storage.AbortMultipartUploadInput{
		Bucket:   "dst-mp",
		Key:      "mp-obj",
		UploadID: up1.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload 1: %v", err)
	}

	up2, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "dst-mp",
		Key:    "mp-obj-2",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload 2: %v", err)
	}

	chunk50Consumed := make(chan struct{})
	releasePut2 := make(chan struct{})
	put2ErrCh := make(chan error, 1)

	go func() {
		_, putErr := env.backend.PutObject(env.ctx, storage.PutObjectInput{
			Bucket:        "dst-mp",
			Key:           "unknown-put-50",
			ContentLength: -1,
			Body: &chunkGateReader{
				chunks: [][]byte{
					bytes.Repeat([]byte("D"), 50),
					[]byte("E"),
				},
				beforeChunk: 1,
				onGate:      func() { close(chunk50Consumed) },
				release:     releasePut2,
			},
		})
		put2ErrCh <- putErr
	}()

	<-chunk50Consumed

	_, copyErr := env.backend.UploadPartCopy(env.ctx, storage.UploadPartCopyInput{
		SourceBucket: "src-mp",
		SourceKey:    "sixty",
		DestBucket:   "dst-mp",
		DestKey:      "mp-obj-2",
		UploadID:     up2.UploadID,
		PartNumber:   1,
	})
	close(releasePut2)
	put2Err := <-put2ErrCh

	if !errors.Is(copyErr, storage.ErrQuotaExceeded) {
		t.Fatalf("UploadPartCopy (60B during 50B in-flight) err = %v, want ErrQuotaExceeded", copyErr)
	}
	if put2Err != nil {
		t.Fatalf("PutObject 51B err = %v, want nil", put2Err)
	}
	bkt, _ = env.backend.GetBucket(env.ctx, "dst-mp")
	if bkt.LogicalBytes != 51 || bkt.LogicalBytes > bkt.MaxBytes {
		t.Fatalf("dst-mp LogicalBytes after Case 2 = %d (MaxBytes=%d), want 51", bkt.LogicalBytes, bkt.MaxBytes)
	}
}

func TestGetObjectPreconditionPrecedenceOverRange(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "prec-b", 0, 0)

	emptyObj, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "prec-b",
		Key:           "empty.txt",
		ContentLength: 0,
		Body:          bytes.NewReader(nil),
	})
	if err != nil {
		t.Fatalf("PutObject empty: %v", err)
	}

	nonEmptyObj, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "prec-b",
		Key:           "hello.txt",
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("hello")),
	})
	if err != nil {
		t.Fatalf("PutObject hello: %v", err)
	}

	// Failing If-None-Match with invalid Range on 0-byte object must return ErrNotModified (304), not 416.
	if _, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
		Bucket:        "prec-b",
		Key:           "empty.txt",
		Range:         &storage.ByteRange{Start: 0, End: 0},
		Preconditions: storage.Preconditions{IfNoneMatch: `"` + emptyObj.ETag + `"`},
	}); !errors.Is(err, storage.ErrNotModified) {
		t.Fatalf("0-byte GetObject If-None-Match + invalid Range err = %v, want ErrNotModified", err)
	}

	// Failing If-None-Match with out-of-bounds Range on non-empty object must return ErrNotModified (304).
	if _, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
		Bucket:        "prec-b",
		Key:           "hello.txt",
		Range:         &storage.ByteRange{Start: 100, End: 200},
		Preconditions: storage.Preconditions{IfNoneMatch: `"` + nonEmptyObj.ETag + `"`},
	}); !errors.Is(err, storage.ErrNotModified) {
		t.Fatalf("non-empty GetObject If-None-Match + invalid Range err = %v, want ErrNotModified", err)
	}
}

func TestCASUploadPartCopyPayloadMD5AndOverwriteAtCeiling(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "src-b", 0, 0)
	mustCreateBucket(t, env, "dst-b", 0, 0)

	// 1. Ranged UploadPartCopy returns exact MD5 of copied slice bytes.
	srcBytes := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "src-b",
		Key:           "plain.bin",
		ContentLength: int64(len(srcBytes)),
		Body:          bytes.NewReader(srcBytes),
	}); err != nil {
		t.Fatalf("PutObject plain: %v", err)
	}

	up, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "dst-b",
		Key:    "copied.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	rangePart, err := env.backend.UploadPartCopy(env.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "src-b",
		SourceKey:       "plain.bin",
		DestBucket:      "dst-b",
		DestKey:         "copied.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 4, End: 19},
	})
	if err != nil {
		t.Fatalf("UploadPartCopy range: %v", err)
	}
	wantRangeSum := md5.Sum(srcBytes[4:20]) // #nosec G401 -- verify S3 part ETag MD5
	wantRangeETag := hex.EncodeToString(wantRangeSum[:])
	if rangePart.ETag != wantRangeETag {
		t.Fatalf("CAS UploadPartCopy range ETag = %q, want payload MD5 %q", rangePart.ETag, wantRangeETag)
	}

	// 2. Full UploadPartCopy of a multipart source object returns exact MD5 of concatenated source bytes.
	mpSrcUp, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "src-b",
		Key:    "mp-src.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload mp-src: %v", err)
	}
	part1Bytes := bytes.Repeat([]byte("P"), storage.MinMultipartPartSize)
	part2Bytes := []byte("tail-bytes-for-multipart-source")
	p1, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "src-b",
		Key:           "mp-src.bin",
		UploadID:      mpSrcUp.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(part1Bytes)),
		Body:          bytes.NewReader(part1Bytes),
	})
	if err != nil {
		t.Fatalf("UploadPart p1: %v", err)
	}
	p2, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "src-b",
		Key:           "mp-src.bin",
		UploadID:      mpSrcUp.UploadID,
		PartNumber:    2,
		ContentLength: int64(len(part2Bytes)),
		Body:          bytes.NewReader(part2Bytes),
	})
	if err != nil {
		t.Fatalf("UploadPart p2: %v", err)
	}
	if _, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "src-b",
		Key:      "mp-src.bin",
		UploadID: mpSrcUp.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: p1.ETag},
			{PartNumber: 2, ETag: p2.ETag},
		},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload mp-src: %v", err)
	}

	mpFullPart, err := env.backend.UploadPartCopy(env.ctx, storage.UploadPartCopyInput{
		SourceBucket: "src-b",
		SourceKey:    "mp-src.bin",
		DestBucket:   "dst-b",
		DestKey:      "copied.bin",
		UploadID:     up.UploadID,
		PartNumber:   2,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy multipart source: %v", err)
	}
	h := md5.New() // #nosec G401 -- verify S3 part ETag MD5
	_, _ = h.Write(part1Bytes)
	_, _ = h.Write(part2Bytes)
	wantFullETag := hex.EncodeToString(h.Sum(nil))
	if mpFullPart.ETag != wantFullETag {
		t.Fatalf("CAS UploadPartCopy multipart-source ETag = %q, want payload MD5 %q", mpFullPart.ETag, wantFullETag)
	}

	// 3. Overwrite at exact bucket max_bytes ceiling (100 -> 100 and 100 -> 50) succeeds; 100 -> 101 fails.
	mustCreateBucket(t, env, "tight-b", 100, 0)
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "tight-b",
		Key:           "k.bin",
		ContentLength: 100,
		Body:          bytes.NewReader(bytes.Repeat([]byte("x"), 100)),
	}); err != nil {
		t.Fatalf("PutObject 100B: %v", err)
	}
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "tight-b",
		Key:           "k.bin",
		ContentLength: 100,
		Body:          bytes.NewReader(bytes.Repeat([]byte("y"), 100)),
	}); err != nil {
		t.Fatalf("overwrite 100B at 100B ceiling: %v", err)
	}
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "tight-b",
		Key:           "k.bin",
		ContentLength: 101,
		Body:          bytes.NewReader(bytes.Repeat([]byte("z"), 101)),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("overwrite 101B at 100B ceiling err = %v, want ErrQuotaExceeded", err)
	}
}

func TestCASMultiSegmentReaderPinnedAcrossConcurrentDelete(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "pin-b", 0, 0)

	up, err := env.backend.CreateMultipartUpload(env.ctx, storage.CreateMultipartUploadInput{
		Bucket: "pin-b",
		Key:    "multi.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	part1Data := bytes.Repeat([]byte("A"), storage.MinMultipartPartSize)
	part2Data := bytes.Repeat([]byte("B"), 16*1024)

	p1, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "pin-b",
		Key:           "multi.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(part1Data)),
		Body:          bytes.NewReader(part1Data),
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	p2, err := env.backend.UploadPart(env.ctx, storage.UploadPartInput{
		Bucket:        "pin-b",
		Key:           "multi.bin",
		UploadID:      up.UploadID,
		PartNumber:    2,
		ContentLength: int64(len(part2Data)),
		Body:          bytes.NewReader(part2Data),
	})
	if err != nil {
		t.Fatalf("UploadPart 2: %v", err)
	}
	if _, err := env.backend.CompleteMultipartUpload(env.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "pin-b",
		Key:      "multi.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: p1.ETag},
			{PartNumber: 2, ETag: p2.ETag},
		},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	got, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "pin-b",
		Key:    "multi.bin",
	})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	defer func() { _ = got.Body.Close() }()

	// Read only the first 1 KiB (segment 0 is open; segment 1 has NOT been opened yet).
	head := make([]byte, 1024)
	if _, err := io.ReadFull(got.Body, head); err != nil {
		t.Fatalf("ReadFull head: %v", err)
	}

	// Delete the object while the multi-segment reader is mid-stream.
	if _, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{
		Bucket: "pin-b",
		Key:    "multi.bin",
	}); err != nil {
		t.Fatalf("DeleteObject mid-stream: %v", err)
	}

	// Finish reading BOTH segments through the already-opened reader; must succeed seamlessly.
	rest, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatalf("ReadAll rest after concurrent delete: %v", err)
	}
	if err := got.Body.Close(); err != nil {
		t.Fatalf("Close reader: %v", err)
	}

	want := append(append([]byte(nil), part1Data...), part2Data...)
	full := append(head, rest...)
	if !bytes.Equal(full, want) {
		t.Fatalf("streamed bytes mismatch: got %d bytes, want %d bytes", len(full), len(want))
	}

	// Once the pinned reader finishes and closes, deferred eager unlink must remove all blobs.
	blobCount, err := db.SelectOne[int](env.ctx, "SELECT COUNT(*) FROM blobs")
	if err != nil {
		t.Fatalf("count blobs: %v", err)
	}
	if blobCount != 0 {
		t.Fatalf("blobs table count after reader close = %d, want 0", blobCount)
	}
	var diskFiles int
	if err := filepath.WalkDir(env.dirs.CASBlobsDir(), func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			diskFiles++
		}
		return nil
	}); err != nil {
		t.Fatalf("WalkDir(CASBlobsDir): %v", err)
	}
	if diskFiles != 0 {
		t.Fatalf("disk blob count after reader close = %d, want 0", diskFiles)
	}
}

func TestScrubTightensLegacy0444BlobModeTo0400(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file mode tightening is Unix-only")
	}

	env := newTestEnv(t, true, nil)
	mustCreateBucket(t, env, "tighten-cas", 0, 0)

	payload := []byte("legacy-0444-cas-blob-payload")
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "tighten-cas",
		Key:           "doc.txt",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	sum := sha256HexBytes(payload)
	blobPath := filepath.Join(env.dirs.CASBlobsDir(), sum[:2], sum)
	if err := os.Chmod(blobPath, 0o444); err != nil {
		t.Fatalf("Chmod legacy 0444: %v", err)
	}

	cands, err := env.backend.ListBlobsForScrub(env.ctx, env.backend.BootWatermark().Add(time.Hour), nil, 0, false, 10)
	if err != nil || len(cands) != 1 {
		t.Fatalf("ListBlobsForScrub = (%d, %v), want (1, nil)", len(cands), err)
	}
	res, err := env.backend.VerifyBlobForScrub(env.ctx, cands[0], nil)
	if err != nil || res.Outcome != cas.ScrubOutcomeValid {
		t.Fatalf("VerifyBlobForScrub = (%+v, %v), want valid", res, err)
	}

	info, err := os.Stat(blobPath)
	if err != nil {
		t.Fatalf("Stat blob after scrub: %v", err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("blob mode after scrub = %o, want 0400", info.Mode().Perm())
	}
}
