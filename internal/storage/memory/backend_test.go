package memory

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
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

func setupSQLiteMemoryBackend(t *testing.T, qCfg quota.Config) (*Backend, context.Context, *sqlitex.WriterGate, layout.Dirs) {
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
	qm := quota.NewManager(qCfg)
	return New(gate, qm), ctx, gate, dirs
}

func readAllClose(t *testing.T, rc io.ReadCloser) []byte {
	t.Helper()
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return data
}

func mustCountDirFiles(t *testing.T, root string) int {
	t.Helper()
	count := 0
	err := filepath.WalkDir(root, func(_ string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && d.Name() != layout.VersionMarkerFile {
			count++
		}
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("WalkDir(%s): %v", root, err)
	}
	return count
}

func TestHardMemoryMaxBytesWithoutEviction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	qm := quota.NewManager(quota.Config{MemoryMaxBytes: 100})
	b := New(nil, qm)

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "mem-cap",
		StorageType: storage.StorageMemory,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	payloadA := bytes.Repeat([]byte("A"), 60)
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-cap",
		Key:           "a.bin",
		ContentLength: int64(len(payloadA)),
		Body:          bytes.NewReader(payloadA),
	}); err != nil {
		t.Fatalf("PutObject a.bin: %v", err)
	}

	// Known-length exceeding remaining 40 bytes fails with ErrQuotaExceeded and never evicts a.bin.
	payloadB := bytes.Repeat([]byte("B"), 41)
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-cap",
		Key:           "b.bin",
		ContentLength: int64(len(payloadB)),
		Body:          bytes.NewReader(payloadB),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("PutObject over memory_max_bytes err = %v, want ErrQuotaExceeded", err)
	}

	// Unknown-length stream exceeding remaining 40 bytes aborts mid-stream with ErrQuotaExceeded.
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-cap",
		Key:           "stream.bin",
		ContentLength: -1,
		Body:          bytes.NewReader(bytes.Repeat([]byte("S"), 45)),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("unknown-length PutObject over memory_max_bytes err = %v, want ErrQuotaExceeded", err)
	}

	// Verify a.bin is intact and untouched.
	gotA, err := b.GetObject(ctx, storage.GetObjectInput{Bucket: "mem-cap", Key: "a.bin"})
	if err != nil {
		t.Fatalf("GetObject a.bin: %v", err)
	}
	if !bytes.Equal(readAllClose(t, gotA.Body), payloadA) {
		t.Fatal("a.bin payload corrupted or evicted")
	}

	// Verify exact fit (40 bytes) succeeds.
	payloadC := bytes.Repeat([]byte("C"), 40)
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-cap",
		Key:           "c.bin",
		ContentLength: int64(len(payloadC)),
		Body:          bytes.NewReader(payloadC),
	}); err != nil {
		t.Fatalf("PutObject exact fit c.bin: %v", err)
	}

	_, _, memInFlight := qm.InFlightBytes()
	if memInFlight != 0 {
		t.Fatalf("leaked inFlightMemBytes = %d", memInFlight)
	}
}

func TestZeroDiskAndZeroSQLiteObjectWritesAndRestartHydration(t *testing.T) {
	t.Parallel()
	b, ctx, gate, dirs := setupSQLiteMemoryBackend(t, quota.Config{})

	bkt, err := b.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "ephemeral-bucket",
		StorageType: storage.StorageMemory,
		MaxBytes:    10 << 20,
		MaxObjects:  100,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if bkt.StorageType != storage.StorageMemory {
		t.Fatalf("StorageType = %q, want memory", bkt.StorageType)
	}

	data := []byte("memory-only-payload")
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ephemeral-bucket",
		Key:           "hello.txt",
		ContentLength: int64(len(data)),
		Body:          bytes.NewReader(data),
		UserMetadata:  map[string]string{"X-Amz-Meta-Note": "ram"},
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	if _, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket: "ephemeral-bucket",
		SourceKey:    "hello.txt",
		DestBucket:   "ephemeral-bucket",
		DestKey:      "hello-copy.txt",
	}); err != nil {
		t.Fatalf("CopyObject: %v", err)
	}

	up, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket: "ephemeral-bucket",
		Key:    "mp.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	part, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "ephemeral-bucket",
		Key:           "mp.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("12345")),
	})
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	// GetBucket must overlay live RAM counters without writing them to SQLite.
	liveBkt, err := b.GetBucket(ctx, "ephemeral-bucket")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	wantLogical := int64(len(data)*2 + 5)
	if liveBkt.LogicalBytes != wantLogical || liveBkt.ObjectCount != 2 {
		t.Fatalf("live bucket = (bytes=%d, objects=%d), want (%d, 2)", liveBkt.LogicalBytes, liveBkt.ObjectCount, wantLogical)
	}

	// Verify zero SQLite writes to objects, segments, blobs, or multipart tables, and zero disk files.
	for _, tbl := range []string{"objects", "object_segments", "blobs", "multipart_uploads", "multipart_parts", "multipart_part_segments"} {
		cnt, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM "+tbl)
		if err != nil {
			t.Fatalf("count %s: %v", tbl, err)
		}
		if cnt != 0 {
			t.Fatalf("sqlite table %s has %d rows, want 0", tbl, cnt)
		}
	}
	type sqlCounters struct {
		LogicalBytes int64 `db:"logical_bytes"`
		ObjectCount  int64 `db:"object_count"`
	}
	sc, err := db.SelectOne[sqlCounters](ctx, "SELECT logical_bytes, object_count FROM buckets WHERE name = ?", "ephemeral-bucket")
	if err != nil {
		t.Fatalf("select sql bucket counters: %v", err)
	}
	if sc.LogicalBytes != 0 || sc.ObjectCount != 0 {
		t.Fatalf("sqlite bucket counters mutated: %+v, want zeros", sc)
	}
	for _, dir := range []string{dirs.CASDir, dirs.BucketsDir} {
		if n := mustCountDirFiles(t, dir); n != 0 {
			t.Fatalf("expected 0 files under %s, found %d", dir, n)
		}
	}

	// Simulate server restart with a fresh MemoryBackend against the same SQLite DB.
	restarted := New(gate, quota.NewManager(quota.Config{}))
	rehydratedBkt, err := restarted.GetBucket(ctx, "ephemeral-bucket")
	if err != nil {
		t.Fatalf("restarted GetBucket: %v", err)
	}
	if rehydratedBkt.LogicalBytes != 0 || rehydratedBkt.ObjectCount != 0 || rehydratedBkt.MaxBytes != 10<<20 {
		t.Fatalf("rehydrated bucket = %+v, want empty RAM counters and MaxBytes=10MiB", rehydratedBkt)
	}
	if _, err := restarted.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ephemeral-bucket", Key: "hello.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("restarted HeadObject err = %v, want ErrNoSuchKey", err)
	}
	if _, err := restarted.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "ephemeral-bucket",
		Key:      "mp.bin",
		UploadID: up.UploadID,
		Parts:    []storage.CompletePart{{PartNumber: 1, ETag: part.ETag}},
	}); !errors.Is(err, storage.ErrNoSuchUpload) {
		t.Fatalf("restarted CompleteMultipartUpload err = %v, want ErrNoSuchUpload", err)
	}

	// Non-memory bucket in SQLite must return ErrConflict.
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":         "cas-bucket",
		"storage_type": "cas",
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert cas bucket: %v", err)
	}
	if _, err := restarted.GetBucket(ctx, "cas-bucket"); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("GetBucket on cas bucket err = %v, want ErrConflict", err)
	}
	if err := restarted.DeleteBucket(ctx, "cas-bucket"); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("DeleteBucket on cas bucket err = %v, want ErrConflict", err)
	}

	// DeleteBucket rejects non-empty bucket on original backend, succeeds on restarted empty bucket.
	if err := b.DeleteBucket(ctx, "ephemeral-bucket"); !errors.Is(err, storage.ErrBucketNotEmpty) {
		t.Fatalf("DeleteBucket non-empty err = %v, want ErrBucketNotEmpty", err)
	}
	if err := restarted.DeleteBucket(ctx, "ephemeral-bucket"); err != nil {
		t.Fatalf("DeleteBucket empty after restart: %v", err)
	}
	if _, err := restarted.GetBucket(ctx, "ephemeral-bucket"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("GetBucket after delete err = %v, want ErrNoSuchBucket", err)
	}
}

func TestZeroByteObjectAndRange416(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := New(nil, nil)

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "zero-bkt"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	obj, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "zero-bkt",
		Key:           "empty.bin",
		ContentLength: 0,
		Body:          bytes.NewReader(nil),
	})
	if err != nil {
		t.Fatalf("PutObject 0-byte: %v", err)
	}
	if obj.Size != 0 || obj.ETag != storage.EmptyMD5 || obj.SHA256 == nil || *obj.SHA256 != storage.EmptySHA256 {
		t.Fatalf("unexpected 0-byte object metadata: %+v", obj)
	}
	if obj.ContentType != storage.DefaultContentType {
		t.Fatalf("ContentType = %q, want %q", obj.ContentType, storage.DefaultContentType)
	}

	got, err := b.GetObject(ctx, storage.GetObjectInput{Bucket: "zero-bkt", Key: "empty.bin"})
	if err != nil {
		t.Fatalf("GetObject 0-byte: %v", err)
	}
	if got.StatusCode != http.StatusOK || len(readAllClose(t, got.Body)) != 0 {
		t.Fatalf("unexpected 0-byte GetObject output: status=%d", got.StatusCode)
	}

	for _, br := range []storage.ByteRange{
		{Start: 0, End: 0},
		{Start: 0, End: -1},
		{Suffix: 1, End: -1},
	} {
		r := br
		if _, err := b.GetObject(ctx, storage.GetObjectInput{
			Bucket: "zero-bkt",
			Key:    "empty.bin",
			Range:  &r,
		}); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("0-byte Range %+v err = %v, want ErrInvalidRange", br, err)
		}
	}
}

func TestZeroCopyCopyObjectAndUploadPartCopy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := New(nil, nil)

	for _, name := range []string{"src-bkt", "dst-bkt"} {
		if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{
			Name:       name,
			MaxObjects: 2,
			MaxBytes:   100,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", name, err)
		}
	}

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz") // 36 bytes
	srcObj, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "src-bkt",
		Key:           "src.txt",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		ContentType:   "text/plain",
		UserMetadata:  map[string]string{"Author": "Alice"},
	})
	if err != nil {
		t.Fatalf("PutObject src.txt: %v", err)
	}

	zeroObj, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "src-bkt",
		Key:           "zero.txt",
		ContentLength: 0,
		Body:          nil,
	})
	if err != nil {
		t.Fatalf("PutObject zero.txt: %v", err)
	}

	// CopyObject source precondition If-None-Match failure must return ErrPreconditionFailed (412), not 304.
	if _, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket:        "src-bkt",
		SourceKey:           "src.txt",
		DestBucket:          "dst-bkt",
		DestKey:             "copy.txt",
		SourcePreconditions: storage.Preconditions{IfNoneMatch: srcObj.ETag},
	}); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("CopyObject source If-None-Match err = %v, want ErrPreconditionFailed", err)
	}

	// Zero-copy CopyObject preserves metadata by default and shares memBlob without increasing globalMemUsed.
	copied, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket: "src-bkt",
		SourceKey:    "src.txt",
		DestBucket:   "dst-bkt",
		DestKey:      "copy.txt",
	})
	if err != nil {
		t.Fatalf("CopyObject: %v", err)
	}
	if copied.ETag != srcObj.ETag || copied.ContentType != "text/plain" || copied.UserMetadata["author"] != "Alice" {
		t.Fatalf("unexpected copied metadata: %+v", copied)
	}
	if b.globalMemUsed != int64(len(payload)) {
		t.Fatalf("globalMemUsed = %d after zero-copy CopyObject, want %d", b.globalMemUsed, len(payload))
	}

	// UploadPartCopy: 0-byte source with range -> ErrInvalidRange; without range -> EmptyMD5.
	up, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket: "dst-bkt",
		Key:    "assembled.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if _, err := b.UploadPartCopy(ctx, storage.UploadPartCopyInput{
		SourceBucket:    "src-bkt",
		SourceKey:       "zero.txt",
		DestBucket:      "dst-bkt",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 0, End: 0},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("UploadPartCopy 0-byte with range err = %v, want ErrInvalidRange", err)
	}

	pZero, err := b.UploadPartCopy(ctx, storage.UploadPartCopyInput{
		SourceBucket: "src-bkt",
		SourceKey:    "zero.txt",
		DestBucket:   "dst-bkt",
		DestKey:      "assembled.bin",
		UploadID:     up.UploadID,
		PartNumber:   1,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy zero.txt: %v", err)
	}
	if pZero.Size != 0 || pZero.ETag != zeroObj.ETag {
		t.Fatalf("unexpected 0-byte part copy: %+v", pZero)
	}

	// Sub-range part copy (overwrite part 1 with bytes 10..25 => "abcdefghijklmnopqrstuvwxyz"[:16]).
	pSub, err := b.UploadPartCopy(ctx, storage.UploadPartCopyInput{
		SourceBucket:    "src-bkt",
		SourceKey:       "src.txt",
		DestBucket:      "dst-bkt",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 10, End: 25},
	})
	if err != nil {
		t.Fatalf("UploadPartCopy sub-range: %v", err)
	}
	if len(pSub.ETag) != 32 || pSub.Size != 16 {
		t.Fatalf("unexpected sub-range part copy: %+v", pSub)
	}

	// Complete multipart upload with 1 part (max_objects = 2, dst-bkt currently has 1 object copy.txt).
	comp, err := b.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "dst-bkt",
		Key:      "assembled.bin",
		UploadID: up.UploadID,
		Parts:    []storage.CompletePart{{PartNumber: 1, ETag: pSub.ETag}},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	if comp.Size != 16 {
		t.Fatalf("assembled.bin size = %d, want 16", comp.Size)
	}

	// Verify max_objects ceiling blocks new CopyObject, but allows overwrite.
	if _, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket: "src-bkt",
		SourceKey:    "src.txt",
		DestBucket:   "dst-bkt",
		DestKey:      "third.txt",
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("CopyObject over max_objects err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket: "src-bkt",
		SourceKey:    "src.txt",
		DestBucket:   "dst-bkt",
		DestKey:      "assembled.bin",
	}); err != nil {
		t.Fatalf("CopyObject overwrite at max_objects ceiling err = %v", err)
	}

	// Verify globalMemUsed is still exactly 36 (src.txt only, zero.txt is 0 bytes).
	if b.globalMemUsed != 36 {
		t.Fatalf("globalMemUsed = %d, want 36", b.globalMemUsed)
	}
}

func TestMultipartBoundsUnusedCleanupAndDiscontinuousRangeReads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := New(nil, nil)

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "mp-bkt"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	up, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-bkt",
		Key:    "big.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	for _, badPart := range []int{0, -1, 10001} {
		if _, err := b.UploadPart(ctx, storage.UploadPartInput{
			Bucket:        "mp-bkt",
			Key:           "big.bin",
			UploadID:      up.UploadID,
			PartNumber:    badPart,
			ContentLength: 1,
			Body:          bytes.NewReader([]byte("x")),
		}); !errors.Is(err, storage.ErrInvalidPart) {
			t.Fatalf("UploadPart(%d) err = %v, want ErrInvalidPart", badPart, err)
		}
	}

	part1Data := bytes.Repeat([]byte("1"), storage.MinMultipartPartSize)
	part2Data := bytes.Repeat([]byte("2"), 1024)
	unusedData := bytes.Repeat([]byte("U"), 4096)
	smallData := bytes.Repeat([]byte("S"), 100)

	p1, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "mp-bkt",
		Key:           "big.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(part1Data)),
		Body:          bytes.NewReader(part1Data),
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	p2, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "mp-bkt",
		Key:           "big.bin",
		UploadID:      up.UploadID,
		PartNumber:    2,
		ContentLength: int64(len(part2Data)),
		Body:          bytes.NewReader(part2Data),
	})
	if err != nil {
		t.Fatalf("UploadPart 2: %v", err)
	}
	p3Unused, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "mp-bkt",
		Key:           "big.bin",
		UploadID:      up.UploadID,
		PartNumber:    3,
		ContentLength: int64(len(unusedData)),
		Body:          bytes.NewReader(unusedData),
	})
	if err != nil {
		t.Fatalf("UploadPart 3: %v", err)
	}
	p4Small, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "mp-bkt",
		Key:           "big.bin",
		UploadID:      up.UploadID,
		PartNumber:    4,
		ContentLength: int64(len(smallData)),
		Body:          bytes.NewReader(smallData),
	})
	if err != nil {
		t.Fatalf("UploadPart 4: %v", err)
	}

	// ListParts pagination.
	maxTwo := 2
	lp1, err := b.ListParts(ctx, storage.ListPartsInput{
		Bucket:   "mp-bkt",
		Key:      "big.bin",
		UploadID: up.UploadID,
		MaxParts: &maxTwo,
	})
	if err != nil || !lp1.IsTruncated || len(lp1.Parts) != 2 || lp1.NextPartNumberMarker != 2 {
		t.Fatalf("ListParts page 1 = %+v, err=%v", lp1, err)
	}
	lp2, err := b.ListParts(ctx, storage.ListPartsInput{
		Bucket:           "mp-bkt",
		Key:              "big.bin",
		UploadID:         up.UploadID,
		PartNumberMarker: lp1.NextPartNumberMarker,
		MaxParts:         &maxTwo,
	})
	if err != nil || lp2.IsTruncated || len(lp2.Parts) != 2 {
		t.Fatalf("ListParts page 2 = %+v, err=%v", lp2, err)
	}

	// Non-ascending order -> ErrInvalidPartOrder.
	if _, err := b.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bkt",
		Key:      "big.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 2, ETag: p2.ETag},
			{PartNumber: 1, ETag: p1.ETag},
		},
	}); !errors.Is(err, storage.ErrInvalidPartOrder) {
		t.Fatalf("CompleteMultipartUpload out-of-order err = %v, want ErrInvalidPartOrder", err)
	}

	// Non-final part < 5 MiB -> ErrEntityTooSmall.
	if _, err := b.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bkt",
		Key:      "big.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 4, ETag: p4Small.ETag},
			{PartNumber: 5, ETag: p3Unused.ETag},
		},
	}); err == nil {
		t.Fatal("expected error for invalid/too-small non-final part")
	}
	if _, err := b.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bkt",
		Key:      "big.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 3, ETag: p3Unused.ETag},
			{PartNumber: 4, ETag: p4Small.ETag},
		},
	}); !errors.Is(err, storage.ErrEntityTooSmall) {
		t.Fatalf("CompleteMultipartUpload <5MiB non-final err = %v, want ErrEntityTooSmall", err)
	}

	// Valid completion with parts 1 and 2; unused parts 3 and 4 must be released!
	obj, err := b.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-bkt",
		Key:      "big.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: `"` + p1.ETag + `"`},
			{PartNumber: 2, ETag: p2.ETag},
		},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload valid: %v", err)
	}

	// Verify multipart ETag format "<md5>-2" and SHA256 == nil.
	m1, _ := hex.DecodeString(p1.ETag)
	m2, _ := hex.DecodeString(p2.ETag)
	h := md5.New()
	_, _ = h.Write(m1)
	_, _ = h.Write(m2)
	wantETag := fmt.Sprintf("%x-2", h.Sum(nil))
	if obj.ETag != wantETag || obj.SHA256 != nil {
		t.Fatalf("multipart obj = %+v, want ETag=%s SHA256=nil", obj, wantETag)
	}

	wantUsed := int64(len(part1Data) + len(part2Data))
	bkt, _ := b.GetBucket(ctx, "mp-bkt")
	if bkt.LogicalBytes != wantUsed || bkt.ObjectCount != 1 {
		t.Fatalf("bucket counters = (%d, %d), want (%d, 1)", bkt.LogicalBytes, bkt.ObjectCount, wantUsed)
	}
	if b.globalMemUsed != wantUsed {
		t.Fatalf("globalMemUsed = %d after unused part cleanup, want %d", b.globalMemUsed, wantUsed)
	}

	// Range GET spanning the boundary between part 1 and part 2.
	spanRange := storage.ByteRange{Start: int64(len(part1Data)) - 10, End: int64(len(part1Data)) + 9}
	gotSpan, err := b.GetObject(ctx, storage.GetObjectInput{
		Bucket: "mp-bkt",
		Key:    "big.bin",
		Range:  &spanRange,
	})
	if err != nil {
		t.Fatalf("GetObject span range: %v", err)
	}
	spanBytes := readAllClose(t, gotSpan.Body)
	wantSpan := append(bytes.Repeat([]byte("1"), 10), bytes.Repeat([]byte("2"), 10)...)
	if !bytes.Equal(spanBytes, wantSpan) {
		t.Fatalf("span bytes = %q, want %q", spanBytes, wantSpan)
	}

	// AbortMultipartUpload frees staged blobs and bucket LogicalBytes.
	upAbort, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-bkt",
		Key:    "aborted.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload abort: %v", err)
	}
	if _, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "mp-bkt",
		Key:           "aborted.bin",
		UploadID:      upAbort.UploadID,
		PartNumber:    1,
		ContentLength: 50,
		Body:          bytes.NewReader(bytes.Repeat([]byte("Z"), 50)),
	}); err != nil {
		t.Fatalf("UploadPart abort: %v", err)
	}
	if err := b.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
		Bucket:   "mp-bkt",
		Key:      "aborted.bin",
		UploadID: upAbort.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	bktAfterAbort, _ := b.GetBucket(ctx, "mp-bkt")
	if bktAfterAbort.LogicalBytes != wantUsed || b.globalMemUsed != wantUsed {
		t.Fatalf("counters after abort = (bucket=%d, global=%d), want %d", bktAfterAbort.LogicalBytes, b.globalMemUsed, wantUsed)
	}
}

func TestRenameObjectAndListingPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := New(nil, nil)

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{
		Name:       "ren-bkt",
		MaxBytes:   20,
		MaxObjects: 2,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	o1, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ren-bkt",
		Key:           "a/1",
		ContentLength: 10,
		Body:          bytes.NewReader(bytes.Repeat([]byte("1"), 10)),
	})
	if err != nil {
		t.Fatalf("PutObject a/1: %v", err)
	}
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ren-bkt",
		Key:           "a/2",
		ContentLength: 10,
		Body:          bytes.NewReader(bytes.Repeat([]byte("2"), 10)),
	}); err != nil {
		t.Fatalf("PutObject a/2: %v", err)
	}

	// Cross-bucket and versionId rejected.
	if _, err := b.RenameObject(ctx, storage.RenameObjectInput{
		Bucket:       "ren-bkt",
		SourceBucket: "other-bkt",
		SourceKey:    "a/1",
		DestKey:      "b/1",
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("cross-bucket rename err = %v, want ErrInvalidArgument", err)
	}
	if _, err := b.RenameObject(ctx, storage.RenameObjectInput{
		Bucket:          "ren-bkt",
		SourceKey:       "a/1",
		SourceVersionID: "null",
		DestKey:         "b/1",
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("versionId rename err = %v, want ErrInvalidArgument", err)
	}

	// Self-rename precondition check.
	if _, err := b.RenameObject(ctx, storage.RenameObjectInput{
		Bucket:              "ren-bkt",
		SourceKey:           "a/1",
		DestKey:             "a/1",
		SourcePreconditions: storage.Preconditions{IfMatch: `"wrong"`},
	}); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("self-rename bad IfMatch err = %v, want ErrPreconditionFailed", err)
	}
	if _, err := b.RenameObject(ctx, storage.RenameObjectInput{
		Bucket:              "ren-bkt",
		SourceKey:           "a/1",
		DestKey:             "a/1",
		SourcePreconditions: storage.Preconditions{IfMatch: o1.ETag},
	}); err != nil {
		t.Fatalf("self-rename valid IfMatch: %v", err)
	}

	// Rename at max_objects=2 and max_bytes=20 ceiling succeeds without quota failure.
	if _, err := b.RenameObject(ctx, storage.RenameObjectInput{
		Bucket:            "ren-bkt",
		SourceKey:         "a/1",
		DestKey:           "a0",
		DestPreconditions: storage.Preconditions{IfNoneMatch: "*"},
	}); err != nil {
		t.Fatalf("RenameObject at ceiling: %v", err)
	}
	if _, err := b.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ren-bkt", Key: "a/1"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("old key after rename err = %v, want ErrNoSuchKey", err)
	}

	// Overwrite existing key via RenameObject decrements ObjectCount and releases overwritten blob.
	if _, err := b.RenameObject(ctx, storage.RenameObjectInput{
		Bucket:    "ren-bkt",
		SourceKey: "a0",
		DestKey:   "a/2",
	}); err != nil {
		t.Fatalf("RenameObject overwrite: %v", err)
	}
	bkt, _ := b.GetBucket(ctx, "ren-bkt")
	if bkt.ObjectCount != 1 || bkt.LogicalBytes != 10 || b.globalMemUsed != 10 {
		t.Fatalf("after rename overwrite: bucket=(%d,%d) globalMemUsed=%d, want (1,10), 10", bkt.ObjectCount, bkt.LogicalBytes, b.globalMemUsed)
	}

	// Listing pagination with delimiter and sibling key ordering ("a/1", "a/2", "a0", "b").
	listBkt := New(nil, nil)
	if _, err := listBkt.CreateBucket(ctx, storage.CreateBucketInput{Name: "list-bkt"}); err != nil {
		t.Fatalf("CreateBucket list-bkt: %v", err)
	}
	for _, k := range []string{"a/1", "a/2", "a0", "b"} {
		if _, err := listBkt.PutObject(ctx, storage.PutObjectInput{
			Bucket:        "list-bkt",
			Key:           k,
			ContentLength: 1,
			Body:          bytes.NewReader([]byte("x")),
		}); err != nil {
			t.Fatalf("PutObject %s: %v", k, err)
		}
	}

	maxOne := 1
	p1, err := listBkt.ListObjectsV2(ctx, storage.ListObjectsInput{
		Bucket:    "list-bkt",
		Delimiter: "/",
		MaxKeys:   &maxOne,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 p1: %v", err)
	}
	if !p1.IsTruncated || len(p1.CommonPrefixes) != 1 || p1.CommonPrefixes[0].Prefix != "a/" || p1.NextContinuationToken != "a/2" {
		t.Fatalf("unexpected p1 = %+v", p1)
	}

	p2, err := listBkt.ListObjectsV2(ctx, storage.ListObjectsInput{
		Bucket:            "list-bkt",
		Delimiter:         "/",
		ContinuationToken: p1.NextContinuationToken,
		StartAfter:        "z", // ContinuationToken must override StartAfter
		MaxKeys:           &maxOne,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 p2: %v", err)
	}
	if !p2.IsTruncated || len(p2.CommonPrefixes) != 0 || len(p2.Contents) != 1 || p2.Contents[0].Key != "a0" {
		t.Fatalf("unexpected p2 = %+v", p2)
	}

	p3, err := listBkt.ListObjectsV2(ctx, storage.ListObjectsInput{
		Bucket:            "list-bkt",
		Delimiter:         "/",
		ContinuationToken: p2.NextContinuationToken,
		MaxKeys:           &maxOne,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 p3: %v", err)
	}
	if p3.IsTruncated || len(p3.Contents) != 1 || p3.Contents[0].Key != "b" {
		t.Fatalf("unexpected p3 = %+v", p3)
	}

	// StartAfter equal to a CommonPrefix ("a/") must skip all keys under "a/" and advance to "a0".
	pAfterCP, err := listBkt.ListObjectsV2(ctx, storage.ListObjectsInput{
		Bucket:     "list-bkt",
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

	zero := 0
	p0, err := listBkt.ListObjectsV2(ctx, storage.ListObjectsInput{
		Bucket:  "list-bkt",
		MaxKeys: &zero,
	})
	if err != nil || p0.IsTruncated || p0.KeyCount != 0 {
		t.Fatalf("MaxKeys=0 output = %+v, err=%v", p0, err)
	}
}

func TestConcurrentIfNoneMatchAndRaceSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := New(nil, nil)

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "race-bkt"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins atomic.Int32
	var precondErrs atomic.Int32

	for i := range workers {
		wg.Go(func() {
			<-start
			payload := fmt.Appendf(nil, "worker-%02d", i)
			_, err := b.PutObject(ctx, storage.PutObjectInput{
				Bucket:        "race-bkt",
				Key:           "create-only.txt",
				ContentLength: int64(len(payload)),
				Body:          bytes.NewReader(payload),
				Preconditions: storage.Preconditions{IfNoneMatch: "*"},
			})
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, storage.ErrPreconditionFailed):
				precondErrs.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || precondErrs.Load() != workers-1 {
		t.Fatalf("wins=%d precondErrs=%d, want 1 and %d", wins.Load(), precondErrs.Load(), workers-1)
	}

	// Concurrent GetObject + DeleteObject on same key must remain race-free and return intact old bytes.
	oldData := bytes.Repeat([]byte("R"), 64*1024)
	sum := sha256.Sum256(oldData)
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "race-bkt",
		Key:           "stream-del.bin",
		ContentLength: int64(len(oldData)),
		Body:          bytes.NewReader(oldData),
	}); err != nil {
		t.Fatalf("PutObject stream-del.bin: %v", err)
	}

	got, err := b.GetObject(ctx, storage.GetObjectInput{Bucket: "race-bkt", Key: "stream-del.bin"})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	if _, err := b.DeleteObject(ctx, storage.DeleteObjectInput{Bucket: "race-bkt", Key: "stream-del.bin"}); err != nil {
		t.Fatalf("DeleteObject while reader open: %v", err)
	}
	readBack := readAllClose(t, got.Body)
	if sha256.Sum256(readBack) != sum {
		t.Fatal("open reader observed corrupted bytes after concurrent delete")
	}
}

func TestNilBodyPositiveLengthAndUploadPartCopyRangeValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := New(nil, nil)

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "val-bkt"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "val-bkt",
		Key:           "nil-body.txt",
		ContentLength: 10,
		Body:          nil,
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("PutObject nil body with ContentLength>0 err = %v, want ErrInvalidArgument", err)
	}

	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "val-bkt",
		Key:           "src.txt",
		ContentLength: 8,
		Body:          bytes.NewReader([]byte("abcdefgh")),
	}); err != nil {
		t.Fatalf("PutObject src.txt: %v", err)
	}

	up, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket: "val-bkt",
		Key:    "mp.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	if _, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "val-bkt",
		Key:           "mp.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: 5,
		Body:          nil,
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("UploadPart nil body with ContentLength>0 err = %v, want ErrInvalidArgument", err)
	}

	for _, badRange := range []storage.ByteRange{
		{Suffix: 4, End: -1},
		{Start: 0, End: -1},
	} {
		r := badRange
		if _, err := b.UploadPartCopy(ctx, storage.UploadPartCopyInput{
			SourceBucket:    "val-bkt",
			SourceKey:       "src.txt",
			DestBucket:      "val-bkt",
			DestKey:         "mp.bin",
			UploadID:        up.UploadID,
			PartNumber:      1,
			CopySourceRange: &r,
		}); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("UploadPartCopy range %+v err = %v, want ErrInvalidRange", badRange, err)
		}
	}
}

func TestConcurrentCreateDeleteBucketSQLiteRace(t *testing.T) {
	t.Parallel()
	b, ctx, _, _ := setupSQLiteMemoryBackend(t, quota.Config{})

	const workers = 6
	const rounds = 20
	var wg sync.WaitGroup
	start := make(chan struct{})

	for w := range workers {
		wg.Go(func() {
			<-start
			for r := range rounds {
				if (w+r)%2 == 0 {
					_, err := b.CreateBucket(ctx, storage.CreateBucketInput{
						Name:        "churn-bkt",
						StorageType: storage.StorageMemory,
						MaxBytes:    1024,
					})
					if err != nil && !errors.Is(err, storage.ErrBucketAlreadyExists) {
						t.Errorf("CreateBucket unexpected err: %v", err)
					}
				} else {
					err := b.DeleteBucket(ctx, "churn-bkt")
					if err != nil && !errors.Is(err, storage.ErrNoSuchBucket) {
						t.Errorf("DeleteBucket unexpected err: %v", err)
					}
				}
			}
		})
	}
	close(start)
	wg.Wait()

	// Ensure SQLite and RAM agree on final state and bucket remains usable.
	sqlCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM buckets WHERE name = ?", "churn-bkt")
	if err != nil {
		t.Fatalf("select count: %v", err)
	}
	bkt, getErr := b.GetBucket(ctx, "churn-bkt")
	switch sqlCount {
	case 0:
		if !errors.Is(getErr, storage.ErrNoSuchBucket) {
			t.Fatalf("SQLite has 0 rows, GetBucket err = %v, want ErrNoSuchBucket", getErr)
		}
		if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "churn-bkt"}); err != nil {
			t.Fatalf("final CreateBucket: %v", err)
		}
	case 1:
		if getErr != nil {
			t.Fatalf("SQLite has 1 row, GetBucket err = %v", getErr)
		}
		if bkt.Name != "churn-bkt" {
			t.Fatalf("unexpected bucket %+v", bkt)
		}
	default:
		t.Fatalf("unexpected sqlCount = %d", sqlCount)
	}

	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "churn-bkt",
		Key:           "ok.txt",
		ContentLength: 2,
		Body:          bytes.NewReader([]byte("ok")),
	}); err != nil {
		t.Fatalf("PutObject after churn: %v", err)
	}
}

func TestMemoryContentLengthMismatchAndUploadPartCopyETagAndOverwriteAtCeiling(t *testing.T) {
	t.Parallel()
	b, ctx, _, _ := setupSQLiteMemoryBackend(t, quota.Config{MemoryMaxBytes: 1 << 20})

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "mem-edge", MaxBytes: 100}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// 1. Short-body PutObject rejected with ErrInvalidArgument.
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-edge",
		Key:           "short.txt",
		ContentLength: 10,
		Body:          bytes.NewReader([]byte("short")),
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("PutObject short body err = %v, want ErrInvalidArgument", err)
	}

	// 2. Short-body UploadPart rejected with ErrInvalidArgument.
	up, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "mem-edge", Key: "mp.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if _, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "mem-edge",
		Key:           "mp.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: 10,
		Body:          bytes.NewReader([]byte("short")),
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("UploadPart short body err = %v, want ErrInvalidArgument", err)
	}
	if err := b.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{Bucket: "mem-edge", Key: "mp.bin", UploadID: up.UploadID}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}

	// 3. Overwrite at exact bucket max_bytes ceiling (100 -> 100 and 100 -> 50) succeeds, 100 -> 101 fails.
	payload100 := bytes.Repeat([]byte("a"), 100)
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-edge",
		Key:           "full.bin",
		ContentLength: 100,
		Body:          bytes.NewReader(payload100),
	}); err != nil {
		t.Fatalf("PutObject 100B: %v", err)
	}
	payload100b := bytes.Repeat([]byte("b"), 100)
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-edge",
		Key:           "full.bin",
		ContentLength: 100,
		Body:          bytes.NewReader(payload100b),
	}); err != nil {
		t.Fatalf("overwrite 100B at 100B ceiling: %v", err)
	}
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-edge",
		Key:           "full.bin",
		ContentLength: 101,
		Body:          bytes.NewReader(bytes.Repeat([]byte("c"), 101)),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("overwrite 101B at 100B ceiling err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-edge",
		Key:           "full.bin",
		ContentLength: 50,
		Body:          bytes.NewReader(bytes.Repeat([]byte("d"), 50)),
	}); err != nil {
		t.Fatalf("overwrite 50B at 100B ceiling: %v", err)
	}

	// 4. UploadPartCopy ranged copy returns exact MD5 of copied slice bytes.
	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "mem-copy"}); err != nil {
		t.Fatalf("CreateBucket mem-copy: %v", err)
	}
	srcBytes := []byte("0123456789abcdefghij")
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-copy",
		Key:           "src.bin",
		ContentLength: int64(len(srcBytes)),
		Body:          bytes.NewReader(srcBytes),
	}); err != nil {
		t.Fatalf("PutObject src: %v", err)
	}
	upCopy, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "mem-copy", Key: "dst.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload dst: %v", err)
	}
	part, err := b.UploadPartCopy(ctx, storage.UploadPartCopyInput{
		SourceBucket:    "mem-copy",
		SourceKey:       "src.bin",
		DestBucket:      "mem-copy",
		DestKey:         "dst.bin",
		UploadID:        upCopy.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 5, End: 14},
	})
	if err != nil {
		t.Fatalf("UploadPartCopy range: %v", err)
	}
	wantSum := md5.Sum(srcBytes[5:15]) // #nosec G401 -- verify S3 part ETag MD5
	wantETag := hex.EncodeToString(wantSum[:])
	if part.ETag != wantETag {
		t.Fatalf("UploadPartCopy range ETag = %q, want payload MD5 %q", part.ETag, wantETag)
	}

	// 5. Concurrent ensureBucket reads racing with DeleteBucket must stay race-free under -race.
	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "race-bkt"}); err != nil {
		t.Fatalf("CreateBucket race-bkt: %v", err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 8 {
		wg.Go(func() {
			<-start
			if i == 0 {
				_ = b.DeleteBucket(ctx, "race-bkt")
			} else {
				_, _ = b.GetBucket(ctx, "race-bkt")
			}
		})
	}
	close(start)
	wg.Wait()
}

func TestMemoryEncryptedGlobalMemQuotaAndRelease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}

	// MemoryMaxBytes = 110: 100B plaintext -> 116B ciphertext (> 110B), 94B plaintext -> 110B ciphertext (== 110B).
	qm := quota.NewManager(quota.Config{MemoryMaxBytes: 110})
	b := NewWithOptions(nil, qm, 0, kr)
	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "mem-enc", MaxBytes: 100}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// 1. Known-length 100B SSE-S3 (116B ciphertext > 110B cap) fails ErrQuotaExceeded.
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-enc",
		Key:           "over-known.bin",
		ContentLength: 100,
		Body:          bytes.NewReader(bytes.Repeat([]byte("a"), 100)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("known-length encrypted PutObject err = %v, want ErrQuotaExceeded", err)
	}
	if b.globalMemUsed != 0 {
		t.Fatalf("globalMemUsed = %d after rejected known-length write, want 0", b.globalMemUsed)
	}

	// 2. Unknown-length 100B SSE-S3 (116B ciphertext > 110B cap) fails ErrQuotaExceeded.
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-enc",
		Key:           "over-stream.bin",
		ContentLength: -1,
		Body:          bytes.NewReader(bytes.Repeat([]byte("b"), 100)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("unknown-length encrypted PutObject err = %v, want ErrQuotaExceeded", err)
	}
	if b.globalMemUsed != 0 {
		t.Fatalf("globalMemUsed = %d after rejected unknown-length write, want 0", b.globalMemUsed)
	}

	// 3. Unknown-length 94B SSE-S3 (110B ciphertext == 110B cap) succeeds: globalMemUsed=110, LogicalBytes=94.
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-enc",
		Key:           "exact.bin",
		ContentLength: -1,
		Body:          bytes.NewReader(bytes.Repeat([]byte("c"), 94)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("unknown-length 94B encrypted PutObject: %v", err)
	}
	if b.globalMemUsed != 110 {
		t.Fatalf("globalMemUsed = %d, want 110 (ciphertext storedSize)", b.globalMemUsed)
	}
	bkt, err := b.GetBucket(ctx, "mem-enc")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bkt.LogicalBytes != 94 {
		t.Fatalf("bucket LogicalBytes = %d, want 94 (plaintext)", bkt.LogicalBytes)
	}

	// 4. Delete releases exact storedSize (110 -> 0).
	if _, err := b.DeleteObject(ctx, storage.DeleteObjectInput{Bucket: "mem-enc", Key: "exact.bin"}); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	if b.globalMemUsed != 0 {
		t.Fatalf("globalMemUsed = %d after delete, want 0", b.globalMemUsed)
	}

	// 5. Bucket logical quota stays on plaintext bytes when MemoryMaxBytes is generous.
	qm2 := quota.NewManager(quota.Config{MemoryMaxBytes: 1000})
	b2 := NewWithOptions(nil, qm2, 0, kr)
	if _, err := b2.CreateBucket(ctx, storage.CreateBucketInput{Name: "mem-logical", MaxBytes: 100}); err != nil {
		t.Fatalf("CreateBucket(2): %v", err)
	}
	if _, err := b2.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-logical",
		Key:           "fit.bin",
		ContentLength: 100,
		Body:          bytes.NewReader(bytes.Repeat([]byte("d"), 100)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("100B SSE-S3 inside 100B bucket logical quota: %v", err)
	}
	if b2.globalMemUsed != 116 {
		t.Fatalf("globalMemUsed = %d, want 116", b2.globalMemUsed)
	}
}

func TestMemoryEncryptedRoundTripNoDedupSSECAndZeroByteWithoutKeyRing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}
	qm := quota.NewManager(quota.Config{MemoryMaxBytes: 32 << 20})
	b := NewWithOptions(nil, qm, 0, kr)

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "mem-sse"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// 1. Identical SSE-S3 uploads MUST NOT deduplicate and MUST round-trip across chunk boundaries.
	payload := bytes.Repeat([]byte("memory-sse-chunk-boundary-data-"), 4500) // > 2 * 64 KiB
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-sse",
		Key:           "s3-a.bin",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject s3-a: %v", err)
	}
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-sse",
		Key:           "s3-b.bin",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject s3-b: %v", err)
	}
	b.mu.Lock()
	objA := b.buckets["mem-sse"].objects["s3-a.bin"][0]
	objB := b.buckets["mem-sse"].objects["s3-b.bin"][0]
	blobA := objA.segments[0].blob
	blobB := objB.segments[0].blob
	b.mu.Unlock()
	if blobA == blobB || blobA.sha256 == blobB.sha256 || bytes.Equal(blobA.data, blobB.data) {
		t.Fatalf("identical SSE-S3 uploads deduplicated or reused ciphertext")
	}

	// Full read + cross-chunk range read via openMemSegmentRange.
	getA, err := b.GetObject(ctx, storage.GetObjectInput{Bucket: "mem-sse", Key: "s3-a.bin"})
	if err != nil {
		t.Fatalf("GetObject s3-a: %v", err)
	}
	gotA, _ := io.ReadAll(getA.Body)
	_ = getA.Body.Close()
	if !bytes.Equal(gotA, payload) {
		t.Fatalf("SSE-S3 full read mismatch")
	}
	rng := &storage.ByteRange{Start: 65500, End: 131200}
	getRange, err := b.GetObject(ctx, storage.GetObjectInput{Bucket: "mem-sse", Key: "s3-a.bin", Range: rng})
	if err != nil {
		t.Fatalf("GetObject range: %v", err)
	}
	gotRange, _ := io.ReadAll(getRange.Body)
	_ = getRange.Body.Close()
	if !bytes.Equal(gotRange, payload[65500:131201]) {
		t.Fatalf("SSE-S3 range read mismatch")
	}

	// 2. SSE-C validation, SkipSSEValidation (ACL), multipart, and cross-mode copy.
	keyA := bytes.Repeat([]byte{0x41}, 32)
	keyB := bytes.Repeat([]byte{0x42}, 32)
	md5A, _ := storage.ValidateCustomerKeyMaterial(sse.AlgorithmAES256, keyA, "")
	md5B, _ := storage.ValidateCustomerKeyMaterial(sse.AlgorithmAES256, keyB, "")

	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:               "mem-sse",
		Key:                  "ssec.bin",
		ContentLength:        int64(len(payload)),
		Body:                 bytes.NewReader(payload),
		SSECustomerAlgorithm: sse.AlgorithmAES256,
		SSECustomerKey:       keyA,
		SSECustomerKeyMD5:    md5A,
	}); err != nil {
		t.Fatalf("PutObject SSE-C: %v", err)
	}
	if _, err := b.HeadObject(ctx, storage.HeadObjectInput{Bucket: "mem-sse", Key: "ssec.bin"}); !errors.Is(err, storage.ErrSSECustomerKeyMissing) {
		t.Fatalf("HeadObject SSE-C missing key err = %v, want ErrSSECustomerKeyMissing", err)
	}
	if _, err := b.HeadObject(ctx, storage.HeadObjectInput{
		Bucket:               "mem-sse",
		Key:                  "ssec.bin",
		SSECustomerAlgorithm: sse.AlgorithmAES256,
		SSECustomerKey:       keyB,
		SSECustomerKeyMD5:    md5B,
	}); !errors.Is(err, storage.ErrSSECustomerKeyMismatch) {
		t.Fatalf("HeadObject SSE-C wrong key err = %v, want ErrSSECustomerKeyMismatch", err)
	}
	if _, err := b.HeadObject(ctx, storage.HeadObjectInput{
		Bucket:            "mem-sse",
		Key:               "ssec.bin",
		SkipSSEValidation: true,
	}); err != nil {
		t.Fatalf("HeadObject SSE-C SkipSSEValidation (ACL): %v", err)
	}

	// Cross-mode copy SSE-C(keyA) -> SSE-S3 and SSE-C(keyA) -> SSE-C(keyB).
	if _, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket:                   "mem-sse",
		SourceKey:                      "ssec.bin",
		DestBucket:                     "mem-sse",
		DestKey:                        "ssec-to-s3.bin",
		CopySourceSSECustomerAlgorithm: sse.AlgorithmAES256,
		CopySourceSSECustomerKey:       keyA,
		CopySourceSSECustomerKeyMD5:    md5A,
		SSEAlgorithm:                   sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("CopyObject SSE-C->SSE-S3: %v", err)
	}
	if _, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket:                   "mem-sse",
		SourceKey:                      "ssec.bin",
		DestBucket:                     "mem-sse",
		DestKey:                        "ssec-to-keyB.bin",
		CopySourceSSECustomerAlgorithm: sse.AlgorithmAES256,
		CopySourceSSECustomerKey:       keyA,
		CopySourceSSECustomerKeyMD5:    md5A,
		SSECustomerAlgorithm:           sse.AlgorithmAES256,
		SSECustomerKey:                 keyB,
		SSECustomerKeyMD5:              md5B,
	}); err != nil {
		t.Fatalf("CopyObject SSE-C(A)->SSE-C(B): %v", err)
	}
	getB, err := b.GetObject(ctx, storage.GetObjectInput{
		Bucket:               "mem-sse",
		Key:                  "ssec-to-keyB.bin",
		SSECustomerAlgorithm: sse.AlgorithmAES256,
		SSECustomerKey:       keyB,
		SSECustomerKeyMD5:    md5B,
	})
	if err != nil {
		t.Fatalf("GetObject ssec-to-keyB: %v", err)
	}
	gotB, _ := io.ReadAll(getB.Body)
	_ = getB.Body.Close()
	if !bytes.Equal(gotB, payload) {
		t.Fatalf("SSE-C re-keyed read mismatch")
	}

	// 3. Conflicting metadata on encrypted memory blob rejected by openMemSegmentRange (Finding #8).
	badBlob := &memBlob{
		encoding:          storage.BlobEncodingAES256GCMV1,
		wrappedDEK:        blobA.wrappedDEK,
		sseCustomerKeyMD5: md5A,
		noncePrefix:       blobA.noncePrefix,
		chunkSize:         blobA.chunkSize,
		size:              blobA.size,
		storedSize:        blobA.storedSize,
		data:              blobA.data,
	}
	if _, err := b.openMemSegmentRange(memSegment{blob: badBlob, size: 16}, nil); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("openMemSegmentRange conflicting SSE metadata err = %v, want ErrCorruptedObject", err)
	}

	// 4. 0-byte SSE-S3 object remains readable even when KeyRing is disabled (Finding #9).
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-sse",
		Key:           "empty-s3.bin",
		ContentLength: 0,
		Body:          bytes.NewReader(nil),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject empty SSE-S3: %v", err)
	}
	b.keyRing, _ = sse.NewKeyRing(false, "")
	if _, err := b.HeadObject(ctx, storage.HeadObjectInput{Bucket: "mem-sse", Key: "empty-s3.bin"}); err != nil {
		t.Fatalf("HeadObject 0-byte SSE-S3 with disabled keyring: %v", err)
	}
	getEmpty, err := b.GetObject(ctx, storage.GetObjectInput{Bucket: "mem-sse", Key: "empty-s3.bin"})
	if err != nil {
		t.Fatalf("GetObject 0-byte SSE-S3 with disabled keyring: %v", err)
	}
	_ = getEmpty.Body.Close()
	if _, err := b.HeadObject(ctx, storage.HeadObjectInput{Bucket: "mem-sse", Key: "s3-a.bin"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("HeadObject non-empty SSE-S3 with disabled keyring err = %v, want ErrCorruptedObject", err)
	}

	// Non-empty SSE-S3 object with corrupt metadata pointing at a raw blob (no wrappedDEK)
	// must still fail closed when the keyring is disabled.
	b.mu.Lock()
	blobA.encoding = storage.BlobEncodingRaw
	blobA.wrappedDEK = ""
	blobA.noncePrefix = nil
	b.mu.Unlock()
	if _, err := b.HeadObject(ctx, storage.HeadObjectInput{Bucket: "mem-sse", Key: "s3-a.bin"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("HeadObject non-empty SSE-S3 with missing envelope err = %v, want ErrCorruptedObject", err)
	}
	if _, err := b.GetObject(ctx, storage.GetObjectInput{Bucket: "mem-sse", Key: "s3-a.bin"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject non-empty SSE-S3 with missing envelope err = %v, want ErrCorruptedObject", err)
	}
}

func TestMemoryZeroCopyErrorPreservesRefCountsAndGlobalMemUsed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}
	qm := quota.NewManager(quota.Config{MemoryMaxBytes: 16 << 20})
	b := NewWithOptions(nil, qm, 0, kr)

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "mem-rc"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	srcData := bytes.Repeat([]byte("corrupt-copy-src-"), 128)
	if _, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "mem-rc",
		Key:           "src.bin",
		ContentLength: int64(len(srcData)),
		Body:          bytes.NewReader(srcData),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject src: %v", err)
	}

	// Start SSE-S3 multipart upload and stage part 1 with valid data.
	up, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket:       "mem-rc",
		Key:          "dst.bin",
		SSEAlgorithm: sse.AlgorithmAES256,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	part1Data := bytes.Repeat([]byte("old-part-one-"), 64)
	if _, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "mem-rc",
		Key:           "dst.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(part1Data)),
		Body:          bytes.NewReader(part1Data),
	}); err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}

	// Corrupt src.bin's ciphertext in RAM so computeCopyPartETag / checksum fails on zero-copy SSE-S3 -> SSE-S3.
	b.mu.Lock()
	srcBlob := b.buckets["mem-rc"].objects["src.bin"][0].segments[0].blob
	oldPartBlob := b.buckets["mem-rc"].uploads[up.UploadID].parts[1].segments[0].blob
	srcBlob.data[0] ^= 0xff
	beforeSrcRC := srcBlob.refCount
	beforeOldPartRC := oldPartBlob.refCount
	beforeGlobalMem := b.globalMemUsed
	b.mu.Unlock()

	// 1. Ranged UploadPartCopy overwriting part 1 MUST fail cleanly without leaking partSegs or double-releasing oldPart.
	if _, err := b.UploadPartCopy(ctx, storage.UploadPartCopyInput{
		SourceBucket:    "mem-rc",
		SourceKey:       "src.bin",
		DestBucket:      "mem-rc",
		DestKey:         "dst.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 0, End: 127},
	}); err == nil {
		t.Fatal("expected UploadPartCopy over corrupted SSE-S3 source to fail")
	}

	b.mu.Lock()
	if srcBlob.refCount != beforeSrcRC {
		t.Fatalf("srcBlob.refCount = %d after failed UploadPartCopy, want %d", srcBlob.refCount, beforeSrcRC)
	}
	if oldPartBlob.refCount != beforeOldPartRC {
		t.Fatalf("oldPartBlob.refCount = %d after failed UploadPartCopy, want %d", oldPartBlob.refCount, beforeOldPartRC)
	}
	if b.globalMemUsed != beforeGlobalMem {
		t.Fatalf("globalMemUsed = %d after failed UploadPartCopy, want %d", b.globalMemUsed, beforeGlobalMem)
	}
	b.mu.Unlock()

	// 2. CopyObject zero-copy with explicit checksum recomputation over corrupted SSE-S3 source MUST also preserve refCount.
	if _, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket:      "mem-rc",
		SourceKey:         "src.bin",
		DestBucket:        "mem-rc",
		DestKey:           "copy-fail.bin",
		SSEAlgorithm:      sse.AlgorithmAES256,
		ChecksumAlgorithm: storage.ChecksumSHA256,
	}); err == nil {
		t.Fatal("expected CopyObject checksum recomputation over corrupted SSE-S3 source to fail")
	}
	b.mu.Lock()
	if srcBlob.refCount != beforeSrcRC {
		t.Fatalf("srcBlob.refCount = %d after failed CopyObject, want %d", srcBlob.refCount, beforeSrcRC)
	}
	if b.globalMemUsed != beforeGlobalMem {
		t.Fatalf("globalMemUsed = %d after failed CopyObject, want %d", b.globalMemUsed, beforeGlobalMem)
	}
	b.mu.Unlock()

	// 3. Aborting the multipart upload + deleting src.bin MUST return globalMemUsed to exactly 0!
	if err := b.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
		Bucket:   "mem-rc",
		Key:      "dst.bin",
		UploadID: up.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	if _, err := b.DeleteObject(ctx, storage.DeleteObjectInput{Bucket: "mem-rc", Key: "src.bin"}); err != nil {
		t.Fatalf("DeleteObject src.bin: %v", err)
	}
	if b.globalMemUsed != 0 {
		t.Fatalf("globalMemUsed = %d after cleanup, want 0", b.globalMemUsed)
	}
}
