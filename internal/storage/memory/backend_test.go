package memory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func setupSQLiteMemoryBackend(t *testing.T, opts ...storagetest.EnvOption) (*Backend, *storagetest.DBEnv, storagetest.Actions) {
	t.Helper()
	env := storagetest.NewDBEnv(t, opts...)
	b := New(env.Gate, env.Quota)
	return b, env, storagetest.NewActions(t, env.Ctx, b)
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
	act := storagetest.NewActions(t, ctx, b)

	act.MustCreateBucket("mem-cap", storage.StorageMemory)
	payloadA := bytes.Repeat([]byte("A"), 60)
	act.MustPut("mem-cap", "a.bin", payloadA)

	// Known-length and unknown-length writes exceeding remaining 40B fail without evicting a.bin.
	_, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket: "mem-cap", Key: "b.bin", ContentLength: 41, Body: bytes.NewReader(bytes.Repeat([]byte("B"), 41)),
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "known-length over MemoryMaxBytes")
	_, err = b.PutObject(ctx, storage.PutObjectInput{
		Bucket: "mem-cap", Key: "stream.bin", ContentLength: -1, Body: bytes.NewReader(bytes.Repeat([]byte("S"), 45)),
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "unknown-length over MemoryMaxBytes")

	if gotA, _ := act.MustGet("mem-cap", "a.bin"); !bytes.Equal(gotA, payloadA) {
		t.Fatal("a.bin payload corrupted or evicted")
	}
	// Exact fit (40B) succeeds; in-flight bytes return to 0.
	act.MustPut("mem-cap", "c.bin", bytes.Repeat([]byte("C"), 40))
	if _, _, memInFlight := qm.InFlightBytes(); memInFlight != 0 {
		t.Fatalf("leaked inFlightMemBytes = %d", memInFlight)
	}

	// Overwrite at exact bucket max_bytes ceiling (100 -> 100 and 100 -> 50) succeeds; 100 -> 101 fails.
	b2 := New(nil, quota.NewManager(quota.Config{MemoryMaxBytes: 1 << 20}))
	act2 := storagetest.NewActions(t, ctx, b2)
	act2.MustCreateBucket("tight", storage.StorageMemory, func(in *storage.CreateBucketInput) { in.MaxBytes = 100 })
	act2.MustPut("tight", "k", bytes.Repeat([]byte("a"), 100))
	act2.MustPut("tight", "k", bytes.Repeat([]byte("b"), 100))
	_, err = b2.PutObject(ctx, storage.PutObjectInput{
		Bucket: "tight", Key: "k", ContentLength: 101, Body: bytes.NewReader(bytes.Repeat([]byte("c"), 101)),
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "101B overwrite at 100B ceiling")
	act2.MustPut("tight", "k", bytes.Repeat([]byte("d"), 50))
	if b2.CommittedMemoryBytes() != 50 {
		t.Fatalf("globalMemUsed = %d after shrink overwrite, want 50", b2.CommittedMemoryBytes())
	}
}

func TestZeroDiskAndZeroSQLiteObjectWritesAndRestartHydration(t *testing.T) {
	t.Parallel()
	b, env, act := setupSQLiteMemoryBackend(t)

	bkt := act.MustCreateBucket("ephemeral-bucket", storage.StorageMemory, func(in *storage.CreateBucketInput) {
		in.MaxBytes = 10 << 20
		in.MaxObjects = 100
	})
	if bkt.StorageType != storage.StorageMemory {
		t.Fatalf("StorageType = %q, want memory", bkt.StorageType)
	}

	data := []byte("memory-only-payload")
	act.MustPut("ephemeral-bucket", "hello.txt", data)
	act.MustCopy("ephemeral-bucket", "hello.txt", "ephemeral-bucket", "hello-copy.txt")

	up, err := b.CreateMultipartUpload(env.Ctx, storage.CreateMultipartUploadInput{Bucket: "ephemeral-bucket", Key: "mp.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	part, err := b.UploadPart(env.Ctx, storage.UploadPartInput{
		Bucket: "ephemeral-bucket", Key: "mp.bin", UploadID: up.UploadID, PartNumber: 1,
		ContentLength: 5, Body: bytes.NewReader([]byte("12345")),
	})
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	liveBkt, err := b.GetBucket(env.Ctx, "ephemeral-bucket")
	if err != nil || liveBkt.LogicalBytes != int64(len(data)*2+5) || liveBkt.ObjectCount != 2 {
		t.Fatalf("live bucket = (%+v, %v)", liveBkt, err)
	}

	assertZeroDiskAndZeroSQLiteObjects(t, env)
	verifyMemoryRestartHydrationAndConflict(t, env, b, up.UploadID, part.ETag)
}

func assertZeroDiskAndZeroSQLiteObjects(t *testing.T, env *storagetest.DBEnv) {
	t.Helper()
	for _, tbl := range []string{"objects", "object_segments", "blobs", "multipart_uploads", "multipart_parts", "multipart_part_segments"} {
		if cnt, err := db.SelectOne[int](env.Ctx, "SELECT COUNT(*) FROM "+tbl); err != nil || cnt != 0 {
			t.Fatalf("sqlite table %s count = (%d, %v), want 0", tbl, cnt, err)
		}
	}
	sc, err := db.SelectOne[struct {
		LogicalBytes int64 `db:"logical_bytes"`
		ObjectCount  int64 `db:"object_count"`
	}](env.Ctx, "SELECT logical_bytes, object_count FROM buckets WHERE name = ?", "ephemeral-bucket")
	if err != nil || sc.LogicalBytes != 0 || sc.ObjectCount != 0 {
		t.Fatalf("sqlite bucket counters = (%+v, %v), want zeros", sc, err)
	}
	for _, dir := range []string{env.Dirs.CASDir, env.Dirs.BucketsDir} {
		if n := mustCountDirFiles(t, dir); n != 0 {
			t.Fatalf("expected 0 files under %s, found %d", dir, n)
		}
	}
}

func verifyMemoryRestartHydrationAndConflict(t *testing.T, env *storagetest.DBEnv, orig *Backend, uploadID, partETag string) {
	t.Helper()
	restarted := New(env.Gate, quota.NewManager(quota.Config{}))
	rehydrated, err := restarted.GetBucket(env.Ctx, "ephemeral-bucket")
	if err != nil || rehydrated.LogicalBytes != 0 || rehydrated.ObjectCount != 0 || rehydrated.MaxBytes != 10<<20 {
		t.Fatalf("rehydrated bucket = (%+v, %v)", rehydrated, err)
	}
	_, err = restarted.HeadObject(env.Ctx, storage.HeadObjectInput{Bucket: "ephemeral-bucket", Key: "hello.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchKey, "restarted HeadObject")
	_, err = restarted.CompleteMultipartUpload(env.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "ephemeral-bucket", Key: "mp.bin", UploadID: uploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: partETag}},
	})
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchUpload, "restarted CompleteMultipartUpload")

	// Non-memory bucket in SQLite returns ErrConflict.
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(env.Ctx, db.Values{
		"name": "cas-bucket", "storage_type": "cas", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatalf("insert cas bucket: %v", err)
	}
	_, err = restarted.GetBucket(env.Ctx, "cas-bucket")
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "GetBucket on cas bucket")
	storagetest.AssertErrIs(t, restarted.DeleteBucket(env.Ctx, "cas-bucket"), storage.ErrConflict, "DeleteBucket on cas bucket")

	storagetest.AssertErrIs(t, orig.DeleteBucket(env.Ctx, "ephemeral-bucket"), storage.ErrBucketNotEmpty, "DeleteBucket non-empty")
	if err := restarted.DeleteBucket(env.Ctx, "ephemeral-bucket"); err != nil {
		t.Fatalf("DeleteBucket empty after restart: %v", err)
	}
	_, err = restarted.GetBucket(env.Ctx, "ephemeral-bucket")
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchBucket, "GetBucket after delete")
}

func TestZeroCopyCopyObjectAndUploadPartCopy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := New(nil, nil)
	act := storagetest.NewActions(t, ctx, b)

	act.MustCreateBucket("src-bkt", storage.StorageMemory)
	act.MustCreateBucket("dst-bkt", storage.StorageMemory)

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	act.MustPut("src-bkt", "src.txt", payload)

	// Zero-copy CopyObject shares memBlob without increasing globalMemUsed.
	act.MustCopy("src-bkt", "src.txt", "dst-bkt", "copy.txt")
	if b.globalMemUsed != int64(len(payload)) {
		t.Fatalf("globalMemUsed = %d after zero-copy CopyObject, want %d", b.globalMemUsed, len(payload))
	}

	// Sub-range UploadPartCopy computes exact slice MD5 and shares memBlob zero-copy.
	up, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "dst-bkt", Key: "assembled.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	pSub, err := b.UploadPartCopy(ctx, storage.UploadPartCopyInput{
		SourceBucket: "src-bkt", SourceKey: "src.txt", DestBucket: "dst-bkt", DestKey: "assembled.bin",
		UploadID: up.UploadID, PartNumber: 1, CopySourceRange: &storage.ByteRange{Start: 10, End: 25},
	})
	if err != nil || pSub.Size != 16 || pSub.ETag != storagetest.MD5Hex(payload[10:26]) {
		t.Fatalf("UploadPartCopy sub-range = (%+v, %v), want ETag=%q", pSub, err, storagetest.MD5Hex(payload[10:26]))
	}
	if _, err := b.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket: "dst-bkt", Key: "assembled.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: pSub.ETag}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	b.mu.Lock()
	blobCount := len(b.blobs)
	var singleRef int64
	for _, bl := range b.blobs {
		singleRef = bl.refCount
	}
	used := b.globalMemUsed
	b.mu.Unlock()
	if blobCount != 1 || singleRef != 3 || used != int64(len(payload)) {
		t.Fatalf("zero-copy internals: blobs=%d refCount=%d globalMemUsed=%d, want (1, 3, %d)", blobCount, singleRef, used, len(payload))
	}
}

func TestConcurrentIfNoneMatchAndRaceSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := New(nil, nil)
	act := storagetest.NewActions(t, ctx, b)
	act.MustCreateBucket("race-bkt", storage.StorageMemory)

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins, precondErrs atomic.Int32
	for i := range workers {
		wg.Go(func() {
			<-start
			payload := fmt.Appendf(nil, "worker-%02d", i)
			_, err := b.PutObject(ctx, storage.PutObjectInput{
				Bucket: "race-bkt", Key: "create-only.txt", ContentLength: int64(len(payload)),
				Body: bytes.NewReader(payload), Preconditions: storage.Preconditions{IfNoneMatch: "*"},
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

	// Open GetObject reader survives concurrent DeleteObject with intact bytes.
	oldData := bytes.Repeat([]byte("R"), 64*1024)
	sum := sha256.Sum256(oldData)
	act.MustPut("race-bkt", "stream-del.bin", oldData)
	got, err := b.GetObject(ctx, storage.GetObjectInput{Bucket: "race-bkt", Key: "stream-del.bin"})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	act.MustDelete("race-bkt", "stream-del.bin")
	if sha256.Sum256(storagetest.ReadAllAndClose(t, got.Body)) != sum {
		t.Fatal("open reader observed corrupted bytes after concurrent delete")
	}
}

func TestConcurrentCreateDeleteBucketSQLiteRace(t *testing.T) {
	t.Parallel()
	b, env, act := setupSQLiteMemoryBackend(t)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := range 6 {
		wg.Go(func() {
			<-start
			runBucketChurnWorker(t, env.Ctx, b, w)
		})
	}
	close(start)
	wg.Wait()

	sqlCount, err := db.SelectOne[int](env.Ctx, "SELECT COUNT(*) FROM buckets WHERE name = ?", "churn-bkt")
	if err != nil {
		t.Fatalf("select count: %v", err)
	}
	bkt, getErr := b.GetBucket(env.Ctx, "churn-bkt")
	switch sqlCount {
	case 0:
		storagetest.AssertErrIs(t, getErr, storage.ErrNoSuchBucket, "SQLite 0 rows")
		act.MustCreateBucket("churn-bkt", storage.StorageMemory)
	case 1:
		if getErr != nil || bkt.Name != "churn-bkt" {
			t.Fatalf("SQLite 1 row GetBucket = (%+v, %v)", bkt, getErr)
		}
	default:
		t.Fatalf("unexpected sqlCount = %d", sqlCount)
	}
	act.MustPut("churn-bkt", "ok.txt", []byte("ok"))
}

func runBucketChurnWorker(t *testing.T, ctx context.Context, b *Backend, w int) {
	for r := range 20 {
		if (w+r)%2 == 0 {
			_, err := b.CreateBucket(ctx, storage.CreateBucketInput{
				Name: "churn-bkt", StorageType: storage.StorageMemory, MaxBytes: 1024,
			})
			if err != nil && !errors.Is(err, storage.ErrBucketAlreadyExists) {
				t.Errorf("CreateBucket unexpected err: %v", err)
			}
			continue
		}
		if err := b.DeleteBucket(ctx, "churn-bkt"); err != nil && !errors.Is(err, storage.ErrNoSuchBucket) {
			t.Errorf("DeleteBucket unexpected err: %v", err)
		}
	}
}

func TestMemoryEncryptedGlobalMemQuotaAndRelease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}

	// MemoryMaxBytes=110: 100B plaintext -> 116B ciphertext (>110B), 94B -> 110B (==110B).
	b := NewWithOptions(nil, quota.NewManager(quota.Config{MemoryMaxBytes: 110}), 0, kr)
	act := storagetest.NewActions(t, ctx, b)
	act.MustCreateBucket("mem-enc", storage.StorageMemory, func(in *storage.CreateBucketInput) { in.MaxBytes = 100 })

	for _, tc := range []struct {
		key  string
		size int64
	}{
		{"over-known.bin", 100},
		{"over-stream.bin", -1},
	} {
		_, err := b.PutObject(ctx, storage.PutObjectInput{
			Bucket: "mem-enc", Key: tc.key, ContentLength: tc.size,
			Body: bytes.NewReader(bytes.Repeat([]byte("a"), 100)), SSEAlgorithm: sse.AlgorithmAES256,
		})
		storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, tc.key)
		if b.globalMemUsed != 0 {
			t.Fatalf("globalMemUsed = %d after rejected write, want 0", b.globalMemUsed)
		}
	}

	act.MustPut("mem-enc", "exact.bin", bytes.Repeat([]byte("c"), 94), func(in *storage.PutObjectInput) {
		in.ContentLength = -1
		in.SSEAlgorithm = sse.AlgorithmAES256
	})
	if bkt, _ := b.GetBucket(ctx, "mem-enc"); b.globalMemUsed != 110 || bkt.LogicalBytes != 94 {
		t.Fatalf("globalMemUsed=%d LogicalBytes=%d, want (110, 94)", b.globalMemUsed, bkt.LogicalBytes)
	}
	act.MustDelete("mem-enc", "exact.bin")
	if b.globalMemUsed != 0 {
		t.Fatalf("globalMemUsed = %d after delete, want 0", b.globalMemUsed)
	}
}

func TestMemoryEncryptedNoDedupAndZeroByteWithoutKeyRing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}
	b := NewWithOptions(nil, quota.NewManager(quota.Config{MemoryMaxBytes: 32 << 20}), 0, kr)
	act := storagetest.NewActions(t, ctx, b)
	act.MustCreateBucket("mem-sse", storage.StorageMemory)

	// Identical SSE-S3 uploads MUST NOT deduplicate.
	payload := bytes.Repeat([]byte("memory-sse-chunk-"), 128)
	act.MustPut("mem-sse", "s3-a.bin", payload, func(in *storage.PutObjectInput) { in.SSEAlgorithm = sse.AlgorithmAES256 })
	act.MustPut("mem-sse", "s3-b.bin", payload, func(in *storage.PutObjectInput) { in.SSEAlgorithm = sse.AlgorithmAES256 })

	b.mu.Lock()
	blobA := b.buckets["mem-sse"].objects["s3-a.bin"][0].segments[0].blob
	blobB := b.buckets["mem-sse"].objects["s3-b.bin"][0].segments[0].blob
	b.mu.Unlock()
	if blobA == blobB || blobA.sha256 == blobB.sha256 || bytes.Equal(blobA.data, blobB.data) {
		t.Fatal("identical SSE-S3 uploads deduplicated or reused ciphertext")
	}

	// SkipSSEValidation (ACL check) allows HeadObject on SSE-C without key; conflicting metadata rejected.
	keyA := bytes.Repeat([]byte{0x41}, 32)
	md5A, _ := storage.ValidateCustomerKeyMaterial(sse.AlgorithmAES256, keyA, "")
	act.MustPut("mem-sse", "ssec.bin", payload, func(in *storage.PutObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = sse.AlgorithmAES256, keyA, md5A
	})
	if _, err := b.HeadObject(ctx, storage.HeadObjectInput{Bucket: "mem-sse", Key: "ssec.bin", SkipSSEValidation: true}); err != nil {
		t.Fatalf("HeadObject SkipSSEValidation: %v", err)
	}

	badBlob := &memBlob{
		encoding: storage.BlobEncodingAES256GCMV1, wrappedDEK: blobA.wrappedDEK, sseCustomerKeyMD5: md5A,
		noncePrefix: blobA.noncePrefix, chunkSize: blobA.chunkSize, size: blobA.size, storedSize: blobA.storedSize, data: blobA.data,
	}
	_, err = b.openMemSegmentRange(memSegment{blob: badBlob, size: 16}, nil)
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "openMemSegmentRange conflicting metadata")

	// 0-byte SSE-S3 remains readable when KeyRing is disabled; non-empty SSE-S3 fails closed.
	act.MustPut("mem-sse", "empty-s3.bin", nil, func(in *storage.PutObjectInput) { in.SSEAlgorithm = sse.AlgorithmAES256 })
	b.keyRing, _ = sse.NewKeyRing(false, "")
	act.MustHead("mem-sse", "empty-s3.bin")
	act.MustGet("mem-sse", "empty-s3.bin")
	_, err = b.HeadObject(ctx, storage.HeadObjectInput{Bucket: "mem-sse", Key: "s3-a.bin"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "non-empty SSE-S3 without keyring")

	b.mu.Lock()
	blobA.encoding, blobA.wrappedDEK, blobA.noncePrefix = storage.BlobEncodingRaw, "", nil
	b.mu.Unlock()
	_, err = b.GetObject(ctx, storage.GetObjectInput{Bucket: "mem-sse", Key: "s3-a.bin"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "missing envelope fail-closed")
}

func TestMemoryZeroCopyErrorPreservesRefCountsAndGlobalMemUsed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}
	b := NewWithOptions(nil, quota.NewManager(quota.Config{MemoryMaxBytes: 16 << 20}), 0, kr)
	act := storagetest.NewActions(t, ctx, b)
	act.MustCreateBucket("mem-rc", storage.StorageMemory)

	act.MustPut("mem-rc", "src.bin", bytes.Repeat([]byte("corrupt-copy-src-"), 128), func(in *storage.PutObjectInput) {
		in.SSEAlgorithm = sse.AlgorithmAES256
	})
	up, err := b.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket: "mem-rc", Key: "dst.bin", SSEAlgorithm: sse.AlgorithmAES256,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	p1Data := bytes.Repeat([]byte("old-part-one-"), 64)
	if _, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket: "mem-rc", Key: "dst.bin", UploadID: up.UploadID, PartNumber: 1,
		ContentLength: int64(len(p1Data)), Body: bytes.NewReader(p1Data),
	}); err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	// Corrupt src ciphertext so zero-copy UploadPartCopy & CopyObject checksum fail mid-flight.
	b.mu.Lock()
	srcBlob := b.buckets["mem-rc"].objects["src.bin"][0].segments[0].blob
	oldPartBlob := b.buckets["mem-rc"].uploads[up.UploadID].parts[1].segments[0].blob
	srcBlob.data[0] ^= 0xff
	beforeSrcRC, beforeOldRC, beforeMem := srcBlob.refCount, oldPartBlob.refCount, b.globalMemUsed
	b.mu.Unlock()

	if _, err := b.UploadPartCopy(ctx, storage.UploadPartCopyInput{
		SourceBucket: "mem-rc", SourceKey: "src.bin", DestBucket: "mem-rc", DestKey: "dst.bin",
		UploadID: up.UploadID, PartNumber: 1, CopySourceRange: &storage.ByteRange{Start: 0, End: 127},
	}); err == nil {
		t.Fatal("expected UploadPartCopy over corrupted source to fail")
	}
	if _, err := b.CopyObject(ctx, storage.CopyObjectInput{
		SourceBucket: "mem-rc", SourceKey: "src.bin", DestBucket: "mem-rc", DestKey: "copy-fail.bin",
		SSEAlgorithm: sse.AlgorithmAES256, ChecksumAlgorithm: storage.ChecksumSHA256,
	}); err == nil {
		t.Fatal("expected CopyObject checksum recomputation over corrupted source to fail")
	}

	b.mu.Lock()
	if srcBlob.refCount != beforeSrcRC || oldPartBlob.refCount != beforeOldRC || b.globalMemUsed != beforeMem {
		t.Fatalf("refCount/mem leak: src=(%d vs %d) oldPart=(%d vs %d) mem=(%d vs %d)",
			srcBlob.refCount, beforeSrcRC, oldPartBlob.refCount, beforeOldRC, b.globalMemUsed, beforeMem)
	}
	b.mu.Unlock()

	if err := b.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{Bucket: "mem-rc", Key: "dst.bin", UploadID: up.UploadID}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	act.MustDelete("mem-rc", "src.bin")
	if b.globalMemUsed != 0 {
		t.Fatalf("globalMemUsed = %d after cleanup, want 0", b.globalMemUsed)
	}
}
