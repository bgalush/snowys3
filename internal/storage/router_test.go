package storage_test

import (
	"bytes"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

type storeHarness struct {
	env   *storagetest.DBEnv
	store *storage.Store
	act   storagetest.Actions
}

func newStoreHarness(t *testing.T, opts ...storagetest.EnvOption) *storeHarness {
	t.Helper()
	return newStoreHarnessWithPartFloor(t, 0, opts...)
}

func newStoreHarnessWithPartFloor(t *testing.T, minPartSize int64, opts ...storagetest.EnvOption) *storeHarness {
	t.Helper()
	env := storagetest.NewDBEnv(t, opts...)
	casB, err := cas.New(cas.Config{
		Dirs:                 env.Dirs,
		Gate:                 env.Gate,
		Quota:                env.Quota,
		DevMode:              true,
		MinMultipartPartSize: minPartSize,
	})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftB, err := filetree.New(filetree.Config{
		Dirs:                 env.Dirs,
		Gate:                 env.Gate,
		Quota:                env.Quota,
		DevMode:              true,
		MinMultipartPartSize: minPartSize,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	memB := memory.New(env.Gate, env.Quota)
	if minPartSize > 0 {
		memB.WithMinMultipartPartSize(minPartSize)
	}
	store := storage.NewStore(casB, ftB, memB)
	return &storeHarness{
		env:   env,
		store: store,
		act:   storagetest.NewActions(t, env.Context(), store),
	}
}

func (h *storeHarness) actions() storagetest.Actions {
	return h.act.WithContext(h.env.Context())
}

func TestStoreCrossKindCopyObject(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)
	kindBuckets := map[storage.StorageType]string{
		storage.StorageCAS:      "src-cas",
		storage.StorageFiletree: "src-ft",
		storage.StorageMemory:   "src-mem",
	}
	for kind, name := range kindBuckets {
		h.act.MustCreateBucket(name, kind)
	}

	payload := bytes.Repeat([]byte("snowys3-cross-kind-payload-"), 128)
	pairs := []struct{ src, dst storage.StorageType }{
		{storage.StorageCAS, storage.StorageFiletree},
		{storage.StorageFiletree, storage.StorageCAS},
		{storage.StorageMemory, storage.StorageCAS},
		{storage.StorageCAS, storage.StorageMemory},
		{storage.StorageFiletree, storage.StorageMemory},
		{storage.StorageMemory, storage.StorageFiletree},
	}
	for _, p := range pairs {
		verifyCrossKindCopyPair(t, h, kindBuckets[p.src], kindBuckets[p.dst], p.src, p.dst, payload)
	}
	verifyCrossKindCopyErrorsAndQuotas(t, h)
}

func verifyCrossKindCopyPair(t *testing.T, h *storeHarness, srcBucket, dstBucket string, srcKind, dstKind storage.StorageType, payload []byte) {
	t.Helper()
	srcKey := "from-" + string(srcKind) + ".bin"
	srcTags := map[string]string{"origin": string(srcKind), "keep": "yes"}
	srcObj := h.act.MustPut(srcBucket, srcKey, payload, func(in *storage.PutObjectInput) {
		in.ContentType = "application/x-snowy-test"
		in.CacheControl = "max-age=120"
		in.ContentDisposition = "inline"
		in.UserMetadata = map[string]string{"x-amz-meta-origin": string(srcKind)}
		in.Tags = srcTags
	})

	// ReplaceMetadata=false preserves ContentType, HTTP headers, UserMetadata, and Tags.
	dstPreserve := "to-" + string(dstKind) + "-from-" + string(srcKind) + "-preserve.bin"
	copiedPreserve := h.act.MustCopy(srcBucket, srcKey, dstBucket, dstPreserve, func(in *storage.CopyObjectInput) {
		in.ContentType = "text/plain"
		in.UserMetadata = map[string]string{"ignored": "yes"}
	})
	if copiedPreserve.ContentType != "application/x-snowy-test" ||
		copiedPreserve.CacheControl != "max-age=120" ||
		copiedPreserve.ContentDisposition != "inline" ||
		copiedPreserve.UserMetadata["origin"] != string(srcKind) ||
		copiedPreserve.TagCount != 2 {
		t.Fatalf("preserve metadata mismatch (%s->%s): %+v", srcKind, dstKind, copiedPreserve)
	}
	gotBytes, _ := h.act.MustGet(dstBucket, dstPreserve)
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("byte parity mismatch on %s->%s", srcKind, dstKind)
	}
	gotTags, err := h.store.GetObjectTagging(h.env.Ctx, storage.GetObjectTaggingInput{Bucket: dstBucket, Key: dstPreserve})
	if err != nil || !maps.Equal(gotTags.Tags, srcTags) {
		t.Fatalf("preserved tags (%s->%s) = (%v, %v), want %v", srcKind, dstKind, gotTags.Tags, err, srcTags)
	}

	// ReplaceMetadata=true + TaggingDirective=REPLACE overrides metadata, headers, and tags.
	dstReplace := "to-" + string(dstKind) + "-from-" + string(srcKind) + "-replace.bin"
	repTags := map[string]string{"target": string(dstKind)}
	copiedReplace := h.act.MustCopy(srcBucket, srcKey, dstBucket, dstReplace, func(in *storage.CopyObjectInput) {
		in.ReplaceMetadata = true
		in.ContentType = "text/markdown"
		in.CacheControl = "no-cache"
		in.UserMetadata = map[string]string{"x-amz-meta-target": string(dstKind)}
		in.TaggingDirective = storage.TaggingDirectiveReplace
		in.Tags = repTags
	})
	if copiedReplace.ContentType != "text/markdown" || copiedReplace.CacheControl != "no-cache" ||
		copiedReplace.UserMetadata["target"] != string(dstKind) || copiedReplace.TagCount != 1 {
		t.Fatalf("replace metadata mismatch (%s->%s): %+v", srcKind, dstKind, copiedReplace)
	}

	// SourcePreconditions: IfNoneMatch matching source maps ErrNotModified -> ErrPreconditionFailed.
	_, err = h.store.CopyObject(h.env.Ctx, storage.CopyObjectInput{
		SourceBucket:        srcBucket,
		SourceKey:           srcKey,
		DestBucket:          dstBucket,
		DestKey:             "should-not-exist",
		SourcePreconditions: storage.Preconditions{IfNoneMatch: `"` + srcObj.ETag + `"`},
	})
	storagetest.AssertErrIs(t, err, storage.ErrPreconditionFailed, "cross-kind CopyObject IfNoneMatch")
}

func verifyCrossKindCopyErrorsAndQuotas(t *testing.T, h *storeHarness) {
	t.Helper()
	_, err := h.store.CopyObject(h.env.Ctx, storage.CopyObjectInput{
		SourceBucket:    "src-cas",
		SourceKey:       "from-cas.bin",
		SourceVersionID: "v1",
		DestBucket:      "src-ft",
		DestKey:         "ver.bin",
	})
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchVersion, "nonexistent SourceVersionID")

	h.act.MustCreateBucket("dst-cap-bytes", storage.StorageFiletree, func(in *storage.CreateBucketInput) { in.MaxBytes = 100 })
	_, err = h.store.CopyObject(h.env.Ctx, storage.CopyObjectInput{
		SourceBucket: "src-cas", SourceKey: "from-cas.bin", DestBucket: "dst-cap-bytes", DestKey: "too-big.bin",
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "CopyObject exceeding dst max_bytes")

	h.act.MustCreateBucket("dst-cap-objs", storage.StorageMemory, func(in *storage.CreateBucketInput) { in.MaxObjects = 1 })
	h.act.MustPut("dst-cap-objs", "zero.bin", nil)
	_, err = h.store.CopyObject(h.env.Ctx, storage.CopyObjectInput{
		SourceBucket: "src-ft", SourceKey: "from-filetree.bin", DestBucket: "dst-cap-objs", DestKey: "second.bin",
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "CopyObject exceeding dst max_objects")
}

func TestStoreCrossKindUploadPartCopyAndCompleteMultipart(t *testing.T) {
	t.Parallel()
	h := newStoreHarnessWithPartFloor(t, storagetest.RapidMinMultipartPartSize)
	h.act.MustCreateBucket("mp-src-cas", storage.StorageCAS)
	h.act.MustCreateBucket("mp-src-mem", storage.StorageMemory)
	h.act.MustCreateBucket("mp-dst-ft", storage.StorageFiletree)

	part1Data := bytes.Repeat([]byte("A"), storagetest.RapidMinMultipartPartSize+123)
	part2FullData := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
	part2Range := &storage.ByteRange{Start: 10, End: 35}

	src1 := h.act.MustPut("mp-src-cas", "big-part.bin", part1Data)
	h.act.MustPut("mp-src-mem", "slice-src.bin", part2FullData)
	h.act.MustPut("mp-src-cas", "empty.bin", nil)

	up, err := h.store.CreateMultipartUpload(h.env.Ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-dst-ft", Key: "assembled.bin", ContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	verifyCrossKindUploadPartCopyValidation(t, h, up.UploadID, src1)

	cp1, err := h.store.UploadPartCopy(h.env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: "mp-src-cas", SourceKey: "big-part.bin",
		DestBucket: "mp-dst-ft", DestKey: "assembled.bin", UploadID: up.UploadID, PartNumber: 1,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy part 1: %v", err)
	}
	cp2, err := h.store.UploadPartCopy(h.env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: "mp-src-mem", SourceKey: "slice-src.bin",
		DestBucket: "mp-dst-ft", DestKey: "assembled.bin", UploadID: up.UploadID, PartNumber: 2,
		CopySourceRange: part2Range,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy part 2: %v", err)
	}

	completed, err := h.store.CompleteMultipartUpload(h.env.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-dst-ft", Key: "assembled.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: cp1.ETag}, {PartNumber: 2, ETag: cp2.ETag}},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	expected := append(append([]byte(nil), part1Data...), part2FullData[10:36]...)
	gotData, _ := h.act.MustGet("mp-dst-ft", "assembled.bin")
	if completed.Size != int64(len(expected)) || !bytes.Equal(gotData, expected) {
		t.Fatalf("assembled mismatch: size=%d gotLen=%d wantLen=%d", completed.Size, len(gotData), len(expected))
	}

	// Verify empty-source cross-kind UploadPartCopy + AbortMultipartUpload routing.
	abUp, err := h.store.CreateMultipartUpload(h.env.Ctx, storage.CreateMultipartUploadInput{Bucket: "mp-dst-ft", Key: "aborted.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(abort): %v", err)
	}
	if _, err := h.store.UploadPartCopy(h.env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: "mp-src-cas", SourceKey: "empty.bin",
		DestBucket: "mp-dst-ft", DestKey: "aborted.bin", UploadID: abUp.UploadID, PartNumber: 1,
	}); err != nil {
		t.Fatalf("UploadPartCopy(empty): %v", err)
	}
	if err := h.store.AbortMultipartUpload(h.env.Ctx, storage.AbortMultipartUploadInput{
		Bucket: "mp-dst-ft", Key: "aborted.bin", UploadID: abUp.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
}

func verifyCrossKindUploadPartCopyValidation(t *testing.T, h *storeHarness, uploadID string, src1 storage.Object) {
	t.Helper()
	cases := []struct {
		name    string
		in      storage.UploadPartCopyInput
		wantErr error
	}{
		{"part 0", storage.UploadPartCopyInput{SourceBucket: "mp-src-cas", SourceKey: "big-part.bin", DestBucket: "mp-dst-ft", DestKey: "assembled.bin", UploadID: uploadID, PartNumber: 0}, storage.ErrInvalidPart},
		{"0-byte range", storage.UploadPartCopyInput{SourceBucket: "mp-src-cas", SourceKey: "empty.bin", DestBucket: "mp-dst-ft", DestKey: "assembled.bin", UploadID: uploadID, PartNumber: 1, CopySourceRange: &storage.ByteRange{Start: 0, End: 0}}, storage.ErrInvalidRange},
		{"suffix range", storage.UploadPartCopyInput{SourceBucket: "mp-src-cas", SourceKey: "big-part.bin", DestBucket: "mp-dst-ft", DestKey: "assembled.bin", UploadID: uploadID, PartNumber: 1, CopySourceRange: &storage.ByteRange{Suffix: 10, End: -1}}, storage.ErrInvalidRange},
		{"negative suffix", storage.UploadPartCopyInput{SourceBucket: "mp-src-cas", SourceKey: "big-part.bin", DestBucket: "mp-dst-ft", DestKey: "assembled.bin", UploadID: uploadID, PartNumber: 1, CopySourceRange: &storage.ByteRange{Suffix: -1}}, storage.ErrInvalidRange},
		{"out of bounds", storage.UploadPartCopyInput{SourceBucket: "mp-src-cas", SourceKey: "big-part.bin", DestBucket: "mp-dst-ft", DestKey: "assembled.bin", UploadID: uploadID, PartNumber: 1, CopySourceRange: &storage.ByteRange{Start: 0, End: src1.Size + 10}}, storage.ErrInvalidRange},
		{"precondition fail", storage.UploadPartCopyInput{SourceBucket: "mp-src-cas", SourceKey: "big-part.bin", DestBucket: "mp-dst-ft", DestKey: "assembled.bin", UploadID: uploadID, PartNumber: 1, SourcePreconditions: storage.Preconditions{IfNoneMatch: `"` + src1.ETag + `"`}}, storage.ErrPreconditionFailed},
	}
	for _, tc := range cases {
		_, err := h.store.UploadPartCopy(h.env.Ctx, tc.in)
		storagetest.AssertErrIs(t, err, tc.wantErr, "UploadPartCopy("+tc.name+")")
	}
}

func TestStoreFiletreeSelfCopyNearQuotaWithReplaceMetadata(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)
	h.act.MustCreateBucket("ft-self-quota", storage.StorageFiletree, func(in *storage.CreateBucketInput) { in.MaxBytes = 100 })

	payload := bytes.Repeat([]byte("S"), 80)
	h.act.MustPut("ft-self-quota", "item.bin", payload, func(in *storage.PutObjectInput) {
		in.ContentType = "application/octet-stream"
		in.UserMetadata = map[string]string{"x-amz-meta-gen": "1"}
	})

	copied := h.act.MustCopy("ft-self-quota", "item.bin", "ft-self-quota", "item.bin", func(in *storage.CopyObjectInput) {
		in.ReplaceMetadata = true
		in.ContentType = "text/plain"
		in.UserMetadata = map[string]string{"x-amz-meta-gen": "2"}
	})
	if copied.Size != 80 || copied.ContentType != "text/plain" || copied.UserMetadata["gen"] != "2" {
		t.Fatalf("unexpected copied metadata: %+v", copied)
	}

	got, _ := h.act.MustGet("ft-self-quota", "item.bin")
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch after self-copy: len=%d want=%d", len(got), len(payload))
	}
	bk, err := h.store.GetBucket(h.env.Ctx, "ft-self-quota")
	if err != nil || bk.LogicalBytes != 80 || bk.ObjectCount != 1 {
		t.Fatalf("bucket counters = (%d, %d, err=%v), want (80, 1, nil)", bk.LogicalBytes, bk.ObjectCount, err)
	}
}

func TestConcurrentBucketConfigMutationsPreserveMemoryMirrorConsistency(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)
	const bucket = "mem-concurrent-cfg"
	h.act.MustCreateBucket(bucket, storage.StorageMemory)

	memBackend, err := h.store.BackendFor(storage.StorageMemory)
	if err != nil {
		t.Fatalf("BackendFor(memory): %v", err)
	}

	const workers, iterations = 8, 15
	errCh := make(chan error, workers*iterations)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range iterations {
				errCh <- mutateBucketConfigStep(h, bucket, w, i)
			}
		})
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent bucket config mutation failed: %v", err)
		}
	}

	sqlRow, err := storage.SelectSQLiteBucketRowByName(h.env.Ctx, bucket)
	if err != nil {
		t.Fatalf("SelectSQLiteBucketRowByName: %v", err)
	}
	wantBucket, err := sqlRow.ToBucket()
	if err != nil {
		t.Fatalf("sqlRow.ToBucket: %v", err)
	}
	gotMem, err := memBackend.GetBucket(h.env.Ctx, bucket)
	if err != nil {
		t.Fatalf("memBackend.GetBucket: %v", err)
	}
	if !reflect.DeepEqual(gotMem.PublicAccessBlock, wantBucket.PublicAccessBlock) ||
		gotMem.LifecycleJSON != wantBucket.LifecycleJSON ||
		!reflect.DeepEqual(gotMem.WebsiteConfig, wantBucket.WebsiteConfig) ||
		!gotMem.UpdatedAt.Equal(wantBucket.UpdatedAt) {
		t.Fatalf("RAM mirror diverged from SQLite:\n got=%+v\nwant=%+v", gotMem, wantBucket)
	}
}

func mutateBucketConfigStep(h *storeHarness, bucket string, w, i int) error {
	switch (w + i) % 4 {
	case 0:
		return h.store.PutPublicAccessBlock(h.env.Ctx, bucket, storage.PublicAccessBlock{
			BlockPublicAcls:       (w+i)%2 == 0,
			IgnorePublicAcls:      w%2 == 0,
			BlockPublicPolicy:     i%2 == 0,
			RestrictPublicBuckets: (w+i)%3 == 0,
		})
	case 1:
		return h.store.PutBucketTagging(h.env.Ctx, bucket, map[string]string{
			"worker": fmt.Sprintf("w%d", w),
			"iter":   fmt.Sprintf("i%d", i),
		})
	case 2:
		lc := fmt.Sprintf(`{"rules":[{"id":"r-%d-%d","status":"Enabled","prefix":"p%d/","expiration_days":%d}]}`, w, i, w, i+1)
		return h.store.PutBucketLifecycle(h.env.Ctx, bucket, lc)
	default:
		return h.store.PutBucketWebsite(h.env.Ctx, bucket, storage.WebsiteConfig{
			IndexDocument: &storage.WebsiteIndexDocument{Suffix: fmt.Sprintf("index-%d-%d.html", w, i)},
		})
	}
}

func TestObjectLockAllowsWhitespaceOnlyKeys(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			verifyWhitespaceKeyObjectLock(t, h, kind)
		})
	}
}

func verifyWhitespaceKeyObjectLock(t *testing.T, h *storeHarness, kind storage.StorageType) {
	t.Helper()
	bucket := "ws-lock-" + string(kind)
	h.act.MustCreateBucket(bucket, kind, func(in *storage.CreateBucketInput) { in.ObjectLockEnabled = true })
	const wsKey = " "
	h.act.MustPut(bucket, wsKey, []byte("space"))

	retainUntil := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	if err := h.store.PutObjectRetention(h.env.Ctx, storage.PutObjectRetentionInput{
		Bucket:    bucket,
		Key:       wsKey,
		Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: retainUntil},
	}); err != nil {
		t.Fatalf("PutObjectRetention: %v", err)
	}
	gotRet, err := h.store.GetObjectRetention(h.env.Ctx, storage.GetObjectRetentionInput{Bucket: bucket, Key: wsKey})
	if err != nil || gotRet.Mode != storage.RetentionModeGovernance || !gotRet.RetainUntilDate.Equal(retainUntil) {
		t.Fatalf("GetObjectRetention = (%+v, %v)", gotRet, err)
	}

	if err := h.store.PutObjectLegalHold(h.env.Ctx, storage.PutObjectLegalHoldInput{
		Bucket: bucket, Key: wsKey, Status: storage.LegalHoldOn,
	}); err != nil {
		t.Fatalf("PutObjectLegalHold: %v", err)
	}
	gotLH, err := h.store.GetObjectLegalHold(h.env.Ctx, storage.GetObjectLegalHoldInput{Bucket: bucket, Key: wsKey})
	if err != nil || gotLH.Status != storage.LegalHoldOn {
		t.Fatalf("GetObjectLegalHold = (%+v, %v)", gotLH, err)
	}

	// Empty key must still be rejected with ErrInvalidKey.
	_, err = h.store.GetObjectRetention(h.env.Ctx, storage.GetObjectRetentionInput{Bucket: bucket, Key: ""})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidKey, "GetObjectRetention empty")
	err = h.store.PutObjectRetention(h.env.Ctx, storage.PutObjectRetentionInput{Bucket: bucket, Key: ""})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidKey, "PutObjectRetention empty")
	_, err = h.store.GetObjectLegalHold(h.env.Ctx, storage.GetObjectLegalHoldInput{Bucket: bucket, Key: ""})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidKey, "GetObjectLegalHold empty")
	err = h.store.PutObjectLegalHold(h.env.Ctx, storage.PutObjectLegalHoldInput{Bucket: bucket, Key: "", Status: storage.LegalHoldOn})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidKey, "PutObjectLegalHold empty")
	_ = strings.TrimSpace(wsKey) // explicit whitespace key invariant
}
