package storage_test

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 Content-MD5/SSE-C key MD5 test fixture
	"encoding/base64"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestStoreCompleteMultipartUploadIdempotency(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			verifyMultipartIdempotencyForBackend(t, h, kind)
		})
	}
}

func startSinglePartUpload(t *testing.T, h *storeHarness, bucket, key string, payload []byte, createOpt func(*storage.CreateMultipartUploadInput), partOpt func(*storage.UploadPartInput)) (string, storage.MultipartPart) {
	t.Helper()
	createIn := storage.CreateMultipartUploadInput{Bucket: bucket, Key: key, ContentType: "application/octet-stream"}
	if createOpt != nil {
		createOpt(&createIn)
	}
	up, err := h.store.CreateMultipartUpload(h.env.Ctx, createIn)
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%s/%s): %v", bucket, key, err)
	}
	partIn := storage.UploadPartInput{
		Bucket: bucket, Key: key, UploadID: up.UploadID, PartNumber: 1,
		ContentLength: int64(len(payload)), Body: bytes.NewReader(payload),
	}
	if partOpt != nil {
		partOpt(&partIn)
	}
	part, err := h.store.UploadPart(h.env.Ctx, partIn)
	if err != nil {
		t.Fatalf("UploadPart(%s/%s): %v", bucket, key, err)
	}
	return up.UploadID, part
}

func verifyMultipartIdempotencyForBackend(t *testing.T, h *storeHarness, kind storage.StorageType) {
	t.Helper()
	bucket := "mp-idemp-" + string(kind)
	h.act.MustCreateBucket(bucket, kind)

	payload := []byte("hello idempotent multipart")
	uploadID, part := startSinglePartUpload(t, h, bucket, "retry.bin", payload,
		func(in *storage.CreateMultipartUploadInput) { in.ChecksumAlgorithm = storage.ChecksumSHA256 },
		func(in *storage.UploadPartInput) {
			in.Checksum = storage.ChecksumSpec{Algorithm: storage.ChecksumSHA256}
		},
	)

	completeIn := storage.CompleteMultipartUploadInput{
		Bucket: bucket, Key: "retry.bin", UploadID: uploadID,
		Parts: []storage.CompletePart{{
			PartNumber: 1, ETag: part.ETag,
			ChecksumAlgorithm: storage.ChecksumSHA256, ChecksumValue: part.Checksum.Value,
		}},
		DestinationPreconditions: storage.Preconditions{IfNoneMatch: "*"},
	}

	obj1, replayed1, err := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, completeIn)
	if err != nil || replayed1 {
		t.Fatalf("first Complete = (%+v, replayed=%v, err=%v)", obj1, replayed1, err)
	}
	obj2, replayed2, err := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, completeIn)
	if err != nil || !replayed2 || obj2.ETag != obj1.ETag || obj2.VersionID != obj1.VersionID || obj2.Checksum != obj1.Checksum {
		t.Fatalf("retry Complete = (%+v, replayed=%v, err=%v), want replay of %+v", obj2, replayed2, err, obj1)
	}

	verifyMismatchedRetryRejected(t, h, kind, completeIn, part.Checksum.Value)
	verifyIdempotencyCacheInvalidation(t, h, bucket, completeIn)
	if kind == storage.StorageCAS || kind == storage.StorageMemory {
		verifySSECMultipartIdempotency(t, h, bucket, payload)
	}
}

func verifyMismatchedRetryRejected(t *testing.T, h *storeHarness, kind storage.StorageType, completeIn storage.CompleteMultipartUploadInput, partCS string) {
	t.Helper()
	badParts := completeIn
	badParts.Parts = []storage.CompletePart{{
		PartNumber: 1, ETag: strings.Repeat("0", 32),
		ChecksumAlgorithm: storage.ChecksumSHA256, ChecksumValue: partCS,
	}}
	_, _, err := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, badParts)
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchUpload, "mismatched parts retry")

	probeKey := bytes.Repeat([]byte{0x11}, 32)
	probeSum := md5.Sum(probeKey) // #nosec G401 -- S3 SSE-C key MD5
	badWithSSEC := badParts
	badWithSSEC.SSECustomerAlgorithm = storage.SSEAlgorithmAES256
	badWithSSEC.SSECustomerKey = probeKey
	badWithSSEC.SSECustomerKeyMD5 = base64.StdEncoding.EncodeToString(probeSum[:])
	wantSSEErr := storage.ErrNoSuchUpload
	if kind == storage.StorageFiletree {
		wantSSEErr = storage.ErrInvalidBucketState
	}
	_, _, err = h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, badWithSSEC)
	storagetest.AssertErrIs(t, err, wantSSEErr, "mismatched parts + SSE-C probe")

	badPrecond := completeIn
	badPrecond.DestinationPreconditions = storage.Preconditions{}
	_, _, err = h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, badPrecond)
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchUpload, "mismatched preconditions retry")
}

func verifyIdempotencyCacheInvalidation(t *testing.T, h *storeHarness, bucket string, origComplete storage.CompleteMultipartUploadInput) {
	t.Helper()
	up2, part2 := startSinglePartUpload(t, h, bucket, "retry.bin", []byte("overwritten multipart payload"), nil, nil)
	complete2 := storage.CompleteMultipartUploadInput{
		Bucket: bucket, Key: "retry.bin", UploadID: up2,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: part2.ETag}},
	}
	if _, replayed, err := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, complete2); err != nil || replayed {
		t.Fatalf("overwrite Complete = (replayed=%v, err=%v)", replayed, err)
	}
	_, _, err := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, origComplete)
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchUpload, "stale upload retry after overwrite")

	h.act.MustDelete(bucket, "retry.bin")
	_, _, err = h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, complete2)
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchUpload, "retry after DeleteObject")
}

func verifySSECMultipartIdempotency(t *testing.T, h *storeHarness, bucket string, payload []byte) {
	t.Helper()
	keyBytes := bytes.Repeat([]byte{0x42}, 32)
	keySum := md5.Sum(keyBytes) // #nosec G401 -- S3 SSE-C key MD5
	keyMD5 := base64.StdEncoding.EncodeToString(keySum[:])

	wrongKey := bytes.Repeat([]byte{0x99}, 32)
	wrongSum := md5.Sum(wrongKey) // #nosec G401 -- S3 SSE-C key MD5
	wrongMD5 := base64.StdEncoding.EncodeToString(wrongSum[:])

	upID, part := startSinglePartUpload(t, h, bucket, "ssec.bin", payload,
		func(in *storage.CreateMultipartUploadInput) {
			in.SSECustomerAlgorithm = storage.SSEAlgorithmAES256
			in.SSECustomerKey = keyBytes
			in.SSECustomerKeyMD5 = keyMD5
		},
		func(in *storage.UploadPartInput) {
			in.SSECustomerAlgorithm = storage.SSEAlgorithmAES256
			in.SSECustomerKey = keyBytes
			in.SSECustomerKeyMD5 = keyMD5
		},
	)
	ssecComplete := storage.CompleteMultipartUploadInput{
		Bucket: bucket, Key: "ssec.bin", UploadID: upID,
		Parts:                []storage.CompletePart{{PartNumber: 1, ETag: part.ETag}},
		SSECustomerAlgorithm: storage.SSEAlgorithmAES256,
		SSECustomerKey:       keyBytes,
		SSECustomerKeyMD5:    keyMD5,
	}
	if _, _, err := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, ssecComplete); err != nil {
		t.Fatalf("CompleteMultipartUpload(SSE-C): %v", err)
	}

	// Wrong key + wrong parts -> ErrNoSuchUpload (no uploadID existence oracle).
	badBoth := ssecComplete
	badBoth.Parts = []storage.CompletePart{{PartNumber: 1, ETag: strings.Repeat("0", 32)}}
	badBoth.SSECustomerKey, badBoth.SSECustomerKeyMD5 = wrongKey, wrongMD5
	_, _, err := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, badBoth)
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchUpload, "SSE-C wrong key+parts")

	// Matching parts + wrong key -> ErrSSECustomerKeyMismatch.
	badKey := ssecComplete
	badKey.SSECustomerKey, badKey.SSECustomerKeyMD5 = wrongKey, wrongMD5
	_, _, err = h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, badKey)
	storagetest.AssertErrIs(t, err, storage.ErrSSECustomerKeyMismatch, "SSE-C wrong key")

	if _, replayed, err := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, ssecComplete); err != nil || !replayed {
		t.Fatalf("SSE-C matching-key retry = (replayed=%v, err=%v), want (true, nil)", replayed, err)
	}
}

type blockingCompleteBackend struct {
	storage.CoreBackend
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (b *blockingCompleteBackend) CompleteMultipartUpload(ctx context.Context, in storage.CompleteMultipartUploadInput) (storage.Object, error) {
	if b.calls.Add(1) == 1 {
		close(b.entered)
		<-b.release
	}
	return b.CoreBackend.CompleteMultipartUpload(ctx, in)
}

type completeOutcome struct {
	obj      storage.Object
	replayed bool
	err      error
}

func TestStoreCompleteMultipartUploadConcurrentRetry(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)

	t.Run("in_flight_singleflight_and_cancel", func(t *testing.T) {
		verifyInFlightSingleflightAndCancel(t, h.env.Ctx)
	})
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run("parallel_fanout_"+string(kind), func(t *testing.T) {
			verifyParallelCompleteFanout(t, h, kind)
		})
	}
}

func verifyInFlightSingleflightAndCancel(t *testing.T, ctx context.Context) {
	t.Helper()
	blocking := &blockingCompleteBackend{
		CoreBackend: memory.New(nil, nil),
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
	}
	store := storage.NewStore(nil, nil, blocking)
	act := storagetest.NewActions(t, ctx, store)
	act.MustCreateBucket("mp-inflight", storage.StorageMemory)

	up, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "mp-inflight", Key: "race.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	payload := []byte("concurrent in-flight multipart payload")
	part, err := store.UploadPart(ctx, storage.UploadPartInput{
		Bucket: "mp-inflight", Key: "race.bin", UploadID: up.UploadID, PartNumber: 1,
		ContentLength: int64(len(payload)), Body: bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	in := storage.CompleteMultipartUploadInput{
		Bucket: "mp-inflight", Key: "race.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: part.ETag}},
	}

	launch := func() <-chan completeOutcome {
		ch := make(chan completeOutcome, 1)
		go func() {
			obj, replayed, cErr := store.CompleteMultipartUploadWithStatus(ctx, in)
			ch <- completeOutcome{obj: obj, replayed: replayed, err: cErr}
		}()
		return ch
	}

	firstCh := launch()
	<-blocking.entered
	secondCh := launch()

	cancelCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	_, _, cErr := store.CompleteMultipartUploadWithStatus(cancelCtx, in)
	storagetest.AssertErrIs(t, cErr, context.DeadlineExceeded, "cancelled waiter")

	close(blocking.release)
	r1, r2 := <-firstCh, <-secondCh
	if r1.err != nil || r1.replayed || r2.err != nil || !r2.replayed || r2.obj.ETag != r1.obj.ETag {
		t.Fatalf("singleflight outcomes mismatch: r1=%+v r2=%+v", r1, r2)
	}
	if got := blocking.calls.Load(); got != 1 {
		t.Fatalf("backend CompleteMultipartUpload calls = %d, want 1", got)
	}
}

func verifyParallelCompleteFanout(t *testing.T, h *storeHarness, kind storage.StorageType) {
	t.Helper()
	bucket := "mp-race-" + string(kind)
	h.act.MustCreateBucket(bucket, kind)

	payload := bytes.Repeat([]byte("R"), 64*1024)
	upID, part := startSinglePartUpload(t, h, bucket, "fanout.bin", payload,
		func(in *storage.CreateMultipartUploadInput) { in.ChecksumAlgorithm = storage.ChecksumSHA256 },
		func(in *storage.UploadPartInput) {
			in.Checksum = storage.ChecksumSpec{Algorithm: storage.ChecksumSHA256}
		},
	)
	in := storage.CompleteMultipartUploadInput{
		Bucket: bucket, Key: "fanout.bin", UploadID: upID,
		Parts: []storage.CompletePart{{
			PartNumber: 1, ETag: part.ETag,
			ChecksumAlgorithm: storage.ChecksumSHA256, ChecksumValue: part.Checksum.Value,
		}},
	}

	const workers = 8
	start := make(chan struct{})
	results := make([]completeOutcome, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			<-start
			obj, replayed, cErr := h.store.CompleteMultipartUploadWithStatus(h.env.Ctx, in)
			results[i] = completeOutcome{obj: obj, replayed: replayed, err: cErr}
		})
	}
	close(start)
	wg.Wait()

	var firstCount, replayCount int
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("worker %d err = %v", i, r.err)
		}
		if r.obj.ETag != results[0].obj.ETag || r.obj.Checksum != results[0].obj.Checksum {
			t.Fatalf("worker %d mismatch: %+v vs %+v", i, r.obj, results[0].obj)
		}
		if r.replayed {
			replayCount++
		} else {
			firstCount++
		}
	}
	if firstCount != 1 || replayCount != workers-1 {
		t.Fatalf("firstCount=%d replayCount=%d, want 1 and %d", firstCount, replayCount, workers-1)
	}
}
