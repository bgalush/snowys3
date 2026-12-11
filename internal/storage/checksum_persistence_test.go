package storage_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestStoreDeferredTrailerChecksumVerification(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)
	payload := []byte("123456789")

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			verifyDeferredTrailerForBackend(t, h, kind, payload)
		})
	}
}

func verifyDeferredTrailerForBackend(t *testing.T, h *storeHarness, kind storage.StorageType, payload []byte) {
	t.Helper()
	bucket := "trailer-" + string(kind)
	h.act.MustCreateBucket(bucket, kind)

	// Matching deferred trailer on unknown-length PutObject persists checksum.
	okObj := h.act.MustPut(bucket, "trailer-ok.bin", payload, func(in *storage.PutObjectInput) {
		in.ContentLength = -1
		in.Checksum = storage.ChecksumSpec{
			Algorithm: storage.ChecksumCRC64NVME,
			ResolveTrailer: func() (storage.ChecksumTrailer, error) {
				return storage.ChecksumTrailer{Algorithm: storage.ChecksumCRC64NVME, Expected: "rosUhgp5mIg="}, nil
			},
		}
	})
	if okObj.Checksum.Algorithm != storage.ChecksumCRC64NVME || okObj.Checksum.Value != "rosUhgp5mIg=" {
		t.Fatalf("PutObject trailer checksum = %+v", okObj.Checksum)
	}

	// Mismatched deferred trailer rejects PutObject with ErrBadDigest and leaves counters/keys clean.
	before, err := h.store.GetBucket(h.env.Ctx, bucket)
	if err != nil {
		t.Fatalf("GetBucket(before): %v", err)
	}
	_, err = h.store.PutObject(h.env.Ctx, storage.PutObjectInput{
		Bucket: bucket, Key: "trailer-bad.bin", ContentLength: -1, Body: bytes.NewReader(payload),
		Checksum: storage.ChecksumSpec{
			Algorithm: storage.ChecksumCRC64NVME,
			ResolveTrailer: func() (storage.ChecksumTrailer, error) {
				return storage.ChecksumTrailer{Algorithm: storage.ChecksumCRC64NVME, Expected: "AAAAAAAAAAA="}, nil
			},
		},
	})
	storagetest.AssertErrIs(t, err, storage.ErrBadDigest, "PutObject mismatched trailer")
	_, err = h.store.HeadObject(h.env.Ctx, storage.HeadObjectInput{Bucket: bucket, Key: "trailer-bad.bin"})
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchKey, "HeadObject after rejected trailer")

	// Deferred trailer mismatch on UploadPart cleans staged part and leaves bucket quota intact.
	up, err := h.store.CreateMultipartUpload(h.env.Ctx, storage.CreateMultipartUploadInput{
		Bucket: bucket, Key: "mp-trailer.bin", ChecksumAlgorithm: storage.ChecksumCRC32C,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	_, err = h.store.UploadPart(h.env.Ctx, storage.UploadPartInput{
		Bucket: bucket, Key: "mp-trailer.bin", UploadID: up.UploadID, PartNumber: 1,
		ContentLength: int64(len(payload)), Body: bytes.NewReader(payload),
		Checksum: storage.ChecksumSpec{
			Algorithm: storage.ChecksumCRC32C,
			ResolveTrailer: func() (storage.ChecksumTrailer, error) {
				return storage.ChecksumTrailer{Algorithm: storage.ChecksumCRC32C, Expected: "AAAAAA=="}, nil
			},
		},
	})
	storagetest.AssertErrIs(t, err, storage.ErrBadDigest, "UploadPart mismatched trailer")

	after, err := h.store.GetBucket(h.env.Ctx, bucket)
	if err != nil {
		t.Fatalf("GetBucket(after): %v", err)
	}
	if after.LogicalBytes != before.LogicalBytes || after.ObjectCount != before.ObjectCount {
		t.Fatalf("counters drifted: before=(%d,%d) after=(%d,%d)", before.LogicalBytes, before.ObjectCount, after.LogicalBytes, after.ObjectCount)
	}
}

func TestMultiSegmentUploadPartCopySinglePart(t *testing.T) {
	t.Parallel()
	h := newStoreHarnessWithPartFloor(t, storagetest.RapidMinMultipartPartSize)
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			verifyMultiSegmentUploadPartCopy(t, h, kind)
		})
	}
}

func verifyMultiSegmentUploadPartCopy(t *testing.T, h *storeHarness, kind storage.StorageType) {
	t.Helper()
	bucket := "multi-seg-" + string(kind)
	h.act.MustCreateBucket(bucket, kind)
	if err := h.store.SetBucketVersioning(h.env.Ctx, bucket, storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	p1 := bytes.Repeat([]byte("X"), storagetest.RapidMinMultipartPartSize)
	p2 := []byte("Y-suffix")
	v1 := h.act.MustCompleteMultipart(bucket, "doc.bin", [][]byte{p1, p2}, func(in *storage.CreateMultipartUploadInput) {
		in.ChecksumAlgorithm = storage.ChecksumCRC32
		in.ChecksumType = storage.ChecksumTypeFullObject
	})

	// Copy the entire 2-segment v1 object into part 1 of a new upload.
	up, err := h.store.CreateMultipartUpload(h.env.Ctx, storage.CreateMultipartUploadInput{
		Bucket: bucket, Key: "multi-seg-copy.bin",
		ChecksumAlgorithm: storage.ChecksumCRC32C, ChecksumType: storage.ChecksumTypeFullObject,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	copiedPart, err := h.store.UploadPartCopy(h.env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: bucket, SourceKey: "doc.bin", SourceVersionID: v1.VersionID,
		DestBucket: bucket, DestKey: "multi-seg-copy.bin", UploadID: up.UploadID, PartNumber: 1,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy: %v", err)
	}
	multiObj, err := h.store.CompleteMultipartUpload(h.env.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: bucket, Key: "multi-seg-copy.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: copiedPart.ETag}},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	wantFull := append(append([]byte(nil), p1...), p2...)
	wantCRC32C, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC32C, wantFull)
	if multiObj.PartsCount != 1 || multiObj.Checksum.Value != wantCRC32C {
		t.Fatalf("multi-seg obj = parts:%d checksum:%+v, want parts:1 val:%s", multiObj.PartsCount, multiObj.Checksum, wantCRC32C)
	}
	gotBytes, _ := h.act.MustGet(bucket, "multi-seg-copy.bin", func(in *storage.GetObjectInput) { in.PartNumber = 1 })
	if !bytes.Equal(gotBytes, wantFull) {
		t.Fatalf("partNumber=1 bytes len=%d, want %d", len(gotBytes), len(wantFull))
	}
}

func TestListObjectPartsDeleteMarkerDiscrimination(t *testing.T) {
	t.Parallel()
	h := newStoreHarnessWithPartFloor(t, storagetest.RapidMinMultipartPartSize)
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "dm-parts-" + string(kind)
			h.act.MustCreateBucket(bucket, kind)
			if err := h.store.SetBucketVersioning(h.env.Ctx, bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			v1 := h.act.MustCompleteMultipart(bucket, "doc.bin", [][]byte{
				bytes.Repeat([]byte("A"), storagetest.RapidMinMultipartPartSize),
				[]byte("tail"),
			})
			dm := h.act.MustDelete(bucket, "doc.bin")

			var dmErr *storage.DeleteMarkerError
			_, err := h.store.ListObjectParts(h.env.Ctx, storage.ListObjectPartsInput{Bucket: bucket, Key: "doc.bin"})
			if !errors.As(err, &dmErr) || dmErr.MethodNotAllowed || !errors.Is(err, storage.ErrNoSuchKey) {
				t.Fatalf("ListObjectParts(unversioned dm) err = %v, want 404 DeleteMarkerError", err)
			}

			dmErr = nil
			_, err = h.store.ListObjectParts(h.env.Ctx, storage.ListObjectPartsInput{Bucket: bucket, Key: "doc.bin", VersionID: dm.VersionID})
			if !errors.As(err, &dmErr) || !dmErr.MethodNotAllowed || !errors.Is(err, storage.ErrMethodNotAllowed) {
				t.Fatalf("ListObjectParts(explicit dm) err = %v, want 405 DeleteMarkerError", err)
			}

			v1Parts, err := h.store.ListObjectParts(h.env.Ctx, storage.ListObjectPartsInput{Bucket: bucket, Key: "doc.bin", VersionID: v1.VersionID})
			if err != nil || v1Parts.TotalPartsCount != 2 || len(v1Parts.Parts) != 2 {
				t.Fatalf("ListObjectParts(v1) = %+v (err=%v), want 2 parts", v1Parts, err)
			}
		})
	}
}
