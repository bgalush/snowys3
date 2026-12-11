package feature_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestMultipartTTLExpiryEnforcementAndReaperJob(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	svc := services.From(client.Context())
	if svc == nil || svc.Store == nil {
		t.Fatalf("expected services.Store in test context")
	}

	kinds := []struct {
		bucket string
		kind   storage.StorageType
	}{
		{"reap-cas", storage.StorageCAS},
		{"reap-ft", storage.StorageFiletree},
		{"reap-mem", storage.StorageMemory},
	}

	expiredPayload := bytes.Repeat([]byte("expired-part-payload"), 64)
	freshPayload := bytes.Repeat([]byte("fresh-part-payload!!"), 32)
	srcPayload := []byte("copy-source-object")

	expiredUploads := make(map[string]storage.MultipartUpload)
	expiredPartETags := make(map[string]string)
	freshUploads := make(map[string]storage.MultipartUpload)

	// Step 1: Create buckets, source objects, and first batch of multipart uploads.
	for _, tc := range kinds {
		ctx := client.Context()
		if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{Name: tc.bucket, StorageType: tc.kind}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", tc.bucket, err)
		}
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket: tc.bucket, Key: "src.bin", ContentLength: int64(len(srcPayload)), Body: bytes.NewReader(srcPayload),
		}); err != nil {
			t.Fatalf("PutObject(%s src.bin): %v", tc.bucket, err)
		}
		up, etag := seedMultipartWithPart(t, ctx, svc, tc.bucket, "expired.bin", expiredPayload)
		expiredUploads[tc.bucket] = up
		expiredPartETags[tc.bucket] = etag
	}

	// Step 2: Advance 100h and start a second batch of uploads that remain unexpired at +170h.
	client.Travel(100 * time.Hour)
	for _, tc := range kinds {
		freshUploads[tc.bucket], _ = seedMultipartWithPart(t, client.Context(), svc, tc.bucket, "fresh.bin", freshPayload)
	}

	// Step 3: Advance 70h (total 170h > 168h TTL for batch 1, 70h < 168h for batch 2).
	client.Travel(70 * time.Hour)
	for _, tc := range kinds {
		assertExpiredUploadRejected(t, client.Context(), svc, tc.bucket, expiredUploads[tc.bucket].UploadID, expiredPartETags[tc.bucket], freshUploads[tc.bucket].UploadID)
	}

	// Step 4: Run reaper job and verify expired uploads, quota, and staging artifacts are reclaimed.
	if err := (jobs.ReapExpiredMultipartUploads{}).Handle(client.Context()); err != nil {
		t.Fatalf("ReapExpiredMultipartUploads.Handle: %v", err)
	}

	wantRemainingBytes := int64(len(srcPayload) + len(freshPayload))
	for _, tc := range kinds {
		ctx := client.Context()
		if bk, err := svc.Store.GetBucket(ctx, tc.bucket); err != nil || bk.LogicalBytes != wantRemainingBytes {
			t.Fatalf("bucket %s LogicalBytes after reap = (%v, %v), want %d", tc.bucket, bk.LogicalBytes, err, wantRemainingBytes)
		}
		if parts, err := svc.Store.ListParts(ctx, storage.ListPartsInput{
			Bucket: tc.bucket, Key: "fresh.bin", UploadID: freshUploads[tc.bucket].UploadID,
		}); err != nil || len(parts.Parts) != 1 {
			t.Fatalf("fresh upload in %s unexpectedly damaged: parts=%+v err=%v", tc.bucket, parts, err)
		}
	}

	// Filetree expired staging dir removed; fresh staging dir remains; CAS keeps only 2 blobs.
	expFTDir := filepath.Join(svc.Dirs.BucketsDir, "reap-ft", ".snowy-staging", "mp-"+expiredUploads["reap-ft"].UploadID)
	freshFTDir := filepath.Join(svc.Dirs.BucketsDir, "reap-ft", ".snowy-staging", "mp-"+freshUploads["reap-ft"].UploadID)
	assertPathsExist(t, []string{expFTDir}, false)
	assertPathsExist(t, []string{freshFTDir}, true)

	if casBlobFiles := countRegularFiles(t, svc.Dirs.CASBlobsDir()); casBlobFiles != 2 {
		t.Fatalf("CAS on-disk blob count after reap = %d, want 2 (src + fresh)", casBlobFiles)
	}
	if reaped, err := svc.Store.ReapExpiredMultipartUploads(client.Context()); err != nil || reaped != 0 {
		t.Fatalf("second ReapExpiredMultipartUploads = (%d, %v), want (0, nil)", reaped, err)
	}
}

func seedMultipartWithPart(t *testing.T, ctx context.Context, svc *services.Services, bucket, key string, payload []byte) (storage.MultipartUpload, string) {
	t.Helper()
	up, err := svc.Store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: bucket, Key: key})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%s %s): %v", bucket, key, err)
	}
	part, err := svc.Store.UploadPart(ctx, storage.UploadPartInput{
		Bucket: bucket, Key: key, UploadID: up.UploadID, PartNumber: 1,
		ContentLength: int64(len(payload)), Body: bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("UploadPart(%s %s): %v", bucket, key, err)
	}
	return up, part.ETag
}

func assertExpiredUploadRejected(t *testing.T, ctx context.Context, svc *services.Services, bucket, expiredID, expiredETag, freshID string) {
	t.Helper()
	if _, err := svc.Store.UploadPart(ctx, storage.UploadPartInput{
		Bucket: bucket, Key: "expired.bin", UploadID: expiredID, PartNumber: 2, ContentLength: 3, Body: strings.NewReader("abc"),
	}); !errors.Is(err, storage.ErrNoSuchUpload) {
		t.Fatalf("UploadPart(%s expired) err = %v, want ErrNoSuchUpload", bucket, err)
	}
	if _, err := svc.Store.UploadPartCopy(ctx, storage.UploadPartCopyInput{
		SourceBucket: bucket, SourceKey: "src.bin", DestBucket: bucket, DestKey: "expired.bin", UploadID: expiredID, PartNumber: 2,
	}); !errors.Is(err, storage.ErrNoSuchUpload) {
		t.Fatalf("UploadPartCopy(%s expired) err = %v, want ErrNoSuchUpload", bucket, err)
	}
	if _, err := svc.Store.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
		Bucket: bucket, Key: "expired.bin", UploadID: expiredID, Parts: []storage.CompletePart{{PartNumber: 1, ETag: expiredETag}},
	}); !errors.Is(err, storage.ErrNoSuchUpload) {
		t.Fatalf("CompleteMultipartUpload(%s expired) err = %v, want ErrNoSuchUpload", bucket, err)
	}
	if _, err := svc.Store.ListParts(ctx, storage.ListPartsInput{
		Bucket: bucket, Key: "expired.bin", UploadID: expiredID,
	}); !errors.Is(err, storage.ErrNoSuchUpload) {
		t.Fatalf("ListParts(%s expired) err = %v, want ErrNoSuchUpload", bucket, err)
	}
	listed, err := svc.Store.ListMultipartUploads(ctx, storage.ListMultipartUploadsInput{Bucket: bucket})
	if err != nil || len(listed.Uploads) != 1 || listed.Uploads[0].UploadID != freshID {
		t.Fatalf("ListMultipartUploads(%s before reap) = (%+v, %v), want only %s", bucket, listed.Uploads, err, freshID)
	}
}

func countRegularFiles(t *testing.T, root string) int {
	t.Helper()
	count := 0
	if err := filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			count++
		}
		return nil
	}); err != nil {
		t.Fatalf("WalkDir(%s): %v", root, err)
	}
	return count
}
