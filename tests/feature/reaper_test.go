package feature_test

import (
	"bytes"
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

func TestFeatureHarnessIsolatesStorageDirs(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		t.Fatalf("expected services and Store in test context, got %+v", svc)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	if strings.HasPrefix(svc.Dirs.DataDir, wd) {
		t.Fatalf("test harness DataDir %q should be isolated outside workspace %q", svc.Dirs.DataDir, wd)
	}
	if _, err := os.Stat(filepath.Join(svc.Dirs.DataDir, "cas")); err != nil {
		t.Fatalf("expected isolated cas dir to exist: %v", err)
	}
}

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

	// Step 1: Create buckets, source objects for UploadPartCopy, and first batch of multipart uploads.
	for _, tc := range kinds {
		ctx := client.Context()
		if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        tc.bucket,
			StorageType: tc.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", tc.bucket, err)
		}
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket:        tc.bucket,
			Key:           "src.bin",
			ContentLength: int64(len(srcPayload)),
			Body:          bytes.NewReader(srcPayload),
		}); err != nil {
			t.Fatalf("PutObject(%s src.bin): %v", tc.bucket, err)
		}

		up, err := svc.Store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
			Bucket: tc.bucket,
			Key:    "expired.bin",
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload(%s expired): %v", tc.bucket, err)
		}
		part, err := svc.Store.UploadPart(ctx, storage.UploadPartInput{
			Bucket:        tc.bucket,
			Key:           "expired.bin",
			UploadID:      up.UploadID,
			PartNumber:    1,
			ContentLength: int64(len(expiredPayload)),
			Body:          bytes.NewReader(expiredPayload),
		})
		if err != nil {
			t.Fatalf("UploadPart(%s expired): %v", tc.bucket, err)
		}
		expiredUploads[tc.bucket] = up
		expiredPartETags[tc.bucket] = part.ETag
	}

	// Step 2: Advance 100h and start a second batch of uploads that remain unexpired at +170h.
	client.Travel(100 * time.Hour)
	for _, tc := range kinds {
		ctx := client.Context()
		up, err := svc.Store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
			Bucket: tc.bucket,
			Key:    "fresh.bin",
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload(%s fresh): %v", tc.bucket, err)
		}
		if _, err := svc.Store.UploadPart(ctx, storage.UploadPartInput{
			Bucket:        tc.bucket,
			Key:           "fresh.bin",
			UploadID:      up.UploadID,
			PartNumber:    1,
			ContentLength: int64(len(freshPayload)),
			Body:          bytes.NewReader(freshPayload),
		}); err != nil {
			t.Fatalf("UploadPart(%s fresh): %v", tc.bucket, err)
		}
		freshUploads[tc.bucket] = up
	}

	// Step 3: Advance another 70h (total 170h > 168h TTL for batch 1, 70h < 168h for batch 2).
	client.Travel(70 * time.Hour)

	for _, tc := range kinds {
		ctx := client.Context()
		expUp := expiredUploads[tc.bucket]
		freshUp := freshUploads[tc.bucket]

		// Expired uploads must be rejected with ErrNoSuchUpload by active multipart operations.
		if _, err := svc.Store.UploadPart(ctx, storage.UploadPartInput{
			Bucket:        tc.bucket,
			Key:           "expired.bin",
			UploadID:      expUp.UploadID,
			PartNumber:    2,
			ContentLength: 3,
			Body:          strings.NewReader("abc"),
		}); !errors.Is(err, storage.ErrNoSuchUpload) {
			t.Fatalf("UploadPart(%s expired) err = %v, want ErrNoSuchUpload", tc.bucket, err)
		}
		if _, err := svc.Store.UploadPartCopy(ctx, storage.UploadPartCopyInput{
			SourceBucket: tc.bucket,
			SourceKey:    "src.bin",
			DestBucket:   tc.bucket,
			DestKey:      "expired.bin",
			UploadID:     expUp.UploadID,
			PartNumber:   2,
		}); !errors.Is(err, storage.ErrNoSuchUpload) {
			t.Fatalf("UploadPartCopy(%s expired) err = %v, want ErrNoSuchUpload", tc.bucket, err)
		}
		if _, err := svc.Store.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
			Bucket:   tc.bucket,
			Key:      "expired.bin",
			UploadID: expUp.UploadID,
			Parts:    []storage.CompletePart{{PartNumber: 1, ETag: expiredPartETags[tc.bucket]}},
		}); !errors.Is(err, storage.ErrNoSuchUpload) {
			t.Fatalf("CompleteMultipartUpload(%s expired) err = %v, want ErrNoSuchUpload", tc.bucket, err)
		}
		if _, err := svc.Store.ListParts(ctx, storage.ListPartsInput{
			Bucket:   tc.bucket,
			Key:      "expired.bin",
			UploadID: expUp.UploadID,
		}); !errors.Is(err, storage.ErrNoSuchUpload) {
			t.Fatalf("ListParts(%s expired) err = %v, want ErrNoSuchUpload", tc.bucket, err)
		}

		// ListMultipartUploads hides expired uploads while preserving fresh uploads.
		listed, err := svc.Store.ListMultipartUploads(ctx, storage.ListMultipartUploadsInput{
			Bucket: tc.bucket,
		})
		if err != nil {
			t.Fatalf("ListMultipartUploads(%s before reap): %v", tc.bucket, err)
		}
		if len(listed.Uploads) != 1 || listed.Uploads[0].UploadID != freshUp.UploadID {
			t.Fatalf("ListMultipartUploads(%s before reap) = %+v, want only %s", tc.bucket, listed.Uploads, freshUp.UploadID)
		}
	}

	// Step 4: Run the scheduled reaper job and verify expired uploads, quota, and staging artifacts are reclaimed.
	if err := (jobs.ReapExpiredMultipartUploads{}).Handle(client.Context()); err != nil {
		t.Fatalf("ReapExpiredMultipartUploads.Handle: %v", err)
	}

	wantRemainingBytes := int64(len(srcPayload) + len(freshPayload))
	for _, tc := range kinds {
		ctx := client.Context()
		bk, err := svc.Store.GetBucket(ctx, tc.bucket)
		if err != nil {
			t.Fatalf("GetBucket(%s after reap): %v", tc.bucket, err)
		}
		if bk.LogicalBytes != wantRemainingBytes {
			t.Fatalf("bucket %s LogicalBytes after reap = %d, want %d", tc.bucket, bk.LogicalBytes, wantRemainingBytes)
		}

		// Fresh upload must still be listed and listable.
		parts, err := svc.Store.ListParts(ctx, storage.ListPartsInput{
			Bucket:   tc.bucket,
			Key:      "fresh.bin",
			UploadID: freshUploads[tc.bucket].UploadID,
		})
		if err != nil || len(parts.Parts) != 1 {
			t.Fatalf("fresh upload in %s unexpectedly damaged: parts=%+v err=%v", tc.bucket, parts, err)
		}
	}

	// Filetree expired staging directory must be removed while fresh staging dir remains.
	expFTDir := filepath.Join(svc.Dirs.BucketsDir, "reap-ft", ".snowy-staging", "mp-"+expiredUploads["reap-ft"].UploadID)
	if _, err := os.Stat(expFTDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected expired filetree staging dir %s to be removed, stat err = %v", expFTDir, err)
	}
	freshFTDir := filepath.Join(svc.Dirs.BucketsDir, "reap-ft", ".snowy-staging", "mp-"+freshUploads["reap-ft"].UploadID)
	if _, err := os.Stat(freshFTDir); err != nil {
		t.Fatalf("expected fresh filetree staging dir %s to remain, stat err = %v", freshFTDir, err)
	}

	// CAS blobs on disk should only be src.bin + fresh.bin (2 blobs), not expired.bin.
	casBlobFiles := countRegularFiles(t, svc.Dirs.CASBlobsDir())
	if casBlobFiles != 2 {
		t.Fatalf("CAS on-disk blob count after reap = %d, want 2 (src + fresh)", casBlobFiles)
	}

	// Second reaper run should find 0 expired uploads.
	reaped, err := svc.Store.ReapExpiredMultipartUploads(client.Context())
	if err != nil || reaped != 0 {
		t.Fatalf("second ReapExpiredMultipartUploads = (%d, %v), want (0, nil)", reaped, err)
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
