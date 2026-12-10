package storage_test

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- SSE-C key MD5 test fixture
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestStoreBucketOwnershipControlsAcrossBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			name := "own-" + string(kind)
			bkt, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        name,
				StorageType: kind,
			})
			if err != nil {
				t.Fatalf("CreateBucket(%s): %v", name, err)
			}
			if bkt.OwnershipControls != storage.ObjectOwnershipBucketOwnerEnforced {
				t.Fatalf("new bucket OwnershipControls = %q, want %q", bkt.OwnershipControls, storage.ObjectOwnershipBucketOwnerEnforced)
			}

			got, err := h.store.GetBucketOwnershipControls(h.ctx, name)
			if err != nil || got != storage.ObjectOwnershipBucketOwnerEnforced {
				t.Fatalf("GetBucketOwnershipControls(initial) = (%q, %v), want (%q, nil)", got, err, storage.ObjectOwnershipBucketOwnerEnforced)
			}

			if err := h.store.PutBucketOwnershipControls(h.ctx, name, "ObjectWriter"); !errors.Is(err, storage.ErrInvalidArgument) {
				t.Fatalf("PutBucketOwnershipControls(ObjectWriter) err = %v, want ErrInvalidArgument", err)
			}

			if err := h.store.DeleteBucketOwnershipControls(h.ctx, name); err != nil {
				t.Fatalf("DeleteBucketOwnershipControls: %v", err)
			}
			if err := h.store.DeleteBucketOwnershipControls(h.ctx, name); err != nil {
				t.Fatalf("DeleteBucketOwnershipControls (idempotent second call): %v", err)
			}
			if _, err := h.store.GetBucketOwnershipControls(h.ctx, name); !errors.Is(err, storage.ErrOwnershipControlsNotFound) {
				t.Fatalf("GetBucketOwnershipControls(after delete) err = %v, want ErrOwnershipControlsNotFound", err)
			}
			fetched, err := h.store.GetBucket(h.ctx, name)
			if err != nil {
				t.Fatalf("GetBucket(after delete): %v", err)
			}
			if fetched.OwnershipControls != "" {
				t.Fatalf("GetBucket().OwnershipControls = %q, want empty", fetched.OwnershipControls)
			}

			if err := h.store.PutBucketOwnershipControls(h.ctx, name, storage.ObjectOwnershipBucketOwnerEnforced); err != nil {
				t.Fatalf("PutBucketOwnershipControls(restore): %v", err)
			}
			got, err = h.store.GetBucketOwnershipControls(h.ctx, name)
			if err != nil || got != storage.ObjectOwnershipBucketOwnerEnforced {
				t.Fatalf("GetBucketOwnershipControls(after restore) = (%q, %v), want (%q, nil)", got, err, storage.ObjectOwnershipBucketOwnerEnforced)
			}
		})
	}

	if _, err := h.store.GetBucketOwnershipControls(h.ctx, "missing-own-bucket"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("GetBucketOwnershipControls(missing) err = %v, want ErrNoSuchBucket", err)
	}
	if err := h.store.PutBucketOwnershipControls(h.ctx, "missing-own-bucket", storage.ObjectOwnershipBucketOwnerEnforced); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("PutBucketOwnershipControls(missing) err = %v, want ErrNoSuchBucket", err)
	}
	if err := h.store.DeleteBucketOwnershipControls(h.ctx, "missing-own-bucket"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("DeleteBucketOwnershipControls(missing) err = %v, want ErrNoSuchBucket", err)
	}
}

func TestStoreCompleteMultipartUploadIdempotency(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "mp-idemp-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket(%s): %v", bucket, err)
			}

			// 1. Standard multipart upload with SHA-256 checksum and If-None-Match="*"
			up, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
				Bucket:            bucket,
				Key:               "retry.bin",
				ContentType:       "application/octet-stream",
				ChecksumAlgorithm: storage.ChecksumSHA256,
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			partPayload := []byte("hello idempotent multipart")
			part, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
				Bucket:        bucket,
				Key:           "retry.bin",
				UploadID:      up.UploadID,
				PartNumber:    1,
				ContentLength: int64(len(partPayload)),
				Body:          bytes.NewReader(partPayload),
				Checksum:      storage.ChecksumSpec{Algorithm: storage.ChecksumSHA256},
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}

			completeIn := storage.CompleteMultipartUploadInput{
				Bucket:   bucket,
				Key:      "retry.bin",
				UploadID: up.UploadID,
				Parts: []storage.CompletePart{{
					PartNumber:        1,
					ETag:              part.ETag,
					ChecksumAlgorithm: storage.ChecksumSHA256,
					ChecksumValue:     part.Checksum.Value,
				}},
				DestinationPreconditions: storage.Preconditions{IfNoneMatch: "*"},
			}
			obj1, replayed1, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, completeIn)
			if err != nil || replayed1 {
				t.Fatalf("first CompleteMultipartUploadWithStatus = (%+v, replayed=%v, err=%v)", obj1, replayed1, err)
			}

			// Identical retry succeeds idempotently with replayed=true and identical ETag & Checksum.
			obj2, replayed2, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, completeIn)
			if err != nil || !replayed2 {
				t.Fatalf("retry CompleteMultipartUploadWithStatus = (%+v, replayed=%v, err=%v)", obj2, replayed2, err)
			}
			if obj2.ETag != obj1.ETag || obj2.VersionID != obj1.VersionID || obj2.Checksum != obj1.Checksum {
				t.Fatalf("replayed object mismatch: got %+v, want %+v", obj2, obj1)
			}

			// Mismatched parts or preconditions MUST NOT replay (returns ErrNoSuchUpload).
			badParts := completeIn
			badParts.Parts = []storage.CompletePart{{
				PartNumber:        1,
				ETag:              strings.Repeat("0", 32),
				ChecksumAlgorithm: storage.ChecksumSHA256,
				ChecksumValue:     part.Checksum.Value,
			}}
			if _, _, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, badParts); !errors.Is(err, storage.ErrNoSuchUpload) {
				t.Fatalf("mismatched parts retry err = %v, want ErrNoSuchUpload", err)
			}

			badPrecond := completeIn
			badPrecond.DestinationPreconditions = storage.Preconditions{}
			if _, _, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, badPrecond); !errors.Is(err, storage.ErrNoSuchUpload) {
				t.Fatalf("mismatched preconditions retry err = %v, want ErrNoSuchUpload", err)
			}

			// Completing a new multipart upload on the same unversioned key invalidates the prior retry entry.
			up2, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
				Bucket:      bucket,
				Key:         "retry.bin",
				ContentType: "application/octet-stream",
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload(overwrite): %v", err)
			}
			part2Payload := []byte("overwritten multipart payload")
			part2, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
				Bucket:        bucket,
				Key:           "retry.bin",
				UploadID:      up2.UploadID,
				PartNumber:    1,
				ContentLength: int64(len(part2Payload)),
				Body:          bytes.NewReader(part2Payload),
			})
			if err != nil {
				t.Fatalf("UploadPart(overwrite): %v", err)
			}
			completeIn2 := storage.CompleteMultipartUploadInput{
				Bucket:   bucket,
				Key:      "retry.bin",
				UploadID: up2.UploadID,
				Parts:    []storage.CompletePart{{PartNumber: 1, ETag: part2.ETag}},
			}
			if _, replayed, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, completeIn2); err != nil || replayed {
				t.Fatalf("CompleteMultipartUploadWithStatus(overwrite) = (replayed=%v, err=%v)", replayed, err)
			}
			if _, _, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, completeIn); !errors.Is(err, storage.ErrNoSuchUpload) {
				t.Fatalf("stale upload retry after overwrite err = %v, want ErrNoSuchUpload", err)
			}

			// After DeleteObject, retry of the latest upload MUST NOT replay stale object.
			if _, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "retry.bin",
			}); err != nil {
				t.Fatalf("DeleteObject: %v", err)
			}
			if _, _, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, completeIn2); !errors.Is(err, storage.ErrNoSuchUpload) {
				t.Fatalf("retry after DeleteObject err = %v, want ErrNoSuchUpload", err)
			}

			// 2. SSE-C retry validation on cas & memory
			if kind == storage.StorageCAS || kind == storage.StorageMemory {
				keyBytes := bytes.Repeat([]byte{0x42}, 32)
				sum := md5.Sum(keyBytes) // #nosec G401 -- S3 SSE-C key MD5
				keyMD5 := base64.StdEncoding.EncodeToString(sum[:])

				wrongKey := bytes.Repeat([]byte{0x99}, 32)
				wrongSum := md5.Sum(wrongKey) // #nosec G401 -- S3 SSE-C key MD5
				wrongMD5 := base64.StdEncoding.EncodeToString(wrongSum[:])

				ssecUp, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
					Bucket:               bucket,
					Key:                  "ssec.bin",
					SSECustomerAlgorithm: storage.SSEAlgorithmAES256,
					SSECustomerKey:       keyBytes,
					SSECustomerKeyMD5:    keyMD5,
				})
				if err != nil {
					t.Fatalf("CreateMultipartUpload(SSE-C): %v", err)
				}
				ssecPart, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
					Bucket:               bucket,
					Key:                  "ssec.bin",
					UploadID:             ssecUp.UploadID,
					PartNumber:           1,
					ContentLength:        int64(len(partPayload)),
					Body:                 bytes.NewReader(partPayload),
					SSECustomerAlgorithm: storage.SSEAlgorithmAES256,
					SSECustomerKey:       keyBytes,
					SSECustomerKeyMD5:    keyMD5,
				})
				if err != nil {
					t.Fatalf("UploadPart(SSE-C): %v", err)
				}
				ssecComplete := storage.CompleteMultipartUploadInput{
					Bucket:               bucket,
					Key:                  "ssec.bin",
					UploadID:             ssecUp.UploadID,
					Parts:                []storage.CompletePart{{PartNumber: 1, ETag: ssecPart.ETag}},
					SSECustomerAlgorithm: storage.SSEAlgorithmAES256,
					SSECustomerKey:       keyBytes,
					SSECustomerKeyMD5:    keyMD5,
				}
				if _, _, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, ssecComplete); err != nil {
					t.Fatalf("CompleteMultipartUpload(SSE-C): %v", err)
				}

				badSSE := ssecComplete
				badSSE.SSECustomerKey = wrongKey
				badSSE.SSECustomerKeyMD5 = wrongMD5
				if _, _, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, badSSE); !errors.Is(err, storage.ErrSSECustomerKeyMismatch) {
					t.Fatalf("SSE-C wrong-key retry err = %v, want ErrSSECustomerKeyMismatch", err)
				}

				_, replayedSSE, err := h.store.CompleteMultipartUploadWithStatus(h.ctx, ssecComplete)
				if err != nil || !replayedSSE {
					t.Fatalf("SSE-C matching-key retry = (replayed=%v, err=%v), want (true, nil)", replayedSSE, err)
				}
			}
		})
	}
}
