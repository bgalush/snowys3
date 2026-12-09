package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/filetreescan"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
)

type checksumAlgCase struct {
	sdkAlg     types.ChecksumAlgorithm
	storageAlg storage.ChecksumAlgorithm
	extractPut func(*s3.PutObjectOutput) string
	extractHd  func(*s3.HeadObjectOutput) string
	extractGet func(*s3.GetObjectOutput) string
}

var allChecksumCases = []checksumAlgCase{
	{
		sdkAlg:     types.ChecksumAlgorithmCrc32,
		storageAlg: storage.ChecksumCRC32,
		extractPut: func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumCRC32) },
		extractHd:  func(o *s3.HeadObjectOutput) string { return aws.ToString(o.ChecksumCRC32) },
		extractGet: func(o *s3.GetObjectOutput) string { return aws.ToString(o.ChecksumCRC32) },
	},
	{
		sdkAlg:     types.ChecksumAlgorithmCrc32c,
		storageAlg: storage.ChecksumCRC32C,
		extractPut: func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumCRC32C) },
		extractHd:  func(o *s3.HeadObjectOutput) string { return aws.ToString(o.ChecksumCRC32C) },
		extractGet: func(o *s3.GetObjectOutput) string { return aws.ToString(o.ChecksumCRC32C) },
	},
	{
		sdkAlg:     types.ChecksumAlgorithmSha1,
		storageAlg: storage.ChecksumSHA1,
		extractPut: func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumSHA1) },
		extractHd:  func(o *s3.HeadObjectOutput) string { return aws.ToString(o.ChecksumSHA1) },
		extractGet: func(o *s3.GetObjectOutput) string { return aws.ToString(o.ChecksumSHA1) },
	},
	{
		sdkAlg:     types.ChecksumAlgorithmSha256,
		storageAlg: storage.ChecksumSHA256,
		extractPut: func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumSHA256) },
		extractHd:  func(o *s3.HeadObjectOutput) string { return aws.ToString(o.ChecksumSHA256) },
		extractGet: func(o *s3.GetObjectOutput) string { return aws.ToString(o.ChecksumSHA256) },
	},
	{
		sdkAlg:     types.ChecksumAlgorithmCrc64nvme,
		storageAlg: storage.ChecksumCRC64NVME,
		extractPut: func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumCRC64NVME) },
		extractHd:  func(o *s3.HeadObjectOutput) string { return aws.ToString(o.ChecksumCRC64NVME) },
		extractGet: func(o *s3.GetObjectOutput) string { return aws.ToString(o.ChecksumCRC64NVME) },
	},
}

func assertNoHeadChecksum(t *testing.T, hd *s3.HeadObjectOutput, label string) {
	t.Helper()
	if hd.ChecksumCRC32 != nil || hd.ChecksumCRC32C != nil || hd.ChecksumSHA1 != nil ||
		hd.ChecksumSHA256 != nil || hd.ChecksumCRC64NVME != nil || hd.ChecksumType != "" {
		t.Fatalf("%s unexpectedly returned checksum headers: crc32=%v crc32c=%v sha1=%v sha256=%v crc64nvme=%v type=%q",
			label, hd.ChecksumCRC32, hd.ChecksumCRC32C, hd.ChecksumSHA1, hd.ChecksumSHA256, hd.ChecksumCRC64NVME, hd.ChecksumType)
	}
}

func assertNoGetChecksum(t *testing.T, g *s3.GetObjectOutput, label string) {
	t.Helper()
	if g.ChecksumCRC32 != nil || g.ChecksumCRC32C != nil || g.ChecksumSHA1 != nil ||
		g.ChecksumSHA256 != nil || g.ChecksumCRC64NVME != nil || g.ChecksumType != "" {
		t.Fatalf("%s unexpectedly returned checksum headers: crc32=%v crc32c=%v sha1=%v sha256=%v crc64nvme=%v type=%q",
			label, g.ChecksumCRC32, g.ChecksumCRC32C, g.ChecksumSHA1, g.ChecksumSHA256, g.ChecksumCRC64NVME, g.ChecksumType)
	}
}

func TestS3FlexibleChecksumsSinglePartAndCopyAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	payload := []byte("snowys3-flexible-checksum-single-part-payload-2026")

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-cs-single-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// 1. Object uploaded without checksum leaves checksum headers omitted even with ChecksumMode=ENABLED.
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("plain.bin"),
				Body:   bytes.NewReader(payload),
			}); err != nil {
				t.Fatalf("PutObject plain: %v", err)
			}
			hdPlain, err := client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("plain.bin"),
				ChecksumMode: types.ChecksumModeEnabled,
			})
			if err != nil {
				t.Fatalf("HeadObject plain: %v", err)
			}
			assertNoHeadChecksum(t, hdPlain, "HeadObject plain with ChecksumMode=ENABLED")

			// 2. All 5 algorithms: PutObject persists FULL_OBJECT; Head/Get emit strictly under ChecksumMode=ENABLED.
			for _, tc := range allChecksumCases {
				key := "alg-" + strings.ToLower(string(tc.storageAlg)) + ".bin"
				wantDigest, err := storage.ComputeChecksumBase64(tc.storageAlg, payload)
				if err != nil {
					t.Fatalf("ComputeChecksumBase64(%s): %v", tc.storageAlg, err)
				}

				putOut, err := client.PutObject(ctx, &s3.PutObjectInput{
					Bucket:            aws.String(bucket),
					Key:               aws.String(key),
					Body:              bytes.NewReader(payload),
					ChecksumAlgorithm: tc.sdkAlg,
				})
				if err != nil {
					t.Fatalf("PutObject(%s): %v", tc.storageAlg, err)
				}
				if got := tc.extractPut(putOut); got != wantDigest || putOut.ChecksumType != types.ChecksumTypeFullObject {
					t.Fatalf("PutObject(%s) checksum=(%q, %q), want (%q, FULL_OBJECT)", tc.storageAlg, got, putOut.ChecksumType, wantDigest)
				}

				// Without ChecksumMode -> omitted.
				hdOff, err := client.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
				})
				if err != nil {
					t.Fatalf("HeadObject(%s) default: %v", tc.storageAlg, err)
				}
				assertNoHeadChecksum(t, hdOff, "HeadObject default "+key)

				getOff, err := client.GetObject(ctx, &s3.GetObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
				})
				if err != nil {
					t.Fatalf("GetObject(%s) default: %v", tc.storageAlg, err)
				}
				_ = readAllClose(t, getOff.Body)
				assertNoGetChecksum(t, getOff, "GetObject default "+key)

				// With ChecksumMode=ENABLED -> exact digest + FULL_OBJECT.
				hdOn, err := client.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket:       aws.String(bucket),
					Key:          aws.String(key),
					ChecksumMode: types.ChecksumModeEnabled,
				})
				if err != nil {
					t.Fatalf("HeadObject(%s) ENABLED: %v", tc.storageAlg, err)
				}
				if got := tc.extractHd(hdOn); got != wantDigest || hdOn.ChecksumType != types.ChecksumTypeFullObject {
					t.Fatalf("HeadObject(%s) ENABLED = (%q, %q), want (%q, FULL_OBJECT)", tc.storageAlg, got, hdOn.ChecksumType, wantDigest)
				}

				getOn, err := client.GetObject(ctx, &s3.GetObjectInput{
					Bucket:       aws.String(bucket),
					Key:          aws.String(key),
					ChecksumMode: types.ChecksumModeEnabled,
				})
				if err != nil {
					t.Fatalf("GetObject(%s) ENABLED: %v", tc.storageAlg, err)
				}
				gotBytes := readAllClose(t, getOn.Body)
				if !bytes.Equal(gotBytes, payload) {
					t.Fatalf("GetObject(%s) body mismatch", tc.storageAlg)
				}
				if got := tc.extractGet(getOn); got != wantDigest || getOn.ChecksumType != types.ChecksumTypeFullObject {
					t.Fatalf("GetObject(%s) ENABLED = (%q, %q), want (%q, FULL_OBJECT)", tc.storageAlg, got, getOn.ChecksumType, wantDigest)
				}
			}

			// 3. CopyObject preserves source checksum when unmodified and recomputes when explicit algorithm is set.
			wantCRC32C, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC32C, payload)
			wantSHA256, _ := storage.ComputeChecksumBase64(storage.ChecksumSHA256, payload)
			wantCRC64, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC64NVME, payload)

			copyPreserve, err := client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("copy-preserve.bin"),
				CopySource: aws.String(bucket + "/alg-crc32c.bin"),
			})
			if err != nil {
				t.Fatalf("CopyObject preserve: %v", err)
			}
			if aws.ToString(copyPreserve.CopyObjectResult.ChecksumCRC32C) != wantCRC32C ||
				copyPreserve.CopyObjectResult.ChecksumType != types.ChecksumTypeFullObject {
				t.Fatalf("CopyObject preserve result = (%q, %q), want (%q, FULL_OBJECT)",
					aws.ToString(copyPreserve.CopyObjectResult.ChecksumCRC32C), copyPreserve.CopyObjectResult.ChecksumType, wantCRC32C)
			}

			copyRecompute, err := client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("copy-sha256.bin"),
				CopySource:        aws.String(bucket + "/alg-crc32c.bin"),
				ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
			})
			if err != nil {
				t.Fatalf("CopyObject recompute SHA256: %v", err)
			}
			if aws.ToString(copyRecompute.CopyObjectResult.ChecksumSHA256) != wantSHA256 ||
				copyRecompute.CopyObjectResult.ChecksumType != types.ChecksumTypeFullObject {
				t.Fatalf("CopyObject recompute SHA256 result = (%q, %q), want (%q, FULL_OBJECT)",
					aws.ToString(copyRecompute.CopyObjectResult.ChecksumSHA256), copyRecompute.CopyObjectResult.ChecksumType, wantSHA256)
			}
			hdCopied, err := client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("copy-sha256.bin"),
				ChecksumMode: types.ChecksumModeEnabled,
			})
			if err != nil {
				t.Fatalf("HeadObject copy-sha256.bin: %v", err)
			}
			if aws.ToString(hdCopied.ChecksumSHA256) != wantSHA256 || hdCopied.ChecksumType != types.ChecksumTypeFullObject {
				t.Fatalf("HeadObject copy-sha256.bin = (%q, %q), want (%q, FULL_OBJECT)",
					aws.ToString(hdCopied.ChecksumSHA256), hdCopied.ChecksumType, wantSHA256)
			}

			// Self-copy with explicit ChecksumAlgorithm succeeds and updates stored checksum.
			selfCopy, err := client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("copy-sha256.bin"),
				CopySource:        aws.String(bucket + "/copy-sha256.bin"),
				ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
			})
			if err != nil {
				t.Fatalf("CopyObject self recompute CRC64NVME: %v", err)
			}
			if aws.ToString(selfCopy.CopyObjectResult.ChecksumCRC64NVME) != wantCRC64 {
				t.Fatalf("self-copy CRC64NVME = %q, want %q", aws.ToString(selfCopy.CopyObjectResult.ChecksumCRC64NVME), wantCRC64)
			}
		})
	}
}

func TestS3FlexibleChecksumsMultipartAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	part1 := bytes.Repeat([]byte("A1B2C3D4"), (5<<20)/8) // 5 MiB
	part2 := bytes.Repeat([]byte("E5F6G7H8"), (5<<20)/8) // 5 MiB
	part3 := []byte("trailing-final-part-bytes-2026")
	fullPayload := make([]byte, 0, len(part1)+len(part2)+len(part3))
	fullPayload = append(fullPayload, part1...)
	fullPayload = append(fullPayload, part2...)
	fullPayload = append(fullPayload, part3...)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-cs-mpu-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// 1. Validate CreateMultipartUpload algorithm/type compatibility matrix.
			assertCreateMPUInvalidRequest(t, ctx, client, bucket, "bad-crc64-comp", types.ChecksumAlgorithmCrc64nvme, types.ChecksumTypeComposite)
			assertCreateMPUInvalidRequest(t, ctx, client, bucket, "bad-sha256-full", types.ChecksumAlgorithmSha256, types.ChecksumTypeFullObject)
			assertCreateMPUInvalidRequest(t, ctx, client, bucket, "bad-sha1-full", types.ChecksumAlgorithmSha1, types.ChecksumTypeFullObject)
			assertCreateMPUInvalidRequest(t, ctx, client, bucket, "bad-type-only", "", types.ChecksumTypeComposite)

			// 2. COMPOSITE multipart (SHA256) with UploadPart + UploadPartCopy + ListParts + mismatch rejection.
			runCompositeMultipartChecksumCase(t, ctx, client, bucket, part1, part3)

			// 3. FULL_OBJECT algebraic zero-copy multipart (CRC32, CRC32C, CRC64NVME).
			runFullObjectMultipartChecksumCase(t, ctx, client, bucket, "full-crc32.bin", types.ChecksumAlgorithmCrc32, storage.ChecksumCRC32, part1, part2, part3, fullPayload)
			runFullObjectMultipartChecksumCase(t, ctx, client, bucket, "full-crc32c.bin", types.ChecksumAlgorithmCrc32c, storage.ChecksumCRC32C, part1, part2, part3, fullPayload)
			runFullObjectMultipartChecksumCase(t, ctx, client, bucket, "full-crc64.bin", types.ChecksumAlgorithmCrc64nvme, storage.ChecksumCRC64NVME, part1, part2, part3, fullPayload)
		})
	}
}

func assertCreateMPUInvalidRequest(t *testing.T, ctx context.Context, client *s3.Client, bucket, key string, alg types.ChecksumAlgorithm, typ types.ChecksumType) {
	t.Helper()
	_, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		ChecksumAlgorithm: alg,
		ChecksumType:      typ,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
}

func runCompositeMultipartChecksumCase(t *testing.T, ctx context.Context, client *s3.Client, bucket string, part1, part2 []byte) {
	t.Helper()

	// Seed a source object for UploadPartCopy.
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("copy-src.bin"),
		Body:   bytes.NewReader(part2),
	}); err != nil {
		t.Fatalf("PutObject copy-src.bin: %v", err)
	}

	createOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String("comp-sha256.bin"),
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload SHA256: %v", err)
	}
	if createOut.ChecksumAlgorithm != types.ChecksumAlgorithmSha256 || createOut.ChecksumType != types.ChecksumTypeComposite {
		t.Fatalf("CreateMultipartUpload headers = (%q, %q), want (SHA256, COMPOSITE)", createOut.ChecksumAlgorithm, createOut.ChecksumType)
	}

	wantP1, _ := storage.ComputeChecksumBase64(storage.ChecksumSHA256, part1)
	wantP2, _ := storage.ComputeChecksumBase64(storage.ChecksumSHA256, part2)
	wantComposite, err := storage.CombineCompositeChecksum(storage.ChecksumSHA256, []string{wantP1, wantP2})
	if err != nil {
		t.Fatalf("CombineCompositeChecksum: %v", err)
	}

	up1, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String("comp-sha256.bin"),
		UploadId:          createOut.UploadId,
		PartNumber:        aws.Int32(1),
		Body:              bytes.NewReader(part1),
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		ChecksumSHA256:    aws.String(wantP1),
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	if aws.ToString(up1.ChecksumSHA256) != wantP1 {
		t.Fatalf("UploadPart 1 ChecksumSHA256 = %q, want %q", aws.ToString(up1.ChecksumSHA256), wantP1)
	}

	upc2, err := client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String("comp-sha256.bin"),
		UploadId:   createOut.UploadId,
		PartNumber: aws.Int32(2),
		CopySource: aws.String(bucket + "/copy-src.bin"),
	})
	if err != nil {
		t.Fatalf("UploadPartCopy 2: %v", err)
	}
	if aws.ToString(upc2.CopyPartResult.ChecksumSHA256) != wantP2 {
		t.Fatalf("UploadPartCopy 2 ChecksumSHA256 = %q, want %q", aws.ToString(upc2.CopyPartResult.ChecksumSHA256), wantP2)
	}

	// ListParts emits <ChecksumAlgorithm>, <ChecksumType>, and per-part <ChecksumSHA256>.
	lpOut, err := client.ListParts(ctx, &s3.ListPartsInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String("comp-sha256.bin"),
		UploadId: createOut.UploadId,
	})
	if err != nil {
		t.Fatalf("ListParts: %v", err)
	}
	if lpOut.ChecksumAlgorithm != types.ChecksumAlgorithmSha256 || lpOut.ChecksumType != types.ChecksumTypeComposite {
		t.Fatalf("ListParts checksum header = (%q, %q), want (SHA256, COMPOSITE)", lpOut.ChecksumAlgorithm, lpOut.ChecksumType)
	}
	if len(lpOut.Parts) != 2 || aws.ToString(lpOut.Parts[0].ChecksumSHA256) != wantP1 || aws.ToString(lpOut.Parts[1].ChecksumSHA256) != wantP2 {
		t.Fatalf("ListParts per-part checksums mismatch: %+v", lpOut.Parts)
	}

	// Mismatched per-part checksum is rejected without committing the object.
	wrongSHA256, _ := storage.ComputeChecksumBase64(storage.ChecksumSHA256, []byte("wrong-part"))
	_, err = client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String("comp-sha256.bin"),
		UploadId: createOut.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: up1.ETag, ChecksumSHA256: aws.String(wrongSHA256)},
				{PartNumber: aws.Int32(2), ETag: upc2.CopyPartResult.ETag, ChecksumSHA256: aws.String(wantP2)},
			},
		},
	})
	assertS3Error(t, err, http.StatusBadRequest, "BadDigest")

	// Mismatched top-level composite checksum is rejected without committing.
	_, err = client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:         aws.String(bucket),
		Key:            aws.String("comp-sha256.bin"),
		UploadId:       createOut.UploadId,
		ChecksumSHA256: aws.String(wrongSHA256 + "-2"),
		ChecksumType:   types.ChecksumTypeComposite,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: up1.ETag, ChecksumSHA256: aws.String(wantP1)},
				{PartNumber: aws.Int32(2), ETag: upc2.CopyPartResult.ETag, ChecksumSHA256: aws.String(wantP2)},
			},
		},
	})
	assertS3Error(t, err, http.StatusBadRequest, "BadDigest")

	// Valid completion with matching part + top-level composite checksum succeeds.
	compOut, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:         aws.String(bucket),
		Key:            aws.String("comp-sha256.bin"),
		UploadId:       createOut.UploadId,
		ChecksumSHA256: aws.String(wantComposite),
		ChecksumType:   types.ChecksumTypeComposite,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: up1.ETag, ChecksumSHA256: aws.String(wantP1)},
				{PartNumber: aws.Int32(2), ETag: upc2.CopyPartResult.ETag, ChecksumSHA256: aws.String(wantP2)},
			},
		},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload composite: %v", err)
	}
	if aws.ToString(compOut.ChecksumSHA256) != wantComposite || compOut.ChecksumType != types.ChecksumTypeComposite {
		t.Fatalf("CompleteMultipartUpload composite = (%q, %q), want (%q, COMPOSITE)",
			aws.ToString(compOut.ChecksumSHA256), compOut.ChecksumType, wantComposite)
	}

	hdOff, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("comp-sha256.bin")})
	if err != nil {
		t.Fatalf("HeadObject composite default: %v", err)
	}
	assertNoHeadChecksum(t, hdOff, "HeadObject composite default")

	hdOn, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket:       aws.String(bucket),
		Key:          aws.String("comp-sha256.bin"),
		ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		t.Fatalf("HeadObject composite ENABLED: %v", err)
	}
	if aws.ToString(hdOn.ChecksumSHA256) != wantComposite || hdOn.ChecksumType != types.ChecksumTypeComposite {
		t.Fatalf("HeadObject composite ENABLED = (%q, %q), want (%q, COMPOSITE)",
			aws.ToString(hdOn.ChecksumSHA256), hdOn.ChecksumType, wantComposite)
	}
}

func runFullObjectMultipartChecksumCase(
	t *testing.T,
	ctx context.Context,
	client *s3.Client,
	bucket, key string,
	sdkAlg types.ChecksumAlgorithm,
	storageAlg storage.ChecksumAlgorithm,
	part1, part2, part3, fullPayload []byte,
) {
	t.Helper()

	wantFull, err := storage.ComputeChecksumBase64(storageAlg, fullPayload)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64(%s): %v", storageAlg, err)
	}

	createOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		ChecksumAlgorithm: sdkAlg,
		ChecksumType:      types.ChecksumTypeFullObject,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%s FULL_OBJECT): %v", storageAlg, err)
	}
	if createOut.ChecksumAlgorithm != sdkAlg || createOut.ChecksumType != types.ChecksumTypeFullObject {
		t.Fatalf("CreateMultipartUpload(%s) headers = (%q, %q), want (%q, FULL_OBJECT)",
			storageAlg, createOut.ChecksumAlgorithm, createOut.ChecksumType, sdkAlg)
	}

	partsData := [][]byte{part1, part2, part3}
	completed := make([]types.CompletedPart, 0, len(partsData))
	for i, data := range partsData {
		upOut, err := client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:            aws.String(bucket),
			Key:               aws.String(key),
			UploadId:          createOut.UploadId,
			PartNumber:        aws.Int32(int32(i + 1)),
			Body:              bytes.NewReader(data),
			ChecksumAlgorithm: sdkAlg,
		})
		if err != nil {
			t.Fatalf("UploadPart(%s, %d): %v", storageAlg, i+1, err)
		}
		completed = append(completed, types.CompletedPart{
			PartNumber:        aws.Int32(int32(i + 1)),
			ETag:              upOut.ETag,
			ChecksumCRC32:     upOut.ChecksumCRC32,
			ChecksumCRC32C:    upOut.ChecksumCRC32C,
			ChecksumCRC64NVME: upOut.ChecksumCRC64NVME,
		})
	}

	compOut, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String(key),
		UploadId:        createOut.UploadId,
		ChecksumType:    types.ChecksumTypeFullObject,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload(%s FULL_OBJECT): %v", storageAlg, err)
	}
	var gotComp string
	switch storageAlg {
	case storage.ChecksumCRC32:
		gotComp = aws.ToString(compOut.ChecksumCRC32)
	case storage.ChecksumCRC32C:
		gotComp = aws.ToString(compOut.ChecksumCRC32C)
	case storage.ChecksumCRC64NVME:
		gotComp = aws.ToString(compOut.ChecksumCRC64NVME)
	case storage.ChecksumSHA1:
		gotComp = aws.ToString(compOut.ChecksumSHA1)
	case storage.ChecksumSHA256:
		gotComp = aws.ToString(compOut.ChecksumSHA256)
	case storage.ChecksumNone:
	}
	if gotComp != wantFull || compOut.ChecksumType != types.ChecksumTypeFullObject {
		t.Fatalf("CompleteMultipartUpload(%s FULL_OBJECT) = (%q, %q), want (%q, FULL_OBJECT)",
			storageAlg, gotComp, compOut.ChecksumType, wantFull)
	}

	hdOn, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket:       aws.String(bucket),
		Key:          aws.String(key),
		ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		t.Fatalf("HeadObject(%s FULL_OBJECT): %v", storageAlg, err)
	}
	var gotHead string
	switch storageAlg {
	case storage.ChecksumCRC32:
		gotHead = aws.ToString(hdOn.ChecksumCRC32)
	case storage.ChecksumCRC32C:
		gotHead = aws.ToString(hdOn.ChecksumCRC32C)
	case storage.ChecksumCRC64NVME:
		gotHead = aws.ToString(hdOn.ChecksumCRC64NVME)
	case storage.ChecksumSHA1:
		gotHead = aws.ToString(hdOn.ChecksumSHA1)
	case storage.ChecksumSHA256:
		gotHead = aws.ToString(hdOn.ChecksumSHA256)
	case storage.ChecksumNone:
	}
	if gotHead != wantFull || hdOn.ChecksumType != types.ChecksumTypeFullObject {
		t.Fatalf("HeadObject(%s FULL_OBJECT) = (%q, %q), want (%q, FULL_OBJECT)",
			storageAlg, gotHead, hdOn.ChecksumType, wantFull)
	}
}

func TestS3FiletreeOutOfBandScanInvalidatesChecksumsAndParts(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageFiletree))
	ctx := context.Background()
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	const bucket = "ft-oob-cs-bkt"
	const key = "nested/data.bin"
	env.createBucketCP(env.adminToken, bucket, storage.StorageFiletree)

	p1 := bytes.Repeat([]byte("12345678"), (5<<20)/8)
	p2 := []byte("tail-part")
	createOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	up1, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		UploadId:          createOut.UploadId,
		PartNumber:        aws.Int32(1),
		Body:              bytes.NewReader(p1),
		ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	up2, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		UploadId:          createOut.UploadId,
		PartNumber:        aws.Int32(2),
		Body:              bytes.NewReader(p2),
		ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		t.Fatalf("UploadPart 2: %v", err)
	}
	if _, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String(key),
		UploadId: createOut.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: up1.ETag, ChecksumCRC64NVME: up1.ChecksumCRC64NVME},
				{PartNumber: aws.Int32(2), ETag: up2.ETag, ChecksumCRC64NVME: up2.ChecksumCRC64NVME},
			},
		},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	appCtx := env.srv.App.Context(ctx)
	svc := services.From(appCtx)

	// Verify zero on-disk sidecars inside buckets/<bucket>/.
	bucketRoot := filepath.Join(svc.Dirs.BucketsDir, bucket)
	var files []string
	if err := filepath.WalkDir(bucketRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(bucketRoot, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	}); err != nil {
		t.Fatalf("WalkDir(%s): %v", bucketRoot, err)
	}
	if len(files) != 1 || files[0] != key {
		t.Fatalf("filetree disk files = %v, want only [%q] (zero sidecars)", files, key)
	}

	// Before out-of-band edit: checksum & 2 object_parts exist.
	hdBefore, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket:       aws.String(bucket),
		Key:          aws.String(key),
		ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		t.Fatalf("HeadObject before edit: %v", err)
	}
	if aws.ToString(hdBefore.ChecksumCRC64NVME) == "" || hdBefore.ChecksumType != types.ChecksumTypeFullObject {
		t.Fatalf("HeadObject before edit checksum = (%q, %q), want non-empty FULL_OBJECT",
			aws.ToString(hdBefore.ChecksumCRC64NVME), hdBefore.ChecksumType)
	}
	partsBefore, err := svc.Store.ListObjectParts(appCtx, storage.ListObjectPartsInput{Bucket: bucket, Key: key})
	if err != nil || partsBefore.TotalPartsCount != 2 {
		t.Fatalf("ListObjectParts before edit = (%d, err=%v), want 2", partsBefore.TotalPartsCount, err)
	}

	// Out-of-band file modification on disk + synchronous bucket scan.
	diskPath := filepath.Join(bucketRoot, filepath.FromSlash(key))
	if err := os.WriteFile(diskPath, []byte("out-of-band-rewritten-content"), 0o600); err != nil {
		t.Fatalf("WriteFile out-of-band: %v", err)
	}
	bkt, err := svc.Store.GetBucket(appCtx, bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if _, err := filetreescan.ScanBucket(appCtx, svc.Dirs, svc.WriterGate, bkt.ID, bucket, false); err != nil {
		t.Fatalf("ScanBucket: %v", err)
	}

	// Stale checksum and object_parts MUST be cleared.
	hdAfter, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket:       aws.String(bucket),
		Key:          aws.String(key),
		ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		t.Fatalf("HeadObject after edit: %v", err)
	}
	assertNoHeadChecksum(t, hdAfter, "HeadObject after out-of-band scan")
	partsAfter, err := svc.Store.ListObjectParts(appCtx, storage.ListObjectPartsInput{Bucket: bucket, Key: key})
	if err != nil || partsAfter.TotalPartsCount != 0 {
		t.Fatalf("ListObjectParts after edit = (%d, err=%v), want 0", partsAfter.TotalPartsCount, err)
	}
}
