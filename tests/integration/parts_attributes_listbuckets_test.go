package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
)

type multipartUploadFixture struct {
	key             string
	versionID       string
	etag            string
	parts           [][]byte
	partChecksums   []string
	objectChecksum  string
	checksumAlg     storage.ChecksumAlgorithm
	sdkChecksumType types.ChecksumType
}

func uploadMultipartFixture(
	t *testing.T,
	ctx context.Context,
	client *s3.Client,
	bucket, key string,
	parts [][]byte,
	sdkAlg types.ChecksumAlgorithm,
	storageAlg storage.ChecksumAlgorithm,
	sdkType types.ChecksumType,
) multipartUploadFixture {
	t.Helper()

	createOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		ChecksumAlgorithm: sdkAlg,
		ChecksumType:      sdkType,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%s/%s): %v", bucket, key, err)
	}

	completedParts := make([]types.CompletedPart, len(parts))
	partChecksums := make([]string, len(parts))
	for i, payload := range parts {
		partNum := int32(i + 1)
		upOut, upErr := client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:            aws.String(bucket),
			Key:               aws.String(key),
			UploadId:          createOut.UploadId,
			PartNumber:        aws.Int32(partNum),
			Body:              bytes.NewReader(payload),
			ChecksumAlgorithm: sdkAlg,
		})
		if upErr != nil {
			t.Fatalf("UploadPart(%s/%s part=%d): %v", bucket, key, partNum, upErr)
		}
		cp := types.CompletedPart{
			PartNumber: aws.Int32(partNum),
			ETag:       upOut.ETag,
		}
		partChecksums[i] = extractUploadPartChecksum(upOut, storageAlg)
		setCompletedPartChecksum(&cp, storageAlg, partChecksums[i])
		completedParts[i] = cp
	}

	compOut, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String(key),
		UploadId:        createOut.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completedParts},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload(%s/%s): %v", bucket, key, err)
	}

	return multipartUploadFixture{
		key:             key,
		versionID:       aws.ToString(compOut.VersionId),
		etag:            aws.ToString(compOut.ETag),
		parts:           parts,
		partChecksums:   partChecksums,
		objectChecksum:  extractCompleteChecksum(compOut, storageAlg),
		checksumAlg:     storageAlg,
		sdkChecksumType: sdkType,
	}
}

func extractUploadPartChecksum(out *s3.UploadPartOutput, alg storage.ChecksumAlgorithm) string {
	switch alg {
	case storage.ChecksumCRC32:
		return aws.ToString(out.ChecksumCRC32)
	case storage.ChecksumCRC32C:
		return aws.ToString(out.ChecksumCRC32C)
	case storage.ChecksumSHA1:
		return aws.ToString(out.ChecksumSHA1)
	case storage.ChecksumSHA256:
		return aws.ToString(out.ChecksumSHA256)
	case storage.ChecksumCRC64NVME:
		return aws.ToString(out.ChecksumCRC64NVME)
	case storage.ChecksumNone:
		return ""
	default:
		return ""
	}
}

func setCompletedPartChecksum(cp *types.CompletedPart, alg storage.ChecksumAlgorithm, val string) {
	if val == "" {
		return
	}
	switch alg {
	case storage.ChecksumCRC32:
		cp.ChecksumCRC32 = aws.String(val)
	case storage.ChecksumCRC32C:
		cp.ChecksumCRC32C = aws.String(val)
	case storage.ChecksumSHA1:
		cp.ChecksumSHA1 = aws.String(val)
	case storage.ChecksumSHA256:
		cp.ChecksumSHA256 = aws.String(val)
	case storage.ChecksumCRC64NVME:
		cp.ChecksumCRC64NVME = aws.String(val)
	case storage.ChecksumNone:
	}
}

func extractCompleteChecksum(out *s3.CompleteMultipartUploadOutput, alg storage.ChecksumAlgorithm) string {
	switch alg {
	case storage.ChecksumCRC32:
		return aws.ToString(out.ChecksumCRC32)
	case storage.ChecksumCRC32C:
		return aws.ToString(out.ChecksumCRC32C)
	case storage.ChecksumSHA1:
		return aws.ToString(out.ChecksumSHA1)
	case storage.ChecksumSHA256:
		return aws.ToString(out.ChecksumSHA256)
	case storage.ChecksumCRC64NVME:
		return aws.ToString(out.ChecksumCRC64NVME)
	case storage.ChecksumNone:
		return ""
	default:
		return ""
	}
}

func extractGetPartChecksum(out *s3.GetObjectOutput, alg storage.ChecksumAlgorithm) string {
	switch alg {
	case storage.ChecksumCRC32:
		return aws.ToString(out.ChecksumCRC32)
	case storage.ChecksumCRC32C:
		return aws.ToString(out.ChecksumCRC32C)
	case storage.ChecksumSHA1:
		return aws.ToString(out.ChecksumSHA1)
	case storage.ChecksumSHA256:
		return aws.ToString(out.ChecksumSHA256)
	case storage.ChecksumCRC64NVME:
		return aws.ToString(out.ChecksumCRC64NVME)
	case storage.ChecksumNone:
		return ""
	default:
		return ""
	}
}

func extractHeadPartChecksum(out *s3.HeadObjectOutput, alg storage.ChecksumAlgorithm) string {
	switch alg {
	case storage.ChecksumCRC32:
		return aws.ToString(out.ChecksumCRC32)
	case storage.ChecksumCRC32C:
		return aws.ToString(out.ChecksumCRC32C)
	case storage.ChecksumSHA1:
		return aws.ToString(out.ChecksumSHA1)
	case storage.ChecksumSHA256:
		return aws.ToString(out.ChecksumSHA256)
	case storage.ChecksumCRC64NVME:
		return aws.ToString(out.ChecksumCRC64NVME)
	case storage.ChecksumNone:
		return ""
	default:
		return ""
	}
}

func verifyMultipartPartReads(t *testing.T, ctx context.Context, client *s3.Client, bucket string, fx multipartUploadFixture) {
	t.Helper()

	var totalSize int64
	for _, p := range fx.parts {
		totalSize += int64(len(p))
	}

	// Normal HeadObject/GetObject without PartNumber must omit PartsCount.
	normalHead, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(fx.key),
	})
	if err != nil {
		t.Fatalf("normal HeadObject(%s/%s): %v", bucket, fx.key, err)
	}
	if normalHead.PartsCount != nil {
		t.Fatalf("normal HeadObject unexpectedly returned PartsCount=%d", aws.ToInt32(normalHead.PartsCount))
	}

	var offset int64
	for i, partBytes := range fx.parts {
		partNum := int32(i + 1)
		wantRange := fmt.Sprintf("bytes %d-%d/%d", offset, offset+int64(len(partBytes))-1, totalSize)

		hd, hdErr := client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket:       aws.String(bucket),
			Key:          aws.String(fx.key),
			PartNumber:   aws.Int32(partNum),
			ChecksumMode: types.ChecksumModeEnabled,
		})
		if hdErr != nil {
			t.Fatalf("HeadObject(%s/%s part=%d): %v", bucket, fx.key, partNum, hdErr)
		}
		if aws.ToInt32(hd.PartsCount) != int32(len(fx.parts)) {
			t.Fatalf("HeadObject part=%d PartsCount = %v, want %d", partNum, hd.PartsCount, len(fx.parts))
		}
		if aws.ToString(hd.ContentRange) != wantRange {
			t.Fatalf("HeadObject part=%d ContentRange = %q, want %q", partNum, aws.ToString(hd.ContentRange), wantRange)
		}
		if aws.ToInt64(hd.ContentLength) != int64(len(partBytes)) {
			t.Fatalf("HeadObject part=%d ContentLength = %d, want %d", partNum, aws.ToInt64(hd.ContentLength), len(partBytes))
		}
		if gotCS := extractHeadPartChecksum(hd, fx.checksumAlg); gotCS != fx.partChecksums[i] {
			t.Fatalf("HeadObject part=%d checksum = %q, want %q", partNum, gotCS, fx.partChecksums[i])
		}
		if hd.ChecksumType != fx.sdkChecksumType {
			t.Fatalf("HeadObject part=%d ChecksumType = %q, want %q", partNum, hd.ChecksumType, fx.sdkChecksumType)
		}

		// GetObject with ChecksumMode=ENABLED also triggers aws-sdk-go-v2's live response checksum validation.
		got, getErr := client.GetObject(ctx, &s3.GetObjectInput{
			Bucket:       aws.String(bucket),
			Key:          aws.String(fx.key),
			PartNumber:   aws.Int32(partNum),
			ChecksumMode: types.ChecksumModeEnabled,
		})
		if getErr != nil {
			t.Fatalf("GetObject(%s/%s part=%d): %v", bucket, fx.key, partNum, getErr)
		}
		body := readAllClose(t, got.Body)
		if !bytes.Equal(body, partBytes) {
			t.Fatalf("GetObject part=%d body mismatch: got %d bytes, want %d bytes", partNum, len(body), len(partBytes))
		}
		if aws.ToInt32(got.PartsCount) != int32(len(fx.parts)) {
			t.Fatalf("GetObject part=%d PartsCount = %v, want %d", partNum, got.PartsCount, len(fx.parts))
		}
		if aws.ToString(got.ContentRange) != wantRange {
			t.Fatalf("GetObject part=%d ContentRange = %q, want %q", partNum, aws.ToString(got.ContentRange), wantRange)
		}
		if gotCS := extractGetPartChecksum(got, fx.checksumAlg); gotCS != fx.partChecksums[i] {
			t.Fatalf("GetObject part=%d checksum = %q, want %q", partNum, gotCS, fx.partChecksums[i])
		}
		if got.ChecksumType != fx.sdkChecksumType {
			t.Fatalf("GetObject part=%d ChecksumType = %q, want %q", partNum, got.ChecksumType, fx.sdkChecksumType)
		}

		offset += int64(len(partBytes))
	}

	// Byte-range GetObject with ChecksumMode=ENABLED MUST omit checksum headers (avoids SDK/botocore FlexibleChecksumError).
	rangedOut, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:       aws.String(bucket),
		Key:          aws.String(fx.key),
		Range:        aws.String("bytes=0-15"),
		ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		t.Fatalf("ranged GetObject(%s/%s) with ChecksumMode=ENABLED: %v", bucket, fx.key, err)
	}
	rangedBody := readAllClose(t, rangedOut.Body)
	if !bytes.Equal(rangedBody, fx.parts[0][:16]) {
		t.Fatalf("ranged GetObject body mismatch")
	}
	assertNoGetChecksum(t, rangedOut, "ranged GetObject "+fx.key)

	// Out-of-bounds partNumber returns 416 InvalidRange.
	_, err = client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String(fx.key),
		PartNumber: aws.Int32(int32(len(fx.parts) + 1)),
	})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

	// Simultaneous Range + PartNumber returns 400 InvalidRequest.
	_, err = client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String(fx.key),
		PartNumber: aws.Int32(1),
		Range:      aws.String("bytes=0-15"),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
}

func TestS3CompletedObjectPartNumberAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	p1 := deterministicBytes(5<<20, 0x11)
	p2 := deterministicBytes(5<<20+1024, 0x22)
	p3 := deterministicBytes(8192, 0x33)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-partnum-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// 3-part COMPOSITE SHA256 multipart upload.
			fxComp := uploadMultipartFixture(t, ctx, client, bucket, "mp-sha256.bin", [][]byte{p1, p2, p3},
				types.ChecksumAlgorithmSha256, storage.ChecksumSHA256, types.ChecksumTypeComposite)
			verifyMultipartPartReads(t, ctx, client, bucket, fxComp)

			// 2-part FULL_OBJECT CRC64NVME multipart upload.
			fxFull := uploadMultipartFixture(t, ctx, client, bucket, "mp-crc64.bin", [][]byte{p1, p3},
				types.ChecksumAlgorithmCrc64nvme, storage.ChecksumCRC64NVME, types.ChecksumTypeFullObject)
			verifyMultipartPartReads(t, ctx, client, bucket, fxFull)

			// Single-part non-empty object: partNumber=1 returns 206 + full object; partNumber=2 returns 416.
			singlePayload := []byte("single-part-object-for-partnumber")
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("single.bin"),
				Body:              bytes.NewReader(singlePayload),
				ChecksumAlgorithm: types.ChecksumAlgorithmCrc32c,
			}); err != nil {
				t.Fatalf("PutObject single: %v", err)
			}
			gotSingle, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("single.bin"),
				PartNumber:   aws.Int32(1),
				ChecksumMode: types.ChecksumModeEnabled,
			})
			if err != nil {
				t.Fatalf("GetObject single part=1: %v", err)
			}
			if body := readAllClose(t, gotSingle.Body); !bytes.Equal(body, singlePayload) {
				t.Fatalf("single part=1 body mismatch")
			}
			if gotSingle.PartsCount != nil {
				t.Fatalf("single-part object unexpectedly set PartsCount=%d", aws.ToInt32(gotSingle.PartsCount))
			}
			wantSingleRange := fmt.Sprintf("bytes 0-%d/%d", len(singlePayload)-1, len(singlePayload))
			if aws.ToString(gotSingle.ContentRange) != wantSingleRange {
				t.Fatalf("single part=1 ContentRange = %q, want %q", aws.ToString(gotSingle.ContentRange), wantSingleRange)
			}
			if aws.ToString(gotSingle.ChecksumCRC32C) != computeChecksumB64(storage.ChecksumCRC32C, singlePayload) {
				t.Fatalf("single part=1 ChecksumCRC32C = %q", aws.ToString(gotSingle.ChecksumCRC32C))
			}
			_, err = client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("single.bin"),
				PartNumber: aws.Int32(2),
			})
			assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

			// 0-byte single-part object: partNumber=1 returns 200 OK, ContentLength=0.
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("zero.bin"),
				Body:   bytes.NewReader(nil),
			}); err != nil {
				t.Fatalf("PutObject zero: %v", err)
			}
			gotZero, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("zero.bin"),
				PartNumber: aws.Int32(1),
			})
			if err != nil {
				t.Fatalf("GetObject zero part=1: %v", err)
			}
			if body := readAllClose(t, gotZero.Body); len(body) != 0 || aws.ToInt64(gotZero.ContentLength) != 0 {
				t.Fatalf("zero part=1 got len=%d cl=%d", len(body), aws.ToInt64(gotZero.ContentLength))
			}
		})
	}

	// Versioned bucket partNumber reads + anonymous versionId denial across cas and memory.
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("versioned-"+string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-partver-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)
			if _, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
				Bucket:                  aws.String(bucket),
				VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
			}); err != nil {
				t.Fatalf("PutBucketVersioning: %v", err)
			}
			env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bucket, env.adminToken, map[string]any{
				"anonymous_access": "download",
			}, http.StatusOK, nil)

			fxV1 := uploadMultipartFixture(t, ctx, client, bucket, "ver.bin", [][]byte{p1, p3},
				types.ChecksumAlgorithmCrc32, storage.ChecksumCRC32, types.ChecksumTypeFullObject)
			v2Out, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("ver.bin"),
				Body:   bytes.NewReader([]byte("v2-single")),
			})
			if err != nil {
				t.Fatalf("PutObject v2: %v", err)
			}

			// Authenticated ?versionId=v1&partNumber=2 reads v1's part 2.
			gotV1P2, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("ver.bin"),
				VersionId:    aws.String(fxV1.versionID),
				PartNumber:   aws.Int32(2),
				ChecksumMode: types.ChecksumModeEnabled,
			})
			if err != nil {
				t.Fatalf("GetObject v1 part=2: %v", err)
			}
			if body := readAllClose(t, gotV1P2.Body); !bytes.Equal(body, p3) {
				t.Fatalf("v1 part=2 body mismatch")
			}
			if aws.ToInt32(gotV1P2.PartsCount) != 2 || aws.ToString(gotV1P2.VersionId) != fxV1.versionID {
				t.Fatalf("v1 part=2 parts=%v vid=%q", gotV1P2.PartsCount, aws.ToString(gotV1P2.VersionId))
			}

			// Authenticated ?versionId=v2&partNumber=2 returns 416 InvalidRange (v2 is single-part).
			_, err = client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("ver.bin"),
				VersionId:  v2Out.VersionId,
				PartNumber: aws.Int32(2),
			})
			assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

			// Anonymous unversioned ?partNumber=1 works on download bucket, while anonymous ?versionId=... is denied.
			respOK, err := env.httpClient.Get(env.baseURL + "/" + bucket + "/ver.bin?partNumber=1")
			if err != nil {
				t.Fatalf("anon GET partNumber=1: %v", err)
			}
			_ = respOK.Body.Close()
			if respOK.StatusCode != http.StatusPartialContent {
				t.Fatalf("anon GET partNumber=1 = %d, want 206", respOK.StatusCode)
			}
			respDenied, err := env.httpClient.Get(env.baseURL + "/" + bucket + "/ver.bin?partNumber=1&versionId=" + url.QueryEscape(fxV1.versionID))
			if err != nil {
				t.Fatalf("anon GET versionId+partNumber: %v", err)
			}
			_ = respDenied.Body.Close()
			if respDenied.StatusCode != http.StatusForbidden {
				t.Fatalf("anon GET versionId+partNumber = %d, want 403", respDenied.StatusCode)
			}
		})
	}
}

func TestS3GetObjectAttributesAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	p1 := deterministicBytes(5<<20, 0x41)
	p2 := deterministicBytes(5<<20+512, 0x42)
	p3 := deterministicBytes(4096, 0x43)
	totalSize := int64(len(p1) + len(p2) + len(p3))

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-attrs-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			fx := uploadMultipartFixture(t, ctx, client, bucket, "mp-3parts.bin", [][]byte{p1, p2, p3},
				types.ChecksumAlgorithmCrc32c, storage.ChecksumCRC32C, types.ChecksumTypeComposite)

			allAttrs := []types.ObjectAttributes{
				types.ObjectAttributesEtag,
				types.ObjectAttributesChecksum,
				types.ObjectAttributesObjectParts,
				types.ObjectAttributesStorageClass,
				types.ObjectAttributesObjectSize,
			}

			// Page 1: MaxParts=2 returns parts 1 and 2 with IsTruncated=true.
			page1, err := client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
				Bucket:           aws.String(bucket),
				Key:              aws.String(fx.key),
				ObjectAttributes: allAttrs,
				MaxParts:         aws.Int32(2),
			})
			if err != nil {
				t.Fatalf("GetObjectAttributes page 1: %v", err)
			}
			wantUnquotedETag := storage.NormalizeETag(fx.etag)
			if aws.ToString(page1.ETag) != wantUnquotedETag || strings.Contains(aws.ToString(page1.ETag), `"`) {
				t.Fatalf("ETag = %q, want unquoted %q", aws.ToString(page1.ETag), wantUnquotedETag)
			}
			if page1.LastModified == nil || page1.LastModified.IsZero() {
				t.Fatal("missing LastModified header")
			}
			if page1.StorageClass != types.StorageClassStandard {
				t.Fatalf("StorageClass = %q, want STANDARD", page1.StorageClass)
			}
			if aws.ToInt64(page1.ObjectSize) != totalSize {
				t.Fatalf("ObjectSize = %d, want %d", aws.ToInt64(page1.ObjectSize), totalSize)
			}
			if page1.Checksum == nil || aws.ToString(page1.Checksum.ChecksumCRC32C) != fx.objectChecksum || page1.Checksum.ChecksumType != types.ChecksumTypeComposite {
				t.Fatalf("unexpected Checksum: %+v (want %q COMPOSITE)", page1.Checksum, fx.objectChecksum)
			}
			if page1.ObjectParts == nil ||
				aws.ToInt32(page1.ObjectParts.TotalPartsCount) != 3 ||
				aws.ToInt32(page1.ObjectParts.MaxParts) != 2 ||
				!aws.ToBool(page1.ObjectParts.IsTruncated) ||
				aws.ToString(page1.ObjectParts.NextPartNumberMarker) != "2" ||
				len(page1.ObjectParts.Parts) != 2 {
				t.Fatalf("unexpected page 1 ObjectParts: %+v", page1.ObjectParts)
			}
			if aws.ToInt32(page1.ObjectParts.Parts[0].PartNumber) != 1 ||
				aws.ToInt64(page1.ObjectParts.Parts[0].Size) != int64(len(p1)) ||
				aws.ToString(page1.ObjectParts.Parts[0].ChecksumCRC32C) != fx.partChecksums[0] ||
				aws.ToInt32(page1.ObjectParts.Parts[1].PartNumber) != 2 ||
				aws.ToInt64(page1.ObjectParts.Parts[1].Size) != int64(len(p2)) ||
				aws.ToString(page1.ObjectParts.Parts[1].ChecksumCRC32C) != fx.partChecksums[1] {
				t.Fatalf("unexpected page 1 parts: %+v", page1.ObjectParts.Parts)
			}

			// Page 2: PartNumberMarker="2" returns part 3 with IsTruncated=false.
			page2, err := client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
				Bucket:           aws.String(bucket),
				Key:              aws.String(fx.key),
				ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesObjectParts},
				MaxParts:         aws.Int32(2),
				PartNumberMarker: page1.ObjectParts.NextPartNumberMarker,
			})
			if err != nil {
				t.Fatalf("GetObjectAttributes page 2: %v", err)
			}
			if page2.ETag != nil || page2.Checksum != nil || page2.ObjectSize != nil || page2.StorageClass != "" {
				t.Fatalf("subset request leaked unrequested attributes: %+v", page2)
			}
			if page2.ObjectParts == nil ||
				aws.ToInt32(page2.ObjectParts.TotalPartsCount) != 3 ||
				aws.ToBool(page2.ObjectParts.IsTruncated) ||
				len(page2.ObjectParts.Parts) != 1 ||
				aws.ToInt32(page2.ObjectParts.Parts[0].PartNumber) != 3 ||
				aws.ToInt64(page2.ObjectParts.Parts[0].Size) != int64(len(p3)) ||
				aws.ToString(page2.ObjectParts.Parts[0].ChecksumCRC32C) != fx.partChecksums[2] {
				t.Fatalf("unexpected page 2 ObjectParts: %+v", page2.ObjectParts)
			}

			// Single-part 0-byte object without checksum: ObjectSize=0, Checksum=nil, ObjectParts=nil.
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("zero.bin"),
				Body:   bytes.NewReader(nil),
			}); err != nil {
				t.Fatalf("PutObject zero: %v", err)
			}
			zeroOut, err := client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
				Bucket:           aws.String(bucket),
				Key:              aws.String("zero.bin"),
				ObjectAttributes: allAttrs,
			})
			if err != nil {
				t.Fatalf("GetObjectAttributes zero: %v", err)
			}
			if zeroOut.ObjectSize == nil || *zeroOut.ObjectSize != 0 || zeroOut.Checksum != nil || zeroOut.ObjectParts != nil {
				t.Fatalf("unexpected zero object attributes: size=%v cs=%+v parts=%+v", zeroOut.ObjectSize, zeroOut.Checksum, zeroOut.ObjectParts)
			}
		})
	}

	// Versioned bucket: historical versionId + delete marker 404/405 + RBAC + Prometheus metric.
	t.Run("versioned-delete-marker-and-rbac", func(t *testing.T) {
		bucket := "bkt-attrs-ver"
		env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
		if _, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
			Bucket:                  aws.String(bucket),
			VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
		}); err != nil {
			t.Fatalf("PutBucketVersioning: %v", err)
		}

		v1Out, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String("hist.txt"),
			Body:   bytes.NewReader([]byte("v1-data")),
		})
		if err != nil {
			t.Fatalf("PutObject v1: %v", err)
		}
		delOut, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String("hist.txt"),
		})
		if err != nil {
			t.Fatalf("DeleteObject: %v", err)
		}

		// Explicit v1 returns VersionId and ObjectSize=7.
		v1Attrs, err := client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket:           aws.String(bucket),
			Key:              aws.String("hist.txt"),
			VersionId:        v1Out.VersionId,
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesObjectSize, types.ObjectAttributesEtag},
		})
		if err != nil {
			t.Fatalf("GetObjectAttributes v1: %v", err)
		}
		if aws.ToString(v1Attrs.VersionId) != aws.ToString(v1Out.VersionId) || aws.ToInt64(v1Attrs.ObjectSize) != 7 {
			t.Fatalf("v1 attrs = vid=%q size=%d", aws.ToString(v1Attrs.VersionId), aws.ToInt64(v1Attrs.ObjectSize))
		}

		// Current delete marker -> 404 NoSuchKey.
		_, err = client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket:           aws.String(bucket),
			Key:              aws.String("hist.txt"),
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
		})
		assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")

		// Explicit delete marker versionId -> 405 MethodNotAllowed.
		_, err = client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket:           aws.String(bucket),
			Key:              aws.String("hist.txt"),
			VersionId:        delOut.VersionId,
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
		})
		assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

		// Member RBAC: denied before grant, allowed after read grant.
		env.createUser("attrs-reader", "human", "member", "ReadPass123!")
		memberToken := env.login("attrs-reader", "ReadPass123!")
		memberCred := env.createKey(memberToken, map[string]any{"name": "reader-key", "grants": "inherit"})
		memberClient := env.s3Client(memberCred)

		_, err = memberClient.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket:           aws.String(bucket),
			Key:              aws.String("hist.txt"),
			VersionId:        v1Out.VersionId,
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
		})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

		env.upsertBucketGrant(env.adminToken, bucket, "attrs-reader", []string{"read"})
		if _, err := memberClient.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket:           aws.String(bucket),
			Key:              aws.String("hist.txt"),
			VersionId:        v1Out.VersionId,
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
		}); err != nil {
			t.Fatalf("granted member GetObjectAttributes failed: %v", err)
		}

		// Metrics endpoint includes bounded GetObjectAttributes operation label.
		scraped := env.scrapeMetrics(env.adminToken)
		wantLine := fmt.Sprintf(`snowy_s3_operations_total{operation=%q,status=%q}`, metrics.S3OpGetObjectAttributes, metrics.S3StatusOK)
		if !strings.Contains(scraped, wantLine) {
			t.Fatalf("metrics missing %s", wantLine)
		}
	})
}

func TestS3ListBucketsPaginationAndPrefix(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	created := []string{"app-c", "logs-2", "app-a", "zzz-last", "app-b", "logs-1"}
	for _, b := range created {
		env.createBucketCP(env.adminToken, b, storage.StorageCAS)
	}

	// Prefix + MaxBuckets=2 pagination via aws-sdk-go-v2.
	p1, err := adminClient.ListBuckets(ctx, &s3.ListBucketsInput{
		Prefix:     aws.String("app-"),
		MaxBuckets: aws.Int32(2),
	})
	if err != nil {
		t.Fatalf("ListBuckets page 1: %v", err)
	}
	if aws.ToString(p1.Prefix) != "app-" || aws.ToString(p1.ContinuationToken) == "" {
		t.Fatalf("page 1 prefix=%q token=%q", aws.ToString(p1.Prefix), aws.ToString(p1.ContinuationToken))
	}
	if got := sdkBucketNames(p1.Buckets); !slices.Equal(got, []string{"app-a", "app-b"}) {
		t.Fatalf("page 1 buckets = %v, want [app-a app-b]", got)
	}

	p2, err := adminClient.ListBuckets(ctx, &s3.ListBucketsInput{
		Prefix:            aws.String("app-"),
		MaxBuckets:        aws.Int32(2),
		ContinuationToken: p1.ContinuationToken,
	})
	if err != nil {
		t.Fatalf("ListBuckets page 2: %v", err)
	}
	if aws.ToString(p2.Prefix) != "app-" || p2.ContinuationToken != nil {
		t.Fatalf("page 2 prefix=%q token=%v", aws.ToString(p2.Prefix), p2.ContinuationToken)
	}
	if got := sdkBucketNames(p2.Buckets); !slices.Equal(got, []string{"app-c"}) {
		t.Fatalf("page 2 buckets = %v, want [app-c]", got)
	}

	// Full pagination across all buckets (MaxBuckets=2) returns strict ascending ASCII order.
	var allNames []string
	var token *string
	pages := 0
	for {
		out, listErr := adminClient.ListBuckets(ctx, &s3.ListBucketsInput{
			MaxBuckets:        aws.Int32(2),
			ContinuationToken: token,
		})
		if listErr != nil {
			t.Fatalf("ListBuckets full page %d: %v", pages+1, listErr)
		}
		pages++
		allNames = append(allNames, sdkBucketNames(out.Buckets)...)
		if out.ContinuationToken == nil {
			break
		}
		token = out.ContinuationToken
	}
	wantSorted := []string{"app-a", "app-b", "app-c", "logs-1", "logs-2", "zzz-last"}
	if pages != 3 || !slices.Equal(allNames, wantSorted) {
		t.Fatalf("full pagination pages=%d names=%v, want 3 pages %v", pages, allNames, wantSorted)
	}

	// Member sees only authorized buckets when paginating.
	env.createUser("lb-member", "human", "member", "ListPass123!")
	memberToken := env.login("lb-member", "ListPass123!")
	memberCred := env.createKey(memberToken, map[string]any{"name": "lb-key", "grants": "inherit"})
	memberClient := env.s3Client(memberCred)
	env.upsertBucketGrant(env.adminToken, "app-c", "lb-member", []string{"list"})
	env.upsertBucketGrant(env.adminToken, "app-a", "lb-member", []string{"read"})

	mp1, err := memberClient.ListBuckets(ctx, &s3.ListBucketsInput{
		Prefix:     aws.String("app-"),
		MaxBuckets: aws.Int32(1),
	})
	if err != nil {
		t.Fatalf("member ListBuckets page 1: %v", err)
	}
	if got := sdkBucketNames(mp1.Buckets); !slices.Equal(got, []string{"app-a"}) || mp1.ContinuationToken == nil {
		t.Fatalf("member page 1 = %v token=%v", got, mp1.ContinuationToken)
	}
	mp2, err := memberClient.ListBuckets(ctx, &s3.ListBucketsInput{
		Prefix:            aws.String("app-"),
		MaxBuckets:        aws.Int32(1),
		ContinuationToken: mp1.ContinuationToken,
	})
	if err != nil {
		t.Fatalf("member ListBuckets page 2: %v", err)
	}
	if got := sdkBucketNames(mp2.Buckets); !slices.Equal(got, []string{"app-c"}) || mp2.ContinuationToken != nil {
		t.Fatalf("member page 2 = %v token=%v", got, mp2.ContinuationToken)
	}

	// Invalid max-buckets rejected with 400 InvalidArgument.
	_, err = adminClient.ListBuckets(ctx, &s3.ListBucketsInput{
		MaxBuckets: aws.Int32(0),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")

	_, err = adminClient.ListBuckets(ctx, &s3.ListBucketsInput{
		MaxBuckets: aws.Int32(10001),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")
}

func sdkBucketNames(buckets []types.Bucket) []string {
	out := make([]string, len(buckets))
	for i, b := range buckets {
		out[i] = aws.ToString(b.Name)
	}
	return out
}
