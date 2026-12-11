package integration_test

import (
	"bytes"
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

func assertPartHeadAndGet(t *testing.T, h *s3Helper, bucket string, fx multipartUploadFixture, idx int, offset, totalSize int64) {
	t.Helper()
	partBytes := fx.parts[idx]
	partNum := int32(idx + 1)
	wantRange := fmt.Sprintf("bytes %d-%d/%d", offset, offset+int64(len(partBytes))-1, totalSize)

	hd := h.mustHead(bucket, fx.key, func(in *s3.HeadObjectInput) {
		in.PartNumber = aws.Int32(partNum)
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	if aws.ToInt32(hd.PartsCount) != int32(len(fx.parts)) ||
		aws.ToString(hd.ContentRange) != wantRange ||
		aws.ToInt64(hd.ContentLength) != int64(len(partBytes)) {
		t.Fatalf("HeadObject part=%d got parts=%v range=%q cl=%d", partNum, hd.PartsCount, aws.ToString(hd.ContentRange), aws.ToInt64(hd.ContentLength))
	}
	if cs := checksumsFromHead(hd); cs.value(fx.checksumAlg) != fx.partChecksums[idx] || cs.Type != fx.sdkChecksumType {
		t.Fatalf("HeadObject part=%d checksum=(%q,%q), want (%q,%q)", partNum, cs.value(fx.checksumAlg), cs.Type, fx.partChecksums[idx], fx.sdkChecksumType)
	}

	got, body := h.mustGet(bucket, fx.key, func(in *s3.GetObjectInput) {
		in.PartNumber = aws.Int32(partNum)
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	if !bytes.Equal(body, partBytes) {
		t.Fatalf("GetObject part=%d body mismatch: got %d bytes, want %d bytes", partNum, len(body), len(partBytes))
	}
	if aws.ToInt32(got.PartsCount) != int32(len(fx.parts)) || aws.ToString(got.ContentRange) != wantRange {
		t.Fatalf("GetObject part=%d parts=%v range=%q", partNum, got.PartsCount, aws.ToString(got.ContentRange))
	}
	if cs := checksumsFromGet(got); cs.value(fx.checksumAlg) != fx.partChecksums[idx] || cs.Type != fx.sdkChecksumType {
		t.Fatalf("GetObject part=%d checksum=(%q,%q), want (%q,%q)", partNum, cs.value(fx.checksumAlg), cs.Type, fx.partChecksums[idx], fx.sdkChecksumType)
	}
}

func verifyMultipartPartReads(t *testing.T, h *s3Helper, bucket string, fx multipartUploadFixture) {
	t.Helper()

	var totalSize int64
	for _, p := range fx.parts {
		totalSize += int64(len(p))
	}

	if normalHead := h.mustHead(bucket, fx.key); normalHead.PartsCount != nil {
		t.Fatalf("normal HeadObject unexpectedly returned PartsCount=%d", aws.ToInt32(normalHead.PartsCount))
	}

	var offset int64
	for i, partBytes := range fx.parts {
		assertPartHeadAndGet(t, h, bucket, fx, i, offset, totalSize)
		offset += int64(len(partBytes))
	}

	// Cross-part byte-range GetObject spanning multipart part boundaries (part 1 -> part 2).
	if len(fx.parts) >= 2 && len(fx.parts[0]) >= 1024 && len(fx.parts[1]) >= 1024 {
		p1Len := len(fx.parts[0])
		start := p1Len - 1024
		end := p1Len + 1023
		wantCross := append(append([]byte(nil), fx.parts[0][p1Len-1024:]...), fx.parts[1][:1024]...)
		crossOut, crossBody := h.mustGet(bucket, fx.key, func(in *s3.GetObjectInput) {
			in.Range = aws.String(fmt.Sprintf("bytes=%d-%d", start, end))
			in.ChecksumMode = types.ChecksumModeEnabled
		})
		if !bytes.Equal(crossBody, wantCross) {
			t.Fatalf("cross-part byte range [%d-%d] mismatch (got %d bytes, want %d)", start, end, len(crossBody), len(wantCross))
		}
		checksumsFromGet(crossOut).assertNone(t, "cross-part ranged GetObject "+fx.key)
	}

	// Out-of-bounds partNumber -> 416; simultaneous Range + PartNumber -> 400.
	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(fx.key), PartNumber: aws.Int32(int32(len(fx.parts) + 1)),
	})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

	_, err = h.client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(fx.key), PartNumber: aws.Int32(1), Range: aws.String("bytes=0-15"),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
}

func TestS3CompletedObjectPartNumberAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	p1 := deterministicBytes(5<<20, 0x11)
	p2 := deterministicBytes(5<<20+1024, 0x22)
	p3 := deterministicBytes(8192, 0x33)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyPartNumberBackend(t, env, newS3Helper(t, client), kind, p1, p2, p3)
	})
	forEachBackend(t, []storage.StorageType{storage.StorageCAS, storage.StorageMemory}, func(t *testing.T, kind storage.StorageType) {
		verifyPartNumberVersioned(t, env, newS3Helper(t, client), kind, p1, p3)
	})
}

func verifyPartNumberBackend(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType, p1, p2, p3 []byte) {
	t.Helper()
	bucket := fmt.Sprintf("bkt-partnum-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)

	fxComp := h.mustPutMultipart(bucket, "mp-sha256.bin", [][]byte{p1, p2, p3},
		withMultipartChecksum(types.ChecksumAlgorithmSha256, storage.ChecksumSHA256, types.ChecksumTypeComposite))
	verifyMultipartPartReads(t, h, bucket, fxComp)

	fxFull := h.mustPutMultipart(bucket, "mp-crc64.bin", [][]byte{p1, p3},
		withMultipartChecksum(types.ChecksumAlgorithmCrc64nvme, storage.ChecksumCRC64NVME, types.ChecksumTypeFullObject))
	verifyMultipartPartReads(t, h, bucket, fxFull)

	// 1-part 0-byte multipart HEAD: Content-Length=0, x-amz-mp-parts-count=1.
	h.mustPutMultipart(bucket, "mp-zero.bin", [][]byte{{}})
	mpZeroHead := h.mustHead(bucket, "mp-zero.bin", func(in *s3.HeadObjectInput) { in.PartNumber = aws.Int32(1) })
	if aws.ToInt64(mpZeroHead.ContentLength) != 0 || aws.ToInt32(mpZeroHead.PartsCount) != 1 {
		t.Fatalf("HEAD mp-zero ?partNumber=1 cl=%d parts=%v, want (0, 1)", aws.ToInt64(mpZeroHead.ContentLength), mpZeroHead.PartsCount)
	}

	// Single-part non-empty and 0-byte objects.
	singlePayload := []byte("single-part-object-for-partnumber")
	h.mustPut(bucket, "single.bin", singlePayload, func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmCrc32c
	})
	gotSingle, body := h.mustGet(bucket, "single.bin", func(in *s3.GetObjectInput) {
		in.PartNumber = aws.Int32(1)
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	wantRange := fmt.Sprintf("bytes 0-%d/%d", len(singlePayload)-1, len(singlePayload))
	if !bytes.Equal(body, singlePayload) || gotSingle.PartsCount != nil ||
		aws.ToString(gotSingle.ContentRange) != wantRange ||
		aws.ToString(gotSingle.ChecksumCRC32C) != computeChecksumB64(storage.ChecksumCRC32C, singlePayload) {
		t.Fatalf("single part=1 mismatch: parts=%v range=%q crc32c=%q", gotSingle.PartsCount, aws.ToString(gotSingle.ContentRange), aws.ToString(gotSingle.ChecksumCRC32C))
	}
	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("single.bin"), PartNumber: aws.Int32(2)})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

	h.mustPut(bucket, "zero.bin", nil)
	gotZero, zeroBody := h.mustGet(bucket, "zero.bin", func(in *s3.GetObjectInput) { in.PartNumber = aws.Int32(1) })
	if len(zeroBody) != 0 || aws.ToInt64(gotZero.ContentLength) != 0 {
		t.Fatalf("zero part=1 got len=%d cl=%d", len(zeroBody), aws.ToInt64(gotZero.ContentLength))
	}
}

func verifyPartNumberVersioned(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType, p1, p3 []byte) {
	t.Helper()
	bucket := fmt.Sprintf("bkt-partver-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)
	h.mustEnableVersioning(bucket)
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bucket, env.adminToken, map[string]any{
		"anonymous_access": "download",
	}, http.StatusOK, nil)

	fxV1 := h.mustPutMultipart(bucket, "ver.bin", [][]byte{p1, p3},
		withMultipartChecksum(types.ChecksumAlgorithmCrc32, storage.ChecksumCRC32, types.ChecksumTypeFullObject))
	v2Out := h.mustPut(bucket, "ver.bin", []byte("v2-single"))

	gotV1P2, body := h.mustGet(bucket, "ver.bin", func(in *s3.GetObjectInput) {
		in.VersionId = aws.String(fxV1.versionID)
		in.PartNumber = aws.Int32(2)
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	if !bytes.Equal(body, p3) || aws.ToInt32(gotV1P2.PartsCount) != 2 || aws.ToString(gotV1P2.VersionId) != fxV1.versionID {
		t.Fatalf("v1 part=2 mismatch: parts=%v vid=%q", gotV1P2.PartsCount, aws.ToString(gotV1P2.VersionId))
	}

	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("ver.bin"), VersionId: v2Out.VersionId, PartNumber: aws.Int32(2),
	})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

	respOK, _ := env.doRawHTTP(http.MethodGet, "/"+bucket+"/ver.bin?partNumber=1", nil, nil)
	if respOK.StatusCode != http.StatusPartialContent {
		t.Fatalf("anon GET partNumber=1 = %d, want 206", respOK.StatusCode)
	}
	respDenied, _ := env.doRawHTTP(http.MethodGet, "/"+bucket+"/ver.bin?partNumber=1&versionId="+url.QueryEscape(fxV1.versionID), nil, nil)
	if respDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("anon GET versionId+partNumber = %d, want 403", respDenied.StatusCode)
	}
}

func TestS3GetObjectAttributesAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	p1 := deterministicBytes(5<<20, 0x41)
	p2 := deterministicBytes(5<<20+512, 0x42)
	p3 := deterministicBytes(4096, 0x43)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyObjectAttributesBackend(t, env, newS3Helper(t, client), kind, p1, p2, p3)
	})
	t.Run("versioned-delete-marker-and-rbac", func(t *testing.T) {
		verifyObjectAttributesVersionedRBAC(t, env, newS3Helper(t, client))
	})
}

func verifyObjectAttributesBackend(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType, p1, p2, p3 []byte) {
	t.Helper()
	bucket := fmt.Sprintf("bkt-attrs-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)
	totalSize := int64(len(p1) + len(p2) + len(p3))

	fx := h.mustPutMultipart(bucket, "mp-3parts.bin", [][]byte{p1, p2, p3},
		withMultipartChecksum(types.ChecksumAlgorithmCrc32c, storage.ChecksumCRC32C, types.ChecksumTypeComposite))

	allAttrs := []types.ObjectAttributes{
		types.ObjectAttributesEtag, types.ObjectAttributesChecksum,
		types.ObjectAttributesObjectParts, types.ObjectAttributesStorageClass, types.ObjectAttributesObjectSize,
	}

	page1, err := h.client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String(fx.key), ObjectAttributes: allAttrs, MaxParts: aws.Int32(2),
	})
	if err != nil {
		t.Fatalf("GetObjectAttributes page 1: %v", err)
	}
	wantETag := storage.NormalizeETag(fx.etag)
	if aws.ToString(page1.ETag) != wantETag || strings.Contains(aws.ToString(page1.ETag), `"`) ||
		page1.LastModified == nil || page1.LastModified.IsZero() ||
		page1.StorageClass != types.StorageClassStandard || aws.ToInt64(page1.ObjectSize) != totalSize {
		t.Fatalf("unexpected page 1 attrs: etag=%q sc=%q size=%d", aws.ToString(page1.ETag), page1.StorageClass, aws.ToInt64(page1.ObjectSize))
	}
	if page1.Checksum == nil || aws.ToString(page1.Checksum.ChecksumCRC32C) != fx.objectChecksum || page1.Checksum.ChecksumType != types.ChecksumTypeComposite {
		t.Fatalf("unexpected Checksum: %+v", page1.Checksum)
	}
	assertObjectPartsPage(t, page1.ObjectParts, 3, 2, true, "2", []wantPartInfo{
		{1, int64(len(p1)), fx.partChecksums[0]},
		{2, int64(len(p2)), fx.partChecksums[1]},
	})

	page2, err := h.client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String(fx.key),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesObjectParts},
		MaxParts:         aws.Int32(2), PartNumberMarker: page1.ObjectParts.NextPartNumberMarker,
	})
	if err != nil {
		t.Fatalf("GetObjectAttributes page 2: %v", err)
	}
	if page2.ETag != nil || page2.Checksum != nil || page2.ObjectSize != nil || page2.StorageClass != "" {
		t.Fatalf("subset request leaked unrequested attributes: %+v", page2)
	}
	assertObjectPartsPage(t, page2.ObjectParts, 3, 2, false, "", []wantPartInfo{
		{3, int64(len(p3)), fx.partChecksums[2]},
	})

	// Single-part 0-byte object without checksum: ObjectSize=0, Checksum=nil, ObjectParts=nil.
	h.mustPut(bucket, "zero.bin", nil)
	zeroOut, err := h.client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("zero.bin"), ObjectAttributes: allAttrs,
	})
	if err != nil || zeroOut.ObjectSize == nil || *zeroOut.ObjectSize != 0 || zeroOut.Checksum != nil || zeroOut.ObjectParts != nil {
		t.Fatalf("unexpected zero attrs: out=%+v err=%v", zeroOut, err)
	}
}

type wantPartInfo struct {
	num      int32
	size     int64
	checksum string
}

func assertObjectPartsPage(t *testing.T, op *types.GetObjectAttributesParts, wantTotal, wantMax int32, wantTrunc bool, wantNext string, wantParts []wantPartInfo) {
	t.Helper()
	if op == nil || aws.ToInt32(op.TotalPartsCount) != wantTotal ||
		(wantMax > 0 && aws.ToInt32(op.MaxParts) != wantMax) ||
		aws.ToBool(op.IsTruncated) != wantTrunc ||
		(wantNext != "" && aws.ToString(op.NextPartNumberMarker) != wantNext) ||
		len(op.Parts) != len(wantParts) {
		t.Fatalf("unexpected ObjectParts: %+v", op)
	}
	for i, wp := range wantParts {
		got := op.Parts[i]
		if aws.ToInt32(got.PartNumber) != wp.num || aws.ToInt64(got.Size) != wp.size || aws.ToString(got.ChecksumCRC32C) != wp.checksum {
			t.Fatalf("part[%d] = %+v, want %+v", i, got, wp)
		}
	}
}

func verifyObjectAttributesVersionedRBAC(t *testing.T, env *testEnv, h *s3Helper) {
	t.Helper()
	bucket := "bkt-attrs-ver"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	h.mustEnableVersioning(bucket)

	v1Out := h.mustPut(bucket, "hist.txt", []byte("v1-data"))
	delOut := h.mustDelete(bucket, "hist.txt")

	v1Attrs, err := h.client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("hist.txt"), VersionId: v1Out.VersionId,
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesObjectSize, types.ObjectAttributesEtag},
	})
	if err != nil || aws.ToString(v1Attrs.VersionId) != aws.ToString(v1Out.VersionId) || aws.ToInt64(v1Attrs.ObjectSize) != 7 {
		t.Fatalf("v1 attrs = (%+v, %v)", v1Attrs, err)
	}

	_, err = h.client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("hist.txt"), ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")

	_, err = h.client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("hist.txt"), VersionId: delOut.VersionId, ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
	})
	assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

	reader := env.createMember("attrs-reader", "member", "inherit")
	_, err = reader.Client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("hist.txt"), VersionId: v1Out.VersionId, ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	env.upsertBucketGrant(env.adminToken, bucket, "attrs-reader", []string{"read"})
	if _, err := reader.Client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("hist.txt"), VersionId: v1Out.VersionId, ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
	}); err != nil {
		t.Fatalf("granted member GetObjectAttributes failed: %v", err)
	}

	// Anonymous download bucket: unversioned GetObjectAttributes succeeds 200, versioned still denied 403.
	h.mustPut(bucket, "anon-doc.txt", []byte("anon-ok"))
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bucket, env.adminToken, map[string]any{
		"anonymous_access": "download",
	}, http.StatusOK, nil)
	anonOK, _ := env.doRawHTTP(http.MethodGet, "/"+bucket+"/anon-doc.txt?attributes", nil, map[string]string{"x-amz-object-attributes": "ETag,ObjectSize"})
	if anonOK.StatusCode != http.StatusOK {
		t.Fatalf("anonymous download GetObjectAttributes = %d, want 200", anonOK.StatusCode)
	}
	anonVer, _ := env.doRawHTTP(http.MethodGet, "/"+bucket+"/hist.txt?attributes&versionId="+url.QueryEscape(aws.ToString(v1Out.VersionId)), nil, map[string]string{"x-amz-object-attributes": "ETag"})
	if anonVer.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous versioned GetObjectAttributes = %d, want 403", anonVer.StatusCode)
	}

	scraped := env.scrapeMetrics(env.adminToken)
	wantLine := fmt.Sprintf(`snowy_s3_operations_total{operation=%q,status=%q}`, metrics.S3OpGetObjectAttributes, metrics.S3StatusOK)
	if !strings.Contains(scraped, wantLine) {
		t.Fatalf("metrics missing %s", wantLine)
	}
}

func TestS3SubresourceRoutingAndRawQueryEdgeCases(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey())
	h := env.s3(env.s3Client(env.adminKey))
	env.createBucketCP(env.adminToken, "route-bkt", storage.StorageCAS)
	h.mustPut("route-bkt", "obj.txt", []byte("hello"))

	routingCases := []struct {
		name       string
		method     string
		target     string
		wantStatus int
		wantCode   string
	}{
		{"PUT partNumber without uploadId", http.MethodPut, "/route-bkt/obj.txt?partNumber=1", http.StatusBadRequest, "InvalidArgument"},
		{"PUT partNumber+versionId without uploadId", http.MethodPut, "/route-bkt/obj.txt?partNumber=1&versionId=null", http.StatusBadRequest, "InvalidArgument"},
		{"DELETE partNumber", http.MethodDelete, "/route-bkt/obj.txt?partNumber=1", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"POST partNumber", http.MethodPost, "/route-bkt/obj.txt?partNumber=1", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"bucket-level partNumber", http.MethodGet, "/route-bkt?partNumber=1", http.StatusNotImplemented, "NotImplemented"},
		{"service-level partNumber", http.MethodGet, "/?partNumber=1", http.StatusNotImplemented, "NotImplemented"},
		{"conflicting partNumber+attributes", http.MethodGet, "/route-bkt/obj.txt?partNumber=1&attributes", http.StatusBadRequest, "InvalidArgument"},
		{"conflicting partNumber+tagging", http.MethodGet, "/route-bkt/obj.txt?partNumber=1&tagging", http.StatusBadRequest, "InvalidArgument"},
		{"POST attributes", http.MethodPost, "/route-bkt/obj.txt?attributes", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"PUT attributes", http.MethodPut, "/route-bkt/obj.txt?attributes", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"DELETE attributes", http.MethodDelete, "/route-bkt/obj.txt?attributes", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"HEAD attributes", http.MethodHead, "/route-bkt/obj.txt?attributes", http.StatusMethodNotAllowed, ""},
		{"bucket-level attributes", http.MethodGet, "/route-bkt?attributes", http.StatusNotImplemented, "NotImplemented"},
		{"service-level attributes", http.MethodGet, "/?attributes", http.StatusNotImplemented, "NotImplemented"},
	}
	for _, tc := range routingCases {
		resp, body := env.doSignedRawS3(env.adminKey, tc.method, tc.target, nil, nil)
		assertRawS3Error(t, resp, body, tc.wantStatus, tc.wantCode)
	}

	// Invalid partNumber query params across GET and HEAD.
	for _, target := range []string{
		"/route-bkt/obj.txt?partNumber=",
		"/route-bkt/obj.txt?partNumber=0",
		"/route-bkt/obj.txt?partNumber=-1",
		"/route-bkt/obj.txt?partNumber=10001",
		"/route-bkt/obj.txt?partNumber=abc",
		"/route-bkt/obj.txt?partNumber=1&partNumber=2",
	} {
		resp, body := env.doSignedRawS3(env.adminKey, http.MethodGet, target, nil, nil)
		assertRawS3Error(t, resp, body, http.StatusBadRequest, "InvalidArgument")
		resp, body = env.doSignedRawS3(env.adminKey, http.MethodHead, target, nil, nil)
		assertRawS3Error(t, resp, body, http.StatusBadRequest, "")
	}
}

func TestS3ListBucketsPaginationAndPrefix(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := t.Context()
	adminClient := env.s3Client(env.adminKey)

	for _, b := range []string{"app-c", "logs-2", "app-a", "zzz-last", "app-b", "logs-1"} {
		env.createBucketCP(env.adminToken, b, storage.StorageCAS)
	}

	p1, err := adminClient.ListBuckets(ctx, &s3.ListBucketsInput{Prefix: aws.String("app-"), MaxBuckets: aws.Int32(2)})
	if err != nil || aws.ToString(p1.Prefix) != "app-" || aws.ToString(p1.ContinuationToken) == "" ||
		!slices.Equal(sdkBucketNames(p1.Buckets), []string{"app-a", "app-b"}) {
		t.Fatalf("page 1 = (%+v, %v)", p1, err)
	}
	p2, err := adminClient.ListBuckets(ctx, &s3.ListBucketsInput{Prefix: aws.String("app-"), MaxBuckets: aws.Int32(2), ContinuationToken: p1.ContinuationToken})
	if err != nil || aws.ToString(p2.Prefix) != "app-" || p2.ContinuationToken != nil ||
		!slices.Equal(sdkBucketNames(p2.Buckets), []string{"app-c"}) {
		t.Fatalf("page 2 = (%+v, %v)", p2, err)
	}

	allNames, pages := collectAllBuckets(t, adminClient, 2)
	wantSorted := []string{"app-a", "app-b", "app-c", "logs-1", "logs-2", "zzz-last"}
	if pages != 3 || !slices.Equal(allNames, wantSorted) {
		t.Fatalf("full pagination pages=%d names=%v, want 3 pages %v", pages, allNames, wantSorted)
	}

	// Explicit empty ?prefix= echoes <Prefix></Prefix>; omitting prefix omits <Prefix>.
	resp, body := env.doSignedRawS3(env.adminKey, http.MethodGet, "/?prefix=", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<Prefix></Prefix>") {
		t.Fatalf("GET /?prefix= = (%d, %s), want <Prefix></Prefix>", resp.StatusCode, string(body))
	}
	resp, body = env.doSignedRawS3(env.adminKey, http.MethodGet, "/", nil, nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "<Prefix>") {
		t.Fatalf("GET / = (%d, %s), want <Prefix> omitted", resp.StatusCode, string(body))
	}

	// Member sees only authorized buckets when paginating.
	member := env.createMember("lb-member", "member", "inherit")
	env.upsertBucketGrant(env.adminToken, "app-c", "lb-member", []string{"list"})
	env.upsertBucketGrant(env.adminToken, "app-a", "lb-member", []string{"read"})

	mp1, err := member.Client.ListBuckets(ctx, &s3.ListBucketsInput{Prefix: aws.String("app-"), MaxBuckets: aws.Int32(1)})
	if err != nil || !slices.Equal(sdkBucketNames(mp1.Buckets), []string{"app-a"}) || mp1.ContinuationToken == nil {
		t.Fatalf("member page 1 = (%+v, %v)", mp1, err)
	}
	mp2, err := member.Client.ListBuckets(ctx, &s3.ListBucketsInput{Prefix: aws.String("app-"), MaxBuckets: aws.Int32(1), ContinuationToken: mp1.ContinuationToken})
	if err != nil || !slices.Equal(sdkBucketNames(mp2.Buckets), []string{"app-c"}) || mp2.ContinuationToken != nil {
		t.Fatalf("member page 2 = (%+v, %v)", mp2, err)
	}

	for _, maxB := range []int32{0, 10001} {
		_, err = adminClient.ListBuckets(ctx, &s3.ListBucketsInput{MaxBuckets: aws.Int32(maxB)})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")
	}
}

func collectAllBuckets(t *testing.T, client *s3.Client, maxBuckets int32) ([]string, int) {
	t.Helper()
	var allNames []string
	var token *string
	pages := 0
	for {
		out, err := client.ListBuckets(t.Context(), &s3.ListBucketsInput{MaxBuckets: aws.Int32(maxBuckets), ContinuationToken: token})
		if err != nil {
			t.Fatalf("ListBuckets page %d: %v", pages+1, err)
		}
		pages++
		allNames = append(allNames, sdkBucketNames(out.Buckets)...)
		if out.ContinuationToken == nil {
			return allNames, pages
		}
		token = out.ContinuationToken
	}
}

func sdkBucketNames(buckets []types.Bucket) []string {
	out := make([]string, len(buckets))
	for i, b := range buckets {
		out[i] = aws.ToString(b.Name)
	}
	return out
}
