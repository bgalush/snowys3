package integration_test

import (
	"bytes"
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
}

var allChecksumCases = []checksumAlgCase{
	{types.ChecksumAlgorithmCrc32, storage.ChecksumCRC32},
	{types.ChecksumAlgorithmCrc32c, storage.ChecksumCRC32C},
	{types.ChecksumAlgorithmSha1, storage.ChecksumSHA1},
	{types.ChecksumAlgorithmSha256, storage.ChecksumSHA256},
	{types.ChecksumAlgorithmCrc64nvme, storage.ChecksumCRC64NVME},
}

func TestS3FlexibleChecksumsSinglePartAndCopyAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	payload := []byte("snowys3-flexible-checksum-single-part-payload-2026")

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		bucket := fmt.Sprintf("bkt-cs-single-%s", kind)
		env.createBucketCP(env.adminToken, bucket, kind)
		h := newS3Helper(t, client)

		verifySinglePartChecksums(t, h, bucket, payload)
		verifyCopyChecksumBehavior(t, h, bucket, payload)
	})
}

func verifySinglePartChecksums(t *testing.T, h *s3Helper, bucket string, payload []byte) {
	t.Helper()

	// Object uploaded without checksum leaves checksum headers omitted even with ChecksumMode=ENABLED.
	h.mustPut(bucket, "plain.bin", payload)
	hdPlain := h.mustHead(bucket, "plain.bin", func(in *s3.HeadObjectInput) { in.ChecksumMode = types.ChecksumModeEnabled })
	checksumsFromHead(hdPlain).assertNone(t, "HeadObject plain with ChecksumMode=ENABLED")

	for _, tc := range allChecksumCases {
		key := "alg-" + strings.ToLower(string(tc.storageAlg)) + ".bin"
		wantDigest, err := storage.ComputeChecksumBase64(tc.storageAlg, payload)
		if err != nil {
			t.Fatalf("ComputeChecksumBase64(%s): %v", tc.storageAlg, err)
		}

		putOut := h.mustPut(bucket, key, payload, func(in *s3.PutObjectInput) { in.ChecksumAlgorithm = tc.sdkAlg })
		if cs := checksumsFromPut(putOut); cs.value(tc.storageAlg) != wantDigest || cs.Type != types.ChecksumTypeFullObject {
			t.Fatalf("PutObject(%s) checksum=(%q, %q), want (%q, FULL_OBJECT)", tc.storageAlg, cs.value(tc.storageAlg), cs.Type, wantDigest)
		}

		// Without ChecksumMode -> omitted.
		checksumsFromHead(h.mustHead(bucket, key)).assertNone(t, "HeadObject default "+key)
		getOff, _ := h.mustGet(bucket, key)
		checksumsFromGet(getOff).assertNone(t, "GetObject default "+key)

		// With ChecksumMode=ENABLED -> exact digest + FULL_OBJECT.
		hdOn := h.mustHead(bucket, key, func(in *s3.HeadObjectInput) { in.ChecksumMode = types.ChecksumModeEnabled })
		if cs := checksumsFromHead(hdOn); cs.value(tc.storageAlg) != wantDigest || cs.Type != types.ChecksumTypeFullObject {
			t.Fatalf("HeadObject(%s) ENABLED = (%q, %q)", tc.storageAlg, cs.value(tc.storageAlg), cs.Type)
		}
		getOn, gotBytes := h.mustGet(bucket, key, func(in *s3.GetObjectInput) { in.ChecksumMode = types.ChecksumModeEnabled })
		if !bytes.Equal(gotBytes, payload) {
			t.Fatalf("GetObject(%s) body mismatch", tc.storageAlg)
		}
		if cs := checksumsFromGet(getOn); cs.value(tc.storageAlg) != wantDigest || cs.Type != types.ChecksumTypeFullObject {
			t.Fatalf("GetObject(%s) ENABLED = (%q, %q)", tc.storageAlg, cs.value(tc.storageAlg), cs.Type)
		}
	}
}

func verifyCopyChecksumBehavior(t *testing.T, h *s3Helper, bucket string, payload []byte) {
	t.Helper()

	wantCRC32C, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC32C, payload)
	wantSHA256, _ := storage.ComputeChecksumBase64(storage.ChecksumSHA256, payload)
	wantCRC64, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC64NVME, payload)

	copyPreserve := h.mustCopy(bucket, "copy-preserve.bin", bucket+"/alg-crc32c.bin")
	if cs := checksumsFromCopy(copyPreserve); cs.value(storage.ChecksumCRC32C) != wantCRC32C || cs.Type != types.ChecksumTypeFullObject {
		t.Fatalf("CopyObject preserve = (%q, %q), want (%q, FULL_OBJECT)", cs.value(storage.ChecksumCRC32C), cs.Type, wantCRC32C)
	}

	copyRecompute := h.mustCopy(bucket, "copy-sha256.bin", bucket+"/alg-crc32c.bin", func(in *s3.CopyObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
	})
	if cs := checksumsFromCopy(copyRecompute); cs.value(storage.ChecksumSHA256) != wantSHA256 || cs.Type != types.ChecksumTypeFullObject {
		t.Fatalf("CopyObject recompute SHA256 = (%q, %q)", cs.value(storage.ChecksumSHA256), cs.Type)
	}
	hdCopied := h.mustHead(bucket, "copy-sha256.bin", func(in *s3.HeadObjectInput) { in.ChecksumMode = types.ChecksumModeEnabled })
	if cs := checksumsFromHead(hdCopied); cs.value(storage.ChecksumSHA256) != wantSHA256 || cs.Type != types.ChecksumTypeFullObject {
		t.Fatalf("HeadObject copy-sha256.bin = (%q, %q)", cs.value(storage.ChecksumSHA256), cs.Type)
	}

	selfCopy := h.mustCopy(bucket, "copy-sha256.bin", bucket+"/copy-sha256.bin", func(in *s3.CopyObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmCrc64nvme
	})
	if got := checksumsFromCopy(selfCopy).value(storage.ChecksumCRC64NVME); got != wantCRC64 {
		t.Fatalf("self-copy CRC64NVME = %q, want %q", got, wantCRC64)
	}
}

func TestS3FlexibleChecksumsMultipartAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	part1 := bytes.Repeat([]byte("A1B2C3D4"), (5<<20)/8)
	part2 := bytes.Repeat([]byte("E5F6G7H8"), (5<<20)/8)
	part3 := []byte("trailing-final-part-bytes-2026")
	fullPayload := append(append(append([]byte(nil), part1...), part2...), part3...)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		bucket := fmt.Sprintf("bkt-cs-mpu-%s", kind)
		env.createBucketCP(env.adminToken, bucket, kind)
		h := newS3Helper(t, client)

		assertCreateMPUInvalidRequest(t, h, bucket, "bad-crc64-comp", types.ChecksumAlgorithmCrc64nvme, types.ChecksumTypeComposite)
		assertCreateMPUInvalidRequest(t, h, bucket, "bad-sha256-full", types.ChecksumAlgorithmSha256, types.ChecksumTypeFullObject)
		assertCreateMPUInvalidRequest(t, h, bucket, "bad-sha1-full", types.ChecksumAlgorithmSha1, types.ChecksumTypeFullObject)
		assertCreateMPUInvalidRequest(t, h, bucket, "bad-type-only", "", types.ChecksumTypeComposite)

		runCompositeMultipartChecksumCase(t, h, bucket, part1, part3)
		runFullObjectMultipartChecksumCase(t, h, bucket, "full-crc32.bin", types.ChecksumAlgorithmCrc32, storage.ChecksumCRC32, [][]byte{part1, part2, part3}, fullPayload)
		runFullObjectMultipartChecksumCase(t, h, bucket, "full-crc32c.bin", types.ChecksumAlgorithmCrc32c, storage.ChecksumCRC32C, [][]byte{part1, part2, part3}, fullPayload)
		runFullObjectMultipartChecksumCase(t, h, bucket, "full-crc64.bin", types.ChecksumAlgorithmCrc64nvme, storage.ChecksumCRC64NVME, [][]byte{part1, part2, part3}, fullPayload)
	})
}

func assertCreateMPUInvalidRequest(t *testing.T, h *s3Helper, bucket, key string, alg types.ChecksumAlgorithm, typ types.ChecksumType) {
	t.Helper()
	_, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String(key), ChecksumAlgorithm: alg, ChecksumType: typ,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
}

func runCompositeMultipartChecksumCase(t *testing.T, h *s3Helper, bucket string, part1, part2 []byte) {
	t.Helper()

	h.mustPut(bucket, "copy-src.bin", part2)
	createOut, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("comp-sha256.bin"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil || createOut.ChecksumAlgorithm != types.ChecksumAlgorithmSha256 || createOut.ChecksumType != types.ChecksumTypeComposite {
		t.Fatalf("CreateMultipartUpload SHA256 = (%+v, %v)", createOut, err)
	}

	wantP1, _ := storage.ComputeChecksumBase64(storage.ChecksumSHA256, part1)
	wantP2, _ := storage.ComputeChecksumBase64(storage.ChecksumSHA256, part2)
	wantComposite, err := storage.CombineCompositeChecksum(storage.ChecksumSHA256, []string{wantP1, wantP2})
	if err != nil {
		t.Fatalf("CombineCompositeChecksum: %v", err)
	}

	up1, err := h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("comp-sha256.bin"), UploadId: createOut.UploadId,
		PartNumber: aws.Int32(1), Body: bytes.NewReader(part1),
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256, ChecksumSHA256: aws.String(wantP1),
	})
	if err != nil || aws.ToString(up1.ChecksumSHA256) != wantP1 {
		t.Fatalf("UploadPart 1 = (%+v, %v)", up1, err)
	}

	upc2, err := h.client.UploadPartCopy(h.ctx, &s3.UploadPartCopyInput{
		Bucket: aws.String(bucket), Key: aws.String("comp-sha256.bin"), UploadId: createOut.UploadId,
		PartNumber: aws.Int32(2), CopySource: aws.String(bucket + "/copy-src.bin"),
	})
	if err != nil || aws.ToString(upc2.CopyPartResult.ChecksumSHA256) != wantP2 {
		t.Fatalf("UploadPartCopy 2 = (%+v, %v)", upc2, err)
	}

	lpOut, err := h.client.ListParts(h.ctx, &s3.ListPartsInput{
		Bucket: aws.String(bucket), Key: aws.String("comp-sha256.bin"), UploadId: createOut.UploadId,
	})
	if err != nil || lpOut.ChecksumAlgorithm != types.ChecksumAlgorithmSha256 || lpOut.ChecksumType != types.ChecksumTypeComposite ||
		len(lpOut.Parts) != 2 || aws.ToString(lpOut.Parts[0].ChecksumSHA256) != wantP1 || aws.ToString(lpOut.Parts[1].ChecksumSHA256) != wantP2 {
		t.Fatalf("ListParts = (%+v, %v)", lpOut, err)
	}

	assertCompositeMismatchRejectionsAndComplete(t, h, bucket, createOut.UploadId, up1.ETag, upc2.CopyPartResult.ETag, wantP1, wantP2, wantComposite)
}

func assertCompositeMismatchRejectionsAndComplete(t *testing.T, h *s3Helper, bucket string, uploadID, etag1, etag2 *string, wantP1, wantP2, wantComposite string) {
	t.Helper()
	wrongSHA256, _ := storage.ComputeChecksumBase64(storage.ChecksumSHA256, []byte("wrong-part"))

	_, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("comp-sha256.bin"), UploadId: uploadID,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: etag1, ChecksumSHA256: aws.String(wrongSHA256)},
			{PartNumber: aws.Int32(2), ETag: etag2, ChecksumSHA256: aws.String(wantP2)},
		}},
	})
	assertS3Error(t, err, http.StatusBadRequest, "BadDigest")

	validParts := []types.CompletedPart{
		{PartNumber: aws.Int32(1), ETag: etag1, ChecksumSHA256: aws.String(wantP1)},
		{PartNumber: aws.Int32(2), ETag: etag2, ChecksumSHA256: aws.String(wantP2)},
	}
	_, err = h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("comp-sha256.bin"), UploadId: uploadID,
		ChecksumSHA256: aws.String(wrongSHA256 + "-2"), ChecksumType: types.ChecksumTypeComposite,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: validParts},
	})
	assertS3Error(t, err, http.StatusBadRequest, "BadDigest")

	compOut, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("comp-sha256.bin"), UploadId: uploadID,
		ChecksumSHA256: aws.String(wantComposite), ChecksumType: types.ChecksumTypeComposite,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: validParts},
	})
	if err != nil || aws.ToString(compOut.ChecksumSHA256) != wantComposite || compOut.ChecksumType != types.ChecksumTypeComposite {
		t.Fatalf("CompleteMultipartUpload composite = (%+v, %v)", compOut, err)
	}

	checksumsFromHead(h.mustHead(bucket, "comp-sha256.bin")).assertNone(t, "HeadObject composite default")
	hdOn := h.mustHead(bucket, "comp-sha256.bin", func(in *s3.HeadObjectInput) { in.ChecksumMode = types.ChecksumModeEnabled })
	if aws.ToString(hdOn.ChecksumSHA256) != wantComposite || hdOn.ChecksumType != types.ChecksumTypeComposite {
		t.Fatalf("HeadObject composite ENABLED = (%q, %q)", aws.ToString(hdOn.ChecksumSHA256), hdOn.ChecksumType)
	}
}

func runFullObjectMultipartChecksumCase(t *testing.T, h *s3Helper, bucket, key string, sdkAlg types.ChecksumAlgorithm, storageAlg storage.ChecksumAlgorithm, parts [][]byte, fullPayload []byte) {
	t.Helper()

	wantFull, err := storage.ComputeChecksumBase64(storageAlg, fullPayload)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64(%s): %v", storageAlg, err)
	}

	fx := h.mustPutMultipart(bucket, key, parts,
		withMultipartChecksum(sdkAlg, storageAlg, types.ChecksumTypeFullObject),
		withMultipartComplete(func(in *s3.CompleteMultipartUploadInput) { in.ChecksumType = types.ChecksumTypeFullObject }),
	)
	if fx.objectChecksum != wantFull || fx.completeOut.ChecksumType != types.ChecksumTypeFullObject {
		t.Fatalf("CompleteMultipartUpload(%s FULL_OBJECT) = (%q, %q), want (%q, FULL_OBJECT)",
			storageAlg, fx.objectChecksum, fx.completeOut.ChecksumType, wantFull)
	}

	hdOn := h.mustHead(bucket, key, func(in *s3.HeadObjectInput) { in.ChecksumMode = types.ChecksumModeEnabled })
	if cs := checksumsFromHead(hdOn); cs.value(storageAlg) != wantFull || cs.Type != types.ChecksumTypeFullObject {
		t.Fatalf("HeadObject(%s FULL_OBJECT) = (%q, %q), want (%q, FULL_OBJECT)", storageAlg, cs.value(storageAlg), cs.Type, wantFull)
	}
}

func TestS3FiletreeOutOfBandScanInvalidatesChecksumsAndParts(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageFiletree))
	client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	h := env.s3(client)

	const bucket = "ft-oob-cs-bkt"
	const key = "nested/data.bin"
	env.createBucketCP(env.adminToken, bucket, storage.StorageFiletree)

	p1 := bytes.Repeat([]byte("12345678"), (5<<20)/8)
	p2 := []byte("tail-part")
	h.mustPutMultipart(bucket, key, [][]byte{p1, p2},
		withMultipartChecksum(types.ChecksumAlgorithmCrc64nvme, storage.ChecksumCRC64NVME, ""))

	appCtx := env.srv.App.Context(t.Context())
	svc := services.From(appCtx)

	// Verify zero on-disk sidecars inside buckets/<bucket>/.
	bucketRoot := filepath.Join(svc.Dirs.BucketsDir, bucket)
	if files := collectRelativeFiles(t, bucketRoot); len(files) != 1 || files[0] != key {
		t.Fatalf("filetree disk files = %v, want only [%q] (zero sidecars)", files, key)
	}

	// Before out-of-band edit: black-box HeadObject, GetObjectAttributes, and GetObject?partNumber=2 all reflect 2 parts + checksum.
	hdBefore := h.mustHead(bucket, key, func(in *s3.HeadObjectInput) { in.ChecksumMode = types.ChecksumModeEnabled })
	if aws.ToString(hdBefore.ChecksumCRC64NVME) == "" || hdBefore.ChecksumType != types.ChecksumTypeFullObject {
		t.Fatalf("HeadObject before edit checksum = (%q, %q)", aws.ToString(hdBefore.ChecksumCRC64NVME), hdBefore.ChecksumType)
	}
	attrsBefore, err := client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String(key),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts},
	})
	if err != nil || attrsBefore.Checksum == nil || attrsBefore.ObjectParts == nil || aws.ToInt32(attrsBefore.ObjectParts.TotalPartsCount) != 2 {
		t.Fatalf("GetObjectAttributes before edit = (%+v, %v)", attrsBefore, err)
	}
	if gotP2 := h.mustGetBytes(bucket, key, func(in *s3.GetObjectInput) { in.PartNumber = aws.Int32(2) }); !bytes.Equal(gotP2, p2) {
		t.Fatalf("GetObject?partNumber=2 before edit mismatch")
	}

	// Out-of-band file modification on disk + synchronous bucket scan.
	if err := os.WriteFile(filepath.Join(bucketRoot, filepath.FromSlash(key)), []byte("out-of-band-rewritten-content"), 0o600); err != nil {
		t.Fatalf("WriteFile out-of-band: %v", err)
	}
	bkt, err := svc.Store.GetBucket(appCtx, bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if _, err := filetreescan.ScanBucket(appCtx, svc.Dirs, svc.WriterGate, bkt.ID, bucket, false); err != nil {
		t.Fatalf("ScanBucket: %v", err)
	}

	// Black-box post-scan verification: stale checksum and ObjectParts omitted; ?partNumber=2 returns 416 InvalidRange.
	checksumsFromHead(h.mustHead(bucket, key, func(in *s3.HeadObjectInput) { in.ChecksumMode = types.ChecksumModeEnabled })).assertNone(t, "HeadObject after out-of-band scan")
	attrsAfter, err := client.GetObjectAttributes(h.ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String(key),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts},
	})
	if err != nil || attrsAfter.Checksum != nil || attrsAfter.ObjectParts != nil {
		t.Fatalf("GetObjectAttributes after out-of-band scan leaked stale data: (%+v, %v)", attrsAfter, err)
	}
	_, err = client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(key), PartNumber: aws.Int32(2),
	})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")
}

func collectRelativeFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(root, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	}); err != nil {
		t.Fatalf("WalkDir(%s): %v", root, err)
	}
	return files
}
