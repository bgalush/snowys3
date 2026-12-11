package integration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/services"
)

type testSSECKey struct {
	raw []byte
	b64 string
	md5 string
}

func newTestSSECKey(t *testing.T) testSSECKey {
	t.Helper()
	b64, md5Sum := generateSSECKey(t)
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode SSE-C key: %v", err)
	}
	return testSSECKey{raw: raw, b64: b64, md5: md5Sum}
}

func sseBucketConfig(alg types.ServerSideEncryption) *types.ServerSideEncryptionConfiguration {
	return &types.ServerSideEncryptionConfiguration{
		Rules: []types.ServerSideEncryptionRule{{
			ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{SSEAlgorithm: alg},
		}},
	}
}

func TestEncryptionBucketConfigAndSSES3AcrossCASAndMemory(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	adminClient := env.s3Client(env.adminKey)
	member := env.createMember("enc-member", "member", "inherit")

	forEachBackend(t, []storage.StorageType{storage.StorageCAS, storage.StorageMemory}, func(t *testing.T, st storage.StorageType) {
		bkt := "sse-s3-" + string(st)
		env.createBucketCP(env.adminToken, bkt, st)
		h := newS3Helper(t, adminClient)

		verifySSES3BucketConfig(t, h, member.Client, bkt)
		verifySSES3SingleRangeAndZeroByte(t, env, h, st, bkt)
		verifySSES3MultipartAndCopy(t, h, bkt)
		verifySSES3DeleteBucketConfig(t, h, bkt)
	})

	metricsBody := env.scrapeMetrics(env.adminToken)
	for _, op := range []string{`operation="GetBucketEncryption"`, `operation="PutBucketEncryption"`, `operation="DeleteBucketEncryption"`} {
		if !strings.Contains(metricsBody, op) {
			t.Fatalf("expected %s in /snowy/metrics", op)
		}
	}
}

func verifySSES3BucketConfig(t *testing.T, h *s3Helper, memberClient *s3.Client, bkt string) {
	t.Helper()

	_, err := h.client.GetBucketEncryption(h.ctx, &s3.GetBucketEncryptionInput{Bucket: &bkt})
	assertS3Error(t, err, http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError")

	// Non-owner member denied Get/Put/DeleteBucketEncryption.
	_, err = memberClient.GetBucketEncryption(h.ctx, &s3.GetBucketEncryptionInput{Bucket: &bkt})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = memberClient.PutBucketEncryption(h.ctx, &s3.PutBucketEncryptionInput{
		Bucket: &bkt, ServerSideEncryptionConfiguration: sseBucketConfig(types.ServerSideEncryptionAes256),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = memberClient.DeleteBucketEncryption(h.ctx, &s3.DeleteBucketEncryptionInput{Bucket: &bkt})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// aws:kms & aws:kms:dsse rejected with 501 NotImplemented.
	for _, kmsAlg := range []types.ServerSideEncryption{types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse} {
		_, err = h.client.PutBucketEncryption(h.ctx, &s3.PutBucketEncryptionInput{
			Bucket: &bkt, ServerSideEncryptionConfiguration: sseBucketConfig(kmsAlg),
		})
		assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")
	}

	if _, err := h.client.PutBucketEncryption(h.ctx, &s3.PutBucketEncryptionInput{
		Bucket: &bkt, ServerSideEncryptionConfiguration: sseBucketConfig(types.ServerSideEncryptionAes256),
	}); err != nil {
		t.Fatalf("PutBucketEncryption(AES256): %v", err)
	}
	getEnc, err := h.client.GetBucketEncryption(h.ctx, &s3.GetBucketEncryptionInput{Bucket: &bkt})
	if err != nil || len(getEnc.ServerSideEncryptionConfiguration.Rules) != 1 ||
		getEnc.ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm != types.ServerSideEncryptionAes256 {
		t.Fatalf("GetBucketEncryption = (%+v, %v)", getEnc, err)
	}
}

func verifySSES3SingleRangeAndZeroByte(t *testing.T, env *testEnv, h *s3Helper, st storage.StorageType, bkt string) {
	t.Helper()

	payload := deterministicBytes(200*1024+137, 0x42)
	if putOut := h.mustPut(bkt, "auto-default.bin", payload); putOut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("PutObject SSE = %q, want AES256", putOut.ServerSideEncryption)
	}
	if headOut := h.mustHead(bkt, "auto-default.bin"); headOut.ServerSideEncryption != types.ServerSideEncryptionAes256 || aws.ToInt64(headOut.ContentLength) != int64(len(payload)) {
		t.Fatalf("HeadObject SSE=%q len=%d", headOut.ServerSideEncryption, aws.ToInt64(headOut.ContentLength))
	}
	getOut, gotBytes := h.mustGet(bkt, "auto-default.bin")
	if getOut.ServerSideEncryption != types.ServerSideEncryptionAes256 || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("GetObject mismatch: SSE=%q len=%d", getOut.ServerSideEncryption, len(gotBytes))
	}
	rangeOut, gotRange := h.mustGet(bkt, "auto-default.bin", func(in *s3.GetObjectInput) { in.Range = aws.String("bytes=65500-131200") })
	if rangeOut.ServerSideEncryption != types.ServerSideEncryptionAes256 || !bytes.Equal(gotRange, payload[65500:131201]) {
		t.Fatalf("Range GetObject mismatch: SSE=%q len=%d", rangeOut.ServerSideEncryption, len(gotRange))
	}

	// 0-byte encrypted object: 200 OK + SSE header, 416 on Range.
	if zeroPut := h.mustPut(bkt, "zero-enc.bin", nil); zeroPut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("0-byte PutObject SSE = %q, want AES256", zeroPut.ServerSideEncryption)
	}
	zeroGet, zeroBody := h.mustGet(bkt, "zero-enc.bin")
	if len(zeroBody) != 0 || zeroGet.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("GetObject(0-byte) len=%d SSE=%q", len(zeroBody), zeroGet.ServerSideEncryption)
	}
	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{Bucket: &bkt, Key: aws.String("zero-enc.bin"), Range: aws.String("bytes=0-0")})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

	if st == storage.StorageCAS {
		verifyCASSemanticSecurity(t, env, h, bkt)
	}
}

func verifyCASSemanticSecurity(t *testing.T, env *testEnv, h *s3Helper, bkt string) {
	t.Helper()
	plainText := []byte("top-secret-semantic-security-payload-1234567890")
	plainSum := sha256.Sum256(plainText)
	plainSHAHex := hex.EncodeToString(plainSum[:])

	for _, k := range []string{"sem-a.bin", "sem-b.bin"} {
		h.mustPut(bkt, k, plainText, func(in *s3.PutObjectInput) { in.ServerSideEncryption = types.ServerSideEncryptionAes256 })
	}
	shas, err := db.Select[string](env.srv.App.Context(h.ctx), `
		SELECT b.sha256 FROM objects o
		JOIN object_segments os ON os.object_id = o.id
		JOIN blobs b ON b.id = os.blob_id
		JOIN buckets bk ON bk.id = o.bucket_id
		WHERE bk.name = ? AND o.key IN ('sem-a.bin', 'sem-b.bin')
		ORDER BY o.key ASC`, bkt)
	if err != nil || len(shas) != 2 || shas[0] == shas[1] {
		t.Fatalf("semantic security shas = %v, err=%v", shas, err)
	}
	for _, s := range shas {
		if s == plainSHAHex {
			t.Fatalf("blob sha256 %s equals plaintext sha256", s)
		}
		blobBytes, readErr := os.ReadFile(filepath.Join(env.srv.Dirs.CASBlobsDir(), s[:2], s))
		if readErr != nil || bytes.Contains(blobBytes, plainText) {
			t.Fatalf("raw blob %s invalid or leaked plaintext: err=%v", s, readErr)
		}
	}
}

func verifySSES3MultipartAndCopy(t *testing.T, h *s3Helper, bkt string) {
	t.Helper()
	p1Data := deterministicBytes(5*1024*1024, 0x11)
	p2Data := deterministicBytes(128*1024+5, 0x22)

	fx := h.mustPutMultipart(bkt, "mp-sse-s3.bin", [][]byte{p1Data, p2Data})
	if fx.completeOut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("CompleteMultipartUpload SSE = %q, want AES256", fx.completeOut.ServerSideEncryption)
	}

	partGet, gotPart2 := h.mustGet(bkt, "mp-sse-s3.bin", func(in *s3.GetObjectInput) { in.PartNumber = aws.Int32(2) })
	if !bytes.Equal(gotPart2, p2Data) || partGet.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("GetObject(?partNumber=2) mismatch: len=%d sse=%q", len(gotPart2), partGet.ServerSideEncryption)
	}

	// Cross-part byte-range GetObject spanning multipart part 1 -> part 2 under SSE-S3.
	start, end := len(p1Data)-1024, len(p1Data)+1023
	wantCross := append(append([]byte(nil), p1Data[len(p1Data)-1024:]...), p2Data[:1024]...)
	crossOut, crossBody := h.mustGet(bkt, "mp-sse-s3.bin", func(in *s3.GetObjectInput) {
		in.Range = aws.String(fmt.Sprintf("bytes=%d-%d", start, end))
	})
	if !bytes.Equal(crossBody, wantCross) || crossOut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("SSE-S3 cross-part range mismatch: len=%d sse=%q", len(crossBody), crossOut.ServerSideEncryption)
	}

	cpOut := h.mustCopy(bkt, "mp-sse-s3-copy.bin", bkt+"/mp-sse-s3.bin")
	if cpOut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("CopyObject SSE-S3->SSE-S3 sse=%q", cpOut.ServerSideEncryption)
	}
}

func verifySSES3DeleteBucketConfig(t *testing.T, h *s3Helper, bkt string) {
	t.Helper()
	if _, err := h.client.DeleteBucketEncryption(h.ctx, &s3.DeleteBucketEncryptionInput{Bucket: &bkt}); err != nil {
		t.Fatalf("DeleteBucketEncryption: %v", err)
	}
	_, err := h.client.GetBucketEncryption(h.ctx, &s3.GetBucketEncryptionInput{Bucket: &bkt})
	assertS3Error(t, err, http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError")

	if rawPut := h.mustPut(bkt, "unencrypted-after-del.txt", []byte("plain-after-delete")); rawPut.ServerSideEncryption != "" {
		t.Fatalf("expected unencrypted PutObject after DeleteBucketEncryption, got SSE=%q", rawPut.ServerSideEncryption)
	}
}

func TestEncryptionSSECAcrossCASAndMemory(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	client := env.s3Client(env.adminKey)
	keyA := newTestSSECKey(t)
	keyB := newTestSSECKey(t)

	forEachBackend(t, []storage.StorageType{storage.StorageCAS, storage.StorageMemory}, func(t *testing.T, st storage.StorageType) {
		bkt := "sse-c-" + string(st)
		env.createBucketCP(env.adminToken, bkt, st)
		h := newS3Helper(t, client)

		payload := deterministicBytes(150*1024+99, 0x77)
		verifySSECSingleZeroAndCopy(t, h, bkt, payload, keyA, keyB)
		verifySSECMultipartAndCopyPart(t, h, bkt, payload, keyA, keyB)
		verifySSECRejectionsAndNoSQLiteLeak(t, env, h, st, bkt, keyA, keyB)
	})
}

func verifySSECSingleZeroAndCopy(t *testing.T, h *s3Helper, bkt string, payload []byte, keyA, keyB testSSECKey) {
	t.Helper()

	putOut := h.mustPut(bkt, "cust.bin", payload, func(in *s3.PutObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if aws.ToString(putOut.SSECustomerAlgorithm) != "AES256" || aws.ToString(putOut.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("PutObject SSE-C headers = alg:%q md5:%q", aws.ToString(putOut.SSECustomerAlgorithm), aws.ToString(putOut.SSECustomerKeyMD5))
	}

	// Missing key -> 400; wrong key -> 403.
	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{Bucket: &bkt, Key: aws.String("cust.bin")})
	assertS3Error(t, err, http.StatusBadRequest, "BadRequest")
	_, err = h.client.HeadObject(h.ctx, &s3.HeadObjectInput{Bucket: &bkt, Key: aws.String("cust.bin")})
	assertS3Error(t, err, http.StatusBadRequest, "")
	_, err = h.client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: &bkt, Key: aws.String("cust.bin"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyB.b64, SSECustomerKeyMD5: &keyB.md5,
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = h.client.HeadObject(h.ctx, &s3.HeadObjectInput{
		Bucket: &bkt, Key: aws.String("cust.bin"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyB.b64, SSECustomerKeyMD5: &keyB.md5,
	})
	assertS3Error(t, err, http.StatusForbidden, "")

	headOut := h.mustHead(bkt, "cust.bin", func(in *s3.HeadObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if aws.ToString(headOut.SSECustomerAlgorithm) != "AES256" || aws.ToString(headOut.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("HeadObject(SSE-C) headers mismatch")
	}

	gotRange := h.mustGetBytes(bkt, "cust.bin", func(in *s3.GetObjectInput) {
		in.Range = aws.String("bytes=65530-131080")
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if !bytes.Equal(gotRange, payload[65530:131081]) {
		t.Fatal("Range GetObject(SSE-C) payload mismatch")
	}

	// 0-byte SSE-C PutObject / HeadObject / GetObject + 416 on Range.
	zeroPut := h.mustPut(bkt, "zero-ssec.bin", nil, func(in *s3.PutObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if aws.ToString(zeroPut.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("0-byte SSE-C PutObject md5 = %q", aws.ToString(zeroPut.SSECustomerKeyMD5))
	}
	zeroHead := h.mustHead(bkt, "zero-ssec.bin", func(in *s3.HeadObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if aws.ToInt64(zeroHead.ContentLength) != 0 || aws.ToString(zeroHead.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("0-byte SSE-C HeadObject = cl:%d md5:%q", aws.ToInt64(zeroHead.ContentLength), aws.ToString(zeroHead.SSECustomerKeyMD5))
	}
	zeroGet, zeroBody := h.mustGet(bkt, "zero-ssec.bin", func(in *s3.GetObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if len(zeroBody) != 0 || aws.ToString(zeroGet.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("0-byte SSE-C GetObject = len:%d md5:%q", len(zeroBody), aws.ToString(zeroGet.SSECustomerKeyMD5))
	}
	_, err = h.client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: &bkt, Key: aws.String("zero-ssec.bin"), Range: aws.String("bytes=0-0"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

	// CopyObject SSE-C(keyA) -> SSE-C(keyB) and SSE-C(keyA) -> SSE-S3.
	cpSSEC := h.mustCopy(bkt, "cust-rekeyed.bin", bkt+"/cust.bin", func(in *s3.CopyObjectInput) {
		in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyB.b64, &keyB.md5
	})
	if aws.ToString(cpSSEC.SSECustomerKeyMD5) != keyB.md5 {
		t.Fatalf("CopyObject SSE-C->SSE-C md5=%q", aws.ToString(cpSSEC.SSECustomerKeyMD5))
	}
	gotB := h.mustGetBytes(bkt, "cust-rekeyed.bin", func(in *s3.GetObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyB.b64, &keyB.md5
	})
	if !bytes.Equal(gotB, payload) {
		t.Fatal("cust-rekeyed payload mismatch")
	}

	cpToS3 := h.mustCopy(bkt, "cust-to-s3.bin", bkt+"/cust.bin", func(in *s3.CopyObjectInput) {
		in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
		in.ServerSideEncryption = types.ServerSideEncryptionAes256
	})
	if cpToS3.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("CopyObject SSE-C->SSE-S3 sse=%q", cpToS3.ServerSideEncryption)
	}
}

func captureResponseHeadersMiddleware(dst *http.Header) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Deserialize.Add(middleware.DeserializeMiddlewareFunc("captureResponseHeaders",
			func(ctx context.Context, in middleware.DeserializeInput, next middleware.DeserializeHandler) (middleware.DeserializeOutput, middleware.Metadata, error) {
				out, md, err := next.HandleDeserialize(ctx, in)
				if resp, ok := out.RawResponse.(*smithyhttp.Response); ok && resp != nil {
					*dst = resp.Header.Clone()
				}
				return out, md, err
			}), middleware.Before)
	}
}

func verifySSECMultipartAndCopyPart(t *testing.T, h *s3Helper, bkt string, payload []byte, keyA, keyB testSSECKey) {
	t.Helper()

	mp, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: &bkt, Key: aws.String("mp-ssec.bin"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	if err != nil || aws.ToString(mp.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("CreateMultipartUpload(SSE-C): err=%v md5=%q", err, aws.ToString(mp.SSECustomerKeyMD5))
	}

	p1Data := deterministicBytes(5*1024*1024, 0x33)
	// Missing key -> 400; wrong key -> 403; matching key -> 200.
	_, err = h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: &bkt, Key: aws.String("mp-ssec.bin"), UploadId: mp.UploadId, PartNumber: aws.Int32(1), Body: bytes.NewReader(p1Data),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")
	_, err = h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: &bkt, Key: aws.String("mp-ssec.bin"), UploadId: mp.UploadId, PartNumber: aws.Int32(1), Body: bytes.NewReader(p1Data),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyB.b64, SSECustomerKeyMD5: &keyB.md5,
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	up1, err := h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: &bkt, Key: aws.String("mp-ssec.bin"), UploadId: mp.UploadId, PartNumber: aws.Int32(1), Body: bytes.NewReader(p1Data),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	if err != nil || aws.ToString(up1.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("UploadPart(SSE-C) 1: err=%v md5=%q", err, aws.ToString(up1.SSECustomerKeyMD5))
	}

	up2, err := h.client.UploadPartCopy(h.ctx, &s3.UploadPartCopyInput{
		Bucket: &bkt, Key: aws.String("mp-ssec.bin"), UploadId: mp.UploadId, PartNumber: aws.Int32(2),
		CopySource: aws.String(bkt + "/cust-rekeyed.bin"), CopySourceRange: aws.String("bytes=0-1023"),
		CopySourceSSECustomerAlgorithm: aws.String("AES256"), CopySourceSSECustomerKey: &keyB.b64, CopySourceSSECustomerKeyMD5: &keyB.md5,
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	if err != nil || aws.ToString(up2.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("UploadPartCopy(SSE-C): err=%v md5=%q", err, aws.ToString(up2.SSECustomerKeyMD5))
	}

	// CompleteMultipartUpload without SSE-C key succeeds and MUST NOT echo MD5/algorithm headers.
	var noKeyHdrs http.Header
	if _, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &bkt, Key: aws.String("mp-ssec.bin"), UploadId: mp.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: up1.ETag},
			{PartNumber: aws.Int32(2), ETag: up2.CopyPartResult.ETag},
		}},
	}, s3.WithAPIOptions(captureResponseHeadersMiddleware(&noKeyHdrs))); err != nil {
		t.Fatalf("CompleteMultipartUpload(SSE-C without key): %v", err)
	}
	if noKeyHdrs.Get("x-amz-server-side-encryption-customer-key-MD5") != "" || noKeyHdrs.Get("x-amz-server-side-encryption-customer-algorithm") != "" {
		t.Fatalf("CompleteMultipartUpload without SSE-C key leaked headers: %v", noKeyHdrs)
	}

	verifySSECCompleteWithKeyAndACLs(t, h, bkt, p1Data, payload[:1024], keyA, keyB)
}

func verifySSECCompleteWithKeyAndACLs(t *testing.T, h *s3Helper, bkt string, p1Data, wantP2 []byte, keyA, keyB testSSECKey) {
	t.Helper()

	mp2, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: &bkt, Key: aws.String("mp-ssec-checked.bin"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(2): %v", err)
	}
	mp2p1, err := h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: &bkt, Key: aws.String("mp-ssec-checked.bin"), UploadId: mp2.UploadId,
		PartNumber: aws.Int32(1), Body: strings.NewReader("part-check"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	if err != nil {
		t.Fatalf("UploadPart(2): %v", err)
	}

	parts := &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: mp2p1.ETag}}}
	_, err = h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &bkt, Key: aws.String("mp-ssec-checked.bin"), UploadId: mp2.UploadId, MultipartUpload: parts,
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyB.b64, SSECustomerKeyMD5: &keyB.md5,
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	var withKeyHdrs http.Header
	if _, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &bkt, Key: aws.String("mp-ssec-checked.bin"), UploadId: mp2.UploadId, MultipartUpload: parts,
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	}, s3.WithAPIOptions(captureResponseHeadersMiddleware(&withKeyHdrs))); err != nil {
		t.Fatalf("CompleteMultipartUpload(matching key): %v", err)
	}
	if got := withKeyHdrs.Get("x-amz-server-side-encryption-customer-key-MD5"); got != keyA.md5 {
		t.Fatalf("CompleteMultipartUpload with matching key MD5 = %q, want %q", got, keyA.md5)
	}

	// GetObjectAcl and PutObjectAcl succeed on SSE-C objects without customer key headers.
	if _, err := h.client.GetObjectAcl(h.ctx, &s3.GetObjectAclInput{Bucket: &bkt, Key: aws.String("mp-ssec.bin")}); err != nil {
		t.Fatalf("GetObjectAcl without key: %v", err)
	}
	if _, err := h.client.PutObjectAcl(h.ctx, &s3.PutObjectAclInput{Bucket: &bkt, Key: aws.String("mp-ssec.bin"), ACL: types.ObjectCannedACLPrivate}); err != nil {
		t.Fatalf("PutObjectAcl without key: %v", err)
	}

	// Read part 2 via ?partNumber=2 AND cross-part byte range spanning part 1 -> part 2 with keyA.
	gotP2 := h.mustGetBytes(bkt, "mp-ssec.bin", func(in *s3.GetObjectInput) {
		in.PartNumber = aws.Int32(2)
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if !bytes.Equal(gotP2, wantP2) {
		t.Fatalf("mp-ssec part 2 mismatch: len=%d", len(gotP2))
	}

	start, end := len(p1Data)-512, len(p1Data)+511
	wantCross := append(append([]byte(nil), p1Data[len(p1Data)-512:]...), wantP2[:512]...)
	crossOut, crossBody := h.mustGet(bkt, "mp-ssec.bin", func(in *s3.GetObjectInput) {
		in.Range = aws.String(fmt.Sprintf("bytes=%d-%d", start, end))
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if !bytes.Equal(crossBody, wantCross) || aws.ToString(crossOut.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("SSE-C cross-part range mismatch: len=%d md5=%q", len(crossBody), aws.ToString(crossOut.SSECustomerKeyMD5))
	}
}

func verifySSECRejectionsAndNoSQLiteLeak(t *testing.T, env *testEnv, h *s3Helper, st storage.StorageType, bkt string, keyA, keyB testSSECKey) {
	t.Helper()
	_, err := h.client.PutObject(h.ctx, &s3.PutObjectInput{
		Bucket: &bkt, Key: aws.String("bad-combo.bin"), Body: strings.NewReader("nope"),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")

	_, err = h.client.PutObject(h.ctx, &s3.PutObjectInput{
		Bucket: &bkt, Key: aws.String("bad-kms.bin"), Body: strings.NewReader("nope"),
		ServerSideEncryption: types.ServerSideEncryptionAwsKms,
	})
	assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")

	if st == storage.StorageCAS {
		dbBytes, readErr := os.ReadFile(env.srv.Dirs.DBPath())
		if readErr != nil {
			t.Fatalf("read sqlite file: %v", readErr)
		}
		for _, secret := range [][]byte{keyA.raw, []byte(keyA.b64), keyB.raw, []byte(keyB.b64)} {
			if bytes.Contains(dbBytes, secret) {
				t.Fatal("raw or base64 SSE-C customer key leaked into SQLite database file")
			}
		}
	}
}

func TestEncryptionCrossKindCopyAndUploadPartCopy(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	h := env.s3(env.s3Client(env.adminKey))
	keyA := newTestSSECKey(t)

	env.createBucketCP(env.adminToken, "xenc-cas", storage.StorageCAS)
	env.createBucketCP(env.adminToken, "xenc-mem", storage.StorageMemory)
	env.createBucketCP(env.adminToken, "xenc-ft", storage.StorageFiletree)

	payload := deterministicBytes(96*1024+17, 0x55)
	h.mustPut("xenc-cas", "src-s3.bin", payload, func(in *s3.PutObjectInput) {
		in.ServerSideEncryption = types.ServerSideEncryptionAes256
	})

	// 1. cas(SSE-S3) -> memory(SSE-S3) & memory(SSE-C) CopyObject.
	cpS3 := h.mustCopy("xenc-mem", "from-cas-s3.bin", "xenc-cas/src-s3.bin", func(in *s3.CopyObjectInput) {
		in.ServerSideEncryption = types.ServerSideEncryptionAes256
	})
	if cpS3.ServerSideEncryption != types.ServerSideEncryptionAes256 || !bytes.Equal(h.mustGetBytes("xenc-mem", "from-cas-s3.bin"), payload) {
		t.Fatal("cas(SSE-S3) -> memory(SSE-S3) copy mismatch")
	}

	cpSSEC := h.mustCopy("xenc-mem", "from-cas-ssec.bin", "xenc-cas/src-s3.bin", func(in *s3.CopyObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	gotSSEC := h.mustGetBytes("xenc-mem", "from-cas-ssec.bin", func(in *s3.GetObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if aws.ToString(cpSSEC.SSECustomerKeyMD5) != keyA.md5 || !bytes.Equal(gotSSEC, payload) {
		t.Fatal("cas(SSE-S3) -> memory(SSE-C) copy mismatch")
	}

	// 2. memory(SSE-C) -> cas(SSE-S3) CopyObject.
	cpBack := h.mustCopy("xenc-cas", "from-mem-ssec.bin", "xenc-mem/from-cas-ssec.bin", func(in *s3.CopyObjectInput) {
		in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
		in.ServerSideEncryption = types.ServerSideEncryptionAes256
	})
	if cpBack.ServerSideEncryption != types.ServerSideEncryptionAes256 || !bytes.Equal(h.mustGetBytes("xenc-cas", "from-mem-ssec.bin"), payload) {
		t.Fatal("memory(SSE-C) -> cas(SSE-S3) copy mismatch")
	}

	// 3. Cross-kind UploadPartCopy: cas(SSE-S3) -> memory(SSE-C).
	initOut, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String("xenc-mem"), Key: aws.String("upc-from-cas.bin"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload cross-kind: %v", err)
	}
	upc, err := h.client.UploadPartCopy(h.ctx, &s3.UploadPartCopyInput{
		Bucket: aws.String("xenc-mem"), Key: aws.String("upc-from-cas.bin"),
		UploadId: initOut.UploadId, PartNumber: aws.Int32(1),
		CopySource: aws.String("xenc-cas/src-s3.bin"), CopySourceRange: aws.String("bytes=1024-8191"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &keyA.b64, SSECustomerKeyMD5: &keyA.md5,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy cross-kind: %v", err)
	}
	if _, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String("xenc-mem"), Key: aws.String("upc-from-cas.bin"), UploadId: initOut.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: upc.CopyPartResult.ETag}}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload cross-kind: %v", err)
	}
	gotUPC := h.mustGetBytes("xenc-mem", "upc-from-cas.bin", func(in *s3.GetObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &keyA.b64, &keyA.md5
	})
	if !bytes.Equal(gotUPC, payload[1024:8192]) {
		t.Fatal("cross-kind UploadPartCopy payload mismatch")
	}

	// 4. cas(SSE-S3) -> filetree plaintext succeeds, while encrypted target on filetree returns 400 InvalidBucketState.
	h.mustCopy("xenc-ft", "plain-from-cas.bin", "xenc-cas/src-s3.bin")
	if !bytes.Equal(h.mustGetBytes("xenc-ft", "plain-from-cas.bin"), payload) {
		t.Fatal("cas(SSE-S3) -> filetree plaintext copy mismatch")
	}
	_, err = h.client.CopyObject(h.ctx, &s3.CopyObjectInput{
		Bucket: aws.String("xenc-ft"), Key: aws.String("enc-nope.bin"),
		CopySource: aws.String("xenc-cas/src-s3.bin"), ServerSideEncryption: types.ServerSideEncryptionAes256,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")
}

func TestEncryptionFiletreeRejectedWithInvalidBucketState(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	ctx := t.Context()
	client := env.s3Client(env.adminKey)
	env.createBucketCP(env.adminToken, "ft-no-sse", storage.StorageFiletree)
	custKey := newTestSSECKey(t)

	_, err := client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: aws.String("ft-no-sse")})
	assertS3Error(t, err, http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError")

	_, err = client.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
		Bucket: aws.String("ft-no-sse"), ServerSideEncryptionConfiguration: sseBucketConfig(types.ServerSideEncryptionAes256),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("ft-no-sse"), Key: aws.String("a.txt"), Body: strings.NewReader("hello"),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("ft-no-sse"), Key: aws.String("b.txt"), Body: strings.NewReader("hello"),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &custKey.b64, SSECustomerKeyMD5: &custKey.md5,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	_, err = client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String("ft-no-sse"), Key: aws.String("c.txt"), ServerSideEncryption: types.ServerSideEncryptionAes256,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")
}

func TestEncryptionProductionTransportAndSecretKeyGuardsVsDev(t *testing.T) {
	t.Parallel()
	custKey := newTestSSECKey(t)

	t.Run("production_without_secret_key_fails_closed", func(t *testing.T) {
		env := startTestServer(t)
		client := env.s3Client(env.adminKey)
		ctx := t.Context()
		env.createBucketCP(env.adminToken, "prod-unkeyed", storage.StorageCAS)

		_, err := client.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
			Bucket: aws.String("prod-unkeyed"), ServerSideEncryptionConfiguration: sseBucketConfig(types.ServerSideEncryptionAes256),
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
		_, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("prod-unkeyed"), Key: aws.String("no-key.bin"), Body: strings.NewReader("secret"),
			ServerSideEncryption: types.ServerSideEncryptionAes256,
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
		_, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("prod-unkeyed"), Key: aws.String("http-ssec.bin"), Body: strings.NewReader("secret"),
			SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: &custKey.b64, SSECustomerKeyMD5: &custKey.md5,
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
	})

	t.Run("production_trusted_proxy_x_forwarded_proto_matrix", func(t *testing.T) {
		verifySSECTLSProxyGuardMatrix(t, custKey)
	})

	t.Run("dev_mode_allows_http_ssec_and_ephemeral_sse_s3", func(t *testing.T) {
		env := startTestServer(t, withDevMode())
		h := env.s3(env.s3Client(env.adminKey))
		env.createBucketCP(env.adminToken, "dev-enc", storage.StorageCAS)
		h.mustPut("dev-enc", "dev-s3.bin", []byte("dev-sse-s3"), func(in *s3.PutObjectInput) {
			in.ServerSideEncryption = types.ServerSideEncryptionAes256
		})
		h.mustPut("dev-enc", "dev-ssec.bin", []byte("dev-sse-c"), func(in *s3.PutObjectInput) {
			in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &custKey.b64, &custKey.md5
		})
	})
}

func verifySSECTLSProxyGuardMatrix(t *testing.T, custKey testSSECKey) {
	t.Helper()
	ssecPut := func(env *testEnv, bkt, key string, extra map[string]string) (rawHTTPResp, []byte) {
		hdrs := map[string]string{
			"x-amz-server-side-encryption-customer-algorithm": "AES256",
			"x-amz-server-side-encryption-customer-key":       custKey.b64,
			"x-amz-server-side-encryption-customer-key-MD5":   custKey.md5,
		}
		for k, v := range extra {
			hdrs[k] = v
		}
		return env.doSignedRawS3(env.adminKey, http.MethodPut, "/"+bkt+"/"+key, []byte("proxied-ssec-payload"), hdrs)
	}

	envTrusted := startTestServer(t, withPersistentSecretKey())
	envTrusted.createBucketCP(envTrusted.adminToken, "proxy-ok", storage.StorageCAS)
	resp, body := ssecPut(envTrusted, "proxy-ok", "via-proxy.bin", map[string]string{"X-Forwarded-Proto": "https"})
	assertRawS3Error(t, resp, body, http.StatusOK, "")

	envUntrusted := startTestServer(t, withPersistentSecretKey(), withConfig(func(c *server.Config) {
		c.HTTP.TrustedProxies = []string{"10.99.0.0/16"}
	}))
	envUntrusted.createBucketCP(envUntrusted.adminToken, "proxy-deny", storage.StorageCAS)
	resp, body = ssecPut(envUntrusted, "proxy-deny", "spoofed.bin", map[string]string{"X-Forwarded-Proto": "https"})
	assertRawS3Error(t, resp, body, http.StatusBadRequest, "InvalidRequest")

	envPublicHTTPS := startTestServer(t, withPersistentSecretKey(), withConfig(func(c *server.Config) {
		c.HTTP.PublicURL = "https://s3.example.test"
	}))
	envPublicHTTPS.createBucketCP(envPublicHTTPS.adminToken, "pub-https", storage.StorageCAS)
	resp, body = ssecPut(envPublicHTTPS, "pub-https", "via-http.bin", nil)
	assertRawS3Error(t, resp, body, http.StatusBadRequest, "InvalidRequest")
	resp, body = ssecPut(envPublicHTTPS, "pub-https", "via-proxy.bin", map[string]string{"X-Forwarded-Proto": "https"})
	assertRawS3Error(t, resp, body, http.StatusOK, "")

	envPublicUntrusted := startTestServer(t, withPersistentSecretKey(), withConfig(func(c *server.Config) {
		c.HTTP.PublicURL = "https://s3.example.test"
		c.HTTP.TrustedProxies = []string{"10.99.0.0/16"}
	}))
	envPublicUntrusted.createBucketCP(envPublicUntrusted.adminToken, "pub-untrusted", storage.StorageCAS)
	resp, body = ssecPut(envPublicUntrusted, "pub-untrusted", "spoofed-pub.bin", map[string]string{"X-Forwarded-Proto": "https"})
	assertRawS3Error(t, resp, body, http.StatusBadRequest, "InvalidRequest")
}

func TestEncryptionCASScrubberDetectsBitRotOnSSES3AndSSEC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	h := env.s3(env.s3Client(env.adminKey))
	env.createBucketCP(env.adminToken, "scrub-enc", storage.StorageCAS)
	custKey := newTestSSECKey(t)

	h.mustPut("scrub-enc", "sse-s3.bin", deterministicBytes(70*1024, 0x1a), func(in *s3.PutObjectInput) {
		in.ServerSideEncryption = types.ServerSideEncryptionAes256
	})
	h.mustPut("scrub-enc", "sse-c.bin", deterministicBytes(70*1024, 0x2b), func(in *s3.PutObjectInput) {
		in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5 = aws.String("AES256"), &custKey.b64, &custKey.md5
	})

	appCtx := env.srv.App.Context(t.Context())
	svc := services.From(appCtx)

	candidates := listTwoScrubCandidates(t, appCtx, svc)
	for _, cand := range candidates {
		res, err := svc.CAS.VerifyBlobForScrub(appCtx, cand, nil)
		if err != nil || res.Outcome != cas.ScrubOutcomeValid {
			t.Fatalf("initial scrub %s = (%+v, %v)", cand.SHA256, res, err)
		}
		flipBlobByte(t, filepath.Join(env.srv.Dirs.CASBlobsDir(), filepath.FromSlash(cand.StorageKey)), -1)
	}

	for _, cand := range listTwoScrubCandidates(t, appCtx, svc) {
		res, err := svc.CAS.VerifyBlobForScrub(appCtx, cand, nil)
		if err != nil || res.Outcome != cas.ScrubOutcomeCorrupted {
			t.Fatalf("corrupted scrub %s = (%+v, %v), want Corrupted", cand.SHA256, res, err)
		}
	}

	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{Bucket: aws.String("scrub-enc"), Key: aws.String("sse-s3.bin")})
	assertS3Error(t, err, http.StatusInternalServerError, "InternalError")
}

func TestEncryptionKeyRotationEndToEndS3AndControlPlane(t *testing.T) {
	t.Parallel()

	dataDir := filepath.Join(t.TempDir(), "data")
	key1, key2 := randomMasterKey(t), randomMasterKey(t)

	env1 := startTestServer(t, withDataDir(dataDir), withExplicitSecretKeys(key1), withTLS())
	savedAdminToken, savedCred1 := env1.adminToken, env1.adminKey
	env1.createBucketCP(savedAdminToken, "rot-vault", storage.StorageCAS)
	env1.s3(env1.s3Client(savedCred1)).mustPut("rot-vault", "k1.txt", []byte("encrypted-with-key-1"), func(in *s3.PutObjectInput) {
		in.ServerSideEncryption = types.ServerSideEncryptionAes256
	})
	env1.shutdown()

	env2 := startTestServer(t, withDataDir(dataDir), withExplicitSecretKeys(key2, key1), withTLS(), withSkipBootstrap())
	env2.adminToken = savedAdminToken
	h2 := env2.s3(env2.s3Client(savedCred1))
	if got := string(h2.mustGetBytes("rot-vault", "k1.txt")); got != "encrypted-with-key-1" {
		t.Fatalf("k1 payload = %q", got)
	}
	h2.mustPut("rot-vault", "k2.txt", []byte("encrypted-with-key-2"), func(in *s3.PutObjectInput) {
		in.ServerSideEncryption = types.ServerSideEncryptionAes256
	})
	var rotOut struct {
		RewrappedBlobs       int64 `json:"rewrapped_blobs"`
		RewrappedCredentials int64 `json:"rewrapped_credentials"`
		SkippedCurrent       int64 `json:"skipped_current"`
	}
	env2.doControlJSON(http.MethodPost, "/snowy/api/v1/encryption/rotate", savedAdminToken, nil, http.StatusOK, &rotOut)
	if rotOut.RewrappedBlobs != 1 || rotOut.RewrappedCredentials != 1 || rotOut.SkippedCurrent != 1 {
		t.Fatalf("rotate result = %+v, want {1, 1, 1}", rotOut)
	}
	env2.shutdown()

	env3 := startTestServer(t, withDataDir(dataDir), withExplicitSecretKeys(key2), withTLS(), withSkipBootstrap())
	h3 := env3.s3(env3.s3Client(savedCred1))
	for _, tc := range []struct{ key, want string }{
		{"k1.txt", "encrypted-with-key-1"},
		{"k2.txt", "encrypted-with-key-2"},
	} {
		if got := string(h3.mustGetBytes("rot-vault", tc.key)); got != tc.want {
			t.Fatalf("GetObject(%s) = %q, want %q", tc.key, got, tc.want)
		}
	}
}

func TestS3EncryptionTamperedCiphertextReturns500AndAbortsMidStream(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withExplicitSecretKeys(randomMasterKey(t)), withTLS())
	h := env.s3(env.s3Client(env.adminKey))
	env.createBucketCP(env.adminToken, "tamper-enc", storage.StorageCAS)

	smallData := deterministicBytes(4096, 0xA1)
	bigData := deterministicBytes(3*sse.DefaultChunkSize, 0xB2)
	h.mustPut("tamper-enc", "small.bin", smallData, func(in *s3.PutObjectInput) { in.ServerSideEncryption = types.ServerSideEncryptionAes256 })
	h.mustPut("tamper-enc", "big.bin", bigData, func(in *s3.PutObjectInput) { in.ServerSideEncryption = types.ServerSideEncryptionAes256 })

	appCtx := env.srv.App.Context(t.Context())
	svc := services.From(appCtx)
	for _, cand := range listTwoScrubCandidates(t, appCtx, svc) {
		offset := 2*(sse.DefaultChunkSize+sse.GCMTagSize) + 10
		if cand.Size == int64(len(smallData)) {
			offset = 0
		}
		flipBlobByte(t, filepath.Join(env.srv.Dirs.CASBlobsDir(), filepath.FromSlash(cand.StorageKey)), offset)
	}

	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{Bucket: aws.String("tamper-enc"), Key: aws.String("small.bin")})
	assertS3Error(t, err, http.StatusInternalServerError, "InternalError")

	if bigOut, gErr := h.client.GetObject(h.ctx, &s3.GetObjectInput{Bucket: aws.String("tamper-enc"), Key: aws.String("big.bin")}); gErr == nil {
		body, readErr := io.ReadAll(bigOut.Body)
		_ = bigOut.Body.Close()
		if readErr == nil {
			t.Fatalf("expected aborted stream error on tampered chunk 2, got clean EOF with %d/%d bytes", len(body), len(bigData))
		}
	}

	// Mid-stream aborted GetObject MUST be counted as server_error / 5xx, NOT ok / 2xx.
	prom := env.scrapeMetrics(env.adminToken)
	if !strings.Contains(prom, `snowy_s3_operations_total{operation="GetObject",status="server_error"} 2`) ||
		strings.Contains(prom, `snowy_s3_operations_total{operation="GetObject",status="ok"}`) ||
		!strings.Contains(prom, `snowy_http_requests_total{method="GET",plane="s3",status_class="5xx"} 2`) {
		t.Fatalf("unexpected metrics after tampered reads:\n%s", prom)
	}
}

func listTwoScrubCandidates(t *testing.T, appCtx context.Context, svc *services.Services) []cas.ScrubBlobCandidate {
	t.Helper()
	candidates, err := svc.CAS.ListBlobsForScrub(appCtx, svc.CAS.BootWatermark().Add(1e15), nil, 0, false, 100)
	if err != nil || len(candidates) != 2 {
		t.Fatalf("ListBlobsForScrub = %d, err=%v", len(candidates), err)
	}
	return candidates
}

func flipBlobByte(t *testing.T, blobPath string, offset int) {
	t.Helper()
	if err := os.Chmod(blobPath, 0o600); err != nil {
		t.Fatalf("chmod blob: %v", err)
	}
	raw, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("read blob: %v", err)
	}
	if offset < 0 {
		offset = len(raw) / 2
	}
	raw[offset] ^= 0xff
	if err := os.WriteFile(blobPath, raw, 0o444); err != nil {
		t.Fatalf("write tampered blob: %v", err)
	}
}
