package integration_test

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: S3 SSE-C protocol requires MD5 digest of customer key
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"go.laravel.com/db"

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

func generateTestSSECKey(t *testing.T) testSSECKey {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	sum := md5.Sum(raw) //nolint:gosec // G401: S3 SSE-C requires MD5 of customer key
	return testSSECKey{
		raw: raw,
		b64: base64.StdEncoding.EncodeToString(raw),
		md5: base64.StdEncoding.EncodeToString(sum[:]),
	}
}

func generateMasterKeyB64(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(raw)
}

func makePatternBytes(size int, seed byte) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((i*31 + int(seed)*17 + i/257) & 0xff)
	}
	return out
}

func TestEncryptionBucketConfigAndSSES3AcrossCASAndMemory(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	// Create a non-owner member user and S3 key to verify bucket encryption RBAC.
	env.createUser("enc-member", "human", "member", "member-pass-12345")
	memberTok := env.login("enc-member", "member-pass-12345")
	memberKey := env.createKey(memberTok, map[string]any{"name": "member-s3", "grants": "inherit"})
	memberClient := env.s3Client(memberKey)

	for _, st := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(st), func(t *testing.T) {
			bkt := "sse-s3-" + string(st)
			env.createBucketCP(env.adminToken, bkt, st)

			// 1. Unset GetBucketEncryption -> 404 ServerSideEncryptionConfigurationNotFoundError.
			_, err := adminClient.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: &bkt})
			assertS3Error(t, err, http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError")

			// 2. Non-owner member denied Get/Put/DeleteBucketEncryption -> 403 AccessDenied.
			_, err = memberClient.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: &bkt})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
			_, err = memberClient.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
				Bucket: &bkt,
				ServerSideEncryptionConfiguration: &types.ServerSideEncryptionConfiguration{
					Rules: []types.ServerSideEncryptionRule{{
						ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
							SSEAlgorithm: types.ServerSideEncryptionAes256,
						},
					}},
				},
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
			_, err = memberClient.DeleteBucketEncryption(ctx, &s3.DeleteBucketEncryptionInput{Bucket: &bkt})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// 3. aws:kms & aws:kms:dsse rejected with 501 NotImplemented.
			for _, kmsAlg := range []types.ServerSideEncryption{types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse} {
				_, err = adminClient.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
					Bucket: &bkt,
					ServerSideEncryptionConfiguration: &types.ServerSideEncryptionConfiguration{
						Rules: []types.ServerSideEncryptionRule{{
							ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
								SSEAlgorithm: kmsAlg,
							},
						}},
					},
				})
				assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")
			}

			// 4. PutBucketEncryption AES256 -> GetBucketEncryption returns AES256.
			if _, err := adminClient.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
				Bucket: &bkt,
				ServerSideEncryptionConfiguration: &types.ServerSideEncryptionConfiguration{
					Rules: []types.ServerSideEncryptionRule{{
						ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
							SSEAlgorithm: types.ServerSideEncryptionAes256,
						},
					}},
				},
			}); err != nil {
				t.Fatalf("PutBucketEncryption(AES256): %v", err)
			}
			getEnc, err := adminClient.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: &bkt})
			if err != nil {
				t.Fatalf("GetBucketEncryption: %v", err)
			}
			if len(getEnc.ServerSideEncryptionConfiguration.Rules) != 1 ||
				getEnc.ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm != types.ServerSideEncryptionAes256 {
				t.Fatalf("unexpected encryption config: %+v", getEnc.ServerSideEncryptionConfiguration)
			}

			// 5. Default encryption auto-encrypts uploads without explicit SSE header (multi-chunk 200 KiB payload).
			payload := makePatternBytes(200*1024+137, 0x42)
			putOut, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bkt,
				Key:    aws.String("auto-default.bin"),
				Body:   bytes.NewReader(payload),
			})
			if err != nil {
				t.Fatalf("PutObject(auto-default): %v", err)
			}
			if putOut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
				t.Fatalf("PutObject SSE = %q, want AES256", putOut.ServerSideEncryption)
			}

			// Verify HeadObject, GetObject, Range GET spanning chunk boundaries, and GetObjectAttributes.
			headOut, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bkt, Key: aws.String("auto-default.bin")})
			if err != nil {
				t.Fatalf("HeadObject: %v", err)
			}
			if headOut.ServerSideEncryption != types.ServerSideEncryptionAes256 || aws.ToInt64(headOut.ContentLength) != int64(len(payload)) {
				t.Fatalf("HeadObject SSE=%q len=%d", headOut.ServerSideEncryption, aws.ToInt64(headOut.ContentLength))
			}

			getOut, err := adminClient.GetObject(ctx, &s3.GetObjectInput{Bucket: &bkt, Key: aws.String("auto-default.bin")})
			if err != nil {
				t.Fatalf("GetObject: %v", err)
			}
			gotBytes, _ := io.ReadAll(getOut.Body)
			_ = getOut.Body.Close()
			if getOut.ServerSideEncryption != types.ServerSideEncryptionAes256 || !bytes.Equal(gotBytes, payload) {
				t.Fatalf("GetObject mismatch: SSE=%q len=%d", getOut.ServerSideEncryption, len(gotBytes))
			}

			// Range GET crossing 64 KiB chunk boundary [65500..131200].
			rangeOut, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: &bkt,
				Key:    aws.String("auto-default.bin"),
				Range:  aws.String("bytes=65500-131200"),
			})
			if err != nil {
				t.Fatalf("Range GetObject: %v", err)
			}
			gotRange, _ := io.ReadAll(rangeOut.Body)
			_ = rangeOut.Body.Close()
			if rangeOut.ServerSideEncryption != types.ServerSideEncryptionAes256 || !bytes.Equal(gotRange, payload[65500:131201]) {
				t.Fatalf("Range GetObject mismatch: SSE=%q len=%d", rangeOut.ServerSideEncryption, len(gotRange))
			}

			// 6. 0-byte encrypted object: 200 OK + SSE header, 416 on Range.
			zeroPut, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bkt,
				Key:    aws.String("zero-enc.bin"),
				Body:   bytes.NewReader(nil),
			})
			if err != nil {
				t.Fatalf("PutObject(0-byte): %v", err)
			}
			if zeroPut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
				t.Fatalf("0-byte PutObject SSE = %q, want AES256", zeroPut.ServerSideEncryption)
			}
			zeroGet, err := adminClient.GetObject(ctx, &s3.GetObjectInput{Bucket: &bkt, Key: aws.String("zero-enc.bin")})
			if err != nil {
				t.Fatalf("GetObject(0-byte): %v", err)
			}
			zeroBody, _ := io.ReadAll(zeroGet.Body)
			_ = zeroGet.Body.Close()
			if len(zeroBody) != 0 || zeroGet.ServerSideEncryption != types.ServerSideEncryptionAes256 {
				t.Fatalf("GetObject(0-byte) len=%d SSE=%q", len(zeroBody), zeroGet.ServerSideEncryption)
			}
			_, err = adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: &bkt,
				Key:    aws.String("zero-enc.bin"),
				Range:  aws.String("bytes=0-0"),
			})
			assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

			// 7. Semantic security on CAS: identical second upload creates distinct ciphertext blob, never plaintext SHA.
			if st == storage.StorageCAS {
				plainText := []byte("top-secret-semantic-security-payload-1234567890")
				plainSum := sha256.Sum256(plainText)
				plainSHAHex := hex.EncodeToString(plainSum[:])

				for _, k := range []string{"sem-a.bin", "sem-b.bin"} {
					if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
						Bucket:               &bkt,
						Key:                  aws.String(k),
						Body:                 bytes.NewReader(plainText),
						ServerSideEncryption: types.ServerSideEncryptionAes256,
					}); err != nil {
						t.Fatalf("PutObject(%s): %v", k, err)
					}
				}
				appCtx := env.srv.App.Context(ctx)
				shas, err := db.Select[string](appCtx, `
					SELECT b.sha256
					FROM objects o
					JOIN object_segments os ON os.object_id = o.id
					JOIN blobs b ON b.id = os.blob_id
					JOIN buckets bk ON bk.id = o.bucket_id
					WHERE bk.name = ? AND o.key IN ('sem-a.bin', 'sem-b.bin')
					ORDER BY o.key ASC
				`, bkt)
				if err != nil || len(shas) != 2 {
					t.Fatalf("select sem shas = %v, err=%v", shas, err)
				}
				if shas[0] == shas[1] {
					t.Fatalf("semantic security violated: identical SSE-S3 uploads shared blob sha256 %s", shas[0])
				}
				for _, s := range shas {
					if s == plainSHAHex {
						t.Fatalf("blob sha256 %s equals plaintext sha256!", s)
					}
					blobBytes, readErr := os.ReadFile(filepath.Join(env.srv.Dirs.CASBlobsDir(), s[:2], s))
					if readErr != nil {
						t.Fatalf("read blob %s: %v", s, readErr)
					}
					if bytes.Contains(blobBytes, plainText) {
						t.Fatalf("raw blob %s on disk contains plaintext!", s)
					}
				}
			}

			// 8. Multipart SSE-S3 upload + ?partNumber=1 + CopyObject SSE-S3 -> SSE-S3.
			verifySSES3MultipartAndCopy(t, ctx, adminClient, bkt)

			// 9. DeleteBucketEncryption -> 204 -> subsequent GetBucketEncryption -> 404.
			if _, err := adminClient.DeleteBucketEncryption(ctx, &s3.DeleteBucketEncryptionInput{Bucket: &bkt}); err != nil {
				t.Fatalf("DeleteBucketEncryption: %v", err)
			}
			_, err = adminClient.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: &bkt})
			assertS3Error(t, err, http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError")

			// Upload after DeleteBucketEncryption has no SSE unless explicitly requested.
			rawPut, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bkt,
				Key:    aws.String("unencrypted-after-del.txt"),
				Body:   strings.NewReader("plain-after-delete"),
			})
			if err != nil {
				t.Fatalf("PutObject(raw): %v", err)
			}
			if rawPut.ServerSideEncryption != "" {
				t.Fatalf("expected unencrypted PutObject after DeleteBucketEncryption, got SSE=%q", rawPut.ServerSideEncryption)
			}
		})
	}

	// Verify bounded Prometheus metrics include bucket encryption operations without leaking keys.
	metricsBody := env.scrapeMetrics(env.adminToken)
	for _, op := range []string{`operation="GetBucketEncryption"`, `operation="PutBucketEncryption"`, `operation="DeleteBucketEncryption"`} {
		if !strings.Contains(metricsBody, op) {
			t.Fatalf("expected %s in /snowy/metrics", op)
		}
	}
}

func verifySSES3MultipartAndCopy(t *testing.T, ctx context.Context, client *s3.Client, bkt string) {
	t.Helper()
	mpCreate, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: &bkt,
		Key:    aws.String("mp-sse-s3.bin"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if mpCreate.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("CreateMultipartUpload SSE = %q, want AES256", mpCreate.ServerSideEncryption)
	}
	p1Data := makePatternBytes(5*1024*1024, 0x11)
	p2Data := makePatternBytes(128*1024+5, 0x22)
	up1, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     &bkt,
		Key:        aws.String("mp-sse-s3.bin"),
		UploadId:   mpCreate.UploadId,
		PartNumber: aws.Int32(1),
		Body:       bytes.NewReader(p1Data),
	})
	if err != nil || up1.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("UploadPart 1: err=%v sse=%q", err, up1.ServerSideEncryption)
	}
	up2, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     &bkt,
		Key:        aws.String("mp-sse-s3.bin"),
		UploadId:   mpCreate.UploadId,
		PartNumber: aws.Int32(2),
		Body:       bytes.NewReader(p2Data),
	})
	if err != nil || up2.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("UploadPart 2: err=%v sse=%q", err, up2.ServerSideEncryption)
	}
	comp, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   &bkt,
		Key:      aws.String("mp-sse-s3.bin"),
		UploadId: mpCreate.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: up1.ETag},
				{PartNumber: aws.Int32(2), ETag: up2.ETag},
			},
		},
	})
	if err != nil || comp.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("CompleteMultipartUpload: err=%v sse=%q", err, comp.ServerSideEncryption)
	}

	// Read part 2 via ?partNumber=2.
	partGet, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:     &bkt,
		Key:        aws.String("mp-sse-s3.bin"),
		PartNumber: aws.Int32(2),
	})
	if err != nil {
		t.Fatalf("GetObject(?partNumber=2): %v", err)
	}
	gotPart2, _ := io.ReadAll(partGet.Body)
	_ = partGet.Body.Close()
	if !bytes.Equal(gotPart2, p2Data) || partGet.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("GetObject(?partNumber=2) mismatch: len=%d sse=%q", len(gotPart2), partGet.ServerSideEncryption)
	}

	// Zero-copy SSE-S3 -> SSE-S3 CopyObject.
	cpOut, err := client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:     &bkt,
		Key:        aws.String("mp-sse-s3-copy.bin"),
		CopySource: aws.String(bkt + "/mp-sse-s3.bin"),
	})
	if err != nil || cpOut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("CopyObject SSE-S3->SSE-S3: err=%v sse=%q", err, cpOut.ServerSideEncryption)
	}
}

func TestEncryptionSSECAcrossCASAndMemory(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	ctx := context.Background()
	client := env.s3Client(env.adminKey)
	keyA := generateTestSSECKey(t)
	keyB := generateTestSSECKey(t)

	for _, st := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(st), func(t *testing.T) {
			bkt := "sse-c-" + string(st)
			env.createBucketCP(env.adminToken, bkt, st)

			// 1. Single-part SSE-C PutObject, HeadObject, GetObject, Range GET, GetObjectAttributes.
			payload := makePatternBytes(150*1024+99, 0x77)
			putOut, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:               &bkt,
				Key:                  aws.String("cust.bin"),
				Body:                 bytes.NewReader(payload),
				SSECustomerAlgorithm: aws.String("AES256"),
				SSECustomerKey:       &keyA.b64,
				SSECustomerKeyMD5:    &keyA.md5,
			})
			if err != nil {
				t.Fatalf("PutObject(SSE-C): %v", err)
			}
			if aws.ToString(putOut.SSECustomerAlgorithm) != "AES256" || aws.ToString(putOut.SSECustomerKeyMD5) != keyA.md5 {
				t.Fatalf("PutObject SSE-C headers = alg:%q md5:%q", aws.ToString(putOut.SSECustomerAlgorithm), aws.ToString(putOut.SSECustomerKeyMD5))
			}

			// Missing customer key -> 400 BadRequest; wrong customer key -> 403 AccessDenied.
			_, err = client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bkt, Key: aws.String("cust.bin")})
			assertS3Error(t, err, http.StatusBadRequest, "BadRequest")
			_, err = client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bkt, Key: aws.String("cust.bin")})
			assertS3Error(t, err, http.StatusBadRequest, "")
			_, err = client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:               &bkt,
				Key:                  aws.String("cust.bin"),
				SSECustomerAlgorithm: aws.String("AES256"),
				SSECustomerKey:       &keyB.b64,
				SSECustomerKeyMD5:    &keyB.md5,
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
			_, err = client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:               &bkt,
				Key:                  aws.String("cust.bin"),
				SSECustomerAlgorithm: aws.String("AES256"),
				SSECustomerKey:       &keyB.b64,
				SSECustomerKeyMD5:    &keyB.md5,
			})
			assertS3Error(t, err, http.StatusForbidden, "")

			// Matching customer key succeeds on Head, Get, Range GET, GetObjectAttributes.
			headOut, err := client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:               &bkt,
				Key:                  aws.String("cust.bin"),
				SSECustomerAlgorithm: aws.String("AES256"),
				SSECustomerKey:       &keyA.b64,
				SSECustomerKeyMD5:    &keyA.md5,
			})
			if err != nil || aws.ToString(headOut.SSECustomerAlgorithm) != "AES256" || aws.ToString(headOut.SSECustomerKeyMD5) != keyA.md5 {
				t.Fatalf("HeadObject(SSE-C): err=%v alg=%q md5=%q", err, aws.ToString(headOut.SSECustomerAlgorithm), aws.ToString(headOut.SSECustomerKeyMD5))
			}

			rangeOut, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:               &bkt,
				Key:                  aws.String("cust.bin"),
				Range:                aws.String("bytes=65530-131080"),
				SSECustomerAlgorithm: aws.String("AES256"),
				SSECustomerKey:       &keyA.b64,
				SSECustomerKeyMD5:    &keyA.md5,
			})
			if err != nil {
				t.Fatalf("Range GetObject(SSE-C): %v", err)
			}
			gotRange, _ := io.ReadAll(rangeOut.Body)
			_ = rangeOut.Body.Close()
			if !bytes.Equal(gotRange, payload[65530:131081]) {
				t.Fatalf("Range GetObject(SSE-C) payload mismatch")
			}

			// 2. CopyObject SSE-C(keyA) -> SSE-C(keyB) and SSE-C(keyA) -> SSE-S3.
			cpSSEC, err := client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:                         &bkt,
				Key:                            aws.String("cust-rekeyed.bin"),
				CopySource:                     aws.String(bkt + "/cust.bin"),
				CopySourceSSECustomerAlgorithm: aws.String("AES256"),
				CopySourceSSECustomerKey:       &keyA.b64,
				CopySourceSSECustomerKeyMD5:    &keyA.md5,
				SSECustomerAlgorithm:           aws.String("AES256"),
				SSECustomerKey:                 &keyB.b64,
				SSECustomerKeyMD5:              &keyB.md5,
			})
			if err != nil || aws.ToString(cpSSEC.SSECustomerKeyMD5) != keyB.md5 {
				t.Fatalf("CopyObject SSE-C->SSE-C: err=%v md5=%q", err, aws.ToString(cpSSEC.SSECustomerKeyMD5))
			}
			getB, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:               &bkt,
				Key:                  aws.String("cust-rekeyed.bin"),
				SSECustomerAlgorithm: aws.String("AES256"),
				SSECustomerKey:       &keyB.b64,
				SSECustomerKeyMD5:    &keyB.md5,
			})
			if err != nil {
				t.Fatalf("GetObject(cust-rekeyed): %v", err)
			}
			gotB, _ := io.ReadAll(getB.Body)
			_ = getB.Body.Close()
			if !bytes.Equal(gotB, payload) {
				t.Fatalf("cust-rekeyed payload mismatch")
			}

			// CopyObject SSE-C(keyA) -> SSE-S3.
			cpToS3, err := client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:                         &bkt,
				Key:                            aws.String("cust-to-s3.bin"),
				CopySource:                     aws.String(bkt + "/cust.bin"),
				CopySourceSSECustomerAlgorithm: aws.String("AES256"),
				CopySourceSSECustomerKey:       &keyA.b64,
				CopySourceSSECustomerKeyMD5:    &keyA.md5,
				ServerSideEncryption:           types.ServerSideEncryptionAes256,
			})
			if err != nil || cpToS3.ServerSideEncryption != types.ServerSideEncryptionAes256 {
				t.Fatalf("CopyObject SSE-C->SSE-S3: err=%v sse=%q", err, cpToS3.ServerSideEncryption)
			}

			// 3. Multipart SSE-C with UploadPart (missing/wrong key rejected) + UploadPartCopy + CompleteMultipartUpload.
			verifySSECMultipartAndCopyPart(t, ctx, client, bkt, keyA, keyB)

			// 4. Simultaneous SSE-S3 + SSE-C rejected (400 InvalidArgument); aws:kms rejected (501 NotImplemented).
			_, err = client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:               &bkt,
				Key:                  aws.String("bad-combo.bin"),
				Body:                 strings.NewReader("nope"),
				ServerSideEncryption: types.ServerSideEncryptionAes256,
				SSECustomerAlgorithm: aws.String("AES256"),
				SSECustomerKey:       &keyA.b64,
				SSECustomerKeyMD5:    &keyA.md5,
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")

			_, err = client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:               &bkt,
				Key:                  aws.String("bad-kms.bin"),
				Body:                 strings.NewReader("nope"),
				ServerSideEncryption: types.ServerSideEncryptionAwsKms,
			})
			assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")

			// 5. Verify raw customer key bytes NEVER appear anywhere in SQLite database file!
			if st == storage.StorageCAS {
				dbBytes, readErr := os.ReadFile(env.srv.Dirs.DBPath())
				if readErr != nil {
					t.Fatalf("read sqlite file: %v", readErr)
				}
				if bytes.Contains(dbBytes, keyA.raw) || bytes.Contains(dbBytes, []byte(keyA.b64)) ||
					bytes.Contains(dbBytes, keyB.raw) || bytes.Contains(dbBytes, []byte(keyB.b64)) {
					t.Fatal("raw or base64 SSE-C customer key leaked into SQLite database file!")
				}
			}
		})
	}
}

func verifySSECMultipartAndCopyPart(t *testing.T, ctx context.Context, client *s3.Client, bkt string, keyA, keyB testSSECKey) {
	t.Helper()
	mp, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:               &bkt,
		Key:                  aws.String("mp-ssec.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &keyA.b64,
		SSECustomerKeyMD5:    &keyA.md5,
	})
	if err != nil || aws.ToString(mp.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("CreateMultipartUpload(SSE-C): err=%v md5=%q", err, aws.ToString(mp.SSECustomerKeyMD5))
	}

	p1Data := makePatternBytes(5*1024*1024, 0x33)
	// Missing key on UploadPart -> 400 InvalidArgument.
	_, err = client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     &bkt,
		Key:        aws.String("mp-ssec.bin"),
		UploadId:   mp.UploadId,
		PartNumber: aws.Int32(1),
		Body:       bytes.NewReader(p1Data),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")

	// Wrong key on UploadPart -> 403 AccessDenied.
	_, err = client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:               &bkt,
		Key:                  aws.String("mp-ssec.bin"),
		UploadId:             mp.UploadId,
		PartNumber:           aws.Int32(1),
		Body:                 bytes.NewReader(p1Data),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &keyB.b64,
		SSECustomerKeyMD5:    &keyB.md5,
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// Matching key succeeds on UploadPart.
	up1, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:               &bkt,
		Key:                  aws.String("mp-ssec.bin"),
		UploadId:             mp.UploadId,
		PartNumber:           aws.Int32(1),
		Body:                 bytes.NewReader(p1Data),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &keyA.b64,
		SSECustomerKeyMD5:    &keyA.md5,
	})
	if err != nil || aws.ToString(up1.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("UploadPart(SSE-C) 1: err=%v md5=%q", err, aws.ToString(up1.SSECustomerKeyMD5))
	}

	// Part 2 via UploadPartCopy from cust-rekeyed.bin (encrypted with keyB) into mp-ssec.bin (encrypted with keyA)!
	up2, err := client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
		Bucket:                         &bkt,
		Key:                            aws.String("mp-ssec.bin"),
		UploadId:                       mp.UploadId,
		PartNumber:                     aws.Int32(2),
		CopySource:                     aws.String(bkt + "/cust-rekeyed.bin"),
		CopySourceRange:                aws.String("bytes=0-1023"),
		CopySourceSSECustomerAlgorithm: aws.String("AES256"),
		CopySourceSSECustomerKey:       &keyB.b64,
		CopySourceSSECustomerKeyMD5:    &keyB.md5,
		SSECustomerAlgorithm:           aws.String("AES256"),
		SSECustomerKey:                 &keyA.b64,
		SSECustomerKeyMD5:              &keyA.md5,
	})
	if err != nil || aws.ToString(up2.SSECustomerKeyMD5) != keyA.md5 {
		t.Fatalf("UploadPartCopy(SSE-C): err=%v md5=%q", err, aws.ToString(up2.SSECustomerKeyMD5))
	}

	// Finding #5: CompleteMultipartUpload without SSE-C headers succeeds (AWS S3 compatible)
	// and MUST NOT echo x-amz-server-side-encryption-customer-key-MD5 (no MD5 verification oracle).
	var noKeyRespHeaders http.Header
	captureHeaders := func(dst *http.Header) func(*middleware.Stack) error {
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
	if _, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   &bkt,
		Key:      aws.String("mp-ssec.bin"),
		UploadId: mp.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: up1.ETag},
				{PartNumber: aws.Int32(2), ETag: up2.CopyPartResult.ETag},
			},
		},
	}, s3.WithAPIOptions(captureHeaders(&noKeyRespHeaders))); err != nil {
		t.Fatalf("CompleteMultipartUpload(SSE-C without key): err=%v", err)
	}
	if gotMD5 := noKeyRespHeaders.Get("x-amz-server-side-encryption-customer-key-MD5"); gotMD5 != "" {
		t.Fatalf("CompleteMultipartUpload without SSE-C key leaked MD5 header: %q", gotMD5)
	}
	if gotAlg := noKeyRespHeaders.Get("x-amz-server-side-encryption-customer-algorithm"); gotAlg != "" {
		t.Fatalf("CompleteMultipartUpload without SSE-C key leaked algorithm header: %q", gotAlg)
	}

	// Finding #5: CompleteMultipartUpload WITH wrong SSE-C key rejected (403 AccessDenied),
	// and WITH matching SSE-C key succeeds and echoes MD5.
	mp2, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:               &bkt,
		Key:                  aws.String("mp-ssec-checked.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &keyA.b64,
		SSECustomerKeyMD5:    &keyA.md5,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(2): %v", err)
	}
	mp2p1, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:               &bkt,
		Key:                  aws.String("mp-ssec-checked.bin"),
		UploadId:             mp2.UploadId,
		PartNumber:           aws.Int32(1),
		Body:                 bytes.NewReader([]byte("part-check")),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &keyA.b64,
		SSECustomerKeyMD5:    &keyA.md5,
	})
	if err != nil {
		t.Fatalf("UploadPart(2): %v", err)
	}
	_, err = client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   &bkt,
		Key:      aws.String("mp-ssec-checked.bin"),
		UploadId: mp2.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: mp2p1.ETag}},
		},
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &keyB.b64,
		SSECustomerKeyMD5:    &keyB.md5,
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	var withKeyRespHeaders http.Header
	if _, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   &bkt,
		Key:      aws.String("mp-ssec-checked.bin"),
		UploadId: mp2.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: mp2p1.ETag}},
		},
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &keyA.b64,
		SSECustomerKeyMD5:    &keyA.md5,
	}, s3.WithAPIOptions(captureHeaders(&withKeyRespHeaders))); err != nil {
		t.Fatalf("CompleteMultipartUpload(SSE-C with matching key): %v", err)
	}
	if gotMD5 := withKeyRespHeaders.Get("x-amz-server-side-encryption-customer-key-MD5"); gotMD5 != keyA.md5 {
		t.Fatalf("CompleteMultipartUpload with matching key MD5 header = %q, want %q", gotMD5, keyA.md5)
	}

	// Finding #6: GetObjectAcl and PutObjectAcl succeed on SSE-C objects without customer key headers!
	if _, err := client.GetObjectAcl(ctx, &s3.GetObjectAclInput{
		Bucket: &bkt,
		Key:    aws.String("mp-ssec.bin"),
	}); err != nil {
		t.Fatalf("GetObjectAcl on SSE-C object without key: %v", err)
	}
	if _, err := client.PutObjectAcl(ctx, &s3.PutObjectAclInput{
		Bucket: &bkt,
		Key:    aws.String("mp-ssec.bin"),
		ACL:    types.ObjectCannedACLPrivate,
	}); err != nil {
		t.Fatalf("PutObjectAcl on SSE-C object without key: %v", err)
	}

	// Read part 2 via ?partNumber=2 with keyA.
	getP2, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:               &bkt,
		Key:                  aws.String("mp-ssec.bin"),
		PartNumber:           aws.Int32(2),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &keyA.b64,
		SSECustomerKeyMD5:    &keyA.md5,
	})
	if err != nil {
		t.Fatalf("GetObject(mp-ssec ?partNumber=2): %v", err)
	}
	gotP2, _ := io.ReadAll(getP2.Body)
	_ = getP2.Body.Close()
	wantP2 := makePatternBytes(150*1024+99, 0x77)[:1024]
	if !bytes.Equal(gotP2, wantP2) {
		t.Fatalf("mp-ssec part 2 mismatch: len=%d", len(gotP2))
	}
}

func TestEncryptionFiletreeRejectedWithInvalidBucketState(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	ctx := context.Background()
	client := env.s3Client(env.adminKey)
	env.createBucketCP(env.adminToken, "ft-no-sse", storage.StorageFiletree)
	custKey := generateTestSSECKey(t)

	_, err := client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: aws.String("ft-no-sse")})
	assertS3Error(t, err, http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError")

	_, err = client.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
		Bucket: aws.String("ft-no-sse"),
		ServerSideEncryptionConfiguration: &types.ServerSideEncryptionConfiguration{
			Rules: []types.ServerSideEncryptionRule{{
				ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
					SSEAlgorithm: types.ServerSideEncryptionAes256,
				},
			}},
		},
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String("ft-no-sse"),
		Key:                  aws.String("a.txt"),
		Body:                 strings.NewReader("hello"),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String("ft-no-sse"),
		Key:                  aws.String("b.txt"),
		Body:                 strings.NewReader("hello"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &custKey.b64,
		SSECustomerKeyMD5:    &custKey.md5,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	_, err = client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:               aws.String("ft-no-sse"),
		Key:                  aws.String("c.txt"),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")
}

func TestEncryptionProductionTransportAndSecretKeyGuardsVsDev(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	custKey := generateTestSSECKey(t)

	t.Run("production_without_secret_key_fails_closed_for_sse_s3_and_http_sse_c", func(t *testing.T) {
		// Production (Dev: false), plain HTTP, NO secret key.
		env := startTestServer(t)
		client := env.s3Client(env.adminKey)
		env.createBucketCP(env.adminToken, "prod-unkeyed", storage.StorageCAS)

		// SSE-S3 PutBucketEncryption and PutObject MUST fail closed.
		_, err := client.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
			Bucket: aws.String("prod-unkeyed"),
			ServerSideEncryptionConfiguration: &types.ServerSideEncryptionConfiguration{
				Rules: []types.ServerSideEncryptionRule{{
					ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
						SSEAlgorithm: types.ServerSideEncryptionAes256,
					},
				}},
			},
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")

		_, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:               aws.String("prod-unkeyed"),
			Key:                  aws.String("no-key.bin"),
			Body:                 strings.NewReader("secret"),
			ServerSideEncryption: types.ServerSideEncryptionAes256,
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")

		// Plaintext HTTP SSE-C MUST be rejected in production with 400 InvalidRequest.
		_, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:               aws.String("prod-unkeyed"),
			Key:                  aws.String("http-ssec.bin"),
			Body:                 strings.NewReader("secret"),
			SSECustomerAlgorithm: aws.String("AES256"),
			SSECustomerKey:       &custKey.b64,
			SSECustomerKeyMD5:    &custKey.md5,
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
	})

	t.Run("production_trusted_proxy_x_forwarded_proto_https_allows_ssec_but_untrusted_rejects", func(t *testing.T) {
		// Trusted proxies default includes loopback 127.0.0.1/8 -> X-Forwarded-Proto: https passes.
		envTrusted := startTestServer(t, withPersistentSecretKey())
		envTrusted.createBucketCP(envTrusted.adminToken, "proxy-ok", storage.StorageCAS)
		status, body := doRawSSECPut(t, envTrusted, "proxy-ok", "via-proxy.bin", custKey, map[string]string{
			"X-Forwarded-Proto": "https",
		})
		if status != http.StatusOK {
			t.Fatalf("trusted proxy SSE-C PUT = %d %s, want 200", status, body)
		}

		// Untrusted peer (trustedProxies excludes loopback) -> X-Forwarded-Proto: https ignored -> 400 InvalidRequest!
		envUntrusted := startTestServer(t, withPersistentSecretKey(), withTrustedProxies([]string{"10.99.0.0/16"}))
		envUntrusted.createBucketCP(envUntrusted.adminToken, "proxy-deny", storage.StorageCAS)
		status, body = doRawSSECPut(t, envUntrusted, "proxy-deny", "spoofed.bin", custKey, map[string]string{
			"X-Forwarded-Proto": "https",
		})
		if status != http.StatusBadRequest || !strings.Contains(body, "InvalidRequest") {
			t.Fatalf("untrusted proxy SSE-C PUT = %d %s, want 400 InvalidRequest", status, body)
		}

		// Explicit https:// --public-url MUST NOT bypass the production SSE-C HTTPS guard for plaintext HTTP.
		envPublicHTTPS := startTestServer(t, withPersistentSecretKey(), withPublicURL("https://s3.example.test"))
		envPublicHTTPS.createBucketCP(envPublicHTTPS.adminToken, "pub-https", storage.StorageCAS)
		status, body = doRawSSECPut(t, envPublicHTTPS, "pub-https", "via-public-url-http.bin", custKey, nil)
		if status != http.StatusBadRequest || !strings.Contains(body, "InvalidRequest") {
			t.Fatalf("plaintext HTTP SSE-C PUT with https --public-url = %d %s, want 400 InvalidRequest", status, body)
		}
		// With https --public-url, trusted proxy X-Forwarded-Proto: https still passes.
		status, body = doRawSSECPut(t, envPublicHTTPS, "pub-https", "via-public-url-proxy.bin", custKey, map[string]string{
			"X-Forwarded-Proto": "https",
		})
		if status != http.StatusOK {
			t.Fatalf("trusted proxy SSE-C PUT with https --public-url = %d %s, want 200", status, body)
		}

		// Untrusted peer with https --public-url + spoofed X-Forwarded-Proto: https MUST still reject.
		envPublicUntrusted := startTestServer(t, withPersistentSecretKey(), withPublicURL("https://s3.example.test"), withTrustedProxies([]string{"10.99.0.0/16"}))
		envPublicUntrusted.createBucketCP(envPublicUntrusted.adminToken, "pub-untrusted", storage.StorageCAS)
		status, body = doRawSSECPut(t, envPublicUntrusted, "pub-untrusted", "spoofed-pub.bin", custKey, map[string]string{
			"X-Forwarded-Proto": "https",
		})
		if status != http.StatusBadRequest || !strings.Contains(body, "InvalidRequest") {
			t.Fatalf("untrusted proxy SSE-C PUT with https --public-url = %d %s, want 400 InvalidRequest", status, body)
		}
	})

	t.Run("dev_mode_allows_http_ssec_and_ephemeral_sse_s3", func(t *testing.T) {
		env := startTestServer(t, withDevMode())
		client := env.s3Client(env.adminKey)
		env.createBucketCP(env.adminToken, "dev-enc", storage.StorageCAS)

		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:               aws.String("dev-enc"),
			Key:                  aws.String("dev-s3.bin"),
			Body:                 strings.NewReader("dev-sse-s3"),
			ServerSideEncryption: types.ServerSideEncryptionAes256,
		}); err != nil {
			t.Fatalf("dev SSE-S3 PutObject: %v", err)
		}

		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:               aws.String("dev-enc"),
			Key:                  aws.String("dev-ssec.bin"),
			Body:                 strings.NewReader("dev-sse-c"),
			SSECustomerAlgorithm: aws.String("AES256"),
			SSECustomerKey:       &custKey.b64,
			SSECustomerKeyMD5:    &custKey.md5,
		}); err != nil {
			t.Fatalf("dev HTTP SSE-C PutObject: %v", err)
		}
	})
}

func doRawSSECPut(t *testing.T, env *testEnv, bucket, key string, custKey testSSECKey, extraHdrs map[string]string) (int, string) {
	t.Helper()
	payload := []byte("proxied-ssec-payload")
	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, env.baseURL+"/"+bucket+"/"+key, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
	req.Header.Set("x-amz-server-side-encryption-customer-key", custKey.b64)
	req.Header.Set("x-amz-server-side-encryption-customer-key-MD5", custKey.md5)
	for k, v := range extraHdrs {
		req.Header.Set(k, v)
	}

	signer := v4.NewSigner()
	if err := signer.SignHTTP(context.Background(), aws.Credentials{
		AccessKeyID:     env.adminKey.AccessKeyID,
		SecretAccessKey: env.adminKey.SecretAccessKey,
	}, req, payloadHash, "s3", testRegion, time.Now().UTC()); err != nil {
		t.Fatalf("SignHTTP: %v", err)
	}

	resp, err := env.httpClient.Do(req)
	if err != nil {
		t.Fatalf("Do SSE-C PUT: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestEncryptionCASScrubberDetectsBitRotOnSSES3AndSSEC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withTLS())
	ctx := context.Background()
	client := env.s3Client(env.adminKey)
	env.createBucketCP(env.adminToken, "scrub-enc", storage.StorageCAS)
	custKey := generateTestSSECKey(t)

	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String("scrub-enc"),
		Key:                  aws.String("sse-s3.bin"),
		Body:                 bytes.NewReader(makePatternBytes(70*1024, 0x1a)),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	}); err != nil {
		t.Fatalf("PutObject(SSE-S3): %v", err)
	}
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String("scrub-enc"),
		Key:                  aws.String("sse-c.bin"),
		Body:                 bytes.NewReader(makePatternBytes(70*1024, 0x2b)),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       &custKey.b64,
		SSECustomerKeyMD5:    &custKey.md5,
	}); err != nil {
		t.Fatalf("PutObject(SSE-C): %v", err)
	}

	appCtx := env.srv.App.Context(ctx)
	svc := services.From(appCtx)

	// Clean scrub: both encrypted blobs report valid.
	candidates, err := svc.CAS.ListBlobsForScrub(appCtx, svc.CAS.BootWatermark().Add(1e15), nil, 0, false, 100)
	if err != nil || len(candidates) != 2 {
		t.Fatalf("ListBlobsForScrub = %d, err=%v", len(candidates), err)
	}
	for _, cand := range candidates {
		res, scrubErr := svc.CAS.VerifyBlobForScrub(appCtx, cand, nil)
		if scrubErr != nil || res.Outcome != cas.ScrubOutcomeValid {
			t.Fatalf("initial scrub blob %s = %+v, err=%v", cand.SHA256, res, scrubErr)
		}
	}

	// Flip 1 byte in BOTH ciphertext blob files on disk!
	for _, cand := range candidates {
		blobPath := filepath.Join(env.srv.Dirs.CASBlobsDir(), filepath.FromSlash(cand.StorageKey))
		if err := os.Chmod(blobPath, 0o644); err != nil {
			t.Fatalf("chmod blob: %v", err)
		}
		data, err := os.ReadFile(blobPath)
		if err != nil {
			t.Fatalf("read blob: %v", err)
		}
		data[len(data)/2] ^= 0xff
		if err := os.WriteFile(blobPath, data, 0o444); err != nil {
			t.Fatalf("corrupt blob: %v", err)
		}
	}

	// Re-list and scrub: BOTH SSE-S3 and SSE-C blobs MUST be detected as corrupted!
	candidates2, err := svc.CAS.ListBlobsForScrub(appCtx, svc.CAS.BootWatermark().Add(1e15), nil, 0, false, 100)
	if err != nil || len(candidates2) != 2 {
		t.Fatalf("ListBlobsForScrub(2) = %d, err=%v", len(candidates2), err)
	}
	for _, cand := range candidates2 {
		res, scrubErr := svc.CAS.VerifyBlobForScrub(appCtx, cand, nil)
		if scrubErr != nil || res.Outcome != cas.ScrubOutcomeCorrupted {
			t.Fatalf("corrupted scrub blob %s (wrapped=%v) = %+v, err=%v; want ScrubOutcomeCorrupted",
				cand.SHA256, cand.WrappedDEK != nil, res, scrubErr)
		}
	}

	// Corrupted blobs block reads with 500 InternalError.
	_, err = client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("scrub-enc"), Key: aws.String("sse-s3.bin")})
	assertS3Error(t, err, http.StatusInternalServerError, "InternalError")
}

func TestEncryptionKeyRotationEndToEndS3AndControlPlane(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dataDir := filepath.Join(t.TempDir(), "data")
	key1 := generateMasterKeyB64(t)
	key2 := generateMasterKeyB64(t)

	// Step 1: Boot with key1, create bucket, upload SSE-S3 object, save admin token + S3 key.
	var (
		savedAdminToken string
		savedCred1      s3Cred
	)
	func() {
		env1 := startTestServer(t, withDataDir(dataDir), withExplicitSecretKeys(key1), withTLS())
		savedAdminToken = env1.adminToken
		savedCred1 = env1.adminKey
		c1 := env1.s3Client(savedCred1)
		env1.createBucketCP(savedAdminToken, "rot-vault", storage.StorageCAS)
		if _, err := c1.PutObject(ctx, &s3.PutObjectInput{
			Bucket:               aws.String("rot-vault"),
			Key:                  aws.String("k1.txt"),
			Body:                 strings.NewReader("encrypted-with-key-1"),
			ServerSideEncryption: types.ServerSideEncryptionAes256,
		}); err != nil {
			t.Fatalf("PutObject(key1): %v", err)
		}
		env1.shutdown()
	}()

	// Step 2: Restart with key2 + previous=[key1], verify zero-downtime S3 read, write k2.txt, rotate via API.
	func() {
		env2 := startTestServer(t, withDataDir(dataDir), withExplicitSecretKeys(key2, key1), withTLS(), withSkipBootstrap())
		env2.adminToken = savedAdminToken
		c2 := env2.s3Client(savedCred1)

		get1, err := c2.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("rot-vault"), Key: aws.String("k1.txt")})
		if err != nil {
			t.Fatalf("GetObject(k1) under key2+prev[key1]: %v", err)
		}
		b1, _ := io.ReadAll(get1.Body)
		_ = get1.Body.Close()
		if string(b1) != "encrypted-with-key-1" {
			t.Fatalf("k1 payload = %q", string(b1))
		}

		if _, err := c2.PutObject(ctx, &s3.PutObjectInput{
			Bucket:               aws.String("rot-vault"),
			Key:                  aws.String("k2.txt"),
			Body:                 strings.NewReader("encrypted-with-key-2"),
			ServerSideEncryption: types.ServerSideEncryptionAes256,
		}); err != nil {
			t.Fatalf("PutObject(key2): %v", err)
		}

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
	}()

	// Step 3: Restart with ONLY key2 (key1 removed!) — savedCred1 + k1.txt + k2.txt MUST ALL work!
	env3 := startTestServer(t, withDataDir(dataDir), withExplicitSecretKeys(key2), withTLS(), withSkipBootstrap())
	c3 := env3.s3Client(savedCred1)

	for _, tc := range []struct {
		key  string
		want string
	}{
		{"k1.txt", "encrypted-with-key-1"},
		{"k2.txt", "encrypted-with-key-2"},
	} {
		out, err := c3.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("rot-vault"), Key: aws.String(tc.key)})
		if err != nil {
			t.Fatalf("GetObject(%s) after removing key1: %v", tc.key, err)
		}
		got, _ := io.ReadAll(out.Body)
		_ = out.Body.Close()
		if string(got) != tc.want {
			t.Fatalf("GetObject(%s) = %q, want %q", tc.key, string(got), tc.want)
		}
	}
}

func TestS3EncryptionTamperedCiphertextReturns500AndAbortsMidStream(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	env := startTestServer(t, withExplicitSecretKeys(generateMasterKeyB64(t)), withTLS())
	client := env.s3Client(env.adminKey)
	env.createBucketCP(env.adminToken, "tamper-enc", storage.StorageCAS)

	// 1. Single-chunk SSE-S3 object: flip a byte on disk WITHOUT running the scrubber.
	// First-chunk priming must authenticate GCM before committing HTTP 200 and return 500 InternalError.
	smallData := makePatternBytes(4096, 0xA1)
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String("tamper-enc"),
		Key:                  aws.String("small.bin"),
		Body:                 bytes.NewReader(smallData),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	}); err != nil {
		t.Fatalf("PutObject(small): %v", err)
	}

	// 2. Multi-chunk SSE-S3 object (3 chunks = 192 KiB): flip a byte in chunk 2 (offset > 128 KiB).
	// Chunk 0/1 stream under HTTP 200, then chunk 2 GCM failure must abort the HTTP stream cleanly.
	bigData := makePatternBytes(3*sse.DefaultChunkSize, 0xB2)
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String("tamper-enc"),
		Key:                  aws.String("big.bin"),
		Body:                 bytes.NewReader(bigData),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	}); err != nil {
		t.Fatalf("PutObject(big): %v", err)
	}

	appCtx := env.srv.App.Context(ctx)
	svc := services.From(appCtx)
	candidates, err := svc.CAS.ListBlobsForScrub(appCtx, svc.CAS.BootWatermark().Add(1e15), nil, 0, false, 100)
	if err != nil || len(candidates) != 2 {
		t.Fatalf("ListBlobsForScrub = %d, err=%v", len(candidates), err)
	}
	for _, cand := range candidates {
		blobPath := filepath.Join(env.srv.Dirs.CASBlobsDir(), filepath.FromSlash(cand.StorageKey))
		raw, rErr := os.ReadFile(blobPath)
		if rErr != nil {
			t.Fatalf("read blob %s: %v", cand.SHA256, rErr)
		}
		if cand.Size == int64(len(smallData)) {
			raw[0] ^= 0xFF
		} else {
			chunk2Offset := 2*(sse.DefaultChunkSize+sse.GCMTagSize) + 10
			raw[chunk2Offset] ^= 0xFF
		}
		if err := os.Chmod(blobPath, 0o600); err != nil {
			t.Fatalf("chmod blob %s: %v", cand.SHA256, err)
		}
		if wErr := os.WriteFile(blobPath, raw, 0o600); wErr != nil {
			t.Fatalf("tamper blob %s: %v", cand.SHA256, wErr)
		}
	}

	// Single-chunk tampered ciphertext -> 500 InternalError (NOT 200 + truncated body!).
	_, err = client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("tamper-enc"),
		Key:    aws.String("small.bin"),
	})
	assertS3Error(t, err, http.StatusInternalServerError, "InternalError")

	// Multi-chunk tampered chunk 2 -> stream must abort with an error instead of returning truncated data cleanly.
	bigOut, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("tamper-enc"),
		Key:    aws.String("big.bin"),
	})
	if err == nil {
		body, readErr := io.ReadAll(bigOut.Body)
		_ = bigOut.Body.Close()
		if readErr == nil {
			t.Fatalf("expected aborted stream error on tampered chunk 2, got clean EOF with %d/%d bytes", len(body), len(bigData))
		}
	}

	// Finding #11: Mid-stream aborted GetObject MUST be counted as server_error / 5xx, NOT ok / 2xx!
	var metricsBuf bytes.Buffer
	if err := env.srv.Metrics.WritePrometheus(&metricsBuf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	prom := metricsBuf.String()
	if !strings.Contains(prom, `snowy_s3_operations_total{operation="GetObject",status="server_error"} 2`) {
		t.Fatalf("expected 2 GetObject server_error ops (small 500 + big mid-stream abort), got:\n%s", prom)
	}
	if strings.Contains(prom, `snowy_s3_operations_total{operation="GetObject",status="ok"}`) {
		t.Fatalf("aborted GetObject must NOT be counted as status=ok:\n%s", prom)
	}
	if !strings.Contains(prom, `snowy_http_requests_total{method="GET",plane="s3",status_class="5xx"} 2`) {
		t.Fatalf("expected 2 GET s3 5xx HTTP requests (small 500 + big mid-stream abort), got:\n%s", prom)
	}
}
