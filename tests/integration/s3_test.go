package integration_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3BucketOperationsAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()

	adminClient := env.s3Client(env.adminKey)

	// Reserved bucket "snowy" MUST return 400 InvalidBucketName.
	_, err := adminClient.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket: aws.String("snowy"),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketName")

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-ops-%s", kind)

			// Mint an admin key whose default_bucket_type selects this storage backend.
			kindKey := env.createKey(env.adminToken, map[string]any{
				"name":                fmt.Sprintf("key-%s", kind),
				"grants":              "inherit",
				"default_bucket_type": string(kind),
			})
			client := env.s3Client(kindKey)

			if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("CreateBucket(%q): %v", bucket, err)
			}

			// Duplicate CreateBucket fails with 409.
			_, err := client.CreateBucket(ctx, &s3.CreateBucketInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusConflict, "")

			if _, err := client.HeadBucket(ctx, &s3.HeadBucketInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("HeadBucket(%q): %v", bucket, err)
			}

			listOut, err := client.ListBuckets(ctx, &s3.ListBucketsInput{})
			if err != nil {
				t.Fatalf("ListBuckets: %v", err)
			}
			found := false
			for _, b := range listOut.Buckets {
				if aws.ToString(b.Name) == bucket {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("ListBuckets missing newly created bucket %q", bucket)
			}

			if _, err := client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("GetBucketLocation(%q): %v", bucket, err)
			}

			ownOut, err := client.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketOwnershipControls(%q): %v", bucket, err)
			}
			if ownOut.OwnershipControls == nil || len(ownOut.OwnershipControls.Rules) != 1 ||
				ownOut.OwnershipControls.Rules[0].ObjectOwnership != types.ObjectOwnershipBucketOwnerEnforced {
				t.Fatalf("unexpected OwnershipControls: %+v", ownOut.OwnershipControls)
			}

			// Non-private ACL MUST be rejected with 400 AccessControlListNotSupported.
			_, err = client.PutBucketAcl(ctx, &s3.PutBucketAclInput{
				Bucket: aws.String(bucket),
				ACL:    types.BucketCannedACLPublicRead,
			})
			assertS3Error(t, err, http.StatusBadRequest, "AccessControlListNotSupported")

			verOut, err := client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketVersioning(%q): %v", bucket, err)
			}
			if verOut.Status != "" {
				t.Fatalf("GetBucketVersioning Status = %q, want empty", verOut.Status)
			}

			// Put an object and verify non-empty DeleteBucket returns 409 BucketNotEmpty.
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("sentinel.txt"),
				Body:   strings.NewReader("hold-bucket"),
			}); err != nil {
				t.Fatalf("PutObject sentinel: %v", err)
			}
			_, err = client.DeleteBucket(ctx, &s3.DeleteBucketInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusConflict, "BucketNotEmpty")

			// Empty the bucket, then DeleteBucket succeeds (204) and HeadBucket returns 404.
			if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("sentinel.txt"),
			}); err != nil {
				t.Fatalf("DeleteObject sentinel: %v", err)
			}
			if _, err := client.DeleteBucket(ctx, &s3.DeleteBucketInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("DeleteBucket(%q) after emptying: %v", bucket, err)
			}
			_, err = client.HeadBucket(ctx, &s3.HeadBucketInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusNotFound, "")
		})
	}
}

func TestS3ObjectLifecycleAndListingsAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := context.Background()
	client := env.s3Client(env.adminKey)
	md5Client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	})

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("obj-life-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			payload := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
			putOut, err := md5Client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:      aws.String(bucket),
				Key:         aws.String("docs/report.txt"),
				Body:        bytes.NewReader(payload),
				ContentType: aws.String("text/plain; charset=utf-8"),
				ContentMD5:  aws.String(computeMD5B64(payload)),
				Metadata: map[string]string{
					"author": "alice",
					"env":    "integration",
				},
			})
			if err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			etag := aws.ToString(putOut.ETag)
			if etag == "" {
				t.Fatal("PutObject returned empty ETag")
			}

			// Invalid Content-MD5 MUST fail with 400 BadDigest.
			_, err = md5Client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("docs/bad-md5.txt"),
				Body:       bytes.NewReader(payload),
				ContentMD5: aws.String(computeMD5B64([]byte("wrong-bytes"))),
			})
			assertS3Error(t, err, http.StatusBadRequest, "BadDigest")

			// HeadObject verifies Content-Type, Content-Length, ETag, and x-amz-meta-*.
			headOut, err := client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("docs/report.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject: %v", err)
			}
			if aws.ToInt64(headOut.ContentLength) != int64(len(payload)) {
				t.Fatalf("HeadObject ContentLength = %d, want %d", aws.ToInt64(headOut.ContentLength), len(payload))
			}
			if aws.ToString(headOut.ContentType) != "text/plain; charset=utf-8" {
				t.Fatalf("HeadObject ContentType = %q", aws.ToString(headOut.ContentType))
			}
			if aws.ToString(headOut.ETag) != etag {
				t.Fatalf("HeadObject ETag = %q, want %q", aws.ToString(headOut.ETag), etag)
			}
			if headOut.Metadata["author"] != "alice" || headOut.Metadata["env"] != "integration" {
				t.Fatalf("HeadObject Metadata = %v", headOut.Metadata)
			}

			// Full GetObject + response-content-disposition override.
			wantDisp := `attachment; filename="report.txt"`
			getOut, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:                     aws.String(bucket),
				Key:                        aws.String("docs/report.txt"),
				ResponseContentDisposition: aws.String(wantDisp),
			})
			if err != nil {
				t.Fatalf("GetObject full: %v", err)
			}
			gotBody := readAllClose(t, getOut.Body)
			if !bytes.Equal(gotBody, payload) {
				t.Fatalf("GetObject body mismatch: got %q, want %q", gotBody, payload)
			}
			if aws.ToString(getOut.ContentDisposition) != wantDisp {
				t.Fatalf("ContentDisposition = %q, want %q", aws.ToString(getOut.ContentDisposition), wantDisp)
			}

			// Byte Range GET -> 206 Partial Content.
			rangeOut, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("docs/report.txt"),
				Range:  aws.String("bytes=10-25"),
			})
			if err != nil {
				t.Fatalf("GetObject range: %v", err)
			}
			rangeBody := readAllClose(t, rangeOut.Body)
			if !bytes.Equal(rangeBody, payload[10:26]) {
				t.Fatalf("Range GET body = %q, want %q", rangeBody, payload[10:26])
			}
			wantCR := fmt.Sprintf("bytes 10-25/%d", len(payload))
			if aws.ToString(rangeOut.ContentRange) != wantCR {
				t.Fatalf("ContentRange = %q, want %q", aws.ToString(rangeOut.ContentRange), wantCR)
			}

			// Unsatisfiable Range -> 416 InvalidRange.
			_, err = client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("docs/report.txt"),
				Range:  aws.String("bytes=999999-1000000"),
			})
			assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

			// Conditional GET: If-Match match/mismatch (412), If-None-Match match (304)/mismatch (200).
			condMatchOut, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("docs/report.txt"),
				IfMatch: aws.String(etag),
			})
			if err != nil {
				t.Fatalf("GetObject If-Match matching: %v", err)
			}
			_ = readAllClose(t, condMatchOut.Body)

			_, err = client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("docs/report.txt"),
				IfMatch: aws.String(`"00000000000000000000000000000000"`),
			})
			assertS3Error(t, err, http.StatusPreconditionFailed, "")

			_, err = client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:      aws.String(bucket),
				Key:         aws.String("docs/report.txt"),
				IfNoneMatch: aws.String(etag),
			})
			assertS3Error(t, err, http.StatusNotModified, "")

			// Unicode key round-trip on all 3 backends.
			unicodeKey := "日本語/café-🚀.txt"
			unicodePayload := []byte("unicode-payload-ok")
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(unicodeKey),
				Body:   bytes.NewReader(unicodePayload),
			}); err != nil {
				t.Fatalf("PutObject unicode key: %v", err)
			}
			uGet, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(unicodeKey),
			})
			if err != nil {
				t.Fatalf("GetObject unicode key: %v", err)
			}
			if got := readAllClose(t, uGet.Body); !bytes.Equal(got, unicodePayload) {
				t.Fatalf("unicode payload mismatch: got %q", got)
			}

			// Uncleaned double-slash key: preserved without 301 on cas/memory; rejected by SafePath on filetree.
			doubleSlashKey := "raw//nested/file.txt"
			doubleSlashBody := []byte("double-slash-data")
			_, dsErr := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(doubleSlashKey),
				Body:   bytes.NewReader(doubleSlashBody),
			})
			if kind == storage.StorageFiletree {
				assertS3Error(t, dsErr, http.StatusBadRequest, "InvalidKey")
			} else {
				if dsErr != nil {
					t.Fatalf("PutObject double-slash key on %s: %v", kind, dsErr)
				}
				dsGet, err := client.GetObject(ctx, &s3.GetObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(doubleSlashKey),
				})
				if err != nil {
					t.Fatalf("GetObject double-slash key on %s: %v", kind, err)
				}
				if got := readAllClose(t, dsGet.Body); !bytes.Equal(got, doubleSlashBody) {
					t.Fatalf("double-slash body mismatch: got %q", got)
				}
			}

			// Intra-kind CopyObject (COPY metadata + REPLACE metadata).
			copySrc := bucket + "/" + url.PathEscape("docs/report.txt")
			if _, err := client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("copies/preserved.txt"),
				CopySource: aws.String(copySrc),
			}); err != nil {
				t.Fatalf("CopyObject COPY: %v", err)
			}
			presHead, err := client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copies/preserved.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject preserved copy: %v", err)
			}
			if presHead.Metadata["author"] != "alice" {
				t.Fatalf("COPY did not preserve metadata: %v", presHead.Metadata)
			}

			if _, err := client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("copies/replaced.txt"),
				CopySource:        aws.String(copySrc),
				MetadataDirective: types.MetadataDirectiveReplace,
				ContentType:       aws.String("application/json"),
				Metadata:          map[string]string{"owner": "bob"},
			}); err != nil {
				t.Fatalf("CopyObject REPLACE: %v", err)
			}
			repHead, err := client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copies/replaced.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject replaced copy: %v", err)
			}
			if aws.ToString(repHead.ContentType) != "application/json" ||
				repHead.Metadata["owner"] != "bob" ||
				repHead.Metadata["author"] != "" {
				t.Fatalf("REPLACE metadata unexpected: ct=%q meta=%v", aws.ToString(repHead.ContentType), repHead.Metadata)
			}

			// Populate keys for ListObjects (v1) & ListObjectsV2 pagination, prefix, delimiter, encoding-type=url.
			listSeedKeys := []string{
				"list/alpha/1.txt",
				"list/alpha/2.txt",
				"list/beta/space + key.txt",
				"list/item-a.txt",
				"list/item-b.txt",
				"list/item-c.txt",
			}
			for _, k := range listSeedKeys {
				if _, err := client.PutObject(ctx, &s3.PutObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(k),
					Body:   strings.NewReader(k),
				}); err != nil {
					t.Fatalf("PutObject list seed %q: %v", k, err)
				}
			}

			// ListObjectsV2 with prefix + delimiter + pagination (MaxKeys=2).
			var v2Keys, v2Prefixes []string
			var contToken *string
			pages := 0
			for {
				pages++
				out, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
					Bucket:            aws.String(bucket),
					Prefix:            aws.String("list/"),
					Delimiter:         aws.String("/"),
					MaxKeys:           aws.Int32(2),
					ContinuationToken: contToken,
				})
				if err != nil {
					t.Fatalf("ListObjectsV2 page %d: %v", pages, err)
				}
				for _, obj := range out.Contents {
					v2Keys = append(v2Keys, aws.ToString(obj.Key))
				}
				for _, cp := range out.CommonPrefixes {
					v2Prefixes = append(v2Prefixes, aws.ToString(cp.Prefix))
				}
				if !aws.ToBool(out.IsTruncated) {
					break
				}
				contToken = out.NextContinuationToken
				if aws.ToString(contToken) == "" || pages > 10 {
					t.Fatalf("ListObjectsV2 pagination stalled at page %d", pages)
				}
			}
			if pages < 2 {
				t.Fatalf("ListObjectsV2 expected >= 2 pages, got %d", pages)
			}
			wantV2Keys := []string{"list/item-a.txt", "list/item-b.txt", "list/item-c.txt"}
			wantV2Prefixes := []string{"list/alpha/", "list/beta/"}
			if !slices.Equal(v2Keys, wantV2Keys) || !slices.Equal(v2Prefixes, wantV2Prefixes) {
				t.Fatalf("ListObjectsV2 got keys=%v prefixes=%v, want keys=%v prefixes=%v", v2Keys, v2Prefixes, wantV2Keys, wantV2Prefixes)
			}

			// ListObjectsV2 with encoding-type=url.
			encV2, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket:       aws.String(bucket),
				Prefix:       aws.String("list/beta/"),
				EncodingType: types.EncodingTypeUrl,
			})
			if err != nil {
				t.Fatalf("ListObjectsV2 encoding-type=url: %v", err)
			}
			if encV2.EncodingType != types.EncodingTypeUrl {
				t.Fatalf("EncodingType = %q, want url", encV2.EncodingType)
			}
			if len(encV2.Contents) != 1 || aws.ToString(encV2.Contents[0].Key) != "list/beta/space%20%2B%20key.txt" {
				t.Fatalf("ListObjectsV2 encoded contents = %+v", encV2.Contents)
			}

			// ListObjects (v1) with prefix + delimiter + pagination + encoding-type=url.
			var v1Keys, v1Prefixes []string
			var marker *string
			v1Pages := 0
			for {
				v1Pages++
				out, err := client.ListObjects(ctx, &s3.ListObjectsInput{
					Bucket:       aws.String(bucket),
					Prefix:       aws.String("list/"),
					Delimiter:    aws.String("/"),
					MaxKeys:      aws.Int32(2),
					Marker:       marker,
					EncodingType: types.EncodingTypeUrl,
				})
				if err != nil {
					t.Fatalf("ListObjects v1 page %d: %v", v1Pages, err)
				}
				for _, obj := range out.Contents {
					v1Keys = append(v1Keys, aws.ToString(obj.Key))
				}
				for _, cp := range out.CommonPrefixes {
					v1Prefixes = append(v1Prefixes, aws.ToString(cp.Prefix))
				}
				if !aws.ToBool(out.IsTruncated) {
					break
				}
				marker = out.NextMarker
				if aws.ToString(marker) == "" || v1Pages > 10 {
					t.Fatalf("ListObjects v1 pagination stalled at page %d", v1Pages)
				}
			}
			if !slices.Equal(v1Keys, wantV2Keys) || !slices.Equal(v1Prefixes, wantV2Prefixes) {
				t.Fatalf("ListObjects v1 got keys=%v prefixes=%v, want keys=%v prefixes=%v", v1Keys, v1Prefixes, wantV2Keys, wantV2Prefixes)
			}

			// DeleteObject (idempotent) + DeleteObjects batch.
			if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copies/preserved.txt"),
			}); err != nil {
				t.Fatalf("DeleteObject: %v", err)
			}
			if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copies/preserved.txt"),
			}); err != nil {
				t.Fatalf("idempotent DeleteObject: %v", err)
			}
			_, err = client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copies/preserved.txt"),
			})
			assertS3Error(t, err, http.StatusNotFound, "")

			delOut, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: aws.String(bucket),
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{
						{Key: aws.String("list/item-a.txt")},
						{Key: aws.String("list/item-b.txt")},
					},
				},
			})
			if err != nil {
				t.Fatalf("DeleteObjects: %v", err)
			}
			if len(delOut.Errors) != 0 || len(delOut.Deleted) != 2 {
				t.Fatalf("DeleteObjects deleted=%d errors=%v", len(delOut.Deleted), delOut.Errors)
			}
		})
	}
}

type chunkedCaptureTransport struct {
	base http.RoundTripper

	mu       sync.Mutex
	requests []capturedWireHeaders
}

type capturedWireHeaders struct {
	contentEncoding string
	contentSHA256   string
	trailer         string
	decodedLen      string
}

func (c *chunkedCaptureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.requests = append(c.requests, capturedWireHeaders{
		contentEncoding: req.Header.Get("Content-Encoding"),
		contentSHA256:   req.Header.Get("X-Amz-Content-Sha256"),
		trailer:         req.Header.Get("X-Amz-Trailer"),
		decodedLen:      req.Header.Get("X-Amz-Decoded-Content-Length"),
	})
	c.mu.Unlock()
	return c.base.RoundTrip(req)
}

func (c *chunkedCaptureTransport) last() capturedWireHeaders {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.requests) == 0 {
		return capturedWireHeaders{}
	}
	return c.requests[len(c.requests)-1]
}

func TestS3CrossKindCopyAndStreamingChecksums(t *testing.T) {
	t.Parallel()

	// Use TLS so aws-sdk-go-v2 exercises real streaming aws-chunked trailing checksums!
	env := startTestServer(t, withTLS(), withPersistentSecretKey())
	ctx := context.Background()

	capture := &chunkedCaptureTransport{base: env.httpClient.Transport}
	client := env.s3ClientWithTransport(env.adminKey, capture)

	for _, kind := range allStorageTypes {
		env.createBucketCP(env.adminToken, "xkind-"+string(kind), kind)
	}

	// Cross-kind CopyObject across cas -> filetree -> memory -> cas.
	orig := deterministicBytes(32*1024+13, 7)
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String("xkind-cas"),
		Key:         aws.String("seed.bin"),
		Body:        bytes.NewReader(orig),
		ContentType: aws.String("application/octet-stream"),
		Metadata:    map[string]string{"stage": "cas"},
	}); err != nil {
		t.Fatalf("PutObject seed: %v", err)
	}

	hops := []struct {
		srcBucket string
		srcKey    string
		dstBucket string
		dstKey    string
		replace   bool
		stageMeta string
	}{
		{"xkind-cas", "seed.bin", "xkind-filetree", "from-cas.bin", false, "cas"},
		{"xkind-filetree", "from-cas.bin", "xkind-memory", "from-ft.bin", true, "memory"},
		{"xkind-memory", "from-ft.bin", "xkind-cas", "roundtrip.bin", false, "memory"},
	}
	for _, h := range hops {
		in := &s3.CopyObjectInput{
			Bucket:     aws.String(h.dstBucket),
			Key:        aws.String(h.dstKey),
			CopySource: aws.String(h.srcBucket + "/" + h.srcKey),
		}
		if h.replace {
			in.MetadataDirective = types.MetadataDirectiveReplace
			in.ContentType = aws.String("application/x-snowy")
			in.Metadata = map[string]string{"stage": h.stageMeta}
		}
		if _, err := client.CopyObject(ctx, in); err != nil {
			t.Fatalf("CopyObject %s/%s -> %s/%s: %v", h.srcBucket, h.srcKey, h.dstBucket, h.dstKey, err)
		}
		getOut, err := client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: aws.String(h.dstBucket),
			Key:    aws.String(h.dstKey),
		})
		if err != nil {
			t.Fatalf("GetObject %s/%s: %v", h.dstBucket, h.dstKey, err)
		}
		got := readAllClose(t, getOut.Body)
		if !bytes.Equal(got, orig) {
			t.Fatalf("cross-kind copy %s -> %s payload mismatch", h.srcBucket, h.dstBucket)
		}
		if getOut.Metadata["stage"] != h.stageMeta {
			t.Fatalf("cross-kind copy %s/%s stage meta = %q, want %q", h.dstBucket, h.dstKey, getOut.Metadata["stage"], h.stageMeta)
		}
	}

	// Streaming aws-chunked S3 Additional Checksums across all 5 algorithms and all 3 backends.
	algCases := []struct {
		sdkAlg     types.ChecksumAlgorithm
		storageAlg storage.ChecksumAlgorithm
		trailer    string
		extract    func(*s3.PutObjectOutput) string
	}{
		{
			sdkAlg:     types.ChecksumAlgorithmCrc32,
			storageAlg: storage.ChecksumCRC32,
			trailer:    "x-amz-checksum-crc32",
			extract:    func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumCRC32) },
		},
		{
			sdkAlg:     types.ChecksumAlgorithmCrc32c,
			storageAlg: storage.ChecksumCRC32C,
			trailer:    "x-amz-checksum-crc32c",
			extract:    func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumCRC32C) },
		},
		{
			sdkAlg:     types.ChecksumAlgorithmSha1,
			storageAlg: storage.ChecksumSHA1,
			trailer:    "x-amz-checksum-sha1",
			extract:    func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumSHA1) },
		},
		{
			sdkAlg:     types.ChecksumAlgorithmSha256,
			storageAlg: storage.ChecksumSHA256,
			trailer:    "x-amz-checksum-sha256",
			extract:    func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumSHA256) },
		},
		{
			sdkAlg:     types.ChecksumAlgorithmCrc64nvme,
			storageAlg: storage.ChecksumCRC64NVME,
			trailer:    "x-amz-checksum-crc64nvme",
			extract:    func(o *s3.PutObjectOutput) string { return aws.ToString(o.ChecksumCRC64NVME) },
		},
	}

	streamData := deterministicBytes(70*1024+19, 42)
	for _, kind := range allStorageTypes {
		bucket := "xkind-" + string(kind)
		for _, tc := range algCases {
			t.Run(fmt.Sprintf("%s/%s", kind, tc.storageAlg), func(t *testing.T) {
				key := fmt.Sprintf("checksums/%s.bin", strings.ToLower(string(tc.storageAlg)))
				// Pass a non-seekable reader with explicit ContentLength over HTTPS so aws-sdk-go-v2
				// MUST stream via aws-chunked + STREAMING-UNSIGNED-PAYLOAD-TRAILER.
				putOut, err := client.PutObject(ctx, &s3.PutObjectInput{
					Bucket:            aws.String(bucket),
					Key:               aws.String(key),
					Body:              io.NopCloser(bytes.NewReader(streamData)),
					ContentLength:     aws.Int64(int64(len(streamData))),
					ChecksumAlgorithm: tc.sdkAlg,
				})
				if err != nil {
					t.Fatalf("PutObject streaming %s on %s: %v", tc.storageAlg, kind, err)
				}

				wire := capture.last()
				if !strings.Contains(wire.contentEncoding, "aws-chunked") {
					t.Fatalf("expected aws-chunked Content-Encoding on wire, got %q", wire.contentEncoding)
				}
				if wire.contentSHA256 != "STREAMING-UNSIGNED-PAYLOAD-TRAILER" {
					t.Fatalf("expected STREAMING-UNSIGNED-PAYLOAD-TRAILER, got %q", wire.contentSHA256)
				}
				if !strings.EqualFold(wire.trailer, tc.trailer) {
					t.Fatalf("expected X-Amz-Trailer %q, got %q", tc.trailer, wire.trailer)
				}
				if wire.decodedLen != fmt.Sprintf("%d", len(streamData)) {
					t.Fatalf("expected X-Amz-Decoded-Content-Length %d, got %q", len(streamData), wire.decodedLen)
				}

				wantSum := computeChecksumB64(tc.storageAlg, streamData)
				if gotSum := tc.extract(putOut); gotSum != wantSum {
					t.Fatalf("returned %s checksum = %q, want %q", tc.storageAlg, gotSum, wantSum)
				}

				getOut, err := client.GetObject(ctx, &s3.GetObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
				})
				if err != nil {
					t.Fatalf("GetObject after streaming checksum: %v", err)
				}
				if got := readAllClose(t, getOut.Body); !bytes.Equal(got, streamData) {
					t.Fatalf("streaming checksum payload mismatch on %s/%s", kind, tc.storageAlg)
				}
			})
		}
	}

	// Upfront bad checksum MUST fail with 400 BadDigest.
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String("xkind-cas"),
		Key:           aws.String("checksums/bad-crc32.bin"),
		Body:          bytes.NewReader([]byte("checksum-mismatch-body")),
		ChecksumCRC32: aws.String("AAAAAA=="),
	})
	assertS3Error(t, err, http.StatusBadRequest, "BadDigest")
}

func TestS3MultipartLifecycleAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := context.Background()
	client := env.s3Client(env.adminKey)

	const fiveMiB = 5 << 20
	part1Data := deterministicBytes(fiveMiB, 1)
	sourceData := deterministicBytes(fiveMiB+4096, 2)
	const copyStart = 1024
	const copyEnd = copyStart + fiveMiB - 1
	part2Expected := sourceData[copyStart : copyEnd+1]
	part3Data := deterministicBytes(2048, 3)

	expectedFull := make([]byte, 0, len(part1Data)+len(part2Expected)+len(part3Data))
	expectedFull = append(expectedFull, part1Data...)
	expectedFull = append(expectedFull, part2Expected...)
	expectedFull = append(expectedFull, part3Data...)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("mpu-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// Upload source object used for UploadPartCopy with range.
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copy-source.bin"),
				Body:   bytes.NewReader(sourceData),
			}); err != nil {
				t.Fatalf("PutObject copy-source: %v", err)
			}

			createOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket:      aws.String(bucket),
				Key:         aws.String("assembled/archive.bin"),
				ContentType: aws.String("application/x-tar"),
				Metadata:    map[string]string{"origin": "multipart"},
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			uploadID := aws.ToString(createOut.UploadId)
			if uploadID == "" {
				t.Fatal("CreateMultipartUpload returned empty UploadId")
			}

			// ListMultipartUploads must include the active upload.
			listUploadsOut, err := client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("ListMultipartUploads: %v", err)
			}
			if len(listUploadsOut.Uploads) != 1 || aws.ToString(listUploadsOut.Uploads[0].UploadId) != uploadID {
				t.Fatalf("ListMultipartUploads = %+v, want upload %q", listUploadsOut.Uploads, uploadID)
			}

			// Part 1: 5 MiB UploadPart.
			up1, err := client.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("assembled/archive.bin"),
				UploadId:   aws.String(uploadID),
				PartNumber: aws.Int32(1),
				Body:       bytes.NewReader(part1Data),
			})
			if err != nil {
				t.Fatalf("UploadPart 1: %v", err)
			}

			// Part 2: 5 MiB UploadPartCopy with explicit CopySourceRange.
			up2, err := client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket:          aws.String(bucket),
				Key:             aws.String("assembled/archive.bin"),
				UploadId:        aws.String(uploadID),
				PartNumber:      aws.Int32(2),
				CopySource:      aws.String(bucket + "/copy-source.bin"),
				CopySourceRange: aws.String(fmt.Sprintf("bytes=%d-%d", copyStart, copyEnd)),
			})
			if err != nil {
				t.Fatalf("UploadPartCopy 2: %v", err)
			}

			// Part 3: small final part.
			up3, err := client.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("assembled/archive.bin"),
				UploadId:   aws.String(uploadID),
				PartNumber: aws.Int32(3),
				Body:       bytes.NewReader(part3Data),
			})
			if err != nil {
				t.Fatalf("UploadPart 3: %v", err)
			}

			// ListParts verifies all 3 parts.
			partsOut, err := client.ListParts(ctx, &s3.ListPartsInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("assembled/archive.bin"),
				UploadId: aws.String(uploadID),
			})
			if err != nil {
				t.Fatalf("ListParts: %v", err)
			}
			if len(partsOut.Parts) != 3 {
				t.Fatalf("ListParts count = %d, want 3", len(partsOut.Parts))
			}
			if aws.ToInt64(partsOut.Parts[0].Size) != int64(len(part1Data)) ||
				aws.ToInt64(partsOut.Parts[1].Size) != int64(len(part2Expected)) ||
				aws.ToInt64(partsOut.Parts[2].Size) != int64(len(part3Data)) {
				t.Fatalf("ListParts sizes mismatch: %+v", partsOut.Parts)
			}

			// CompleteMultipartUpload.
			compOut, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("assembled/archive.bin"),
				UploadId: aws.String(uploadID),
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{
						{PartNumber: aws.Int32(1), ETag: up1.ETag},
						{PartNumber: aws.Int32(2), ETag: up2.CopyPartResult.ETag},
						{PartNumber: aws.Int32(3), ETag: up3.ETag},
					},
				},
			})
			if err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			if !strings.HasSuffix(strings.Trim(aws.ToString(compOut.ETag), `"`), "-3") {
				t.Fatalf("CompleteMultipartUpload ETag = %q, want -3 suffix", aws.ToString(compOut.ETag))
			}

			getOut, err := client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("assembled/archive.bin"),
			})
			if err != nil {
				t.Fatalf("GetObject assembled: %v", err)
			}
			gotBytes := readAllClose(t, getOut.Body)
			if !bytes.Equal(gotBytes, expectedFull) {
				t.Fatalf("assembled object length=%d (want %d) bytes differ", len(gotBytes), len(expectedFull))
			}
			if aws.ToString(getOut.ContentType) != "application/x-tar" || getOut.Metadata["origin"] != "multipart" {
				t.Fatalf("assembled metadata mismatch: ct=%q meta=%v", aws.ToString(getOut.ContentType), getOut.Metadata)
			}

			// AbortMultipartUpload lifecycle.
			abortCreate, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("aborted/upload.bin"),
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload for abort: %v", err)
			}
			if _, err := client.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("aborted/upload.bin"),
				UploadId:   abortCreate.UploadId,
				PartNumber: aws.Int32(1),
				Body:       bytes.NewReader([]byte("staged-before-abort")),
			}); err != nil {
				t.Fatalf("UploadPart before abort: %v", err)
			}
			if _, err := client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("aborted/upload.bin"),
				UploadId: abortCreate.UploadId,
			}); err != nil {
				t.Fatalf("AbortMultipartUpload: %v", err)
			}
			_, err = client.ListParts(ctx, &s3.ListPartsInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("aborted/upload.bin"),
				UploadId: abortCreate.UploadId,
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchUpload")
		})
	}
}

func TestS3VirtualHostedRouting(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withS3Domain("s3.snowy.test"))
	ctx := context.Background()

	vhClient := env.s3VirtualHostClient(env.adminKey)

	for _, bucket := range []string{"vh-simple", "my.dotted.bucket"} {
		t.Run(bucket, func(t *testing.T) {
			if _, err := vhClient.CreateBucket(ctx, &s3.CreateBucketInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("virtual-host CreateBucket(%q): %v", bucket, err)
			}
			if _, err := vhClient.HeadBucket(ctx, &s3.HeadBucketInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("virtual-host HeadBucket(%q): %v", bucket, err)
			}

			body := []byte("virtual-hosted-payload-" + bucket)
			if _, err := vhClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("models/weights.bin"),
				Body:   bytes.NewReader(body),
			}); err != nil {
				t.Fatalf("virtual-host PutObject: %v", err)
			}

			// Virtual-hosted GET / must route to ListObjectsV2 on the bucket.
			listOut, err := vhClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("virtual-host ListObjectsV2: %v", err)
			}
			if len(listOut.Contents) != 1 || aws.ToString(listOut.Contents[0].Key) != "models/weights.bin" {
				t.Fatalf("virtual-host ListObjectsV2 contents = %+v", listOut.Contents)
			}

			getOut, err := vhClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("models/weights.bin"),
			})
			if err != nil {
				t.Fatalf("virtual-host GetObject: %v", err)
			}
			if got := readAllClose(t, getOut.Body); !bytes.Equal(got, body) {
				t.Fatalf("virtual-host GetObject body = %q, want %q", got, body)
			}

			if _, err := vhClient.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("models/weights.bin"),
			}); err != nil {
				t.Fatalf("virtual-host DeleteObject: %v", err)
			}
			if _, err := vhClient.DeleteBucket(ctx, &s3.DeleteBucketInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("virtual-host DeleteBucket: %v", err)
			}
		})
	}
}

func TestS3PresignedURLsAndBrowserPostUpload(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := context.Background()
	client := env.s3Client(env.adminKey)
	presigner := s3.NewPresignClient(client)

	const bucket = "presign-post-bkt"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)

	// 1. Presigned PUT URL.
	putPayload := []byte("uploaded-via-presigned-put")
	presignedPut, err := presigner.PresignPutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("presigned/item.txt"),
	}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignPutObject: %v", err)
	}

	putReq, err := http.NewRequestWithContext(ctx, presignedPut.Method, presignedPut.URL, bytes.NewReader(putPayload))
	if err != nil {
		t.Fatalf("build presigned PUT request: %v", err)
	}
	for k, vals := range presignedPut.SignedHeader {
		for _, v := range vals {
			putReq.Header.Add(k, v)
		}
	}
	putResp, err := env.httpClient.Do(putReq)
	if err != nil {
		t.Fatalf("execute presigned PUT: %v", err)
	}
	putRespBody, err := io.ReadAll(putResp.Body)
	_ = putResp.Body.Close()
	if err != nil {
		t.Fatalf("read presigned PUT response: %v", err)
	}
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT status = %d, want 200 (body=%s)", putResp.StatusCode, putRespBody)
	}

	// 2. Presigned GET URL with response-content-disposition.
	wantDisp := `attachment; filename="item.txt"`
	presignedGet, err := presigner.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket:                     aws.String(bucket),
		Key:                        aws.String("presigned/item.txt"),
		ResponseContentDisposition: aws.String(wantDisp),
	}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignGetObject: %v", err)
	}

	getReq, err := http.NewRequestWithContext(ctx, presignedGet.Method, presignedGet.URL, nil)
	if err != nil {
		t.Fatalf("build presigned GET request: %v", err)
	}
	getResp, err := env.httpClient.Do(getReq)
	if err != nil {
		t.Fatalf("execute presigned GET: %v", err)
	}
	gotData, err := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if err != nil {
		t.Fatalf("read presigned GET response: %v", err)
	}
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned GET status = %d, want 200 (body=%s)", getResp.StatusCode, gotData)
	}
	if !bytes.Equal(gotData, putPayload) {
		t.Fatalf("presigned GET body = %q, want %q", gotData, putPayload)
	}
	if gotDisp := getResp.Header.Get("Content-Disposition"); gotDisp != wantDisp {
		t.Fatalf("presigned GET Content-Disposition = %q, want %q", gotDisp, wantDisp)
	}

	// 3. Expired presigned GET URL -> 403 AccessDenied.
	expiredURL := signExpiredPresignedGetURL(t, env.baseURL, bucket, "presigned/item.txt", env.adminKey)
	expReq, err := http.NewRequestWithContext(ctx, http.MethodGet, expiredURL, nil)
	if err != nil {
		t.Fatalf("build expired presigned GET request: %v", err)
	}
	expResp, err := env.httpClient.Do(expReq)
	if err != nil {
		t.Fatalf("execute expired presigned GET: %v", err)
	}
	expBody, err := io.ReadAll(expResp.Body)
	_ = expResp.Body.Close()
	if err != nil {
		t.Fatalf("read expired presigned GET response: %v", err)
	}
	if expResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired presigned GET status = %d, want 403 (body=%s)", expResp.StatusCode, expBody)
	}
	if !strings.Contains(string(expBody), "<Code>AccessDenied</Code>") {
		t.Fatalf("expired presigned GET expected AccessDenied XML, got %s", expBody)
	}

	// 4. Browser POST /{bucket} multipart upload with ${filename} sanitization and success_action_status=201.
	now := time.Now().UTC()
	dateScope := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	credScope := fmt.Sprintf("%s/%s/%s/s3/aws4_request", env.adminKey.AccessKeyID, dateScope, testRegion)

	policyDoc := map[string]any{
		"expiration": now.Add(10 * time.Minute).Format(time.RFC3339),
		"conditions": []any{
			map[string]string{"bucket": bucket},
			[]any{"starts-with", "$key", "uploads/"},
			map[string]string{"Content-Type": "text/plain"},
			map[string]string{"success_action_status": "201"},
			map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
			map[string]string{"x-amz-credential": credScope},
			map[string]string{"x-amz-date": amzDate},
			[]any{"content-length-range", 1, 4096},
		},
	}
	policyB64, sigHex := signPostPolicy(t, policyDoc, testRegion, dateScope, env.adminKey.SecretAccessKey)

	postPayload := []byte("hello-browser-post-upload")
	formBuf, formCT := buildMultipartForm(t, []multipartField{
		{name: "key", body: []byte("uploads/${filename}")},
		{name: "Content-Type", body: []byte("text/plain")},
		{name: "success_action_status", body: []byte("201")},
		{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
		{name: "X-Amz-Credential", body: []byte(credScope)},
		{name: "X-Amz-Date", body: []byte(amzDate)},
		{name: "policy", body: []byte(policyB64)},
		{name: "X-Amz-Signature", body: []byte(sigHex)},
		{name: "file", filename: "../../evil/hello.txt", body: postPayload},
	})

	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+bucket, formBuf)
	if err != nil {
		t.Fatalf("build browser POST request: %v", err)
	}
	postReq.Header.Set("Content-Type", formCT)
	postResp, err := env.httpClient.Do(postReq)
	if err != nil {
		t.Fatalf("execute browser POST: %v", err)
	}
	postRespBody, err := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if err != nil {
		t.Fatalf("read browser POST response: %v", err)
	}
	if postResp.StatusCode != http.StatusCreated {
		t.Fatalf("browser POST status = %d, want 201 (body=%s)", postResp.StatusCode, postRespBody)
	}

	var postXML struct {
		Bucket string `xml:"Bucket"`
		Key    string `xml:"Key"`
		ETag   string `xml:"ETag"`
	}
	if err := xml.Unmarshal(postRespBody, &postXML); err != nil {
		t.Fatalf("unmarshal PostResponse XML: %v (body=%s)", err, postRespBody)
	}
	if postXML.Bucket != bucket || postXML.Key != "uploads/hello.txt" || postXML.ETag == "" {
		t.Fatalf("unexpected PostResponse: %+v", postXML)
	}

	getPost, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("uploads/hello.txt"),
	})
	if err != nil {
		t.Fatalf("GetObject after browser POST: %v", err)
	}
	if got := readAllClose(t, getPost.Body); !bytes.Equal(got, postPayload) {
		t.Fatalf("browser POST object body = %q, want %q", got, postPayload)
	}
	if aws.ToString(getPost.ContentType) != "text/plain" {
		t.Fatalf("browser POST ContentType = %q, want text/plain", aws.ToString(getPost.ContentType))
	}

	// Browser POST with file appearing before policy MUST fail with 400 InvalidPolicyDocument.
	badFormBuf, badFormCT := buildMultipartForm(t, []multipartField{
		{name: "file", filename: "late.txt", body: []byte("too-early")},
		{name: "policy", body: []byte(policyB64)},
		{name: "X-Amz-Signature", body: []byte(sigHex)},
	})
	badPostReq, err := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+bucket, badFormBuf)
	if err != nil {
		t.Fatalf("build bad browser POST request: %v", err)
	}
	badPostReq.Header.Set("Content-Type", badFormCT)
	badPostResp, err := env.httpClient.Do(badPostReq)
	if err != nil {
		t.Fatalf("execute bad browser POST: %v", err)
	}
	badPostBody, err := io.ReadAll(badPostResp.Body)
	_ = badPostResp.Body.Close()
	if err != nil {
		t.Fatalf("read bad browser POST response: %v", err)
	}
	if badPostResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(badPostBody), "<Code>InvalidPolicyDocument</Code>") {
		t.Fatalf("bad browser POST = (%d, %s), want (400, InvalidPolicyDocument)", badPostResp.StatusCode, badPostBody)
	}
}

func TestS3RenameObjectAndRBAC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("rename-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			payload := []byte("atomic-rename-payload-" + string(kind))
			putOut, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:      aws.String(bucket),
				Key:         aws.String("staging/input.parquet"),
				Body:        bytes.NewReader(payload),
				ContentType: aws.String("application/vnd.apache.parquet"),
				Metadata:    map[string]string{"batch": "42"},
			})
			if err != nil {
				t.Fatalf("PutObject staging: %v", err)
			}

			// Credential with write (no delete) -> 403 AccessDenied.
			writeOnlyKey := env.createKey(env.adminToken, map[string]any{
				"name": fmt.Sprintf("rename-writeonly-%s", kind),
				"grants": []map[string]any{
					{"bucket": bucket, "actions": []string{"read", "write", "list"}},
				},
			})
			_, err = env.s3Client(writeOnlyKey).RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("final/output.parquet"),
				RenameSource: aws.String("staging/input.parquet"),
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// Credential with delete (no write) -> 403 AccessDenied.
			deleteOnlyKey := env.createKey(env.adminToken, map[string]any{
				"name": fmt.Sprintf("rename-deleteonly-%s", kind),
				"grants": []map[string]any{
					{"bucket": bucket, "actions": []string{"read", "delete", "list"}},
				},
			})
			_, err = env.s3Client(deleteOnlyKey).RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("final/output.parquet"),
				RenameSource: aws.String("staging/input.parquet"),
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// Credential with both delete + write succeeds.
			renameKey := env.createKey(env.adminToken, map[string]any{
				"name": fmt.Sprintf("rename-rw-%s", kind),
				"grants": []map[string]any{
					{"bucket": bucket, "actions": []string{"read", "write", "delete"}},
				},
			})
			renameClient := env.s3Client(renameKey)
			if _, err := renameClient.RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("final/output.parquet"),
				RenameSource: aws.String("staging/input.parquet"),
			}); err != nil {
				t.Fatalf("RenameObject: %v", err)
			}

			// Old key MUST return 404.
			_, err = adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("staging/input.parquet"),
			})
			assertS3Error(t, err, http.StatusNotFound, "")

			// New key retains original payload, ETag, Content-Type, and metadata.
			getOut, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("final/output.parquet"),
			})
			if err != nil {
				t.Fatalf("GetObject renamed: %v", err)
			}
			if got := readAllClose(t, getOut.Body); !bytes.Equal(got, payload) {
				t.Fatalf("renamed body mismatch")
			}
			if aws.ToString(getOut.ETag) != aws.ToString(putOut.ETag) ||
				aws.ToString(getOut.ContentType) != "application/vnd.apache.parquet" ||
				getOut.Metadata["batch"] != "42" {
				t.Fatalf("renamed metadata mismatch: etag=%q ct=%q meta=%v", aws.ToString(getOut.ETag), aws.ToString(getOut.ContentType), getOut.Metadata)
			}

			// DestinationIfNoneMatch="*" fails with 412 when destination already exists.
			if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("staging/other.parquet"),
				Body:   strings.NewReader("other"),
			}); err != nil {
				t.Fatalf("PutObject staging/other: %v", err)
			}
			_, err = renameClient.RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:                 aws.String(bucket),
				Key:                    aws.String("final/output.parquet"),
				RenameSource:           aws.String("staging/other.parquet"),
				DestinationIfNoneMatch: aws.String("*"),
			})
			assertS3Error(t, err, http.StatusPreconditionFailed, "")

			// Leading slash in x-amz-rename-source is treated as a literal key in the same bucket
			// (404 NoSuchKey on cas/memory, 400 InvalidKey on POSIX filetree).
			_, err = renameClient.RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("final/literal-dst"),
				RenameSource: aws.String("/missing-literal-src"),
			})
			if kind == storage.StorageFiletree {
				assertS3Error(t, err, http.StatusBadRequest, "InvalidKey")
			} else {
				assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")
			}
		})
	}
}

func TestBucketOwnershipControlsLifecycleAndRBAC(t *testing.T) {
	t.Parallel()
	env := startTestServer(t, withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	env.createUser("collab-own", "human", "member", "collab-pass-12345")
	collabToken := env.login("collab-own", "collab-pass-12345")
	collabKey := env.createKey(collabToken, map[string]any{
		"name":   "collab-own-key",
		"grants": "inherit",
	})
	collabClient := env.s3Client(collabKey)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("own-life-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)
			env.upsertBucketGrant(env.adminToken, bucket, "collab-own", []string{"read", "write", "delete", "list"})

			// Default new bucket returns BucketOwnerEnforced.
			got, err := adminClient.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketOwnershipControls(default): %v", err)
			}
			if got.OwnershipControls == nil || len(got.OwnershipControls.Rules) != 1 ||
				got.OwnershipControls.Rules[0].ObjectOwnership != types.ObjectOwnershipBucketOwnerEnforced {
				t.Fatalf("default OwnershipControls = %+v, want BucketOwnerEnforced", got.OwnershipControls)
			}

			// Unsupported ACL-enabling modes fail with 501 NotImplemented (both on CreateBucket and PutBucketOwnershipControls).
			for _, mode := range []types.ObjectOwnership{types.ObjectOwnershipBucketOwnerPreferred, types.ObjectOwnershipObjectWriter} {
				_, err := adminClient.CreateBucket(ctx, &s3.CreateBucketInput{
					Bucket:          aws.String(fmt.Sprintf("own-bad-%s-%s", kind, strings.ToLower(string(mode)))),
					ObjectOwnership: mode,
				})
				assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")

				_, err = adminClient.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{
					Bucket: aws.String(bucket),
					OwnershipControls: &types.OwnershipControls{
						Rules: []types.OwnershipControlsRule{{ObjectOwnership: mode}},
					},
				})
				assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")
			}

			// Non-owner collaborator cannot Put or Delete OwnershipControls.
			_, err = collabClient.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
				OwnershipControls: &types.OwnershipControls{
					Rules: []types.OwnershipControlsRule{{ObjectOwnership: types.ObjectOwnershipBucketOwnerEnforced}},
				},
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			_, err = collabClient.DeleteBucketOwnershipControls(ctx, &s3.DeleteBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// Owner/admin deletes OwnershipControls idempotently -> subsequent Get returns 404 OwnershipControlsNotFoundError.
			if _, err := adminClient.DeleteBucketOwnershipControls(ctx, &s3.DeleteBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("DeleteBucketOwnershipControls(1): %v", err)
			}
			if _, err := adminClient.DeleteBucketOwnershipControls(ctx, &s3.DeleteBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("DeleteBucketOwnershipControls(2): %v", err)
			}
			_, err = adminClient.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusNotFound, "OwnershipControlsNotFoundError")

			// Non-private ACLs remain rejected even after DeleteBucketOwnershipControls.
			_, err = adminClient.PutBucketAcl(ctx, &s3.PutBucketAclInput{
				Bucket: aws.String(bucket),
				ACL:    types.BucketCannedACLPublicRead,
			})
			assertS3Error(t, err, http.StatusBadRequest, "AccessControlListNotSupported")

			// PutBucketOwnershipControls(BucketOwnerEnforced) restores Get -> 200 OK.
			if _, err := adminClient.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
				OwnershipControls: &types.OwnershipControls{
					Rules: []types.OwnershipControlsRule{{ObjectOwnership: types.ObjectOwnershipBucketOwnerEnforced}},
				},
			}); err != nil {
				t.Fatalf("PutBucketOwnershipControls(restore): %v", err)
			}
			got, err = adminClient.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketOwnershipControls(restored): %v", err)
			}
			if got.OwnershipControls == nil || len(got.OwnershipControls.Rules) != 1 ||
				got.OwnershipControls.Rules[0].ObjectOwnership != types.ObjectOwnershipBucketOwnerEnforced {
				t.Fatalf("restored OwnershipControls = %+v, want BucketOwnerEnforced", got.OwnershipControls)
			}
		})
	}
}

func TestCompleteMultipartUploadIdempotentRetry(t *testing.T) {
	t.Parallel()
	env := startTestServer(t, withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	client := env.s3Client(env.adminKey)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("mp-retry-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			createOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("retry-obj.bin"),
				ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			payload := []byte("idempotent-complete-multipart-payload")
			upOut, err := client.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("retry-obj.bin"),
				UploadId:          createOut.UploadId,
				PartNumber:        aws.Int32(1),
				Body:              bytes.NewReader(payload),
				ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}

			completeIn := &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("retry-obj.bin"),
				UploadId: createOut.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{
						PartNumber:     aws.Int32(1),
						ETag:           upOut.ETag,
						ChecksumSHA256: upOut.ChecksumSHA256,
					}},
				},
			}
			res1, err := client.CompleteMultipartUpload(ctx, completeIn)
			if err != nil {
				t.Fatalf("first CompleteMultipartUpload: %v", err)
			}
			res2, err := client.CompleteMultipartUpload(ctx, completeIn)
			if err != nil {
				t.Fatalf("retry CompleteMultipartUpload: %v", err)
			}
			if aws.ToString(res1.ETag) != aws.ToString(res2.ETag) ||
				aws.ToString(res1.ChecksumSHA256) != aws.ToString(res2.ChecksumSHA256) {
				t.Fatalf("retry mismatch: res1=(etag=%q, sha256=%q) res2=(etag=%q, sha256=%q)",
					aws.ToString(res1.ETag), aws.ToString(res1.ChecksumSHA256),
					aws.ToString(res2.ETag), aws.ToString(res2.ChecksumSHA256))
			}
		})
	}
}
