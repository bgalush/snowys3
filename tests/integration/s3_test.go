package integration_test

import (
	"bytes"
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

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3BucketOperationsAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS), withConfig(func(c *server.Config) {
		c.Storage.DefaultBucketMaxBytes = 1024 * 1024
		c.Storage.DefaultBucketMaxObjects = 50
	}))
	adminClient := env.s3Client(env.adminKey)

	// Reserved bucket "snowy" MUST return 400 InvalidBucketName.
	_, err := adminClient.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("snowy")})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketName")

	// X-Snowy-Storage-Type precedence: invalid rejected; header overrides credential default; default quotas inherited.
	verifyBucketStorageTypePrecedenceAndQuotas(t, env)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyBucketOpsBackend(t, env, kind)
	})
}

func verifyBucketStorageTypePrecedenceAndQuotas(t *testing.T, env *testEnv) {
	t.Helper()

	ftKey := env.createKey(env.adminToken, map[string]any{
		"name":                "prec-ft-key",
		"grants":              "inherit",
		"default_bucket_type": "filetree",
	})
	resp, body := env.doSignedRawS3(env.adminKey, http.MethodPut, "/bad-type-bkt", nil, map[string]string{
		"X-Snowy-Storage-Type": "tape",
	})
	assertRawS3Error(t, resp, body, http.StatusBadRequest, "InvalidArgument")

	// Server default (cas), cred default (filetree), header override (memory).
	for _, tc := range []struct {
		name    string
		cred    s3Cred
		hdr     map[string]string
		wantTyp string
	}{
		{"prec-cas", env.adminKey, nil, "cas"},
		{"prec-ft", ftKey, nil, "filetree"},
		{"prec-mem", ftKey, map[string]string{"X-Snowy-Storage-Type": "memory"}, "memory"},
	} {
		r, b := env.doSignedRawS3(tc.cred, http.MethodPut, "/"+tc.name, nil, tc.hdr)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("CreateBucket(%s) = %d %s", tc.name, r.StatusCode, string(b))
		}
		var detail struct {
			StorageType string `json:"storage_type"`
			MaxBytes    int64  `json:"max_bytes"`
			MaxObjects  int64  `json:"max_objects"`
		}
		env.doControlJSON(http.MethodGet, "/snowy/api/v1/buckets/"+tc.name, env.adminToken, nil, http.StatusOK, &detail)
		if detail.StorageType != tc.wantTyp || detail.MaxBytes != 1024*1024 || detail.MaxObjects != 50 {
			t.Fatalf("bucket %s detail = %+v, want type=%s quotas=(1MiB,50)", tc.name, detail, tc.wantTyp)
		}
	}
}

func verifyBucketOpsBackend(t *testing.T, env *testEnv, kind storage.StorageType) {
	t.Helper()
	ctx := t.Context()
	bucket := fmt.Sprintf("bkt-ops-%s", kind)

	kindKey := env.createKey(env.adminToken, map[string]any{
		"name": fmt.Sprintf("key-%s", kind), "grants": "inherit", "default_bucket_type": string(kind),
	})
	h := newS3Helper(t, env.s3Client(kindKey))

	h.mustCreateBucket(bucket)
	_, err := h.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusConflict, "")

	if _, err := h.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("HeadBucket(%q): %v", bucket, err)
	}
	listOut, err := h.client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil || !slices.Contains(sdkBucketNames(listOut.Buckets), bucket) {
		t.Fatalf("ListBuckets missing %q (err=%v)", bucket, err)
	}
	if _, err := h.client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("GetBucketLocation(%q): %v", bucket, err)
	}
	ownOut, err := h.client.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{Bucket: aws.String(bucket)})
	if err != nil || ownOut.OwnershipControls == nil || len(ownOut.OwnershipControls.Rules) != 1 ||
		ownOut.OwnershipControls.Rules[0].ObjectOwnership != types.ObjectOwnershipBucketOwnerEnforced {
		t.Fatalf("unexpected OwnershipControls: (%+v, %v)", ownOut, err)
	}
	_, err = h.client.PutBucketAcl(ctx, &s3.PutBucketAclInput{Bucket: aws.String(bucket), ACL: types.BucketCannedACLPublicRead})
	assertS3Error(t, err, http.StatusBadRequest, "AccessControlListNotSupported")

	verOut, err := h.client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(bucket)})
	if err != nil || verOut.Status != "" {
		t.Fatalf("GetBucketVersioning = (%q, %v), want empty", verOut.Status, err)
	}

	h.mustPut(bucket, "sentinel.txt", []byte("hold-bucket"))
	_, err = h.client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusConflict, "BucketNotEmpty")

	h.mustDelete(bucket, "sentinel.txt")
	h.mustDeleteBucket(bucket)
	_, err = h.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "")
}

func TestS3ObjectLifecycleAndListingsAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	client := env.s3Client(env.adminKey)
	md5Client := env.s3Client(env.adminKey, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	})

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		bucket := fmt.Sprintf("obj-life-%s", kind)
		env.createBucketCP(env.adminToken, bucket, kind)
		h := newS3Helper(t, client)
		md5H := newS3Helper(t, md5Client)

		etag := verifyObjectCRUDAndRanges(t, h, md5H, kind, bucket)
		verifyConditionalGetsAndSelfCopy(t, env, h, bucket, etag)
		verifyListingV1AndV2(t, env, h, bucket)
	})
}

func verifyObjectCRUDAndRanges(t *testing.T, h, md5H *s3Helper, kind storage.StorageType, bucket string) string {
	t.Helper()

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	putOut := md5H.mustPut(bucket, "docs/report.txt", payload, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/plain; charset=utf-8")
		in.ContentMD5 = aws.String(computeMD5B64(payload))
		in.Metadata = map[string]string{"author": "alice", "env": "integration"}
	})
	etag := aws.ToString(putOut.ETag)
	if etag == "" {
		t.Fatal("PutObject returned empty ETag")
	}

	_, err := md5H.client.PutObject(h.ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("docs/bad-md5.txt"),
		Body: bytes.NewReader(payload), ContentMD5: aws.String(computeMD5B64([]byte("wrong-bytes"))),
	})
	assertS3Error(t, err, http.StatusBadRequest, "BadDigest")

	headOut := h.mustHead(bucket, "docs/report.txt")
	if aws.ToInt64(headOut.ContentLength) != int64(len(payload)) ||
		aws.ToString(headOut.ContentType) != "text/plain; charset=utf-8" ||
		aws.ToString(headOut.ETag) != etag ||
		headOut.Metadata["author"] != "alice" || headOut.Metadata["env"] != "integration" {
		t.Fatalf("HeadObject mismatch: cl=%d ct=%q etag=%q meta=%v", aws.ToInt64(headOut.ContentLength), aws.ToString(headOut.ContentType), aws.ToString(headOut.ETag), headOut.Metadata)
	}

	wantDisp := `attachment; filename="report.txt"`
	getOut, gotBody := h.mustGet(bucket, "docs/report.txt", func(in *s3.GetObjectInput) {
		in.ResponseContentDisposition = aws.String(wantDisp)
	})
	if !bytes.Equal(gotBody, payload) || aws.ToString(getOut.ContentDisposition) != wantDisp {
		t.Fatalf("GetObject mismatch: disp=%q", aws.ToString(getOut.ContentDisposition))
	}

	rangeOut, rangeBody := h.mustGet(bucket, "docs/report.txt", func(in *s3.GetObjectInput) {
		in.Range = aws.String("bytes=10-25")
	})
	wantCR := fmt.Sprintf("bytes 10-25/%d", len(payload))
	if !bytes.Equal(rangeBody, payload[10:26]) || aws.ToString(rangeOut.ContentRange) != wantCR {
		t.Fatalf("Range GET mismatch: body=%q cr=%q", rangeBody, aws.ToString(rangeOut.ContentRange))
	}
	_, err = h.client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("docs/report.txt"), Range: aws.String("bytes=999999-1000000"),
	})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

	// Unicode & uncleaned double-slash keys.
	unicodeKey := "日本語/café-🚀.txt"
	h.mustPut(bucket, unicodeKey, []byte("unicode-payload-ok"))
	if string(h.mustGetBytes(bucket, unicodeKey)) != "unicode-payload-ok" {
		t.Fatal("unicode payload mismatch")
	}

	doubleSlashKey := "raw//nested/file.txt"
	_, dsErr := h.client.PutObject(h.ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(doubleSlashKey), Body: strings.NewReader("double-slash-data"),
	})
	if kind == storage.StorageFiletree {
		assertS3Error(t, dsErr, http.StatusBadRequest, "InvalidKey")
	} else {
		if dsErr != nil || string(h.mustGetBytes(bucket, doubleSlashKey)) != "double-slash-data" {
			t.Fatalf("double-slash round-trip failed on %s: err=%v", kind, dsErr)
		}
	}

	return etag
}

func verifyConditionalGetsAndSelfCopy(t *testing.T, env *testEnv, h *s3Helper, bucket, etag string) {
	t.Helper()

	_ = h.mustGetBytes(bucket, "docs/report.txt", func(in *s3.GetObjectInput) { in.IfMatch = aws.String(etag) })
	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("docs/report.txt"), IfMatch: aws.String(`"00000000000000000000000000000000"`),
	})
	assertS3Error(t, err, http.StatusPreconditionFailed, "")

	// 304 Not Modified via both If-None-Match and If-Modified-Since MUST include ETag and Last-Modified.
	future := time.Now().UTC().Add(time.Hour).Format(http.TimeFormat)
	for _, hdr := range []map[string]string{{"If-None-Match": etag}, {"If-Modified-Since": future}} {
		resp, _ := env.doSignedRawS3(env.adminKey, http.MethodGet, "/"+bucket+"/docs/report.txt", nil, hdr)
		if resp.StatusCode != http.StatusNotModified || resp.Header.Get("ETag") != etag || resp.Header.Get("Last-Modified") == "" {
			t.Fatalf("304 headers=%v got (%d, etag=%q, lm=%q)", hdr, resp.StatusCode, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"))
		}
	}

	// PutObject If-Match on missing key returns 404 NoSuchKey.
	for _, ifm := range []string{"*", `"badetag"`} {
		resp, body := env.doSignedRawS3(env.adminKey, http.MethodPut, "/"+bucket+"/missing-ifmatch.txt", []byte("abc"), map[string]string{"If-Match": ifm})
		assertRawS3Error(t, resp, body, http.StatusNotFound, "NoSuchKey")
	}

	// Intra-kind CopyObject COPY, REPLACE, and self-copy COPY rejection vs REPLACE success.
	copySrc := bucket + "/" + url.PathEscape("docs/report.txt")
	h.mustCopy(bucket, "copies/preserved.txt", copySrc)
	if h.mustHead(bucket, "copies/preserved.txt").Metadata["author"] != "alice" {
		t.Fatal("COPY did not preserve metadata")
	}

	h.mustCopy(bucket, "copies/replaced.txt", copySrc, func(in *s3.CopyObjectInput) {
		in.MetadataDirective = types.MetadataDirectiveReplace
		in.ContentType = aws.String("application/json")
		in.Metadata = map[string]string{"owner": "bob"}
	})
	repHead := h.mustHead(bucket, "copies/replaced.txt")
	if aws.ToString(repHead.ContentType) != "application/json" || repHead.Metadata["owner"] != "bob" || repHead.Metadata["author"] != "" {
		t.Fatalf("REPLACE metadata unexpected: ct=%q meta=%v", aws.ToString(repHead.ContentType), repHead.Metadata)
	}

	_, err = h.client.CopyObject(h.ctx, &s3.CopyObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("copies/replaced.txt"), CopySource: aws.String(bucket + "/copies/replaced.txt"),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidRequest")
	h.mustCopy(bucket, "copies/replaced.txt", bucket+"/copies/replaced.txt", func(in *s3.CopyObjectInput) {
		in.MetadataDirective = types.MetadataDirectiveReplace
		in.Metadata = map[string]string{"foo": "bar"}
	})

	// DeleteObject (idempotent).
	h.mustDelete(bucket, "copies/preserved.txt")
	h.mustDelete(bucket, "copies/preserved.txt")
	h.assertNotFound(bucket, "copies/preserved.txt")
}

func verifyListingV1AndV2(t *testing.T, env *testEnv, h *s3Helper, bucket string) {
	t.Helper()

	for _, k := range []string{
		"list/alpha/1.txt", "list/alpha/2.txt", "list/beta/space + key.txt",
		"list/item-a.txt", "list/item-b.txt", "list/item-c.txt",
	} {
		h.mustPut(bucket, k, []byte(k))
	}

	v2Keys, v2Prefixes, v2Pages := collectListV2Pages(t, h, bucket, "list/", "/", 2)
	wantKeys := []string{"list/item-a.txt", "list/item-b.txt", "list/item-c.txt"}
	wantPrefixes := []string{"list/alpha/", "list/beta/"}
	if v2Pages < 2 || !slices.Equal(v2Keys, wantKeys) || !slices.Equal(v2Prefixes, wantPrefixes) {
		t.Fatalf("ListObjectsV2 pages=%d keys=%v prefixes=%v", v2Pages, v2Keys, v2Prefixes)
	}

	encV2, err := h.client.ListObjectsV2(h.ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String(bucket), Prefix: aws.String("list/beta/"), EncodingType: types.EncodingTypeUrl,
	})
	if err != nil || encV2.EncodingType != types.EncodingTypeUrl || len(encV2.Contents) != 1 ||
		aws.ToString(encV2.Contents[0].Key) != "list/beta/space%20%2B%20key.txt" {
		t.Fatalf("ListObjectsV2 url encoding = (%+v, %v)", encV2, err)
	}

	// Empty continuation-token echoed vs omitted.
	resp, body := env.doSignedRawS3(env.adminKey, http.MethodGet, "/"+bucket+"?list-type=2&continuation-token=", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<ContinuationToken></ContinuationToken>") {
		t.Fatalf("ListObjectsV2 empty token = (%d, %s)", resp.StatusCode, string(body))
	}
	resp, body = env.doSignedRawS3(env.adminKey, http.MethodGet, "/"+bucket+"?list-type=2", nil, nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "<ContinuationToken>") {
		t.Fatalf("ListObjectsV2 omitted token should not echo tag: (%d, %s)", resp.StatusCode, string(body))
	}

	// ListObjects v1 pagination + NextMarker at CommonPrefix boundary (max-keys=1).
	v1Keys, v1Prefixes := collectListV1Pages(t, h, bucket, "list/", "/", 2)
	if !slices.Equal(v1Keys, wantKeys) || !slices.Equal(v1Prefixes, wantPrefixes) {
		t.Fatalf("ListObjects v1 keys=%v prefixes=%v", v1Keys, v1Prefixes)
	}
	v1Step1, err := h.client.ListObjects(h.ctx, &s3.ListObjectsInput{
		Bucket: aws.String(bucket), Prefix: aws.String("list/"), Delimiter: aws.String("/"), MaxKeys: aws.Int32(1),
	})
	if err != nil || !aws.ToBool(v1Step1.IsTruncated) || aws.ToString(v1Step1.NextMarker) != "list/alpha/" {
		t.Fatalf("ListObjects v1 NextMarker at CommonPrefix = (%+v, %v)", v1Step1, err)
	}

	delOut, err := h.client.DeleteObjects(h.ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("list/item-a.txt")}, {Key: aws.String("list/item-b.txt")}}},
	})
	if err != nil || len(delOut.Errors) != 0 || len(delOut.Deleted) != 2 {
		t.Fatalf("DeleteObjects = (%+v, %v)", delOut, err)
	}
}

func collectListV2Pages(t *testing.T, h *s3Helper, bucket, prefix, delim string, maxKeys int32) ([]string, []string, int) {
	t.Helper()
	var keys, prefixes []string
	var tok *string
	pages := 0
	for {
		pages++
		out, err := h.client.ListObjectsV2(h.ctx, &s3.ListObjectsV2Input{
			Bucket: aws.String(bucket), Prefix: aws.String(prefix), Delimiter: aws.String(delim), MaxKeys: aws.Int32(maxKeys), ContinuationToken: tok,
		})
		if err != nil {
			t.Fatalf("ListObjectsV2 page %d: %v", pages, err)
		}
		for _, obj := range out.Contents {
			keys = append(keys, aws.ToString(obj.Key))
		}
		for _, cp := range out.CommonPrefixes {
			prefixes = append(prefixes, aws.ToString(cp.Prefix))
		}
		if !aws.ToBool(out.IsTruncated) {
			return keys, prefixes, pages
		}
		tok = out.NextContinuationToken
		if aws.ToString(tok) == "" || pages > 10 {
			t.Fatalf("ListObjectsV2 pagination stalled at page %d", pages)
		}
	}
}

func collectListV1Pages(t *testing.T, h *s3Helper, bucket, prefix, delim string, maxKeys int32) ([]string, []string) {
	t.Helper()
	var keys, prefixes []string
	var marker *string
	for pages := 1; ; pages++ {
		out, err := h.client.ListObjects(h.ctx, &s3.ListObjectsInput{
			Bucket: aws.String(bucket), Prefix: aws.String(prefix), Delimiter: aws.String(delim),
			MaxKeys: aws.Int32(maxKeys), Marker: marker, EncodingType: types.EncodingTypeUrl,
		})
		if err != nil {
			t.Fatalf("ListObjects v1 page %d: %v", pages, err)
		}
		for _, obj := range out.Contents {
			keys = append(keys, aws.ToString(obj.Key))
		}
		for _, cp := range out.CommonPrefixes {
			prefixes = append(prefixes, aws.ToString(cp.Prefix))
		}
		if !aws.ToBool(out.IsTruncated) {
			return keys, prefixes
		}
		marker = out.NextMarker
		if aws.ToString(marker) == "" || pages > 10 {
			t.Fatalf("ListObjects v1 pagination stalled at page %d", pages)
		}
	}
}

type chunkedCaptureTransport struct {
	base     http.RoundTripper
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

	env := startTestServer(t, withTLS(), withPersistentSecretKey())
	capture := &chunkedCaptureTransport{base: env.httpClient.Transport}
	h := env.s3(env.s3ClientWithTransport(env.adminKey, capture))

	for _, kind := range allStorageTypes {
		env.createBucketCP(env.adminToken, "xkind-"+string(kind), kind)
	}

	verifyCrossKindCopy(t, h)
	verifyStreamingChecksums(t, h, capture)

	_, err := h.client.PutObject(h.ctx, &s3.PutObjectInput{
		Bucket: aws.String("xkind-cas"), Key: aws.String("checksums/bad-crc32.bin"),
		Body: bytes.NewReader([]byte("checksum-mismatch-body")), ChecksumCRC32: aws.String("AAAAAA=="),
	})
	assertS3Error(t, err, http.StatusBadRequest, "BadDigest")
}

func verifyCrossKindCopy(t *testing.T, h *s3Helper) {
	t.Helper()

	orig := deterministicBytes(32*1024+13, 7)
	h.mustPut("xkind-cas", "seed.bin", orig, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("application/octet-stream")
		in.Metadata = map[string]string{"stage": "cas"}
	})

	hops := []struct {
		srcBucket, srcKey, dstBucket, dstKey, stageMeta string
		replace                                         bool
	}{
		{"xkind-cas", "seed.bin", "xkind-filetree", "from-cas.bin", "cas", false},
		{"xkind-filetree", "from-cas.bin", "xkind-memory", "from-ft.bin", "memory", true},
		{"xkind-memory", "from-ft.bin", "xkind-cas", "roundtrip.bin", "memory", false},
	}
	for _, hop := range hops {
		h.mustCopy(hop.dstBucket, hop.dstKey, hop.srcBucket+"/"+hop.srcKey, func(in *s3.CopyObjectInput) {
			if hop.replace {
				in.MetadataDirective = types.MetadataDirectiveReplace
				in.ContentType = aws.String("application/x-snowy")
				in.Metadata = map[string]string{"stage": hop.stageMeta}
			}
		})
		getOut, got := h.mustGet(hop.dstBucket, hop.dstKey)
		if !bytes.Equal(got, orig) || getOut.Metadata["stage"] != hop.stageMeta {
			t.Fatalf("cross-kind copy %s -> %s mismatch: stage=%q", hop.srcBucket, hop.dstBucket, getOut.Metadata["stage"])
		}
	}
}

func verifyStreamingChecksums(t *testing.T, h *s3Helper, capture *chunkedCaptureTransport) {
	t.Helper()

	algCases := []struct {
		sdkAlg     types.ChecksumAlgorithm
		storageAlg storage.ChecksumAlgorithm
		trailer    string
	}{
		{types.ChecksumAlgorithmCrc32, storage.ChecksumCRC32, "x-amz-checksum-crc32"},
		{types.ChecksumAlgorithmCrc32c, storage.ChecksumCRC32C, "x-amz-checksum-crc32c"},
		{types.ChecksumAlgorithmSha1, storage.ChecksumSHA1, "x-amz-checksum-sha1"},
		{types.ChecksumAlgorithmSha256, storage.ChecksumSHA256, "x-amz-checksum-sha256"},
		{types.ChecksumAlgorithmCrc64nvme, storage.ChecksumCRC64NVME, "x-amz-checksum-crc64nvme"},
	}

	streamData := deterministicBytes(70*1024+19, 42)
	for _, kind := range allStorageTypes {
		bucket := "xkind-" + string(kind)
		for _, tc := range algCases {
			t.Run(fmt.Sprintf("%s/%s", kind, tc.storageAlg), func(t *testing.T) {
				subH := h.withT(t)
				key := fmt.Sprintf("checksums/%s.bin", strings.ToLower(string(tc.storageAlg)))
				putOut, err := subH.client.PutObject(subH.ctx, &s3.PutObjectInput{
					Bucket: aws.String(bucket), Key: aws.String(key),
					Body: io.NopCloser(bytes.NewReader(streamData)), ContentLength: aws.Int64(int64(len(streamData))),
					ChecksumAlgorithm: tc.sdkAlg,
				})
				if err != nil {
					t.Fatalf("PutObject streaming %s on %s: %v", tc.storageAlg, kind, err)
				}
				wire := capture.last()
				if !strings.Contains(wire.contentEncoding, "aws-chunked") ||
					wire.contentSHA256 != "STREAMING-UNSIGNED-PAYLOAD-TRAILER" ||
					!strings.EqualFold(wire.trailer, tc.trailer) ||
					wire.decodedLen != fmt.Sprintf("%d", len(streamData)) {
					t.Fatalf("unexpected streaming wire headers: %+v", wire)
				}
				if gotSum := checksumsFromPut(putOut).value(tc.storageAlg); gotSum != computeChecksumB64(tc.storageAlg, streamData) {
					t.Fatalf("returned %s checksum = %q", tc.storageAlg, gotSum)
				}
				if !bytes.Equal(subH.mustGetBytes(bucket, key), streamData) {
					t.Fatalf("streaming checksum payload mismatch on %s/%s", kind, tc.storageAlg)
				}
			})
		}
	}
}

func TestS3MultipartLifecycleAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	client := env.s3Client(env.adminKey)

	const fiveMiB = 5 << 20
	part1Data := deterministicBytes(fiveMiB, 1)
	sourceData := deterministicBytes(fiveMiB+4096, 2)
	part3Data := deterministicBytes(2048, 3)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyMultipartBackend(t, env, newS3Helper(t, client), kind, part1Data, sourceData, part3Data)
	})
}

func verifyMultipartBackend(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType, part1Data, sourceData, part3Data []byte) {
	t.Helper()
	const fiveMiB = 5 << 20
	const copyStart, copyEnd = 1024, 1024 + fiveMiB - 1
	part2Expected := sourceData[copyStart : copyEnd+1]

	bucket := fmt.Sprintf("mpu-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)
	h.mustPut(bucket, "copy-source.bin", sourceData)

	createOut, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("assembled/archive.bin"),
		ContentType: aws.String("application/x-tar"), Metadata: map[string]string{"origin": "multipart"},
	})
	if err != nil || aws.ToString(createOut.UploadId) == "" {
		t.Fatalf("CreateMultipartUpload = (%+v, %v)", createOut, err)
	}
	uploadID := aws.ToString(createOut.UploadId)

	listUploadsOut, err := h.client.ListMultipartUploads(h.ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(bucket)})
	if err != nil || len(listUploadsOut.Uploads) != 1 || aws.ToString(listUploadsOut.Uploads[0].UploadId) != uploadID {
		t.Fatalf("ListMultipartUploads = (%+v, %v)", listUploadsOut, err)
	}

	up1, err := h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("assembled/archive.bin"),
		UploadId: aws.String(uploadID), PartNumber: aws.Int32(1), Body: bytes.NewReader(part1Data),
	})
	if err != nil {
		t.Fatalf("UploadPart 1: %v", err)
	}
	up2, err := h.client.UploadPartCopy(h.ctx, &s3.UploadPartCopyInput{
		Bucket: aws.String(bucket), Key: aws.String("assembled/archive.bin"),
		UploadId: aws.String(uploadID), PartNumber: aws.Int32(2),
		CopySource: aws.String(bucket + "/copy-source.bin"), CopySourceRange: aws.String(fmt.Sprintf("bytes=%d-%d", copyStart, copyEnd)),
	})
	if err != nil {
		t.Fatalf("UploadPartCopy 2: %v", err)
	}
	up3, err := h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("assembled/archive.bin"),
		UploadId: aws.String(uploadID), PartNumber: aws.Int32(3), Body: bytes.NewReader(part3Data),
	})
	if err != nil {
		t.Fatalf("UploadPart 3: %v", err)
	}

	// Out-of-bounds UploadPartCopy range -> 416 InvalidRange.
	_, err = h.client.UploadPartCopy(h.ctx, &s3.UploadPartCopyInput{
		Bucket: aws.String(bucket), Key: aws.String("assembled/archive.bin"),
		UploadId: aws.String(uploadID), PartNumber: aws.Int32(4),
		CopySource: aws.String(bucket + "/copy-source.bin"), CopySourceRange: aws.String("bytes=0-99999999"),
	})
	assertS3Error(t, err, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")

	partsOut, err := h.client.ListParts(h.ctx, &s3.ListPartsInput{
		Bucket: aws.String(bucket), Key: aws.String("assembled/archive.bin"), UploadId: aws.String(uploadID),
	})
	if err != nil || len(partsOut.Parts) != 3 ||
		aws.ToInt64(partsOut.Parts[0].Size) != int64(len(part1Data)) ||
		aws.ToInt64(partsOut.Parts[1].Size) != int64(len(part2Expected)) ||
		aws.ToInt64(partsOut.Parts[2].Size) != int64(len(part3Data)) {
		t.Fatalf("ListParts = (%+v, %v)", partsOut, err)
	}

	// CompleteMultipartUpload with If-Match: * on missing key returns 404 NoSuchKey.
	_, err = h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("assembled/archive.bin"), UploadId: aws.String(uploadID),
		IfMatch: aws.String("*"),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: up1.ETag},
			{PartNumber: aws.Int32(2), ETag: up2.CopyPartResult.ETag},
			{PartNumber: aws.Int32(3), ETag: up3.ETag},
		}},
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")

	compOut, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("assembled/archive.bin"), UploadId: aws.String(uploadID),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: up1.ETag},
			{PartNumber: aws.Int32(2), ETag: up2.CopyPartResult.ETag},
			{PartNumber: aws.Int32(3), ETag: up3.ETag},
		}},
	})
	if err != nil || !strings.HasSuffix(strings.Trim(aws.ToString(compOut.ETag), `"`), "-3") {
		t.Fatalf("CompleteMultipartUpload = (%+v, %v)", compOut, err)
	}

	expectedFull := append(append(append([]byte(nil), part1Data...), part2Expected...), part3Data...)
	getOut, gotBytes := h.mustGet(bucket, "assembled/archive.bin")
	if !bytes.Equal(gotBytes, expectedFull) || aws.ToString(getOut.ContentType) != "application/x-tar" || getOut.Metadata["origin"] != "multipart" {
		t.Fatalf("assembled object mismatch: len=%d ct=%q meta=%v", len(gotBytes), aws.ToString(getOut.ContentType), getOut.Metadata)
	}

	verifyAbortMultipartLifecycle(t, h, bucket)
}

func verifyAbortMultipartLifecycle(t *testing.T, h *s3Helper, bucket string) {
	t.Helper()
	abortCreate, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("aborted/upload.bin"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload for abort: %v", err)
	}
	if _, err := h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("aborted/upload.bin"),
		UploadId: abortCreate.UploadId, PartNumber: aws.Int32(1), Body: strings.NewReader("staged-before-abort"),
	}); err != nil {
		t.Fatalf("UploadPart before abort: %v", err)
	}
	if _, err := h.client.AbortMultipartUpload(h.ctx, &s3.AbortMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("aborted/upload.bin"), UploadId: abortCreate.UploadId,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	_, err = h.client.ListParts(h.ctx, &s3.ListPartsInput{
		Bucket: aws.String(bucket), Key: aws.String("aborted/upload.bin"), UploadId: abortCreate.UploadId,
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchUpload")
}

func TestS3VirtualHostedRouting(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withConfig(func(c *server.Config) {
		c.HTTP.S3Domain = "s3.snowy.test"
		c.HTTP.TrustedProxies = []string{"127.0.0.1/8"}
	}))
	vhClient := env.s3VirtualHostClient(env.adminKey)

	for _, bucket := range []string{"vh-simple", "my.dotted.bucket"} {
		t.Run(bucket, func(t *testing.T) {
			h := newS3Helper(t, vhClient)
			h.mustCreateBucket(bucket)
			if _, err := h.client.HeadBucket(h.ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)}); err != nil {
				t.Fatalf("virtual-host HeadBucket(%q): %v", bucket, err)
			}

			body := []byte("virtual-hosted-payload-" + bucket)
			h.mustPut(bucket, "models/weights.bin", body)
			if keys := h.mustListV2Keys(bucket); !slices.Equal(keys, []string{"models/weights.bin"}) {
				t.Fatalf("virtual-host ListObjectsV2 = %v", keys)
			}
			if !bytes.Equal(h.mustGetBytes(bucket, "models/weights.bin"), body) {
				t.Fatal("virtual-host GetObject body mismatch")
			}
			h.mustDelete(bucket, "models/weights.bin")
			h.mustDeleteBucket(bucket)
		})
	}

	// E2E: X-Forwarded-Proto: https from trusted proxy sets https:// in virtual-hosted CompleteMultipartUpload <Location>.
	verifyVirtualHostForwardedProtoLocation(t, env)
}

func verifyVirtualHostForwardedProtoLocation(t *testing.T, env *testEnv) {
	t.Helper()
	const bucket = "vh-loc"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	vhHost := fmt.Sprintf("%s.%s:%s", bucket, env.s3Domain, env.port)

	for _, tc := range []struct {
		name       string
		fwdProto   string
		wantScheme string
	}{
		{"direct-http", "", "http://"},
		{"trusted-proxy-https", "https", "https://"},
	} {
		hdrs := map[string]string{"Host": vhHost}
		if tc.fwdProto != "" {
			hdrs["X-Forwarded-Proto"] = tc.fwdProto
		}
		key := "mp-" + tc.name + ".bin"
		initResp, initBody := env.doSignedRawS3(env.adminKey, http.MethodPost, "/"+key+"?uploads", nil, hdrs)
		if initResp.StatusCode != http.StatusOK {
			t.Fatalf("%s CreateMultipartUpload = %d %s", tc.name, initResp.StatusCode, string(initBody))
		}
		var initXML struct {
			UploadID string `xml:"UploadId"`
		}
		if err := xml.Unmarshal(initBody, &initXML); err != nil {
			t.Fatalf("unmarshal init: %v", err)
		}
		upResp, upBody := env.doSignedRawS3(env.adminKey, http.MethodPut, "/"+key+"?partNumber=1&uploadId="+url.QueryEscape(initXML.UploadID), []byte("part-body"), hdrs)
		if upResp.StatusCode != http.StatusOK {
			t.Fatalf("%s UploadPart = %d %s", tc.name, upResp.StatusCode, string(upBody))
		}
		compPayload := fmt.Appendf(nil, `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, upResp.Header.Get("ETag"))
		compResp, compBody := env.doSignedRawS3(env.adminKey, http.MethodPost, "/"+key+"?uploadId="+url.QueryEscape(initXML.UploadID), compPayload, hdrs)
		if compResp.StatusCode != http.StatusOK {
			t.Fatalf("%s CompleteMultipartUpload = %d %s", tc.name, compResp.StatusCode, string(compBody))
		}
		var compXML struct {
			Location string `xml:"Location"`
		}
		if err := xml.Unmarshal(compBody, &compXML); err != nil {
			t.Fatalf("unmarshal complete: %v", err)
		}
		wantPrefix := tc.wantScheme + vhHost + "/" + key
		if compXML.Location != wantPrefix {
			t.Fatalf("%s Location = %q, want %q", tc.name, compXML.Location, wantPrefix)
		}
	}
}

func TestS3PresignedURLsAndBrowserPostUpload(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	h := env.s3(env.s3Client(env.adminKey))

	const bucket = "presign-post-bkt"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name": bucket, "storage_type": "cas", "max_bytes": 1024,
	}, http.StatusCreated, nil)

	verifyPresignedOperationsAndRejections(t, env, h, bucket)
	verifyBrowserPostUploadsAndQuota(t, env, h, bucket)
}

func verifyPresignedOperationsAndRejections(t *testing.T, env *testEnv, h *s3Helper, bucket string) {
	t.Helper()
	presigner := s3.NewPresignClient(h.client)
	putPayload := []byte("uploaded-via-presigned-put")

	// 1. Presigned PUT, GET (with response override), HEAD, DELETE.
	pPut, err := presigner.PresignPutObject(h.ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("presigned/item.txt")}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignPutObject: %v", err)
	}
	putResp, putBody := env.doRawHTTP(pPut.Method, pPut.URL, putPayload, firstHeaderValues(pPut.SignedHeader))
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT = %d %s", putResp.StatusCode, string(putBody))
	}

	wantDisp := `attachment; filename="item.txt"`
	pGet, err := presigner.PresignGetObject(h.ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("presigned/item.txt"), ResponseContentDisposition: aws.String(wantDisp),
	}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignGetObject: %v", err)
	}
	getResp, gotData := env.doRawHTTP(pGet.Method, pGet.URL, nil, nil)
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(gotData, putPayload) || getResp.Header.Get("Content-Disposition") != wantDisp {
		t.Fatalf("presigned GET mismatch: status=%d disp=%q", getResp.StatusCode, getResp.Header.Get("Content-Disposition"))
	}

	pHead, err := presigner.PresignHeadObject(h.ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("presigned/item.txt")}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignHeadObject: %v", err)
	}
	headResp, _ := env.doRawHTTP(pHead.Method, pHead.URL, nil, nil)
	if headResp.StatusCode != http.StatusOK || headResp.ContentLength != int64(len(putPayload)) {
		t.Fatalf("presigned HEAD = %d cl=%d", headResp.StatusCode, headResp.ContentLength)
	}

	// Expired & signature-tampered presigned URLs -> 403 rejection.
	expResp, expBody := env.doRawHTTP(http.MethodGet, signExpiredPresignedGetURL(t, env.baseURL, bucket, "presigned/item.txt", env.adminKey), nil, nil)
	assertRawS3Error(t, expResp, expBody, http.StatusForbidden, "AccessDenied")

	tamperedURL := tamperPresignedSignature(t, pGet.URL)
	tampResp, tampBody := env.doRawHTTP(http.MethodGet, tamperedURL, nil, nil)
	assertRawS3Error(t, tampResp, tampBody, http.StatusForbidden, "SignatureDoesNotMatch")

	// Presigned UploadPart -> CompleteMultipartUpload.
	initOut, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String("presigned/mp.bin")})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	pUp, err := presigner.PresignUploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("presigned/mp.bin"), UploadId: initOut.UploadId, PartNumber: aws.Int32(1),
	}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignUploadPart: %v", err)
	}
	upResp, upBody := env.doRawHTTP(pUp.Method, pUp.URL, []byte("presigned-part-1"), firstHeaderValues(pUp.SignedHeader))
	if upResp.StatusCode != http.StatusOK || upResp.Header.Get("ETag") == "" {
		t.Fatalf("presigned UploadPart = %d %s", upResp.StatusCode, string(upBody))
	}
	if _, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("presigned/mp.bin"), UploadId: initOut.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: aws.String(upResp.Header.Get("ETag"))}}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload presigned part: %v", err)
	}
	if string(h.mustGetBytes(bucket, "presigned/mp.bin")) != "presigned-part-1" {
		t.Fatal("presigned multipart payload mismatch")
	}

	// Presigned DeleteObject removes the item.
	pDel, err := presigner.PresignDeleteObject(h.ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String("presigned/item.txt")}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignDeleteObject: %v", err)
	}
	if delResp, delBody := env.doRawHTTP(pDel.Method, pDel.URL, nil, nil); delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("presigned DELETE = %d %s", delResp.StatusCode, string(delBody))
	}
	h.assertNotFound(bucket, "presigned/item.txt")
}

func verifyBrowserPostUploadsAndQuota(t *testing.T, env *testEnv, h *s3Helper, bucket string) {
	t.Helper()
	postPayload := []byte("hello-browser-post-upload")

	// 1. 201 Created with ${filename} path-traversal sanitization.
	postResp, postBody := env.doBrowserPost(env.adminKey, bucket, "uploads/${filename}", postPayload, browserPostOptions{
		Filename:        "../../evil/hello.txt",
		OmitAutoKeyCond: true,
		Fields:          map[string]string{"Content-Type": "text/plain", "success_action_status": "201"},
		Conditions:      []any{[]any{"starts-with", "$key", "uploads/"}, []any{"content-length-range", 1, 4096}},
	})
	if postResp.StatusCode != http.StatusCreated {
		t.Fatalf("browser POST 201 = %d %s", postResp.StatusCode, string(postBody))
	}
	var postXML struct{ Bucket, Key, ETag string }
	if err := xml.Unmarshal(postBody, &postXML); err != nil || postXML.Bucket != bucket || postXML.Key != "uploads/hello.txt" || postXML.ETag == "" {
		t.Fatalf("unexpected PostResponse: (%+v, %v)", postXML, err)
	}
	getOut, gotBody := h.mustGet(bucket, "uploads/hello.txt")
	if !bytes.Equal(gotBody, postPayload) || aws.ToString(getOut.ContentType) != "text/plain" {
		t.Fatalf("browser POST object mismatch: ct=%q", aws.ToString(getOut.ContentType))
	}

	// 2. success_action_redirect -> 303 See Other preserving existing query params + bucket, key, etag.
	redirResp, redirBody := env.doBrowserPost(env.adminKey, bucket, "redir.txt", []byte("ok"), browserPostOptions{
		Fields: map[string]string{"success_action_redirect": "https://app.example.test/done?tab=1"},
	})
	if redirResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("browser POST redirect = %d %s", redirResp.StatusCode, string(redirBody))
	}
	loc, err := url.Parse(redirResp.Header.Get("Location"))
	if err != nil || loc.Query().Get("tab") != "1" || loc.Query().Get("bucket") != bucket ||
		loc.Query().Get("key") != "redir.txt" || loc.Query().Get("etag") == "" {
		t.Fatalf("redirect Location = %q", redirResp.Header.Get("Location"))
	}

	// 3. File part before policy -> 400 InvalidPolicyDocument.
	badResp, badBody := env.doBrowserPost(env.adminKey, bucket, "late.txt", []byte("too-early"), browserPostOptions{FileFirst: true})
	assertRawS3Error(t, badResp, badBody, http.StatusBadRequest, "InvalidPolicyDocument")

	// 4. Exceeding bucket max_bytes quota -> 403 QuotaExceeded.
	quotaResp, quotaBody := env.doBrowserPost(env.adminKey, bucket, "too-big.bin", bytes.Repeat([]byte("Z"), 2048), browserPostOptions{
		Conditions: []any{[]any{"content-length-range", 0, 4096}},
	})
	assertRawS3Error(t, quotaResp, quotaBody, http.StatusForbidden, "QuotaExceeded")
}

func tamperPresignedSignature(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse presigned URL: %v", err)
	}
	q := u.Query()
	sig := q.Get("X-Amz-Signature")
	if len(sig) != 64 {
		t.Fatalf("unexpected X-Amz-Signature length %d", len(sig))
	}
	flip := "0"
	if sig[0] == '0' {
		flip = "1"
	}
	q.Set("X-Amz-Signature", flip+sig[1:])
	u.RawQuery = q.Encode()
	return u.String()
}

func firstHeaderValues(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	return out
}

func TestS3ConcurrentSameBucketOperationsUnderRace(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey())
	client := env.s3Client(env.adminKey)
	h := env.s3(client)

	const bucket = "race-same-bkt"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	h.mustEnableVersioning(bucket)

	// 1. Concurrent versioned PutObject overwrites on the same key.
	const writers = 6
	versionIDs := make([]string, writers)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			out, err := client.PutObject(t.Context(), &s3.PutObjectInput{
				Bucket: aws.String(bucket), Key: aws.String("shared.txt"),
				Body: strings.NewReader(fmt.Sprintf("writer-%d", i)),
			})
			if err != nil {
				t.Errorf("concurrent PutObject %d: %v", i, err)
				return
			}
			versionIDs[i] = aws.ToString(out.VersionId)
		})
	}
	wg.Wait()
	seen := make(map[string]struct{}, writers)
	for _, vid := range versionIDs {
		if vid == "" {
			t.Fatal("empty VersionId on concurrent PutObject")
		}
		seen[vid] = struct{}{}
	}
	if len(seen) != writers {
		t.Fatalf("expected %d distinct version IDs, got %d", writers, len(seen))
	}

	// 2. Parallel UploadPart on the same uploadId + CompleteMultipartUpload.
	verifyConcurrentUploadPartsAndCompleteVsAbort(t, h, bucket)
}

func verifyConcurrentUploadPartsAndCompleteVsAbort(t *testing.T, h *s3Helper, bucket string) {
	t.Helper()
	parts := [][]byte{
		deterministicBytes(5<<20, 0x11),
		deterministicBytes(5<<20, 0x22),
		deterministicBytes(4096, 0x33),
	}
	initOut, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("parallel-mp.bin"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	completed := make([]types.CompletedPart, len(parts))
	var wg sync.WaitGroup
	for i, data := range parts {
		wg.Go(func() {
			partNum := int32(i + 1)
			up, upErr := h.client.UploadPart(h.ctx, &s3.UploadPartInput{
				Bucket: aws.String(bucket), Key: aws.String("parallel-mp.bin"),
				UploadId: initOut.UploadId, PartNumber: aws.Int32(partNum), Body: bytes.NewReader(data),
			})
			if upErr != nil {
				t.Errorf("parallel UploadPart %d: %v", partNum, upErr)
				return
			}
			completed[i] = types.CompletedPart{PartNumber: aws.Int32(partNum), ETag: up.ETag}
		})
	}
	wg.Wait()
	if _, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("parallel-mp.bin"), UploadId: initOut.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload parallel parts: %v", err)
	}
	wantAll := append(append(append([]byte(nil), parts[0]...), parts[1]...), parts[2]...)
	if !bytes.Equal(h.mustGetBytes(bucket, "parallel-mp.bin"), wantAll) {
		t.Fatal("parallel UploadPart assembled body mismatch")
	}

	// 3. Concurrent CompleteMultipartUpload vs AbortMultipartUpload on same uploadId (no 5xx, clean final state).
	raceInit, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("race-complete-abort.bin"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload race: %v", err)
	}
	racePart, err := h.client.UploadPart(h.ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("race-complete-abort.bin"),
		UploadId: raceInit.UploadId, PartNumber: aws.Int32(1), Body: strings.NewReader("race-payload"),
	})
	if err != nil {
		t.Fatalf("UploadPart race: %v", err)
	}
	var compErr, abortErr error
	start := make(chan struct{})
	var raceWG sync.WaitGroup
	raceWG.Go(func() {
		<-start
		_, compErr = h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String("race-complete-abort.bin"), UploadId: raceInit.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: racePart.ETag}}},
		})
	})
	raceWG.Go(func() {
		<-start
		_, abortErr = h.client.AbortMultipartUpload(h.ctx, &s3.AbortMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String("race-complete-abort.bin"), UploadId: raceInit.UploadId,
		})
	})
	close(start)
	raceWG.Wait()

	if compErr != nil {
		assertS3Error(t, compErr, http.StatusNotFound, "NoSuchUpload")
	}
	if abortErr != nil {
		assertS3Error(t, abortErr, http.StatusNotFound, "NoSuchUpload")
	}
	if compErr == nil && string(h.mustGetBytes(bucket, "race-complete-abort.bin")) != "race-payload" {
		t.Fatal("completed object payload mismatch after Complete vs Abort race")
	}
}

func TestS3RenameObjectAndRBAC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	adminClient := env.s3Client(env.adminKey)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyRenameObjectBackend(t, env, newS3Helper(t, adminClient), kind)
	})
}

func verifyRenameObjectBackend(t *testing.T, env *testEnv, adminH *s3Helper, kind storage.StorageType) {
	t.Helper()
	bucket := fmt.Sprintf("rename-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)

	payload := []byte("atomic-rename-payload-" + string(kind))
	putOut := adminH.mustPut(bucket, "staging/input.parquet", payload, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("application/vnd.apache.parquet")
		in.Metadata = map[string]string{"batch": "42"}
	})

	for _, tc := range []struct {
		suffix  string
		actions []string
	}{
		{"writeonly", []string{"read", "write", "list"}},
		{"deleteonly", []string{"read", "delete", "list"}},
	} {
		k := env.createKey(env.adminToken, map[string]any{
			"name":   fmt.Sprintf("rename-%s-%s", tc.suffix, kind),
			"grants": []map[string]any{{"bucket": bucket, "actions": tc.actions}},
		})
		_, err := env.s3Client(k).RenameObject(adminH.ctx, &s3.RenameObjectInput{
			Bucket: aws.String(bucket), Key: aws.String("final/output.parquet"), RenameSource: aws.String("staging/input.parquet"),
		})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	}

	renameKey := env.createKey(env.adminToken, map[string]any{
		"name":   fmt.Sprintf("rename-rw-%s", kind),
		"grants": []map[string]any{{"bucket": bucket, "actions": []string{"read", "write", "delete"}}},
	})
	renameClient := env.s3Client(renameKey)
	if _, err := renameClient.RenameObject(adminH.ctx, &s3.RenameObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("final/output.parquet"), RenameSource: aws.String("staging/input.parquet"),
	}); err != nil {
		t.Fatalf("RenameObject: %v", err)
	}
	adminH.assertNotFound(bucket, "staging/input.parquet")

	getOut, got := adminH.mustGet(bucket, "final/output.parquet")
	if !bytes.Equal(got, payload) || aws.ToString(getOut.ETag) != aws.ToString(putOut.ETag) ||
		aws.ToString(getOut.ContentType) != "application/vnd.apache.parquet" || getOut.Metadata["batch"] != "42" {
		t.Fatalf("renamed metadata mismatch: etag=%q ct=%q meta=%v", aws.ToString(getOut.ETag), aws.ToString(getOut.ContentType), getOut.Metadata)
	}

	adminH.mustPut(bucket, "staging/other.parquet", []byte("other"))
	_, err := renameClient.RenameObject(adminH.ctx, &s3.RenameObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("final/output.parquet"),
		RenameSource: aws.String("staging/other.parquet"), DestinationIfNoneMatch: aws.String("*"),
	})
	assertS3Error(t, err, http.StatusPreconditionFailed, "")

	_, err = renameClient.RenameObject(adminH.ctx, &s3.RenameObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("final/literal-dst"), RenameSource: aws.String("/missing-literal-src"),
	})
	if kind == storage.StorageFiletree {
		assertS3Error(t, err, http.StatusBadRequest, "InvalidKey")
	} else {
		assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")
	}
}

func TestBucketOwnershipControlsLifecycleAndRBAC(t *testing.T) {
	t.Parallel()
	env := startTestServer(t, withDefaultBucketType(storage.StorageCAS))
	adminClient := env.s3Client(env.adminKey)
	collab := env.createMember("collab-own", "member", "inherit")

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyOwnershipControlsBackend(t, env, adminClient, collab.Client, kind)
	})
}

func verifyOwnershipControlsBackend(t *testing.T, env *testEnv, adminClient, collabClient *s3.Client, kind storage.StorageType) {
	t.Helper()
	ctx := t.Context()
	bucket := fmt.Sprintf("own-life-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)
	env.upsertBucketGrant(env.adminToken, bucket, "collab-own", []string{"read", "write", "delete", "list"})

	assertOwnerEnforced := func() {
		t.Helper()
		got, err := adminClient.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{Bucket: aws.String(bucket)})
		if err != nil || got.OwnershipControls == nil || len(got.OwnershipControls.Rules) != 1 ||
			got.OwnershipControls.Rules[0].ObjectOwnership != types.ObjectOwnershipBucketOwnerEnforced {
			t.Fatalf("OwnershipControls = (%+v, %v), want BucketOwnerEnforced", got, err)
		}
	}
	assertOwnerEnforced()

	for _, mode := range []types.ObjectOwnership{types.ObjectOwnershipBucketOwnerPreferred, types.ObjectOwnershipObjectWriter} {
		_, err := adminClient.CreateBucket(ctx, &s3.CreateBucketInput{
			Bucket: aws.String(fmt.Sprintf("own-bad-%s-%s", kind, strings.ToLower(string(mode)))), ObjectOwnership: mode,
		})
		assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")
		_, err = adminClient.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{
			Bucket:            aws.String(bucket),
			OwnershipControls: &types.OwnershipControls{Rules: []types.OwnershipControlsRule{{ObjectOwnership: mode}}},
		})
		assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")
	}

	_, err := collabClient.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{
		Bucket:            aws.String(bucket),
		OwnershipControls: &types.OwnershipControls{Rules: []types.OwnershipControlsRule{{ObjectOwnership: types.ObjectOwnershipBucketOwnerEnforced}}},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = collabClient.DeleteBucketOwnershipControls(ctx, &s3.DeleteBucketOwnershipControlsInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	for range 2 {
		if _, err := adminClient.DeleteBucketOwnershipControls(ctx, &s3.DeleteBucketOwnershipControlsInput{Bucket: aws.String(bucket)}); err != nil {
			t.Fatalf("DeleteBucketOwnershipControls: %v", err)
		}
	}
	_, err = adminClient.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "OwnershipControlsNotFoundError")
	_, err = adminClient.PutBucketAcl(ctx, &s3.PutBucketAclInput{Bucket: aws.String(bucket), ACL: types.BucketCannedACLPublicRead})
	assertS3Error(t, err, http.StatusBadRequest, "AccessControlListNotSupported")

	if _, err := adminClient.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{
		Bucket:            aws.String(bucket),
		OwnershipControls: &types.OwnershipControls{Rules: []types.OwnershipControlsRule{{ObjectOwnership: types.ObjectOwnershipBucketOwnerEnforced}}},
	}); err != nil {
		t.Fatalf("PutBucketOwnershipControls(restore): %v", err)
	}
	assertOwnerEnforced()
}

func TestCompleteMultipartUploadIdempotentRetry(t *testing.T) {
	t.Parallel()
	env := startTestServer(t, withDefaultBucketType(storage.StorageCAS))
	client := env.s3Client(env.adminKey)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		ctx := t.Context()
		bucket := fmt.Sprintf("mp-retry-%s", kind)
		env.createBucketCP(env.adminToken, bucket, kind)

		createOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String("retry-obj.bin"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload: %v", err)
		}
		upOut, err := client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(bucket), Key: aws.String("retry-obj.bin"),
			UploadId: createOut.UploadId, PartNumber: aws.Int32(1),
			Body: strings.NewReader("idempotent-complete-multipart-payload"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		})
		if err != nil {
			t.Fatalf("UploadPart: %v", err)
		}

		completeIn := &s3.CompleteMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String("retry-obj.bin"), UploadId: createOut.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{
				PartNumber: aws.Int32(1), ETag: upOut.ETag, ChecksumSHA256: upOut.ChecksumSHA256,
			}}},
		}
		res1, err := client.CompleteMultipartUpload(ctx, completeIn)
		if err != nil {
			t.Fatalf("first CompleteMultipartUpload: %v", err)
		}
		res2, err := client.CompleteMultipartUpload(ctx, completeIn)
		if err != nil {
			t.Fatalf("retry CompleteMultipartUpload: %v", err)
		}
		if aws.ToString(res1.ETag) != aws.ToString(res2.ETag) || aws.ToString(res1.ChecksumSHA256) != aws.ToString(res2.ChecksumSHA256) {
			t.Fatalf("retry mismatch: res1=(%q,%q) res2=(%q,%q)",
				aws.ToString(res1.ETag), aws.ToString(res1.ChecksumSHA256), aws.ToString(res2.ETag), aws.ToString(res2.ChecksumSHA256))
		}
	})
}
