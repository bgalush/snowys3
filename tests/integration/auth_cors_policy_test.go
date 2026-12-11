package integration_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3ScopedCredentialsAndResticPrefixRBAC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withConfig(func(c *server.Config) {
		c.Security.AllowMemberBucketCreate = false
	}))
	adminH := env.s3(env.s3Client(env.adminKey))

	env.createBucketCP(env.adminToken, "backups", storage.StorageCAS)
	env.createBucketCP(env.adminToken, "photos", storage.StorageFiletree)
	env.createBucketCP(env.adminToken, "private-ops", storage.StorageMemory)

	// Unsigned GET / without HTML Accept MUST return 403 AccessDenied.
	resp, body := env.doRawHTTP(http.MethodGet, "/", nil, nil)
	assertRawS3Error(t, resp, body, http.StatusForbidden, "AccessDenied")

	verifyPrefixScopedPhotosKey(t, env, adminH)
	verifyResticBackupRBAC(t, env, adminH)
	verifyMemberOwnerIntersection(t, env, adminH)
	verifyMultipartListAndAbortRBAC(t, env, adminH)
}

func verifyPrefixScopedPhotosKey(t *testing.T, env *testEnv, adminH *s3Helper) {
	t.Helper()
	ctx := t.Context()

	photosKey := env.createKey(env.adminToken, map[string]any{
		"name": "photos-reader",
		"grants": []map[string]any{
			{"bucket": "photos", "key_prefix": "team-a/", "actions": []string{"read", "list"}},
		},
	})
	photosClient := env.s3Client(photosKey)
	lbOut, err := photosClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil || !slices.Equal(sdkBucketNames(lbOut.Buckets), []string{"photos"}) {
		t.Fatalf("scoped ListBuckets = (%v, %v), want [photos]", lbOut, err)
	}

	for _, k := range []string{"team-a/pic1.jpg", "team-b/pic2.jpg"} {
		adminH.mustPut("photos", k, []byte(k))
	}
	gotKeys := newS3Helper(t, photosClient).mustListV2Keys("photos", func(in *s3.ListObjectsV2Input) {
		in.Prefix = aws.String("team-a/")
	})
	if !slices.Equal(gotKeys, []string{"team-a/pic1.jpg"}) {
		t.Fatalf("team-a/ ListObjectsV2 = %v", gotKeys)
	}

	for _, prefix := range []*string{nil, aws.String("team-b/")} {
		_, err = photosClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("photos"), Prefix: prefix})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	}
}

func verifyResticBackupRBAC(t *testing.T, env *testEnv, adminH *s3Helper) {
	t.Helper()
	ctx := t.Context()

	resticKey := env.createKey(env.adminToken, map[string]any{
		"name": "restic-backup",
		"grants": []map[string]any{
			{"bucket": "backups", "key_prefix": "", "actions": []string{"read", "write", "list"}},
			{"bucket": "backups", "key_prefix": "locks/", "actions": []string{"delete"}},
		},
	})
	resticH := newS3Helper(t, env.s3Client(resticKey))

	for _, item := range []struct{ key, val string }{
		{"snapshots/snap1", "v1"},
		{"snapshots/snap1", "v2"},
		{"locks/lock1", "l1"},
		{"locks/lock2", "l2"},
		{"snapshots/snap2", "s2"},
	} {
		resticH.mustPut("backups", item.key, []byte(item.val))
	}

	resticH.mustDelete("backups", "locks/lock1")
	_, err := resticH.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String("backups"), Key: aws.String("snapshots/snap1"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	delOut, err := resticH.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String("backups"),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("locks/lock2")},
			{Key: aws.String("snapshots/snap2")},
		}},
	})
	assertBatchOutcome(t, delOut, err, "locks/lock2", "snapshots/snap2", "AccessDenied")

	adminH.mustHead("backups", "snapshots/snap2")
	adminH.assertNotFound("backups", "locks/lock2")
}

func verifyMemberOwnerIntersection(t *testing.T, env *testEnv, adminH *s3Helper) {
	t.Helper()
	ctx := t.Context()

	alice := env.createMember("alice", "member", "inherit")
	adminH.mustPut("private-ops", "note.txt", []byte("secret-note"))

	aliceLB, err := alice.Client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil || len(aliceLB.Buckets) != 0 {
		t.Fatalf("alice ListBuckets before grant = (%+v, %v), want empty", aliceLB, err)
	}
	_, err = alice.Client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("alice-disallowed")})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = alice.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("private-ops"), Key: aws.String("note.txt")})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	env.upsertBucketGrant(env.adminToken, "private-ops", "alice", []string{"read", "list"})
	if got := string(newS3Helper(t, alice.Client).mustGetBytes("private-ops", "note.txt")); got != "secret-note" {
		t.Fatalf("alice GetObject body = %q, want secret-note", got)
	}
	_, err = alice.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("private-ops"), Key: aws.String("forbidden.txt"), Body: strings.NewReader("nope"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
}

func verifyMultipartListAndAbortRBAC(t *testing.T, env *testEnv, adminH *s3Helper) {
	t.Helper()
	ctx := t.Context()

	readOnlyClient := env.s3Client(env.createKey(env.adminToken, map[string]any{
		"name":   "mp-ro",
		"grants": []map[string]any{{"bucket": "backups", "actions": []string{"read"}}},
	}))
	manageOnlyClient := env.s3Client(env.createKey(env.adminToken, map[string]any{
		"name":   "mp-mgr",
		"grants": []map[string]any{{"bucket": "backups", "actions": []string{"manage"}}},
	}))

	initOut, err := adminH.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String("backups"), Key: aws.String("abort-rbac.bin"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	_, err = readOnlyClient.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String("backups")})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	listOut, err := manageOnlyClient.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String("backups")})
	if err != nil || len(listOut.Uploads) == 0 {
		t.Fatalf("manageOnly ListMultipartUploads = (%+v, %v)", listOut, err)
	}

	_, err = readOnlyClient.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket: aws.String("backups"), Key: aws.String("abort-rbac.bin"), UploadId: initOut.UploadId,
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	if _, err := manageOnlyClient.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket: aws.String("backups"), Key: aws.String("abort-rbac.bin"), UploadId: initOut.UploadId,
	}); err != nil {
		t.Fatalf("manageOnly AbortMultipartUpload: %v", err)
	}
}

func TestS3BucketPolicyAnonymousAndNoFallback(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := t.Context()
	adminH := env.s3(env.s3Client(env.adminKey))

	const bucket = "policy-demo"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	payload := []byte("publicly-readable-content")
	adminH.mustPut(bucket, "hello.txt", payload)

	// Default private bucket & missing bucket unsigned checks.
	resp, body := env.doRawHTTP(http.MethodGet, "/"+bucket+"/hello.txt", nil, nil)
	assertRawS3Error(t, resp, body, http.StatusForbidden, "AccessDenied")
	resp, body = env.doRawHTTP(http.MethodGet, "/no-such-bucket-xyz/hello.txt", nil, nil)
	assertRawS3Error(t, resp, body, http.StatusNotFound, "NoSuchBucket")

	// Download policy: unsigned GET/HEAD allowed; unsigned response-* override -> 400; unsigned list -> 403.
	downloadPolicy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket)
	if _, err := adminH.client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(bucket), Policy: aws.String(downloadPolicy)}); err != nil {
		t.Fatalf("PutBucketPolicy(download): %v", err)
	}
	gotPol, err := adminH.client.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: aws.String(bucket)})
	if err != nil || !strings.Contains(aws.ToString(gotPol.Policy), "s3:GetObject") {
		t.Fatalf("GetBucketPolicy(download) = (%v, %v)", gotPol, err)
	}

	resp, body = env.doRawHTTP(http.MethodGet, "/"+bucket+"/hello.txt", nil, nil)
	if resp.StatusCode != http.StatusOK || string(body) != string(payload) {
		t.Fatalf("download unsigned GET = (%d, %q)", resp.StatusCode, string(body))
	}
	resp, _ = env.doRawHTTP(http.MethodHead, "/"+bucket+"/hello.txt", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download unsigned HEAD = %d, want 200", resp.StatusCode)
	}
	resp, body = env.doRawHTTP(http.MethodGet, "/"+bucket+"/hello.txt?response-content-type=text/plain", nil, nil)
	assertRawS3Error(t, resp, body, http.StatusBadRequest, "InvalidRequest")
	resp, body = env.doRawHTTP(http.MethodGet, "/"+bucket+"?list-type=2", nil, nil)
	assertRawS3Error(t, resp, body, http.StatusForbidden, "AccessDenied")

	verifyPublicPolicyNoFallbackAndReset(t, env, adminH, bucket)
}

func verifyPublicPolicyNoFallbackAndReset(t *testing.T, env *testEnv, adminH *s3Helper, bucket string) {
	t.Helper()
	ctx := t.Context()

	publicPolicy := fmt.Sprintf(`{
		"Version":"2012-10-17",
		"Statement":[
			{"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"]},
			{"Effect":"Allow","Principal":"*","Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":["arn:aws:s3:::%s"]}
		]
	}`, bucket, bucket)
	if _, err := adminH.client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(bucket), Policy: aws.String(publicPolicy)}); err != nil {
		t.Fatalf("PutBucketPolicy(public): %v", err)
	}

	for _, tc := range []struct{ method, path, wantSub string }{
		{http.MethodGet, "/" + bucket + "?list-type=2", "hello.txt"},
		{http.MethodHead, "/" + bucket, ""},
		{http.MethodGet, "/" + bucket + "?location", ""},
	} {
		resp, body := env.doRawHTTP(tc.method, tc.path, nil, nil)
		if resp.StatusCode != http.StatusOK || (tc.wantSub != "" && !strings.Contains(string(body), tc.wantSub)) {
			t.Fatalf("public unsigned %s %s = (%d, %s)", tc.method, tc.path, resp.StatusCode, string(body))
		}
	}

	// Bad SigV4 credentials on a public bucket MUST NEVER fall back to anonymous access.
	for _, tc := range []struct {
		cred s3Cred
		code string
	}{
		{s3Cred{AccessKeyID: env.adminKey.AccessKeyID, SecretAccessKey: "wrong-secret-key-00000000000000000000000"}, "SignatureDoesNotMatch"},
		{s3Cred{AccessKeyID: "SNOWYDOESNOTEXIST000", SecretAccessKey: "some-secret-key-000000000000000000000000"}, "InvalidAccessKeyId"},
	} {
		_, err := env.s3Client(tc.cred).GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("hello.txt")})
		assertS3Error(t, err, http.StatusForbidden, tc.code)
	}

	malformed := []struct{ name, doc string }{
		{"PutObject", fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket)},
		{"Deny", fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket)},
		{"Condition", fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"],"Condition":{"IpAddress":{"aws:SourceIp":"127.0.0.1/32"}}}]}`, bucket)},
		{"SpecificPrincipalARN", fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket)},
	}
	for _, mp := range malformed {
		_, err := adminH.client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(bucket), Policy: aws.String(mp.doc)})
		assertS3Error(t, err, http.StatusBadRequest, "MalformedPolicy")
	}

	// Bucket remained public; DeleteBucketPolicy resets back to private.
	if resp, _ := env.doRawHTTP(http.MethodGet, "/"+bucket+"?list-type=2", nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("bucket should remain public after rejected PutBucketPolicy, got %d", resp.StatusCode)
	}
	if _, err := adminH.client.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("DeleteBucketPolicy: %v", err)
	}
	_, err := adminH.client.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucketPolicy")
	if resp, _ := env.doRawHTTP(http.MethodGet, "/"+bucket+"/hello.txt", nil, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("after DeleteBucketPolicy unsigned GET = %d, want 403", resp.StatusCode)
	}
}

func TestS3BucketCORSAndUnsignedPreflight(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := t.Context()
	adminH := env.s3(env.s3Client(env.adminKey))

	const bucket = "cors-private"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	adminH.mustPut(bucket, "asset.bin", []byte("cors-body"))

	preflight := func(path, origin, reqMethod, reqHeaders string) (rawHTTPResp, []byte) {
		hdrs := map[string]string{}
		if origin != "" {
			hdrs["Origin"] = origin
		}
		if reqMethod != "" {
			hdrs["Access-Control-Request-Method"] = reqMethod
		}
		if reqHeaders != "" {
			hdrs["Access-Control-Request-Headers"] = reqHeaders
		}
		return env.doRawHTTP(http.MethodOptions, path, nil, hdrs)
	}

	// Before CORS rules: private bucket & missing bucket -> 403.
	for _, path := range []string{"/" + bucket + "/asset.bin", "/nonexistent-cors-bkt/asset.bin"} {
		if resp, _ := preflight(path, "https://app.example.test", "PUT", ""); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("OPTIONS before CORS %s = %d, want 403", path, resp.StatusCode)
		}
	}

	if _, err := adminH.client.PutBucketCors(ctx, &s3.PutBucketCorsInput{
		Bucket: aws.String(bucket),
		CORSConfiguration: &types.CORSConfiguration{
			CORSRules: []types.CORSRule{{
				ID: aws.String("web-app"), AllowedOrigins: []string{"https://app.example.test"},
				AllowedMethods: []string{"GET", "PUT"}, AllowedHeaders: []string{"Content-Type", "X-Amz-*"},
				ExposeHeaders: []string{"ETag"}, MaxAgeSeconds: aws.Int32(600),
			}},
		},
	}); err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}
	corsOut, err := adminH.client.GetBucketCors(ctx, &s3.GetBucketCorsInput{Bucket: aws.String(bucket)})
	if err != nil || len(corsOut.CORSRules) != 1 || aws.ToString(corsOut.CORSRules[0].ID) != "web-app" {
		t.Fatalf("GetBucketCors = (%+v, %v)", corsOut, err)
	}

	// Allowed OPTIONS preflight succeeds on private bucket; disallowed origin/method -> 403; unrecognized subresource -> 501.
	okResp, _ := preflight("/"+bucket+"/asset.bin", "https://app.example.test", "PUT", "Content-Type, X-Amz-Date")
	if okResp.StatusCode != http.StatusOK ||
		okResp.Header.Get("Access-Control-Allow-Origin") != "https://app.example.test" ||
		!strings.Contains(okResp.Header.Get("Access-Control-Allow-Methods"), "PUT") ||
		okResp.Header.Get("Access-Control-Max-Age") != "600" ||
		!strings.Contains(okResp.Header.Get("Vary"), "Origin") {
		t.Fatalf("allowed OPTIONS = %d headers=%v", okResp.StatusCode, okResp.Header)
	}

	for _, tc := range []struct {
		path, origin, method string
		wantStatus           int
		wantCode             string
	}{
		{"/" + bucket + "/asset.bin", "https://evil.example.test", "PUT", http.StatusForbidden, ""},
		{"/" + bucket + "/asset.bin", "https://app.example.test", "DELETE", http.StatusForbidden, ""},
		{"/" + bucket + "?replication", "https://app.example.test", "PUT", http.StatusNotImplemented, "NotImplemented"},
	} {
		resp, body := preflight(tc.path, tc.origin, tc.method, "")
		assertRawS3Error(t, resp, body, tc.wantStatus, tc.wantCode)
	}

	// Authenticated GET with allowed Origin carries CORS headers; DeleteBucketCors removes rules.
	presigned, err := s3.NewPresignClient(adminH.client).PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("asset.bin"),
	})
	if err != nil {
		t.Fatalf("PresignGetObject: %v", err)
	}
	getResp, _ := env.doRawHTTP(presigned.Method, presigned.URL, nil, map[string]string{"Origin": "https://app.example.test"})
	if getResp.StatusCode != http.StatusOK ||
		getResp.Header.Get("Access-Control-Allow-Origin") != "https://app.example.test" ||
		!strings.Contains(getResp.Header.Get("Access-Control-Expose-Headers"), "ETag") {
		t.Fatalf("CORS GET = %d headers=%v", getResp.StatusCode, getResp.Header)
	}

	if _, err := adminH.client.DeleteBucketCors(ctx, &s3.DeleteBucketCorsInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("DeleteBucketCors: %v", err)
	}
	_, err = adminH.client.GetBucketCors(ctx, &s3.GetBucketCorsInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchCORSConfiguration")
	if resp, _ := preflight("/"+bucket+"/asset.bin", "https://app.example.test", "GET", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("OPTIONS after DeleteBucketCors = %d, want 403", resp.StatusCode)
	}
}

func TestS3ExpiredTokenAndUnsupportedSubresources(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := t.Context()
	adminH := env.s3(env.s3Client(env.adminKey))

	const bucket = "subres-bkt"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	adminH.mustPut(bucket, "keep.txt", []byte("must-survive"))

	expKey := env.createKey(env.adminToken, map[string]any{"name": "expiring-key", "grants": "inherit"})
	env.expireCredential(expKey.AccessKeyID)
	_, err := env.s3Client(expKey).ListBuckets(ctx, &s3.ListBucketsInput{})
	assertS3Error(t, err, http.StatusForbidden, "ExpiredToken")

	// Unrecognized bucket and object subresources return 501 NotImplemented without mutating data.
	unsupported := []struct{ method, path string }{
		{http.MethodGet, "/" + bucket + "?logging"},
		{http.MethodGet, "/" + bucket + "?accelerate"},
		{http.MethodGet, "/" + bucket + "?requestPayment"},
		{http.MethodGet, "/" + bucket + "?replication"},
		{http.MethodDelete, "/" + bucket + "?replication"},
		{http.MethodGet, "/" + bucket + "/keep.txt?restore"},
		{http.MethodGet, "/" + bucket + "/keep.txt?location"},
		{http.MethodGet, "/" + bucket + "/keep.txt?encryption"},
		{http.MethodGet, "/" + bucket + "/keep.txt?publicAccessBlock"},
		{http.MethodGet, "/" + bucket + "/keep.txt?policyStatus"},
		{http.MethodGet, "/" + bucket + "/keep.txt?website"},
		{http.MethodDelete, "/" + bucket + "/keep.txt?policy"},
	}
	for _, tc := range unsupported {
		resp, body := env.doSignedRawS3(env.adminKey, tc.method, tc.path, nil, nil)
		assertRawS3Error(t, resp, body, http.StatusNotImplemented, "NotImplemented")
	}

	adminH.mustHead(bucket, "keep.txt")
}

func TestS3MetricsAndDeletedBucketPruning(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	adminH := env.s3(env.s3Client(env.adminKey))

	const bucket = "metrics-ephemeral"
	const secretKeyName = "do-not-leak-this-object-key.txt"

	adminH.mustCreateBucket(bucket)
	adminH.mustPut(bucket, secretKeyName, []byte("metrics-payload"))
	_ = adminH.mustGetBytes(bucket, secretKeyName)

	badClient := env.s3Client(s3Cred{AccessKeyID: env.adminKey.AccessKeyID, SecretAccessKey: "bad-secret-value-00000000000000000000000"})
	_, err := badClient.HeadBucket(t.Context(), &s3.HeadBucketInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "")

	beforeDelete := env.scrapeMetrics(env.adminToken)
	for _, want := range []string{
		`snowy_s3_operations_total{operation="CreateBucket",status="ok"} `,
		`snowy_s3_operations_total{operation="PutObject",status="ok"} `,
		`snowy_s3_operations_total{operation="GetObject",status="ok"} `,
		`snowy_auth_outcomes_total{mechanism="sigv4_header",outcome="success"} `,
		`snowy_auth_outcomes_total{mechanism="sigv4_header",outcome="invalid"} `,
		fmt.Sprintf(`snowy_bucket_logical_bytes{bucket="%s",storage_type="cas"} `, bucket),
		fmt.Sprintf(`snowy_bucket_objects{bucket="%s",storage_type="cas"} 1`, bucket),
	} {
		if !strings.Contains(beforeDelete, want) {
			t.Errorf("/snowy/metrics missing expected series %q", want)
		}
	}
	if strings.Contains(beforeDelete, secretKeyName) {
		t.Errorf("/snowy/metrics leaked high-cardinality object key %q", secretKeyName)
	}

	adminH.mustDelete(bucket, secretKeyName)
	adminH.mustDeleteBucket(bucket)

	afterDelete := env.scrapeMetrics(env.adminToken)
	if !strings.Contains(afterDelete, `snowy_s3_operations_total{operation="DeleteBucket",status="ok"} `) {
		t.Errorf("/snowy/metrics missing DeleteBucket ok counter after deletion")
	}
	if strings.Contains(afterDelete, fmt.Sprintf(`bucket="%s"`, bucket)) {
		t.Errorf("/snowy/metrics failed to prune deleted bucket %q series", bucket)
	}
}
