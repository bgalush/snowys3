package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3ScopedCredentialsAndResticPrefixRBAC(t *testing.T) {
	env := startTestServer(t, withPersistentSecretKey(), withAllowMemberBucketCreate(false))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	env.createBucketCP(env.adminToken, "backups", storage.StorageCAS)
	env.createBucketCP(env.adminToken, "photos", storage.StorageFiletree)
	env.createBucketCP(env.adminToken, "private-ops", storage.StorageMemory)

	// Unsigned GET / without HTML Accept MUST return 403 AccessDenied.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.baseURL+"/", nil)
	if err != nil {
		t.Fatalf("new unsigned GET / request: %v", err)
	}
	resp, err := env.httpClient.Do(req)
	if err != nil {
		t.Fatalf("unsigned GET /: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read unsigned GET / body: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "<Code>AccessDenied</Code>") {
		t.Fatalf("unsigned GET / = (%d, %s), want (403, AccessDenied)", resp.StatusCode, body)
	}

	// Filtered ListBuckets: key scoped solely to "photos" receives 200 OK listing only "photos".
	photosKey := env.createKey(env.adminToken, map[string]any{
		"name": "photos-reader",
		"grants": []map[string]any{
			{"bucket": "photos", "key_prefix": "team-a/", "actions": []string{"read", "list"}},
		},
	})
	photosClient := env.s3Client(photosKey)
	lbOut, err := photosClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		t.Fatalf("scoped ListBuckets: %v", err)
	}
	var gotBuckets []string
	for _, b := range lbOut.Buckets {
		gotBuckets = append(gotBuckets, aws.ToString(b.Name))
	}
	if !slices.Equal(gotBuckets, []string{"photos"}) {
		t.Fatalf("scoped ListBuckets = %v, want [photos]", gotBuckets)
	}

	// Seed photos bucket and verify prefix-scoped ListObjectsV2.
	for _, k := range []string{"team-a/pic1.jpg", "team-b/pic2.jpg"} {
		if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("photos"),
			Key:    aws.String(k),
			Body:   strings.NewReader(k),
		}); err != nil {
			t.Fatalf("PutObject photos/%s: %v", k, err)
		}
	}
	teamAList, err := photosClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String("photos"),
		Prefix: aws.String("team-a/"),
	})
	if err != nil {
		t.Fatalf("prefix-scoped ListObjectsV2(team-a/): %v", err)
	}
	if len(teamAList.Contents) != 1 || aws.ToString(teamAList.Contents[0].Key) != "team-a/pic1.jpg" {
		t.Fatalf("team-a/ ListObjectsV2 = %+v", teamAList.Contents)
	}
	_, err = photosClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String("photos"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = photosClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String("photos"),
		Prefix: aws.String("team-b/"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// Prefix-scoped Restic backup credential:
	// - read/write/list across entire "backups" bucket
	// - delete ONLY under "locks/"
	resticKey := env.createKey(env.adminToken, map[string]any{
		"name": "restic-backup",
		"grants": []map[string]any{
			{"bucket": "backups", "key_prefix": "", "actions": []string{"read", "write", "list"}},
			{"bucket": "backups", "key_prefix": "locks/", "actions": []string{"delete"}},
		},
	})
	resticClient := env.s3Client(resticKey)

	// Upload and overwrite snapshots/snap1 and locks/lock1 without delete permission on snapshots/.
	for _, item := range []struct{ key, val string }{
		{"snapshots/snap1", "v1"},
		{"snapshots/snap1", "v2"},
		{"locks/lock1", "l1"},
		{"locks/lock2", "l2"},
		{"snapshots/snap2", "s2"},
	} {
		if _, err := resticClient.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("backups"),
			Key:    aws.String(item.key),
			Body:   strings.NewReader(item.val),
		}); err != nil {
			t.Fatalf("restic PutObject(%q): %v", item.key, err)
		}
	}

	// DeleteObject under locks/ succeeds; DeleteObject under snapshots/ returns 403 AccessDenied.
	if _, err := resticClient.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String("backups"),
		Key:    aws.String("locks/lock1"),
	}); err != nil {
		t.Fatalf("restic DeleteObject(locks/lock1): %v", err)
	}
	_, err = resticClient.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String("backups"),
		Key:    aws.String("snapshots/snap1"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// DeleteObjects partial-failure per-key RBAC: locks/lock2 deleted, snapshots/snap2 denied.
	delOut, err := resticClient.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String("backups"),
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{
				{Key: aws.String("locks/lock2")},
				{Key: aws.String("snapshots/snap2")},
			},
		},
	})
	if err != nil {
		t.Fatalf("restic DeleteObjects: %v", err)
	}
	if len(delOut.Deleted) != 1 || aws.ToString(delOut.Deleted[0].Key) != "locks/lock2" {
		t.Fatalf("DeleteObjects Deleted = %+v, want [locks/lock2]", delOut.Deleted)
	}
	if len(delOut.Errors) != 1 ||
		aws.ToString(delOut.Errors[0].Key) != "snapshots/snap2" ||
		aws.ToString(delOut.Errors[0].Code) != "AccessDenied" {
		t.Fatalf("DeleteObjects Errors = %+v, want [snapshots/snap2 AccessDenied]", delOut.Errors)
	}

	// Confirm snapshots/snap2 is still present while locks/lock2 is removed.
	if _, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String("backups"),
		Key:    aws.String("snapshots/snap2"),
	}); err != nil {
		t.Fatalf("snapshots/snap2 should still exist: %v", err)
	}
	_, err = adminClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String("backups"),
		Key:    aws.String("locks/lock2"),
	})
	assertS3Error(t, err, http.StatusNotFound, "")

	// Owner access intersection: member user with "inherit" key can only access buckets granted to owner.
	env.createUser("alice", "human", "member", "alice-pass-12345")
	aliceTok := env.login("alice", "alice-pass-12345")
	aliceKey := env.createKey(aliceTok, map[string]any{
		"name":   "alice-inherit",
		"grants": "inherit",
	})
	aliceClient := env.s3Client(aliceKey)

	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("private-ops"),
		Key:    aws.String("note.txt"),
		Body:   strings.NewReader("secret-note"),
	}); err != nil {
		t.Fatalf("PutObject private-ops/note.txt: %v", err)
	}

	aliceLB, err := aliceClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		t.Fatalf("alice ListBuckets before grant: %v", err)
	}
	if len(aliceLB.Buckets) != 0 {
		t.Fatalf("alice ListBuckets before grant = %+v, want empty", aliceLB.Buckets)
	}
	// With allowMemberBucketCreate=false, member cannot CreateBucket via S3.
	_, err = aliceClient.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket: aws.String("alice-disallowed"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = aliceClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("private-ops"),
		Key:    aws.String("note.txt"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// Grant alice [read, list] on private-ops; read/list now succeed while write remains denied.
	env.upsertBucketGrant(env.adminToken, "private-ops", "alice", []string{"read", "list"})
	aliceGet, err := aliceClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("private-ops"),
		Key:    aws.String("note.txt"),
	})
	if err != nil {
		t.Fatalf("alice GetObject after grant: %v", err)
	}
	if got := string(readAllClose(t, aliceGet.Body)); got != "secret-note" {
		t.Fatalf("alice GetObject body = %q, want secret-note", got)
	}
	_, err = aliceClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("private-ops"),
		Key:    aws.String("forbidden.txt"),
		Body:   strings.NewReader("nope"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
}

func TestS3BucketPolicyAnonymousAndNoFallback(t *testing.T) {
	env := startTestServer(t)
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	const bucket = "policy-demo"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	payload := []byte("publicly-readable-content")
	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("hello.txt"),
		Body:   bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	doUnsigned := func(method, path string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, env.baseURL+path, nil)
		if err != nil {
			t.Fatalf("build unsigned %s %s: %v", method, path, err)
		}
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("unsigned %s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read unsigned %s %s body: %v", method, path, err)
		}
		return resp.StatusCode, string(body)
	}

	// Default private bucket: unsigned GET -> 403 AccessDenied; missing bucket -> 404 NoSuchBucket.
	if status, body := doUnsigned(http.MethodGet, "/"+bucket+"/hello.txt"); status != http.StatusForbidden || !strings.Contains(body, "<Code>AccessDenied</Code>") {
		t.Fatalf("private unsigned GET = (%d, %s), want (403, AccessDenied)", status, body)
	}
	if status, body := doUnsigned(http.MethodGet, "/no-such-bucket-xyz/hello.txt"); status != http.StatusNotFound || !strings.Contains(body, "<Code>NoSuchBucket</Code>") {
		t.Fatalf("missing bucket unsigned GET = (%d, %s), want (404, NoSuchBucket)", status, body)
	}

	// PutBucketPolicy -> download mode (unsigned GetObject/HeadObject allowed, ListObjects denied).
	downloadPolicy := fmt.Sprintf(`{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Principal": "*",
			"Action": ["s3:GetObject"],
			"Resource": ["arn:aws:s3:::%s/*"]
		}]
	}`, bucket)
	if _, err := adminClient.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
		Bucket: aws.String(bucket),
		Policy: aws.String(downloadPolicy),
	}); err != nil {
		t.Fatalf("PutBucketPolicy(download): %v", err)
	}

	gotPol, err := adminClient.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{
		Bucket: aws.String(bucket),
	})
	if err != nil || !strings.Contains(aws.ToString(gotPol.Policy), "s3:GetObject") {
		t.Fatalf("GetBucketPolicy(download) = (%v, %v)", gotPol, err)
	}

	if status, body := doUnsigned(http.MethodGet, "/"+bucket+"/hello.txt"); status != http.StatusOK || body != string(payload) {
		t.Fatalf("download unsigned GET = (%d, %q), want (200, %q)", status, body, payload)
	}
	if status, _ := doUnsigned(http.MethodHead, "/"+bucket+"/hello.txt"); status != http.StatusOK {
		t.Fatalf("download unsigned HEAD = %d, want 200", status)
	}
	if status, body := doUnsigned(http.MethodGet, "/"+bucket+"?list-type=2"); status != http.StatusForbidden || !strings.Contains(body, "<Code>AccessDenied</Code>") {
		t.Fatalf("download unsigned ListObjectsV2 = (%d, %s), want (403, AccessDenied)", status, body)
	}

	// PutBucketPolicy -> public mode (GetObject + ListBucket + GetBucketLocation).
	publicPolicy := fmt.Sprintf(`{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Effect": "Allow",
				"Principal": "*",
				"Action": ["s3:GetObject"],
				"Resource": ["arn:aws:s3:::%s/*"]
			},
			{
				"Effect": "Allow",
				"Principal": "*",
				"Action": ["s3:ListBucket", "s3:GetBucketLocation"],
				"Resource": ["arn:aws:s3:::%s"]
			}
		]
	}`, bucket, bucket)
	if _, err := adminClient.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
		Bucket: aws.String(bucket),
		Policy: aws.String(publicPolicy),
	}); err != nil {
		t.Fatalf("PutBucketPolicy(public): %v", err)
	}

	if status, body := doUnsigned(http.MethodGet, "/"+bucket+"?list-type=2"); status != http.StatusOK || !strings.Contains(body, "hello.txt") {
		t.Fatalf("public unsigned ListObjectsV2 = (%d, %s), want (200, contains hello.txt)", status, body)
	}
	if status, _ := doUnsigned(http.MethodHead, "/"+bucket); status != http.StatusOK {
		t.Fatalf("public unsigned HeadBucket = %d, want 200", status)
	}
	if status, _ := doUnsigned(http.MethodGet, "/"+bucket+"?location"); status != http.StatusOK {
		t.Fatalf("public unsigned GetBucketLocation = %d, want 200", status)
	}

	// Invalid SigV4 signature on public bucket MUST NEVER fall back to anonymous access!
	badSecretClient := env.s3Client(s3Cred{
		AccessKeyID:     env.adminKey.AccessKeyID,
		SecretAccessKey: "wrong-secret-key-00000000000000000000000",
	})
	_, err = badSecretClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("hello.txt"),
	})
	assertS3Error(t, err, http.StatusForbidden, "SignatureDoesNotMatch")

	unknownKeyClient := env.s3Client(s3Cred{
		AccessKeyID:     "SNOWYDOESNOTEXIST000",
		SecretAccessKey: "some-secret-key-000000000000000000000000",
	})
	_, err = unknownKeyClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("hello.txt"),
	})
	assertS3Error(t, err, http.StatusForbidden, "InvalidAccessKeyId")

	// MalformedPolicy rejections on PutObject, Deny, Condition, and specific ARN MUST return 400 MalformedPolicy.
	malformedPolicies := []struct {
		name string
		doc  string
	}{
		{
			name: "PutObject",
			doc:  fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket),
		},
		{
			name: "Deny",
			doc:  fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket),
		},
		{
			name: "Condition",
			doc:  fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"],"Condition":{"IpAddress":{"aws:SourceIp":"127.0.0.1/32"}}}]}`, bucket),
		},
		{
			name: "SpecificPrincipalARN",
			doc:  fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket),
		},
	}
	for _, mp := range malformedPolicies {
		t.Run("MalformedPolicy/"+mp.name, func(t *testing.T) {
			_, err := adminClient.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: aws.String(bucket),
				Policy: aws.String(mp.doc),
			})
			assertS3Error(t, err, http.StatusBadRequest, "MalformedPolicy")
		})
	}

	// Bucket remained public (no silent downgrade after MalformedPolicy rejections).
	if status, _ := doUnsigned(http.MethodGet, "/"+bucket+"?list-type=2"); status != http.StatusOK {
		t.Fatalf("bucket should remain public after rejected PutBucketPolicy, got %d", status)
	}

	// DeleteBucketPolicy resets back to private.
	if _, err := adminClient.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{
		Bucket: aws.String(bucket),
	}); err != nil {
		t.Fatalf("DeleteBucketPolicy: %v", err)
	}
	_, err = adminClient.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{
		Bucket: aws.String(bucket),
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucketPolicy")
	if status, _ := doUnsigned(http.MethodGet, "/"+bucket+"/hello.txt"); status != http.StatusForbidden {
		t.Fatalf("after DeleteBucketPolicy unsigned GET = %d, want 403", status)
	}
}

func TestS3BucketCORSAndUnsignedPreflight(t *testing.T) {
	env := startTestServer(t)
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	const bucket = "cors-private"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("asset.bin"),
		Body:   strings.NewReader("cors-body"),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	doPreflight := func(path, origin, reqMethod, reqHeaders string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodOptions, env.baseURL+path, nil)
		if err != nil {
			t.Fatalf("build OPTIONS request: %v", err)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if reqMethod != "" {
			req.Header.Set("Access-Control-Request-Method", reqMethod)
		}
		if reqHeaders != "" {
			req.Header.Set("Access-Control-Request-Headers", reqHeaders)
		}
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("OPTIONS %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read OPTIONS %s body: %v", path, err)
		}
		return resp.StatusCode, resp.Header.Clone(), string(body)
	}

	// Before CORS rules: unsigned OPTIONS on private bucket and missing bucket MUST return 403.
	if status, _, _ := doPreflight("/"+bucket+"/asset.bin", "https://app.example.test", "PUT", ""); status != http.StatusForbidden {
		t.Fatalf("OPTIONS before CORS status = %d, want 403", status)
	}
	if status, _, _ := doPreflight("/nonexistent-cors-bkt/asset.bin", "https://app.example.test", "GET", ""); status != http.StatusForbidden {
		t.Fatalf("OPTIONS missing bucket status = %d, want 403", status)
	}

	// Configure CORS via PutBucketCors.
	if _, err := adminClient.PutBucketCors(ctx, &s3.PutBucketCorsInput{
		Bucket: aws.String(bucket),
		CORSConfiguration: &types.CORSConfiguration{
			CORSRules: []types.CORSRule{
				{
					ID:             aws.String("web-app"),
					AllowedOrigins: []string{"https://app.example.test"},
					AllowedMethods: []string{"GET", "PUT"},
					AllowedHeaders: []string{"Content-Type", "X-Amz-*"},
					ExposeHeaders:  []string{"ETag"},
					MaxAgeSeconds:  aws.Int32(600),
				},
			},
		},
	}); err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}

	corsOut, err := adminClient.GetBucketCors(ctx, &s3.GetBucketCorsInput{
		Bucket: aws.String(bucket),
	})
	if err != nil {
		t.Fatalf("GetBucketCors: %v", err)
	}
	if len(corsOut.CORSRules) != 1 || aws.ToString(corsOut.CORSRules[0].ID) != "web-app" {
		t.Fatalf("GetBucketCors rules = %+v", corsOut.CORSRules)
	}

	// Allowed unsigned OPTIONS preflight -> 200 OK with CORS headers (even though bucket is private!).
	okStatus, okHdr, _ := doPreflight("/"+bucket+"/asset.bin", "https://app.example.test", "PUT", "Content-Type, X-Amz-Date")
	if okStatus != http.StatusOK {
		t.Fatalf("allowed OPTIONS status = %d, want 200", okStatus)
	}
	if got := okHdr.Get("Access-Control-Allow-Origin"); got != "https://app.example.test" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want https://app.example.test", got)
	}
	if got := okHdr.Get("Access-Control-Allow-Methods"); !strings.Contains(got, "PUT") {
		t.Fatalf("Access-Control-Allow-Methods = %q, want PUT", got)
	}
	if got := okHdr.Get("Access-Control-Max-Age"); got != "600" {
		t.Fatalf("Access-Control-Max-Age = %q, want 600", got)
	}
	if got := okHdr.Get("Vary"); !strings.Contains(got, "Origin") {
		t.Fatalf("Vary = %q, want Origin", got)
	}

	// Disallowed origin and disallowed method -> 403 Forbidden.
	if status, _, _ := doPreflight("/"+bucket+"/asset.bin", "https://evil.example.test", "PUT", ""); status != http.StatusForbidden {
		t.Fatalf("disallowed origin OPTIONS status = %d, want 403", status)
	}
	if status, _, _ := doPreflight("/"+bucket+"/asset.bin", "https://app.example.test", "DELETE", ""); status != http.StatusForbidden {
		t.Fatalf("disallowed method OPTIONS status = %d, want 403", status)
	}

	// Normal authenticated GET carrying an allowed Origin returns CORS response headers.
	presignedGet, err := s3.NewPresignClient(adminClient).PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("asset.bin"),
	})
	if err != nil {
		t.Fatalf("PresignGetObject for CORS check: %v", err)
	}
	corsGetReq, err := http.NewRequestWithContext(ctx, presignedGet.Method, presignedGet.URL, nil)
	if err != nil {
		t.Fatalf("build CORS GET request: %v", err)
	}
	corsGetReq.Header.Set("Origin", "https://app.example.test")
	corsGetResp, err := env.httpClient.Do(corsGetReq)
	if err != nil {
		t.Fatalf("execute CORS GET request: %v", err)
	}
	_, _ = io.Copy(io.Discard, corsGetResp.Body)
	_ = corsGetResp.Body.Close()
	if corsGetResp.StatusCode != http.StatusOK {
		t.Fatalf("CORS GET status = %d, want 200", corsGetResp.StatusCode)
	}
	if got := corsGetResp.Header.Get("Access-Control-Allow-Origin"); got != "https://app.example.test" {
		t.Fatalf("CORS GET Access-Control-Allow-Origin = %q, want https://app.example.test", got)
	}
	if got := corsGetResp.Header.Get("Access-Control-Expose-Headers"); !strings.Contains(got, "ETag") {
		t.Fatalf("CORS GET Access-Control-Expose-Headers = %q, want ETag", got)
	}

	// DeleteBucketCors removes rules -> GetBucketCors returns 404 and OPTIONS returns 403.
	if _, err := adminClient.DeleteBucketCors(ctx, &s3.DeleteBucketCorsInput{
		Bucket: aws.String(bucket),
	}); err != nil {
		t.Fatalf("DeleteBucketCors: %v", err)
	}
	_, err = adminClient.GetBucketCors(ctx, &s3.GetBucketCorsInput{
		Bucket: aws.String(bucket),
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchCORSConfiguration")
	if status, _, _ := doPreflight("/"+bucket+"/asset.bin", "https://app.example.test", "GET", ""); status != http.StatusForbidden {
		t.Fatalf("OPTIONS after DeleteBucketCors status = %d, want 403", status)
	}
}

func TestS3ExpiredTokenAndUnsupportedSubresources(t *testing.T) {
	env := startTestServer(t)
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	const bucket = "subres-bkt"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("keep.txt"),
		Body:   strings.NewReader("must-survive"),
	}); err != nil {
		t.Fatalf("PutObject keep.txt: %v", err)
	}

	// Expired S3 credential -> 403 ExpiredToken.
	expKey := env.createKey(env.adminToken, map[string]any{
		"name":   "expiring-key",
		"grants": "inherit",
	})
	env.expireCredential(expKey.AccessKeyID)

	_, err := env.s3Client(expKey).ListBuckets(ctx, &s3.ListBucketsInput{})
	assertS3Error(t, err, http.StatusForbidden, "ExpiredToken")

	// Unrecognized subresources MUST return 501 NotImplemented and never mutate or fall through.
	_, err = adminClient.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{
		Bucket: aws.String(bucket),
	})
	assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")

	_, err = adminClient.GetBucketAccelerateConfiguration(ctx, &s3.GetBucketAccelerateConfigurationInput{
		Bucket: aws.String(bucket),
	})
	assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")

	_, err = adminClient.DeleteBucketLifecycle(ctx, &s3.DeleteBucketLifecycleInput{
		Bucket: aws.String(bucket),
	})
	assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")

	_, err = adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	})
	assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")

	// Confirm DeleteBucketLifecycle left both bucket and object intact.
	if _, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("keep.txt"),
	}); err != nil {
		t.Fatalf("keep.txt should remain intact after 501 DELETE ?lifecycle: %v", err)
	}
}

func TestS3MetricsAndDeletedBucketPruning(t *testing.T) {
	env := startTestServer(t)
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	const bucket = "metrics-ephemeral"
	const secretKeyName = "do-not-leak-this-object-key.txt"

	if _, err := adminClient.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket: aws.String(bucket),
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(secretKeyName),
		Body:   strings.NewReader("metrics-payload"),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	getOut, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(secretKeyName),
	})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	_ = readAllClose(t, getOut.Body)

	// Trigger an invalid SigV4 auth outcome to verify snowy_auth_outcomes_total records failures too.
	badClient := env.s3Client(s3Cred{
		AccessKeyID:     env.adminKey.AccessKeyID,
		SecretAccessKey: "bad-secret-value-00000000000000000000000",
	})
	_, err = badClient.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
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

	// Empty and delete the bucket via S3; deleted bucket series MUST be pruned from /snowy/metrics.
	if _, err := adminClient.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(secretKeyName),
	}); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	if _, err := adminClient.DeleteBucket(ctx, &s3.DeleteBucketInput{
		Bucket: aws.String(bucket),
	}); err != nil {
		t.Fatalf("DeleteBucket: %v", err)
	}

	afterDelete := env.scrapeMetrics(env.adminToken)
	if !strings.Contains(afterDelete, `snowy_s3_operations_total{operation="DeleteBucket",status="ok"} `) {
		t.Errorf("/snowy/metrics missing DeleteBucket ok counter after deletion")
	}
	if strings.Contains(afterDelete, fmt.Sprintf(`bucket="%s"`, bucket)) {
		t.Errorf("/snowy/metrics failed to prune deleted bucket %q series", bucket)
	}
}
