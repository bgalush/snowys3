package integration_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
)

type objectHTTPHeaders struct {
	cacheControl       string
	contentDisposition string
	contentEncoding    string
	contentLanguage    string
	expires            string
}

func TestS3ObjectHTTPHeadersPersistenceAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	adminH := env.s3(env.s3Client(env.adminKey))
	expiresVal := time.Date(2030, time.October, 21, 7, 28, 0, 0, time.UTC)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyObjectHTTPHeadersBackend(t, env, adminH.withT(t), kind, expiresVal)
	})
}

func verifyObjectHTTPHeadersBackend(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType, expiresVal time.Time) {
	t.Helper()
	bucket := fmt.Sprintf("bkt-hdrs-%s", kind)
	expiresHTTP := expiresVal.Format(http.TimeFormat)
	env.createBucketCP(env.adminToken, bucket, kind)

	// 1. PutObject WITHOUT ContentEncoding (AWS SDK v2 uses aws-chunked framing):
	// verify "aws-chunked" is NOT persisted or echoed on Head/GetObject.
	h.mustPut(bucket, "plain.txt", []byte("plain-body"))
	if ce := aws.ToString(h.mustHead(bucket, "plain.txt").ContentEncoding); ce != "" {
		t.Fatalf("plain ContentEncoding = %q, want empty (aws-chunked must be stripped)", ce)
	}

	// 2. PutObject with all 5 standard HTTP headers.
	fullHdrs := objectHTTPHeaders{
		cacheControl:       "max-age=3600",
		contentDisposition: `attachment; filename="a.bin"`,
		contentEncoding:    "gzip",
		contentLanguage:    "en-US",
		expires:            expiresHTTP,
	}
	h.mustPut(bucket, "full.bin", []byte("full-headers-payload"), func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("application/octet-stream")
		in.CacheControl = aws.String(fullHdrs.cacheControl)
		in.ContentDisposition = aws.String(fullHdrs.contentDisposition)
		in.ContentEncoding = aws.String(fullHdrs.contentEncoding)
		in.ContentLanguage = aws.String(fullHdrs.contentLanguage)
		in.Expires = aws.Time(expiresVal)
	})
	assertPersistedHeaders(t, h, bucket, "full.bin", fullHdrs)

	// 3. GetObject response-* query overrides take precedence without mutating stored values.
	verifyResponseHeaderOverrides(t, h, bucket, fullHdrs)

	// 4. CopyObject MetadataDirective=COPY preserves HTTP headers; REPLACE replaces them.
	h.mustCopy(bucket, "copy-keep.bin", bucket+"/full.bin", func(in *s3.CopyObjectInput) {
		in.MetadataDirective = types.MetadataDirectiveCopy
	})
	assertPersistedHeaders(t, h, bucket, "copy-keep.bin", fullHdrs)

	h.mustCopy(bucket, "copy-replace.bin", bucket+"/full.bin", func(in *s3.CopyObjectInput) {
		in.MetadataDirective = types.MetadataDirectiveReplace
		in.CacheControl = aws.String("private, max-age=60")
		in.ContentLanguage = aws.String("de-DE")
	})
	assertPersistedHeaders(t, h, bucket, "copy-replace.bin", objectHTTPHeaders{
		cacheControl:    "private, max-age=60",
		contentLanguage: "de-DE",
	})

	// 5. Multipart upload persists all 5 HTTP headers across Create -> Complete.
	h.mustPutMultipart(bucket, "mpu.bin", [][]byte{[]byte(`{"ok":true}`)}, withMultipartCreate(func(in *s3.CreateMultipartUploadInput) {
		in.ContentType = aws.String("application/json")
		in.CacheControl = aws.String("public, max-age=120")
		in.ContentDisposition = aws.String(`attachment; filename="mpu.json"`)
		in.ContentEncoding = aws.String("br")
		in.ContentLanguage = aws.String("es-ES")
		in.Expires = aws.Time(expiresVal)
	}))
	assertPersistedHeaders(t, h, bucket, "mpu.bin", objectHTTPHeaders{
		cacheControl:       "public, max-age=120",
		contentDisposition: `attachment; filename="mpu.json"`,
		contentEncoding:    "br",
		contentLanguage:    "es-ES",
		expires:            expiresHTTP,
	})

	// 6. Browser POST upload persists HTTP headers and tagging XML.
	tagXML := `<Tagging><TagSet><Tag><Key>source</Key><Value>browser-post</Value></Tag></TagSet></Tagging>`
	resp, body := env.doBrowserPost(env.adminKey, bucket, "post-obj.txt", []byte("post-body"), browserPostOptions{
		Fields: map[string]string{
			"cache-control":         "max-age=42",
			"content-disposition":   "inline",
			"content-encoding":      "gzip",
			"content-language":      "en",
			"expires":               expiresHTTP,
			"tagging":               tagXML,
			"success_action_status": "201",
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status = %d, want 201 (body=%s)", resp.StatusCode, string(body))
	}
	assertPersistedHeaders(t, h, bucket, "post-obj.txt", objectHTTPHeaders{
		cacheControl:       "max-age=42",
		contentDisposition: "inline",
		contentEncoding:    "gzip",
		contentLanguage:    "en",
		expires:            expiresHTTP,
	})
	assertTagSetEqual(t, mustGetObjectTags(t, h.client, bucket, "post-obj.txt"), map[string]string{"source": "browser-post"})
}

func verifyResponseHeaderOverrides(t *testing.T, h *s3Helper, bucket string, persisted objectHTTPHeaders) {
	t.Helper()
	overrideExp := time.Date(2031, time.January, 1, 0, 0, 0, 0, time.UTC)
	getOv, _ := h.mustGet(bucket, "full.bin", func(in *s3.GetObjectInput) {
		in.ResponseCacheControl = aws.String("no-store")
		in.ResponseContentDisposition = aws.String("inline")
		in.ResponseContentEncoding = aws.String("identity")
		in.ResponseContentLanguage = aws.String("fr-FR")
		in.ResponseExpires = aws.Time(overrideExp)
	})
	assertObjectHeadersEqual(t, "GetObject overrides", objectHTTPHeaders{
		cacheControl:       aws.ToString(getOv.CacheControl),
		contentDisposition: aws.ToString(getOv.ContentDisposition),
		contentEncoding:    aws.ToString(getOv.ContentEncoding),
		contentLanguage:    aws.ToString(getOv.ContentLanguage),
		expires:            aws.ToString(getOv.ExpiresString),
	}, objectHTTPHeaders{
		cacheControl:       "no-store",
		contentDisposition: "inline",
		contentEncoding:    "identity",
		contentLanguage:    "fr-FR",
		expires:            overrideExp.Format(http.TimeFormat),
	})
	assertPersistedHeaders(t, h, bucket, "full.bin", persisted)
}

func assertPersistedHeaders(t *testing.T, h *s3Helper, bucket, key string, want objectHTTPHeaders) {
	t.Helper()
	headOut := h.mustHead(bucket, key)
	assertObjectHeadersEqual(t, "HeadObject("+key+")", objectHTTPHeaders{
		cacheControl:       aws.ToString(headOut.CacheControl),
		contentDisposition: aws.ToString(headOut.ContentDisposition),
		contentEncoding:    aws.ToString(headOut.ContentEncoding),
		contentLanguage:    aws.ToString(headOut.ContentLanguage),
		expires:            aws.ToString(headOut.ExpiresString),
	}, want)

	getOut, _ := h.mustGet(bucket, key)
	assertObjectHeadersEqual(t, "GetObject("+key+")", objectHTTPHeaders{
		cacheControl:       aws.ToString(getOut.CacheControl),
		contentDisposition: aws.ToString(getOut.ContentDisposition),
		contentEncoding:    aws.ToString(getOut.ContentEncoding),
		contentLanguage:    aws.ToString(getOut.ContentLanguage),
		expires:            aws.ToString(getOut.ExpiresString),
	}, want)
}

func assertObjectHeadersEqual(t *testing.T, label string, got, want objectHTTPHeaders) {
	t.Helper()
	if got != want {
		t.Fatalf("%s headers = %+v, want %+v", label, got, want)
	}
}

func TestS3ObjectAndBucketTaggingAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	adminH := env.s3(env.s3Client(env.adminKey))

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		h := adminH.withT(t)
		bucket := fmt.Sprintf("bkt-tags-%s", kind)
		env.createBucketCP(env.adminToken, bucket, kind)

		verifyBucketTaggingLifecycle(t, h.client, bucket)
		verifyObjectTaggingLifecycle(t, h, bucket)
		verifyCopyTaggingDirectives(t, h, bucket)
	})
}

func verifyBucketTaggingLifecycle(t *testing.T, client *s3.Client, bucket string) {
	t.Helper()
	ctx := t.Context()

	// Initially empty -> 404 NoSuchTagSet.
	_, err := client.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchTagSet")

	// Put 50 bucket tags (max allowed).
	maxBucketTags := make([]types.Tag, 0, 50)
	wantBucketTags := make(map[string]string, 50)
	for i := 1; i <= 50; i++ {
		k, v := fmt.Sprintf("bk-%02d", i), fmt.Sprintf("bv-%02d", i)
		maxBucketTags = append(maxBucketTags, types.Tag{Key: aws.String(k), Value: aws.String(v)})
		wantBucketTags[k] = v
	}
	if _, err := client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
		Bucket:  aws.String(bucket),
		Tagging: &types.Tagging{TagSet: maxBucketTags},
	}); err != nil {
		t.Fatalf("PutBucketTagging(50): %v", err)
	}
	assertTagSetEqual(t, mustGetBucketTags(t, client, bucket), wantBucketTags)

	// 51 bucket tags -> 400 InvalidTag; existing 50 tags preserved.
	tooManyBkt := append(append([]types.Tag(nil), maxBucketTags...), types.Tag{Key: aws.String("bk-51"), Value: aws.String("overflow")})
	_, err = client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
		Bucket:  aws.String(bucket),
		Tagging: &types.Tagging{TagSet: tooManyBkt},
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidTag")
	if got := mustGetBucketTags(t, client, bucket); len(got) != 50 {
		t.Fatalf("bucket tag count = %d, want 50 preserved", len(got))
	}

	// DeleteBucketTagging -> 204, then GetBucketTagging -> 404 NoSuchTagSet.
	if _, err := client.DeleteBucketTagging(ctx, &s3.DeleteBucketTaggingInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("DeleteBucketTagging: %v", err)
	}
	_, err = client.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchTagSet")
}

func verifyObjectTaggingLifecycle(t *testing.T, h *s3Helper, bucket string) {
	t.Helper()
	ctx := t.Context()

	// Untagged object -> empty TagSet and no x-amz-tagging-count header.
	h.mustPut(bucket, "untagged.txt", []byte("no-tags"))
	if tags := mustGetObjectTags(t, h.client, bucket, "untagged.txt"); len(tags) != 0 {
		t.Fatalf("untagged TagSet = %+v, want empty", tags)
	}
	if head := h.mustHead(bucket, "untagged.txt"); head.TagCount != nil {
		t.Fatalf("untagged HeadObject TagCount = %v, want nil", *head.TagCount)
	}

	// PutObject with x-amz-tagging header -> GetObjectTagging & x-amz-tagging-count on Head/Get.
	h.mustPut(bucket, "tagged.txt", []byte("tagged-body"), func(in *s3.PutObjectInput) {
		in.Tagging = aws.String("env=prod&team=ml")
	})
	assertTagSetEqual(t, mustGetObjectTags(t, h.client, bucket, "tagged.txt"), map[string]string{"env": "prod", "team": "ml"})
	if tc := aws.ToInt32(h.mustHead(bucket, "tagged.txt").TagCount); tc != 2 {
		t.Fatalf("HeadObject TagCount = %d, want 2", tc)
	}
	if getOut, _ := h.mustGet(bucket, "tagged.txt"); aws.ToInt32(getOut.TagCount) != 2 {
		t.Fatalf("GetObject TagCount = %v, want 2", getOut.TagCount)
	}

	// PutObjectTagging replaces tags; 11 tags or invalid chars rejected with 400 InvalidTag preserving existing tags.
	if _, err := h.client.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("tagged.txt"),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("tier"), Value: aws.String("gold")}}},
	}); err != nil {
		t.Fatalf("PutObjectTagging replace: %v", err)
	}
	tooManyObj := make([]types.Tag, 0, 11)
	for i := 1; i <= 11; i++ {
		tooManyObj = append(tooManyObj, types.Tag{Key: aws.String(fmt.Sprintf("k%d", i)), Value: aws.String("v")})
	}
	for _, badSet := range [][]types.Tag{tooManyObj, {{Key: aws.String("bad*key"), Value: aws.String("v")}}} {
		_, err := h.client.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
			Bucket:  aws.String(bucket),
			Key:     aws.String("tagged.txt"),
			Tagging: &types.Tagging{TagSet: badSet},
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidTag")
	}
	assertTagSetEqual(t, mustGetObjectTags(t, h.client, bucket, "tagged.txt"), map[string]string{"tier": "gold"})

	// Missing key -> 404 NoSuchKey.
	_, err := h.client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("does-not-exist.txt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")
}

func verifyCopyTaggingDirectives(t *testing.T, h *s3Helper, bucket string) {
	t.Helper()
	ctx := t.Context()

	// CopyObject TaggingDirective=COPY vs REPLACE.
	h.mustCopy(bucket, "copy-tags-keep.txt", bucket+"/tagged.txt", func(in *s3.CopyObjectInput) {
		in.TaggingDirective = types.TaggingDirectiveCopy
	})
	assertTagSetEqual(t, mustGetObjectTags(t, h.client, bucket, "copy-tags-keep.txt"), map[string]string{"tier": "gold"})

	h.mustCopy(bucket, "copy-tags-replace.txt", bucket+"/tagged.txt", func(in *s3.CopyObjectInput) {
		in.TaggingDirective = types.TaggingDirectiveReplace
		in.Tagging = aws.String("replaced=yes&env=staging")
	})
	assertTagSetEqual(t, mustGetObjectTags(t, h.client, bucket, "copy-tags-replace.txt"), map[string]string{"replaced": "yes", "env": "staging"})

	// Multipart upload with x-amz-tagging preserves tags on CompleteMultipartUpload.
	h.mustPutMultipart(bucket, "mpu-tagged.bin", [][]byte{[]byte("part-payload")}, withMultipartCreate(func(in *s3.CreateMultipartUploadInput) {
		in.Tagging = aws.String("upload=mpu&stage=prod")
	}))
	assertTagSetEqual(t, mustGetObjectTags(t, h.client, bucket, "mpu-tagged.bin"), map[string]string{"upload": "mpu", "stage": "prod"})

	// DeleteObjectTagging clears tags and removes x-amz-tagging-count.
	if _, err := h.client.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("tagged.txt")}); err != nil {
		t.Fatalf("DeleteObjectTagging: %v", err)
	}
	if tags := mustGetObjectTags(t, h.client, bucket, "tagged.txt"); len(tags) != 0 {
		t.Fatalf("TagSet after delete = %+v, want empty", tags)
	}
	if head := h.mustHead(bucket, "tagged.txt"); head.TagCount != nil {
		t.Fatalf("HeadObject TagCount after delete = %v, want nil", *head.TagCount)
	}
}

func mustGetBucketTags(t *testing.T, client *s3.Client, bucket string) []types.Tag {
	t.Helper()
	out, err := client.GetBucketTagging(t.Context(), &s3.GetBucketTaggingInput{Bucket: aws.String(bucket)})
	if err != nil {
		t.Fatalf("GetBucketTagging(%s): %v", bucket, err)
	}
	return out.TagSet
}

func mustGetObjectTags(t *testing.T, client *s3.Client, bucket, key string) []types.Tag {
	t.Helper()
	out, err := client.GetObjectTagging(t.Context(), &s3.GetObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if err != nil {
		t.Fatalf("GetObjectTagging(%s/%s): %v", bucket, key, err)
	}
	return out.TagSet
}

func TestS3TaggingRBAC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t,
		withPersistentSecretKey(),
		withConfig(func(c *server.Config) { c.Security.AllowMemberBucketCreate = true }),
	)
	ctx := t.Context()

	owner := env.createMember("owner", "member", "inherit")
	reader := env.createMember("reader", "member", "inherit")
	writer := env.createMember("writer", "member", "inherit")
	manager := env.createMember("manager", "member", "inherit")
	env.createUser("auditor", "human", "auditor", "auditor-pass-12345")
	auditorKey := env.createKey(env.adminToken, map[string]any{"name": "auditor-key", "user": "auditor", "grants": "inherit"})
	auditorClient := env.s3Client(auditorKey)
	adminH := env.s3(env.s3Client(env.adminKey))

	const bucket = "rbac-tagging-bkt"
	env.createBucketCP(owner.Token, bucket, storage.StorageCAS)
	env.upsertBucketGrant(owner.Token, bucket, "reader", []string{"read"})
	env.upsertBucketGrant(owner.Token, bucket, "writer", []string{"write"})
	env.upsertBucketGrant(owner.Token, bucket, "manager", []string{"read", "write", "delete", "list", "manage"})
	env.upsertBucketGrant(owner.Token, bucket, "auditor", []string{"read", "list"})

	env.s3(owner.Client).mustPut(bucket, "doc.txt", []byte("secret"), func(in *s3.PutObjectInput) {
		in.Tagging = aws.String("owner=true")
	})

	// Bucket tagging: owner & admin succeed; non-owner (even with manage grant) & auditor get 403 AccessDenied.
	if _, err := owner.Client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
		Bucket:  aws.String(bucket),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("dept"), Value: aws.String("eng")}}},
	}); err != nil {
		t.Fatalf("owner PutBucketTagging: %v", err)
	}
	_ = mustGetBucketTags(t, adminH.client, bucket)
	assertBucketTaggingDenied(t, bucket, reader.Client, writer.Client, manager.Client, auditorClient)

	// Object tagging RBAC: reader (read-only) vs writer (write-only) vs anonymous.
	verifyObjectTaggingRBAC(t, env, bucket, reader.Client, writer.Client)
	verifyPublicBucketTaggingPrivacy(t, env, adminH)
}

func assertBucketTaggingDenied(t *testing.T, bucket string, clients ...*s3.Client) {
	t.Helper()
	ctx := t.Context()
	for _, cli := range clients {
		_, err := cli.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: aws.String(bucket)})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
		_, err = cli.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket:  aws.String(bucket),
			Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("x"), Value: aws.String("y")}}},
		})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
		_, err = cli.DeleteBucketTagging(ctx, &s3.DeleteBucketTaggingInput{Bucket: aws.String(bucket)})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	}
}

func verifyObjectTaggingRBAC(t *testing.T, env *testEnv, bucket string, readerClient, writerClient *s3.Client) {
	t.Helper()
	ctx := t.Context()

	// reader (read only): Get succeeds; Put & Delete denied.
	_ = mustGetObjectTags(t, readerClient, bucket, "doc.txt")
	_, err := readerClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("doc.txt"),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("k"), Value: aws.String("v")}}},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = readerClient.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt")})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// writer (write only): Put & Delete succeed; Get denied.
	_, err = writerClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt")})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	if _, err := writerClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("doc.txt"),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("writer"), Value: aws.String("ok")}}},
	}); err != nil {
		t.Fatalf("writer PutObjectTagging: %v", err)
	}
	if _, err := writerClient.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt")}); err != nil {
		t.Fatalf("writer DeleteObjectTagging: %v", err)
	}

	// Unauthenticated requests on private bucket denied.
	resp, _ := env.doRawHTTP(http.MethodGet, "/"+bucket+"/doc.txt?tagging", nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anon GetObjectTagging status = %d, want 403", resp.StatusCode)
	}
}

func verifyPublicBucketTaggingPrivacy(t *testing.T, env *testEnv, adminH *s3Helper) {
	t.Helper()
	// Anonymous access on a download/public bucket:
	// - Anonymous GetObjectTagging MUST still return 403 AccessDenied.
	// - Anonymous HeadObject and GetObject succeed (200) and MUST omit x-amz-tagging-count.
	// - Authenticated HeadObject and GetObject on the same object still emit x-amz-tagging-count.
	const pubBucket = "rbac-public-tagging-bkt"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":             pubBucket,
		"storage_type":     string(storage.StorageCAS),
		"anonymous_access": "public",
	}, http.StatusCreated, nil)
	adminH.mustPut(pubBucket, "pub-doc.txt", []byte("public-content"), func(in *s3.PutObjectInput) {
		in.Tagging = aws.String("env=public&team=core")
	})

	pubTagResp, _ := env.doRawHTTP(http.MethodGet, "/"+pubBucket+"/pub-doc.txt?tagging", nil, nil)
	if pubTagResp.StatusCode != http.StatusForbidden {
		t.Fatalf("anon public GetObjectTagging status = %d, want 403", pubTagResp.StatusCode)
	}

	for _, method := range []string{http.MethodHead, http.MethodGet} {
		anonResp, bodyBytes := env.doRawHTTP(method, "/"+pubBucket+"/pub-doc.txt", nil, nil)
		if anonResp.StatusCode != http.StatusOK {
			t.Fatalf("anon %s status = %d, want 200 (body=%q)", method, anonResp.StatusCode, string(bodyBytes))
		}
		if got := anonResp.Header.Get("x-amz-tagging-count"); got != "" {
			t.Fatalf("anon %s emitted x-amz-tagging-count=%q, want omitted", method, got)
		}
	}

	if tc := aws.ToInt32(adminH.mustHead(pubBucket, "pub-doc.txt").TagCount); tc != 2 {
		t.Fatalf("auth HeadObject pub-doc.txt TagCount = %d, want 2", tc)
	}
}

func assertTagSetEqual(t *testing.T, got []types.Tag, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("TagSet length = %d, want %d (got=%+v, want=%v)", len(got), len(want), got, want)
	}
	gotMap := make(map[string]string, len(got))
	for _, tag := range got {
		gotMap[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
	}
	for k, v := range want {
		if gotMap[k] != v {
			t.Fatalf("tag[%q] = %q, want %q (full=%v)", k, gotMap[k], v, gotMap)
		}
	}
}

func TestS3NonStreamingAWSChunkedAndBareTagKeysAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))

	var lastPayloadHeader string
	inspectRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPut {
			lastPayloadHeader = r.Header.Get("X-Amz-Content-Sha256")
		}
		return env.httpClient.Transport.RoundTrip(r)
	})
	nonStreamingH := env.s3(env.s3ClientWithTransport(env.adminKey, inspectRT, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	}))

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyNonStreamingAndBareTagsBackend(t, env, nonStreamingH.withT(t), &lastPayloadHeader, kind)
	})
}

func verifyNonStreamingAndBareTagsBackend(t *testing.T, env *testEnv, h *s3Helper, lastPayloadHeader *string, kind storage.StorageType) {
	t.Helper()
	bucket := fmt.Sprintf("bkt-edge5a-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)

	// 1. Non-streaming PutObject with Content-Encoding: aws-chunked strips aws-chunked;
	//    Content-Encoding: aws-chunked, gzip preserves gzip.
	cases := []struct {
		key, body, sendCE, wantCE string
	}{
		{"ce-only.txt", "payload-1", "aws-chunked", ""},
		{"ce-gzip.txt", "payload-2", "aws-chunked, gzip", "gzip"},
	}
	for _, tc := range cases {
		h.mustPut(bucket, tc.key, []byte(tc.body), func(in *s3.PutObjectInput) {
			in.ContentEncoding = aws.String(tc.sendCE)
		})
		if strings.HasPrefix(*lastPayloadHeader, "STREAMING-") {
			t.Fatalf("%s expected non-streaming PutObject, got X-Amz-Content-Sha256=%q", tc.key, *lastPayloadHeader)
		}
		if got := aws.ToString(h.mustHead(bucket, tc.key).ContentEncoding); got != tc.wantCE {
			t.Fatalf("%s ContentEncoding = %q, want %q", tc.key, got, tc.wantCE)
		}
	}

	// 2. Bare keys without '=' in x-amz-tagging header persist with empty values.
	h.mustPut(bucket, "bare-tags.txt", []byte("tagged"), func(in *s3.PutObjectInput) {
		in.Tagging = aws.String("foo=bar&bare")
	})
	assertTagSetEqual(t, mustGetObjectTags(t, h.client, bucket, "bare-tags.txt"), map[string]string{"foo": "bar", "bare": ""})
}
