package integration_test

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/klauspost/compress/zstd"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3BucketWebsiteCRUDAndRBACAcrossBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) { c.Security.AllowMemberBucketCreate = true }),
	)
	owner := env.createMember("web-owner", "member", "inherit")
	collab := env.createMember("web-collab", "member", "inherit")
	adminS3 := env.s3Client(env.adminKey)

	forEachBackend(t, allStorageTypes, func(t *testing.T, st storage.StorageType) {
		verifyWebsiteCRUDBackend(t, env, st, adminS3, owner, collab)
	})
}

func verifyWebsiteCRUDBackend(t *testing.T, env *testEnv, st storage.StorageType, adminS3 *s3.Client, owner, collab memberBundle) {
	t.Helper()
	ctx := t.Context()
	bucket := "s3-web-" + string(st)
	env.createBucketCP(owner.Token, bucket, st)
	env.upsertBucketGrant(owner.Token, bucket, "web-collab", []string{"read", "write", "delete", "list", "manage"})

	// 1. Default unset -> 404 NoSuchWebsiteConfiguration.
	_, err := owner.Client.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchWebsiteConfiguration")

	// 2. RBAC: anonymous and collaborator (even with manage grant) receive 403 AccessDenied.
	assertWebsiteRBACDenied(t, env, bucket, collab.Client)

	// 3. Owner PutBucketWebsite (IndexDocument + ErrorDocument + RoutingRules) and GetBucketWebsite round-trip.
	mustPutBucketWebsite(t, owner.Client, bucket, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
		RoutingRules: []types.RoutingRule{{
			Condition: &types.Condition{KeyPrefixEquals: aws.String("legacy/")},
			Redirect: &types.Redirect{
				ReplaceKeyPrefixWith: aws.String(""),
				HttpRedirectCode:     aws.String("302"),
			},
		}},
	})

	got, err := adminS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String(bucket)})
	if err != nil {
		t.Fatalf("admin GetBucketWebsite: %v", err)
	}
	if got.IndexDocument == nil || aws.ToString(got.IndexDocument.Suffix) != "index.html" {
		t.Fatalf("IndexDocument = %+v, want index.html", got.IndexDocument)
	}
	if got.ErrorDocument == nil || aws.ToString(got.ErrorDocument.Key) != "404.html" {
		t.Fatalf("ErrorDocument = %+v, want 404.html", got.ErrorDocument)
	}
	if len(got.RoutingRules) != 1 || got.RoutingRules[0].Redirect == nil || got.RoutingRules[0].Redirect.ReplaceKeyPrefixWith == nil || *got.RoutingRules[0].Redirect.ReplaceKeyPrefixWith != "" {
		t.Fatalf("RoutingRules = %+v, want 1 rule with empty ReplaceKeyPrefixWith", got.RoutingRules)
	}

	// 4. RedirectAllRequestsTo round-trip.
	mustPutBucketWebsite(t, adminS3, bucket, &types.WebsiteConfiguration{
		RedirectAllRequestsTo: &types.RedirectAllRequestsTo{
			HostName: aws.String("docs.example.test"),
			Protocol: types.ProtocolHttps,
		},
	})
	got, err = owner.Client.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String(bucket)})
	if err != nil {
		t.Fatalf("owner GetBucketWebsite RedirectAll: %v", err)
	}
	if got.RedirectAllRequestsTo == nil || aws.ToString(got.RedirectAllRequestsTo.HostName) != "docs.example.test" || got.RedirectAllRequestsTo.Protocol != types.ProtocolHttps {
		t.Fatalf("RedirectAllRequestsTo = %+v", got.RedirectAllRequestsTo)
	}

	// 5. Validation failures and idempotent delete.
	assertWebsiteValidationAndDelete(t, owner.Client, bucket)
}

func assertWebsiteRBACDenied(t *testing.T, env *testEnv, bucket string, collabS3 *s3.Client) {
	t.Helper()
	ctx := t.Context()
	const sampleXML = `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>`
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		resp, _ := env.doRawHTTP(method, "/"+bucket+"?website", []byte(sampleXML), nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("anonymous %s ?website status = %d, want 403", method, resp.StatusCode)
		}
	}

	_, err := collabS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
		Bucket: aws.String(bucket),
		WebsiteConfiguration: &types.WebsiteConfiguration{
			IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = collabS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = collabS3.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
}

func assertWebsiteValidationAndDelete(t *testing.T, ownerS3 *s3.Client, bucket string) {
	t.Helper()
	ctx := t.Context()

	invalidConfigs := []*types.WebsiteConfiguration{
		{IndexDocument: &types.IndexDocument{Suffix: aws.String("bad/index.html")}},
		{RedirectAllRequestsTo: &types.RedirectAllRequestsTo{HostName: aws.String("evil.example\r\nX-Injected: 1")}},
	}
	for _, cfg := range invalidConfigs {
		_, err := ownerS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
			Bucket:               aws.String(bucket),
			WebsiteConfiguration: cfg,
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")
	}

	// Idempotent DeleteBucketWebsite (204 even when already deleted).
	for i := range 2 {
		if _, err := ownerS3.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: aws.String(bucket)}); err != nil {
			t.Fatalf("DeleteBucketWebsite attempt %d: %v", i+1, err)
		}
	}
	_, err := ownerS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchWebsiteConfiguration")
}

func mustPutBucketWebsite(t *testing.T, client *s3.Client, bucket string, cfg *types.WebsiteConfiguration) {
	t.Helper()
	if _, err := client.PutBucketWebsite(t.Context(), &s3.PutBucketWebsiteInput{
		Bucket:               aws.String(bucket),
		WebsiteConfiguration: cfg,
	}); err != nil {
		t.Fatalf("PutBucketWebsite(%s): %v", bucket, err)
	}
}

func TestS3ObjectWebsiteRedirectLocationAllPaths(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withDevMode())
	adminH := env.s3(env.s3Client(env.adminKey))

	forEachBackend(t, allStorageTypes, func(t *testing.T, st storage.StorageType) {
		verifyRedirectLocationAllWritePaths(t, env, adminH.withT(t), st)
	})
}

func verifyRedirectLocationAllWritePaths(t *testing.T, env *testEnv, h *s3Helper, st storage.StorageType) {
	t.Helper()
	bucket := "s3-redir-" + string(st)
	env.createBucketCP(env.adminToken, bucket, st)

	// 1. PutObject with x-amz-website-redirect-location echoed on HeadObject & GetObject.
	h.mustPut(bucket, "put-redir.html", []byte("body"), func(in *s3.PutObjectInput) {
		in.WebsiteRedirectLocation = aws.String("/new-page.html")
	})
	assertRedirectLocation(t, h, bucket, "put-redir.html", "/new-page.html", true)

	// 2. Multipart upload preserves x-amz-website-redirect-location through CompleteMultipartUpload.
	h.mustPutMultipart(bucket, "mp-redir.html", [][]byte{[]byte("multipart data")}, withMultipartCreate(func(in *s3.CreateMultipartUploadInput) {
		in.WebsiteRedirectLocation = aws.String("https://example.test/mp")
	}))
	assertRedirectLocation(t, h, bucket, "mp-redir.html", "https://example.test/mp", false)

	// 3. CopyObject semantics (preserve, override, replace-clear, self-copy).
	verifyRedirectCopySemantics(t, h, bucket)

	// 4. Browser POST upload persists x-amz-website-redirect-location.
	postResp, postBody := env.doBrowserPost(env.adminKey, bucket, "post-redir.html", []byte("post-body"), browserPostOptions{
		Fields: map[string]string{"x-amz-website-redirect-location": "/from-post.html"},
	})
	if postResp.StatusCode != http.StatusNoContent {
		t.Fatalf("browser POST status = %d body=%s, want 204", postResp.StatusCode, string(postBody))
	}
	assertRedirectLocation(t, h, bucket, "post-redir.html", "/from-post.html", false)

	// 5. Invalid x-amz-website-redirect-location rejected with 400 (PutObject + browser POST CRLF).
	for _, bad := range []string{"relative-no-slash.html", "ftp://example.test/x", "/" + strings.Repeat("a", 2100)} {
		_, err := h.client.PutObject(t.Context(), &s3.PutObjectInput{
			Bucket:                  aws.String(bucket),
			Key:                     aws.String("bad-redir.html"),
			Body:                    strings.NewReader("x"),
			WebsiteRedirectLocation: aws.String(bad),
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")
	}

	crlfResp, _ := env.doBrowserPost(env.adminKey, bucket, "bad-post-redir.html", []byte("x"), browserPostOptions{
		Filename: "bad.html",
		Fields:   map[string]string{"x-amz-website-redirect-location": "/ok\r\nEvil: 1"},
	})
	if crlfResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("CRLF browser POST status = %d, want 400", crlfResp.StatusCode)
	}
}

func verifyRedirectCopySemantics(t *testing.T, h *s3Helper, bucket string) {
	t.Helper()
	src := bucket + "/put-redir.html"

	h.mustCopy(bucket, "copy-preserve.html", src)
	assertRedirectLocation(t, h, bucket, "copy-preserve.html", "/new-page.html", false)

	h.mustCopy(bucket, "copy-override.html", src, func(in *s3.CopyObjectInput) {
		in.WebsiteRedirectLocation = aws.String("/overridden.html")
	})
	assertRedirectLocation(t, h, bucket, "copy-override.html", "/overridden.html", false)

	h.mustCopy(bucket, "copy-clear.html", src, func(in *s3.CopyObjectInput) {
		in.MetadataDirective = types.MetadataDirectiveReplace
	})
	assertRedirectLocation(t, h, bucket, "copy-clear.html", "", false)

	h.mustCopy(bucket, "put-redir.html", src, func(in *s3.CopyObjectInput) {
		in.WebsiteRedirectLocation = aws.String("/self-updated.html")
	})
	assertRedirectLocation(t, h, bucket, "put-redir.html", "/self-updated.html", false)
}

func assertRedirectLocation(t *testing.T, h *s3Helper, bucket, key, want string, alsoCheckGet bool) {
	t.Helper()
	headOut := h.mustHead(bucket, key)
	if got := aws.ToString(headOut.WebsiteRedirectLocation); got != want {
		t.Fatalf("HeadObject(%s/%s) WebsiteRedirectLocation = %q, want %q", bucket, key, got, want)
	}
	if alsoCheckGet {
		getOut, _ := h.mustGet(bucket, key)
		if got := aws.ToString(getOut.WebsiteRedirectLocation); got != want {
			t.Fatalf("GetObject(%s/%s) WebsiteRedirectLocation = %q, want %q", bucket, key, got, want)
		}
	}
}

func TestLiveWebsiteServingPrecedenceSecurityAndSemantics(t *testing.T) {
	t.Parallel()

	sink := &recordingAuditSink{}
	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.Maintenance.DisableBackgroundWorkers = true
			c.HTTP.PublicURL = "http://control.example.test"
			c.HTTP.S3Domain = "s3.example.test"
			c.HTTP.WebsiteDomain = "sites.example.test"
			c.HTTP.WebsiteCustomDomains = []string{"www.acme.test"}
			c.HTTP.AllowedHosts = []string{"blog.acme.test"}
			c.Audit.Level = string(audit.LevelAll)
		}),
		withAuditSinks(sink),
	)
	adminH := env.s3(env.s3Client(env.adminKey))

	for _, st := range allStorageTypes {
		bkt := "site-" + string(st)
		setupWebsiteFixtures(t, env, adminH, bkt, st)
		host := bkt + ".sites.example.test"
		t.Run(string(st)+"/serving-semantics", func(t *testing.T) {
			verifyWebsiteIndexErrorAndRedirects(t, env, host, st)
			verifyWebsiteRoutingRules(t, env, host)
		})
	}

	t.Run("host-precedence-and-snowy-isolation", func(t *testing.T) {
		verifyWebsitePrecedenceAndSecurity(t, env, adminH.withT(t))
	})
	t.Run("public-access-and-restrict-public-buckets", func(t *testing.T) {
		verifyWebsitePublicAccessAndPAB(t, env, adminH.withT(t))
	})
	t.Run("redirect-all-requests-to", func(t *testing.T) {
		verifyWebsiteRedirectAll(t, env, adminH.withT(t))
	})
	t.Run("sse-s3-and-sse-c", func(t *testing.T) {
		verifyWebsiteSSE(t, env, adminH.withT(t))
	})
	t.Run("zero-sqlite-writes-on-website-reads", func(t *testing.T) {
		verifyWebsiteZeroWriteReads(t, env)
	})
	t.Run("audit-and-metrics", func(t *testing.T) {
		verifyWebsiteAuditAndMetrics(t, env, adminH.withT(t), sink)
	})
}

func setupWebsiteFixtures(t *testing.T, env *testEnv, h *s3Helper, bkt string, st storage.StorageType) {
	t.Helper()
	env.createBucketCP(env.adminToken, bkt, st)
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bkt, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)

	mustPutBucketWebsite(t, h.client, bkt, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
		RoutingRules: []types.RoutingRule{
			{
				Condition: &types.Condition{KeyPrefixEquals: aws.String("old/")},
				Redirect:  &types.Redirect{ReplaceKeyPrefixWith: aws.String("new/"), HttpRedirectCode: aws.String("302")},
			},
			{
				Condition: &types.Condition{KeyPrefixEquals: aws.String("strip/")},
				Redirect:  &types.Redirect{ReplaceKeyPrefixWith: aws.String("")},
			},
			{
				Condition: &types.Condition{KeyPrefixEquals: aws.String("gone/")},
				Redirect:  &types.Redirect{ReplaceKeyWith: aws.String("replacement.html"), HttpRedirectCode: aws.String("307")},
			},
			{
				Condition: &types.Condition{KeyPrefixEquals: aws.String("missing-redir/"), HttpErrorCodeReturnedEquals: aws.String("404")},
				Redirect:  &types.Redirect{ReplaceKeyWith: aws.String("fallback.html"), HttpRedirectCode: aws.String("302")},
			},
		},
	})

	objects := []struct{ key, body, ct, cc, redir string }{
		{"index.html", "<h1>Home " + string(st) + "</h1>", "text/html; charset=utf-8", "public, max-age=60", ""},
		{"docs/index.html", "<h1>Docs</h1>", "text/html", "", ""},
		{"404.html", "<h1>Custom 404</h1>", "text/html", "", ""},
		{"hello.txt", "0123456789", "text/plain", "max-age=30", ""},
		{"moved.html", "ignored", "text/html", "", "/docs/"},
		{"expiring.txt", "expires soon", "text/plain", "", ""},
	}
	for _, obj := range objects {
		h.mustPut(bkt, obj.key, []byte(obj.body), func(in *s3.PutObjectInput) {
			in.ContentType = aws.String(obj.ct)
			if obj.cc != "" {
				in.CacheControl = aws.String(obj.cc)
			}
			if obj.redir != "" {
				in.WebsiteRedirectLocation = aws.String(obj.redir)
			}
		})
	}

	h.mustPutLifecycle(bkt, types.LifecycleRule{
		ID:         aws.String("expire-tmp"),
		Status:     types.ExpirationStatusEnabled,
		Filter:     &types.LifecycleRuleFilter{Prefix: aws.String("expiring.")},
		Expiration: &types.LifecycleExpiration{Days: aws.Int32(7)},
	})
}

func verifyWebsiteIndexErrorAndRedirects(t *testing.T, env *testEnv, host string, st storage.StorageType) {
	t.Helper()

	// Root -> index.html with persisted headers & ETag.
	resp, body := env.doHostHTTP(http.MethodGet, host, "/", nil)
	if resp.StatusCode != http.StatusOK || string(body) != "<h1>Home "+string(st)+"</h1>" {
		t.Fatalf("GET / = %d %q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Cache-Control") != "public, max-age=60" {
		t.Fatalf("Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != "" {
		t.Fatalf("website GET / Content-Security-Policy = %q, want omitted", got)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag on website GET")
	}

	// Conditional If-None-Match -> 304 Not Modified.
	resp, body = env.doHostHTTP(http.MethodGet, host, "/", map[string]string{"If-None-Match": etag})
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("GET / If-None-Match = %d %q, want 304", resp.StatusCode, string(body))
	}

	// Directory with and without trailing slash.
	resp, body = env.doHostHTTP(http.MethodGet, host, "/docs/", nil)
	if resp.StatusCode != http.StatusOK || string(body) != "<h1>Docs</h1>" {
		t.Fatalf("GET /docs/ = %d %q", resp.StatusCode, string(body))
	}
	assertHostRedirect(t, env, http.MethodGet, host, "/docs?v=1", http.StatusFound, "/docs/?v=1")

	// Object x-amz-website-redirect-location -> 301 on GET & HEAD.
	assertHostRedirect(t, env, http.MethodGet, host, "/moved.html", http.StatusMovedPermanently, "/docs/")
	assertHostRedirect(t, env, http.MethodHead, host, "/moved.html", http.StatusMovedPermanently, "/docs/")

	// Range request -> 206 Partial Content; dynamic x-amz-expiration on website GET.
	resp, body = env.doHostHTTP(http.MethodGet, host, "/hello.txt", map[string]string{"Range": "bytes=0-4"})
	if resp.StatusCode != http.StatusPartialContent || string(body) != "01234" {
		t.Fatalf("Range GET = %d %q, want 206 01234", resp.StatusCode, string(body))
	}
	resp, _ = env.doHostHTTP(http.MethodGet, host, "/expiring.txt", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("x-amz-expiration"), `rule-id="expire-tmp"`) {
		t.Fatalf("x-amz-expiration = %q (status %d)", resp.Header.Get("x-amz-expiration"), resp.StatusCode)
	}

	// ErrorDocument served with original 404 status on GET and empty body on HEAD.
	resp, body = env.doHostHTTP(http.MethodGet, host, "/does-not-exist", nil)
	if resp.StatusCode != http.StatusNotFound || string(body) != "<h1>Custom 404</h1>" {
		t.Fatalf("ErrorDocument GET = %d %q", resp.StatusCode, string(body))
	}
	resp, body = env.doHostHTTP(http.MethodHead, host, "/does-not-exist", nil)
	if resp.StatusCode != http.StatusNotFound || len(body) != 0 {
		t.Fatalf("ErrorDocument HEAD = %d %q", resp.StatusCode, string(body))
	}

	// Method restriction -> 405 Method Not Allowed with Allow: GET, HEAD.
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		resp, _ = env.doHostHTTP(m, host, "/", nil)
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s / = %d Allow=%q, want 405 GET, HEAD", m, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
}

func verifyWebsiteRoutingRules(t *testing.T, env *testEnv, host string) {
	t.Helper()
	cases := []struct {
		path    string
		status  int
		wantLoc string
	}{
		{"/old/page.html?q=2", http.StatusFound, "http://" + host + "/new/page.html?q=2"},
		{"/strip/a.html", http.StatusMovedPermanently, "http://" + host + "/a.html"},
		{"/gone/any", http.StatusTemporaryRedirect, "http://" + host + "/replacement.html"},
		{"/missing-redir/nope", http.StatusFound, "http://" + host + "/fallback.html"},
	}
	for _, tc := range cases {
		assertHostRedirect(t, env, http.MethodGet, host, tc.path, tc.status, tc.wantLoc)
	}
}

func assertHostRedirect(t *testing.T, env *testEnv, method, host, path string, wantStatus int, wantLoc string) {
	t.Helper()
	resp, _ := env.doHostHTTP(method, host, path, nil)
	if resp.StatusCode != wantStatus || resp.Header.Get("Location") != wantLoc {
		t.Fatalf("%s %s (Host=%s) = %d loc=%q, want %d %q", method, path, host, resp.StatusCode, resp.Header.Get("Location"), wantStatus, wantLoc)
	}
}

func seedPublicIndexBucket(t *testing.T, env *testEnv, h *s3Helper, bucket, indexHTML string) {
	t.Helper()
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bucket, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
	mustPutBucketWebsite(t, h.client, bucket, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
	})
	h.mustPut(bucket, "index.html", []byte(indexHTML), func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/html")
	})
}

func verifyWebsitePrecedenceAndSecurity(t *testing.T, env *testEnv, h *s3Helper) {
	t.Helper()

	// Tier 1: <bucket>.s3.example.test (including trailing-dot FQDN) -> S3 REST virtual-hosted API.
	for _, s3Host := range []string{"site-cas.s3.example.test", "site-cas.s3.example.test."} {
		resp, body := env.doHostHTTP(http.MethodGet, s3Host, "/", nil)
		if strings.Contains(string(body), "<h1>Home cas</h1>") {
			t.Fatalf("Tier 1 S3 virtual host %s served website index.html! status=%d body=%q", s3Host, resp.StatusCode, string(body))
		}
	}

	// Tier 2: primary --public-url host, bare --s3-domain, and loopback serve Control Plane /snowy/healthz.
	for _, cpHost := range []string{"control.example.test", "s3.example.test", "127.0.0.1:" + env.port} {
		resp, _ := env.doHostHTTP(http.MethodGet, cpHost, "/snowy/healthz", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Tier 2 host %s /snowy/healthz = %d, want 200", cpHost, resp.StatusCode)
		}
	}

	// Tier 3: trailing-dot website host serves content, and website hosts NEVER serve /snowy*.
	resp, body := env.doHostHTTP(http.MethodGet, "site-cas.sites.example.test.", "/", nil)
	if resp.StatusCode != http.StatusOK || string(body) != "<h1>Home cas</h1>" {
		t.Fatalf("trailing-dot website host GET / = %d %q", resp.StatusCode, string(body))
	}
	assertWebsiteHostIsolatesControlPlane(t, env,
		"site-cas.sites.example.test",
		"site-cas.sites.example.test.",
		"sites.example.test",
		"sites.example.test.",
	)

	// Unauthorized exact-FQDN bucket cannot hijack website serving.
	seedPublicIndexBucket(t, env, h, "rogue.acme.test", "<h1>ROGUE</h1>")
	resp, body = env.doHostHTTP(http.MethodGet, "rogue.acme.test", "/", nil)
	if strings.Contains(string(body), "<h1>ROGUE</h1>") {
		t.Fatalf("unauthorized exact-FQDN host rogue.acme.test hijacked website serving! status=%d body=%q", resp.StatusCode, string(body))
	}

	// Tier 4a (--website-custom-domains) & Tier 4b (--allowed-hosts) serve matching buckets and isolate /snowy*.
	for _, tc := range []struct{ host, html string }{
		{"www.acme.test", "<h1>ACME</h1>"},
		{"blog.acme.test", "<h1>BLOG</h1>"},
	} {
		seedPublicIndexBucket(t, env, h, tc.host, tc.html)
		resp, body = env.doHostHTTP(http.MethodGet, tc.host, "/", nil)
		if resp.StatusCode != http.StatusOK || string(body) != tc.html {
			t.Fatalf("exact FQDN %s GET / = %d %q", tc.host, resp.StatusCode, string(body))
		}
		resp, _ = env.doHostHTTP(http.MethodGet, tc.host, "/snowy/healthz", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("exact FQDN %s /snowy/healthz = %d, want 404", tc.host, resp.StatusCode)
		}
	}
}

func assertWebsiteHostIsolatesControlPlane(t *testing.T, env *testEnv, hosts ...string) {
	t.Helper()
	cpPaths := []string{"/snowy", "/snowy/healthz", "/snowy/readyz", "/snowy/metrics", "/snowy/api/v1/status"}
	for _, webHost := range hosts {
		for _, cpPath := range cpPaths {
			resp, body := env.doHostHTTP(http.MethodGet, webHost, cpPath, nil)
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("website host %s served %s with status %d (body=%q), want 404", webHost, cpPath, resp.StatusCode, string(body))
			}
		}
	}
}

func verifyWebsitePublicAccessAndPAB(t *testing.T, env *testEnv, h *s3Helper) {
	t.Helper()
	ctx := t.Context()
	const bkt = "site-pab"
	env.createBucketCP(env.adminToken, bkt, storage.StorageCAS)
	mustPutBucketWebsite(t, h.client, bkt, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
	})
	h.mustPut(bkt, "index.html", []byte("SECRET-INDEX"))
	h.mustPut(bkt, "404.html", []byte("SECRET-404"))

	host := bkt + ".sites.example.test"

	// Private bucket -> 403 even with Bearer token; never leaks index or error doc.
	resp, body := env.doHostHTTP(http.MethodGet, host, "/", map[string]string{"Authorization": "Bearer " + env.adminToken})
	if resp.StatusCode != http.StatusForbidden || strings.Contains(string(body), "SECRET") {
		t.Fatalf("private website GET / = %d %q", resp.StatusCode, string(body))
	}

	// Enable public download -> 200 OK.
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bkt, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
	resp, body = env.doHostHTTP(http.MethodGet, host, "/", nil)
	if resp.StatusCode != http.StatusOK || string(body) != "SECRET-INDEX" {
		t.Fatalf("public website GET / = %d %q", resp.StatusCode, string(body))
	}

	// Enable RestrictPublicBuckets -> 403 Forbidden HTML without leaking objects or 404.html.
	if _, err := h.client.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
		Bucket:                         aws.String(bkt),
		PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{RestrictPublicBuckets: aws.Bool(true)},
	}); err != nil {
		t.Fatalf("PutPublicAccessBlock: %v", err)
	}
	for _, path := range []string{"/", "/missing"} {
		resp, body = env.doHostHTTP(http.MethodGet, host, path, nil)
		if resp.StatusCode != http.StatusForbidden || strings.Contains(string(body), "SECRET") {
			t.Fatalf("RestrictPublicBuckets GET %s = %d %q", path, resp.StatusCode, string(body))
		}
	}

	// Clear RestrictPublicBuckets -> 200 OK restored.
	if _, err := h.client.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String(bkt)}); err != nil {
		t.Fatalf("DeletePublicAccessBlock: %v", err)
	}
	resp, body = env.doHostHTTP(http.MethodGet, host, "/", nil)
	if resp.StatusCode != http.StatusOK || string(body) != "SECRET-INDEX" {
		t.Fatalf("restored website GET / = %d %q", resp.StatusCode, string(body))
	}
}

func verifyWebsiteRedirectAll(t *testing.T, env *testEnv, h *s3Helper) {
	t.Helper()
	const bkt = "site-redir-all"
	env.createBucketCP(env.adminToken, bkt, storage.StorageCAS)
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bkt, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
	mustPutBucketWebsite(t, h.client, bkt, &types.WebsiteConfiguration{
		RedirectAllRequestsTo: &types.RedirectAllRequestsTo{
			HostName: aws.String("new.example.test"),
			Protocol: types.ProtocolHttps,
		},
	})
	assertHostRedirect(t, env, http.MethodGet, bkt+".sites.example.test", "/a/b?k=v", http.StatusMovedPermanently, "https://new.example.test/a/b?k=v")
}

func verifyWebsiteSSE(t *testing.T, env *testEnv, h *s3Helper) {
	t.Helper()
	for _, st := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		bkt := "site-sse-" + string(st)
		env.createBucketCP(env.adminToken, bkt, st)
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bkt, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
		mustPutBucketWebsite(t, h.client, bkt, &types.WebsiteConfiguration{
			IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		})

		h.mustPut(bkt, "index.html", []byte("<h1>SSE-S3 OK</h1>"), func(in *s3.PutObjectInput) {
			in.ContentType = aws.String("text/html")
			in.ServerSideEncryption = types.ServerSideEncryptionAes256
		})

		keyB64, md5B64 := generateSSECKey(t)
		h.mustPut(bkt, "secret-c.html", []byte("<h1>SECRET-CUSTOMER-KEY-BODY</h1>"), func(in *s3.PutObjectInput) {
			in.SSECustomerAlgorithm = aws.String("AES256")
			in.SSECustomerKey = aws.String(keyB64)
			in.SSECustomerKeyMD5 = aws.String(md5B64)
		})

		host := bkt + ".sites.example.test"
		resp, body := env.doHostHTTP(http.MethodGet, host, "/", nil)
		if resp.StatusCode != http.StatusOK || string(body) != "<h1>SSE-S3 OK</h1>" {
			t.Fatalf("SSE-S3 website GET (%s) = %d %q", st, resp.StatusCode, string(body))
		}
		resp, body = env.doHostHTTP(http.MethodGet, host, "/secret-c.html", nil)
		if resp.StatusCode != http.StatusBadRequest || strings.Contains(string(body), "SECRET-CUSTOMER-KEY-BODY") {
			t.Fatalf("SSE-C website GET (%s) = %d %q, want 400", st, resp.StatusCode, string(body))
		}
	}
}

func verifyWebsiteZeroWriteReads(t *testing.T, env *testEnv) {
	t.Helper()
	ctx := t.Context()
	readDataVersion := env.openDataVersionObserver(t)
	beforeVer := readDataVersion(ctx)

	for range 5 {
		resp, _ := env.doHostHTTP(http.MethodGet, "site-cas.sites.example.test", "/", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET / status = %d", resp.StatusCode)
		}
		resp, _ = env.doHostHTTP(http.MethodHead, "site-cas.sites.example.test", "/hello.txt", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HEAD /hello.txt status = %d", resp.StatusCode)
		}
	}

	if afterVer := readDataVersion(ctx); beforeVer != afterVer {
		t.Fatalf("SQLite data_version changed from %d to %d during website GET/HEAD reads", beforeVer, afterVer)
	}
}

func verifyWebsiteAuditAndMetrics(t *testing.T, env *testEnv, h *s3Helper, sink *recordingAuditSink) {
	t.Helper()
	ctx := t.Context()
	if !sink.HasAction(t, "PutBucketWebsite", audit.CategoryControl) {
		t.Fatal("missing control audit outcome event for PutBucketWebsite")
	}
	if !sink.HasAction(t, "WebsiteServe", audit.CategoryDataRead) {
		t.Fatal("missing data_read audit outcome event for WebsiteServe")
	}

	foundAnon := false
	for _, ev := range sink.Events(t) {
		if ev.Action == "WebsiteServe" && ev.Actor.AuthType == audit.AuthTypeAnonymous {
			foundAnon = true
			break
		}
	}
	if !foundAnon {
		t.Fatal("expected WebsiteServe audit event with AuthTypeAnonymous")
	}

	// Trigger GetBucketWebsite and DeleteBucketWebsite so all 4 metrics appear.
	_, _ = h.client.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String("site-redir-all")})
	_, _ = h.client.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: aws.String("site-redir-all")})

	metricsBody := env.scrapeMetrics(env.adminToken)
	for _, op := range []string{"PutBucketWebsite", "GetBucketWebsite", "DeleteBucketWebsite", "WebsiteServe"} {
		if !strings.Contains(metricsBody, `operation="`+op+`"`) {
			t.Fatalf("/snowy/metrics missing operation=%q", op)
		}
	}
}

func TestS3WebsiteStrictAuditClassification(t *testing.T) {
	t.Parallel()

	sink := &recordingAuditSink{}
	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.Audit.Level = string(audit.LevelControl)
			c.Audit.Mode = string(audit.ModeStrict)
		}),
		withAuditSinks(sink),
	)
	ctx := t.Context()
	adminS3 := env.s3Client(env.adminKey)

	env.createBucketCP(env.adminToken, "audit-web-bkt", storage.StorageCAS)

	mustPutBucketWebsite(t, adminS3, "audit-web-bkt", &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
	})
	if _, err := adminS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String("audit-web-bkt")}); err != nil {
		t.Fatalf("GetBucketWebsite: %v", err)
	}
	if _, err := adminS3.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: aws.String("audit-web-bkt")}); err != nil {
		t.Fatalf("DeleteBucketWebsite: %v", err)
	}

	for _, action := range []string{"PutBucketWebsite", "GetBucketWebsite", "DeleteBucketWebsite"} {
		if !sink.HasAction(t, action, audit.CategoryControl) {
			t.Fatalf("missing control audit outcome event for %s", action)
		}
	}

	// Fail closed with 503 ServiceUnavailable when strict audit sink fails.
	sink.SetError(errors.New("simulated audit sink write failure"))
	_, err := adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
		Bucket: aws.String("audit-web-bkt"),
		WebsiteConfiguration: &types.WebsiteConfiguration{
			IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		},
	})
	assertS3Error(t, err, http.StatusServiceUnavailable, "ServiceUnavailable")

	sink.SetError(nil)
	_, err = adminS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String("audit-web-bkt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchWebsiteConfiguration")
}

func TestWebsiteServingOmitsSandboxCSP(t *testing.T) {
	t.Parallel()

	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.HTTP.PublicURL = "http://control.example.test"
			c.HTTP.S3Domain = "s3.example.test"
			c.HTTP.WebsiteDomain = "sites.example.test"
			c.HTTP.WebsiteCustomDomains = []string{"www.acme.test"}
			c.HTTP.AllowedHosts = []string{"blog.acme.test"}
		}),
	)
	adminH := env.s3(env.s3Client(env.adminKey))

	seedSite := func(bucket string) {
		t.Helper()
		env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bucket, env.adminToken, map[string]any{
			"anonymous_access": "download",
		}, http.StatusOK, nil)
		mustPutBucketWebsite(t, adminH.client, bucket, &types.WebsiteConfiguration{
			IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
			ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
		})
		adminH.mustPut(bucket, "index.html", []byte("<h1>Interactive</h1><script>window.ok=1</script>"), func(in *s3.PutObjectInput) {
			in.ContentType = aws.String("text/html; charset=utf-8")
		})
		adminH.mustPut(bucket, "guide.pdf", []byte("%PDF-1.4\n%website-pdf"), func(in *s3.PutObjectInput) {
			in.ContentType = aws.String("application/pdf")
		})
		adminH.mustPut(bucket, "404.html", []byte("<h1>Not Found</h1>"), func(in *s3.PutObjectInput) {
			in.ContentType = aws.String("text/html; charset=utf-8")
		})
	}

	seedSite("docs-site")
	seedSite("www.acme.test")
	seedSite("blog.acme.test")

	// Static Website Hosting (--website-domain and custom domains) MUST omit Content-Security-Policy: sandbox.
	websiteHosts := []string{
		"docs-site.sites.example.test",
		"www.acme.test",
		"blog.acme.test",
	}
	for _, host := range websiteHosts {
		assertWebsiteUnsandboxed(t, env, host, "/", http.StatusOK, "text/html; charset=utf-8")
		assertWebsiteUnsandboxed(t, env, host, "/guide.pdf", http.StatusOK, "application/pdf")
		assertWebsiteUnsandboxed(t, env, host, "/missing-page", http.StatusNotFound, "text/html; charset=utf-8")
	}

	// Contrast: the same objects served via S3 REST (path-style and virtual-hosted) MUST emit nosniff + CSP sandbox.
	s3Reads := []struct {
		label  string
		host   string
		path   string
		wantCT string
	}{
		{"path-style HTML", "control.example.test", "/docs-site/index.html", "text/html; charset=utf-8"},
		{"path-style PDF", "control.example.test", "/docs-site/guide.pdf", "application/pdf"},
		{"virtual-hosted HTML", "docs-site.s3.example.test", "/index.html", "text/html; charset=utf-8"},
		{"virtual-hosted PDF", "docs-site.s3.example.test", "/guide.pdf", "application/pdf"},
	}
	for _, tc := range s3Reads {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			resp, body := env.doHostHTTP(method, tc.host, tc.path, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("S3 REST %s (%s) = %d %s", tc.label, method, resp.StatusCode, string(body))
			}
			assertIntegrationObjectHardeningHeaders(t, "S3 REST "+tc.label+" "+method, resp.Header, tc.wantCT, "")
		}
	}
}

func assertWebsiteUnsandboxed(t *testing.T, env *testEnv, host, path string, wantStatus int, wantCT string) {
	t.Helper()
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		resp, body := env.doHostHTTP(method, host, path, nil)
		if resp.StatusCode != wantStatus {
			t.Fatalf("website %s %s (Host=%s) = %d %s, want %d", method, path, host, resp.StatusCode, string(body), wantStatus)
		}
		if got := resp.Header.Get("Content-Security-Policy"); got != "" {
			t.Fatalf("website %s %s (Host=%s) Content-Security-Policy = %q, want omitted", method, path, host, got)
		}
		if got := resp.Header.Get("Content-Type"); got != wantCT {
			t.Fatalf("website %s %s (Host=%s) Content-Type = %q, want %q", method, path, host, got, wantCT)
		}
	}
}

type wireHTTPResp struct {
	StatusCode       int
	Header           http.Header
	ContentLength    int64
	TransferEncoding []string
}

func newRawWireClient(t *testing.T, env *testEnv) *http.Client {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:    env.tlsConfig,
			DisableCompression: true,
		},
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func doHostWireHTTP(t *testing.T, client *http.Client, env *testEnv, method, host, path string, headers map[string]string) (wireHTTPResp, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, env.baseURL+path, http.NoBody)
	if err != nil {
		t.Fatalf("new wire request %s %s (Host=%s): %v", method, path, host, err)
	}
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("wire %s %s (Host=%s) failed: %v", method, path, host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := readAllClose(t, resp.Body)
	return wireHTTPResp{
		StatusCode:       resp.StatusCode,
		Header:           resp.Header.Clone(),
		ContentLength:    resp.ContentLength,
		TransferEncoding: slices.Clone(resp.TransferEncoding),
	}, body
}

func doSignedWireS3(t *testing.T, client *http.Client, env *testEnv, cred s3Cred, method, pathAndQuery string, headers map[string]string) (wireHTTPResp, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, env.baseURL+pathAndQuery, http.NoBody)
	if err != nil {
		t.Fatalf("new signed wire request %s %s: %v", method, pathAndQuery, err)
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	sum := sha256.Sum256(nil)
	payloadHash := hex.EncodeToString(sum[:])
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signer := v4.NewSigner()
	if err := signer.SignHTTP(
		t.Context(),
		aws.Credentials{
			AccessKeyID:     cred.AccessKeyID,
			SecretAccessKey: cred.SecretAccessKey,
			SessionToken:    cred.SessionToken,
		},
		req,
		payloadHash,
		"s3",
		testRegion,
		time.Now().UTC(),
		func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		},
	); err != nil {
		t.Fatalf("SignHTTP %s %s: %v", method, pathAndQuery, err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("signed wire S3 %s %s failed: %v", method, pathAndQuery, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := readAllClose(t, resp.Body)
	return wireHTTPResp{
		StatusCode:       resp.StatusCode,
		Header:           resp.Header.Clone(),
		ContentLength:    resp.ContentLength,
		TransferEncoding: slices.Clone(resp.TransferEncoding),
	}, body
}

func decompressWebsiteBody(t *testing.T, encoding string, raw []byte) []byte {
	t.Helper()
	switch encoding {
	case "zstd":
		dec, err := zstd.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		defer dec.Close()
		out, err := io.ReadAll(dec)
		if err != nil {
			t.Fatalf("zstd decode: %v", err)
		}
		return out
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		defer func() { _ = gr.Close() }()
		out, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("gzip decode: %v", err)
		}
		return out
	default:
		t.Fatalf("unexpected encoding %q", encoding)
		return nil
	}
}

func strongAndWeakETag(t *testing.T, putOut *s3.PutObjectOutput) (strong, weak string) {
	t.Helper()
	raw := strings.TrimSpace(aws.ToString(putOut.ETag))
	raw = strings.TrimPrefix(raw, "W/")
	raw = strings.Trim(raw, `"`)
	if raw == "" {
		t.Fatal("PutObject returned empty ETag")
	}
	strong = `"` + raw + `"`
	weak = `W/` + strong
	return strong, weak
}

func assertCompressedWireGET(
	t *testing.T,
	label string,
	resp wireHTTPResp,
	body []byte,
	wantStatus int,
	wantEnc, wantWeakETag string,
	wantExactCL bool,
	wantPlain []byte,
) {
	t.Helper()
	if resp.StatusCode != wantStatus || resp.Header.Get("Content-Encoding") != wantEnc {
		t.Fatalf("%s = status %d ce=%q, want %d %q", label, resp.StatusCode, resp.Header.Get("Content-Encoding"), wantStatus, wantEnc)
	}
	if resp.Header.Get("ETag") != wantWeakETag {
		t.Fatalf("%s ETag = %q, want %q", label, resp.Header.Get("ETag"), wantWeakETag)
	}
	if resp.Header.Get("Vary") != "Accept-Encoding" || len(resp.Header.Values("Vary")) != 1 {
		t.Fatalf("%s Vary = %v, want [Accept-Encoding]", label, resp.Header.Values("Vary"))
	}
	if wantExactCL {
		wantCL := strconv.Itoa(len(body))
		if resp.Header.Get("Content-Length") != wantCL || resp.ContentLength != int64(len(body)) || len(resp.TransferEncoding) != 0 {
			t.Fatalf("%s buffered framing: CL=%q resp.ContentLength=%d TE=%v, want CL=%s",
				label, resp.Header.Get("Content-Length"), resp.ContentLength, resp.TransferEncoding, wantCL)
		}
	} else {
		if resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 || !slices.Contains(resp.TransferEncoding, "chunked") {
			t.Fatalf("%s streamed framing: CL=%q resp.ContentLength=%d TE=%v, want omitted CL + chunked",
				label, resp.Header.Get("Content-Length"), resp.ContentLength, resp.TransferEncoding)
		}
	}
	if got := decompressWebsiteBody(t, wantEnc, body); !bytes.Equal(got, wantPlain) {
		t.Fatalf("%s decompressed body mismatch (got %d bytes, want %d bytes)", label, len(got), len(wantPlain))
	}
}

func assertCompressedWireHEAD(
	t *testing.T,
	label string,
	resp wireHTTPResp,
	body []byte,
	wantStatus int,
	wantEnc, wantWeakETag string,
) {
	t.Helper()
	if resp.StatusCode != wantStatus || len(body) != 0 {
		t.Fatalf("%s = status %d bodyLen=%d, want %d 0", label, resp.StatusCode, len(body), wantStatus)
	}
	if resp.Header.Get("Content-Encoding") != wantEnc {
		t.Fatalf("%s Content-Encoding = %q, want %q", label, resp.Header.Get("Content-Encoding"), wantEnc)
	}
	if resp.Header.Get("ETag") != wantWeakETag {
		t.Fatalf("%s ETag = %q, want %q", label, resp.Header.Get("ETag"), wantWeakETag)
	}
	if resp.Header.Get("Vary") != "Accept-Encoding" || len(resp.Header.Values("Vary")) != 1 {
		t.Fatalf("%s Vary = %v, want [Accept-Encoding]", label, resp.Header.Values("Vary"))
	}
	if resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 {
		t.Fatalf("%s Content-Length = %q (resp.ContentLength=%d), want omitted",
			label, resp.Header.Get("Content-Length"), resp.ContentLength)
	}
}

func assertUncompressedWireGET(
	t *testing.T,
	label string,
	resp wireHTTPResp,
	body []byte,
	wantStatus int,
	wantCE, wantStrongETag, wantVary string,
	wantPlain []byte,
) {
	t.Helper()
	if resp.StatusCode != wantStatus || resp.Header.Get("Content-Encoding") != wantCE {
		t.Fatalf("%s = status %d ce=%q, want %d %q", label, resp.StatusCode, resp.Header.Get("Content-Encoding"), wantStatus, wantCE)
	}
	if resp.Header.Get("Vary") != wantVary {
		t.Fatalf("%s Vary = %q (all=%v), want %q", label, resp.Header.Get("Vary"), resp.Header.Values("Vary"), wantVary)
	}
	if wantStrongETag != "" && resp.Header.Get("ETag") != wantStrongETag {
		t.Fatalf("%s ETag = %q, want strong %q", label, resp.Header.Get("ETag"), wantStrongETag)
	}
	if strings.HasPrefix(resp.Header.Get("ETag"), "W/") {
		t.Fatalf("%s ETag = %q, want strong (non-weak) ETag", label, resp.Header.Get("ETag"))
	}
	wantCL := strconv.Itoa(len(wantPlain))
	if resp.Header.Get("Content-Length") != wantCL || resp.ContentLength != int64(len(wantPlain)) {
		t.Fatalf("%s Content-Length = %q (resp.ContentLength=%d), want %s",
			label, resp.Header.Get("Content-Length"), resp.ContentLength, wantCL)
	}
	if !bytes.Equal(body, wantPlain) {
		t.Fatalf("%s body mismatch (got %d bytes, want %d bytes)", label, len(body), len(wantPlain))
	}
}

type websiteCompressionFixture struct {
	bucket           string
	noErrBucket      string
	host             string
	noErrHost        string
	cacheControl     string
	expiresHTTP      string
	indexHTML        []byte
	indexStrong      string
	indexWeak        string
	smallJSON        []byte
	smallStrong      string
	smallWeak        string
	incompressible   []byte
	incompWeak       string
	largeJS          []byte
	largeStrong      string
	largeWeak        string
	errDocHTML       []byte
	errDocStrong     string
	errDocWeak       string
	preEncodedJS     []byte
	preEncodedStrong string
	tinyTxt          []byte
	tinyStrong       string
	emptyStrong      string
	logoPNG          []byte
	logoStrong       string
	blobBin          []byte
	blobStrong       string
	appCSS           []byte
	appCSSWeak       string
	sseCSS           []byte
	sseCSSWeak       string
	sseLargeCSS      []byte
	sseLargeCSSWeak  string
}

func TestWebsiteCompressionAcrossBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.Maintenance.DisableBackgroundWorkers = true
			c.HTTP.PublicURL = "http://control.example.test"
			c.HTTP.S3Domain = "s3.example.test"
			c.HTTP.WebsiteDomain = "sites.example.test"
		}),
	)
	wireClient := newRawWireClient(t, env)
	adminH := env.s3(env.s3Client(env.adminKey))

	forEachBackend(t, allStorageTypes, func(t *testing.T, st storage.StorageType) {
		h := adminH.withT(t)
		fx := setupWebsiteCompressionFixtures(t, env, h, st)
		verifyWebsiteCompressionNegotiation(t, wireClient, env, fx)
		verifyWebsiteCompressionBufferedStreamedAndHead(t, wireClient, env, fx)
		verifyWebsiteCompressionNotModifiedAndIfMatch(t, wireClient, env, fx)
		verifyWebsiteCompressionSSEAndZeroWrites(t, wireClient, env, st, fx)
		verifyWebsiteCompressionErrorDocuments(t, wireClient, env, fx)
		verifyWebsiteCompressionSkipsLiteralAndS3REST(t, wireClient, env, fx)
	})
}

func setupWebsiteCompressionFixtures(t *testing.T, env *testEnv, h *s3Helper, st storage.StorageType) websiteCompressionFixture {
	t.Helper()

	bucket := "webcomp-" + string(st)
	noErrBucket := "webnoerr-" + string(st)
	expiresVal := time.Date(2030, time.October, 21, 7, 28, 0, 0, time.UTC)
	fx := websiteCompressionFixture{
		bucket:       bucket,
		noErrBucket:  noErrBucket,
		host:         bucket + ".sites.example.test",
		noErrHost:    noErrBucket + ".sites.example.test",
		cacheControl: "public, max-age=300",
		expiresHTTP:  expiresVal.Format(http.TimeFormat),
		indexHTML:    []byte(strings.Repeat("<section><h1>SnowyS3 Website Compression</h1><p>index payload</p></section>\n", 56)),
		smallJSON:    []byte(strings.Repeat(`{"service":"snowys3","feature":"website-compression","ok":true}`+"\n", 64)),
		largeJS:      []byte(strings.Repeat("export function renderWebsiteAsset(id){return 'snowys3-asset-'+id;}\n", 2048)),
		errDocHTML:   []byte(strings.Repeat("<div><h1>404 Not Found</h1><p>Custom error page content.</p></div>\n", 32)),
		preEncodedJS: []byte(strings.Repeat("/* pre-encoded brotli stand-in payload */\n", 48)),
		tinyTxt:      []byte(strings.Repeat("small-text", 51)),
		logoPNG:      bytes.Repeat([]byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}, 256),
		blobBin:      bytes.Repeat([]byte{0x00, 0xff, 0x7f, 0x10, 0xde, 0xad, 0xbe, 0xef}, 256),
		appCSS:       []byte(strings.Repeat(".snowy-card{display:grid;gap:1rem;padding:1rem;background:#fff;}\n", 40)),
	}
	fx.incompressible = make([]byte, 2048)
	if _, err := rand.Read(fx.incompressible); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	configurePublicWebsiteBucket(t, env, h, bucket, st, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
	})
	configurePublicWebsiteBucket(t, env, h, noErrBucket, st, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
	})

	put := func(key string, body []byte, mutate ...func(*s3.PutObjectInput)) (string, string) {
		return strongAndWeakETag(t, h.mustPut(bucket, key, body, mutate...))
	}

	fx.indexStrong, fx.indexWeak = put("index.html", fx.indexHTML, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/html; charset=utf-8")
		in.CacheControl = aws.String(fx.cacheControl)
		in.Expires = aws.Time(expiresVal)
	})
	fx.smallStrong, fx.smallWeak = put("small.json", fx.smallJSON, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("application/json; charset=utf-8")
		in.CacheControl = aws.String(fx.cacheControl)
		in.Expires = aws.Time(expiresVal)
	})
	_, fx.incompWeak = put("incompressible.txt", fx.incompressible, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/plain")
	})
	fx.largeStrong, fx.largeWeak = put("large.js", fx.largeJS, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("application/javascript")
	})
	fx.errDocStrong, fx.errDocWeak = put("404.html", fx.errDocHTML, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/html; charset=utf-8")
	})
	fx.preEncodedStrong, _ = put("preencoded.js", fx.preEncodedJS, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/javascript")
		in.ContentEncoding = aws.String("br")
	})
	fx.tinyStrong, _ = put("tiny.txt", fx.tinyTxt, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/plain")
	})
	fx.emptyStrong, _ = put("empty.txt", []byte{}, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/plain")
	})
	fx.logoStrong, _ = put("logo.png", fx.logoPNG, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("image/png")
	})
	fx.blobStrong, _ = put("blob.bin", fx.blobBin, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("application/octet-stream")
	})
	_, fx.appCSSWeak = put("app.css", fx.appCSS, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/css")
	})
	h.mustPut(bucket, "app.css.gz", []byte("UNRELATED-SIBLING-GZ-MUST-NEVER-BE-PROBED"), func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("application/gzip")
	})

	if st == storage.StorageCAS || st == storage.StorageMemory {
		fx.sseCSS = []byte(strings.Repeat("body.encrypted{color:#112233;font-family:sans-serif;margin:0;}\n", 64))
		fx.sseLargeCSS = []byte(strings.Repeat(".sse-large-stream{border:1px solid #334455;padding:12px 16px;}\n", 2200))
		_, fx.sseCSSWeak = put("sse.css", fx.sseCSS, func(in *s3.PutObjectInput) {
			in.ContentType = aws.String("text/css")
			in.ServerSideEncryption = types.ServerSideEncryptionAes256
		})
		_, fx.sseLargeCSSWeak = put("sse-large.css", fx.sseLargeCSS, func(in *s3.PutObjectInput) {
			in.ContentType = aws.String("text/css")
			in.ServerSideEncryption = types.ServerSideEncryptionAes256
		})
	}
	return fx
}

func configurePublicWebsiteBucket(t *testing.T, env *testEnv, h *s3Helper, bucket string, st storage.StorageType, cfg *types.WebsiteConfiguration) {
	t.Helper()
	env.createBucketCP(env.adminToken, bucket, st)
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bucket, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
	mustPutBucketWebsite(t, h.client, bucket, cfg)
}

func verifyWebsiteCompressionNegotiation(t *testing.T, client *http.Client, env *testEnv, fx websiteCompressionFixture) {
	t.Helper()

	compressedCases := []struct {
		name           string
		acceptEncoding string
		wantEnc        string
	}{
		{"equal-q-prefers-zstd", "gzip, zstd", "zstd"},
		{"higher-q-prefers-gzip", "zstd;q=0.5, gzip;q=0.9", "gzip"},
		{"explicit-q0-rejects-zstd", "zstd;q=0, gzip", "gzip"},
		{"wildcard-selects-zstd", "*", "zstd"},
	}
	for _, tc := range compressedCases {
		resp, body := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/", map[string]string{
			"Accept-Encoding": tc.acceptEncoding,
		})
		assertCompressedWireGET(t, tc.name, resp, body, http.StatusOK, tc.wantEnc, fx.indexWeak, true, fx.indexHTML)
	}

	uncompressedCases := []struct {
		name    string
		headers map[string]string
	}{
		{"identity", map[string]string{"Accept-Encoding": "identity"}},
		{"omitted-accept-encoding", nil},
	}
	for _, tc := range uncompressedCases {
		resp, body := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/", tc.headers)
		assertUncompressedWireGET(t, tc.name, resp, body, http.StatusOK, "", fx.indexStrong, "Accept-Encoding", fx.indexHTML)
	}
}

func verifyWebsiteCompressionBufferedStreamedAndHead(t *testing.T, client *http.Client, env *testEnv, fx websiteCompressionFixture) {
	t.Helper()

	// Buffered <= 64 KiB JSON emits exact compressed Content-Length.
	resp, body := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/small.json", map[string]string{"Accept-Encoding": "zstd"})
	assertCompressedWireGET(t, "buffered-4k-json-zstd", resp, body, http.StatusOK, "zstd", fx.smallWeak, true, fx.smallJSON)
	if len(body) >= len(fx.smallJSON) {
		t.Fatalf("small.json did not shrink: compressed=%d plain=%d", len(body), len(fx.smallJSON))
	}

	// Incompressible 2 KiB text/plain MUST still honor negotiated encoding for strict HEAD/GET parity.
	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/incompressible.txt", map[string]string{"Accept-Encoding": "zstd"})
	assertCompressedWireGET(t, "buffered-incompressible-zstd", resp, body, http.StatusOK, "zstd", fx.incompWeak, true, fx.incompressible)
	headResp, headBody := doHostWireHTTP(t, client, env, http.MethodHead, fx.host, "/incompressible.txt", map[string]string{"Accept-Encoding": "zstd"})
	assertCompressedWireHEAD(t, "head-incompressible-zstd", headResp, headBody, http.StatusOK, "zstd", fx.incompWeak)

	// Large > 64 KiB JS omits Content-Length and streams chunked compressed bytes cleanly (zstd and gzip).
	for _, enc := range []string{"zstd", "gzip"} {
		resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/large.js", map[string]string{"Accept-Encoding": enc})
		assertCompressedWireGET(t, "streamed-128k-"+enc, resp, body, http.StatusOK, enc, fx.largeWeak, false, fx.largeJS)
	}

	// HEAD parity on both 4 KiB and 128 KiB objects.
	for _, tc := range []struct {
		path string
		weak string
	}{
		{"/small.json", fx.smallWeak},
		{"/large.js", fx.largeWeak},
	} {
		hResp, hBody := doHostWireHTTP(t, client, env, http.MethodHead, fx.host, tc.path, map[string]string{"Accept-Encoding": "zstd"})
		assertCompressedWireHEAD(t, "head-"+tc.path, hResp, hBody, http.StatusOK, "zstd", tc.weak)
	}

	// Uncompressed HEAD on eligible object retains strong ETag, Vary, and exact Content-Length.
	hResp, hBody := doHostWireHTTP(t, client, env, http.MethodHead, fx.host, "/small.json", nil)
	if hResp.StatusCode != http.StatusOK || len(hBody) != 0 ||
		hResp.Header.Get("Content-Encoding") != "" ||
		hResp.Header.Get("ETag") != fx.smallStrong ||
		hResp.Header.Get("Vary") != "Accept-Encoding" ||
		hResp.Header.Get("Content-Length") != strconv.Itoa(len(fx.smallJSON)) {
		t.Fatalf("uncompressed HEAD /small.json = status %d headers=%v", hResp.StatusCode, hResp.Header)
	}
}

func verifyWebsiteCompressionNotModifiedAndIfMatch(t *testing.T, client *http.Client, env *testEnv, fx websiteCompressionFixture) {
	t.Helper()

	baseResp, _ := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/small.json", map[string]string{"Accept-Encoding": "zstd"})
	lastMod := baseResp.Header.Get("Last-Modified")
	if lastMod == "" {
		t.Fatal("missing Last-Modified on GET /small.json")
	}

	// Revalidate with weak ETag + Accept-Encoding: zstd -> 304 with weak ETag, Last-Modified, Vary, Cache-Control, Expires.
	resp, body := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/small.json", map[string]string{
		"Accept-Encoding": "zstd",
		"If-None-Match":   fx.smallWeak,
	})
	assertNotModifiedWireHeaders(t, "304-compressed", resp, body, fx.smallWeak, lastMod, "Accept-Encoding", fx.cacheControl, fx.expiresHTTP)

	// Revalidate without Accept-Encoding -> 304 with strong ETag + Vary: Accept-Encoding.
	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/small.json", map[string]string{
		"If-None-Match": fx.smallWeak,
	})
	assertNotModifiedWireHeaders(t, "304-uncompressed-from-weak-inm", resp, body, fx.smallStrong, lastMod, "Accept-Encoding", fx.cacheControl, fx.expiresHTTP)

	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/small.json", map[string]string{
		"If-None-Match": fx.smallStrong,
	})
	assertNotModifiedWireHeaders(t, "304-uncompressed-from-strong-inm", resp, body, fx.smallStrong, lastMod, "Accept-Encoding", fx.cacheControl, fx.expiresHTTP)

	// Strong If-Match with weak ETag MUST fail with 412 Precondition Failed.
	resp, _ = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/small.json", map[string]string{
		"Accept-Encoding": "zstd",
		"If-Match":        fx.smallWeak,
	})
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("If-Match weak ETag status = %d, want 412", resp.StatusCode)
	}
}

func assertNotModifiedWireHeaders(
	t *testing.T,
	label string,
	resp wireHTTPResp,
	body []byte,
	wantETag, wantLastMod, wantVary, wantCC, wantExpires string,
) {
	t.Helper()
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("%s = status %d bodyLen=%d, want 304 0", label, resp.StatusCode, len(body))
	}
	if resp.Header.Get("ETag") != wantETag ||
		resp.Header.Get("Last-Modified") != wantLastMod ||
		resp.Header.Get("Vary") != wantVary ||
		resp.Header.Get("Cache-Control") != wantCC ||
		resp.Header.Get("Expires") != wantExpires {
		t.Fatalf("%s headers mismatch: ETag=%q Last-Modified=%q Vary=%q Cache-Control=%q Expires=%q",
			label,
			resp.Header.Get("ETag"),
			resp.Header.Get("Last-Modified"),
			resp.Header.Get("Vary"),
			resp.Header.Get("Cache-Control"),
			resp.Header.Get("Expires"),
		)
	}
}

func verifyWebsiteCompressionSSEAndZeroWrites(t *testing.T, client *http.Client, env *testEnv, st storage.StorageType, fx websiteCompressionFixture) {
	t.Helper()
	if st != storage.StorageCAS && st != storage.StorageMemory {
		return
	}

	var readDataVersion func(t *testing.T) int64
	var beforeVer int64
	if st == storage.StorageCAS {
		obs := env.openDataVersionObserver(t)
		readDataVersion = func(t *testing.T) int64 { return obs(t.Context()) }
		beforeVer = readDataVersion(t)
	}

	for _, enc := range []string{"zstd", "gzip"} {
		resp, body := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/sse.css", map[string]string{
			"Accept-Encoding": enc,
		})
		assertCompressedWireGET(t, "sse-s3-buffered-"+enc, resp, body, http.StatusOK, enc, fx.sseCSSWeak, true, fx.sseCSS)
		if resp.Header.Get("x-amz-server-side-encryption") != "AES256" {
			t.Fatalf("sse.css x-amz-server-side-encryption = %q, want AES256", resp.Header.Get("x-amz-server-side-encryption"))
		}
	}

	resp, body := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/sse-large.css", map[string]string{
		"Accept-Encoding": "zstd",
	})
	assertCompressedWireGET(t, "sse-s3-streamed-zstd", resp, body, http.StatusOK, "zstd", fx.sseLargeCSSWeak, false, fx.sseLargeCSS)

	if readDataVersion != nil {
		if afterVer := readDataVersion(t); beforeVer != afterVer {
			t.Fatalf("SQLite data_version changed from %d to %d during compressed website SSE-S3 reads", beforeVer, afterVer)
		}
	}
}

func verifyWebsiteCompressionErrorDocuments(t *testing.T, client *http.Client, env *testEnv, fx websiteCompressionFixture) {
	t.Helper()

	// Custom ErrorDocument >= 1 KiB serves 404 compressed on GET and HEAD.
	resp, body := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/does-not-exist", map[string]string{
		"Accept-Encoding": "zstd, gzip",
	})
	assertCompressedWireGET(t, "error-doc-get", resp, body, http.StatusNotFound, "zstd", fx.errDocWeak, true, fx.errDocHTML)

	hResp, hBody := doHostWireHTTP(t, client, env, http.MethodHead, fx.host, "/does-not-exist", map[string]string{
		"Accept-Encoding": "zstd, gzip",
	})
	assertCompressedWireHEAD(t, "error-doc-head", hResp, hBody, http.StatusNotFound, "zstd", fx.errDocWeak)

	// Custom ErrorDocument without Accept-Encoding stays uncompressed with strong ETag + Vary.
	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/does-not-exist", nil)
	assertUncompressedWireGET(t, "error-doc-uncompressed", resp, body, http.StatusNotFound, "", fx.errDocStrong, "Accept-Encoding", fx.errDocHTML)

	// Synthetic fallback HTML (bucket without ErrorDocument) stays uncompressed without Vary.
	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.noErrHost, "/does-not-exist", map[string]string{
		"Accept-Encoding": "zstd, gzip",
	})
	if resp.StatusCode != http.StatusNotFound ||
		resp.Header.Get("Content-Encoding") != "" ||
		resp.Header.Get("Vary") != "" ||
		!strings.Contains(string(body), "NoSuchKey") ||
		resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("synthetic fallback 404 GET = status %d headers=%v body=%q", resp.StatusCode, resp.Header, string(body))
	}

	hResp, hBody = doHostWireHTTP(t, client, env, http.MethodHead, fx.noErrHost, "/does-not-exist", map[string]string{
		"Accept-Encoding": "zstd, gzip",
	})
	if hResp.StatusCode != http.StatusNotFound || len(hBody) != 0 || hResp.Header.Get("Content-Encoding") != "" || hResp.Header.Get("Vary") != "" {
		t.Fatalf("synthetic fallback 404 HEAD = status %d headers=%v", hResp.StatusCode, hResp.Header)
	}
}

func verifyWebsiteCompressionSkipsLiteralAndS3REST(t *testing.T, client *http.Client, env *testEnv, fx websiteCompressionFixture) {
	t.Helper()
	ae := map[string]string{"Accept-Encoding": "zstd, gzip"}

	// (a) Persisted Content-Encoding: br is preserved verbatim with no double compression or Vary.
	resp, body := doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/preencoded.js", ae)
	assertUncompressedWireGET(t, "skip-preencoded-br", resp, body, http.StatusOK, "br", fx.preEncodedStrong, "", fx.preEncodedJS)

	// (b) Range request returns 206 Partial Content uncompressed without Vary.
	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/", map[string]string{
		"Accept-Encoding": "zstd, gzip",
		"Range":           "bytes=0-63",
	})
	assertUncompressedWireGET(t, "skip-range-206", resp, body, http.StatusPartialContent, "", fx.indexStrong, "", fx.indexHTML[:64])
	wantCR := fmt.Sprintf("bytes 0-63/%d", len(fx.indexHTML))
	if resp.Header.Get("Content-Range") != wantCR {
		t.Fatalf("Range Content-Range = %q, want %q", resp.Header.Get("Content-Range"), wantCR)
	}

	// (c) Objects < 1 KiB and 0-byte objects skip compression without Vary.
	// (d) Binary MIME types image/png and application/octet-stream skip compression without Vary.
	skipCases := []struct {
		name   string
		path   string
		strong string
		plain  []byte
	}{
		{"skip-under-1k", "/tiny.txt", fx.tinyStrong, fx.tinyTxt},
		{"skip-zero-byte", "/empty.txt", fx.emptyStrong, []byte{}},
		{"skip-image-png", "/logo.png", fx.logoStrong, fx.logoPNG},
		{"skip-octet-stream", "/blob.bin", fx.blobStrong, fx.blobBin},
	}
	for _, tc := range skipCases {
		resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, tc.path, ae)
		assertUncompressedWireGET(t, tc.name, resp, body, http.StatusOK, "", tc.strong, "", tc.plain)
	}

	// Literal key lookup: app.css alongside unrelated app.css.gz compresses app.css, never probing app.css.gz.
	for _, enc := range []string{"gzip", "zstd"} {
		resp, body = doHostWireHTTP(t, client, env, http.MethodGet, fx.host, "/app.css", map[string]string{
			"Accept-Encoding": enc,
		})
		assertCompressedWireGET(t, "literal-key-app.css-"+enc, resp, body, http.StatusOK, enc, fx.appCSSWeak, true, fx.appCSS)
	}

	// S3 REST GetObject and HeadObject remain uncompressed with strong ETag, exact Content-Length, and no server-added Content-Encoding.
	s3GetResp, s3GetBody := doSignedWireS3(t, client, env, env.adminKey, http.MethodGet, "/"+fx.bucket+"/small.json", ae)
	assertUncompressedWireGET(t, "s3-rest-path-get", s3GetResp, s3GetBody, http.StatusOK, "", fx.smallStrong, "", fx.smallJSON)

	s3HeadResp, s3HeadBody := doSignedWireS3(t, client, env, env.adminKey, http.MethodHead, "/"+fx.bucket+"/small.json", ae)
	if s3HeadResp.StatusCode != http.StatusOK || len(s3HeadBody) != 0 ||
		s3HeadResp.Header.Get("Content-Encoding") != "" ||
		s3HeadResp.Header.Get("Vary") != "" ||
		s3HeadResp.Header.Get("ETag") != fx.smallStrong ||
		s3HeadResp.Header.Get("Content-Length") != strconv.Itoa(len(fx.smallJSON)) {
		t.Fatalf("s3-rest-path-head = status %d headers=%v", s3HeadResp.StatusCode, s3HeadResp.Header)
	}

	vhostS3Resp, vhostS3Body := doSignedWireS3(t, client, env, env.adminKey, http.MethodGet, "/small.json", map[string]string{
		"Host":            fx.bucket + ".s3.example.test",
		"Accept-Encoding": "zstd, gzip",
	})
	assertUncompressedWireGET(t, "s3-rest-vhost-get", vhostS3Resp, vhostS3Body, http.StatusOK, "", fx.smallStrong, "", fx.smallJSON)
}

func TestWebsiteCompressionCustomServerConfig(t *testing.T) {
	t.Parallel()

	t.Run("custom-encoding-order", func(t *testing.T) {
		t.Parallel()
		verifyWebsiteCompressionCustomOrder(t)
	})
	t.Run("zero-min-bytes", func(t *testing.T) {
		t.Parallel()
		verifyWebsiteCompressionZeroMinBytes(t)
	})
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		verifyWebsiteCompressionDisabled(t)
	})
}

func verifyWebsiteCompressionCustomOrder(t *testing.T) {
	t.Helper()
	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.Maintenance.DisableBackgroundWorkers = true
			c.HTTP.WebsiteDomain = "sites.example.test"
			c.HTTP.WebsiteCompression = []string{"gzip", "zstd"}
		}),
	)
	client := newRawWireClient(t, env)
	h := env.s3(env.s3Client(env.adminKey))

	const bucket = "web-custom-order"
	configurePublicWebsiteBucket(t, env, h, bucket, storage.StorageCAS, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
	})
	indexHTML := []byte(strings.Repeat("<p>custom encoding order test</p>\n", 64))
	_, weak := strongAndWeakETag(t, h.mustPut(bucket, "index.html", indexHTML, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/html")
	}))
	host := bucket + ".sites.example.test"

	// Equal q breaks ties using configured order: gzip before zstd.
	resp, body := doHostWireHTTP(t, client, env, http.MethodGet, host, "/", map[string]string{"Accept-Encoding": "zstd, gzip"})
	assertCompressedWireGET(t, "custom-order-equal-q", resp, body, http.StatusOK, "gzip", weak, true, indexHTML)

	// Wildcard also picks first configured encoding (gzip).
	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, host, "/", map[string]string{"Accept-Encoding": "*"})
	assertCompressedWireGET(t, "custom-order-wildcard", resp, body, http.StatusOK, "gzip", weak, true, indexHTML)

	// Explicit higher q for zstd still overrides server tie-break order.
	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, host, "/", map[string]string{"Accept-Encoding": "gzip;q=0.5, zstd;q=0.9"})
	assertCompressedWireGET(t, "custom-order-higher-q-zstd", resp, body, http.StatusOK, "zstd", weak, true, indexHTML)
}

func verifyWebsiteCompressionZeroMinBytes(t *testing.T) {
	t.Helper()
	minBytes := int64(0)
	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.Maintenance.DisableBackgroundWorkers = true
			c.HTTP.WebsiteDomain = "sites.example.test"
			c.HTTP.WebsiteCompressionMinBytes = &minBytes
		}),
	)
	client := newRawWireClient(t, env)
	h := env.s3(env.s3Client(env.adminKey))

	const bucket = "web-min-zero"
	configurePublicWebsiteBucket(t, env, h, bucket, storage.StorageCAS, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
	})
	smallHTML := []byte("<p>" + strings.Repeat("a", 93) + "</p>") // exactly 100 bytes
	_, smallWeak := strongAndWeakETag(t, h.mustPut(bucket, "small.html", smallHTML, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/html")
	}))
	emptyStrong, _ := strongAndWeakETag(t, h.mustPut(bucket, "empty.html", []byte{}, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/html")
	}))
	host := bucket + ".sites.example.test"

	resp, body := doHostWireHTTP(t, client, env, http.MethodGet, host, "/small.html", map[string]string{"Accept-Encoding": "zstd, gzip"})
	assertCompressedWireGET(t, "min-bytes-0-small-100b", resp, body, http.StatusOK, "zstd", smallWeak, true, smallHTML)

	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, host, "/empty.html", map[string]string{"Accept-Encoding": "zstd, gzip"})
	assertUncompressedWireGET(t, "min-bytes-0-empty-0b", resp, body, http.StatusOK, "", emptyStrong, "", []byte{})
}

func verifyWebsiteCompressionDisabled(t *testing.T) {
	t.Helper()
	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.Maintenance.DisableBackgroundWorkers = true
			c.HTTP.WebsiteDomain = "sites.example.test"
			c.HTTP.WebsiteCompression = []string{}
		}),
	)
	client := newRawWireClient(t, env)
	h := env.s3(env.s3Client(env.adminKey))

	const bucket = "web-comp-off"
	configurePublicWebsiteBucket(t, env, h, bucket, storage.StorageCAS, &types.WebsiteConfiguration{
		IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
	})
	indexHTML := []byte(strings.Repeat("<h1>Compression Disabled</h1>\n", 80))
	errHTML := []byte(strings.Repeat("<p>Custom 404 disabled</p>\n", 60))
	indexStrong, _ := strongAndWeakETag(t, h.mustPut(bucket, "index.html", indexHTML, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/html")
		in.CacheControl = aws.String("max-age=60")
	}))
	errStrong, _ := strongAndWeakETag(t, h.mustPut(bucket, "404.html", errHTML, func(in *s3.PutObjectInput) {
		in.ContentType = aws.String("text/html")
	}))
	host := bucket + ".sites.example.test"
	ae := map[string]string{"Accept-Encoding": "zstd, gzip"}

	resp, body := doHostWireHTTP(t, client, env, http.MethodGet, host, "/", ae)
	assertUncompressedWireGET(t, "disabled-get-index", resp, body, http.StatusOK, "", indexStrong, "", indexHTML)

	hResp, hBody := doHostWireHTTP(t, client, env, http.MethodHead, host, "/", ae)
	if hResp.StatusCode != http.StatusOK || len(hBody) != 0 ||
		hResp.Header.Get("Content-Encoding") != "" ||
		hResp.Header.Get("Vary") != "" ||
		hResp.Header.Get("ETag") != indexStrong ||
		hResp.Header.Get("Content-Length") != strconv.Itoa(len(indexHTML)) {
		t.Fatalf("disabled-head-index = status %d headers=%v", hResp.StatusCode, hResp.Header)
	}

	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, host, "/missing", ae)
	assertUncompressedWireGET(t, "disabled-get-404", resp, body, http.StatusNotFound, "", errStrong, "", errHTML)

	resp, body = doHostWireHTTP(t, client, env, http.MethodGet, host, "/", map[string]string{
		"Accept-Encoding": "zstd, gzip",
		"If-None-Match":   indexStrong,
	})
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 ||
		resp.Header.Get("ETag") != indexStrong ||
		resp.Header.Get("Vary") != "" ||
		resp.Header.Get("Cache-Control") != "max-age=60" {
		t.Fatalf("disabled-304 = status %d headers=%v", resp.StatusCode, resp.Header)
	}
}
