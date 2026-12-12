package integration_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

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
