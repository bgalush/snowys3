package integration_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3BucketWebsiteCRUDAndRBACAcrossBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withDevMode(), withAllowMemberBucketCreate(true))
	ctx := context.Background()

	env.createUser("web-owner", "human", "member", "owner-pass-12345")
	ownerTok := env.login("web-owner", "owner-pass-12345")
	ownerKey := env.createKey(ownerTok, map[string]any{"name": "owner-key", "grants": "inherit"})

	env.createUser("web-collab", "human", "member", "collab-pass-12345")
	collabTok := env.login("web-collab", "collab-pass-12345")
	collabKey := env.createKey(collabTok, map[string]any{"name": "collab-key", "grants": "inherit"})

	adminS3 := env.s3Client(env.adminKey)
	ownerS3 := env.s3Client(ownerKey)
	collabS3 := env.s3Client(collabKey)

	for _, st := range allStorageTypes {
		t.Run(string(st), func(t *testing.T) {
			bucket := "s3-web-" + string(st)
			env.createBucketCP(ownerTok, bucket, st)
			env.upsertBucketGrant(ownerTok, bucket, "web-collab", []string{"read", "write", "delete", "list", "manage"})

			// 1. Default unset -> 404 NoSuchWebsiteConfiguration.
			_, err := ownerS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchWebsiteConfiguration")

			// 2. RBAC: anonymous and collaborator (even with manage grant) receive 403 AccessDenied.
			for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
				req, err := http.NewRequestWithContext(ctx, method, env.baseURL+"/"+bucket+"?website", strings.NewReader(`<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>`))
				if err != nil {
					t.Fatalf("NewRequest: %v", err)
				}
				resp, err := env.httpClient.Do(req)
				if err != nil {
					t.Fatalf("anonymous %s ?website: %v", method, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("anonymous %s ?website status = %d, want 403", method, resp.StatusCode)
				}
			}

			_, err = collabS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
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

			// 3. Owner PutBucketWebsite (IndexDocument + ErrorDocument + RoutingRules) and GetBucketWebsite round-trip.
			if _, err := ownerS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
				Bucket: aws.String(bucket),
				WebsiteConfiguration: &types.WebsiteConfiguration{
					IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
					ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
					RoutingRules: []types.RoutingRule{
						{
							Condition: &types.Condition{KeyPrefixEquals: aws.String("legacy/")},
							Redirect: &types.Redirect{
								ReplaceKeyPrefixWith: aws.String(""),
								HttpRedirectCode:     aws.String("302"),
							},
						},
					},
				},
			}); err != nil {
				t.Fatalf("owner PutBucketWebsite: %v", err)
			}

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
			if _, err := adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
				Bucket: aws.String(bucket),
				WebsiteConfiguration: &types.WebsiteConfiguration{
					RedirectAllRequestsTo: &types.RedirectAllRequestsTo{
						HostName: aws.String("docs.example.test"),
						Protocol: types.ProtocolHttps,
					},
				},
			}); err != nil {
				t.Fatalf("admin PutBucketWebsite RedirectAll: %v", err)
			}
			got, err = ownerS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String(bucket)})
			if err != nil {
				t.Fatalf("owner GetBucketWebsite RedirectAll: %v", err)
			}
			if got.RedirectAllRequestsTo == nil || aws.ToString(got.RedirectAllRequestsTo.HostName) != "docs.example.test" || got.RedirectAllRequestsTo.Protocol != types.ProtocolHttps {
				t.Fatalf("RedirectAllRequestsTo = %+v", got.RedirectAllRequestsTo)
			}

			// 5. Validation failures return 400.
			_, err = ownerS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
				Bucket: aws.String(bucket),
				WebsiteConfiguration: &types.WebsiteConfiguration{
					IndexDocument: &types.IndexDocument{Suffix: aws.String("bad/index.html")},
				},
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")

			// CRLF injection rejected.
			_, err = ownerS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
				Bucket: aws.String(bucket),
				WebsiteConfiguration: &types.WebsiteConfiguration{
					RedirectAllRequestsTo: &types.RedirectAllRequestsTo{
						HostName: aws.String("evil.example\r\nX-Injected: 1"),
					},
				},
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")

			// 6. Idempotent DeleteBucketWebsite (204 even when already deleted).
			if _, err := ownerS3.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: aws.String(bucket)}); err != nil {
				t.Fatalf("DeleteBucketWebsite 1: %v", err)
			}
			if _, err := ownerS3.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: aws.String(bucket)}); err != nil {
				t.Fatalf("DeleteBucketWebsite 2 (idempotent): %v", err)
			}
			_, err = ownerS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchWebsiteConfiguration")
		})
	}
}

func TestS3ObjectWebsiteRedirectLocationAllPaths(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withDevMode())
	ctx := context.Background()
	adminS3 := env.s3Client(env.adminKey)

	for _, st := range allStorageTypes {
		t.Run(string(st), func(t *testing.T) {
			bucket := "s3-redir-" + string(st)
			env.createBucketCP(env.adminToken, bucket, st)

			// 1. PutObject with x-amz-website-redirect-location echoed on GetObject & HeadObject.
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket:                  aws.String(bucket),
				Key:                     aws.String("put-redir.html"),
				Body:                    strings.NewReader("body"),
				WebsiteRedirectLocation: aws.String("/new-page.html"),
			}); err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			headOut, err := adminS3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("put-redir.html")})
			if err != nil {
				t.Fatalf("HeadObject: %v", err)
			}
			if aws.ToString(headOut.WebsiteRedirectLocation) != "/new-page.html" {
				t.Fatalf("HeadObject WebsiteRedirectLocation = %q, want /new-page.html", aws.ToString(headOut.WebsiteRedirectLocation))
			}
			getOut, err := adminS3.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("put-redir.html")})
			if err != nil {
				t.Fatalf("GetObject: %v", err)
			}
			_, _ = io.Copy(io.Discard, getOut.Body)
			_ = getOut.Body.Close()
			if aws.ToString(getOut.WebsiteRedirectLocation) != "/new-page.html" {
				t.Fatalf("GetObject WebsiteRedirectLocation = %q, want /new-page.html", aws.ToString(getOut.WebsiteRedirectLocation))
			}

			// 2. Multipart upload preserves x-amz-website-redirect-location through CompleteMultipartUpload.
			createOut, err := adminS3.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket:                  aws.String(bucket),
				Key:                     aws.String("mp-redir.html"),
				WebsiteRedirectLocation: aws.String("https://example.test/mp"),
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			partOut, err := adminS3.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("mp-redir.html"),
				UploadId:   createOut.UploadId,
				PartNumber: aws.Int32(1),
				Body:       strings.NewReader("multipart data"),
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			if _, err := adminS3.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("mp-redir.html"),
				UploadId: createOut.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: partOut.ETag}},
				},
			}); err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			mpHead, err := adminS3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("mp-redir.html")})
			if err != nil {
				t.Fatalf("HeadObject mp: %v", err)
			}
			if aws.ToString(mpHead.WebsiteRedirectLocation) != "https://example.test/mp" {
				t.Fatalf("MP WebsiteRedirectLocation = %q, want https://example.test/mp", aws.ToString(mpHead.WebsiteRedirectLocation))
			}

			// 3. CopyObject semantics:
			// a) COPY preserves source redirect
			if _, err := adminS3.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("copy-preserve.html"),
				CopySource: aws.String(bucket + "/put-redir.html"),
			}); err != nil {
				t.Fatalf("CopyObject preserve: %v", err)
			}
			h, err := adminS3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("copy-preserve.html")})
			if err != nil {
				t.Fatalf("HeadObject preserve: %v", err)
			}
			if aws.ToString(h.WebsiteRedirectLocation) != "/new-page.html" {
				t.Fatalf("CopyObject preserve = %q, want /new-page.html", aws.ToString(h.WebsiteRedirectLocation))
			}

			// b) COPY with explicit header overrides
			if _, err := adminS3.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:                  aws.String(bucket),
				Key:                     aws.String("copy-override.html"),
				CopySource:              aws.String(bucket + "/put-redir.html"),
				WebsiteRedirectLocation: aws.String("/overridden.html"),
			}); err != nil {
				t.Fatalf("CopyObject override: %v", err)
			}
			h, err = adminS3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("copy-override.html")})
			if err != nil {
				t.Fatalf("HeadObject override: %v", err)
			}
			if aws.ToString(h.WebsiteRedirectLocation) != "/overridden.html" {
				t.Fatalf("CopyObject override = %q, want /overridden.html", aws.ToString(h.WebsiteRedirectLocation))
			}

			// c) REPLACE without explicit header clears redirect
			if _, err := adminS3.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("copy-clear.html"),
				CopySource:        aws.String(bucket + "/put-redir.html"),
				MetadataDirective: types.MetadataDirectiveReplace,
			}); err != nil {
				t.Fatalf("CopyObject replace clear: %v", err)
			}
			h, err = adminS3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("copy-clear.html")})
			if err != nil {
				t.Fatalf("HeadObject clear: %v", err)
			}
			if aws.ToString(h.WebsiteRedirectLocation) != "" {
				t.Fatalf("CopyObject replace clear = %q, want empty", aws.ToString(h.WebsiteRedirectLocation))
			}

			// d) Self-copy with explicit x-amz-website-redirect-location succeeds
			if _, err := adminS3.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:                  aws.String(bucket),
				Key:                     aws.String("put-redir.html"),
				CopySource:              aws.String(bucket + "/put-redir.html"),
				WebsiteRedirectLocation: aws.String("/self-updated.html"),
			}); err != nil {
				t.Fatalf("CopyObject self-update: %v", err)
			}
			h, err = adminS3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("put-redir.html")})
			if err != nil {
				t.Fatalf("HeadObject self-update: %v", err)
			}
			if aws.ToString(h.WebsiteRedirectLocation) != "/self-updated.html" {
				t.Fatalf("CopyObject self-update = %q, want /self-updated.html", aws.ToString(h.WebsiteRedirectLocation))
			}

			// 4. Browser POST upload persists x-amz-website-redirect-location.
			now := time.Now().UTC()
			dateScope := now.Format("20060102")
			amzDate := now.Format("20060102T150405Z")
			credential := env.adminKey.AccessKeyID + "/" + dateScope + "/" + testRegion + "/s3/aws4_request"
			policy := map[string]any{
				"expiration": now.Add(10 * time.Minute).Format(time.RFC3339),
				"conditions": []any{
					map[string]string{"bucket": bucket},
					[]any{"starts-with", "$key", ""},
					map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
					map[string]string{"x-amz-credential": credential},
					map[string]string{"x-amz-date": amzDate},
					map[string]string{"x-amz-website-redirect-location": "/from-post.html"},
				},
			}
			policyB64, sig := signPostPolicy(t, policy, testRegion, dateScope, env.adminKey.SecretAccessKey)
			formBuf, formCT := buildMultipartForm(t, []multipartField{
				{name: "key", body: []byte("post-redir.html")},
				{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
				{name: "X-Amz-Credential", body: []byte(credential)},
				{name: "X-Amz-Date", body: []byte(amzDate)},
				{name: "Policy", body: []byte(policyB64)},
				{name: "X-Amz-Signature", body: []byte(sig)},
				{name: "x-amz-website-redirect-location", body: []byte("/from-post.html")},
				{name: "file", filename: "post-redir.html", body: []byte("post-body")},
			})
			postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+bucket, formBuf)
			if err != nil {
				t.Fatalf("NewRequest POST: %v", err)
			}
			postReq.Header.Set("Content-Type", formCT)
			postResp, err := env.httpClient.Do(postReq)
			if err != nil {
				t.Fatalf("browser POST: %v", err)
			}
			postBody, _ := io.ReadAll(postResp.Body)
			_ = postResp.Body.Close()
			if postResp.StatusCode != http.StatusNoContent {
				t.Fatalf("browser POST status = %d body=%s, want 204", postResp.StatusCode, string(postBody))
			}
			h, err = adminS3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("post-redir.html")})
			if err != nil {
				t.Fatalf("HeadObject post: %v", err)
			}
			if aws.ToString(h.WebsiteRedirectLocation) != "/from-post.html" {
				t.Fatalf("POST WebsiteRedirectLocation = %q, want /from-post.html", aws.ToString(h.WebsiteRedirectLocation))
			}

			// 5. Invalid x-amz-website-redirect-location rejected with 400.
			for _, bad := range []string{
				"relative-no-slash.html",
				"ftp://example.test/x",
				"/" + strings.Repeat("a", 2100),
			} {
				_, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
					Bucket:                  aws.String(bucket),
					Key:                     aws.String("bad-redir.html"),
					Body:                    strings.NewReader("x"),
					WebsiteRedirectLocation: aws.String(bad),
				})
				assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")
			}
			// CRLF in x-amz-website-redirect-location via browser POST form field rejected with 400.
			crlfVal := "/ok\r\nEvil: 1"
			crlfPolicy := map[string]any{
				"expiration": now.Add(10 * time.Minute).Format(time.RFC3339),
				"conditions": []any{
					map[string]string{"bucket": bucket},
					[]any{"starts-with", "$key", ""},
					map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
					map[string]string{"x-amz-credential": credential},
					map[string]string{"x-amz-date": amzDate},
					map[string]string{"x-amz-website-redirect-location": crlfVal},
				},
			}
			crlfPolicyB64, crlfSig := signPostPolicy(t, crlfPolicy, testRegion, dateScope, env.adminKey.SecretAccessKey)
			crlfBuf, crlfCT := buildMultipartForm(t, []multipartField{
				{name: "key", body: []byte("bad-post-redir.html")},
				{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
				{name: "X-Amz-Credential", body: []byte(credential)},
				{name: "X-Amz-Date", body: []byte(amzDate)},
				{name: "Policy", body: []byte(crlfPolicyB64)},
				{name: "X-Amz-Signature", body: []byte(crlfSig)},
				{name: "x-amz-website-redirect-location", body: []byte(crlfVal)},
				{name: "file", filename: "bad.html", body: []byte("x")},
			})
			crlfReq, err := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+bucket, crlfBuf)
			if err != nil {
				t.Fatalf("NewRequest CRLF POST: %v", err)
			}
			crlfReq.Header.Set("Content-Type", crlfCT)
			crlfResp, err := env.httpClient.Do(crlfReq)
			if err != nil {
				t.Fatalf("CRLF browser POST: %v", err)
			}
			_ = crlfResp.Body.Close()
			if crlfResp.StatusCode != http.StatusBadRequest {
				t.Fatalf("CRLF browser POST status = %d, want 400", crlfResp.StatusCode)
			}
		})
	}
}

func TestLiveWebsiteServingPrecedenceSecurityAndSemantics(t *testing.T) {
	t.Parallel()

	sink := &pabRecordingAuditSink{}
	env := startTestServer(t,
		withDevMode(),
		withDisableBackgroundWorkers(),
		withPublicURL("http://control.example.test"),
		withS3Domain("s3.example.test"),
		withWebsiteDomain("sites.example.test"),
		withWebsiteCustomDomains("www.acme.test"),
		withAllowedHosts("blog.acme.test"),
		withAuditLevel(string(audit.LevelAll)),
		withAuditSinks(sink),
	)
	ctx := context.Background()
	adminS3 := env.s3Client(env.adminKey)

	type hostResp struct {
		StatusCode int
		Header     http.Header
	}
	doHost := func(method, host, path string, hdrs map[string]string) (hostResp, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, env.baseURL+path, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = host
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s (Host=%s): %v", method, path, host, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return hostResp{StatusCode: resp.StatusCode, Header: resp.Header.Clone()}, string(b)
	}

	// Setup buckets across all three backends + custom-domain buckets.
	for _, st := range allStorageTypes {
		bkt := "site-" + string(st)
		env.createBucketCP(env.adminToken, bkt, st)
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bkt, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)

		if _, err := adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
			Bucket: aws.String(bkt),
			WebsiteConfiguration: &types.WebsiteConfiguration{
				IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
				ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
				RoutingRules: []types.RoutingRule{
					{
						Condition: &types.Condition{KeyPrefixEquals: aws.String("old/")},
						Redirect: &types.Redirect{
							ReplaceKeyPrefixWith: aws.String("new/"),
							HttpRedirectCode:     aws.String("302"),
						},
					},
					{
						Condition: &types.Condition{KeyPrefixEquals: aws.String("strip/")},
						Redirect: &types.Redirect{
							ReplaceKeyPrefixWith: aws.String(""),
						},
					},
					{
						Condition: &types.Condition{KeyPrefixEquals: aws.String("gone/")},
						Redirect: &types.Redirect{
							ReplaceKeyWith:   aws.String("replacement.html"),
							HttpRedirectCode: aws.String("307"),
						},
					},
					{
						Condition: &types.Condition{
							KeyPrefixEquals:             aws.String("missing-redir/"),
							HttpErrorCodeReturnedEquals: aws.String("404"),
						},
						Redirect: &types.Redirect{
							ReplaceKeyWith:   aws.String("fallback.html"),
							HttpRedirectCode: aws.String("302"),
						},
					},
				},
			},
		}); err != nil {
			t.Fatalf("PutBucketWebsite(%s): %v", bkt, err)
		}

		putObj := func(key, body, ct, cc, redir string) {
			in := &s3.PutObjectInput{
				Bucket:      aws.String(bkt),
				Key:         aws.String(key),
				Body:        strings.NewReader(body),
				ContentType: aws.String(ct),
			}
			if cc != "" {
				in.CacheControl = aws.String(cc)
			}
			if redir != "" {
				in.WebsiteRedirectLocation = aws.String(redir)
			}
			if _, err := adminS3.PutObject(ctx, in); err != nil {
				t.Fatalf("PutObject(%s/%s): %v", bkt, key, err)
			}
		}

		putObj("index.html", "<h1>Home "+string(st)+"</h1>", "text/html; charset=utf-8", "public, max-age=60", "")
		putObj("docs/index.html", "<h1>Docs</h1>", "text/html", "", "")
		putObj("404.html", "<h1>Custom 404</h1>", "text/html", "", "")
		putObj("hello.txt", "0123456789", "text/plain", "max-age=30", "")
		putObj("moved.html", "ignored", "text/html", "", "/docs/")
		putObj("expiring.txt", "expires soon", "text/plain", "", "")

		// Attach a lifecycle rule to verify dynamic x-amz-expiration on website GET.
		if _, err := adminS3.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
			Bucket: aws.String(bkt),
			LifecycleConfiguration: &types.BucketLifecycleConfiguration{
				Rules: []types.LifecycleRule{
					{
						ID:     aws.String("expire-tmp"),
						Status: types.ExpirationStatusEnabled,
						Filter: &types.LifecycleRuleFilter{Prefix: aws.String("expiring.")},
						Expiration: &types.LifecycleExpiration{
							Days: aws.Int32(7),
						},
					},
				},
			},
		}); err != nil {
			t.Fatalf("PutBucketLifecycle(%s): %v", bkt, err)
		}

		host := bkt + ".sites.example.test"

		t.Run(string(st)+"/serving-semantics", func(t *testing.T) {
			// Root -> index.html with persisted headers.
			resp, body := doHost(http.MethodGet, host, "/", nil)
			if resp.StatusCode != http.StatusOK || body != "<h1>Home "+string(st)+"</h1>" {
				t.Fatalf("GET / = %d %q", resp.StatusCode, body)
			}
			if resp.Header.Get("Cache-Control") != "public, max-age=60" {
				t.Fatalf("Cache-Control = %q", resp.Header.Get("Cache-Control"))
			}
			etag := resp.Header.Get("ETag")
			if etag == "" {
				t.Fatal("missing ETag on website GET")
			}

			// Conditional If-None-Match -> 304 Not Modified.
			resp, body = doHost(http.MethodGet, host, "/", map[string]string{"If-None-Match": etag})
			if resp.StatusCode != http.StatusNotModified || body != "" {
				t.Fatalf("GET / If-None-Match = %d %q, want 304", resp.StatusCode, body)
			}

			// Directory with trailing slash -> docs/index.html.
			resp, body = doHost(http.MethodGet, host, "/docs/", nil)
			if resp.StatusCode != http.StatusOK || body != "<h1>Docs</h1>" {
				t.Fatalf("GET /docs/ = %d %q", resp.StatusCode, body)
			}

			// Directory without trailing slash -> 302 Found to /docs/?v=1.
			resp, _ = doHost(http.MethodGet, host, "/docs?v=1", nil)
			if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/docs/?v=1" {
				t.Fatalf("GET /docs?v=1 = %d loc=%q, want 302 /docs/?v=1", resp.StatusCode, resp.Header.Get("Location"))
			}

			// Object x-amz-website-redirect-location -> 301 on GET & HEAD.
			for _, m := range []string{http.MethodGet, http.MethodHead} {
				resp, _ = doHost(m, host, "/moved.html", nil)
				if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/docs/" {
					t.Fatalf("%s /moved.html = %d loc=%q, want 301 /docs/", m, resp.StatusCode, resp.Header.Get("Location"))
				}
			}

			// Range request -> 206 Partial Content.
			resp, body = doHost(http.MethodGet, host, "/hello.txt", map[string]string{"Range": "bytes=0-4"})
			if resp.StatusCode != http.StatusPartialContent || body != "01234" {
				t.Fatalf("Range GET = %d %q, want 206 01234", resp.StatusCode, body)
			}

			// Dynamic x-amz-expiration emitted on website GET.
			resp, _ = doHost(http.MethodGet, host, "/expiring.txt", nil)
			if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("x-amz-expiration"), `rule-id="expire-tmp"`) {
				t.Fatalf("x-amz-expiration = %q (status %d)", resp.Header.Get("x-amz-expiration"), resp.StatusCode)
			}

			// Pre-fetch routing rules.
			resp, _ = doHost(http.MethodGet, host, "/old/page.html?q=2", nil)
			if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://"+host+"/new/page.html?q=2" {
				t.Fatalf("old/ rule = %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
			}
			resp, _ = doHost(http.MethodGet, host, "/strip/a.html", nil)
			if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "http://"+host+"/a.html" {
				t.Fatalf("strip/ rule = %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
			}
			resp, _ = doHost(http.MethodGet, host, "/gone/any", nil)
			if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "http://"+host+"/replacement.html" {
				t.Fatalf("gone/ rule = %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
			}

			// Error-code routing rule (404 on missing-redir/*).
			resp, _ = doHost(http.MethodGet, host, "/missing-redir/nope", nil)
			if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://"+host+"/fallback.html" {
				t.Fatalf("error-code rule = %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
			}

			// ErrorDocument served with original 404 status on GET and empty body on HEAD.
			resp, body = doHost(http.MethodGet, host, "/does-not-exist", nil)
			if resp.StatusCode != http.StatusNotFound || body != "<h1>Custom 404</h1>" {
				t.Fatalf("ErrorDocument GET = %d %q", resp.StatusCode, body)
			}
			resp, body = doHost(http.MethodHead, host, "/does-not-exist", nil)
			if resp.StatusCode != http.StatusNotFound || body != "" {
				t.Fatalf("ErrorDocument HEAD = %d %q", resp.StatusCode, body)
			}

			// Method restriction -> 405 Method Not Allowed with Allow: GET, HEAD.
			for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
				resp, _ = doHost(m, host, "/", nil)
				if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
					t.Fatalf("%s / = %d Allow=%q, want 405 GET, HEAD", m, resp.StatusCode, resp.Header.Get("Allow"))
				}
			}
		})
	}

	// Host-routing precedence & /snowy* isolation.
	t.Run("host-precedence-and-snowy-isolation", func(t *testing.T) {
		// Tier 1: <bucket>.s3.example.test (including trailing-dot FQDN) -> S3 REST virtual-hosted API (NOT website rewrite).
		for _, s3Host := range []string{"site-cas.s3.example.test", "site-cas.s3.example.test."} {
			resp, body := doHost(http.MethodGet, s3Host, "/", nil)
			if strings.Contains(body, "<h1>Home cas</h1>") {
				t.Fatalf("Tier 1 S3 virtual host %s served website index.html! status=%d body=%q", s3Host, resp.StatusCode, body)
			}
		}

		// Tier 2: primary --public-url host, bare --s3-domain, and loopback serve Control Plane /snowy/healthz.
		for _, cpHost := range []string{"control.example.test", "s3.example.test", "127.0.0.1:" + env.port} {
			resp, _ := doHost(http.MethodGet, cpHost, "/snowy/healthz", nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("Tier 2 host %s /snowy/healthz = %d, want 200", cpHost, resp.StatusCode)
			}
		}

		// Tier 3: <bucket>.sites.example.test, trailing-dot FQDN, and bare sites.example.test NEVER serve /snowy* Control Plane endpoints!
		resp, body := doHost(http.MethodGet, "site-cas.sites.example.test.", "/", nil)
		if resp.StatusCode != http.StatusOK || body != "<h1>Home cas</h1>" {
			t.Fatalf("trailing-dot website host GET / = %d %q", resp.StatusCode, body)
		}
		for _, webHost := range []string{
			"site-cas.sites.example.test",
			"site-cas.sites.example.test.",
			"sites.example.test",
			"sites.example.test.",
		} {
			for _, cpPath := range []string{"/snowy", "/snowy/healthz", "/snowy/readyz", "/snowy/metrics", "/snowy/api/v1/status"} {
				resp, body := doHost(http.MethodGet, webHost, cpPath, nil)
				if resp.StatusCode != http.StatusNotFound {
					t.Fatalf("website host %s served %s with status %d (body=%q), want 404", webHost, cpPath, resp.StatusCode, body)
				}
			}
		}

		// Unauthorized exact-FQDN bucket (NOT in --website-custom-domains or --allowed-hosts) cannot hijack exact-FQDN website serving.
		env.createBucketCP(env.adminToken, "rogue.acme.test", storage.StorageCAS)
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/rogue.acme.test", env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
		_, _ = adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
			Bucket:               aws.String("rogue.acme.test"),
			WebsiteConfiguration: &types.WebsiteConfiguration{IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")}},
		})
		_, _ = adminS3.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("rogue.acme.test"), Key: aws.String("index.html"), Body: strings.NewReader("<h1>ROGUE</h1>"), ContentType: aws.String("text/html"),
		})
		resp, body = doHost(http.MethodGet, "rogue.acme.test", "/", nil)
		if strings.Contains(body, "<h1>ROGUE</h1>") {
			t.Fatalf("unauthorized exact-FQDN host rogue.acme.test hijacked website serving! status=%d body=%q", resp.StatusCode, body)
		}

		// Tier 4a: --website-custom-domains (www.acme.test) serves bucket named www.acme.test and isolates /snowy*.
		env.createBucketCP(env.adminToken, "www.acme.test", storage.StorageCAS)
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/www.acme.test", env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
		_, _ = adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
			Bucket:               aws.String("www.acme.test"),
			WebsiteConfiguration: &types.WebsiteConfiguration{IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")}},
		})
		_, _ = adminS3.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("www.acme.test"), Key: aws.String("index.html"), Body: strings.NewReader("<h1>ACME</h1>"), ContentType: aws.String("text/html"),
		})

		resp, body = doHost(http.MethodGet, "www.acme.test", "/", nil)
		if resp.StatusCode != http.StatusOK || body != "<h1>ACME</h1>" {
			t.Fatalf("custom domain GET / = %d %q", resp.StatusCode, body)
		}
		resp, _ = doHost(http.MethodGet, "www.acme.test", "/snowy/healthz", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("custom domain /snowy/healthz = %d, want 404", resp.StatusCode)
		}

		// Tier 4b: --allowed-hosts (blog.acme.test) serves bucket named blog.acme.test once ?website is configured.
		env.createBucketCP(env.adminToken, "blog.acme.test", storage.StorageCAS)
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/blog.acme.test", env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
		_, _ = adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
			Bucket:               aws.String("blog.acme.test"),
			WebsiteConfiguration: &types.WebsiteConfiguration{IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")}},
		})
		_, _ = adminS3.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("blog.acme.test"), Key: aws.String("index.html"), Body: strings.NewReader("<h1>BLOG</h1>"), ContentType: aws.String("text/html"),
		})
		resp, body = doHost(http.MethodGet, "blog.acme.test", "/", nil)
		if resp.StatusCode != http.StatusOK || body != "<h1>BLOG</h1>" {
			t.Fatalf("allowed-hosts exact FQDN GET / = %d %q", resp.StatusCode, body)
		}
		resp, _ = doHost(http.MethodGet, "blog.acme.test", "/snowy/healthz", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("allowed-hosts website host /snowy/healthz = %d, want 404", resp.StatusCode)
		}
	})

	// Public Access + PublicAccessBlock (RestrictPublicBuckets) enforcement.
	t.Run("public-access-and-restrict-public-buckets", func(t *testing.T) {
		bkt := "site-pab"
		env.createBucketCP(env.adminToken, bkt, storage.StorageCAS)
		_, _ = adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
			Bucket: aws.String(bkt),
			WebsiteConfiguration: &types.WebsiteConfiguration{
				IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
				ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
			},
		})
		_, _ = adminS3.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bkt), Key: aws.String("index.html"), Body: strings.NewReader("SECRET-INDEX")})
		_, _ = adminS3.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bkt), Key: aws.String("404.html"), Body: strings.NewReader("SECRET-404")})

		host := bkt + ".sites.example.test"

		// Private bucket -> 403 even with Bearer token; never leaks index or error doc.
		resp, body := doHost(http.MethodGet, host, "/", map[string]string{"Authorization": "Bearer " + env.adminToken})
		if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "SECRET") {
			t.Fatalf("private website GET / = %d %q", resp.StatusCode, body)
		}

		// Enable public download -> 200 OK.
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bkt, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
		resp, body = doHost(http.MethodGet, host, "/", nil)
		if resp.StatusCode != http.StatusOK || body != "SECRET-INDEX" {
			t.Fatalf("public website GET / = %d %q", resp.StatusCode, body)
		}

		// Enable RestrictPublicBuckets -> 403 Forbidden HTML without leaking objects or 404.html.
		if _, err := adminS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
			Bucket: aws.String(bkt),
			PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{
				RestrictPublicBuckets: aws.Bool(true),
			},
		}); err != nil {
			t.Fatalf("PutPublicAccessBlock: %v", err)
		}
		resp, body = doHost(http.MethodGet, host, "/", nil)
		if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "SECRET") {
			t.Fatalf("RestrictPublicBuckets GET / = %d %q", resp.StatusCode, body)
		}
		resp, body = doHost(http.MethodGet, host, "/missing", nil)
		if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "SECRET") {
			t.Fatalf("RestrictPublicBuckets GET /missing = %d %q", resp.StatusCode, body)
		}

		// Clear RestrictPublicBuckets -> 200 OK restored.
		if _, err := adminS3.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String(bkt)}); err != nil {
			t.Fatalf("DeletePublicAccessBlock: %v", err)
		}
		resp, body = doHost(http.MethodGet, host, "/", nil)
		if resp.StatusCode != http.StatusOK || body != "SECRET-INDEX" {
			t.Fatalf("restored website GET / = %d %q", resp.StatusCode, body)
		}
	})

	// RedirectAllRequestsTo serving.
	t.Run("redirect-all-requests-to", func(t *testing.T) {
		bkt := "site-redir-all"
		env.createBucketCP(env.adminToken, bkt, storage.StorageCAS)
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bkt, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
		_, _ = adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
			Bucket: aws.String(bkt),
			WebsiteConfiguration: &types.WebsiteConfiguration{
				RedirectAllRequestsTo: &types.RedirectAllRequestsTo{
					HostName: aws.String("new.example.test"),
					Protocol: types.ProtocolHttps,
				},
			},
		})
		resp, _ := doHost(http.MethodGet, bkt+".sites.example.test", "/a/b?k=v", nil)
		if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "https://new.example.test/a/b?k=v" {
			t.Fatalf("RedirectAllRequestsTo = %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
		}
	})

	// SSE-S3 transparent decrypt & SSE-C 400 Bad Request.
	t.Run("sse-s3-and-sse-c", func(t *testing.T) {
		for _, st := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
			bkt := "site-sse-" + string(st)
			env.createBucketCP(env.adminToken, bkt, st)
			env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bkt, env.adminToken, map[string]any{"anonymous_access": "download"}, http.StatusOK, nil)
			_, _ = adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
				Bucket:               aws.String(bkt),
				WebsiteConfiguration: &types.WebsiteConfiguration{IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")}},
			})

			// SSE-S3 object.
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket:               aws.String(bkt),
				Key:                  aws.String("index.html"),
				Body:                 strings.NewReader("<h1>SSE-S3 OK</h1>"),
				ContentType:          aws.String("text/html"),
				ServerSideEncryption: types.ServerSideEncryptionAes256,
			}); err != nil {
				t.Fatalf("PutObject SSE-S3 (%s): %v", st, err)
			}

			// SSE-C object.
			rawKey := make([]byte, 32)
			_, _ = rand.Read(rawKey)
			keyB64 := base64.StdEncoding.EncodeToString(rawKey)
			md5Sum := md5.Sum(rawKey)
			md5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket:               aws.String(bkt),
				Key:                  aws.String("secret-c.html"),
				Body:                 strings.NewReader("<h1>SECRET-CUSTOMER-KEY-BODY</h1>"),
				SSECustomerAlgorithm: aws.String("AES256"),
				SSECustomerKey:       aws.String(keyB64),
				SSECustomerKeyMD5:    aws.String(md5B64),
			}); err != nil {
				t.Fatalf("PutObject SSE-C (%s): %v", st, err)
			}

			host := bkt + ".sites.example.test"
			resp, body := doHost(http.MethodGet, host, "/", nil)
			if resp.StatusCode != http.StatusOK || body != "<h1>SSE-S3 OK</h1>" {
				t.Fatalf("SSE-S3 website GET (%s) = %d %q", st, resp.StatusCode, body)
			}
			resp, body = doHost(http.MethodGet, host, "/secret-c.html", nil)
			if resp.StatusCode != http.StatusBadRequest || strings.Contains(body, "SECRET-CUSTOMER-KEY-BODY") {
				t.Fatalf("SSE-C website GET (%s) = %d %q, want 400", st, resp.StatusCode, body)
			}
		}
	})

	// Zero SQLite writes on website GET/HEAD reads, verified via an independent read-only SQLite connection.
	t.Run("zero-sqlite-writes-on-website-reads", func(t *testing.T) {
		roDB, err := sql.Open("sqlite", "file:"+env.srv.Dirs.DBPath()+"?mode=ro")
		if err != nil {
			t.Fatalf("sql.Open(ro): %v", err)
		}
		defer func() { _ = roDB.Close() }()
		roDB.SetMaxOpenConns(1)

		var beforeVer int64
		if err := roDB.QueryRowContext(ctx, "PRAGMA data_version").Scan(&beforeVer); err != nil {
			t.Fatalf("PRAGMA data_version before: %v", err)
		}
		for range 5 {
			resp, _ := doHost(http.MethodGet, "site-cas.sites.example.test", "/", nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET / status = %d", resp.StatusCode)
			}
			resp, _ = doHost(http.MethodHead, "site-cas.sites.example.test", "/hello.txt", nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("HEAD /hello.txt status = %d", resp.StatusCode)
			}
		}
		var afterVer int64
		if err := roDB.QueryRowContext(ctx, "PRAGMA data_version").Scan(&afterVer); err != nil {
			t.Fatalf("PRAGMA data_version after: %v", err)
		}
		if beforeVer != afterVer {
			t.Fatalf("SQLite data_version changed from %d to %d during website GET/HEAD reads", beforeVer, afterVer)
		}
	})

	// Audit events & bounded Prometheus metrics.
	t.Run("audit-and-metrics", func(t *testing.T) {
		if !sink.hasAction("PutBucketWebsite", audit.CategoryControl) {
			t.Fatal("missing control audit outcome event for PutBucketWebsite")
		}
		if !sink.hasAction("WebsiteServe", audit.CategoryDataRead) {
			t.Fatal("missing data_read audit outcome event for WebsiteServe")
		}
		// Verify WebsiteServe audit event has AuthTypeAnonymous.
		foundAnon := false
		sink.mu.Lock()
		for _, ev := range sink.events {
			if ev.Action == "WebsiteServe" && ev.Actor.AuthType == audit.AuthTypeAnonymous {
				foundAnon = true
				break
			}
		}
		sink.mu.Unlock()
		if !foundAnon {
			t.Fatal("expected WebsiteServe audit event with AuthTypeAnonymous")
		}

		// Trigger GetBucketWebsite and DeleteBucketWebsite so all 4 metrics appear.
		_, _ = adminS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String("site-redir-all")})
		_, _ = adminS3.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: aws.String("site-redir-all")})

		resp, metricsBody := doHost(http.MethodGet, "127.0.0.1:"+env.port, "/snowy/metrics", map[string]string{"Authorization": "Bearer " + env.adminToken})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("/snowy/metrics status = %d", resp.StatusCode)
		}
		for _, op := range []string{"PutBucketWebsite", "GetBucketWebsite", "DeleteBucketWebsite", "WebsiteServe"} {
			if !strings.Contains(metricsBody, `operation="`+op+`"`) {
				t.Fatalf("/snowy/metrics missing operation=%q", op)
			}
		}
	})
}

func TestS3WebsiteStrictAuditClassification(t *testing.T) {
	t.Parallel()

	sink := &pabRecordingAuditSink{}
	env := startTestServer(t,
		withDevMode(),
		withAuditLevel(string(audit.LevelControl)),
		withAuditMode(string(audit.ModeStrict)),
		withAuditSinks(sink),
	)
	ctx := context.Background()
	adminS3 := env.s3Client(env.adminKey)

	env.createBucketCP(env.adminToken, "audit-web-bkt", storage.StorageCAS)

	if _, err := adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
		Bucket: aws.String("audit-web-bkt"),
		WebsiteConfiguration: &types.WebsiteConfiguration{
			IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		},
	}); err != nil {
		t.Fatalf("PutBucketWebsite: %v", err)
	}
	if _, err := adminS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String("audit-web-bkt")}); err != nil {
		t.Fatalf("GetBucketWebsite: %v", err)
	}
	if _, err := adminS3.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: aws.String("audit-web-bkt")}); err != nil {
		t.Fatalf("DeleteBucketWebsite: %v", err)
	}

	for _, action := range []string{"PutBucketWebsite", "GetBucketWebsite", "DeleteBucketWebsite"} {
		if !sink.hasAction(action, audit.CategoryControl) {
			t.Fatalf("missing control audit outcome event for %s", action)
		}
	}

	// Fail closed with 503 ServiceUnavailable when strict audit sink fails.
	sink.setFail(true)
	_, err := adminS3.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
		Bucket: aws.String("audit-web-bkt"),
		WebsiteConfiguration: &types.WebsiteConfiguration{
			IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
		},
	})
	assertS3Error(t, err, http.StatusServiceUnavailable, "ServiceUnavailable")

	sink.setFail(false)
	_, err = adminS3.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: aws.String("audit-web-bkt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchWebsiteConfiguration")
}

// Keep unused imports check clean if needed.
var _ = bytes.NewReader
var _ = json.Unmarshal
