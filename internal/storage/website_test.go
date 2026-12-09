package storage_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func strPtr(s string) *string { return &s }

func TestValidateWebsiteConfigAndRedirectLocation(t *testing.T) {
	t.Parallel()
	validConfigs := []struct {
		name string
		cfg  storage.WebsiteConfig
	}{
		{
			name: "index only",
			cfg: storage.WebsiteConfig{
				IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
			},
		},
		{
			name: "index error and routing rules",
			cfg: storage.WebsiteConfig{
				IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
				ErrorDocument: &storage.WebsiteErrorDocument{Key: "errors/404.html"},
				RoutingRules: []storage.WebsiteRoutingRule{
					{
						Condition: &storage.WebsiteRoutingRuleCondition{KeyPrefixEquals: "docs/"},
						Redirect: storage.WebsiteRoutingRuleRedirect{
							ReplaceKeyPrefixWith: strPtr(""),
							HttpRedirectCode:     "301",
						},
					},
					{
						Condition: &storage.WebsiteRoutingRuleCondition{HttpErrorCodeReturnedEquals: "404"},
						Redirect: storage.WebsiteRoutingRuleRedirect{
							Protocol:         "https",
							HostName:         "fallback.example.com",
							ReplaceKeyWith:   strPtr("not-found.html"),
							HttpRedirectCode: "302",
						},
					},
				},
			},
		},
		{
			name: "redirect all requests",
			cfg: storage.WebsiteConfig{
				RedirectAllRequestsTo: &storage.WebsiteRedirectAll{
					HostName: "example.com",
					Protocol: "https",
				},
			},
		},
	}

	for _, tc := range validConfigs {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := storage.ValidateWebsiteConfig(tc.cfg); err != nil {
				t.Fatalf("ValidateWebsiteConfig(%s) unexpected error: %v", tc.name, err)
			}
			encoded, err := storage.EncodeWebsiteConfigJSON(&tc.cfg)
			if err != nil {
				t.Fatalf("EncodeWebsiteConfigJSON: %v", err)
			}
			decoded, err := storage.DecodeWebsiteConfigJSON(encoded)
			if err != nil {
				t.Fatalf("DecodeWebsiteConfigJSON: %v", err)
			}
			if decoded == nil {
				t.Fatal("decoded WebsiteConfig is nil")
			}
		})
	}

	tooManyRules := make([]storage.WebsiteRoutingRule, storage.MaxWebsiteRoutingRules+1)
	for i := range tooManyRules {
		tooManyRules[i] = storage.WebsiteRoutingRule{
			Redirect: storage.WebsiteRoutingRuleRedirect{HostName: "example.com"},
		}
	}

	invalidConfigs := []struct {
		name string
		cfg  storage.WebsiteConfig
	}{
		{name: "empty config", cfg: storage.WebsiteConfig{}},
		{name: "empty index suffix", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: ""}}},
		{name: "index suffix with slash", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "sub/index.html"}}},
		{name: "index suffix with CRLF", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html\r\n"}}},
		{name: "empty error doc key", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, ErrorDocument: &storage.WebsiteErrorDocument{Key: ""}}},
		{name: "redirect all missing host", cfg: storage.WebsiteConfig{RedirectAllRequestsTo: &storage.WebsiteRedirectAll{Protocol: "https"}}},
		{name: "redirect all invalid protocol", cfg: storage.WebsiteConfig{RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com", Protocol: "ftp"}}},
		{name: "redirect all with index", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com"}}},
		{name: "redirect all with error", cfg: storage.WebsiteConfig{ErrorDocument: &storage.WebsiteErrorDocument{Key: "404.html"}, RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com"}}},
		{name: "redirect all with rules", cfg: storage.WebsiteConfig{RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com"}, RoutingRules: []storage.WebsiteRoutingRule{{Redirect: storage.WebsiteRoutingRuleRedirect{HostName: "a.com"}}}}},
		{name: "redirect all host CRLF", cfg: storage.WebsiteConfig{RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "a.com\r\nX-Bad: 1"}}},
		{name: "too many routing rules", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: tooManyRules}},
		{name: "mutually exclusive replace key", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: []storage.WebsiteRoutingRule{{Redirect: storage.WebsiteRoutingRuleRedirect{ReplaceKeyPrefixWith: strPtr("a/"), ReplaceKeyWith: strPtr("b")}}}}},
		{name: "invalid redirect code", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: []storage.WebsiteRoutingRule{{Redirect: storage.WebsiteRoutingRuleRedirect{HostName: "a.com", HttpRedirectCode: "200"}}}}},
		{name: "invalid error condition code", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: []storage.WebsiteRoutingRule{{Condition: &storage.WebsiteRoutingRuleCondition{HttpErrorCodeReturnedEquals: "200"}, Redirect: storage.WebsiteRoutingRuleRedirect{HostName: "a.com"}}}}},
		{name: "empty redirect block", cfg: storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: []storage.WebsiteRoutingRule{{Condition: &storage.WebsiteRoutingRuleCondition{KeyPrefixEquals: "old/"}}}}},
	}

	for _, tc := range invalidConfigs {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := storage.ValidateWebsiteConfig(tc.cfg); err == nil {
				t.Fatalf("ValidateWebsiteConfig(%s) expected error, got nil", tc.name)
			}
		})
	}

	// WebsiteRedirectLocation validation
	for _, good := range []string{"", "/relative/path", "http://example.com/a", "https://example.com/b?x=1#frag"} {
		if err := storage.ValidateWebsiteRedirectLocation(good); err != nil {
			t.Errorf("ValidateWebsiteRedirectLocation(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{
		"ftp://example.com/a",
		"relative/without-slash",
		"/has\r\nheader-injection",
		"https://example.com/\x00null",
		"/" + strings.Repeat("a", storage.MaxWebsiteRedirectLocationBytes),
	} {
		if err := storage.ValidateWebsiteRedirectLocation(bad); err == nil {
			t.Errorf("ValidateWebsiteRedirectLocation(%q) expected error, got nil", bad)
		}
	}
}

func TestWebsitePersistenceAcrossAllBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)
	ctx := h.ctx
	store := h.store

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucketName := "web-" + string(kind)
			if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
				Name:            bucketName,
				StorageType:     kind,
				AnonymousAccess: storage.AccessDownload,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// Initially unset -> ErrNoSuchWebsiteConfiguration.
			if _, err := store.GetBucketWebsite(ctx, bucketName); !errors.Is(err, storage.ErrNoSuchWebsiteConfiguration) {
				t.Fatalf("initial GetBucketWebsite err = %v, want ErrNoSuchWebsiteConfiguration", err)
			}

			wantCfg := storage.WebsiteConfig{
				IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
				ErrorDocument: &storage.WebsiteErrorDocument{Key: "404.html"},
				RoutingRules: []storage.WebsiteRoutingRule{
					{
						Condition: &storage.WebsiteRoutingRuleCondition{KeyPrefixEquals: "old/"},
						Redirect: storage.WebsiteRoutingRuleRedirect{
							ReplaceKeyPrefixWith: strPtr("new/"),
							HttpRedirectCode:     "301",
						},
					},
				},
			}
			if err := store.PutBucketWebsite(ctx, bucketName, wantCfg); err != nil {
				t.Fatalf("PutBucketWebsite: %v", err)
			}

			gotCfg, err := store.GetBucketWebsite(ctx, bucketName)
			if err != nil {
				t.Fatalf("GetBucketWebsite: %v", err)
			}
			if gotCfg.IndexDocument == nil || gotCfg.IndexDocument.Suffix != "index.html" ||
				gotCfg.ErrorDocument == nil || gotCfg.ErrorDocument.Key != "404.html" ||
				len(gotCfg.RoutingRules) != 1 || gotCfg.RoutingRules[0].Redirect.ReplaceKeyPrefixWith == nil ||
				*gotCfg.RoutingRules[0].Redirect.ReplaceKeyPrefixWith != "new/" {
				t.Fatalf("GetBucketWebsite mismatch: %+v", gotCfg)
			}

			// Verify GetBucket and ListBuckets populate WebsiteConfig.
			bkt, err := store.GetBucket(ctx, bucketName)
			if err != nil || bkt.WebsiteConfig == nil || bkt.WebsiteConfig.IndexDocument.Suffix != "index.html" {
				t.Fatalf("GetBucket WebsiteConfig = %+v (err=%v)", bkt.WebsiteConfig, err)
			}

			// PutObject with WebsiteRedirectLocation.
			putObj, err := store.PutObject(ctx, storage.PutObjectInput{
				Bucket:                  bucketName,
				Key:                     "redir.html",
				ContentLength:           4,
				Body:                    bytes.NewReader([]byte("body")),
				WebsiteRedirectLocation: "/target.html",
			})
			if err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			if putObj.WebsiteRedirectLocation != "/target.html" {
				t.Fatalf("PutObject WebsiteRedirectLocation = %q, want /target.html", putObj.WebsiteRedirectLocation)
			}

			headObj, err := store.HeadObject(ctx, storage.HeadObjectInput{Bucket: bucketName, Key: "redir.html"})
			if err != nil || headObj.WebsiteRedirectLocation != "/target.html" {
				t.Fatalf("HeadObject WebsiteRedirectLocation = %q (err=%v), want /target.html", headObj.WebsiteRedirectLocation, err)
			}

			// CopyObject COPY preserves WebsiteRedirectLocation.
			copyKeep, err := store.CopyObject(ctx, storage.CopyObjectInput{
				SourceBucket: bucketName, SourceKey: "redir.html",
				DestBucket: bucketName, DestKey: "copy-keep.html",
			})
			if err != nil || copyKeep.WebsiteRedirectLocation != "/target.html" {
				t.Fatalf("CopyObject COPY WebsiteRedirectLocation = %q (err=%v), want /target.html", copyKeep.WebsiteRedirectLocation, err)
			}

			// CopyObject COPY with explicit override replaces WebsiteRedirectLocation.
			copyOverride, err := store.CopyObject(ctx, storage.CopyObjectInput{
				SourceBucket: bucketName, SourceKey: "redir.html",
				DestBucket: bucketName, DestKey: "copy-override.html",
				WebsiteRedirectLocation:    "https://example.com/override",
				HasWebsiteRedirectLocation: true,
			})
			if err != nil || copyOverride.WebsiteRedirectLocation != "https://example.com/override" {
				t.Fatalf("CopyObject override WebsiteRedirectLocation = %q (err=%v)", copyOverride.WebsiteRedirectLocation, err)
			}

			// CopyObject REPLACE without redirect clears WebsiteRedirectLocation.
			copyReplaceClear, err := store.CopyObject(ctx, storage.CopyObjectInput{
				SourceBucket: bucketName, SourceKey: "redir.html",
				DestBucket: bucketName, DestKey: "copy-clear.html",
				ReplaceMetadata: true,
				ContentType:     "text/html",
			})
			if err != nil || copyReplaceClear.WebsiteRedirectLocation != "" {
				t.Fatalf("CopyObject REPLACE clear WebsiteRedirectLocation = %q (err=%v), want ''", copyReplaceClear.WebsiteRedirectLocation, err)
			}

			// Multipart upload persists WebsiteRedirectLocation onto completed object.
			up, err := store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
				Bucket:                  bucketName,
				Key:                     "mp-redir.html",
				WebsiteRedirectLocation: "https://example.com/mp",
			})
			if err != nil || up.WebsiteRedirectLocation != "https://example.com/mp" {
				t.Fatalf("CreateMultipartUpload WebsiteRedirectLocation = %q (err=%v)", up.WebsiteRedirectLocation, err)
			}
			part, err := store.UploadPart(ctx, storage.UploadPartInput{
				Bucket:        bucketName,
				Key:           "mp-redir.html",
				UploadID:      up.UploadID,
				PartNumber:    1,
				ContentLength: 5,
				Body:          bytes.NewReader([]byte("hello")),
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			mpObj, err := store.CompleteMultipartUpload(ctx, storage.CompleteMultipartUploadInput{
				Bucket:   bucketName,
				Key:      "mp-redir.html",
				UploadID: up.UploadID,
				Parts:    []storage.CompletePart{{PartNumber: 1, ETag: part.ETag}},
			})
			if err != nil || mpObj.WebsiteRedirectLocation != "https://example.com/mp" {
				t.Fatalf("CompleteMultipartUpload WebsiteRedirectLocation = %q (err=%v)", mpObj.WebsiteRedirectLocation, err)
			}

			// DeleteBucketWebsite is idempotent.
			if err := store.DeleteBucketWebsite(ctx, bucketName); err != nil {
				t.Fatalf("DeleteBucketWebsite: %v", err)
			}
			if err := store.DeleteBucketWebsite(ctx, bucketName); err != nil {
				t.Fatalf("second DeleteBucketWebsite: %v", err)
			}
			if _, err := store.GetBucketWebsite(ctx, bucketName); !errors.Is(err, storage.ErrNoSuchWebsiteConfiguration) {
				t.Fatalf("GetBucketWebsite after delete err = %v, want ErrNoSuchWebsiteConfiguration", err)
			}
		})
	}
}
