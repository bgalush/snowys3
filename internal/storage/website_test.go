package storage_test

import (
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func strPtr(s string) *string { return &s }

func TestValidateWebsiteConfigAndRedirectLocation(t *testing.T) {
	t.Parallel()
	t.Run("valid_configs", testValidWebsiteConfigs)
	t.Run("invalid_configs", testInvalidWebsiteConfigs)
	t.Run("redirect_locations", testWebsiteRedirectLocations)
}

func testValidWebsiteConfigs(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  storage.WebsiteConfig
	}{
		{"index only", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}}},
		{"index error and routing rules", storage.WebsiteConfig{
			IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
			ErrorDocument: &storage.WebsiteErrorDocument{Key: "errors/404.html"},
			RoutingRules: []storage.WebsiteRoutingRule{
				{
					Condition: &storage.WebsiteRoutingRuleCondition{KeyPrefixEquals: "docs/"},
					Redirect:  storage.WebsiteRoutingRuleRedirect{ReplaceKeyPrefixWith: strPtr(""), HttpRedirectCode: "301"},
				},
				{
					Condition: &storage.WebsiteRoutingRuleCondition{HttpErrorCodeReturnedEquals: "404"},
					Redirect:  storage.WebsiteRoutingRuleRedirect{Protocol: "https", HostName: "fallback.example.com", ReplaceKeyWith: strPtr("not-found.html"), HttpRedirectCode: "302"},
				},
			},
		}},
		{"redirect all requests", storage.WebsiteConfig{
			RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com", Protocol: "https"},
		}},
	} {
		if err := storage.ValidateWebsiteConfig(tc.cfg); err != nil {
			t.Fatalf("ValidateWebsiteConfig(%s): %v", tc.name, err)
		}
		encoded, err := storage.EncodeWebsiteConfigJSON(&tc.cfg)
		if err != nil {
			t.Fatalf("EncodeWebsiteConfigJSON(%s): %v", tc.name, err)
		}
		if decoded, err := storage.DecodeWebsiteConfigJSON(encoded); err != nil || decoded == nil {
			t.Fatalf("DecodeWebsiteConfigJSON(%s) = (%+v, %v)", tc.name, decoded, err)
		}
	}
}

func testInvalidWebsiteConfigs(t *testing.T) {
	tooManyRules := make([]storage.WebsiteRoutingRule, storage.MaxWebsiteRoutingRules+1)
	for i := range tooManyRules {
		tooManyRules[i] = storage.WebsiteRoutingRule{Redirect: storage.WebsiteRoutingRuleRedirect{HostName: "example.com"}}
	}
	for _, tc := range []struct {
		name string
		cfg  storage.WebsiteConfig
	}{
		{"empty config", storage.WebsiteConfig{}},
		{"empty index suffix", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: ""}}},
		{"index suffix with slash", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "sub/index.html"}}},
		{"index suffix with CRLF", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html\r\n"}}},
		{"empty error doc key", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, ErrorDocument: &storage.WebsiteErrorDocument{Key: ""}}},
		{"redirect all missing host", storage.WebsiteConfig{RedirectAllRequestsTo: &storage.WebsiteRedirectAll{Protocol: "https"}}},
		{"redirect all invalid protocol", storage.WebsiteConfig{RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com", Protocol: "ftp"}}},
		{"redirect all with index", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com"}}},
		{"redirect all with error", storage.WebsiteConfig{ErrorDocument: &storage.WebsiteErrorDocument{Key: "404.html"}, RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com"}}},
		{"redirect all with rules", storage.WebsiteConfig{RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "example.com"}, RoutingRules: []storage.WebsiteRoutingRule{{Redirect: storage.WebsiteRoutingRuleRedirect{HostName: "a.com"}}}}},
		{"redirect all host CRLF", storage.WebsiteConfig{RedirectAllRequestsTo: &storage.WebsiteRedirectAll{HostName: "a.com\r\nX-Bad: 1"}}},
		{"too many routing rules", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: tooManyRules}},
		{"mutually exclusive replace key", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: []storage.WebsiteRoutingRule{{Redirect: storage.WebsiteRoutingRuleRedirect{ReplaceKeyPrefixWith: strPtr("a/"), ReplaceKeyWith: strPtr("b")}}}}},
		{"invalid redirect code", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: []storage.WebsiteRoutingRule{{Redirect: storage.WebsiteRoutingRuleRedirect{HostName: "a.com", HttpRedirectCode: "200"}}}}},
		{"invalid error condition code", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: []storage.WebsiteRoutingRule{{Condition: &storage.WebsiteRoutingRuleCondition{HttpErrorCodeReturnedEquals: "200"}, Redirect: storage.WebsiteRoutingRuleRedirect{HostName: "a.com"}}}}},
		{"empty redirect block", storage.WebsiteConfig{IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"}, RoutingRules: []storage.WebsiteRoutingRule{{Condition: &storage.WebsiteRoutingRuleCondition{KeyPrefixEquals: "old/"}}}}},
	} {
		if err := storage.ValidateWebsiteConfig(tc.cfg); err == nil {
			t.Errorf("ValidateWebsiteConfig(%s) expected error, got nil", tc.name)
		}
	}
}

func testWebsiteRedirectLocations(t *testing.T) {
	for _, good := range []string{"", "/relative/path", "http://example.com/a", "https://example.com/b?x=1#frag"} {
		if err := storage.ValidateWebsiteRedirectLocation(good); err != nil {
			t.Errorf("ValidateWebsiteRedirectLocation(%q): %v", good, err)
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
