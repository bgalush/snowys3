package s3_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestParseWebsiteConfigurationXML(t *testing.T) {
	t.Parallel()
	rawXML := `<?xml version="1.0" encoding="UTF-8"?>
<WebsiteConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <IndexDocument><Suffix>index.html</Suffix></IndexDocument>
  <ErrorDocument><Key>errors/404.html</Key></ErrorDocument>
  <RoutingRules>
    <RoutingRule>
      <Condition><KeyPrefixEquals>docs/</KeyPrefixEquals></Condition>
      <Redirect><ReplaceKeyPrefixWith></ReplaceKeyPrefixWith><HttpRedirectCode>301</HttpRedirectCode></Redirect>
    </RoutingRule>
    <RoutingRule>
      <Condition><HttpErrorCodeReturnedEquals>404</HttpErrorCodeReturnedEquals></Condition>
      <Redirect><Protocol>https</Protocol><HostName>fallback.example.com</HostName><ReplaceKeyWith>404-page.html</ReplaceKeyWith><HttpRedirectCode>302</HttpRedirectCode></Redirect>
    </RoutingRule>
  </RoutingRules>
</WebsiteConfiguration>`

	cfg, err := s3.ParseWebsiteConfigurationXML(strings.NewReader(rawXML))
	if err != nil {
		t.Fatalf("ParseWebsiteConfigurationXML: %v", err)
	}
	if cfg.IndexDocument == nil || cfg.IndexDocument.Suffix != "index.html" ||
		cfg.ErrorDocument == nil || cfg.ErrorDocument.Key != "errors/404.html" ||
		len(cfg.RoutingRules) != 2 ||
		cfg.RoutingRules[0].Redirect.ReplaceKeyPrefixWith == nil || *cfg.RoutingRules[0].Redirect.ReplaceKeyPrefixWith != "" ||
		cfg.RoutingRules[1].Redirect.ReplaceKeyWith == nil || *cfg.RoutingRules[1].Redirect.ReplaceKeyWith != "404-page.html" {
		t.Fatalf("unexpected parsed website config: %+v", cfg)
	}

	redirectAllXML := `<WebsiteConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><RedirectAllRequestsTo><HostName>docs.example.com</HostName><Protocol>https</Protocol></RedirectAllRequestsTo></WebsiteConfiguration>`
	raCfg, err := s3.ParseWebsiteConfigurationXML(strings.NewReader(redirectAllXML))
	if err != nil || raCfg.RedirectAllRequestsTo == nil || raCfg.RedirectAllRequestsTo.HostName != "docs.example.com" || raCfg.RedirectAllRequestsTo.Protocol != "https" {
		t.Fatalf("RedirectAllRequestsTo = (%+v, %v)", raCfg.RedirectAllRequestsTo, err)
	}

	tooManyRules := `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules>` +
		strings.Repeat(`<RoutingRule><Redirect><HostName>a.com</HostName></Redirect></RoutingRule>`, 51) +
		`</RoutingRules></WebsiteConfiguration>`

	invalidCases := []struct {
		name string
		xml  string
	}{
		{"empty root", `<WebsiteConfiguration/>`},
		{"unknown element", `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><Extra>1</Extra></WebsiteConfiguration>`},
		{"duplicate index", `<WebsiteConfiguration><IndexDocument><Suffix>a.html</Suffix></IndexDocument><IndexDocument><Suffix>b.html</Suffix></IndexDocument></WebsiteConfiguration>`},
		{"slash in suffix", `<WebsiteConfiguration><IndexDocument><Suffix>sub/index.html</Suffix></IndexDocument></WebsiteConfiguration>`},
		{"empty error key", `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><ErrorDocument><Key></Key></ErrorDocument></WebsiteConfiguration>`},
		{"redirect all and index", `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RedirectAllRequestsTo><HostName>a.com</HostName></RedirectAllRequestsTo></WebsiteConfiguration>`},
		{"invalid protocol", `<WebsiteConfiguration><RedirectAllRequestsTo><HostName>a.com</HostName><Protocol>ftp</Protocol></RedirectAllRequestsTo></WebsiteConfiguration>`},
		{"empty routing rules", `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules></RoutingRules></WebsiteConfiguration>`},
		{"51 routing rules exceeds limit", tooManyRules},
		{"missing redirect in rule", `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules><RoutingRule><Condition><KeyPrefixEquals>a/</KeyPrefixEquals></Condition></RoutingRule></RoutingRules></WebsiteConfiguration>`},
		{"both replace key and prefix", `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules><RoutingRule><Redirect><ReplaceKeyPrefixWith>a/</ReplaceKeyPrefixWith><ReplaceKeyWith>b</ReplaceKeyWith></Redirect></RoutingRule></RoutingRules></WebsiteConfiguration>`},
		{"invalid redirect status code", `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules><RoutingRule><Redirect><HostName>a.com</HostName><HttpRedirectCode>200</HttpRedirectCode></Redirect></RoutingRule></RoutingRules></WebsiteConfiguration>`},
		{"CRLF in hostname", "<WebsiteConfiguration><RedirectAllRequestsTo><HostName>a.com\r\nX-Inject: 1</HostName></RedirectAllRequestsTo></WebsiteConfiguration>"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if _, err := s3.ParseWebsiteConfigurationXML(strings.NewReader(tc.xml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseWebsiteRedirectLocationHeader(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		val         string
		set         bool
		wantLoc     string
		wantPresent bool
		wantErr     bool
	}{
		{"absent", "", false, "", false, false},
		{"valid relative", "/moved.html", true, "/moved.html", true, false},
		{"valid https", "https://example.com/path?a=1", true, "https://example.com/path?a=1", true, false},
		{"ftp rejected", "ftp://invalid", true, "", false, true},
		{"CRLF rejected", "/bad\r\nheader", true, "", false, true},
		{"exceeds 2KiB", "/" + strings.Repeat("x", storage.MaxWebsiteRedirectLocationBytes), true, "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			if tc.set {
				h.Set("X-Amz-Website-Redirect-Location", tc.val)
			}
			loc, present, err := s3.ParseWebsiteRedirectLocationHeader(h)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil", tc.val)
				}
				return
			}
			if err != nil || present != tc.wantPresent || loc != tc.wantLoc {
				t.Fatalf("got (%q, %v, %v), want (%q, %v, nil)", loc, present, err, tc.wantLoc, tc.wantPresent)
			}
		})
	}
}
