package s3

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestWebsiteConfigurationXMLRoundTrip(t *testing.T) {
	t.Parallel()
	rawXML := `<?xml version="1.0" encoding="UTF-8"?>
<WebsiteConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <IndexDocument>
    <Suffix>index.html</Suffix>
  </IndexDocument>
  <ErrorDocument>
    <Key>errors/404.html</Key>
  </ErrorDocument>
  <RoutingRules>
    <RoutingRule>
      <Condition>
        <KeyPrefixEquals>docs/</KeyPrefixEquals>
      </Condition>
      <Redirect>
        <ReplaceKeyPrefixWith></ReplaceKeyPrefixWith>
        <HttpRedirectCode>301</HttpRedirectCode>
      </Redirect>
    </RoutingRule>
    <RoutingRule>
      <Condition>
        <HttpErrorCodeReturnedEquals>404</HttpErrorCodeReturnedEquals>
      </Condition>
      <Redirect>
        <Protocol>https</Protocol>
        <HostName>fallback.example.com</HostName>
        <ReplaceKeyWith>404-page.html</ReplaceKeyWith>
        <HttpRedirectCode>302</HttpRedirectCode>
      </Redirect>
    </RoutingRule>
  </RoutingRules>
</WebsiteConfiguration>`

	cfg, err := ParseWebsiteConfigurationXML(strings.NewReader(rawXML))
	if err != nil {
		t.Fatalf("ParseWebsiteConfigurationXML: %v", err)
	}
	if cfg.IndexDocument == nil || cfg.IndexDocument.Suffix != "index.html" {
		t.Fatalf("IndexDocument = %+v, want index.html", cfg.IndexDocument)
	}
	if cfg.ErrorDocument == nil || cfg.ErrorDocument.Key != "errors/404.html" {
		t.Fatalf("ErrorDocument = %+v, want errors/404.html", cfg.ErrorDocument)
	}
	if len(cfg.RoutingRules) != 2 {
		t.Fatalf("len(RoutingRules) = %d, want 2", len(cfg.RoutingRules))
	}
	if cfg.RoutingRules[0].Redirect.ReplaceKeyPrefixWith == nil || *cfg.RoutingRules[0].Redirect.ReplaceKeyPrefixWith != "" {
		t.Fatalf("rule[0].ReplaceKeyPrefixWith = %v, want non-nil empty string", cfg.RoutingRules[0].Redirect.ReplaceKeyPrefixWith)
	}
	if cfg.RoutingRules[1].Redirect.ReplaceKeyWith == nil || *cfg.RoutingRules[1].Redirect.ReplaceKeyWith != "404-page.html" {
		t.Fatalf("rule[1].ReplaceKeyWith = %v, want 404-page.html", cfg.RoutingRules[1].Redirect.ReplaceKeyWith)
	}

	marshaled, err := MarshalWebsiteConfigurationXML(cfg)
	if err != nil {
		t.Fatalf("MarshalWebsiteConfigurationXML: %v", err)
	}
	reparsed, err := ParseWebsiteConfigurationXML(strings.NewReader(string(marshaled)))
	if err != nil {
		t.Fatalf("reparse marshaled XML: %v\nxml:\n%s", err, string(marshaled))
	}
	if reparsed.IndexDocument.Suffix != "index.html" ||
		reparsed.ErrorDocument.Key != "errors/404.html" ||
		len(reparsed.RoutingRules) != 2 ||
		reparsed.RoutingRules[0].Redirect.ReplaceKeyPrefixWith == nil ||
		*reparsed.RoutingRules[0].Redirect.ReplaceKeyPrefixWith != "" {
		t.Fatalf("reparsed mismatch: %+v", reparsed)
	}
}

func TestWebsiteConfigurationXMLRedirectAll(t *testing.T) {
	t.Parallel()
	rawXML := `<WebsiteConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <RedirectAllRequestsTo>
    <HostName>docs.example.com</HostName>
    <Protocol>https</Protocol>
  </RedirectAllRequestsTo>
</WebsiteConfiguration>`

	cfg, err := ParseWebsiteConfigurationXML(strings.NewReader(rawXML))
	if err != nil {
		t.Fatalf("ParseWebsiteConfigurationXML: %v", err)
	}
	if cfg.RedirectAllRequestsTo == nil || cfg.RedirectAllRequestsTo.HostName != "docs.example.com" || cfg.RedirectAllRequestsTo.Protocol != "https" {
		t.Fatalf("RedirectAllRequestsTo = %+v", cfg.RedirectAllRequestsTo)
	}
	marshaled, err := MarshalWebsiteConfigurationXML(cfg)
	if err != nil {
		t.Fatalf("MarshalWebsiteConfigurationXML: %v", err)
	}
	if !strings.Contains(string(marshaled), "<RedirectAllRequestsTo>") || strings.Contains(string(marshaled), "<IndexDocument>") {
		t.Fatalf("unexpected marshaled XML: %s", string(marshaled))
	}
}

func TestWebsiteConfigurationXMLRejectsInvalid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		xml  string
	}{
		{name: "empty root", xml: `<WebsiteConfiguration/>`},
		{name: "unknown element", xml: `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><Extra>1</Extra></WebsiteConfiguration>`},
		{name: "duplicate index", xml: `<WebsiteConfiguration><IndexDocument><Suffix>a.html</Suffix></IndexDocument><IndexDocument><Suffix>b.html</Suffix></IndexDocument></WebsiteConfiguration>`},
		{name: "slash in suffix", xml: `<WebsiteConfiguration><IndexDocument><Suffix>sub/index.html</Suffix></IndexDocument></WebsiteConfiguration>`},
		{name: "empty error key", xml: `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><ErrorDocument><Key></Key></ErrorDocument></WebsiteConfiguration>`},
		{name: "redirect all and index", xml: `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RedirectAllRequestsTo><HostName>a.com</HostName></RedirectAllRequestsTo></WebsiteConfiguration>`},
		{name: "invalid protocol", xml: `<WebsiteConfiguration><RedirectAllRequestsTo><HostName>a.com</HostName><Protocol>ftp</Protocol></RedirectAllRequestsTo></WebsiteConfiguration>`},
		{name: "empty routing rules", xml: `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules></RoutingRules></WebsiteConfiguration>`},
		{name: "missing redirect in rule", xml: `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules><RoutingRule><Condition><KeyPrefixEquals>a/</KeyPrefixEquals></Condition></RoutingRule></RoutingRules></WebsiteConfiguration>`},
		{name: "both replace key and prefix", xml: `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules><RoutingRule><Redirect><ReplaceKeyPrefixWith>a/</ReplaceKeyPrefixWith><ReplaceKeyWith>b</ReplaceKeyWith></Redirect></RoutingRule></RoutingRules></WebsiteConfiguration>`},
		{name: "invalid redirect status code", xml: `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules><RoutingRule><Redirect><HostName>a.com</HostName><HttpRedirectCode>200</HttpRedirectCode></Redirect></RoutingRule></RoutingRules></WebsiteConfiguration>`},
		{name: "CRLF in hostname", xml: "<WebsiteConfiguration><RedirectAllRequestsTo><HostName>a.com\r\nX-Inject: 1</HostName></RedirectAllRequestsTo></WebsiteConfiguration>"},
		{name: "oversized XML", xml: "<WebsiteConfiguration><IndexDocument><Suffix>" + strings.Repeat("a", int(MaxConfigXMLBytes)+10) + "</Suffix></IndexDocument></WebsiteConfiguration>"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseWebsiteConfigurationXML(strings.NewReader(tc.xml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseWebsiteRedirectLocationHeader(t *testing.T) {
	t.Parallel()
	h := http.Header{}
	loc, present, err := ParseWebsiteRedirectLocationHeader(h)
	if err != nil || present || loc != "" {
		t.Fatalf("empty header = (%q, %v, %v), want ('', false, nil)", loc, present, err)
	}

	h.Set("X-Amz-Website-Redirect-Location", "/moved.html")
	loc, present, err = ParseWebsiteRedirectLocationHeader(h)
	if err != nil || !present || loc != "/moved.html" {
		t.Fatalf("valid relative = (%q, %v, %v)", loc, present, err)
	}

	h.Set("X-Amz-Website-Redirect-Location", "https://example.com/path?a=1")
	loc, present, err = ParseWebsiteRedirectLocationHeader(h)
	if err != nil || !present || loc != "https://example.com/path?a=1" {
		t.Fatalf("valid https = (%q, %v, %v)", loc, present, err)
	}

	h.Set("X-Amz-Website-Redirect-Location", "ftp://invalid")
	if _, _, err := ParseWebsiteRedirectLocationHeader(h); err == nil {
		t.Fatal("expected error for ftp:// redirect")
	}

	h.Set("X-Amz-Website-Redirect-Location", "/bad\r\nheader")
	if _, _, err := ParseWebsiteRedirectLocationHeader(h); err == nil {
		t.Fatal("expected error for CRLF redirect")
	}

	h.Set("X-Amz-Website-Redirect-Location", "/"+strings.Repeat("x", storage.MaxWebsiteRedirectLocationBytes))
	if _, _, err := ParseWebsiteRedirectLocationHeader(h); err == nil {
		t.Fatal("expected error for >2KiB redirect")
	}
}
