package webhook_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/webhook"
)

type sequenceResolver struct {
	mu      sync.Mutex
	records map[string][][]netip.Addr
	calls   map[string]int
}

func newSequenceResolver(records map[string][][]netip.Addr) *sequenceResolver {
	return &sequenceResolver{records: records, calls: make(map[string]int)}
}

func (r *sequenceResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	seq, ok := r.records[host]
	if !ok || len(seq) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	idx := r.calls[host]
	r.calls[host]++
	if idx >= len(seq) {
		idx = len(seq) - 1
	}
	return seq[idx], nil
}

func newTestClient(t *testing.T, cfg webhook.ClientConfig) *webhook.Client {
	t.Helper()
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	c := webhook.NewClient(cfg)
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func newLoopbackClient(t *testing.T, opts ...func(*webhook.ClientConfig)) *webhook.Client {
	t.Helper()
	cfg := webhook.ClientConfig{
		AllowHTTP:    true,
		AllowedCIDRs: webhook.DevLoopbackCIDRs(),
		Timeout:      3 * time.Second,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	return newTestClient(t, cfg)
}

func TestValidateURL(t *testing.T) {
	t.Parallel()

	prodOpts := webhook.PolicyOptions{}
	devOpts := webhook.PolicyOptions{AllowHTTP: true, AllowedCIDRs: webhook.DevLoopbackCIDRs()}

	validCases := []struct {
		name string
		raw  string
		opts webhook.PolicyOptions
	}{
		{"https public host", "https://hooks.example.com/ingest", prodOpts},
		{"https public IP", "https://93.184.216.34:8443/hook", prodOpts},
		{"http allowed in dev with loopback", "http://127.0.0.1:8080/audit", devOpts},
		{"http allowed in dev with ipv6 loopback", "http://[::1]:8080/audit", devOpts},
		{"https allowed CIDR override", "https://10.20.30.40/audit", webhook.PolicyOptions{
			AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		}},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			u, err := webhook.ValidateURL(tc.raw, tc.opts)
			if err != nil || u.Host == "" {
				t.Fatalf("ValidateURL(%q) = (%v, %v), want valid host", tc.raw, u, err)
			}
		})
	}

	invalidCases := []struct {
		name    string
		raw     string
		opts    webhook.PolicyOptions
		wantErr error
	}{
		{"empty", "", prodOpts, webhook.ErrInvalidURL},
		{"http in prod", "http://hooks.example.com/audit", prodOpts, webhook.ErrHTTPNotAllowed},
		{"ftp scheme", "ftp://hooks.example.com/audit", devOpts, webhook.ErrInvalidURL},
		{"file scheme", "file:///etc/passwd", devOpts, webhook.ErrInvalidURL},
		{"gopher scheme", "gopher://127.0.0.1:70/", devOpts, webhook.ErrInvalidURL},
		{"embedded userinfo", "https://user:pass@hooks.example.com/audit", prodOpts, webhook.ErrInvalidURL},
		{"embedded user only", "https://user@hooks.example.com/audit", prodOpts, webhook.ErrInvalidURL},
		{"empty host", "https:///audit", prodOpts, webhook.ErrInvalidURL},
		{"control char newline", "https://hooks.example.com/audit\r\nX-Inject: 1", prodOpts, webhook.ErrInvalidURL},
		{"control char nul", "https://hooks.example.com/audit\x00", prodOpts, webhook.ErrInvalidURL},
		{"leading whitespace", " https://hooks.example.com/audit", prodOpts, webhook.ErrInvalidURL},
		{"literal loopback in prod", "https://127.0.0.1/audit", prodOpts, webhook.ErrBlockedIP},
		{"literal metadata in prod", "https://169.254.169.254/latest/meta-data", prodOpts, webhook.ErrBlockedIP},
		{"literal metadata in dev", "http://169.254.169.254/latest/meta-data", devOpts, webhook.ErrBlockedIP},
		{"literal ipv4-mapped metadata", "https://[::ffff:169.254.169.254]/latest/meta-data", prodOpts, webhook.ErrBlockedIP},
		{"literal invalid port", "https://hooks.example.com:99999/audit", prodOpts, webhook.ErrInvalidURL},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if _, err := webhook.ValidateURL(tc.raw, tc.opts); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateURL(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func TestCheckIPBlockedRangesAndAllowlist(t *testing.T) {
	t.Parallel()

	blockedIPs := []string{
		"127.0.0.1", "127.255.255.254", "::1",
		"169.254.169.254", "169.254.0.1", "fe80::1", "fe80::1%eth0",
		"10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1",
		"100.64.0.1", "100.100.100.200", "fc00::1", "fd12:3456:789a::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
		"0.0.0.0", "0.1.2.3", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "240.0.0.1",
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1",
		"2001:db8::1", "64:ff9b::10.0.0.1", "2002:7f00:0001::1", "fec0::1",
	}
	for _, raw := range blockedIPs {
		if err := webhook.CheckIP(netip.MustParseAddr(raw), nil); !errors.Is(err, webhook.ErrBlockedIP) {
			t.Errorf("CheckIP(%s) = %v, want ErrBlockedIP", raw, err)
		}
	}

	publicIPs := []string{
		"1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1",
		"100.128.0.1", "2606:2800:220:1:248:1893:25c8:1946", "2001:4860:4860::8888",
	}
	for _, raw := range publicIPs {
		if err := webhook.CheckIP(netip.MustParseAddr(raw), nil); err != nil {
			t.Errorf("CheckIP(%s) unexpected error: %v", raw, err)
		}
	}

	allowed, err := webhook.ParseAllowedCIDRsCSV("10.0.0.0/8, 127.0.0.1/32, fc00::/7")
	if err != nil {
		t.Fatalf("ParseAllowedCIDRsCSV: %v", err)
	}
	for _, raw := range []string{"10.1.2.3", "::ffff:10.1.2.3", "127.0.0.1", "::ffff:127.0.0.1", "fd00::42"} {
		if err := webhook.CheckIP(netip.MustParseAddr(raw), allowed); err != nil {
			t.Errorf("CheckIP(%s) with allowed CIDRs: %v", raw, err)
		}
	}
	if err := webhook.CheckIP(netip.MustParseAddr("169.254.169.254"), allowed); !errors.Is(err, webhook.ErrBlockedIP) {
		t.Fatalf("expected 169.254.169.254 to remain blocked, got %v", err)
	}
}

func TestParseAllowedCIDRsRejectsShortIPv4MappedPrefixes(t *testing.T) {
	t.Parallel()

	// Regression: IPv4-mapped IPv6 prefixes with mask < /96 must be rejected rather than
	// masking into ::/8 or ::/64 (which would silently allow ::1) or clamping to 0.0.0.0/0.
	for _, bad := range []string{"::ffff:10.0.0.0/8", "::ffff:10.0.0.1/64", "::ffff:192.168.1.0/95"} {
		if _, err := webhook.ParseAllowedCIDRsCSV(bad); !errors.Is(err, webhook.ErrInvalidCIDR) {
			t.Fatalf("ParseAllowedCIDRsCSV(%q) err = %v, want ErrInvalidCIDR", bad, err)
		}
	}

	mapped104, err := webhook.ParseAllowedCIDRsCSV("::ffff:10.0.0.0/104")
	if err != nil {
		t.Fatalf("ParseAllowedCIDRsCSV(/104): %v", err)
	}
	for _, okIP := range []string{"10.1.2.3", "::ffff:10.1.2.3"} {
		if err := webhook.CheckIP(netip.MustParseAddr(okIP), mapped104); err != nil {
			t.Fatalf("CheckIP(%s) with /104: %v", okIP, err)
		}
	}
	for _, blocked := range []string{"127.0.0.1", "::1", "169.254.169.254"} {
		if err := webhook.CheckIP(netip.MustParseAddr(blocked), mapped104); !errors.Is(err, webhook.ErrBlockedIP) {
			t.Fatalf("CheckIP(%s) with /104 = %v, want ErrBlockedIP", blocked, err)
		}
	}
}

func TestDialTimeSSRFBlockedCIDRsAndDNSRebinding(t *testing.T) {
	t.Parallel()

	// Representative DNS-resolved blocked IPs (loopback, link-local metadata, IPv4-mapped).
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1"} {
		t.Run("dns_blocked/"+ip, func(t *testing.T) {
			client := newTestClient(t, webhook.ClientConfig{
				AllowHTTP: true,
				Resolver:  newSequenceResolver(map[string][][]netip.Addr{"evil.example": {{netip.MustParseAddr(ip)}}}),
			})
			if _, err := client.Post(t.Context(), webhook.Request{URL: "http://evil.example/hook", Body: []byte(`{}`)}); !errors.Is(err, webhook.ErrBlockedIP) {
				t.Fatalf("Post to DNS %s: err = %v, want ErrBlockedIP", ip, err)
			}
		})
	}

	t.Run("dual record mixing public and loopback fails closed", func(t *testing.T) {
		client := newTestClient(t, webhook.ClientConfig{
			AllowHTTP: true,
			Resolver: newSequenceResolver(map[string][][]netip.Addr{
				"dual.example": {{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}},
			}),
		})
		if _, err := client.Post(t.Context(), webhook.Request{URL: "http://dual.example/hook", Body: []byte(`{}`)}); !errors.Is(err, webhook.ErrBlockedIP) {
			t.Fatalf("dual-record DNS expected ErrBlockedIP, got %v", err)
		}
	})

	t.Run("DNS rebinding sequence blocks subsequent blocked lookups", func(t *testing.T) {
		var hits atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()

		_, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
		if err != nil {
			t.Fatalf("split host port: %v", err)
		}
		client := newTestClient(t, webhook.ClientConfig{
			AllowHTTP:    true,
			AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Resolver: newSequenceResolver(map[string][][]netip.Addr{
				"rebind.example": {
					{netip.MustParseAddr("127.0.0.1")},
					{netip.MustParseAddr("169.254.169.254")},
					{netip.MustParseAddr("127.0.0.2")},
				},
			}),
		})

		url := "http://rebind.example:" + port + "/hook"
		resp, err := client.Post(t.Context(), webhook.Request{URL: url, Body: []byte(`{"seq":1}`)})
		if err != nil || resp.StatusCode != http.StatusOK || hits.Load() != 1 {
			t.Fatalf("1st delivery: resp=%+v hits=%d err=%v", resp, hits.Load(), err)
		}
		client.CloseIdleConnections()

		for _, seq := range []string{"2", "3"} {
			if _, err := client.Post(t.Context(), webhook.Request{URL: url, Body: []byte(`{"seq":` + seq + `}`)}); !errors.Is(err, webhook.ErrBlockedIP) {
				t.Fatalf("rebound delivery seq=%s err = %v, want ErrBlockedIP", seq, err)
			}
		}
	})
}

func TestTLSSNIPreservedWithDialTimeIPPinning(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hooks.example.test"},
		DNSNames:     []string{"hooks.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	var seenSNI atomic.Value
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			seenSNI.Store(r.TLS.ServerName)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	ts.StartTLS()
	defer ts.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	client := newTestClient(t, webhook.ClientConfig{
		AllowHTTP:    false,
		AllowedCIDRs: webhook.DevLoopbackCIDRs(),
		Resolver:     newSequenceResolver(map[string][][]netip.Addr{"hooks.example.test": {{netip.MustParseAddr("127.0.0.1")}}}),
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		Timeout:      3 * time.Second,
	})

	resp, err := client.Post(t.Context(), webhook.Request{
		URL:         "https://hooks.example.test:" + port + "/events",
		ContentType: "application/json",
		Body:        []byte(`{"ok":true}`),
	})
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("HTTPS Post with IP pinning: resp=%+v err=%v", resp, err)
	}
	if gotSNI, _ := seenSNI.Load().(string); gotSNI != "hooks.example.test" {
		t.Fatalf("TLS ServerName SNI = %q, want hooks.example.test", gotSNI)
	}
}

func TestOversizedResponseDrainCapsMemory(t *testing.T) {
	t.Parallel()
	largeBody := bytes.Repeat([]byte("A"), 1<<20)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(largeBody)
	}))
	defer ts.Close()

	resp, err := newLoopbackClient(t).Post(t.Context(), webhook.Request{URL: ts.URL, Body: []byte(`{"ok":true}`)})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("oversized response: resp=%+v err=%v", resp, err)
	}
	if len(resp.BodySnippet) > 512 {
		t.Fatalf("BodySnippet too large: %d bytes", len(resp.BodySnippet))
	}
}

func TestDeliveryTimeoutRedactsDestinationURL(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(release)
		ts.Close()
	}()

	client := newLoopbackClient(t, func(c *webhook.ClientConfig) { c.Timeout = 150 * time.Millisecond })
	_, err := client.Post(t.Context(), webhook.Request{
		URL:  ts.URL + "/slow?token=supersecret",
		Body: []byte(`{}`),
	})
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(strings.ToLower(err.Error()), "timeout") {
		t.Fatalf("expected deadline/timeout error, got: %v", err)
	}
	assertErrorNoLeak(t, err, "", "supersecret", "/slow", "http://", strings.TrimPrefix(ts.URL, "http://"))
}

func assertErrorNoLeak(t *testing.T, err error, wantSubstr string, forbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", wantSubstr)
	}
	msg := err.Error()
	if wantSubstr != "" && !strings.Contains(strings.ToLower(msg), strings.ToLower(wantSubstr)) {
		t.Fatalf("error %q does not contain %q", msg, wantSubstr)
	}
	for _, bad := range forbidden {
		if bad != "" && strings.Contains(msg, bad) {
			t.Fatalf("error %q disclosed forbidden destination fragment %q", msg, bad)
		}
	}
}

func TestTransportErrorsNeverDiscloseDestinationURL(t *testing.T) {
	t.Parallel()

	t.Run("malformed URL escape", func(t *testing.T) {
		client := newTestClient(t, webhook.ClientConfig{})
		_, err := client.Post(t.Context(), webhook.Request{
			URL:  "https://secret-invalid.corp/bad/%zz?tok=parse-secret",
			Body: []byte(`{}`),
		})
		if !errors.Is(err, webhook.ErrInvalidURL) {
			t.Fatalf("expected ErrInvalidURL, got %v", err)
		}
		assertErrorNoLeak(t, err, "invalid destination url", "secret-invalid.corp", "/bad", "%zz", "parse-secret", "https://")
	})

	t.Run("DNS lookup failure", func(t *testing.T) {
		client := newTestClient(t, webhook.ClientConfig{Resolver: newSequenceResolver(map[string][][]netip.Addr{})})
		_, err := client.Post(t.Context(), webhook.Request{
			URL:  "https://private-siem.internal.corp/ingest/v1?api_key=dns-secret",
			Body: []byte(`{}`),
		})
		assertErrorNoLeak(t, err, "dns", "private-siem.internal.corp", "/ingest/v1", "dns-secret", "https://")
	})

	t.Run("dial-time SSRF block", func(t *testing.T) {
		client := newTestClient(t, webhook.ClientConfig{
			AllowHTTP: true,
			Resolver:  newSequenceResolver(map[string][][]netip.Addr{"rebind-secret.corp": {{netip.MustParseAddr("169.254.169.254")}}}),
		})
		_, err := client.Post(t.Context(), webhook.Request{
			URL:  "http://rebind-secret.corp/internal-hook?token=ssrf-secret",
			Body: []byte(`{}`),
		})
		if !errors.Is(err, webhook.ErrBlockedIP) {
			t.Fatalf("expected ErrBlockedIP, got %v", err)
		}
		assertErrorNoLeak(t, err, "blocked", "rebind-secret.corp", "169.254.169.254", "/internal-hook", "ssrf-secret", "http://")
	})

	t.Run("connection refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		closedAddr := ln.Addr().String()
		_, port, _ := net.SplitHostPort(closedAddr)
		_ = ln.Close()

		_, err = newLoopbackClient(t).Post(t.Context(), webhook.Request{
			URL:  "http://" + closedAddr + "/private-receiver?key=connrefused-secret",
			Body: []byte(`{}`),
		})
		assertErrorNoLeak(t, err, "connection refused", "127.0.0.1", port, "/private-receiver", "connrefused-secret", "http://")
	})

	t.Run("TLS untrusted certificate", func(t *testing.T) {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()

		_, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
		if err != nil {
			t.Fatalf("split host port: %v", err)
		}
		client := newTestClient(t, webhook.ClientConfig{
			AllowedCIDRs: webhook.DevLoopbackCIDRs(),
			Resolver:     newSequenceResolver(map[string][][]netip.Addr{"tls-secret.internal": {{netip.MustParseAddr("127.0.0.1")}}}),
		})
		_, err = client.Post(t.Context(), webhook.Request{
			URL:  "https://tls-secret.internal:" + port + "/tls-path?tok=tls-secret",
			Body: []byte(`{}`),
		})
		assertErrorNoLeak(t, err, "tls", "tls-secret.internal", "127.0.0.1", port, "/tls-path", "tls-secret", "https://")
	})
}

func TestStandardWebhooksSigningAndVerification(t *testing.T) {
	t.Parallel()

	ts := time.Unix(1765200000, 0).UTC()
	body := []byte(`{"schema_version":1,"action":"PutObject"}`)
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	whsecKey := []byte("whsec_" + base64.StdEncoding.EncodeToString(rawKey))

	// whsec_ and raw key produce identical signatures and cross-verify.
	hRaw, hWhsec := make(http.Header), make(http.Header)
	if err := webhook.SignHeaders(hRaw, "msg_abc123", ts, rawKey, body); err != nil {
		t.Fatalf("SignHeaders(raw): %v", err)
	}
	if err := webhook.SignHeaders(hWhsec, "msg_abc123", ts, whsecKey, body); err != nil {
		t.Fatalf("SignHeaders(whsec): %v", err)
	}
	if hRaw.Get(webhook.HeaderWebhookSignature) != hWhsec.Get(webhook.HeaderWebhookSignature) {
		t.Fatalf("raw vs whsec signatures differ")
	}
	if err := webhook.VerifySignature(hWhsec, rawKey, body, ts.Add(30*time.Second), 5*time.Minute); err != nil {
		t.Fatalf("VerifySignature(raw): %v", err)
	}

	// Expired timestamp fails with ErrTimestampOutOfRange.
	if err := webhook.VerifySignature(hWhsec, whsecKey, body, ts.Add(10*time.Minute), 5*time.Minute); !errors.Is(err, webhook.ErrTimestampOutOfRange) {
		t.Fatalf("expired timestamp err = %v, want ErrTimestampOutOfRange", err)
	}

	// Space-delimited multi-signature rotation header verifies when any v1 signature matches.
	hWhsec.Set(webhook.HeaderWebhookSignature, "v1,bm90LXZhbGlk "+hWhsec.Get(webhook.HeaderWebhookSignature))
	if err := webhook.VerifySignature(hWhsec, whsecKey, body, ts, 5*time.Minute); err != nil {
		t.Fatalf("VerifySignature multi-sig: %v", err)
	}

	// Malformed whsec_ decode fails closed.
	for _, bad := range []string{"whsec_!!!not-base64!!!", "whsec_"} {
		if _, err := webhook.DecodeSecret([]byte(bad)); !errors.Is(err, webhook.ErrInvalidSecret) {
			t.Fatalf("DecodeSecret(%q) err = %v, want ErrInvalidSecret", bad, err)
		}
	}

	// SetBearerAuth formats Authorization header.
	hAuth := make(http.Header)
	webhook.SetBearerAuth(hAuth, "tok_abc123")
	if got := hAuth.Get("Authorization"); got != "Bearer tok_abc123" {
		t.Fatalf("Authorization = %q, want Bearer tok_abc123", got)
	}
}

func TestCloudEventsHeadersAndEscaping(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 8, 15, 4, 5, 0, time.FixedZone("EST", -5*3600))
	h := make(http.Header)
	webhook.SetCloudEventsHeaders(h, webhook.CloudEventsMeta{
		ID:      "msg_1234",
		Source:  "/snowy/buckets/photos",
		Type:    "s3.ObjectCreated:Put",
		Time:    ts,
		Subject: "2026/café résumé/100% done\r\n?.jpg",
	})

	for k, want := range map[string]string{
		webhook.HeaderCESpecVersion: "1.0",
		webhook.HeaderCEID:          "msg_1234",
		webhook.HeaderCESource:      "/snowy/buckets/photos",
		webhook.HeaderCEType:        "s3.ObjectCreated:Put",
		webhook.HeaderCETime:        "2026-12-08T20:04:05Z",
		webhook.HeaderCESubject:     "2026/caf%C3%A9%20r%C3%A9sum%C3%A9/100%25%20done%0D%0A%3F.jpg",
	} {
		if got := h.Get(k); got != want {
			t.Fatalf("%s = %q, want %q", k, got, want)
		}
	}
	gotSubject := h.Get(webhook.HeaderCESubject)
	for i := range len(gotSubject) {
		if gotSubject[i] < 0x21 || gotSubject[i] > 0x7e {
			t.Fatalf("ce-subject contains unsafe byte 0x%02x at index %d", gotSubject[i], i)
		}
	}
}
