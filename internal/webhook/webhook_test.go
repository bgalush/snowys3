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
	return &sequenceResolver{
		records: records,
		calls:   make(map[string]int),
	}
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

func TestValidateURL(t *testing.T) {
	t.Parallel()

	prodOpts := webhook.PolicyOptions{}
	devOpts := webhook.PolicyOptions{
		AllowHTTP:    true,
		AllowedCIDRs: webhook.DevLoopbackCIDRs(),
	}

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
			if err != nil {
				t.Fatalf("ValidateURL(%q) unexpected error: %v", tc.raw, err)
			}
			if u.Host == "" {
				t.Fatalf("expected parsed host")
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
			_, err := webhook.ValidateURL(tc.raw, tc.opts)
			if err == nil {
				t.Fatalf("ValidateURL(%q) expected error, got nil", tc.raw)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateURL(%q) error = %v, want %v", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func TestCheckIPBlockedRangesAndAllowlist(t *testing.T) {
	t.Parallel()

	blockedIPs := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fe80::1%eth0",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.1",
		"100.64.0.1",
		"100.100.100.200",
		"fc00::1",
		"fd12:3456:789a::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"0.0.0.0",
		"0.1.2.3",
		"::",
		"224.0.0.1",
		"ff02::1",
		"255.255.255.255",
		"240.0.0.1",
		"192.0.2.1",
		"198.51.100.1",
		"203.0.113.1",
		"198.18.0.1",
		"2001:db8::1",
		"64:ff9b::10.0.0.1",
		"2002:7f00:0001::1",
		"fec0::1",
	}

	for _, raw := range blockedIPs {
		t.Run("blocked/"+raw, func(t *testing.T) {
			addr := netip.MustParseAddr(raw)
			if err := webhook.CheckIP(addr, nil); !errors.Is(err, webhook.ErrBlockedIP) {
				t.Fatalf("CheckIP(%s) = %v, want ErrBlockedIP", raw, err)
			}
		})
	}

	publicIPs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"172.32.0.1",
		"100.128.0.1",
		"2606:2800:220:1:248:1893:25c8:1946",
		"2001:4860:4860::8888",
	}
	for _, raw := range publicIPs {
		t.Run("public/"+raw, func(t *testing.T) {
			addr := netip.MustParseAddr(raw)
			if err := webhook.CheckIP(addr, nil); err != nil {
				t.Fatalf("CheckIP(%s) unexpected error: %v", raw, err)
			}
		})
	}

	// Explicit AllowedCIDRs opt-in overrides blocked ranges cleanly (including ::ffff: mapped IPs).
	allowed, err := webhook.ParseAllowedCIDRsCSV("10.0.0.0/8, 127.0.0.1/32, fc00::/7")
	if err != nil {
		t.Fatalf("ParseAllowedCIDRsCSV: %v", err)
	}
	for _, raw := range []string{"10.1.2.3", "::ffff:10.1.2.3", "127.0.0.1", "::ffff:127.0.0.1", "fd00::42"} {
		if err := webhook.CheckIP(netip.MustParseAddr(raw), allowed); err != nil {
			t.Fatalf("CheckIP(%s) with allowed CIDRs unexpected error: %v", raw, err)
		}
	}
	// Non-matching blocked ranges remain blocked.
	if err := webhook.CheckIP(netip.MustParseAddr("169.254.169.254"), allowed); !errors.Is(err, webhook.ErrBlockedIP) {
		t.Fatalf("expected 169.254.169.254 to remain blocked, got %v", err)
	}

	// Regression: IPv4-mapped IPv6 prefixes with mask < /96 must be rejected rather than
	// masking into ::/8 or ::/64 (which would silently allow IPv6 loopback ::1) or clamping to 0.0.0.0/0.
	t.Run("ipv4-mapped prefixes shorter than /96 are rejected and /104 keeps ::1 blocked", func(t *testing.T) {
		for _, bad := range []string{"::ffff:10.0.0.0/8", "::ffff:10.0.0.1/64", "::ffff:192.168.1.0/95"} {
			if _, err := webhook.ParseAllowedCIDRsCSV(bad); !errors.Is(err, webhook.ErrInvalidCIDR) {
				t.Fatalf("ParseAllowedCIDRsCSV(%q) err = %v, want ErrInvalidCIDR", bad, err)
			}
		}

		// Valid /104 IPv4-mapped prefix unmaps cleanly to 10.0.0.0/8 without allowing metadata or loopback.
		mapped104, err := webhook.ParseAllowedCIDRsCSV("::ffff:10.0.0.0/104")
		if err != nil {
			t.Fatalf("ParseAllowedCIDRsCSV(/104): %v", err)
		}
		if err := webhook.CheckIP(netip.MustParseAddr("10.1.2.3"), mapped104); err != nil {
			t.Fatalf("CheckIP(10.1.2.3) with ::ffff:10.0.0.0/104 unexpected error: %v", err)
		}
		if err := webhook.CheckIP(netip.MustParseAddr("::ffff:10.1.2.3"), mapped104); err != nil {
			t.Fatalf("CheckIP(::ffff:10.1.2.3) with ::ffff:10.0.0.0/104 unexpected error: %v", err)
		}
		for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254"} {
			if err := webhook.CheckIP(netip.MustParseAddr(ip), mapped104); !errors.Is(err, webhook.ErrBlockedIP) {
				t.Fatalf("CheckIP(%s) with ::ffff:10.0.0.0/104 = %v, want ErrBlockedIP", ip, err)
			}
		}
	})
}

func TestDialTimeSSRFBlockedCIDRsAndDNSRebinding(t *testing.T) {
	t.Parallel()

	// Every blocked IP resolved by DNS must fail closed at dial time.
	blockedDNS := []string{
		"127.0.0.1",
		"::1",
		"169.254.169.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"100.64.0.1",
		"fc00::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	}

	for _, ip := range blockedDNS {
		t.Run("dns_blocked/"+ip, func(t *testing.T) {
			res := newSequenceResolver(map[string][][]netip.Addr{
				"evil.example": {{netip.MustParseAddr(ip)}},
			})
			client := webhook.NewClient(webhook.ClientConfig{
				AllowHTTP: true,
				Resolver:  res,
				Timeout:   2 * time.Second,
			})
			defer client.CloseIdleConnections()

			_, err := client.Post(t.Context(), webhook.Request{
				URL:  "http://evil.example/hook",
				Body: []byte(`{"test":1}`),
			})
			if !errors.Is(err, webhook.ErrBlockedIP) {
				t.Fatalf("Post to DNS %s: err = %v, want ErrBlockedIP", ip, err)
			}
		})
	}

	t.Run("dual record mixing public and loopback fails closed", func(t *testing.T) {
		res := newSequenceResolver(map[string][][]netip.Addr{
			"dual.example": {{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}},
		})
		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP: true,
			Resolver:  res,
			Timeout:   2 * time.Second,
		})
		defer client.CloseIdleConnections()

		_, err := client.Post(t.Context(), webhook.Request{
			URL:  "http://dual.example/hook",
			Body: []byte(`{}`),
		})
		if !errors.Is(err, webhook.ErrBlockedIP) {
			t.Fatalf("dual-record DNS expected ErrBlockedIP, got %v", err)
		}
	})

	t.Run("DNS rebinding sequence blocks second lookup returning loopback", func(t *testing.T) {
		// Start a real local receiver on 127.0.0.1. First lookup resolves to an allowed
		// LAN/test IP or we verify rebinding where lookup 1 returns a public IP (cannot connect
		// or allowed) and lookup 2 returns 127.0.0.1 (blocked!). Even better: allow 10.99.0.1
		// is NOT reachable, so let's verify using a custom server on 127.0.0.1 and a resolver
		// whose 1st call returns 127.0.0.1 (allowed? No, rebind means 1st call = public/allowed,
		// 2nd call = 169.254.169.254 or 127.0.0.1!).
		// Using AllowedCIDRs = [127.0.0.1/32], 1st call returns 127.0.0.1 (hits our httptest server!),
		// and 2nd call rebinds to 169.254.169.254 (metadata) or 127.0.0.2 (loopback outside /32) -> blocked!
		var hits atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()

		_, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
		if err != nil {
			t.Fatalf("split host port: %v", err)
		}

		res := newSequenceResolver(map[string][][]netip.Addr{
			"rebind.example": {
				{netip.MustParseAddr("127.0.0.1")},       // 1st lookup: explicitly allowed
				{netip.MustParseAddr("169.254.169.254")}, // 2nd lookup: rebinds to cloud metadata!
				{netip.MustParseAddr("127.0.0.2")},       // 3rd lookup: rebinds to unallowed loopback!
			},
		})
		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP:    true,
			AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Resolver:     res,
			Timeout:      2 * time.Second,
		})
		defer client.CloseIdleConnections()

		// 1st delivery succeeds against 127.0.0.1.
		resp, err := client.Post(t.Context(), webhook.Request{
			URL:  "http://rebind.example:" + port + "/hook",
			Body: []byte(`{"seq":1}`),
		})
		if err != nil {
			t.Fatalf("1st delivery failed: %v", err)
		}
		if resp.StatusCode != http.StatusOK || hits.Load() != 1 {
			t.Fatalf("unexpected 1st delivery result: status=%d hits=%d", resp.StatusCode, hits.Load())
		}
		client.CloseIdleConnections()

		// 2nd delivery resolves to 169.254.169.254 -> blocked!
		_, err = client.Post(t.Context(), webhook.Request{
			URL:  "http://rebind.example:" + port + "/hook",
			Body: []byte(`{"seq":2}`),
		})
		if !errors.Is(err, webhook.ErrBlockedIP) {
			t.Fatalf("2nd delivery (rebound to metadata) expected ErrBlockedIP, got %v", err)
		}

		// 3rd delivery resolves to 127.0.0.2 -> blocked!
		_, err = client.Post(t.Context(), webhook.Request{
			URL:  "http://rebind.example:" + port + "/hook",
			Body: []byte(`{"seq":3}`),
		})
		if !errors.Is(err, webhook.ErrBlockedIP) {
			t.Fatalf("3rd delivery (rebound to 127.0.0.2) expected ErrBlockedIP, got %v", err)
		}
	})
}

func TestTLSSNIPreservedWithDialTimeIPPinning(t *testing.T) {
	t.Parallel()

	// Generate a self-signed certificate valid specifically for "hooks.example.test" (NOT 127.0.0.1!).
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
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	ts.StartTLS()
	defer ts.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	res := newSequenceResolver(map[string][][]netip.Addr{
		"hooks.example.test": {{netip.MustParseAddr("127.0.0.1")}},
	})
	client := webhook.NewClient(webhook.ClientConfig{
		AllowHTTP:    false, // prod HTTPS-only!
		AllowedCIDRs: webhook.DevLoopbackCIDRs(),
		Resolver:     res,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		Timeout:      3 * time.Second,
	})
	defer client.CloseIdleConnections()

	resp, err := client.Post(t.Context(), webhook.Request{
		URL:         "https://hooks.example.test:" + port + "/events",
		ContentType: "application/json",
		Body:        []byte(`{"ok":true}`),
	})
	if err != nil {
		t.Fatalf("HTTPS Post with dial-time IP pinning failed: %v", err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}
	if gotSNI, _ := seenSNI.Load().(string); gotSNI != "hooks.example.test" {
		t.Fatalf("TLS ServerName SNI = %q, want %q", gotSNI, "hooks.example.test")
	}
}

func TestRedirectBlockingOversizedResponseDrainAndTimeout(t *testing.T) {
	t.Parallel()

	t.Run("302 redirect to metadata is blocked and treated as delivery error", func(t *testing.T) {
		var metaHits atomic.Int32
		metaTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			metaHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer metaTarget.Close()

		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, metaTarget.URL+"/latest/meta-data", http.StatusFound)
		}))
		defer redirector.Close()

		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP:    true,
			AllowedCIDRs: webhook.DevLoopbackCIDRs(),
			Timeout:      2 * time.Second,
		})
		defer client.CloseIdleConnections()

		resp, err := client.Post(t.Context(), webhook.Request{
			URL:  redirector.URL + "/hook",
			Body: []byte(`{"event":1}`),
		})
		var delErr *webhook.DeliveryError
		if !errors.As(err, &delErr) {
			t.Fatalf("expected *DeliveryError on 302 redirect, got %v", err)
		}
		if delErr.StatusCode != http.StatusFound || resp.StatusCode != http.StatusFound {
			t.Fatalf("status = %d / %d, want 302", delErr.StatusCode, resp.StatusCode)
		}
		if metaHits.Load() != 0 {
			t.Fatalf("redirect target was contacted %d times, want 0", metaHits.Load())
		}
	})

	t.Run("64 KiB oversized response drain bounds memory without failing 200 OK", func(t *testing.T) {
		largeBody := bytes.Repeat([]byte("A"), 1<<20) // 1 MiB
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(largeBody)
		}))
		defer ts.Close()

		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP:    true,
			AllowedCIDRs: webhook.DevLoopbackCIDRs(),
			Timeout:      3 * time.Second,
		})
		defer client.CloseIdleConnections()

		resp, err := client.Post(t.Context(), webhook.Request{
			URL:  ts.URL,
			Body: []byte(`{"ok":true}`),
		})
		if err != nil {
			t.Fatalf("oversized response unexpected error: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if len(resp.BodySnippet) > 512 {
			t.Fatalf("BodySnippet too large: %d bytes", len(resp.BodySnippet))
		}
	})

	t.Run("per-delivery timeout cancels slow receiver cleanly", func(t *testing.T) {
		release := make(chan struct{})

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(release)
			ts.Close()
		}()

		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP:    true,
			AllowedCIDRs: webhook.DevLoopbackCIDRs(),
			Timeout:      150 * time.Millisecond,
		})
		defer client.CloseIdleConnections()

		_, err := client.Post(t.Context(), webhook.Request{
			URL:  ts.URL + "/slow?token=supersecret",
			Body: []byte(`{}`),
		})
		if err == nil {
			t.Fatalf("expected timeout error, got nil")
		}
		if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(strings.ToLower(err.Error()), "timeout") {
			t.Fatalf("expected deadline/timeout error, got: %v", err)
		}
		// Ensure destination URL, host, path, and query params never leak into error text.
		errMsg := err.Error()
		for _, forbidden := range []string{"supersecret", "/slow", "http://", strings.TrimPrefix(ts.URL, "http://")} {
			if strings.Contains(errMsg, forbidden) {
				t.Fatalf("timeout error leaked %q: %v", forbidden, err)
			}
		}
	})
}

func TestTransportErrorsNeverDiscloseDestinationURL(t *testing.T) {
	t.Parallel()

	assertNoLeak := func(t *testing.T, err error, wantSubstr string, forbidden ...string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected error containing %q, got nil", wantSubstr)
		}
		msg := err.Error()
		if !strings.Contains(strings.ToLower(msg), strings.ToLower(wantSubstr)) {
			t.Fatalf("error %q does not contain %q", msg, wantSubstr)
		}
		for _, bad := range forbidden {
			if bad != "" && strings.Contains(msg, bad) {
				t.Fatalf("error %q disclosed forbidden destination fragment %q", msg, bad)
			}
		}
	}

	t.Run("malformed URL escape preserves ErrInvalidURL without leaking URL", func(t *testing.T) {
		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP: false,
			Timeout:   2 * time.Second,
		})
		defer client.CloseIdleConnections()

		_, err := client.Post(t.Context(), webhook.Request{
			URL:  "https://secret-invalid.corp/bad/%zz?tok=parse-secret",
			Body: []byte(`{}`),
		})
		if !errors.Is(err, webhook.ErrInvalidURL) {
			t.Fatalf("expected ErrInvalidURL, got %v", err)
		}
		assertNoLeak(t, err, "invalid destination url", "secret-invalid.corp", "/bad", "%zz", "parse-secret", "https://")
	})

	t.Run("DNS lookup failure hides target host and path", func(t *testing.T) {
		res := newSequenceResolver(map[string][][]netip.Addr{})
		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP: false,
			Resolver:  res,
			Timeout:   2 * time.Second,
		})
		defer client.CloseIdleConnections()

		_, err := client.Post(t.Context(), webhook.Request{
			URL:  "https://private-siem.internal.corp/ingest/v1?api_key=dns-secret",
			Body: []byte(`{}`),
		})
		assertNoLeak(t, err, "dns", "private-siem.internal.corp", "/ingest/v1", "dns-secret", "https://")
	})

	t.Run("dial-time SSRF block hides target host, resolved IP, and path", func(t *testing.T) {
		res := newSequenceResolver(map[string][][]netip.Addr{
			"rebind-secret.corp": {{netip.MustParseAddr("169.254.169.254")}},
		})
		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP: true,
			Resolver:  res,
			Timeout:   2 * time.Second,
		})
		defer client.CloseIdleConnections()

		_, err := client.Post(t.Context(), webhook.Request{
			URL:  "http://rebind-secret.corp/internal-hook?token=ssrf-secret",
			Body: []byte(`{}`),
		})
		if !errors.Is(err, webhook.ErrBlockedIP) {
			t.Fatalf("expected ErrBlockedIP, got %v", err)
		}
		assertNoLeak(t, err, "blocked", "rebind-secret.corp", "169.254.169.254", "/internal-hook", "ssrf-secret", "http://")
	})

	t.Run("connection refused hides target IP, port, and path", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		closedAddr := ln.Addr().String()
		_, port, _ := net.SplitHostPort(closedAddr)
		_ = ln.Close()

		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP:    true,
			AllowedCIDRs: webhook.DevLoopbackCIDRs(),
			Timeout:      2 * time.Second,
		})
		defer client.CloseIdleConnections()

		_, err = client.Post(t.Context(), webhook.Request{
			URL:  "http://" + closedAddr + "/private-receiver?key=connrefused-secret",
			Body: []byte(`{}`),
		})
		assertNoLeak(t, err, "connection refused", "127.0.0.1", port, "/private-receiver", "connrefused-secret", "http://")
	})

	t.Run("TLS untrusted certificate hides target host and path", func(t *testing.T) {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()

		_, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
		if err != nil {
			t.Fatalf("split host port: %v", err)
		}
		res := newSequenceResolver(map[string][][]netip.Addr{
			"tls-secret.internal": {{netip.MustParseAddr("127.0.0.1")}},
		})
		client := webhook.NewClient(webhook.ClientConfig{
			AllowHTTP:    false,
			AllowedCIDRs: webhook.DevLoopbackCIDRs(),
			Resolver:     res,
			Timeout:      2 * time.Second,
		})
		defer client.CloseIdleConnections()

		_, err = client.Post(t.Context(), webhook.Request{
			URL:  "https://tls-secret.internal:" + port + "/tls-path?tok=tls-secret",
			Body: []byte(`{}`),
		})
		assertNoLeak(t, err, "tls", "tls-secret.internal", "127.0.0.1", port, "/tls-path", "tls-secret", "https://")
	})
}

func TestStandardWebhooksSigningAndVerification(t *testing.T) {
	t.Parallel()

	ts := time.Unix(1765200000, 0).UTC()
	body := []byte(`{"schema_version":1,"action":"PutObject"}`)
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	whsecKey := []byte("whsec_" + base64.StdEncoding.EncodeToString(rawKey))

	t.Run("whsec_ prefix and raw key produce identical signatures", func(t *testing.T) {
		hRaw := make(http.Header)
		if err := webhook.SignHeaders(hRaw, "msg_abc123", ts, rawKey, body); err != nil {
			t.Fatalf("SignHeaders(raw): %v", err)
		}
		hWhsec := make(http.Header)
		if err := webhook.SignHeaders(hWhsec, "msg_abc123", ts, whsecKey, body); err != nil {
			t.Fatalf("SignHeaders(whsec): %v", err)
		}
		if hRaw.Get(webhook.HeaderWebhookSignature) != hWhsec.Get(webhook.HeaderWebhookSignature) {
			t.Fatalf("signatures differ: raw=%q whsec=%q",
				hRaw.Get(webhook.HeaderWebhookSignature), hWhsec.Get(webhook.HeaderWebhookSignature))
		}
		if hWhsec.Get(webhook.HeaderWebhookID) != "msg_abc123" {
			t.Fatalf("webhook-id = %q", hWhsec.Get(webhook.HeaderWebhookID))
		}
		if hWhsec.Get(webhook.HeaderWebhookTimestamp) != "1765200000" {
			t.Fatalf("webhook-timestamp = %q", hWhsec.Get(webhook.HeaderWebhookTimestamp))
		}
		if !strings.HasPrefix(hWhsec.Get(webhook.HeaderWebhookSignature), "v1,") {
			t.Fatalf("expected v1, prefix, got %q", hWhsec.Get(webhook.HeaderWebhookSignature))
		}

		if err := webhook.VerifySignature(hWhsec, whsecKey, body, ts.Add(30*time.Second), 5*time.Minute); err != nil {
			t.Fatalf("VerifySignature(whsec): %v", err)
		}
		if err := webhook.VerifySignature(hWhsec, rawKey, body, ts.Add(30*time.Second), 5*time.Minute); err != nil {
			t.Fatalf("VerifySignature(raw): %v", err)
		}
	})

	t.Run("rejects tampered body, wrong secret, and expired timestamp", func(t *testing.T) {
		h := make(http.Header)
		if err := webhook.SignHeaders(h, "msg_1", ts, whsecKey, body); err != nil {
			t.Fatalf("SignHeaders: %v", err)
		}

		if err := webhook.VerifySignature(h, whsecKey, []byte(`{"tampered":true}`), ts, 5*time.Minute); !errors.Is(err, webhook.ErrInvalidSignature) {
			t.Fatalf("tampered body: err = %v, want ErrInvalidSignature", err)
		}
		if err := webhook.VerifySignature(h, []byte("wrong-secret"), body, ts, 5*time.Minute); !errors.Is(err, webhook.ErrInvalidSignature) {
			t.Fatalf("wrong secret: err = %v, want ErrInvalidSignature", err)
		}
		if err := webhook.VerifySignature(h, whsecKey, body, ts.Add(10*time.Minute), 5*time.Minute); !errors.Is(err, webhook.ErrTimestampOutOfRange) {
			t.Fatalf("expired timestamp: err = %v, want ErrTimestampOutOfRange", err)
		}
	})

	t.Run("supports space-delimited multi-signature rotation header", func(t *testing.T) {
		h := make(http.Header)
		if err := webhook.SignHeaders(h, "msg_rot", ts, whsecKey, body); err != nil {
			t.Fatalf("SignHeaders: %v", err)
		}
		validSig := h.Get(webhook.HeaderWebhookSignature)
		h.Set(webhook.HeaderWebhookSignature, "v1,bm90LXZhbGlk "+validSig)
		if err := webhook.VerifySignature(h, whsecKey, body, ts, 5*time.Minute); err != nil {
			t.Fatalf("VerifySignature multi-sig failed: %v", err)
		}
	})

	t.Run("malformed whsec_ secret fails decode", func(t *testing.T) {
		if _, err := webhook.DecodeSecret([]byte("whsec_!!!not-base64!!!")); !errors.Is(err, webhook.ErrInvalidSecret) {
			t.Fatalf("expected ErrInvalidSecret, got %v", err)
		}
		if _, err := webhook.DecodeSecret([]byte("whsec_")); !errors.Is(err, webhook.ErrInvalidSecret) {
			t.Fatalf("expected ErrInvalidSecret for empty whsec_, got %v", err)
		}
	})

	t.Run("SetBearerAuth sets Authorization header", func(t *testing.T) {
		h := make(http.Header)
		webhook.SetBearerAuth(h, "tok_abc123")
		if got := h.Get("Authorization"); got != "Bearer tok_abc123" {
			t.Fatalf("Authorization = %q, want %q", got, "Bearer tok_abc123")
		}
	})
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

	if got := h.Get(webhook.HeaderCESpecVersion); got != "1.0" {
		t.Fatalf("ce-specversion = %q, want 1.0", got)
	}
	if got := h.Get(webhook.HeaderCEID); got != "msg_1234" {
		t.Fatalf("ce-id = %q, want msg_1234", got)
	}
	if got := h.Get(webhook.HeaderCESource); got != "/snowy/buckets/photos" {
		t.Fatalf("ce-source = %q", got)
	}
	if got := h.Get(webhook.HeaderCEType); got != "s3.ObjectCreated:Put" {
		t.Fatalf("ce-type = %q", got)
	}
	if got := h.Get(webhook.HeaderCETime); got != "2026-12-08T20:04:05Z" {
		t.Fatalf("ce-time = %q, want UTC RFC3339", got)
	}

	gotSubject := h.Get(webhook.HeaderCESubject)
	wantSubject := "2026/caf%C3%A9%20r%C3%A9sum%C3%A9/100%25%20done%0D%0A%3F.jpg"
	if gotSubject != wantSubject {
		t.Fatalf("ce-subject = %q, want %q", gotSubject, wantSubject)
	}
	// Verify every byte in ce-subject is printable ASCII with zero control chars.
	for i := 0; i < len(gotSubject); i++ {
		if gotSubject[i] < 0x21 || gotSubject[i] > 0x7e {
			t.Fatalf("ce-subject contains unsafe byte 0x%02x at index %d", gotSubject[i], i)
		}
	}
}
