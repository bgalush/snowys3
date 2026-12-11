package server_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/server"
)

func FuzzProxyResolver(f *testing.F) {
	f.Add("127.0.0.1:41234", "s3.local:9000", "203.0.113.10, 127.0.0.1", "", "cdn.example.com", "", "https", "", "", uint8(0))
	f.Add("127.0.0.1:41234", "s3.local:9000", "198.51.100.7", "127.0.0.1", "evil.example.com", "good.example.com", "http", "https", "", uint8(0))
	f.Add("198.51.100.50:5555", "s3.local:9000", "10.0.0.1", "", "spoof.example.com", "", "https", "", "", uint8(0))
	f.Add("10.1.2.3:8080", "[::1]:9000", "2001:db8::5, 10.1.2.3", "", "[2001:db8::1]:8443", "", "https, https", "", "", uint8(1))
	f.Add("192.0.2.9:443", "internal:9000", "203.0.113.99, 192.0.2.9", "", "bad host\r\n", "", "javascript", "", "https://public.example.com/", uint8(2))
	f.Add("not-an-ip", "bad/host", "garbage, 203.0.113.1", "", "a.com, b.com", "", "http, https", "", "ftp://invalid", uint8(3))

	f.Fuzz(func(t *testing.T, remoteAddr, host, xff1, xff2, xfh1, xfh2, xfp1, xfp2, publicURL string, trustMode uint8) {
		resolver, effectivePubURL := mustNewFuzzProxyResolver(t, trustMode, publicURL)
		req := buildProxyFuzzRequest(remoteAddr, host, xff1, xff2, xfh1, xfh2, xfp1, xfp2, trustMode&4 != 0)
		stripped := buildProxyFuzzRequest(remoteAddr, host, "", "", "", "", "", "", trustMode&4 != 0)
		assertTrustedProxyResult(t, resolver, remoteAddr, req, stripped, effectivePubURL)
	})
}

func mustNewFuzzProxyResolver(t *testing.T, trustMode uint8, publicURL string) (*server.ProxyResolver, string) {
	t.Helper()
	trusted := trustedProxiesForMode(trustMode)
	resolver, err := server.NewProxyResolver(trusted, publicURL)
	if err == nil {
		return resolver, publicURL
	}
	// Invalid publicURL is rejected cleanly; retry with empty publicURL so headers are still fuzzed.
	resolver, err = server.NewProxyResolver(trusted, "")
	if err != nil {
		t.Fatalf("NewProxyResolver(%v, empty): %v", trusted, err)
	}
	return resolver, ""
}

func assertTrustedProxyResult(t *testing.T, resolver *server.ProxyResolver, remoteAddr string, req, stripped *http.Request, publicURL string) {
	t.Helper()
	origXFH := slices.Clone(req.Header.Values("X-Forwarded-Host"))
	origXFP := slices.Clone(req.Header.Values("X-Forwarded-Proto"))

	baseURL := resolver.EffectiveBaseURL(req)
	if (!strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://")) || hasForbiddenURLChar(baseURL) {
		t.Fatalf("EffectiveBaseURL returned invalid URL: %q", baseURL)
	}

	trustedPeer := resolver.TrustsPeer(remoteAddr)
	if publicURL == "" && !trustedPeer {
		if gotStripped := resolver.EffectiveBaseURL(stripped); baseURL != gotStripped {
			t.Fatalf("untrusted peer affected EffectiveBaseURL: withHeaders=%q withoutHeaders=%q", baseURL, gotStripped)
		}
	}

	clientIP := resolver.ClientIP(req)
	if !trustedPeer {
		if strippedIP := resolver.ClientIP(stripped); clientIP != strippedIP {
			t.Fatalf("untrusted peer spoofed ClientIP: withXFF=%q withoutXFF=%q", clientIP, strippedIP)
		}
	}
	if _, parseErr := netip.ParseAddr(remoteAddr); parseErr == nil && clientIP == "" {
		t.Fatalf("ClientIP returned empty for valid remoteAddr %q", remoteAddr)
	}

	sanitized := resolver.SanitizeForwardedRequest(req)
	if sanitized == nil {
		t.Fatal("SanitizeForwardedRequest returned nil")
	}
	if !slices.Equal(req.Header.Values("X-Forwarded-Host"), origXFH) ||
		!slices.Equal(req.Header.Values("X-Forwarded-Proto"), origXFP) {
		t.Fatal("SanitizeForwardedRequest mutated original request headers in place")
	}
	if sanitizedBaseURL := resolver.EffectiveBaseURL(sanitized); sanitizedBaseURL != baseURL {
		t.Fatalf("EffectiveBaseURL diverged after SanitizeForwardedRequest: before=%q after=%q", baseURL, sanitizedBaseURL)
	}
}

func trustedProxiesForMode(mode uint8) []string {
	switch mode % 4 {
	case 0:
		return []string{"127.0.0.1/8", "::1/128"}
	case 1:
		return []string{"10.0.0.0/8", "192.168.1.10"}
	case 2:
		return []string{"*"}
	default:
		return nil
	}
}

func buildProxyFuzzRequest(remoteAddr, host, xff1, xff2, xfh1, xfh2, xfp1, xfp2 string, useTLS bool) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://placeholder.test/snowy/api/v1/status", nil)
	req.RemoteAddr = remoteAddr
	req.Host = host
	if useTLS {
		req.TLS = &tls.ConnectionState{}
	}
	addHeader := func(key string, vals ...string) {
		for _, v := range vals {
			if v != "" {
				req.Header.Add(key, v)
			}
		}
	}
	addHeader("X-Forwarded-For", xff1, xff2)
	addHeader("X-Forwarded-Host", xfh1, xfh2)
	addHeader("X-Forwarded-Proto", xfp1, xfp2)
	return req
}

func hasForbiddenURLChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}
