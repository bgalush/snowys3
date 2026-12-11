package webhook

import (
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"testing"
	"time"
)

func assertStrictURLInvariants(t *testing.T, rawURL string, u *url.URL) {
	t.Helper()
	if u.Scheme != "https" {
		t.Fatalf("strict ValidateURL(%q) accepted non-https scheme %q", rawURL, u.Scheme)
	}
	if u.User != nil {
		t.Fatalf("strict ValidateURL(%q) accepted embedded userinfo", rawURL)
	}
	host := u.Hostname()
	if host == "" {
		t.Fatalf("strict ValidateURL(%q) accepted empty host", rawURL)
	}
	if addr, ipErr := netip.ParseAddr(host); ipErr == nil {
		if addr.Zone() != "" || isBlockedIP(addr.Unmap()) {
			t.Fatalf("strict ValidateURL(%q) bypassed SSRF block for literal IP %s", rawURL, addr)
		}
	}
}

func FuzzValidateURLAndCheckIP(f *testing.F) {
	seeds := []struct {
		rawURL    string
		rawCIDRs  string
		allowHTTP bool
	}{
		{"https://hooks.example.com/events", "", false},
		{"http://hooks.example.com/events", "", false},
		{"http://127.0.0.1:8080/hook", "127.0.0.0/8", true},
		{"https://127.0.0.1/hook", "", false},
		{"https://169.254.169.254/latest/meta-data", "", false},
		{"https://[::1]/hook", "", false},
		{"https://[::ffff:127.0.0.1]/hook", "", false},
		{"https://[::ffff:169.254.169.254]/hook", "", false},
		{"https://[fe80::1%25eth0]/hook", "", false},
		{"https://10.0.0.1/hook", "", false},
		{"https://100.64.0.1/hook", "", false},
		{"https://0.0.0.0/hook", "", false},
		{"https://[2002:7f00:0001::1]/hook", "", false},
		{"https://user:pass@hooks.example.com/hook", "", false},
		{"ftp://hooks.example.com/hook", "", false},
		{"https://hooks.example.com/\r\nX-Injected: 1", "", false},
		{"https://1.1.1.1:443/hook", "", false},
	}
	for _, s := range seeds {
		f.Add(s.rawURL, s.rawCIDRs, s.allowHTTP)
	}

	f.Fuzz(func(t *testing.T, rawURL, rawCIDRs string, allowHTTP bool) {
		cidrs, _ := ParseAllowedCIDRsCSV(rawCIDRs)
		_, _ = ValidateURL(rawURL, PolicyOptions{AllowHTTP: allowHTTP, AllowedCIDRs: cidrs})

		// Under default strict policy (HTTPS-only, zero allowed CIDRs), literal blocked IPs
		// and non-HTTPS schemes MUST NEVER pass ValidateURL.
		if u, err := ValidateURL(rawURL, PolicyOptions{}); err == nil {
			assertStrictURLInvariants(t, rawURL, u)
		}

		// Direct IP check invariant: without allowedCIDRs, any blocked or zoned IP MUST fail.
		if addr, ipErr := netip.ParseAddr(rawURL); ipErr == nil {
			if (addr.Zone() != "" || isBlockedIP(addr.Unmap())) && CheckIP(addr, nil) == nil {
				t.Fatalf("CheckIP(%s, nil) unexpectedly allowed blocked/zoned IP", addr)
			}
		}
	})
}

func FuzzVerifySignature(f *testing.F) {
	f.Add("msg_1234567890", "1700000000", "v1,AAAA", []byte("whsec_c2VjcmV0LWtleS0xMjM0NTY="), []byte(`{"event":"s3:ObjectCreated:Put"}`))
	f.Add("msg_raw", "1700000000", "v1,bad v1,also-bad", []byte("raw-signing-secret"), []byte("hello"))
	f.Add("", "", "", []byte{}, []byte{})
	f.Add("msg_bad_b64", "99999999999999999999", "v2,notv1", []byte("whsec_!!!not-base64!!!"), []byte{0, 1, 2, 3})
	f.Add("msg_neg", "-1", "v1,", []byte("whsec_"), []byte("body"))

	now := time.Unix(1700000000, 0).UTC()

	f.Fuzz(func(t *testing.T, deliveryID, rawTS, rawSig string, secret, body []byte) {
		if len(secret) > 4096 {
			secret = secret[:4096]
		}
		if len(body) > 64*1024 {
			body = body[:64*1024]
		}

		_, _ = DecodeSecret(secret)
		_, _ = ComputeSignature(deliveryID, now, secret, body)

		h := http.Header{}
		h.Set(HeaderWebhookID, deliveryID)
		h.Set(HeaderWebhookTimestamp, rawTS)
		h.Set(HeaderWebhookSignature, rawSig)
		_ = VerifySignature(h, secret, body, now, 5*time.Minute)

		// Round-trip property: whenever SignHeaders succeeds, VerifySignature MUST accept the
		// signed headers and MUST reject a tampered body.
		signed := http.Header{}
		if err := SignHeaders(signed, deliveryID, now, secret, body); err == nil {
			if err := VerifySignature(signed, secret, body, now, 5*time.Minute); err != nil {
				t.Fatalf("VerifySignature rejected valid freshly-signed headers: %v", err)
			}
			tampered := append(slices.Clone(body), 'x')
			if err := VerifySignature(signed, secret, tampered, now, 5*time.Minute); err == nil {
				t.Fatalf("VerifySignature accepted tampered body for deliveryID=%q", deliveryID)
			}
		}
	})
}
