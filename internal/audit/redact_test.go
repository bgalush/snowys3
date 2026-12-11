package audit

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"

	"go.opentelemetry.io/otel/trace"
)

func TestDeriveHMACKeyAndHashPII(t *testing.T) {
	t.Parallel()

	if _, err := DeriveHMACKey(nil); !errors.Is(err, ErrMissingMasterKey) {
		t.Fatalf("DeriveHMACKey(nil) err = %v, want %v", err, ErrMissingMasterKey)
	}
	if _, err := DeriveHMACKey([]byte{}); !errors.Is(err, ErrMissingMasterKey) {
		t.Fatalf("DeriveHMACKey(empty) err = %v, want %v", err, ErrMissingMasterKey)
	}

	master := []byte("0123456789abcdef0123456789abcdef")
	k1, err := DeriveHMACKey(master)
	if err != nil {
		t.Fatalf("DeriveHMACKey: %v", err)
	}
	k2, err := DeriveHMACKey(master)
	if err != nil || len(k1) != 32 || string(k1) != string(k2) {
		t.Fatalf("DeriveHMACKey deterministic/len check failed: len=%d err=%v", len(k1), err)
	}

	// Verify domain separation from SSE KEK derivation ("snowy-sse-s3-kek-v1").
	sseKey, err := hkdf.Key(sha256.New, master, nil, "snowy-sse-s3-kek-v1", 32)
	if err != nil {
		t.Fatalf("hkdf.Key: %v", err)
	}
	if string(k1) == string(sseKey) {
		t.Fatal("audit HMAC subkey must be domain-separated from SSE KEK")
	}

	h1 := HashPII(k1, "hr/alice-passport.pdf")
	if h1 != HashPII(k2, "hr/alice-passport.pdf") || !strings.HasPrefix(h1, HMACPrefix) || len(h1) != len(HMACPrefix)+64 {
		t.Fatalf("invalid HashPII output: %q", h1)
	}
	if h1 == HashPII(k1, "hr/bob-passport.pdf") || HashPII(k1, "") != "" {
		t.Fatal("HashPII collision or non-empty empty-string output")
	}

	kOther, err := DeriveHMACKey([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatalf("DeriveHMACKey(other): %v", err)
	}
	if HashPII(kOther, "hr/alice-passport.pdf") == h1 {
		t.Fatal("different master keys produced identical HMAC")
	}
}

func TestSanitizeValueAndUserAgent(t *testing.T) {
	t.Parallel()

	raw := "curl/8.5.0\r\nX-Injected: bad\x00\t\x1b[31m\u0085ok"
	got := SanitizeValue(raw, 256)
	if got != "curl/8.5.0X-Injected: bad[31mok" {
		t.Fatalf("SanitizeValue = %q", got)
	}

	// Multi-byte UTF-8 truncation never splits runes.
	trunc := SanitizeUserAgent(strings.Repeat("é", 200))
	if len(trunc) != MaxUserAgentBytes || !utf8.ValidString(trunc) {
		t.Fatalf("SanitizeUserAgent multi-byte: len=%d valid=%v", len(trunc), utf8.ValidString(trunc))
	}
	trunc3 := SanitizeValue(strings.Repeat("€", 100), 10)
	if len(trunc3) != 9 || !utf8.ValidString(trunc3) {
		t.Fatalf("trunc3 = %q (len %d), want 9 valid UTF-8 bytes", trunc3, len(trunc3))
	}

	cleanUA := SanitizeUserAgent("custom-client Bearer supersecret-token-123 X-Amz-Signature=deadbeef0123 X-Amz-Security-Token=tok999")
	for _, secret := range []string{"supersecret-token-123", "deadbeef0123", "tok999"} {
		if strings.Contains(cleanUA, secret) {
			t.Fatalf("SanitizeUserAgent leaked %q in %q", secret, cleanUA)
		}
	}
	if !strings.Contains(cleanUA, RedactedValue) {
		t.Fatalf("expected redacted marker in %q", cleanUA)
	}
}

func TestSecretHelpers(t *testing.T) {
	t.Parallel()

	for h, want := range map[string]bool{
		"Authorization": true, "authorization": true, "Cookie": true, "Set-Cookie": true,
		"X-Amz-Security-Token": true, "X-Amz-Signature": true,
		"x-amz-server-side-encryption-customer-key":             true,
		"x-amz-copy-source-server-side-encryption-customer-key": true,
		"User-Agent": false, "X-Request-Id": false,
	} {
		if got := IsSecretHeader(h); got != want {
			t.Errorf("IsSecretHeader(%q) = %v, want %v", h, got, want)
		}
	}
	if !IsSecretField("setup_token") {
		t.Error("IsSecretField(setup_token) = false, want true")
	}
	if !IsSecretField("device_code") || !IsSecretQueryParam("device_code") {
		t.Error("device_code must be redacted in both structured log fields and query strings")
	}

	q := SanitizeQueryString("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc123&X-Amz-Security-Token=st999&list-type=2")
	if strings.Contains(q, "abc123") || strings.Contains(q, "st999") || !strings.Contains(q, "list-type=2") {
		t.Fatalf("SanitizeQueryString unexpected: %q", q)
	}

	// Secret keys, safe keys, and embedded secrets inside error/detail attributes.
	attrCases := []struct {
		attr      slog.Attr
		wantExact string
		forbidden []string
	}{
		{slog.String("secret_key", "my-master-key"), RedactedValue, nil},
		{slog.String("previous_secret_keys", "k1,k2"), RedactedValue, nil},
		{slog.String("bucket", "photos"), "photos", nil},
		{slog.String("detail", "Authorization: AWS4-HMAC-SHA256-SECRET"), "", []string{"AWS4-HMAC-SHA256-SECRET"}},
		{slog.Any("error", errors.New("rejected Bearer super-secret-tok X-Amz-Signature=deadbeef99 x-amz-server-side-encryption-customer-key: RawCustKey==")), "", []string{"super-secret-tok", "deadbeef99", "RawCustKey=="}},
		{slog.Any("error", errors.New("rejected snowy_tok_id42_sec99 and snowy_setup_boot88")), "", []string{"id42_sec99", "boot88"}},
	}
	for _, tc := range attrCases {
		got := SanitizeLogAttr(nil, tc.attr).Value.String()
		if tc.wantExact != "" && got != tc.wantExact {
			t.Errorf("SanitizeLogAttr(%s) = %q, want %q", tc.attr.Key, got, tc.wantExact)
		}
		for _, bad := range tc.forbidden {
			if strings.Contains(got, bad) {
				t.Errorf("SanitizeLogAttr(%s) leaked %q in %q", tc.attr.Key, bad, got)
			}
		}
	}

	// Bare snowy_tok_ and snowy_setup_ scrubbing without "Bearer " prefix.
	scrubbed := RedactSecretString("failed snowy_tok_abc123_supersecretXYZ setup snowy_setup_oneTimeSecret999 SNOWY_TOK_upper_secret")
	for _, secret := range []string{"abc123_supersecretXYZ", "oneTimeSecret999", "upper_secret"} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("RedactSecretString leaked %q in %q", secret, scrubbed)
		}
	}
	if !strings.Contains(scrubbed, "snowy_tok_"+RedactedValue) || !strings.Contains(scrubbed, "snowy_setup_"+RedactedValue) {
		t.Fatalf("RedactSecretString missing expected prefix markers: %q", scrubbed)
	}
}

func TestExtractTraceContext(t *testing.T) {
	t.Parallel()

	const (
		validTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
		validSpan  = "00f067aa0ba902b7"
	)

	// W3C traceparent fallback + uppercase hex normalization.
	for _, hdr := range []string{
		"00-" + validTrace + "-" + validSpan + "-01",
		" 00-" + strings.ToUpper(validTrace) + "-" + strings.ToUpper(validSpan) + "-00 ",
	} {
		if tid, sid := ExtractTraceContext(context.Background(), hdr); tid != validTrace || sid != validSpan {
			t.Fatalf("ExtractTraceContext(%q) = (%q, %q), want (%q, %q)", hdr, tid, sid, validTrace, validSpan)
		}
	}

	// OTel SpanContext takes precedence over traceparent header.
	otelTraceID, _ := trace.TraceIDFromHex("11111111111111111111111111111111")
	otelSpanID, _ := trace.SpanIDFromHex("2222222222222222")
	ctxWithSpan := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: otelTraceID, SpanID: otelSpanID, TraceFlags: trace.FlagsSampled,
	}))
	if tid, sid := ExtractTraceContext(ctxWithSpan, "00-"+validTrace+"-"+validSpan+"-01"); tid != otelTraceID.String() || sid != otelSpanID.String() {
		t.Fatalf("OTel ctx precedence failed: got (%q, %q)", tid, sid)
	}

	invalidHeaders := []string{
		"", "not-a-traceparent",
		"01-" + validTrace + "-" + validSpan + "-01",
		"ff-" + validTrace + "-" + validSpan + "-01",
		"00-00000000000000000000000000000000-" + validSpan + "-01",
		"00-" + validTrace + "-0000000000000000-01",
		"00-short-" + validSpan + "-01",
		"00-" + validTrace + "-short-01",
		"00-" + validTrace + "-" + validSpan + "-1",
		"00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-" + validSpan + "-01",
		"00-" + validTrace + "-" + validSpan + "-01-extra",
		"00-" + validTrace + "-zzzzzzzzzzzzzzzz-01",
		"00-" + validTrace + "-" + validSpan + "-zz",
	}
	for _, h := range invalidHeaders {
		if gotT, gotS := ExtractTraceContext(context.Background(), h); gotT != "" || gotS != "" {
			t.Errorf("ExtractTraceContext(%q) = (%q, %q), want empty", h, gotT, gotS)
		}
	}
}
