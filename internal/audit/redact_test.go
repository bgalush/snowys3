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
	if err != nil {
		t.Fatalf("DeriveHMACKey second call: %v", err)
	}
	if len(k1) != 32 {
		t.Fatalf("len(derived key) = %d, want 32", len(k1))
	}
	if string(k1) != string(k2) {
		t.Fatalf("DeriveHMACKey not deterministic")
	}

	// Verify domain separation from SSE KEK derivation ("snowy-sse-s3-kek-v1").
	sseKey, err := hkdf.Key(sha256.New, master, nil, "snowy-sse-s3-kek-v1", 32)
	if err != nil {
		t.Fatalf("hkdf.Key: %v", err)
	}
	if string(k1) == string(sseKey) {
		t.Fatalf("audit HMAC subkey must be domain-separated from SSE KEK")
	}

	h1 := HashPII(k1, "hr/alice-passport.pdf")
	h2 := HashPII(k2, "hr/alice-passport.pdf")
	hOther := HashPII(k1, "hr/bob-passport.pdf")

	if h1 != h2 {
		t.Fatalf("HashPII not deterministic: %q != %q", h1, h2)
	}
	if !strings.HasPrefix(h1, HMACPrefix) || len(h1) != len(HMACPrefix)+64 {
		t.Fatalf("HashPII format invalid: %q", h1)
	}
	if h1 == hOther {
		t.Fatalf("distinct inputs produced identical HMAC: %q", h1)
	}
	if got := HashPII(k1, ""); got != "" {
		t.Fatalf("HashPII(empty) = %q, want empty", got)
	}

	otherMaster := []byte("fedcba9876543210fedcba9876543210")
	kOther, err := DeriveHMACKey(otherMaster)
	if err != nil {
		t.Fatalf("DeriveHMACKey(other): %v", err)
	}
	if HashPII(kOther, "hr/alice-passport.pdf") == h1 {
		t.Fatalf("different master keys produced identical HMAC")
	}
}

func TestSanitizeValueAndUserAgent(t *testing.T) {
	t.Parallel()

	// Control characters stripped (CR, LF, TAB, NUL, ESC, C1).
	raw := "curl/8.5.0\r\nX-Injected: bad\x00\t\x1b[31m\u0085ok"
	got := SanitizeValue(raw, 256)
	if strings.ContainsAny(got, "\r\n\t\x00\x1b\u0085") {
		t.Fatalf("SanitizeValue retained control chars: %q", got)
	}
	if got != "curl/8.5.0X-Injected: bad[31mok" {
		t.Fatalf("SanitizeValue = %q", got)
	}

	// UTF-8 multi-byte boundary truncation.
	multi := strings.Repeat("é", 200) // 400 bytes, 2 bytes per rune
	trunc := SanitizeUserAgent(multi)
	if len(trunc) > MaxUserAgentBytes {
		t.Fatalf("len(SanitizeUserAgent) = %d, want <= %d", len(trunc), MaxUserAgentBytes)
	}
	if !utf8.ValidString(trunc) {
		t.Fatalf("truncated string is invalid UTF-8")
	}
	if len(trunc) != 256 {
		t.Fatalf("len(trunc) = %d, want 256", len(trunc))
	}

	// Odd boundary with 3-byte runes never splits a rune.
	threeByte := strings.Repeat("€", 100) // 300 bytes
	trunc3 := SanitizeValue(threeByte, 10)
	if len(trunc3) != 9 || !utf8.ValidString(trunc3) {
		t.Fatalf("trunc3 = %q (len %d), want 9 valid UTF-8 bytes", trunc3, len(trunc3))
	}

	// Secret scrubbing inside User-Agent.
	leakyUA := "custom-client Bearer supersecret-token-123 X-Amz-Signature=deadbeef0123 X-Amz-Security-Token=tok999"
	cleanUA := SanitizeUserAgent(leakyUA)
	for _, secret := range []string{"supersecret-token-123", "deadbeef0123", "tok999"} {
		if strings.Contains(cleanUA, secret) {
			t.Fatalf("SanitizeUserAgent leaked secret %q in %q", secret, cleanUA)
		}
	}
	if !strings.Contains(cleanUA, RedactedValue) {
		t.Fatalf("expected redacted marker in %q", cleanUA)
	}
}

func TestSecretHelpers(t *testing.T) {
	t.Parallel()

	secretHeaders := []string{
		"Authorization",
		"authorization",
		"Cookie",
		"Set-Cookie",
		"X-Amz-Security-Token",
		"X-Amz-Signature",
		"x-amz-server-side-encryption-customer-key",
		"x-amz-copy-source-server-side-encryption-customer-key",
	}
	for _, h := range secretHeaders {
		if !IsSecretHeader(h) {
			t.Errorf("IsSecretHeader(%q) = false, want true", h)
		}
	}
	if IsSecretHeader("User-Agent") || IsSecretHeader("X-Request-Id") {
		t.Errorf("safe header flagged as secret")
	}

	q := SanitizeQueryString("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc123&X-Amz-Security-Token=st999&list-type=2")
	if strings.Contains(q, "abc123") || strings.Contains(q, "st999") {
		t.Fatalf("SanitizeQueryString leaked secrets: %q", q)
	}
	if !strings.Contains(q, "list-type=2") || !strings.Contains(q, "X-Amz-Algorithm=AWS4-HMAC-SHA256") {
		t.Fatalf("SanitizeQueryString corrupted safe params: %q", q)
	}

	if attr := SanitizeLogAttr(nil, slog.String("secret_key", "my-master-key")); attr.Value.String() != RedactedValue {
		t.Fatalf("SanitizeLogAttr(secret_key) = %q, want %q", attr.Value.String(), RedactedValue)
	}
	if attr := SanitizeLogAttr(nil, slog.String("previous_secret_keys", "k1,k2")); attr.Value.String() != RedactedValue {
		t.Fatalf("SanitizeLogAttr(previous_secret_keys) = %q, want %q", attr.Value.String(), RedactedValue)
	}
	if attr := SanitizeLogAttr(nil, slog.String("bucket", "photos")); attr.Value.String() != "photos" {
		t.Fatalf("SanitizeLogAttr(bucket) = %q, want photos", attr.Value.String())
	}

	// Ordinary keys (e.g. "error", "detail") carrying embedded secret values MUST be scrubbed.
	errAttr := SanitizeLogAttr(nil, slog.Any("error", errors.New("upstream rejected Bearer super-secret-tok with X-Amz-Signature=deadbeef99 and x-amz-server-side-encryption-customer-key: RawCustKey==")))
	gotErr := errAttr.Value.String()
	for _, secret := range []string{"super-secret-tok", "deadbeef99", "RawCustKey=="} {
		if strings.Contains(gotErr, secret) {
			t.Fatalf("SanitizeLogAttr(error) leaked %q: %q", secret, gotErr)
		}
	}
	detailAttr := SanitizeLogAttr(nil, slog.String("detail", "Authorization: AWS4-HMAC-SHA256-SECRET"))
	if strings.Contains(detailAttr.Value.String(), "AWS4-HMAC-SHA256-SECRET") {
		t.Fatalf("SanitizeLogAttr(detail) leaked Authorization value: %q", detailAttr.Value.String())
	}

	if !IsSecretField("setup_token") {
		t.Errorf("IsSecretField(setup_token) = false, want true")
	}
	if !IsSecretField("device_code") || !IsSecretQueryParam("device_code") {
		t.Errorf("device_code must be redacted in both structured log fields and query strings")
	}

	// Bare snowy_tok_ and snowy_setup_ tokens MUST be scrubbed even without a "Bearer " prefix.
	rawBare := "auth failed for snowy_tok_abc123_supersecretXYZ and setup snowy_setup_oneTimeSecret999 and SNOWY_TOK_upper_secret"
	scrubbedBare := RedactSecretString(rawBare)
	for _, secret := range []string{"abc123_supersecretXYZ", "oneTimeSecret999", "upper_secret"} {
		if strings.Contains(scrubbedBare, secret) {
			t.Fatalf("RedactSecretString leaked bare token secret %q in %q", secret, scrubbedBare)
		}
	}
	if !strings.Contains(scrubbedBare, "snowy_tok_"+RedactedValue) || !strings.Contains(scrubbedBare, "snowy_setup_"+RedactedValue) {
		t.Fatalf("RedactSecretString did not redact bare Snowy token prefixes cleanly: %q", scrubbedBare)
	}

	tokErrAttr := SanitizeLogAttr(nil, slog.Any("error", errors.New("rejected snowy_tok_id42_sec99 and snowy_setup_boot88")))
	if strings.Contains(tokErrAttr.Value.String(), "id42_sec99") || strings.Contains(tokErrAttr.Value.String(), "boot88") {
		t.Fatalf("SanitizeLogAttr(error) leaked bare Snowy tokens: %q", tokErrAttr.Value.String())
	}
}

func TestExtractTraceContext(t *testing.T) {
	t.Parallel()

	const (
		validTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
		validSpan  = "00f067aa0ba902b7"
	)

	// 1. W3C traceparent fallback when ctx has no OTel span.
	tid, sid := ExtractTraceContext(context.Background(), "00-"+validTrace+"-"+validSpan+"-01")
	if tid != validTrace || sid != validSpan {
		t.Fatalf("ExtractTraceContext(traceparent) = (%q, %q), want (%q, %q)", tid, sid, validTrace, validSpan)
	}

	// Uppercase hex normalized to lowercase.
	tid, sid = ExtractTraceContext(context.Background(), " 00-"+strings.ToUpper(validTrace)+"-"+strings.ToUpper(validSpan)+"-00 ")
	if tid != validTrace || sid != validSpan {
		t.Fatalf("ExtractTraceContext(uppercase) = (%q, %q), want (%q, %q)", tid, sid, validTrace, validSpan)
	}

	// 2. OTel SpanContext in ctx takes precedence over traceparent header.
	otelTraceID, err := trace.TraceIDFromHex("11111111111111111111111111111111")
	if err != nil {
		t.Fatalf("TraceIDFromHex: %v", err)
	}
	otelSpanID, err := trace.SpanIDFromHex("2222222222222222")
	if err != nil {
		t.Fatalf("SpanIDFromHex: %v", err)
	}
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    otelTraceID,
		SpanID:     otelSpanID,
		TraceFlags: trace.FlagsSampled,
	})
	ctxWithSpan := trace.ContextWithSpanContext(context.Background(), sc)
	tid, sid = ExtractTraceContext(ctxWithSpan, "00-"+validTrace+"-"+validSpan+"-01")
	if tid != otelTraceID.String() || sid != otelSpanID.String() {
		t.Fatalf("OTel ctx should take precedence: got (%q, %q), want (%q, %q)", tid, sid, otelTraceID, otelSpanID)
	}

	// 3. Invalid traceparent headers return empty strings.
	invalidHeaders := []string{
		"",
		"not-a-traceparent",
		"01-" + validTrace + "-" + validSpan + "-01",               // unsupported version
		"ff-" + validTrace + "-" + validSpan + "-01",               // invalid version
		"00-00000000000000000000000000000000-" + validSpan + "-01", // all-zero trace id
		"00-" + validTrace + "-0000000000000000-01",                // all-zero span id
		"00-short-" + validSpan + "-01",                            // short trace id
		"00-" + validTrace + "-short-01",                           // short span id
		"00-" + validTrace + "-" + validSpan + "-1",                // short flags
		"00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-" + validSpan + "-01", // non-hex trace id
		"00-" + validTrace + "-" + validSpan + "-01-extra",         // too many parts
		"00-" + validTrace + "-zzzzzzzzzzzzzzzz-01",                // non-hex span id
		"00-" + validTrace + "-" + validSpan + "-zz",               // non-hex flags
	}
	for _, h := range invalidHeaders {
		if gotT, gotS := ExtractTraceContext(context.Background(), h); gotT != "" || gotS != "" {
			t.Errorf("ExtractTraceContext(%q) = (%q, %q), want empty", h, gotT, gotS)
		}
	}
}
