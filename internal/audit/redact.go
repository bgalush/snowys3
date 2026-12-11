package audit

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/otel/trace"
)

const hmacKeySize = 32

// DeriveHMACKey derives a dedicated 32-byte HMAC-SHA256 subkey from a persistent master key
// using HKDF-SHA256 with domain separation info "snowys3-audit-pii-hmac-v1".
// Callers should zero the returned slice with clear(key) when no longer needed.
func DeriveHMACKey(masterKey []byte) ([]byte, error) {
	if len(masterKey) == 0 {
		return nil, ErrMissingMasterKey
	}
	subkey, err := hkdf.Key(sha256.New, masterKey, nil, HKDFInfoPIIHMAC, hmacKeySize)
	if err != nil {
		return nil, fmt.Errorf("audit: derive PII HMAC key: %w", err)
	}
	return subkey, nil
}

// HashPII computes a deterministic keyed HMAC-SHA256 pseudonym formatted as
// "hmac-sha256:<hex>". Empty values return "" without hashing.
func HashPII(hmacKey []byte, value string) string {
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(value))
	return HMACPrefix + hex.EncodeToString(mac.Sum(nil))
}

// SanitizeValue strips all Unicode control characters (including CR, LF, NUL, tabs, and C1 controls),
// ensures valid UTF-8, and truncates to at most maxBytes bytes on a UTF-8 rune boundary when maxBytes > 0.
func SanitizeValue(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	if maxBytes > 0 && len(s) > maxBytes {
		b.Grow(maxBytes)
	} else {
		b.Grow(len(s))
	}

	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			continue
		}
		rLen := utf8.RuneLen(r)
		if rLen < 0 {
			continue
		}
		if maxBytes > 0 && b.Len()+rLen > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeUserAgent strips control characters, scrubs embedded credential patterns,
// and bounds the user agent to MaxUserAgentBytes bytes.
func SanitizeUserAgent(ua string) string {
	return SanitizeValue(RedactSecretString(ua), MaxUserAgentBytes)
}

// IsSecretHeader reports whether an HTTP header name is on the hard-coded secret denylist.
func IsSecretHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization",
		"proxy-authorization",
		"cookie",
		"set-cookie",
		"x-amz-security-token",
		"x-amz-signature",
		"x-amz-server-side-encryption-customer-key",
		"x-amz-copy-source-server-side-encryption-customer-key",
		"x-api-key",
		"x-auth-token":
		return true
	default:
		return false
	}
}

// IsSecretQueryParam reports whether a URL query parameter name is on the hard-coded secret denylist.
func IsSecretQueryParam(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "x-amz-signature",
		"x-amz-security-token",
		"x-amz-server-side-encryption-customer-key",
		"signature",
		"token",
		"access_token",
		"password",
		"secret",
		"secret_key",
		"device_code":
		return true
	default:
		return false
	}
}

// IsSecretField reports whether a structured log or configuration attribute key
// could carry credentials, tokens, passwords, or master/customer encryption keys.
func IsSecretField(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if IsSecretHeader(lower) || IsSecretQueryParam(lower) {
		return true
	}
	switch lower {
	case "password",
		"passwd",
		"password_hash",
		"secret",
		"secret_key",
		"secret_access_key",
		"previous_secret_keys",
		"master_key",
		"customer_key",
		"sse_c_key",
		"bearer",
		"bearer_token",
		"access_token",
		"refresh_token",
		"session_token",
		"private_key",
		"api_key",
		"auth_token",
		"setup_token",
		"device_code",
		"webhook_secret",
		"webhook_token",
		"audit_webhook_secret",
		"audit_webhook_token",
		"credential",
		"credentials":
		return true
	}
	return strings.Contains(lower, "password") ||
		strings.Contains(lower, "secret_key") ||
		strings.Contains(lower, "customer-key") ||
		strings.Contains(lower, "customer_key") ||
		strings.Contains(lower, "authorization") ||
		strings.Contains(lower, "webhook_secret") ||
		strings.Contains(lower, "webhook_token")
}

// SanitizeQueryString redacts all secret query parameters (such as X-Amz-Signature and
// X-Amz-Security-Token) in a raw URL query string while preserving safe parameters.
func SanitizeQueryString(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		k, _, hasEq := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(k)
		if err != nil {
			decodedKey = k
		}
		if IsSecretQueryParam(decodedKey) {
			if hasEq {
				parts[i] = k + "=" + RedactedValue
			} else {
				parts[i] = k
			}
		}
	}
	return strings.Join(parts, "&")
}

// RedactSecretString defensively scrubs credential patterns (Bearer tokens, bare Snowy
// API/setup tokens, webhook signing secrets, SigV4 Signature=, X-Amz-Signature=,
// X-Amz-Security-Token=, SSE-C customer keys, and Authorization headers) if they appear
// inside an arbitrary string field such as a user agent, log message, or error detail.
func RedactSecretString(s string) string {
	if s == "" {
		return ""
	}
	out := redactPrefixToken(s, "bearer ")
	out = redactPrefixToken(out, "whsec_")
	out = redactPrefixToken(out, "snowy_tok_")
	out = redactPrefixToken(out, "snowy_setup_")
	out = redactHeaderToken(out, "authorization:")
	out = redactHeaderToken(out, "x-amz-security-token:")
	out = redactHeaderToken(out, "x-amz-server-side-encryption-customer-key:")
	out = redactHeaderToken(out, "x-amz-copy-source-server-side-encryption-customer-key:")
	out = redactKeyValueToken(out, "signature=")
	out = redactKeyValueToken(out, "x-amz-signature=")
	out = redactKeyValueToken(out, "x-amz-security-token=")
	out = redactKeyValueToken(out, "x-amz-server-side-encryption-customer-key=")
	return out
}

func redactHeaderToken(s, headerColonLower string) string {
	lower := strings.ToLower(s)
	idx := strings.Index(lower, headerColonLower)
	if idx < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for idx >= 0 {
		start := pos + idx
		valStart := start + len(headerColonLower)
		for valStart < len(s) && (s[valStart] == ' ' || s[valStart] == '\t') {
			valStart++
		}
		b.WriteString(s[pos:valStart])
		end := valStart
		for end < len(s) && !isTokenDelimiter(s[end]) {
			end++
		}
		if end > valStart {
			b.WriteString(RedactedValue)
		}
		pos = end
		if pos >= len(s) {
			break
		}
		idx = strings.Index(lower[pos:], headerColonLower)
	}
	b.WriteString(s[pos:])
	return b.String()
}

func redactPrefixToken(s, prefixLower string) string {
	lower := strings.ToLower(s)
	idx := strings.Index(lower, prefixLower)
	if idx < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for idx >= 0 {
		start := pos + idx
		valStart := start + len(prefixLower)
		b.WriteString(s[pos:valStart])
		end := valStart
		for end < len(s) && !isTokenDelimiter(s[end]) {
			end++
		}
		if end > valStart {
			b.WriteString(RedactedValue)
		}
		pos = end
		if pos >= len(s) {
			break
		}
		idx = strings.Index(lower[pos:], prefixLower)
	}
	b.WriteString(s[pos:])
	return b.String()
}

func redactKeyValueToken(s, keyEqLower string) string {
	lower := strings.ToLower(s)
	idx := strings.Index(lower, keyEqLower)
	if idx < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for idx >= 0 {
		start := pos + idx
		valStart := start + len(keyEqLower)
		b.WriteString(s[pos:valStart])
		end := valStart
		for end < len(s) && !isTokenDelimiter(s[end]) {
			end++
		}
		if end > valStart {
			b.WriteString(RedactedValue)
		}
		pos = end
		if pos >= len(s) {
			break
		}
		idx = strings.Index(lower[pos:], keyEqLower)
	}
	b.WriteString(s[pos:])
	return b.String()
}

func isTokenDelimiter(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == ';' || c == '&' || c == '"' || c == '\''
}

// SanitizeLogAttr is a slog.HandlerOptions.ReplaceAttr helper that redacts any attribute
// whose key matches IsSecretField and scrubs embedded secret patterns from string and
// error values (including ordinary keys such as "error" or "detail").
func SanitizeLogAttr(_ []string, a slog.Attr) slog.Attr {
	if IsSecretField(a.Key) {
		return slog.String(a.Key, RedactedValue)
	}
	val := a.Value.Resolve()
	switch val.Kind() {
	case slog.KindString:
		raw := val.String()
		if scrubbed := RedactSecretString(raw); scrubbed != raw {
			return slog.String(a.Key, scrubbed)
		}
	case slog.KindAny:
		if err, ok := val.Any().(error); ok && err != nil {
			raw := err.Error()
			if scrubbed := RedactSecretString(raw); scrubbed != raw {
				return slog.String(a.Key, scrubbed)
			}
		}
	case slog.KindBool, slog.KindDuration, slog.KindFloat64, slog.KindGroup, slog.KindInt64, slog.KindLogValuer, slog.KindTime, slog.KindUint64:
	}
	return a
}

// ExtractTraceContext extracts (traceID, spanID) from an active OpenTelemetry span context
// on ctx, falling back to parsing a W3C traceparent header ("00-<32hex>-<16hex>-<2hex>").
// Returns ("", "") if neither yields a valid non-zero trace and span ID.
func ExtractTraceContext(ctx context.Context, traceparent string) (traceID, spanID string) {
	if ctx != nil {
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			return sc.TraceID().String(), sc.SpanID().String()
		}
	}
	return parseTraceparent(traceparent)
}

func parseTraceparent(header string) (traceID, spanID string) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return "", ""
	}
	parts := strings.Split(trimmed, "-")
	if len(parts) != 4 {
		return "", ""
	}
	version, tid, sid, flags := parts[0], parts[1], parts[2], parts[3]
	if version != "00" {
		return "", ""
	}
	if len(tid) != 32 || !isHexString(tid) || isAllZeros(tid) {
		return "", ""
	}
	if len(sid) != 16 || !isHexString(sid) || isAllZeros(sid) {
		return "", ""
	}
	if len(flags) != 2 || !isHexString(flags) {
		return "", ""
	}
	return strings.ToLower(tid), strings.ToLower(sid)
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		isUpperHex := c >= 'A' && c <= 'F'
		if !isDigit && !isLowerHex && !isUpperHex {
			return false
		}
	}
	return len(s) > 0
}

func isAllZeros(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}
