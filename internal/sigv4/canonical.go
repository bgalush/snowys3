package sigv4

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// Algorithm is the SigV4 signing algorithm identifier.
	Algorithm = "AWS4-HMAC-SHA256"
	// AlgorithmChunkedPayload is the SigV4 streaming chunk payload algorithm identifier.
	AlgorithmChunkedPayload = "AWS4-HMAC-SHA256-PAYLOAD"
	// AlgorithmChunkedTrailer is the SigV4 streaming trailer algorithm identifier.
	AlgorithmChunkedTrailer = "AWS4-HMAC-SHA256-TRAILER"

	// UnsignedPayload indicates the request payload is not covered by a SHA-256 hash.
	UnsignedPayload = "UNSIGNED-PAYLOAD"
	// StreamingPayload indicates aws-chunked signed payload streaming without trailers.
	StreamingPayload = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	// StreamingPayloadTrailer indicates aws-chunked signed payload streaming with signed trailers.
	StreamingPayloadTrailer = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	// StreamingUnsignedPayloadTrailer indicates aws-chunked unsigned payload streaming with trailers.
	StreamingUnsignedPayloadTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"

	// EmptyPayloadSHA256 is the lowercase hex SHA-256 digest of the empty byte string.
	EmptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	// DefaultMaxClockSkew is the AWS S3 maximum permitted clock skew (±15 minutes).
	DefaultMaxClockSkew = 15 * time.Minute

	// ISO8601BasicFormat is the AWS SigV4 X-Amz-Date timestamp format.
	ISO8601BasicFormat = "20060102T150405Z"
	// DateScopeFormat is the YYYYMMDD credential scope date format.
	DateScopeFormat = "20060102"

	// RequiredService is the only SigV4 service accepted by S3 endpoints.
	RequiredService = "s3"
	// Terminator is the required final component of a SigV4 credential scope.
	Terminator = "aws4_request"

	upperHex = "0123456789ABCDEF"
)

// AuthMode identifies how an S3 HTTP request carries authentication parameters.
type AuthMode int

const (
	AuthNone AuthMode = iota
	AuthHeader
	AuthPresigned
)

// PayloadMode identifies the x-amz-content-sha256 payload verification mode.
type PayloadMode int

const (
	PayloadUnsigned PayloadMode = iota
	PayloadHexSHA256
	PayloadStreamingSigned
	PayloadStreamingSignedTrailer
	PayloadStreamingUnsignedTrailer
)

// Scope represents a parsed SigV4 credential scope: <date>/<region>/<service>/aws4_request.
type Scope struct {
	Date    string
	Region  string
	Service string
}

// String renders the canonical SigV4 credential scope string.
func (s Scope) String() string {
	return s.Date + "/" + s.Region + "/" + s.Service + "/" + Terminator
}

// CredentialResolver resolves an S3 access key ID to an s3auth.Credential.
type CredentialResolver interface {
	ResolveCredential(ctx context.Context, accessKeyID string) (*s3auth.Credential, error)
}

// CredentialResolverFunc adapts a function to CredentialResolver.
type CredentialResolverFunc func(ctx context.Context, accessKeyID string) (*s3auth.Credential, error)

// ResolveCredential calls f(ctx, accessKeyID).
func (f CredentialResolverFunc) ResolveCredential(ctx context.Context, accessKeyID string) (*s3auth.Credential, error) {
	return f(ctx, accessKeyID)
}

// NewS3AuthResolver constructs a CredentialResolver backed by s3auth.LookupCredential.
func NewS3AuthResolver(codec *s3auth.SecretCodec) CredentialResolver {
	return CredentialResolverFunc(func(ctx context.Context, accessKeyID string) (*s3auth.Credential, error) {
		return s3auth.LookupCredential(ctx, codec, accessKeyID)
	})
}

// VerifyOptions configures SigV4 verification timing parameters.
type VerifyOptions struct {
	// Now overrides the current wall clock when non-zero (for deterministic testing).
	Now time.Time
	// MaxClockSkew overrides DefaultMaxClockSkew when > 0.
	MaxClockSkew time.Duration
}

func (o VerifyOptions) resolvedNow() time.Time {
	if !o.Now.IsZero() {
		return o.Now.UTC()
	}
	return time.Now().UTC()
}

func (o VerifyOptions) resolvedSkew() time.Duration {
	if o.MaxClockSkew > 0 {
		return o.MaxClockSkew
	}
	return DefaultMaxClockSkew
}

// VerifiedRequest holds the verified SigV4 authentication result and payload
// verification metadata for an S3 HTTP request.
type VerifiedRequest struct {
	Mode                 AuthMode
	Credential           *s3auth.Credential
	AccessKeyID          string
	Scope                Scope
	AmzDate              time.Time
	AmzDateRaw           string
	SignedHeaders        []string
	PayloadMode          PayloadMode
	PayloadHash          string
	DecodedContentLength int64
	DeclaredTrailers     []string
	TrailerAlgorithm     storage.ChecksumAlgorithm

	seedSignature string
	signingKey    []byte
}

// Close zeros any retained streaming signing key material.
func (v *VerifiedRequest) Close() {
	if v == nil {
		return
	}
	if len(v.signingKey) > 0 {
		clear(v.signingKey)
		v.signingKey = nil
	}
}

// WrapBody wraps body with payload verification matching v.PayloadMode:
//   - PayloadUnsigned: returns body as an io.ReadCloser with a nil trailer resolver.
//   - PayloadHexSHA256: returns a verifying SHA256VerifyReader checking the exact digest on EOF.
//   - PayloadStreaming*: returns a streaming ChunkReader and its ResolveTrailer callback
//     compatible with storage.ChecksumSpec.ResolveTrailer.
func (v *VerifiedRequest) WrapBody(body io.Reader) (io.ReadCloser, func() (storage.ChecksumTrailer, error), error) {
	if v == nil {
		return nil, nil, ErrInvalidArgument
	}
	if body == nil {
		body = http.NoBody
	}

	switch v.PayloadMode {
	case PayloadUnsigned:
		if rc, ok := body.(io.ReadCloser); ok {
			return rc, nil, nil
		}
		return io.NopCloser(body), nil, nil

	case PayloadHexSHA256:
		reader, err := NewSHA256VerifyReader(body, v.PayloadHash)
		if err != nil {
			return nil, nil, err
		}
		return reader, nil, nil

	case PayloadStreamingSigned, PayloadStreamingSignedTrailer, PayloadStreamingUnsignedTrailer:
		var keyCopy []byte
		if len(v.signingKey) > 0 {
			keyCopy = make([]byte, len(v.signingKey))
			copy(keyCopy, v.signingKey)
			clear(v.signingKey)
			v.signingKey = nil
		}
		cr, err := NewChunkReader(body, ChunkedConfig{
			Mode:                 v.PayloadMode,
			AmzDate:              v.AmzDateRaw,
			Scope:                v.Scope,
			SeedSignature:        v.seedSignature,
			SigningKey:           keyCopy,
			DeclaredTrailers:     v.DeclaredTrailers,
			DecodedContentLength: v.DecodedContentLength,
		})
		if err != nil {
			clear(keyCopy)
			return nil, nil, err
		}
		return cr, cr.ResolveTrailer, nil

	default:
		return nil, nil, fmt.Errorf("%w: unsupported payload mode", ErrInvalidArgument)
	}
}

// DetectAuthMode inspects r to determine whether it uses header auth, presigned URL auth,
// or no SigV4 authentication, rejecting mixed header+query authentication.
func DetectAuthMode(r *http.Request) (AuthMode, error) {
	if r == nil {
		return AuthNone, ErrInvalidArgument
	}
	hasHeader := len(r.Header.Values("Authorization")) > 0 && strings.TrimSpace(r.Header.Get("Authorization")) != ""
	if len(r.Header.Values("Authorization")) > 1 {
		hasHeader = true
	}
	_, rawQuery := extractRawPathAndQuery(r)
	hasQuery := hasPresignQueryParams(rawQuery)

	if hasHeader && hasQuery {
		return AuthNone, fmt.Errorf("%w: mixed header and query string authentication is not allowed", ErrInvalidArgument)
	}
	if hasHeader {
		return AuthHeader, nil
	}
	if hasQuery {
		return AuthPresigned, nil
	}
	return AuthNone, nil
}

// VerifyRequest detects the SigV4 authentication mode on r and verifies it against resolver.
// For unauthenticated requests (AuthNone), it returns (nil, nil).
func VerifyRequest(ctx context.Context, r *http.Request, resolver CredentialResolver, opts VerifyOptions) (*VerifiedRequest, error) {
	mode, err := DetectAuthMode(r)
	if err != nil {
		return nil, err
	}
	switch mode {
	case AuthNone:
		return nil, nil
	case AuthHeader:
		return VerifyHeader(ctx, r, resolver, opts)
	case AuthPresigned:
		return VerifyPresigned(ctx, r, resolver, opts)
	default:
		return nil, ErrInvalidArgument
	}
}

// CanonicalURI extracts and RFC 3986 percent-encodes the S3 CanonicalURI directly from
// raw r.RequestURI (preserving //, ., .. segments and virtual-hosted paths without
// ServeMux cleaning or double-encoding).
func CanonicalURI(r *http.Request) string {
	if r == nil {
		return "/"
	}
	rawPath, _ := extractRawPathAndQuery(r)
	return encodeRawURIPath(rawPath)
}

func extractRawPathAndQuery(r *http.Request) (string, string) {
	if r == nil {
		return "/", ""
	}
	if r.RequestURI != "" {
		target := r.RequestURI
		if beforeFrag, _, found := strings.Cut(target, "#"); found {
			target = beforeFrag
		}
		rawTarget, rawQuery, _ := strings.Cut(target, "?")
		if idx := strings.Index(rawTarget, "://"); idx >= 0 {
			rest := rawTarget[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				rawTarget = rest[slash:]
			} else {
				rawTarget = "/"
			}
		}
		if rawTarget == "" {
			rawTarget = "/"
		}
		return rawTarget, rawQuery
	}

	if r.URL == nil {
		return "/", ""
	}
	if r.URL.RawPath != "" {
		return r.URL.RawPath, r.URL.RawQuery
	}
	if r.URL.Path == "" {
		return "/", r.URL.RawQuery
	}
	return URIEncode(r.URL.Path, false), r.URL.RawQuery
}

func encodeRawURIPath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	if rawPath == "*" {
		return "*"
	}

	var b strings.Builder
	b.Grow(len(rawPath) + 8)
	if rawPath[0] != '/' {
		b.WriteByte('/')
	}

	for i := 0; i < len(rawPath); {
		ch := rawPath[i]
		if ch == '/' {
			b.WriteByte('/')
			i++
			continue
		}
		if ch == '%' && i+2 < len(rawPath) {
			hi, ok1 := fromHexChar(rawPath[i+1])
			lo, ok2 := fromHexChar(rawPath[i+2])
			if ok1 && ok2 {
				val := (hi << 4) | lo
				writeCanonicalPathByte(&b, val)
				i += 3
				continue
			}
		}
		writeCanonicalPathByte(&b, ch)
		i++
	}
	return b.String()
}

func writeCanonicalPathByte(b *strings.Builder, ch byte) {
	if isUnreserved(ch) {
		b.WriteByte(ch)
		return
	}
	b.WriteByte('%')
	b.WriteByte(upperHex[ch>>4])
	b.WriteByte(upperHex[ch&0x0f])
}

// URIEncode performs AWS SigV4 RFC 3986 percent-encoding on s.
// Unreserved characters (A-Z, a-z, 0-9, '-', '_', '.', '~') are preserved; '/' is preserved
// only when encodeSlash is false.
func URIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := range len(s) {
		ch := s[i]
		if isUnreserved(ch) || (!encodeSlash && ch == '/') {
			b.WriteByte(ch)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[ch>>4])
		b.WriteByte(upperHex[ch&0x0f])
	}
	return b.String()
}

func isUnreserved(ch byte) bool {
	return (ch >= 'A' && ch <= 'Z') ||
		(ch >= 'a' && ch <= 'z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '-' || ch == '_' || ch == '.' || ch == '~'
}

func fromHexChar(ch byte) (byte, bool) {
	switch {
	case ch >= '0' && ch <= '9':
		return ch - '0', true
	case ch >= 'a' && ch <= 'f':
		return ch - 'a' + 10, true
	case ch >= 'A' && ch <= 'F':
		return ch - 'A' + 10, true
	default:
		return 0, false
	}
}

type queryPair struct {
	key string
	val string
}

// CanonicalQueryString builds the AWS SigV4 CanonicalQueryString from rawQuery,
// excluding any parameter whose decoded key equals excludeKey (e.g. "X-Amz-Signature").
func CanonicalQueryString(rawQuery, excludeKey string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}

	var pairs []queryPair
	for seg := range strings.SplitSeq(rawQuery, "&") {
		if seg == "" {
			continue
		}
		rawK, rawV, _ := strings.Cut(seg, "=")
		decK, err := url.QueryUnescape(rawK)
		if err != nil {
			return "", fmt.Errorf("%w: invalid percent-encoding in query key", ErrAuthorizationHeaderMalformed)
		}
		decV, err := url.QueryUnescape(rawV)
		if err != nil {
			return "", fmt.Errorf("%w: invalid percent-encoding in query value", ErrAuthorizationHeaderMalformed)
		}
		if excludeKey != "" && decK == excludeKey {
			continue
		}
		pairs = append(pairs, queryPair{
			key: URIEncode(decK, true),
			val: URIEncode(decV, true),
		})
	}

	slices.SortFunc(pairs, func(a, b queryPair) int {
		if c := strings.Compare(a.key, b.key); c != 0 {
			return c
		}
		return strings.Compare(a.val, b.val)
	})

	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.val)
	}
	return b.String(), nil
}

// ParseSignedHeaders validates and splits a SigV4 SignedHeaders list.
// Names must be non-empty, strictly lowercase RFC 7230 tokens, strictly sorted
// without duplicates, and must include "host".
func ParseSignedHeaders(raw string) ([]string, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty SignedHeaders", ErrAuthorizationHeaderMalformed)
	}
	parts := strings.Split(raw, ";")
	hasHost := false
	for i, name := range parts {
		if !isLowerHeaderToken(name) {
			return nil, fmt.Errorf("%w: invalid signed header name %q", ErrAuthorizationHeaderMalformed, name)
		}
		if i > 0 && parts[i-1] >= name {
			return nil, fmt.Errorf("%w: SignedHeaders must be sorted and unique", ErrAuthorizationHeaderMalformed)
		}
		if name == "host" {
			hasHost = true
		}
	}
	if !hasHost {
		return nil, fmt.Errorf("%w: host header must be included in SignedHeaders", ErrAuthorizationHeaderMalformed)
	}
	return parts, nil
}

func isLowerHeaderToken(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		ch := name[i]
		isLower := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		isSym := ch == '!' || ch == '#' || ch == '$' || ch == '%' || ch == '&' ||
			ch == '\'' || ch == '*' || ch == '+' || ch == '-' || ch == '.' ||
			ch == '^' || ch == '_' || ch == '`' || ch == '|' || ch == '~'
		if !isLower && !isDigit && !isSym {
			return false
		}
	}
	return true
}

// CanonicalHeaders constructs the AWS SigV4 CanonicalHeaders block for signedHeaders.
// The "host" header is always matched against raw r.Host.
func CanonicalHeaders(r *http.Request, signedHeaders []string) (string, error) {
	if r == nil {
		return "", ErrInvalidArgument
	}
	var b strings.Builder
	for _, name := range signedHeaders {
		vals, err := headerValuesForCanonical(r, name)
		if err != nil {
			return "", err
		}
		b.WriteString(name)
		b.WriteByte(':')
		for i, v := range vals {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(trimAllHeaderValue(v))
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func headerValuesForCanonical(r *http.Request, lowerName string) ([]string, error) {
	if lowerName == "host" {
		host := r.Host
		if host == "" {
			host = r.Header.Get("Host")
		}
		if strings.TrimSpace(host) == "" {
			return nil, fmt.Errorf("%w: missing Host header", ErrAuthorizationHeaderMalformed)
		}
		return []string{host}, nil
	}

	vals := collectCaseInsensitiveHeader(r.Header, lowerName)
	if len(vals) > 0 {
		return vals, nil
	}
	if lowerName == "content-length" && r.ContentLength >= 0 {
		return []string{strconv.FormatInt(r.ContentLength, 10)}, nil
	}
	if lowerName == "transfer-encoding" && len(r.TransferEncoding) > 0 {
		return r.TransferEncoding, nil
	}
	return []string{""}, nil
}

func collectCaseInsensitiveHeader(h http.Header, lowerName string) []string {
	if len(h) == 0 {
		return nil
	}
	if vals := h.Values(lowerName); len(vals) > 0 {
		return vals
	}
	var keys []string
	for k := range h {
		if strings.EqualFold(k, lowerName) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	slices.Sort(keys)
	var out []string
	for _, k := range keys {
		out = append(out, h[k]...)
	}
	return out
}

// trimAllHeaderValue trims leading/trailing ASCII whitespace and collapses sequential
// internal spaces/tabs into a single ASCII space per the AWS SigV4 specification.
func trimAllHeaderValue(v string) string {
	v = strings.Trim(v, " \t\r\n")
	if v == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(v))
	inSpace := false
	for i := range len(v) {
		ch := v[i]
		if ch == ' ' || ch == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(ch)
	}
	return b.String()
}

// BuildCanonicalRequest assembles the 6-part AWS SigV4 CanonicalRequest string.
func BuildCanonicalRequest(method, canonicalURI, canonicalQuery, canonicalHeaders, signedHeaders, hashedPayload string) string {
	var b strings.Builder
	b.Grow(len(method) + len(canonicalURI) + len(canonicalQuery) + len(canonicalHeaders) + len(signedHeaders) + len(hashedPayload) + 6)
	b.WriteString(method)
	b.WriteByte('\n')
	b.WriteString(canonicalURI)
	b.WriteByte('\n')
	b.WriteString(canonicalQuery)
	b.WriteByte('\n')
	b.WriteString(canonicalHeaders)
	b.WriteByte('\n')
	b.WriteString(signedHeaders)
	b.WriteByte('\n')
	b.WriteString(hashedPayload)
	return b.String()
}

// BuildStringToSign assembles the AWS SigV4 StringToSign.
func BuildStringToSign(algorithm, amzDate string, scope Scope, hashHex string) string {
	return algorithm + "\n" + amzDate + "\n" + scope.String() + "\n" + hashHex
}

// ParseCredentialScope parses "<accessKeyID>/<YYYYMMDD>/<region>/s3/aws4_request".
func ParseCredentialScope(raw string) (string, Scope, error) {
	parts := strings.Split(raw, "/")
	if len(parts) != 5 {
		return "", Scope{}, fmt.Errorf("%w: credential must have 5 slash-separated parts", ErrAuthorizationHeaderMalformed)
	}
	accessKeyID, dateStr, region, service, term := parts[0], parts[1], parts[2], parts[3], parts[4]
	if accessKeyID == "" || hasWhitespaceOrControl(accessKeyID) {
		return "", Scope{}, fmt.Errorf("%w: invalid access key id in credential", ErrAuthorizationHeaderMalformed)
	}
	if len(dateStr) != 8 {
		return "", Scope{}, fmt.Errorf("%w: invalid scope date %q", ErrAuthorizationHeaderMalformed, dateStr)
	}
	if _, err := time.Parse(DateScopeFormat, dateStr); err != nil {
		return "", Scope{}, fmt.Errorf("%w: invalid scope date %q", ErrAuthorizationHeaderMalformed, dateStr)
	}
	if region == "" || hasWhitespaceOrControl(region) {
		return "", Scope{}, fmt.Errorf("%w: invalid region in credential", ErrAuthorizationHeaderMalformed)
	}
	if service != RequiredService {
		return "", Scope{}, fmt.Errorf("%w: unsupported credential service %q", ErrAuthorizationHeaderMalformed, service)
	}
	if term != Terminator {
		return "", Scope{}, fmt.Errorf("%w: invalid credential terminator %q", ErrAuthorizationHeaderMalformed, term)
	}
	return accessKeyID, Scope{Date: dateStr, Region: region, Service: service}, nil
}

func hasWhitespaceOrControl(s string) bool {
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// VerifyClockSkew checks that |now - reqTime| <= maxSkew.
func VerifyClockSkew(reqTime, now time.Time, maxSkew time.Duration) error {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	diff := now.Sub(reqTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkew {
		return ErrRequestTimeTooSkewed
	}
	return nil
}

func parseStrictAmzDate(raw string) (time.Time, error) {
	if len(raw) != len(ISO8601BasicFormat) {
		return time.Time{}, fmt.Errorf("%w: invalid X-Amz-Date %q", ErrAuthorizationHeaderMalformed, raw)
	}
	t, err := time.Parse(ISO8601BasicFormat, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: invalid X-Amz-Date %q", ErrAuthorizationHeaderMalformed, raw)
	}
	return t.UTC(), nil
}

// deriveSigningKey derives the 32-byte SigV4 kSigning key and clears all intermediate
// key buffers before returning. Callers must clear() the returned slice when finished.
func deriveSigningKey(secret []byte, scope Scope) []byte {
	prefix := make([]byte, 4+len(secret))
	copy(prefix, "AWS4")
	copy(prefix[4:], secret)
	defer clear(prefix)

	kDate := hmacSHA256(prefix, []byte(scope.Date))
	defer clear(kDate)

	kRegion := hmacSHA256(kDate, []byte(scope.Region))
	defer clear(kRegion)

	kService := hmacSHA256(kRegion, []byte(scope.Service))
	defer clear(kService)

	return hmacSHA256(kService, []byte(Terminator))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func verifySignatureConstantTime(presentedHex string, expectedBytes []byte) error {
	if !isLowerHex64(presentedHex) {
		return ErrSignatureDoesNotMatch
	}
	presentedBytes, err := hex.DecodeString(presentedHex)
	if err != nil || len(presentedBytes) != len(expectedBytes) {
		return ErrSignatureDoesNotMatch
	}
	if subtle.ConstantTimeCompare(presentedBytes, expectedBytes) != 1 {
		return ErrSignatureDoesNotMatch
	}
	return nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}

func resolveAndVerifyCredential(ctx context.Context, resolver CredentialResolver, accessKeyID, sessionToken string) (*s3auth.Credential, []byte, error) {
	if resolver == nil {
		return nil, nil, ErrAccessDenied
	}
	cred, err := resolver.ResolveCredential(ctx, accessKeyID)
	if err != nil {
		return nil, nil, mapCredentialError(err)
	}
	if cred == nil {
		return nil, nil, ErrInvalidAccessKeyID
	}
	if err := cred.VerifySessionToken(sessionToken); err != nil {
		return nil, nil, mapCredentialError(err)
	}
	secret, err := cred.DecodeSecret()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: decode credential secret: %w", ErrAccessDenied, err)
	}
	return cred, secret, nil
}
