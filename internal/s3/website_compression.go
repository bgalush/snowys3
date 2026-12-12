package s3

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"

	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// WebsiteCompressionZstd is the canonical Content-Encoding token for Zstandard.
	WebsiteCompressionZstd = "zstd"

	// WebsiteCompressionGzip is the canonical Content-Encoding token for Gzip.
	WebsiteCompressionGzip = "gzip"

	// DefaultWebsiteCompressionMinBytes is the default minimum object size (1 KiB)
	// eligible for on-the-fly Static Website Hosting compression.
	DefaultWebsiteCompressionMinBytes int64 = 1024

	websiteCompressionGzipLevel = 5
	websiteMaxQValue            = 1000
)

// DefaultWebsiteCompressionEncodings returns a fresh copy of the default server
// encoding preference order (["zstd", "gzip"]).
func DefaultWebsiteCompressionEncodings() []string {
	return []string{WebsiteCompressionZstd, WebsiteCompressionGzip}
}

// WebsiteCompressionConfig configures on-the-fly Static Website Hosting HTTP compression.
//
// A nil Encodings slice defaults to DefaultWebsiteCompressionEncodings() (["zstd", "gzip"]).
// A non-nil empty Encodings slice ([]string{}) disables compression.
// MinBytes sets the minimum object size in bytes eligible for compression; negative values
// (and the zero value WebsiteCompressionConfig{} where Encodings is nil and MinBytes is 0)
// default to DefaultWebsiteCompressionMinBytes (1024). To configure an explicit 0-byte
// threshold, supply a non-nil Encodings slice (for example DefaultWebsiteCompressionEncodings()).
type WebsiteCompressionConfig struct {
	Encodings []string
	MinBytes  int64
}

// ParseWebsiteCompressionEncodings parses a comma-separated --website-compression value.
// "off" (case-insensitive) disables compression by returning a non-nil empty slice.
// Otherwise returns a validated, lowercased, deduplicated ordered subset of "zstd" and "gzip".
func ParseWebsiteCompressionEncodings(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("website compression must not be empty (use \"off\" or a comma-separated subset of zstd,gzip)")
	}
	if strings.EqualFold(trimmed, "off") {
		return []string{}, nil
	}

	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, seg := range parts {
		tok := strings.ToLower(strings.TrimSpace(seg))
		if tok == "" {
			return nil, fmt.Errorf("website compression contains an empty encoding entry in %q", raw)
		}
		if tok == "off" {
			return nil, fmt.Errorf("website compression cannot combine \"off\" with other encodings in %q", raw)
		}
		if !isSupportedWebsiteCompressionEncoding(tok) {
			return nil, fmt.Errorf("unsupported website compression encoding %q (supported: zstd, gzip, off)", tok)
		}
		if _, dup := seen[tok]; dup {
			return nil, fmt.Errorf("duplicate website compression encoding %q in %q", tok, raw)
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out, nil
}

// ValidateWebsiteCompressionEncodings normalizes and validates a slice of server
// website compression encodings. A nil slice defaults to ["zstd", "gzip"], and a
// non-nil empty slice returns a non-nil empty slice (compression disabled).
func ValidateWebsiteCompressionEncodings(encodings []string) ([]string, error) {
	if encodings == nil {
		return DefaultWebsiteCompressionEncodings(), nil
	}
	if len(encodings) == 0 {
		return []string{}, nil
	}

	out := make([]string, 0, len(encodings))
	seen := make(map[string]struct{}, len(encodings))
	for _, raw := range encodings {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			return nil, fmt.Errorf("website compression encoding must not be empty")
		}
		if tok == "off" {
			return nil, fmt.Errorf("website compression encoding \"off\" is not valid in a slice (use an empty slice to disable)")
		}
		if !isSupportedWebsiteCompressionEncoding(tok) {
			return nil, fmt.Errorf("unsupported website compression encoding %q (supported: zstd, gzip)", tok)
		}
		if _, dup := seen[tok]; dup {
			return nil, fmt.Errorf("duplicate website compression encoding %q", tok)
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out, nil
}

func isSupportedWebsiteCompressionEncoding(tok string) bool {
	return tok == WebsiteCompressionZstd || tok == WebsiteCompressionGzip
}

func normalizeWebsiteCompressionConfig(cfg WebsiteCompressionConfig) WebsiteCompressionConfig {
	minBytes := cfg.MinBytes
	if cfg.Encodings == nil {
		if minBytes <= 0 {
			minBytes = DefaultWebsiteCompressionMinBytes
		}
		return WebsiteCompressionConfig{
			Encodings: DefaultWebsiteCompressionEncodings(),
			MinBytes:  minBytes,
		}
	}
	if minBytes < 0 {
		minBytes = DefaultWebsiteCompressionMinBytes
	}
	if len(cfg.Encodings) == 0 {
		return WebsiteCompressionConfig{
			Encodings: []string{},
			MinBytes:  minBytes,
		}
	}

	valid, err := ValidateWebsiteCompressionEncodings(cfg.Encodings)
	if err != nil {
		valid = sanitizeWebsiteCompressionEncodings(cfg.Encodings)
	}
	return WebsiteCompressionConfig{
		Encodings: valid,
		MinBytes:  minBytes,
	}
}

func sanitizeWebsiteCompressionEncodings(encodings []string) []string {
	out := make([]string, 0, len(encodings))
	seen := make(map[string]struct{}, len(encodings))
	for _, raw := range encodings {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if !isSupportedWebsiteCompressionEncoding(tok) {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out
}

type websiteCompressionDecision struct {
	Eligible bool
	Encoding string
}

// selectWebsiteCompression computes the deterministic, metadata-only compression
// decision shared across GET, HEAD, ErrorDocument, and 304 Not Modified responses.
func selectWebsiteCompression(
	cfg WebsiteCompressionConfig,
	h http.Header,
	size int64,
	contentType string,
	persistedContentEncoding string,
	hasRange bool,
) websiteCompressionDecision {
	if !isWebsiteCompressionEligible(cfg, size, contentType, persistedContentEncoding, hasRange) {
		return websiteCompressionDecision{}
	}
	return websiteCompressionDecision{
		Eligible: true,
		Encoding: negotiateWebsiteEncoding(h, cfg.Encodings),
	}
}

func isWebsiteCompressionEligible(
	cfg WebsiteCompressionConfig,
	size int64,
	contentType string,
	persistedContentEncoding string,
	hasRange bool,
) bool {
	if len(cfg.Encodings) == 0 || hasRange || size <= 0 || size < cfg.MinBytes {
		return false
	}
	if strings.TrimSpace(persistedContentEncoding) != "" {
		return false
	}
	return isCompressibleWebsiteMIME(storage.NormalizeContentType(contentType))
}

var compressibleWebsiteMIMETypes = map[string]struct{}{
	"application/javascript":        {},
	"application/ecmascript":        {},
	"application/x-javascript":      {},
	"application/json":              {},
	"application/manifest+json":     {},
	"application/ld+json":           {},
	"application/xml":               {},
	"application/xhtml+xml":         {},
	"application/rss+xml":           {},
	"application/atom+xml":          {},
	"application/wasm":              {},
	"application/x-ndjson":          {},
	"application/yaml":              {},
	"application/x-yaml":            {},
	"application/toml":              {},
	"image/x-icon":                  {},
	"image/vnd.microsoft.icon":      {},
	"font/ttf":                      {},
	"font/otf":                      {},
	"application/vnd.ms-fontobject": {},
}

func isCompressibleWebsiteMIME(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	typePart, subPart, ok := strings.Cut(mediaType, "/")
	if !ok || typePart == "*" || subPart == "*" || !isValidHeaderToken(typePart) || !isValidHeaderToken(subPart) {
		return false
	}
	if typePart == "text" {
		return true
	}
	if (strings.HasSuffix(subPart, "+json") && len(subPart) > len("+json")) ||
		(strings.HasSuffix(subPart, "+xml") && len(subPart) > len("+xml")) {
		return true
	}
	_, allowed := compressibleWebsiteMIMETypes[mediaType]
	return allowed
}

type acceptEncodingPrefs struct {
	hasZstd     bool
	zstdQ       int
	hasGzip     bool
	gzipQ       int
	hasWildcard bool
	wildcardQ   int
	hasIdentity bool
	identityQ   int
}

func (p *acceptEncodingPrefs) explicitQ(enc string) (int, bool) {
	switch enc {
	case WebsiteCompressionZstd:
		return p.zstdQ, p.hasZstd
	case WebsiteCompressionGzip:
		return p.gzipQ, p.hasGzip
	default:
		return 0, false
	}
}

func recordEncodingQ(has *bool, cur *int, q int) {
	if !*has || q == 0 || (*cur > 0 && q > *cur) {
		*has = true
		*cur = q
	}
}

// negotiateWebsiteEncoding implements RFC 9110 §12.5.3 Accept-Encoding negotiation
// over all Accept-Encoding header lines without regexes or per-request map allocations.
// Ties are broken strictly by the configured serverEncodings order.
func negotiateWebsiteEncoding(h http.Header, serverEncodings []string) string {
	if len(serverEncodings) == 0 || len(h) == 0 {
		return ""
	}
	vals := headerValuesCI(h, "Accept-Encoding")
	if len(vals) == 0 {
		return ""
	}

	var prefs acceptEncodingPrefs
	for _, raw := range vals {
		for part := range strings.SplitSeq(raw, ",") {
			coding, q, ok := parseAcceptEncodingEntry(part)
			if !ok {
				continue
			}
			recordAcceptEncoding(&prefs, coding, q)
		}
	}

	bestEnc := ""
	bestQ := 0
	for _, enc := range serverEncodings {
		q := 0
		if eq, ok := prefs.explicitQ(enc); ok {
			q = eq
		} else if prefs.hasWildcard {
			q = prefs.wildcardQ
		}
		if q > bestQ {
			bestQ = q
			bestEnc = enc
		}
	}
	if bestQ == 0 {
		return ""
	}
	identityQ := 0
	if prefs.hasIdentity {
		identityQ = prefs.identityQ
	} else if prefs.hasWildcard {
		identityQ = prefs.wildcardQ
	}
	if identityQ > bestQ {
		return ""
	}
	return bestEnc
}

func recordAcceptEncoding(prefs *acceptEncodingPrefs, coding string, q int) {
	switch coding {
	case WebsiteCompressionZstd:
		recordEncodingQ(&prefs.hasZstd, &prefs.zstdQ, q)
	case WebsiteCompressionGzip:
		recordEncodingQ(&prefs.hasGzip, &prefs.gzipQ, q)
	case "*":
		recordEncodingQ(&prefs.hasWildcard, &prefs.wildcardQ, q)
	case "identity":
		recordEncodingQ(&prefs.hasIdentity, &prefs.identityQ, q)
	}
}

func parseAcceptEncodingEntry(raw string) (coding string, q int, ok bool) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return "", 0, false
	}

	tokenPart, paramPart, hasParams := strings.Cut(entry, ";")
	coding = strings.ToLower(strings.TrimSpace(tokenPart))
	if coding == "" || (coding != "*" && !isValidHeaderToken(coding)) {
		return "", 0, false
	}

	q = websiteMaxQValue
	if !hasParams {
		return coding, q, true
	}

	seenQ := false
	for param := range strings.SplitSeq(paramPart, ";") {
		p := strings.TrimSpace(param)
		if p == "" {
			return "", 0, false
		}
		k, v, hasEq := strings.Cut(p, "=")
		if !hasEq || !isValidHeaderToken(k) {
			return "", 0, false
		}
		if strings.EqualFold(k, "q") {
			if seenQ {
				return "", 0, false
			}
			parsedQ, valid := parseQValue(v)
			if !valid {
				return "", 0, false
			}
			q = parsedQ
			seenQ = true
		}
	}
	return coding, q, true
}

// parseQValue parses an RFC 9110 §12.4.2 quality value in [0, 1] with up to
// 3 fractional digits into integer milli-weights [0, 1000].
func parseQValue(raw string) (int, bool) {
	switch raw {
	case "0", "0.":
		return 0, true
	case "1", "1.", "1.0", "1.00", "1.000":
		return websiteMaxQValue, true
	}
	if !strings.HasPrefix(raw, "0.") || len(raw) < 3 || len(raw) > 5 {
		return 0, false
	}
	frac := raw[2:]
	val := 0
	mult := 100
	for i := range len(frac) {
		c := frac[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		val += int(c-'0') * mult
		mult /= 10
	}
	return val, true
}

func addVaryToken(h http.Header, token string) {
	if h == nil || strings.TrimSpace(token) == "" {
		return
	}
	mergeVaryHeaders(h, []string{token})
}

func formatWebsiteETag(etag string, compressed bool) string {
	quoted := QuoteETag(etag)
	if quoted == "" {
		return ""
	}
	if compressed {
		return "W/" + quoted
	}
	return quoted
}

var (
	websiteZstdEncoderPool sync.Pool
	websiteGzipWriterPool  sync.Pool
)

type websiteCompressor interface {
	io.WriteCloser
	Release()
}

type pooledZstdCompressor struct {
	enc *zstd.Encoder
}

func (c *pooledZstdCompressor) Write(p []byte) (int, error) { return c.enc.Write(p) }
func (c *pooledZstdCompressor) Close() error                { return c.enc.Close() }

func (c *pooledZstdCompressor) Release() {
	if c.enc == nil {
		return
	}
	c.enc.Reset(io.Discard)
	websiteZstdEncoderPool.Put(c.enc)
	c.enc = nil
}

type pooledGzipCompressor struct {
	w *gzip.Writer
}

func (c *pooledGzipCompressor) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *pooledGzipCompressor) Close() error                { return c.w.Close() }

func (c *pooledGzipCompressor) Release() {
	if c.w == nil {
		return
	}
	c.w.Reset(io.Discard)
	websiteGzipWriterPool.Put(c.w)
	c.w = nil
}

func acquireWebsiteCompressor(encoding string, dst io.Writer) (websiteCompressor, error) {
	switch encoding {
	case WebsiteCompressionZstd:
		if v := websiteZstdEncoderPool.Get(); v != nil {
			enc := v.(*zstd.Encoder)
			enc.Reset(dst)
			return &pooledZstdCompressor{enc: enc}, nil
		}
		enc, err := zstd.NewWriter(
			dst,
			zstd.WithEncoderLevel(zstd.SpeedDefault),
			zstd.WithEncoderConcurrency(1),
		)
		if err != nil {
			return nil, fmt.Errorf("create zstd encoder: %w", err)
		}
		return &pooledZstdCompressor{enc: enc}, nil
	case WebsiteCompressionGzip:
		if v := websiteGzipWriterPool.Get(); v != nil {
			w := v.(*gzip.Writer)
			w.Reset(dst)
			return &pooledGzipCompressor{w: w}, nil
		}
		w, err := gzip.NewWriterLevel(dst, websiteCompressionGzipLevel)
		if err != nil {
			return nil, fmt.Errorf("create gzip writer: %w", err)
		}
		return &pooledGzipCompressor{w: w}, nil
	default:
		return nil, fmt.Errorf("unsupported website compression encoding %q", encoding)
	}
}

func compressWebsiteBytes(encoding string, plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	comp, err := acquireWebsiteCompressor(encoding, &buf)
	if err != nil {
		return nil, err
	}
	defer comp.Release()

	if len(plain) > 0 {
		if _, err := comp.Write(plain); err != nil {
			return nil, err
		}
	}
	if err := comp.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// streamCompressedObjectBodyWithIdleTimeout compresses first and any remaining
// bytes from src into w via a pooled encoder while refreshing write deadlines.
// On storage readErr != nil, comp.Close() is intentionally NOT called so no
// valid end-of-frame trailer is written over truncated plaintext; Release()
// resets the encoder to io.Discard before returning it to the pool.
func streamCompressedObjectBodyWithIdleTimeout(
	w http.ResponseWriter,
	encoding string,
	first []byte,
	src io.Reader,
	timeout time.Duration,
) (readErr, writeErr error) {
	iw := newIdleTimeoutWriter(w, timeout)
	defer iw.ClearDeadline()

	comp, err := acquireWebsiteCompressor(encoding, iw)
	if err != nil {
		return err, nil
	}
	defer comp.Release()

	// Commit streamed response headers immediately so net/http uses chunked
	// transfer encoding (omitting Content-Length) even when a >64 KiB payload
	// compresses below Go's internal 2 KiB ResponseWriter buffer.
	if ferr := flushIdleTimeoutHeaders(iw); ferr != nil {
		return nil, ferr
	}

	if len(first) > 0 {
		if _, werr := comp.Write(first); werr != nil {
			return nil, werr
		}
	}
	if src != nil {
		if rerr, werr := copyIntoWebsiteCompressor(comp, src); rerr != nil || werr != nil {
			return rerr, werr
		}
	}
	if cerr := comp.Close(); cerr != nil {
		return nil, cerr
	}
	return nil, nil
}

func flushIdleTimeoutHeaders(iw *idleTimeoutWriter) error {
	if iw.timeout > 0 {
		if derr := iw.rc.SetWriteDeadline(time.Now().Add(iw.timeout)); errors.Is(derr, http.ErrNotSupported) {
			iw.unsupported = true
		}
	}
	if ferr := iw.rc.Flush(); ferr != nil && !errors.Is(ferr, http.ErrNotSupported) {
		return ferr
	}
	return nil
}

func copyIntoWebsiteCompressor(comp io.Writer, src io.Reader) (readErr, writeErr error) {
	buf := make([]byte, 32*1024)
	defer clear(buf)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := comp.Write(buf[:n]); werr != nil {
				return nil, werr
			}
		}
		if errors.Is(rerr, io.EOF) {
			return nil, nil
		}
		if rerr != nil {
			return rerr, nil
		}
	}
}
