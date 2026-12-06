package s3

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CORSVaryHeaderValue is the canonical Vary header emitted on S3 CORS responses.
const CORSVaryHeaderValue = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"

const maxCORSRuleIDBytes = 255

// CORSRule represents a single S3 bucket CORS rule, matching both S3 XML <CORSRule>
// and the bucket CORSRules JSON array validated by actions.ValidateCORSRulesJSON.
type CORSRule struct {
	ID             string   `xml:"ID,omitempty" json:"ID,omitempty"`
	AllowedOrigins []string `xml:"AllowedOrigin" json:"AllowedOrigins"`
	AllowedMethods []string `xml:"AllowedMethod" json:"AllowedMethods"`
	AllowedHeaders []string `xml:"AllowedHeader,omitempty" json:"AllowedHeaders,omitempty"`
	ExposeHeaders  []string `xml:"ExposeHeader,omitempty" json:"ExposeHeaders,omitempty"`
	MaxAgeSeconds  *int     `xml:"MaxAgeSeconds,omitempty" json:"MaxAgeSeconds,omitempty"`
}

// ValidateCORSRules validates a non-empty slice of S3 CORS rules (1..100 rules).
func ValidateCORSRules(rules []CORSRule) error {
	if len(rules) < 1 || len(rules) > MaxCORSRules {
		return fmt.Errorf("invalid CORS configuration: must contain between 1 and %d rules", MaxCORSRules)
	}
	for i, rule := range rules {
		if err := validateCORSRule(rule); err != nil {
			return fmt.Errorf("invalid CORSRule[%d]: %w", i, err)
		}
	}
	return nil
}

func validateCORSRule(rule CORSRule) error {
	if len(rule.ID) > maxCORSRuleIDBytes || !utf8.ValidString(rule.ID) || hasCORSControlChar(rule.ID) {
		return errors.New("rule ID must be <= 255 valid UTF-8 bytes without control characters")
	}
	if len(rule.AllowedOrigins) == 0 {
		return errors.New("rule must contain at least one AllowedOrigin")
	}
	for _, origin := range rule.AllowedOrigins {
		if err := validateCORSWildcardPattern(origin, false); err != nil {
			return fmt.Errorf("invalid AllowedOrigin %q: %w", origin, err)
		}
	}
	if len(rule.AllowedMethods) == 0 {
		return errors.New("rule must contain at least one AllowedMethod")
	}
	for _, method := range rule.AllowedMethods {
		if !isValidCORSMethod(method) {
			return fmt.Errorf("unsupported AllowedMethod %q", method)
		}
	}
	for _, hdr := range rule.AllowedHeaders {
		if err := validateCORSWildcardPattern(hdr, true); err != nil {
			return fmt.Errorf("invalid AllowedHeader %q: %w", hdr, err)
		}
	}
	for _, hdr := range rule.ExposeHeaders {
		if hdr == "" || !isValidHeaderToken(hdr) {
			return fmt.Errorf("invalid ExposeHeader %q", hdr)
		}
	}
	if rule.MaxAgeSeconds != nil && *rule.MaxAgeSeconds < 0 {
		return errors.New("negative MaxAgeSeconds is not allowed")
	}
	return nil
}

func isValidCORSMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPut, http.MethodHead, http.MethodPost, http.MethodDelete:
		return true
	default:
		return false
	}
}

func validateCORSWildcardPattern(pattern string, headerTokenOnly bool) error {
	if pattern == "" || !utf8.ValidString(pattern) || hasCORSControlChar(pattern) {
		return errors.New("must be non-empty valid UTF-8 without control characters")
	}
	if strings.Count(pattern, "*") > 1 {
		return errors.New("may contain at most one '*' wildcard character")
	}
	if headerTokenOnly && !isValidHeaderToken(pattern) {
		return errors.New("must be a valid HTTP header token or wildcard pattern")
	}
	return nil
}

// ParseCORSRulesJSON parses a bucket's stored CORSRules JSON string into validated rules.
// An empty string returns (nil, nil), and an empty JSON array "[]" returns ([]CORSRule{}, nil).
func ParseCORSRulesJSON(raw string) ([]CORSRule, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if int64(len(raw)) > MaxConfigXMLBytes {
		return nil, invalidArgError("CORS rules JSON exceeds maximum size of 64 KiB.")
	}
	data := []byte(raw)
	if !utf8.Valid(data) {
		return nil, invalidArgError("CORS rules JSON must be valid UTF-8.")
	}
	if err := validateJSONStructure(data, MaxPolicyJSONDepth, '['); err != nil {
		return nil, invalidArgError("CORS rules must be a valid JSON array of rule objects.")
	}

	var rawRules []*CORSRule
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rawRules); err != nil {
		return nil, invalidArgError("CORS rules JSON contains invalid rule objects.")
	}

	rules := make([]CORSRule, 0, len(rawRules))
	for _, r := range rawRules {
		if r == nil {
			return nil, invalidArgError("CORS rules array must not contain null elements.")
		}
		rules = append(rules, *r)
	}
	if len(rules) == 0 {
		return rules, nil
	}
	if err := ValidateCORSRules(rules); err != nil {
		return nil, invalidArgError(err.Error())
	}
	return rules, nil
}

// MarshalCORSRulesJSON validates rules and serializes them into a compact JSON array
// (<= 64 KiB) compatible with actions.ValidateCORSRulesJSON.
func MarshalCORSRulesJSON(rules []CORSRule) (string, error) {
	if err := ValidateCORSRules(rules); err != nil {
		return "", invalidArgError(err.Error())
	}
	encoded, err := json.Marshal(rules)
	if err != nil {
		return "", fmt.Errorf("marshal CORS rules JSON: %w", err)
	}
	if int64(len(encoded)) > MaxConfigXMLBytes {
		return "", invalidArgError("Serialized CORS rules exceed maximum size of 64 KiB.")
	}
	return string(encoded), nil
}

// CORSPreflightResult holds the outcome of evaluating an unauthenticated S3 OPTIONS preflight.
type CORSPreflightResult struct {
	Allowed    bool
	StatusCode int
	Error      *APIError
	Headers    http.Header
}

// EvaluateCORSPreflightRequest evaluates an HTTP OPTIONS preflight request directly
// against the target bucket's CORS rules without requiring SigV4 authentication.
func EvaluateCORSPreflightRequest(r *http.Request, rules []CORSRule) CORSPreflightResult {
	if r == nil {
		return EvaluateCORSPreflight("", "", nil, rules)
	}
	return EvaluateCORSPreflight(
		r.Header.Get("Origin"),
		r.Header.Get("Access-Control-Request-Method"),
		headerValuesCI(r.Header, "Access-Control-Request-Headers"),
		rules,
	)
}

// EvaluateCORSPreflight evaluates an unauthenticated OPTIONS preflight against rules,
// returning 400 InvalidRequest when Origin or Access-Control-Request-Method is missing/invalid,
// 403 AccessForbidden when no rules exist or no rule matches, and 200 OK with CORS headers
// and Vary on success.
func EvaluateCORSPreflight(origin, reqMethod string, reqHeaderValues []string, rules []CORSRule) CORSPreflightResult {
	headers := make(http.Header)
	headers.Set("Vary", CORSVaryHeaderValue)

	cleanOrigin := strings.TrimSpace(origin)
	if cleanOrigin == "" || !utf8.ValidString(cleanOrigin) || hasCORSControlChar(cleanOrigin) {
		return CORSPreflightResult{
			Allowed:    false,
			StatusCode: http.StatusBadRequest,
			Error:      WrapError(http.StatusBadRequest, "InvalidRequest", "Insufficient information. Origin request header needed.", ErrInvalidRequest),
			Headers:    headers,
		}
	}

	cleanMethod := strings.TrimSpace(reqMethod)
	if cleanMethod == "" || !utf8.ValidString(cleanMethod) || hasCORSControlChar(cleanMethod) {
		return CORSPreflightResult{
			Allowed:    false,
			StatusCode: http.StatusBadRequest,
			Error:      WrapError(http.StatusBadRequest, "InvalidRequest", "Invalid Access-Control-Request-Method.", ErrInvalidRequest),
			Headers:    headers,
		}
	}

	requestedHeaders, err := parseRequestedCORSHeaders(reqHeaderValues)
	if err != nil {
		return CORSPreflightResult{
			Allowed:    false,
			StatusCode: http.StatusBadRequest,
			Error:      WrapError(http.StatusBadRequest, "InvalidRequest", "Invalid Access-Control-Request-Headers.", ErrInvalidRequest),
			Headers:    headers,
		}
	}

	rule, allowOrigin, matched := findMatchingCORSRule(cleanOrigin, cleanMethod, requestedHeaders, rules)
	if !matched {
		return CORSPreflightResult{
			Allowed:    false,
			StatusCode: http.StatusForbidden,
			Error:      WrapError(http.StatusForbidden, "AccessForbidden", "CORSResponse: This CORS request is not allowed.", ErrCORSForbidden),
			Headers:    headers,
		}
	}

	populateCORSResponseHeaders(headers, rule, allowOrigin, requestedHeaders)
	return CORSPreflightResult{
		Allowed:    true,
		StatusCode: http.StatusOK,
		Headers:    headers,
	}
}

// WriteCORSPreflight evaluates an unauthenticated OPTIONS preflight and writes either
// 200 OK (with CORS + Vary headers and empty body) or an S3 XML error (400 / 403).
func WriteCORSPreflight(w http.ResponseWriter, r *http.Request, rules []CORSRule, requestID string) {
	res := EvaluateCORSPreflightRequest(r, rules)
	applyHeadersWithSafeVary(w.Header(), res.Headers)
	if !res.Allowed {
		WriteError(w, r, res.Error, requestID)
		return
	}
	reqID := strings.TrimSpace(requestID)
	if reqID == "" {
		reqID = NewRequestID()
	}
	w.Header().Set("x-amz-request-id", reqID)
	w.WriteHeader(res.StatusCode)
}

// EvaluateCORSHeaders computes the CORS response headers for a normal (non-OPTIONS) S3 request
// carrying Origin. Returns nil when Origin is absent/invalid or no bucket rule matches.
func EvaluateCORSHeaders(origin, method string, rules []CORSRule) http.Header {
	cleanOrigin := strings.TrimSpace(origin)
	cleanMethod := strings.TrimSpace(method)
	if cleanOrigin == "" || cleanMethod == "" || !utf8.ValidString(cleanOrigin) || hasCORSControlChar(cleanOrigin) {
		return nil
	}

	rule, allowOrigin, matched := findMatchingCORSRule(cleanOrigin, cleanMethod, nil, rules)
	if !matched {
		return nil
	}

	headers := make(http.Header)
	headers.Set("Vary", CORSVaryHeaderValue)
	populateCORSResponseHeaders(headers, rule, allowOrigin, nil)
	return headers
}

// ApplyCORSHeaders applies matching CORS headers (and Vary) to w for a normal S3 request
// carrying Origin. Never pairs Access-Control-Allow-Credentials: true with "*".
func ApplyCORSHeaders(w http.ResponseWriter, r *http.Request, rules []CORSRule) bool {
	if w == nil || r == nil {
		return false
	}
	corsHdrs := EvaluateCORSHeaders(r.Header.Get("Origin"), r.Method, rules)
	if corsHdrs == nil {
		return false
	}
	applyHeadersWithSafeVary(w.Header(), corsHdrs)
	return true
}

func populateCORSResponseHeaders(dst http.Header, rule CORSRule, allowOrigin string, requestedHeaders []string) {
	dst.Set("Access-Control-Allow-Origin", allowOrigin)
	dst.Set("Access-Control-Allow-Methods", strings.Join(rule.AllowedMethods, ", "))
	if len(requestedHeaders) > 0 {
		dst.Set("Access-Control-Allow-Headers", strings.Join(requestedHeaders, ", "))
	}
	if len(rule.ExposeHeaders) > 0 {
		dst.Set("Access-Control-Expose-Headers", strings.Join(rule.ExposeHeaders, ", "))
	}
	if rule.MaxAgeSeconds != nil && *rule.MaxAgeSeconds >= 0 {
		dst.Set("Access-Control-Max-Age", strconv.Itoa(*rule.MaxAgeSeconds))
	}
	// Never pair Access-Control-Allow-Credentials: true with wildcard "*".
	if allowOrigin == "*" {
		dst.Del("Access-Control-Allow-Credentials")
	}
}

func applyHeadersWithSafeVary(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Vary") {
			mergeVaryHeaders(dst, vals)
			continue
		}
		dst[k] = append([]string(nil), vals...)
	}
	if dst.Get("Access-Control-Allow-Origin") == "*" {
		dst.Del("Access-Control-Allow-Credentials")
	}
}

func mergeVaryHeaders(dst http.Header, additions []string) {
	var merged []string
	seen := make(map[string]struct{})

	appendTokens := func(values []string) {
		for _, hdr := range values {
			for part := range strings.SplitSeq(hdr, ",") {
				tok := strings.TrimSpace(part)
				if tok == "" {
					continue
				}
				lower := strings.ToLower(tok)
				if _, exists := seen[lower]; exists {
					continue
				}
				seen[lower] = struct{}{}
				merged = append(merged, tok)
			}
		}
	}

	appendTokens(dst.Values("Vary"))
	appendTokens(additions)
	if len(merged) > 0 {
		dst.Set("Vary", strings.Join(merged, ", "))
	}
}

func findMatchingCORSRule(origin, method string, requestedHeaders []string, rules []CORSRule) (CORSRule, string, bool) {
	for _, rule := range rules {
		allowOrigin, originOK := matchCORSOrigin(origin, rule.AllowedOrigins)
		if !originOK {
			continue
		}
		if !matchCORSMethod(method, rule.AllowedMethods) {
			continue
		}
		if !matchCORSHeaders(requestedHeaders, rule.AllowedHeaders) {
			continue
		}
		return rule, allowOrigin, true
	}
	return CORSRule{}, "", false
}

func matchCORSOrigin(origin string, allowed []string) (string, bool) {
	for _, pattern := range allowed {
		if pattern == "*" {
			return "*", true
		}
		if matchCORSWildcard(pattern, origin, false) {
			return origin, true
		}
	}
	return "", false
}

func matchCORSMethod(method string, allowed []string) bool {
	for _, m := range allowed {
		if m == method {
			return true
		}
	}
	return false
}

func matchCORSHeaders(requested, allowed []string) bool {
	if len(requested) == 0 {
		return true
	}
	if len(allowed) == 0 {
		return false
	}
	for _, reqHdr := range requested {
		if !matchesAnyCORSHeader(reqHdr, allowed) {
			return false
		}
	}
	return true
}

func matchesAnyCORSHeader(reqHdr string, allowed []string) bool {
	for _, pattern := range allowed {
		if matchCORSWildcard(pattern, reqHdr, true) {
			return true
		}
	}
	return false
}

func matchCORSWildcard(pattern, value string, caseInsensitive bool) bool {
	if pattern == "" || value == "" || strings.Count(pattern, "*") > 1 {
		return false
	}
	if pattern == "*" {
		return true
	}
	p, v := pattern, value
	if caseInsensitive {
		p = strings.ToLower(p)
		v = strings.ToLower(v)
	}
	prefix, suffix, hasStar := strings.Cut(p, "*")
	if !hasStar {
		return p == v
	}
	return len(v) >= len(prefix)+len(suffix) &&
		strings.HasPrefix(v, prefix) &&
		strings.HasSuffix(v, suffix)
}

func parseRequestedCORSHeaders(rawValues []string) ([]string, error) {
	var out []string
	seen := make(map[string]struct{})
	for _, raw := range rawValues {
		if !utf8.ValidString(raw) || hasCORSControlChar(raw) {
			return nil, errors.New("control character in Access-Control-Request-Headers")
		}
		for part := range strings.SplitSeq(raw, ",") {
			name := strings.TrimSpace(part)
			if name == "" {
				continue
			}
			if !isValidHeaderToken(name) {
				return nil, fmt.Errorf("invalid header token %q", name)
			}
			lower := strings.ToLower(name)
			if _, dup := seen[lower]; dup {
				continue
			}
			seen[lower] = struct{}{}
			out = append(out, name)
		}
	}
	return out, nil
}

func hasCORSControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}
