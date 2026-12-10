package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

const (
	// MaxCORSRules is the S3 upper bound on CORS rules per bucket.
	MaxCORSRules = 100

	// MaxCORSRulesBytes caps serialized CORS rules JSON stored in bucket metadata.
	MaxCORSRulesBytes = 64 << 10

	maxCORSRuleIDBytes = 255
)

// CORSRule represents a single S3 bucket CORS rule, shared between S3 XML <CORSRule>
// and the Control-Plane Bucket.cors_rules JSON array.
type CORSRule struct {
	ID             string   `xml:"ID,omitempty" json:"ID,omitempty" yaml:"id,omitempty"`
	AllowedOrigins []string `xml:"AllowedOrigin" json:"AllowedOrigins" yaml:"allowed_origins"`
	AllowedMethods []string `xml:"AllowedMethod" json:"AllowedMethods" yaml:"allowed_methods"`
	AllowedHeaders []string `xml:"AllowedHeader,omitempty" json:"AllowedHeaders,omitempty" yaml:"allowed_headers,omitempty"`
	ExposeHeaders  []string `xml:"ExposeHeader,omitempty" json:"ExposeHeaders,omitempty" yaml:"expose_headers,omitempty"`
	MaxAgeSeconds  *int     `xml:"MaxAgeSeconds,omitempty" json:"MaxAgeSeconds,omitempty" yaml:"max_age_seconds,omitempty"`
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

// EncodeCORSRulesJSON validates rules and serializes them into a compact JSON array
// (<= 64 KiB). An empty slice encodes to "" (unset).
func EncodeCORSRulesJSON(rules []CORSRule) (string, error) {
	if len(rules) == 0 {
		return "", nil
	}
	if err := ValidateCORSRules(rules); err != nil {
		return "", fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
	}
	encoded, err := json.Marshal(rules)
	if err != nil {
		return "", fmt.Errorf("marshal CORS rules JSON: %w", err)
	}
	if len(encoded) > MaxCORSRulesBytes {
		return "", fmt.Errorf("%w: serialized CORS rules exceed maximum size of 64 KiB", ErrInvalidArgument)
	}
	return string(encoded), nil
}

// DecodeCORSRulesJSON parses a stored buckets.cors_rules JSON string into validated rules.
// An empty string or "[]" returns an empty non-nil slice ([]CORSRule{}, nil).
func DecodeCORSRulesJSON(raw string) ([]CORSRule, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []CORSRule{}, nil
	}
	if len(raw) > MaxCORSRulesBytes {
		return nil, fmt.Errorf("%w: CORS rules JSON exceeds maximum size of 64 KiB", ErrInvalidArgument)
	}
	if !utf8.ValidString(raw) {
		return nil, fmt.Errorf("%w: CORS rules JSON must be valid UTF-8", ErrInvalidArgument)
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("%w: CORS rules JSON must be a JSON array", ErrInvalidArgument)
	}

	var rawRules []*CORSRule
	dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rawRules); err != nil {
		return nil, fmt.Errorf("%w: CORS rules JSON contains invalid rule objects", ErrInvalidArgument)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing data in CORS rules JSON", ErrInvalidArgument)
	}

	rules := make([]CORSRule, 0, len(rawRules))
	for _, r := range rawRules {
		if r == nil {
			return nil, fmt.Errorf("%w: CORS rules array must not contain null elements", ErrInvalidArgument)
		}
		rules = append(rules, *r)
	}
	if len(rules) == 0 {
		return rules, nil
	}
	if err := ValidateCORSRules(rules); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidArgument, err.Error())
	}
	return rules, nil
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
		if hdr == "" || !isValidCORSHeaderToken(hdr) {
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
	if headerTokenOnly && !isValidCORSHeaderToken(pattern) {
		return errors.New("must be a valid HTTP header token or wildcard pattern")
	}
	return nil
}

func isValidCORSHeaderToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isCORSHTTPTChar(c) {
			return false
		}
	}
	return true
}

func isCORSHTTPTChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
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
