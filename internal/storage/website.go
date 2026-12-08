package storage

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxWebsiteRoutingRules is the maximum number of RoutingRule entries permitted in an S3 WebsiteConfiguration.
	MaxWebsiteRoutingRules = 50
	// MaxWebsiteRedirectLocationBytes is the maximum UTF-8 byte length for x-amz-website-redirect-location.
	MaxWebsiteRedirectLocationBytes = 2048
	// maxWebsiteKeyBytes matches S3's 1024-byte object key limit.
	maxWebsiteKeyBytes = 1024
	// maxWebsiteHostBytes caps redirect hostname length.
	maxWebsiteHostBytes = 255
)

// WebsiteConfig holds an S3 bucket's Static Website Hosting (?website) configuration.
// A nil *WebsiteConfig on Bucket (empty string in SQLite) represents an unset configuration
// (404 NoSuchWebsiteConfiguration).
type WebsiteConfig struct {
	IndexDocument         *WebsiteIndexDocument `json:"index_document,omitempty" yaml:"index_document,omitempty"`
	ErrorDocument         *WebsiteErrorDocument `json:"error_document,omitempty" yaml:"error_document,omitempty"`
	RedirectAllRequestsTo *WebsiteRedirectAll   `json:"redirect_all_requests_to,omitempty" yaml:"redirect_all_requests_to,omitempty"`
	RoutingRules          []WebsiteRoutingRule  `json:"routing_rules,omitempty" yaml:"routing_rules,omitempty"`
}

// WebsiteIndexDocument specifies the default index document suffix (e.g. "index.html").
type WebsiteIndexDocument struct {
	Suffix string `json:"suffix" yaml:"suffix"`
}

// WebsiteErrorDocument specifies the object key served when a 4xx error occurs (e.g. "404.html").
type WebsiteErrorDocument struct {
	Key string `json:"key" yaml:"key"`
}

// WebsiteRedirectAll redirects every website request to another host and optional protocol.
type WebsiteRedirectAll struct {
	HostName string `json:"host_name" yaml:"host_name"`
	Protocol string `json:"protocol,omitempty" yaml:"protocol,omitempty"`
}

// WebsiteRoutingRule defines a conditional redirect rule evaluated in declaration order.
type WebsiteRoutingRule struct {
	Condition *WebsiteRoutingRuleCondition `json:"condition,omitempty" yaml:"condition,omitempty"`
	Redirect  WebsiteRoutingRuleRedirect   `json:"redirect" yaml:"redirect"`
}

// WebsiteRoutingRuleCondition specifies when a WebsiteRoutingRule matches.
type WebsiteRoutingRuleCondition struct {
	KeyPrefixEquals             string `json:"key_prefix_equals,omitempty" yaml:"key_prefix_equals,omitempty"`
	HttpErrorCodeReturnedEquals string `json:"http_error_code_returned_equals,omitempty" yaml:"http_error_code_returned_equals,omitempty"`
}

// WebsiteRoutingRuleRedirect describes how a matching request is redirected.
type WebsiteRoutingRuleRedirect struct {
	Protocol             string  `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	HostName             string  `json:"host_name,omitempty" yaml:"host_name,omitempty"`
	ReplaceKeyPrefixWith *string `json:"replace_key_prefix_with,omitempty" yaml:"replace_key_prefix_with,omitempty"`
	ReplaceKeyWith       *string `json:"replace_key_with,omitempty" yaml:"replace_key_with,omitempty"`
	HttpRedirectCode     string  `json:"http_redirect_code,omitempty" yaml:"http_redirect_code,omitempty"`
}

// Clone returns a deep copy of w, or nil when w is nil.
func (w *WebsiteConfig) Clone() *WebsiteConfig {
	if w == nil {
		return nil
	}
	cp := &WebsiteConfig{}
	if w.IndexDocument != nil {
		idx := *w.IndexDocument
		cp.IndexDocument = &idx
	}
	if w.ErrorDocument != nil {
		ed := *w.ErrorDocument
		cp.ErrorDocument = &ed
	}
	if w.RedirectAllRequestsTo != nil {
		ra := *w.RedirectAllRequestsTo
		cp.RedirectAllRequestsTo = &ra
	}
	if len(w.RoutingRules) > 0 {
		cp.RoutingRules = make([]WebsiteRoutingRule, len(w.RoutingRules))
		for i, rule := range w.RoutingRules {
			r := WebsiteRoutingRule{
				Redirect: WebsiteRoutingRuleRedirect{
					Protocol:         rule.Redirect.Protocol,
					HostName:         rule.Redirect.HostName,
					HttpRedirectCode: rule.Redirect.HttpRedirectCode,
				},
			}
			if rule.Condition != nil {
				cond := *rule.Condition
				r.Condition = &cond
			}
			if rule.Redirect.ReplaceKeyPrefixWith != nil {
				v := *rule.Redirect.ReplaceKeyPrefixWith
				r.Redirect.ReplaceKeyPrefixWith = &v
			}
			if rule.Redirect.ReplaceKeyWith != nil {
				v := *rule.Redirect.ReplaceKeyWith
				r.Redirect.ReplaceKeyWith = &v
			}
			cp.RoutingRules[i] = r
		}
	}
	return cp
}

// ValidateWebsiteConfig strictly validates cfg against AWS S3 Static Website Hosting rules,
// rejecting conflicting modes, invalid protocols/redirect codes, >50 routing rules,
// and CRLF/control characters.
func ValidateWebsiteConfig(cfg WebsiteConfig) error {
	if cfg.RedirectAllRequestsTo != nil {
		if cfg.IndexDocument != nil || cfg.ErrorDocument != nil || len(cfg.RoutingRules) > 0 {
			return NewS3Error(ErrInvalidArgument, "RedirectAllRequestsTo cannot be combined with IndexDocument, ErrorDocument, or RoutingRules.")
		}
		if err := validateWebsiteHostName(cfg.RedirectAllRequestsTo.HostName, true, "RedirectAllRequestsTo.HostName"); err != nil {
			return err
		}
		if err := validateWebsiteProtocol(cfg.RedirectAllRequestsTo.Protocol, "RedirectAllRequestsTo.Protocol"); err != nil {
			return err
		}
		return nil
	}

	if cfg.IndexDocument == nil {
		return NewS3Error(ErrInvalidArgument, "IndexDocument or RedirectAllRequestsTo must be specified.")
	}
	suffix := cfg.IndexDocument.Suffix
	if suffix == "" || strings.Contains(suffix, "/") || !utf8.ValidString(suffix) || hasWebsiteControlChar(suffix) || len(suffix) > maxWebsiteKeyBytes {
		return NewS3Error(ErrInvalidArgument, "IndexDocument Suffix must be non-empty and must not contain '/' or control characters.")
	}

	if cfg.ErrorDocument != nil {
		key := cfg.ErrorDocument.Key
		if key == "" || !utf8.ValidString(key) || hasWebsiteControlChar(key) || len(key) > maxWebsiteKeyBytes {
			return NewS3Error(ErrInvalidArgument, "ErrorDocument Key must be non-empty and must not contain control characters.")
		}
	}

	if len(cfg.RoutingRules) > MaxWebsiteRoutingRules {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRules cannot contain more than %d rules.", MaxWebsiteRoutingRules))
	}

	for i, rule := range cfg.RoutingRules {
		if err := validateWebsiteRoutingRule(i, rule); err != nil {
			return err
		}
	}
	return nil
}

func validateWebsiteRoutingRule(idx int, rule WebsiteRoutingRule) error {
	if rule.Condition != nil {
		if !utf8.ValidString(rule.Condition.KeyPrefixEquals) || hasWebsiteControlChar(rule.Condition.KeyPrefixEquals) || len(rule.Condition.KeyPrefixEquals) > maxWebsiteKeyBytes {
			return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Condition.KeyPrefixEquals is invalid.", idx))
		}
		if rule.Condition.HttpErrorCodeReturnedEquals != "" {
			if err := validateWebsiteErrorCode(rule.Condition.HttpErrorCodeReturnedEquals, idx); err != nil {
				return err
			}
		}
	}

	red := rule.Redirect
	if err := validateWebsiteProtocol(red.Protocol, fmt.Sprintf("RoutingRule[%d].Redirect.Protocol", idx)); err != nil {
		return err
	}
	if err := validateWebsiteHostName(red.HostName, false, fmt.Sprintf("RoutingRule[%d].Redirect.HostName", idx)); err != nil {
		return err
	}
	if red.ReplaceKeyPrefixWith != nil && red.ReplaceKeyWith != nil {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Redirect cannot specify both ReplaceKeyPrefixWith and ReplaceKeyWith.", idx))
	}
	if red.ReplaceKeyPrefixWith != nil {
		v := *red.ReplaceKeyPrefixWith
		if !utf8.ValidString(v) || hasWebsiteControlChar(v) || len(v) > MaxWebsiteRedirectLocationBytes {
			return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Redirect.ReplaceKeyPrefixWith contains invalid characters or exceeds limit.", idx))
		}
	}
	if red.ReplaceKeyWith != nil {
		v := *red.ReplaceKeyWith
		if !utf8.ValidString(v) || hasWebsiteControlChar(v) || len(v) > MaxWebsiteRedirectLocationBytes {
			return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Redirect.ReplaceKeyWith contains invalid characters or exceeds limit.", idx))
		}
	}
	if red.HttpRedirectCode != "" {
		switch red.HttpRedirectCode {
		case "301", "302", "303", "307", "308":
		default:
			return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Redirect.HttpRedirectCode must be one of 301, 302, 303, 307, or 308.", idx))
		}
	}
	if red.Protocol == "" && red.HostName == "" && red.ReplaceKeyPrefixWith == nil && red.ReplaceKeyWith == nil && red.HttpRedirectCode == "" {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Redirect must specify at least one redirect attribute.", idx))
	}
	return nil
}

func validateWebsiteErrorCode(raw string, idx int) error {
	if len(raw) != 3 {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Condition.HttpErrorCodeReturnedEquals must be a 4xx or 5xx HTTP status code.", idx))
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Condition.HttpErrorCodeReturnedEquals must be a 4xx or 5xx HTTP status code.", idx))
		}
	}
	code, err := strconv.Atoi(raw)
	if err != nil || code < 400 || code >= 600 {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("RoutingRule[%d].Condition.HttpErrorCodeReturnedEquals must be a 4xx or 5xx HTTP status code.", idx))
	}
	return nil
}

func validateWebsiteProtocol(raw, field string) error {
	switch raw {
	case "", "http", "https":
		return nil
	default:
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("%s must be 'http' or 'https'.", field))
	}
}

func validateWebsiteHostName(raw string, required bool, field string) error {
	if raw == "" {
		if required {
			return NewS3Error(ErrInvalidArgument, fmt.Sprintf("%s is required.", field))
		}
		return nil
	}
	if len(raw) > maxWebsiteHostBytes || !utf8.ValidString(raw) || hasWebsiteControlChar(raw) {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("%s contains invalid characters or exceeds limit.", field))
	}
	if strings.ContainsAny(raw, " \t/?#@\\") || strings.Contains(raw, "://") {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("%s must be a valid hostname without scheme, path, or whitespace.", field))
	}
	return nil
}

// ValidateWebsiteRedirectLocation validates a per-object x-amz-website-redirect-location
// value per AWS S3: empty (unset), or starting with "/", "http://", or "https://",
// <= 2048 bytes, valid UTF-8, and free of CRLF/control characters.
func ValidateWebsiteRedirectLocation(loc string) error {
	if loc == "" {
		return nil
	}
	if len(loc) > MaxWebsiteRedirectLocationBytes {
		return NewS3Error(ErrInvalidArgument, "The website redirect location exceeds the maximum allowed length of 2048 bytes.")
	}
	if !utf8.ValidString(loc) || hasWebsiteControlChar(loc) {
		return NewS3Error(ErrInvalidArgument, "The website redirect location contains invalid characters.")
	}
	if !strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "http://") && !strings.HasPrefix(loc, "https://") {
		return NewS3Error(ErrInvalidArgument, "The website redirect location must have prefix of 'http://', 'https://' or '/'.")
	}
	return nil
}

func hasWebsiteControlChar(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// EncodeWebsiteConfigJSON serializes cfg into compact JSON for persistence in
// buckets.website_config, returning "" when cfg is nil (unset).
func EncodeWebsiteConfigJSON(cfg *WebsiteConfig) (string, error) {
	if cfg == nil {
		return "", nil
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("encode website config json: %w", err)
	}
	return string(b), nil
}

// DecodeWebsiteConfigJSON decodes a buckets.website_config column value.
// An empty or whitespace-only string decodes to (nil, nil) (unset).
func DecodeWebsiteConfigJSON(raw string) (*WebsiteConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var cfg WebsiteConfig
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return nil, fmt.Errorf("decode website config json: %w", err)
	}
	return &cfg, nil
}
