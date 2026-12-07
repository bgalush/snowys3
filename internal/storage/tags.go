package storage

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxObjectTags     = 10
	MaxBucketTags     = 50
	MaxTagKeyLength   = 128
	MaxTagValueLength = 256

	TaggingDirectiveCopy    = "COPY"
	TaggingDirectiveReplace = "REPLACE"
)

// ValidateTag validates a single S3 tag key and value against AWS S3 rules:
// key length 1..128 Unicode characters, value length 0..256 Unicode characters,
// and valid S3 tag charset (Unicode letters, Unicode numbers, ASCII space, and + - = . _ : / @).
func ValidateTag(key, value string) error {
	if !utf8.ValidString(key) {
		return fmt.Errorf("%w: tag key is not valid UTF-8", ErrInvalidTag)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: tag value is not valid UTF-8", ErrInvalidTag)
	}
	keyLen := utf8.RuneCountInString(key)
	if keyLen < 1 || keyLen > MaxTagKeyLength {
		return fmt.Errorf("%w: tag key length %d must be between 1 and %d", ErrInvalidTag, keyLen, MaxTagKeyLength)
	}
	valLen := utf8.RuneCountInString(value)
	if valLen > MaxTagValueLength {
		return fmt.Errorf("%w: tag value length %d exceeds maximum %d", ErrInvalidTag, valLen, MaxTagValueLength)
	}
	for _, r := range key {
		if !isValidTagRune(r) {
			return fmt.Errorf("%w: tag key contains invalid character %q", ErrInvalidTag, r)
		}
	}
	for _, r := range value {
		if !isValidTagRune(r) {
			return fmt.Errorf("%w: tag value contains invalid character %q", ErrInvalidTag, r)
		}
	}
	return nil
}

func isValidTagRune(r rune) bool {
	switch r {
	case ' ', '+', '-', '=', '.', '_', ':', '/', '@':
		return true
	default:
		return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.Is(unicode.Zs, r)
	}
}

// ValidateObjectTags validates an object tag map (max 10 tags, valid keys and values).
func ValidateObjectTags(tags map[string]string) error {
	if len(tags) > MaxObjectTags {
		return fmt.Errorf("%w: object tag count %d exceeds maximum %d", ErrInvalidTag, len(tags), MaxObjectTags)
	}
	for k, v := range tags {
		if err := ValidateTag(k, v); err != nil {
			return err
		}
	}
	return nil
}

// ValidateBucketTags validates a bucket tag map (max 50 tags, valid keys and values).
func ValidateBucketTags(tags map[string]string) error {
	if len(tags) > MaxBucketTags {
		return fmt.Errorf("%w: bucket tag count %d exceeds maximum %d", ErrInvalidTag, len(tags), MaxBucketTags)
	}
	for k, v := range tags {
		if err := ValidateTag(k, v); err != nil {
			return err
		}
	}
	return nil
}

// ParseTaggingQuery parses a URL-query-encoded x-amz-tagging header value
// (e.g. "k1=v1&k2=v2"), rejecting malformed escapes, empty segments, duplicate keys,
// invalid characters/lengths, and tag sets exceeding MaxObjectTags.
func ParseTaggingQuery(raw string) (map[string]string, error) {
	if raw == "" {
		return map[string]string{}, nil
	}

	out := make(map[string]string)
	for part := range strings.SplitSeq(raw, "&") {
		if part == "" {
			return nil, fmt.Errorf("%w: empty tag entry in tagging header", ErrInvalidTag)
		}
		rawKey, rawVal, hasEq := strings.Cut(part, "=")
		if !hasEq {
			return nil, fmt.Errorf("%w: missing '=' in tagging entry", ErrInvalidTag)
		}
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid URL encoding in tag key: %w", ErrInvalidTag, err)
		}
		val, err := url.QueryUnescape(rawVal)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid URL encoding in tag value: %w", ErrInvalidTag, err)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: duplicate tag key %q", ErrInvalidTag, key)
		}
		if err := ValidateTag(key, val); err != nil {
			return nil, err
		}
		out[key] = val
		if len(out) > MaxObjectTags {
			return nil, fmt.Errorf("%w: object tag count exceeds maximum %d", ErrInvalidTag, MaxObjectTags)
		}
	}
	return out, nil
}

// ParseTaggingDirective parses an x-amz-tagging-directive value ("", "COPY", or "REPLACE").
// Empty defaults to COPY (replace=false).
func ParseTaggingDirective(raw string) (bool, error) {
	switch strings.TrimSpace(raw) {
	case "", TaggingDirectiveCopy:
		return false, nil
	case TaggingDirectiveReplace:
		return true, nil
	default:
		return false, fmt.Errorf("%w: invalid tagging directive %q", ErrInvalidArgument, raw)
	}
}

// EncodeTagsJSON encodes a tag map to a canonical JSON object string ("{}" when empty).
func EncodeTagsJSON(tags map[string]string) (string, error) {
	if len(tags) == 0 {
		return "{}", nil
	}
	raw, err := json.Marshal(tags)
	if err != nil {
		return "", fmt.Errorf("encode tags json: %w", err)
	}
	return string(raw), nil
}

// DecodeTagsJSON decodes a JSON object string into a non-nil tag map.
func DecodeTagsJSON(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return map[string]string{}, nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, fmt.Errorf("decode tags json: %w", err)
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}
