package server

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// DefaultWebsiteCompression is the default ordered encoding list for Static Website Hosting responses.
	DefaultWebsiteCompression = "zstd,gzip"
	// DefaultWebsiteCompressionMinBytes is the default minimum uncompressed object size eligible for compression.
	DefaultWebsiteCompressionMinBytes int64 = 1024
)

// DefaultWebsiteCompressionEncodings returns a fresh slice of the default ordered
// website compression encodings (["zstd", "gzip"]).
func DefaultWebsiteCompressionEncodings() []string {
	return []string{"zstd", "gzip"}
}

// ParseWebsiteCompressionEncodings parses a comma-separated website compression
// encoding list (or "off") into a normalized slice of encodings in caller order.
// "off" returns a non-nil empty slice ([]string{}).
func ParseWebsiteCompressionEncodings(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf(`invalid website-compression %q: must be "off" or a comma-separated list of zstd, gzip`, raw)
	}

	parts := strings.Split(trimmed, ",")
	if len(parts) == 1 && strings.EqualFold(strings.TrimSpace(parts[0]), "off") {
		return []string{}, nil
	}

	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		token := strings.ToLower(strings.TrimSpace(part))
		switch token {
		case "":
			return nil, fmt.Errorf("invalid website-compression %q: empty encoding segment", raw)
		case "off":
			return nil, fmt.Errorf(`invalid website-compression %q: "off" cannot be combined with other encodings`, raw)
		case "zstd", "gzip":
			if _, dup := seen[token]; dup {
				return nil, fmt.Errorf("invalid website-compression %q: duplicate encoding %q", raw, token)
			}
			seen[token] = struct{}{}
			out = append(out, token)
		default:
			return nil, fmt.Errorf("invalid website-compression %q: unsupported encoding %q (supported: zstd, gzip, or off)", raw, token)
		}
	}
	return out, nil
}

// ValidateWebsiteCompressionConfig normalizes and validates Static Website Hosting
// compression settings. A nil encodings slice resolves to DefaultWebsiteCompressionEncodings(),
// a non-nil empty slice disables compression, and a nil minBytes resolves to
// DefaultWebsiteCompressionMinBytes (1024).
func ValidateWebsiteCompressionConfig(encodings []string, minBytes *int64) ([]string, int64, error) {
	resolvedMin := DefaultWebsiteCompressionMinBytes
	if minBytes != nil {
		if *minBytes < 0 {
			return nil, 0, fmt.Errorf("website-compression-min-bytes must be >= 0, got %d", *minBytes)
		}
		resolvedMin = *minBytes
	}

	if encodings == nil {
		return DefaultWebsiteCompressionEncodings(), resolvedMin, nil
	}
	if len(encodings) == 0 {
		return []string{}, resolvedMin, nil
	}

	out := make([]string, 0, len(encodings))
	seen := make(map[string]struct{}, len(encodings))
	for _, raw := range encodings {
		token := strings.ToLower(strings.TrimSpace(raw))
		switch token {
		case "":
			return nil, 0, errors.New("invalid website-compression: encoding must not be empty")
		case "off":
			return nil, 0, errors.New(`invalid website-compression: "off" is not a valid encoding entry (use empty slice to disable)`)
		case "zstd", "gzip":
			if _, dup := seen[token]; dup {
				return nil, 0, fmt.Errorf("invalid website-compression: duplicate encoding %q", token)
			}
			seen[token] = struct{}{}
			out = append(out, token)
		default:
			return nil, 0, fmt.Errorf("invalid website-compression: unsupported encoding %q (supported: zstd, gzip)", token)
		}
	}
	return out, resolvedMin, nil
}
