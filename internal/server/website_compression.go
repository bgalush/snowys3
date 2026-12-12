package server

import (
	"fmt"

	"github.com/bgalush/snowys3/internal/s3"
)

const (
	// DefaultWebsiteCompression is the default ordered encoding list for Static Website Hosting responses.
	DefaultWebsiteCompression = s3.WebsiteCompressionZstd + "," + s3.WebsiteCompressionGzip
	// DefaultWebsiteCompressionMinBytes is the default minimum uncompressed object size eligible for compression.
	DefaultWebsiteCompressionMinBytes int64 = s3.DefaultWebsiteCompressionMinBytes
)

// DefaultWebsiteCompressionEncodings returns a fresh slice of the default ordered
// website compression encodings (["zstd", "gzip"]).
func DefaultWebsiteCompressionEncodings() []string {
	return s3.DefaultWebsiteCompressionEncodings()
}

// ParseWebsiteCompressionEncodings parses a comma-separated website compression
// encoding list (or "off") into a normalized slice of encodings in caller order.
// "off" returns a non-nil empty slice ([]string{}).
func ParseWebsiteCompressionEncodings(raw string) ([]string, error) {
	return s3.ParseWebsiteCompressionEncodings(raw)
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

	resolvedEnc, err := s3.ValidateWebsiteCompressionEncodings(encodings)
	if err != nil {
		return nil, 0, err
	}
	return resolvedEnc, resolvedMin, nil
}
