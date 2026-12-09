package webhook

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	// CloudEventsSpecVersion is the CloudEvents v1.0 specification version.
	CloudEventsSpecVersion = "1.0"

	// CloudEvents HTTP Binary Content Mode headers.
	HeaderCESpecVersion = "ce-specversion"
	HeaderCEID          = "ce-id"
	HeaderCESource      = "ce-source"
	HeaderCEType        = "ce-type"
	HeaderCETime        = "ce-time"
	HeaderCESubject     = "ce-subject"
)

// CloudEventsMeta carries CloudEvents v1.0 Binary Content Mode metadata for outbound events.
type CloudEventsMeta struct {
	ID      string
	Source  string
	Type    string
	Time    time.Time
	Subject string
}

// SetCloudEventsHeaders writes CloudEvents v1.0 Binary Mode headers onto headers.
// Subject (e.g. an S3 object key) is RFC 3986 percent-encoded so non-ASCII, spaces,
// quotes, and control characters remain safe in HTTP headers.
func SetCloudEventsHeaders(headers http.Header, ce CloudEventsMeta) {
	if headers == nil {
		return
	}
	headers.Set(HeaderCESpecVersion, CloudEventsSpecVersion)
	if ce.ID != "" {
		headers.Set(HeaderCEID, PercentEncodeRFC3986(ce.ID, false))
	}
	if ce.Source != "" {
		headers.Set(HeaderCESource, sanitizeHeaderValue(ce.Source))
	}
	if ce.Type != "" {
		headers.Set(HeaderCEType, sanitizeHeaderValue(ce.Type))
	}
	if !ce.Time.IsZero() {
		headers.Set(HeaderCETime, ce.Time.UTC().Format(time.RFC3339))
	}
	if ce.Subject != "" {
		headers.Set(HeaderCESubject, PercentEncodeRFC3986(ce.Subject, true))
	}
}

// PercentEncodeRFC3986 percent-encodes bytes outside RFC 3986 unreserved characters
// (ALPHA / DIGIT / "-" / "." / "_" / "~"). When preserveSlash is true, "/" is preserved
// unescaped for readable S3 key path subjects.
func PercentEncodeRFC3986(s string, preserveSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isRFC3986Unreserved(c) || (preserveSlash && c == '/') {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func isRFC3986Unreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func sanitizeHeaderValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}
