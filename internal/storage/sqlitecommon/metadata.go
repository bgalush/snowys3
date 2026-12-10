package sqlitecommon

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go.laravel.com/date"
)

// ObjectHTTPHeaders groups the 6 standard S3 HTTP response-header metadata fields
// persisted on `objects` and `multipart_uploads` rows.
type ObjectHTTPHeaders struct {
	CacheControl            string
	ContentDisposition      string
	ContentEncoding         string
	ContentLanguage         string
	Expires                 string
	WebsiteRedirectLocation string
}

// EncodeUserMetadata marshals normalized user metadata into a JSON object string.
func EncodeUserMetadata(meta map[string]string) (string, error) {
	if len(meta) == 0 {
		return "{}", nil
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("encode user metadata: %w", err)
	}
	return string(b), nil
}

// DecodeUserMetadata unmarshals a JSON object string into a user metadata map.
func DecodeUserMetadata(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" || raw == "{}" {
		return map[string]string{}, nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("decode user metadata: %w", err)
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}

// OptionalStringPtr returns nil for empty strings or a pointer to a copy of s.
func OptionalStringPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

// DerefString returns "" for nil pointers or the dereferenced string value.
func DerefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// NowUTC returns the current UTC time from the context clock (honoring test time freezes).
func NowUTC(ctx context.Context) time.Time {
	return date.Now(ctx).UTC()
}
