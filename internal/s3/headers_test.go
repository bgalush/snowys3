package s3_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestExtractObjectHTTPHeaders(t *testing.T) {
	t.Parallel()
	t.Run("extracts all five headers verbatim when non-streaming", func(t *testing.T) {
		h := http.Header{
			"Cache-Control":       {"max-age=3600, public"},
			"Content-Disposition": {`attachment; filename="report.bin"`},
			"Content-Encoding":    {"gzip"},
			"Content-Language":    {"en-US"},
			"Expires":             {"Wed, 21 Oct 2026 07:28:00 GMT"},
		}
		got, err := s3.ExtractObjectHTTPHeaders(h, false)
		if err != nil {
			t.Fatalf("ExtractObjectHTTPHeaders: %v", err)
		}
		if got.CacheControl != "max-age=3600, public" ||
			got.ContentDisposition != `attachment; filename="report.bin"` ||
			got.ContentEncoding != "gzip" ||
			got.ContentLanguage != "en-US" ||
			got.Expires != "Wed, 21 Oct 2026 07:28:00 GMT" {
			t.Fatalf("unexpected extracted headers: %+v", got)
		}
	})

	t.Run("strips aws-chunked framing token", func(t *testing.T) {
		cases := []struct {
			name string
			vals []string
			want string
		}{
			{"only aws-chunked", []string{"aws-chunked"}, ""},
			{"case-insensitive aws-chunked", []string{"AWS-CHUNKED"}, ""},
			{"aws-chunked then gzip", []string{"aws-chunked, gzip"}, "gzip"},
			{"gzip then aws-chunked", []string{"gzip, aws-chunked"}, "gzip"},
			{"deflate and gzip preserved", []string{"deflate, gzip"}, "deflate, gzip"},
			{"multi-header aws-chunked and br", []string{"aws-chunked", "br"}, "br"},
			{"multiple encodings preserved", []string{"aws-chunked, gzip, br"}, "gzip, br"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := http.Header{"Content-Encoding": tc.vals}
				got, err := s3.ExtractObjectHTTPHeaders(h, true)
				if err != nil {
					t.Fatalf("ExtractObjectHTTPHeaders(%v): %v", tc.vals, err)
				}
				if got.ContentEncoding != tc.want {
					t.Fatalf("ContentEncoding = %q, want %q", got.ContentEncoding, tc.want)
				}
			})
		}
	})

	t.Run("rejects control characters", func(t *testing.T) {
		h := http.Header{"Cache-Control": {"no-cache\r\nX-Injected: 1"}}
		_, err := s3.ExtractObjectHTTPHeaders(h, false)
		if !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
}

func TestParseObjectTaggingHeader(t *testing.T) {
	t.Parallel()
	t.Run("absent returns nil map", func(t *testing.T) {
		tags, err := s3.ParseObjectTaggingHeader(http.Header{})
		if err != nil || tags != nil {
			t.Fatalf("got (%v, %v), want (nil, nil)", tags, err)
		}
	})

	t.Run("valid tags parsed and validated", func(t *testing.T) {
		h := http.Header{"X-Amz-Tagging": {"env=prod&team=ml+ops"}}
		tags, err := s3.ParseObjectTaggingHeader(h)
		if err != nil {
			t.Fatalf("ParseObjectTaggingHeader: %v", err)
		}
		if len(tags) != 2 || tags["env"] != "prod" || tags["team"] != "ml ops" {
			t.Fatalf("tags = %v", tags)
		}
	})

	t.Run("rejects multiple x-amz-tagging headers", func(t *testing.T) {
		h := http.Header{"X-Amz-Tagging": {"a=1", "b=2"}}
		_, err := s3.ParseObjectTaggingHeader(h)
		if !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("rejects > 10 object tags with ErrInvalidTag", func(t *testing.T) {
		h := http.Header{"X-Amz-Tagging": {"k1=1&k2=2&k3=3&k4=4&k5=5&k6=6&k7=7&k8=8&k9=9&k10=10&k11=11"}}
		_, err := s3.ParseObjectTaggingHeader(h)
		if !errors.Is(err, s3.ErrInvalidTag) {
			t.Fatalf("err = %v, want ErrInvalidTag", err)
		}
	})
}

func TestParseChecksumModeAndMultipartHeaders(t *testing.T) {
	t.Parallel()
	t.Run("ParseChecksumModeHeader", func(t *testing.T) {
		if ok, err := s3.ParseChecksumModeHeader(http.Header{}); err != nil || ok {
			t.Fatalf("empty = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := s3.ParseChecksumModeHeader(http.Header{"X-Amz-Checksum-Mode": {"ENABLED"}}); err != nil || !ok {
			t.Fatalf("ENABLED = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := s3.ParseChecksumModeHeader(http.Header{"x-amz-checksum-mode": {"enabled"}}); err != nil || !ok {
			t.Fatalf("enabled = (%v, %v), want (true, nil)", ok, err)
		}
		if _, err := s3.ParseChecksumModeHeader(http.Header{"X-Amz-Checksum-Mode": {"DISABLED"}}); !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("DISABLED err = %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("ParseMultipartCreateChecksumHeaders", func(t *testing.T) {
		alg, typ, err := s3.ParseMultipartCreateChecksumHeaders(http.Header{"X-Amz-Checksum-Algorithm": {"CRC32C"}})
		if err != nil || alg != storage.ChecksumCRC32C || typ != storage.ChecksumTypeComposite {
			t.Fatalf("CRC32C default = (%q, %q, %v)", alg, typ, err)
		}
		alg, typ, err = s3.ParseMultipartCreateChecksumHeaders(http.Header{
			"X-Amz-Checksum-Algorithm": {"CRC32C"},
			"X-Amz-Checksum-Type":      {"FULL_OBJECT"},
		})
		if err != nil || alg != storage.ChecksumCRC32C || typ != storage.ChecksumTypeFullObject {
			t.Fatalf("CRC32C FULL_OBJECT = (%q, %q, %v)", alg, typ, err)
		}
		alg, typ, err = s3.ParseMultipartCreateChecksumHeaders(http.Header{"X-Amz-Checksum-Algorithm": {"CRC64NVME"}})
		if err != nil || alg != storage.ChecksumCRC64NVME || typ != storage.ChecksumTypeFullObject {
			t.Fatalf("CRC64NVME default = (%q, %q, %v)", alg, typ, err)
		}
		if _, _, err := s3.ParseMultipartCreateChecksumHeaders(http.Header{
			"X-Amz-Checksum-Algorithm": {"CRC64NVME"},
			"X-Amz-Checksum-Type":      {"COMPOSITE"},
		}); !errors.Is(err, storage.ErrInvalidRequest) {
			t.Fatalf("CRC64NVME+COMPOSITE err = %v, want storage.ErrInvalidRequest", err)
		}
		if _, _, err := s3.ParseMultipartCreateChecksumHeaders(http.Header{
			"X-Amz-Checksum-Algorithm": {"SHA256"},
			"X-Amz-Checksum-Type":      {"FULL_OBJECT"},
		}); !errors.Is(err, storage.ErrInvalidRequest) {
			t.Fatalf("SHA256+FULL_OBJECT err = %v, want storage.ErrInvalidRequest", err)
		}
		if _, _, err := s3.ParseMultipartCreateChecksumHeaders(http.Header{
			"X-Amz-Checksum-Type": {"COMPOSITE"},
		}); !errors.Is(err, storage.ErrInvalidRequest) {
			t.Fatalf("type without alg err = %v, want storage.ErrInvalidRequest", err)
		}
	})

	t.Run("ParseCompleteMultipartChecksumHeaders", func(t *testing.T) {
		alg, val, typ, err := s3.ParseCompleteMultipartChecksumHeaders(http.Header{
			"X-Amz-Checksum-Crc32": {"AAAAAA==-2"},
			"X-Amz-Checksum-Type":  {"COMPOSITE"},
		})
		if err != nil || alg != storage.ChecksumCRC32 || val != "AAAAAA==-2" || typ != storage.ChecksumTypeComposite {
			t.Fatalf("got (%q, %q, %q, %v)", alg, val, typ, err)
		}
		if _, _, _, err := s3.ParseCompleteMultipartChecksumHeaders(http.Header{
			"X-Amz-Checksum-Crc32":  {"AAAAAA=="},
			"X-Amz-Checksum-Sha256": {"BBBBBB=="},
		}); !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("multiple checksum headers err = %v, want ErrInvalidArgument", err)
		}
	})
}
