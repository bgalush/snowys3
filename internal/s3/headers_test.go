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
		want := s3.ObjectHTTPHeaders{
			CacheControl:       "max-age=3600, public",
			ContentDisposition: `attachment; filename="report.bin"`,
			ContentEncoding:    "gzip",
			ContentLanguage:    "en-US",
			Expires:            "Wed, 21 Oct 2026 07:28:00 GMT",
		}
		if got != want {
			t.Fatalf("extracted headers = %+v, want %+v", got, want)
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
				got, err := s3.ExtractObjectHTTPHeaders(http.Header{"Content-Encoding": tc.vals}, true)
				if err != nil || got.ContentEncoding != tc.want {
					t.Fatalf("ExtractObjectHTTPHeaders(%v) = (%q, %v), want (%q, nil)", tc.vals, got.ContentEncoding, err, tc.want)
				}
			})
		}
	})

	t.Run("rejects control characters", func(t *testing.T) {
		_, err := s3.ExtractObjectHTTPHeaders(http.Header{"Cache-Control": {"no-cache\r\nX-Injected: 1"}}, false)
		if !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("err = %v, want ErrInvalidArgument", err)
		}
	})
}

func TestParseObjectTaggingHeader(t *testing.T) {
	t.Parallel()
	if tags, err := s3.ParseObjectTaggingHeader(http.Header{}); err != nil || tags != nil {
		t.Fatalf("absent = (%v, %v), want (nil, nil)", tags, err)
	}
	tags, err := s3.ParseObjectTaggingHeader(http.Header{"X-Amz-Tagging": {"env=prod&team=ml+ops"}})
	if err != nil || len(tags) != 2 || tags["env"] != "prod" || tags["team"] != "ml ops" {
		t.Fatalf("valid = (%v, %v)", tags, err)
	}
	for _, tc := range []struct {
		name string
		vals []string
		want error
	}{
		{"multiple headers", []string{"a=1", "b=2"}, s3.ErrInvalidArgument},
		{"> 10 object tags", []string{"k1=1&k2=2&k3=3&k4=4&k5=5&k6=6&k7=7&k8=8&k9=9&k10=10&k11=11"}, s3.ErrInvalidTag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s3.ParseObjectTaggingHeader(http.Header{"X-Amz-Tagging": tc.vals}); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseChecksumModeAndMultipartHeaders(t *testing.T) {
	t.Parallel()
	t.Run("ParseChecksumModeHeader", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			h       http.Header
			wantOK  bool
			wantErr error
		}{
			{"empty", http.Header{}, false, nil},
			{"ENABLED", http.Header{"X-Amz-Checksum-Mode": {"ENABLED"}}, true, nil},
			{"lowercase enabled", http.Header{"x-amz-checksum-mode": {"enabled"}}, true, nil},
			{"DISABLED rejected", http.Header{"X-Amz-Checksum-Mode": {"DISABLED"}}, false, s3.ErrInvalidArgument},
		} {
			ok, err := s3.ParseChecksumModeHeader(tc.h)
			if !errors.Is(err, tc.wantErr) || ok != tc.wantOK {
				t.Fatalf("%s: got (%v, %v), want (%v, %v)", tc.name, ok, err, tc.wantOK, tc.wantErr)
			}
		}
	})

	t.Run("ParseMultipartCreateChecksumHeaders", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			h        http.Header
			wantAlg  storage.ChecksumAlgorithm
			wantType storage.ChecksumType
			wantErr  error
		}{
			{"CRC32C default", http.Header{"X-Amz-Checksum-Algorithm": {"CRC32C"}}, storage.ChecksumCRC32C, storage.ChecksumTypeComposite, nil},
			{"CRC32C FULL_OBJECT", http.Header{"X-Amz-Checksum-Algorithm": {"CRC32C"}, "X-Amz-Checksum-Type": {"FULL_OBJECT"}}, storage.ChecksumCRC32C, storage.ChecksumTypeFullObject, nil},
			{"CRC64NVME default", http.Header{"X-Amz-Checksum-Algorithm": {"CRC64NVME"}}, storage.ChecksumCRC64NVME, storage.ChecksumTypeFullObject, nil},
			{"CRC64NVME COMPOSITE rejected", http.Header{"X-Amz-Checksum-Algorithm": {"CRC64NVME"}, "X-Amz-Checksum-Type": {"COMPOSITE"}}, "", "", storage.ErrInvalidRequest},
			{"SHA256 FULL_OBJECT rejected", http.Header{"X-Amz-Checksum-Algorithm": {"SHA256"}, "X-Amz-Checksum-Type": {"FULL_OBJECT"}}, "", "", storage.ErrInvalidRequest},
			{"type without algorithm rejected", http.Header{"X-Amz-Checksum-Type": {"COMPOSITE"}}, "", "", storage.ErrInvalidRequest},
		} {
			alg, typ, err := s3.ParseMultipartCreateChecksumHeaders(tc.h)
			if !errors.Is(err, tc.wantErr) || alg != tc.wantAlg || typ != tc.wantType {
				t.Fatalf("%s: got (%q, %q, %v), want (%q, %q, %v)", tc.name, alg, typ, err, tc.wantAlg, tc.wantType, tc.wantErr)
			}
		}
	})

	t.Run("ParseCompleteMultipartChecksumHeaders", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			h        http.Header
			wantAlg  storage.ChecksumAlgorithm
			wantVal  string
			wantType storage.ChecksumType
			wantErr  error
		}{
			{"CRC32 composite", http.Header{"X-Amz-Checksum-Crc32": {"AAAAAA==-2"}, "X-Amz-Checksum-Type": {"COMPOSITE"}}, storage.ChecksumCRC32, "AAAAAA==-2", storage.ChecksumTypeComposite, nil},
			{"multiple checksum headers", http.Header{"X-Amz-Checksum-Crc32": {"AAAAAA=="}, "X-Amz-Checksum-Sha256": {"BBBBBB=="}}, "", "", "", s3.ErrInvalidArgument},
		} {
			alg, val, typ, err := s3.ParseCompleteMultipartChecksumHeaders(tc.h)
			if !errors.Is(err, tc.wantErr) || alg != tc.wantAlg || val != tc.wantVal || typ != tc.wantType {
				t.Fatalf("%s: got (%q, %q, %q, %v), want (%q, %q, %q, %v)", tc.name, alg, val, typ, err, tc.wantAlg, tc.wantVal, tc.wantType, tc.wantErr)
			}
		}
	})
}
