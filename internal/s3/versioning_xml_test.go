package s3_test

import (
	"bytes"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/s3"
)

func TestParseVersioningConfigurationXMLHappy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "enabled without namespace",
			raw:  `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`,
			want: s3.VersioningStatusEnabled,
		},
		{
			name: "suspended with namespace and header",
			raw: `<?xml version="1.0" encoding="UTF-8"?>
<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <!-- suspend bucket versioning -->
  <Status>Suspended</Status>
</VersioningConfiguration>`,
			want: s3.VersioningStatusSuspended,
		},
		{
			name: "enabled with MfaDelete Disabled",
			raw:  `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`,
			want: s3.VersioningStatusEnabled,
		},
		{
			name: "suspended with MfaDelete Disabled",
			raw:  `<VersioningConfiguration><Status>Suspended</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`,
			want: s3.VersioningStatusSuspended,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseVersioningConfigurationXML(strings.NewReader(tc.raw))
			if err != nil {
				t.Fatalf("ParseVersioningConfigurationXML failed: %v", err)
			}
			if got != tc.want {
				t.Fatalf("ParseVersioningConfigurationXML = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseVersioningConfigurationXMLErrors(t *testing.T) {
	t.Parallel()
	oversized := `<VersioningConfiguration><Status>` + strings.Repeat("a", int(s3.MaxConfigXMLBytes)+16) + `</Status></VersioningConfiguration>`
	deep := strings.Repeat("<a>", s3.MaxXMLDepth+3) + strings.Repeat("</a>", s3.MaxXMLDepth+3)

	cases := []struct {
		name       string
		raw        string
		nilReader  bool
		wantStatus int
		wantCode   string
		wantTarget error
	}{
		{
			name:       "mfa delete enabled with status",
			raw:        `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>`,
			wantStatus: http.StatusNotImplemented,
			wantCode:   "NotImplemented",
			wantTarget: s3.ErrNotImplemented,
		},
		{
			name:       "mfa delete disabled without status",
			raw:        `<VersioningConfiguration><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "mfa delete invalid value",
			raw:        `<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Bogus</MfaDelete></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "mfa delete lowercase disabled rejected",
			raw:        `<VersioningConfiguration><Status>Enabled</Status><MfaDelete>disabled</MfaDelete></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "mfa delete empty element rejected",
			raw:        `<VersioningConfiguration><Status>Enabled</Status><MfaDelete></MfaDelete></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "mfa delete without status",
			raw:        `<VersioningConfiguration><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>`,
			wantStatus: http.StatusNotImplemented,
			wantCode:   "NotImplemented",
			wantTarget: s3.ErrNotImplemented,
		},
		{
			name:       "unknown status Disabled",
			raw:        `<VersioningConfiguration><Status>Disabled</Status></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "IllegalVersioningConfigurationException",
			wantTarget: s3.ErrIllegalVersioningConfiguration,
		},
		{
			name:       "lowercase enabled rejected",
			raw:        `<VersioningConfiguration><Status>enabled</Status></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "IllegalVersioningConfigurationException",
			wantTarget: s3.ErrIllegalVersioningConfiguration,
		},
		{
			name:       "empty status element rejected",
			raw:        `<VersioningConfiguration><Status></Status></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "IllegalVersioningConfigurationException",
			wantTarget: s3.ErrIllegalVersioningConfiguration,
		},
		{
			name:       "whitespace padded status rejected",
			raw:        `<VersioningConfiguration><Status> Enabled </Status></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "IllegalVersioningConfigurationException",
			wantTarget: s3.ErrIllegalVersioningConfiguration,
		},
		{
			name:       "nil reader",
			nilReader:  true,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "empty body",
			raw:        "",
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "oversized body",
			raw:        oversized,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "invalid utf-8",
			raw:        "\xff<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "xxe doctype rejected",
			raw:        `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><VersioningConfiguration><Status>&xxe;</Status></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "deep nesting rejected",
			raw:        deep,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "wrong root element",
			raw:        `<Tagging><TagSet/></Tagging>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "wrong namespace",
			raw:        `<VersioningConfiguration xmlns="http://other.example/"><Status>Enabled</Status></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "missing Status",
			raw:        `<VersioningConfiguration/>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "duplicate Status",
			raw:        `<VersioningConfiguration><Status>Enabled</Status><Status>Suspended</Status></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "duplicate MfaDelete",
			raw:        `<VersioningConfiguration><MfaDelete>Enabled</MfaDelete><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "unknown child element",
			raw:        `<VersioningConfiguration><Status>Enabled</Status><Unknown>1</Unknown></VersioningConfiguration>`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.nilReader {
				_, err = s3.ParseVersioningConfigurationXML(nil)
			} else {
				_, err = s3.ParseVersioningConfigurationXML(strings.NewReader(tc.raw))
			}
			if err == nil {
				t.Fatalf("ParseVersioningConfigurationXML succeeded, want %d %s", tc.wantStatus, tc.wantCode)
			}
			if !errors.Is(err, tc.wantTarget) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantTarget)
			}
			mapped := s3.MapError(err)
			if mapped == nil || mapped.Status != tc.wantStatus || mapped.Code != tc.wantCode {
				t.Fatalf("MapError(%v) = %+v, want %d %s", err, mapped, tc.wantStatus, tc.wantCode)
			}
		})
	}
}

func TestMarshalVersioningConfigurationXML(t *testing.T) {
	t.Parallel()
	cases := []struct {
		status    string
		wantXML   string
		roundTrip string
	}{
		{
			status:  "",
			wantXML: xml.Header + `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></VersioningConfiguration>`,
		},
		{
			status:  "unversioned",
			wantXML: xml.Header + `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></VersioningConfiguration>`,
		},
		{
			status:    "Enabled",
			wantXML:   xml.Header + `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`,
			roundTrip: "Enabled",
		},
		{
			status:    "enabled",
			wantXML:   xml.Header + `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`,
			roundTrip: "Enabled",
		},
		{
			status:    "Suspended",
			wantXML:   xml.Header + `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`,
			roundTrip: "Suspended",
		},
		{
			status:    "suspended",
			wantXML:   xml.Header + `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`,
			roundTrip: "Suspended",
		},
	}

	for _, tc := range cases {
		t.Run("status_"+tc.status, func(t *testing.T) {
			got, err := s3.MarshalVersioningConfigurationXML(tc.status)
			if err != nil {
				t.Fatalf("MarshalVersioningConfigurationXML(%q): %v", tc.status, err)
			}
			if string(got) != tc.wantXML {
				t.Fatalf("MarshalVersioningConfigurationXML(%q) =\n%s\nwant:\n%s", tc.status, string(got), tc.wantXML)
			}
			if tc.roundTrip != "" {
				parsed, err := s3.ParseVersioningConfigurationXML(bytes.NewReader(got))
				if err != nil || parsed != tc.roundTrip {
					t.Fatalf("round-trip(%q) = (%q, %v), want %q", tc.status, parsed, err, tc.roundTrip)
				}
			}
		})
	}

	if _, err := s3.MarshalVersioningConfigurationXML("Disabled"); !errors.Is(err, s3.ErrIllegalVersioningConfiguration) {
		t.Fatalf("MarshalVersioningConfigurationXML(Disabled) err=%v, want ErrIllegalVersioningConfiguration", err)
	}
}

func TestMarshalListVersionsResultXML(t *testing.T) {
	t.Parallel()
	ts := s3.FormatS3Timestamp(time.Date(2026, 12, 7, 3, 4, 5, 0, time.UTC))
	owner := &s3.Owner{ID: "owner-1", DisplayName: "alice"}

	input := s3.ListVersionsResultXML{
		Name:                "my-bucket",
		Prefix:              "dir/a b/",
		KeyMarker:           "dir/a b/start+1.txt",
		VersionIDMarker:     "ver+raw/id=1",
		NextKeyMarker:       "dir/a b/next+2.txt",
		NextVersionIDMarker: "ver+raw/id=2",
		MaxKeys:             100,
		Delimiter:           "/",
		IsTruncated:         true,
		Versions: []s3.ObjectVersionXML{
			{
				Key:               "dir/a b/file+1.txt",
				VersionID:         "v-latest+1",
				IsLatest:          true,
				LastModified:      ts,
				ETag:              "d41d8cd98f00b204e9800998ecf8427e",
				Size:              42,
				Owner:             owner,
				ChecksumAlgorithm: "SHA256",
			},
			{
				Key:          "dir/a b/file+1.txt",
				VersionID:    "null",
				IsLatest:     false,
				LastModified: ts,
				ETag:         `"abc123"`,
				Size:         10,
				StorageClass: "STANDARD",
			},
		},
		DeleteMarkers: []s3.DeleteMarkerXML{
			{
				Key:          "dir/a b/gone 1.txt",
				VersionID:    "dm+1",
				IsLatest:     true,
				LastModified: ts,
				Owner:        owner,
			},
		},
		CommonPrefixes: []s3.CommonPrefixXML{
			{Prefix: "dir/a b/sub+dir/"},
		},
	}

	t.Run("plain encoding", func(t *testing.T) {
		raw, err := s3.MarshalListVersionsResultXML(input)
		if err != nil {
			t.Fatalf("MarshalListVersionsResultXML: %v", err)
		}
		if !bytes.HasPrefix(raw, []byte(xml.Header)) {
			t.Fatalf("missing xml.Header prefix: %s", raw)
		}
		var parsed s3.ListVersionsResultXML
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("xml.Unmarshal: %v (xml=%s)", err, raw)
		}
		if parsed.XMLNS != s3.S3XMLNamespace {
			t.Fatalf("XMLNS = %q, want %q", parsed.XMLNS, s3.S3XMLNamespace)
		}
		if parsed.Name != "my-bucket" || parsed.Prefix != "dir/a b/" || parsed.KeyMarker != "dir/a b/start+1.txt" ||
			parsed.VersionIDMarker != "ver+raw/id=1" || parsed.NextKeyMarker != "dir/a b/next+2.txt" ||
			parsed.NextVersionIDMarker != "ver+raw/id=2" || parsed.MaxKeys != 100 || parsed.Delimiter != "/" ||
			parsed.EncodingType != "" || !parsed.IsTruncated {
			t.Fatalf("unexpected header fields: %+v", parsed)
		}
		if len(parsed.Versions) != 2 {
			t.Fatalf("len(Versions) = %d, want 2", len(parsed.Versions))
		}
		if parsed.Versions[0].Key != "dir/a b/file+1.txt" || parsed.Versions[0].VersionID != "v-latest+1" ||
			!parsed.Versions[0].IsLatest || parsed.Versions[0].ETag != `"d41d8cd98f00b204e9800998ecf8427e"` ||
			parsed.Versions[0].StorageClass != s3.DefaultStorageClass || parsed.Versions[0].ChecksumAlgorithm != "SHA256" ||
			parsed.Versions[0].Owner == nil || parsed.Versions[0].Owner.ID != "owner-1" {
			t.Fatalf("unexpected Version[0]: %+v", parsed.Versions[0])
		}
		if parsed.Versions[1].IsLatest || parsed.Versions[1].VersionID != "null" || parsed.Versions[1].ETag != `"abc123"` {
			t.Fatalf("unexpected Version[1]: %+v", parsed.Versions[1])
		}
		if len(parsed.DeleteMarkers) != 1 || parsed.DeleteMarkers[0].Key != "dir/a b/gone 1.txt" ||
			parsed.DeleteMarkers[0].VersionID != "dm+1" || !parsed.DeleteMarkers[0].IsLatest ||
			parsed.DeleteMarkers[0].Owner == nil || parsed.DeleteMarkers[0].Owner.DisplayName != "alice" {
			t.Fatalf("unexpected DeleteMarkers: %+v", parsed.DeleteMarkers)
		}
		if len(parsed.CommonPrefixes) != 1 || parsed.CommonPrefixes[0].Prefix != "dir/a b/sub+dir/" {
			t.Fatalf("unexpected CommonPrefixes: %+v", parsed.CommonPrefixes)
		}
	})

	t.Run("encoding-type=url", func(t *testing.T) {
		urlInput := input
		urlInput.EncodingType = "url"
		urlInput.Delimiter = " /+"

		raw, err := s3.MarshalListVersionsResultXML(urlInput)
		if err != nil {
			t.Fatalf("MarshalListVersionsResultXML(url): %v", err)
		}
		var parsed s3.ListVersionsResultXML
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("xml.Unmarshal: %v (xml=%s)", err, raw)
		}
		if parsed.EncodingType != "url" {
			t.Fatalf("EncodingType = %q, want url", parsed.EncodingType)
		}
		if parsed.Prefix != "dir/a%20b/" || parsed.KeyMarker != "dir/a%20b/start%2B1.txt" ||
			parsed.NextKeyMarker != "dir/a%20b/next%2B2.txt" || parsed.Delimiter != "%20/%2B" {
			t.Fatalf("URL encoding mismatch on listing fields: %+v", parsed)
		}
		// VersionId and VersionIdMarker fields must remain unencoded per S3 specification.
		if parsed.VersionIDMarker != "ver+raw/id=1" || parsed.NextVersionIDMarker != "ver+raw/id=2" {
			t.Fatalf("version markers unexpectedly encoded: %q / %q", parsed.VersionIDMarker, parsed.NextVersionIDMarker)
		}
		if parsed.Versions[0].Key != "dir/a%20b/file%2B1.txt" || parsed.Versions[0].VersionID != "v-latest+1" {
			t.Fatalf("unexpected encoded Version[0]: %+v", parsed.Versions[0])
		}
		if parsed.DeleteMarkers[0].Key != "dir/a%20b/gone%201.txt" || parsed.DeleteMarkers[0].VersionID != "dm+1" {
			t.Fatalf("unexpected encoded DeleteMarker[0]: %+v", parsed.DeleteMarkers[0])
		}
		if parsed.CommonPrefixes[0].Prefix != "dir/a%20b/sub%2Bdir/" {
			t.Fatalf("unexpected encoded CommonPrefixes[0]: %+v", parsed.CommonPrefixes[0])
		}
		// Caller input slices must not have been mutated.
		if input.Versions[0].Key != "dir/a b/file+1.txt" || input.Versions[0].ETag != "d41d8cd98f00b204e9800998ecf8427e" {
			t.Fatalf("caller input slice was mutated: %+v", input.Versions[0])
		}
	})

	t.Run("not truncated omits next markers", func(t *testing.T) {
		nonTrunc := input
		nonTrunc.IsTruncated = false
		raw, err := s3.MarshalListVersionsResultXML(nonTrunc)
		if err != nil {
			t.Fatalf("MarshalListVersionsResultXML: %v", err)
		}
		if strings.Contains(string(raw), "<NextKeyMarker>") || strings.Contains(string(raw), "<NextVersionIdMarker>") {
			t.Fatalf("non-truncated response should omit Next* markers: %s", raw)
		}
	})

	t.Run("invalid encoding-type rejected", func(t *testing.T) {
		bad := input
		bad.EncodingType = "base64"
		if _, err := s3.MarshalListVersionsResultXML(bad); !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("MarshalListVersionsResultXML(base64) err=%v, want ErrInvalidArgument", err)
		}
	})
}

func FuzzParseVersioningConfigurationXML(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`),
		[]byte(`<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`),
		[]byte(`<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>`),
		[]byte(`<VersioningConfiguration><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`),
		[]byte(`<VersioningConfiguration><Status>Disabled</Status></VersioningConfiguration>`),
		[]byte(`<VersioningConfiguration/>`),
		[]byte(`<VersioningConfiguration><Status>Enabled</Status><Status>Suspended</Status></VersioningConfiguration>`),
		[]byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><VersioningConfiguration><Status>&xxe;</Status></VersioningConfiguration>`),
		[]byte(strings.Repeat("<a>", 35) + strings.Repeat("</a>", 35)),
		[]byte(``),
		[]byte("\xff\xfe<VersioningConfiguration/>"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		status, err := s3.ParseVersioningConfigurationXML(bytes.NewReader(raw))
		if err != nil {
			assertMappedStatusAndXML(t, err, map[int][]string{
				http.StatusBadRequest:     {"MalformedXML", "IllegalVersioningConfigurationException"},
				http.StatusNotImplemented: {"NotImplemented"},
			})
			return
		}
		if status != s3.VersioningStatusEnabled && status != s3.VersioningStatusSuspended {
			t.Fatalf("ParseVersioningConfigurationXML returned invalid status %q", status)
		}

		marshaled, mErr := s3.MarshalVersioningConfigurationXML(status)
		if mErr != nil {
			t.Fatalf("MarshalVersioningConfigurationXML(%q): %v", status, mErr)
		}
		reparsed, rErr := s3.ParseVersioningConfigurationXML(bytes.NewReader(marshaled))
		if rErr != nil || reparsed != status {
			t.Fatalf("round-trip(%q) = (%q, %v)", status, reparsed, rErr)
		}
	})
}

func TestMarshalListVersionsResultXMLPreservesInterleavedOrder(t *testing.T) {
	t.Parallel()
	doc := s3.ListVersionsResultXML{
		Name:    "ver-bkt",
		MaxKeys: 1000,
		Items: []s3.ListVersionItemXML{
			{
				Version: s3.ObjectVersionXML{
					Key:          "doc.txt",
					VersionID:    "v2",
					IsLatest:     true,
					LastModified: "2026-12-06T23:00:02.000Z",
					ETag:         "bbbb",
					Size:         10,
				},
			},
			{
				IsDeleteMarker: true,
				DeleteMarker: s3.DeleteMarkerXML{
					Key:          "doc.txt",
					VersionID:    "dm1",
					IsLatest:     false,
					LastModified: "2026-12-06T23:00:01.000Z",
				},
			},
			{
				Version: s3.ObjectVersionXML{
					Key:          "doc.txt",
					VersionID:    "v1",
					IsLatest:     false,
					LastModified: "2026-12-06T23:00:00.000Z",
					ETag:         "aaaa",
					Size:         5,
				},
			},
		},
	}

	raw, err := s3.MarshalListVersionsResultXML(doc)
	if err != nil {
		t.Fatalf("MarshalListVersionsResultXML: %v", err)
	}
	xmlStr := string(raw)
	idxV2 := strings.Index(xmlStr, "<VersionId>v2</VersionId>")
	idxDM := strings.Index(xmlStr, "<DeleteMarker><Key>doc.txt</Key><VersionId>dm1</VersionId>")
	idxV1 := strings.Index(xmlStr, "<VersionId>v1</VersionId>")
	if idxV2 < 0 || idxDM < 0 || idxV1 < 0 || idxV2 >= idxDM || idxDM >= idxV1 {
		t.Fatalf("expected interleaved <Version>(v2) < <DeleteMarker>(dm1) < <Version>(v1), got:\n%s", xmlStr)
	}
}
