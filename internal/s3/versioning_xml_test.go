package s3_test

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
)

func TestParseVersioningConfigurationXML(t *testing.T) {
	t.Parallel()
	happy := []struct {
		name string
		raw  string
		want string
	}{
		{"enabled without namespace", `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`, s3.VersioningStatusEnabled},
		{"suspended with namespace", `<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`, s3.VersioningStatusSuspended},
		{"enabled with MfaDelete Disabled", `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`, s3.VersioningStatusEnabled},
		{"suspended with MfaDelete Disabled", `<VersioningConfiguration><Status>Suspended</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`, s3.VersioningStatusSuspended},
	}
	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseVersioningConfigurationXML(strings.NewReader(tc.raw))
			if err != nil || got != tc.want {
				t.Fatalf("ParseVersioningConfigurationXML = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}

	errCases := []struct {
		name       string
		raw        string
		wantStatus int
		wantCode   string
		wantTarget error
	}{
		{"mfa delete enabled with status", `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>`, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"mfa delete enabled without status", `<VersioningConfiguration><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>`, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"mfa delete disabled without status", `<VersioningConfiguration><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"mfa delete invalid value", `<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Bogus</MfaDelete></VersioningConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"mfa delete lowercase disabled", `<VersioningConfiguration><Status>Enabled</Status><MfaDelete>disabled</MfaDelete></VersioningConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"mfa delete empty element", `<VersioningConfiguration><Status>Enabled</Status><MfaDelete></MfaDelete></VersioningConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"unknown status Disabled", `<VersioningConfiguration><Status>Disabled</Status></VersioningConfiguration>`, http.StatusBadRequest, "IllegalVersioningConfigurationException", s3.ErrIllegalVersioningConfiguration},
		{"lowercase enabled", `<VersioningConfiguration><Status>enabled</Status></VersioningConfiguration>`, http.StatusBadRequest, "IllegalVersioningConfigurationException", s3.ErrIllegalVersioningConfiguration},
		{"empty status element", `<VersioningConfiguration><Status></Status></VersioningConfiguration>`, http.StatusBadRequest, "IllegalVersioningConfigurationException", s3.ErrIllegalVersioningConfiguration},
		{"whitespace padded status", `<VersioningConfiguration><Status> Enabled </Status></VersioningConfiguration>`, http.StatusBadRequest, "IllegalVersioningConfigurationException", s3.ErrIllegalVersioningConfiguration},
		{"missing Status", `<VersioningConfiguration/>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Status", `<VersioningConfiguration><Status>Enabled</Status><Status>Suspended</Status></VersioningConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate MfaDelete", `<VersioningConfiguration><MfaDelete>Enabled</MfaDelete><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"unknown child element", `<VersioningConfiguration><Status>Enabled</Status><Unknown>1</Unknown></VersioningConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
	}
	for _, tc := range errCases {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseVersioningConfigurationXML(strings.NewReader(tc.raw))
			assertS3MappedError(t, err, tc.wantStatus, tc.wantCode, tc.wantTarget)
		})
	}
}

func TestMarshalVersioningConfigurationXMLValidation(t *testing.T) {
	t.Parallel()
	emptyWant := xml.Header + `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></VersioningConfiguration>`
	for _, status := range []string{"", "unversioned"} {
		got, err := s3.MarshalVersioningConfigurationXML(status)
		if err != nil || string(got) != emptyWant {
			t.Fatalf("MarshalVersioningConfigurationXML(%q) = (%q, %v), want %q", status, string(got), err, emptyWant)
		}
	}
	_, err := s3.MarshalVersioningConfigurationXML("Disabled")
	assertS3MappedError(t, err, http.StatusBadRequest, "IllegalVersioningConfigurationException", s3.ErrIllegalVersioningConfiguration)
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
			assertFuzzErrorClean(t, err, map[int][]string{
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
