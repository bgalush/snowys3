package s3_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	awstypes "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/s3"
)

func assertObjectLockError(t *testing.T, err error, wantStatus int, wantCode string, wantTarget error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d %s, got nil", wantStatus, wantCode)
	}
	if !errors.Is(err, wantTarget) {
		t.Fatalf("errors.Is(%v, %v) = false", err, wantTarget)
	}
	mapped := s3.MapError(err)
	if mapped == nil || mapped.Status != wantStatus || mapped.Code != wantCode {
		t.Fatalf("MapError(%v) = %+v, want %d %s", err, mapped, wantStatus, wantCode)
	}
}

func assertObjectLockFuzzError(t *testing.T, err error, allowInvalidArg bool) {
	t.Helper()
	mapped := s3.MapError(err)
	if mapped == nil || mapped.Status != http.StatusBadRequest {
		t.Fatalf("expected 400 error, got %+v (err=%v)", mapped, err)
	}
	okCode := mapped.Code == "MalformedXML" || (allowInvalidArg && (mapped.Code == "InvalidArgument" || mapped.Code == "InvalidRetentionPeriod"))
	if !okCode {
		t.Fatalf("unexpected error code %q (err=%v)", mapped.Code, err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "http://s3.test/bucket", nil)
	s3.WriteError(rec, req, mapped, "LOCKFUZZ")
	var parsed s3.ErrorResponse
	if uErr := xml.Unmarshal(rec.Body.Bytes(), &parsed); uErr != nil {
		t.Fatalf("WriteError produced unparseable XML: %v (body=%q)", uErr, rec.Body.String())
	}
}

func TestParseObjectLockConfigurationXMLHappy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		raw      string
		wantRule *s3.ObjectLockRuleXML
	}{
		{
			name:     "enabled only without namespace",
			raw:      `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`,
			wantRule: nil,
		},
		{
			name: "enabled only with namespace header and comment",
			raw: `<?xml version="1.0" encoding="UTF-8"?>
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <!-- enable object lock -->
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
</ObjectLockConfiguration>`,
			wantRule: nil,
		},
		{
			name: "governance with days",
			raw:  `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`,
			wantRule: &s3.ObjectLockRuleXML{
				DefaultRetention: s3.ObjectLockDefaultRetentionXML{
					Mode: s3.ObjectLockModeGovernance,
					Days: 30,
				},
			},
		},
		{
			name: "compliance with years",
			raw:  `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>7</Years></DefaultRetention></Rule></ObjectLockConfiguration>`,
			wantRule: &s3.ObjectLockRuleXML{
				DefaultRetention: s3.ObjectLockDefaultRetentionXML{
					Mode:  s3.ObjectLockModeCompliance,
					Years: 7,
				},
			},
		},
		{
			name: "max int32 days with whitespace",
			raw:  `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days> 2147483647 </Days></DefaultRetention></Rule></ObjectLockConfiguration>`,
			wantRule: &s3.ObjectLockRuleXML{
				DefaultRetention: s3.ObjectLockDefaultRetentionXML{
					Mode: s3.ObjectLockModeGovernance,
					Days: math.MaxInt32,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseObjectLockConfigurationXML(strings.NewReader(tc.raw))
			if err != nil {
				t.Fatalf("ParseObjectLockConfigurationXML failed: %v", err)
			}
			if got.XMLNS != s3.S3XMLNamespace || got.ObjectLockEnabled != s3.ObjectLockEnabledValue {
				t.Fatalf("unexpected top-level fields: %+v", got)
			}
			if tc.wantRule == nil {
				if got.Rule != nil {
					t.Fatalf("expected nil Rule, got %+v", got.Rule)
				}
				return
			}
			if got.Rule == nil || got.Rule.DefaultRetention != tc.wantRule.DefaultRetention {
				t.Fatalf("got Rule=%+v, want %+v", got.Rule, tc.wantRule)
			}
		})
	}
}

func TestParseObjectLockConfigurationXMLErrors(t *testing.T) {
	t.Parallel()
	oversized := `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><!--` +
		strings.Repeat("x", int(s3.MaxConfigXMLBytes)+32) +
		`--></ObjectLockConfiguration>`
	deep := strings.Repeat("<a>", s3.MaxXMLDepth+3) + strings.Repeat("</a>", s3.MaxXMLDepth+3)

	cases := []struct {
		name       string
		raw        string
		nilReader  bool
		wantCode   string
		wantTarget error
	}{
		{name: "nil reader", nilReader: true, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty body", raw: "", wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "oversized body", raw: oversized, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "invalid utf-8", raw: "\xff<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>", wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "xxe doctype", raw: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ObjectLockConfiguration><ObjectLockEnabled>&xxe;</ObjectLockEnabled></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "deep nesting", raw: deep, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "wrong root element", raw: `<Retention/>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "wrong namespace", raw: `<ObjectLockConfiguration xmlns="http://other.example/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "missing ObjectLockEnabled", raw: `<ObjectLockConfiguration/>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate ObjectLockEnabled", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "ObjectLockEnabled Disabled", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Disabled</ObjectLockEnabled></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "ObjectLockEnabled lowercase", raw: `<ObjectLockConfiguration><ObjectLockEnabled>enabled</ObjectLockEnabled></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "ObjectLockEnabled padded", raw: `<ObjectLockConfiguration><ObjectLockEnabled> Enabled </ObjectLockEnabled></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "unknown top-level child", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Extra>1</Extra></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "stray top-level chardata", raw: `<ObjectLockConfiguration>junk<ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate Rule", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>2</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty Rule", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule/></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "unknown child in Rule", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention><Foo/></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate DefaultRetention", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention><DefaultRetention><Mode>GOVERNANCE</Mode><Days>2</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "missing Mode", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate Mode", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "invalid Mode", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>governance</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "unknown child in DefaultRetention", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><Months>2</Months></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "both Days and Years", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><Years>1</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "neither Days nor Years", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate Days", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><Days>2</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate Years", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>1</Years><Years>2</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "non-integer Days", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>ten</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty Days", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days></Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "overflow int32 Days", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>2147483648</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "zero Days", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>0</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "InvalidRetentionPeriod", wantTarget: s3.ErrInvalidArgument},
		{name: "negative Days", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>-5</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "InvalidRetentionPeriod", wantTarget: s3.ErrInvalidArgument},
		{name: "zero Years", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>0</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "InvalidRetentionPeriod", wantTarget: s3.ErrInvalidArgument},
		{name: "negative Years", raw: `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>-1</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, wantCode: "InvalidRetentionPeriod", wantTarget: s3.ErrInvalidArgument},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.nilReader {
				_, err = s3.ParseObjectLockConfigurationXML(nil)
			} else {
				_, err = s3.ParseObjectLockConfigurationXML(strings.NewReader(tc.raw))
			}
			assertObjectLockError(t, err, http.StatusBadRequest, tc.wantCode, tc.wantTarget)
		})
	}
}

func TestMarshalObjectLockConfigurationXML(t *testing.T) {
	t.Parallel()
	t.Run("enabled without rule", func(t *testing.T) {
		raw, err := s3.MarshalObjectLockConfigurationXML(true, "", 0, 0)
		if err != nil {
			t.Fatalf("MarshalObjectLockConfigurationXML failed: %v", err)
		}
		want := xml.Header + `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`
		if string(raw) != want {
			t.Fatalf("got:\n%s\nwant:\n%s", string(raw), want)
		}
		parsed, err := s3.ParseObjectLockConfigurationXML(bytes.NewReader(raw))
		if err != nil || parsed.ObjectLockEnabled != s3.ObjectLockEnabledValue || parsed.Rule != nil {
			t.Fatalf("round-trip failed: parsed=%+v err=%v", parsed, err)
		}
	})

	t.Run("enabled with governance days", func(t *testing.T) {
		raw, err := s3.MarshalObjectLockConfigurationXML(true, s3.ObjectLockModeGovernance, 14, 0)
		if err != nil {
			t.Fatalf("MarshalObjectLockConfigurationXML failed: %v", err)
		}
		want := xml.Header + `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>14</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
		if string(raw) != want {
			t.Fatalf("got:\n%s\nwant:\n%s", string(raw), want)
		}
		parsed, err := s3.ParseObjectLockConfigurationXML(bytes.NewReader(raw))
		if err != nil || parsed.Rule == nil || parsed.Rule.DefaultRetention.Mode != s3.ObjectLockModeGovernance || parsed.Rule.DefaultRetention.Days != 14 || parsed.Rule.DefaultRetention.Years != 0 {
			t.Fatalf("round-trip failed: parsed=%+v err=%v", parsed, err)
		}
	})

	t.Run("enabled with compliance years", func(t *testing.T) {
		raw, err := s3.MarshalObjectLockConfigurationXML(true, s3.ObjectLockModeCompliance, 0, 5)
		if err != nil {
			t.Fatalf("MarshalObjectLockConfigurationXML failed: %v", err)
		}
		want := xml.Header + `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>5</Years></DefaultRetention></Rule></ObjectLockConfiguration>`
		if string(raw) != want {
			t.Fatalf("got:\n%s\nwant:\n%s", string(raw), want)
		}
		parsed, err := s3.ParseObjectLockConfigurationXML(bytes.NewReader(raw))
		if err != nil || parsed.Rule == nil || parsed.Rule.DefaultRetention.Mode != s3.ObjectLockModeCompliance || parsed.Rule.DefaultRetention.Years != 5 || parsed.Rule.DefaultRetention.Days != 0 {
			t.Fatalf("round-trip failed: parsed=%+v err=%v", parsed, err)
		}
	})

	badCases := []struct {
		name    string
		enabled bool
		mode    string
		days    int
		years   int
	}{
		{name: "disabled", enabled: false},
		{name: "invalid mode", enabled: true, mode: "BOGUS", days: 1},
		{name: "mode without period", enabled: true, mode: s3.ObjectLockModeGovernance},
		{name: "period without mode", enabled: true, days: 1},
		{name: "both days and years", enabled: true, mode: s3.ObjectLockModeGovernance, days: 1, years: 1},
		{name: "negative days", enabled: true, mode: s3.ObjectLockModeGovernance, days: -1},
		{name: "negative years", enabled: true, mode: s3.ObjectLockModeCompliance, years: -2},
	}
	for _, tc := range badCases {
		t.Run("error "+tc.name, func(t *testing.T) {
			_, err := s3.MarshalObjectLockConfigurationXML(tc.enabled, tc.mode, tc.days, tc.years)
			assertObjectLockError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}
}

func TestParseObjectRetentionXMLHappy(t *testing.T) {
	t.Parallel()
	wantUTC := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	wantNano := time.Date(2026, 12, 7, 15, 4, 5, 123456789, time.UTC)

	cases := []struct {
		name        string
		raw         string
		wantMode    string
		wantUntil   *time.Time
		wantIsEmpty bool
	}{
		{
			name:      "governance RFC3339 UTC",
			raw:       `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`,
			wantMode:  s3.ObjectLockModeGovernance,
			wantUntil: &wantUTC,
		},
		{
			name:      "compliance RFC3339Nano UTC",
			raw:       `<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>2026-12-07T15:04:05.123456789Z</RetainUntilDate></Retention>`,
			wantMode:  s3.ObjectLockModeCompliance,
			wantUntil: &wantNano,
		},
		{
			name:      "timezone offset normalized to UTC",
			raw:       `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T05:30:00+05:30</RetainUntilDate></Retention>`,
			wantMode:  s3.ObjectLockModeGovernance,
			wantUntil: &wantUTC,
		},
		{
			name:        "empty self-closing Retention",
			raw:         `<Retention/>`,
			wantIsEmpty: true,
		},
		{
			name:        "empty namespaced Retention with comment",
			raw:         `<?xml version="1.0" encoding="UTF-8"?><Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><!-- clear --></Retention>`,
			wantIsEmpty: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode, retainUntil, isEmpty, err := s3.ParseObjectRetentionXML(strings.NewReader(tc.raw))
			if err != nil {
				t.Fatalf("ParseObjectRetentionXML failed: %v", err)
			}
			if isEmpty != tc.wantIsEmpty || mode != tc.wantMode {
				t.Fatalf("got (mode=%q, isEmpty=%v), want (%q, %v)", mode, isEmpty, tc.wantMode, tc.wantIsEmpty)
			}
			if tc.wantUntil == nil {
				if retainUntil != nil {
					t.Fatalf("expected nil retainUntil, got %v", retainUntil)
				}
				return
			}
			if retainUntil == nil || !retainUntil.Equal(*tc.wantUntil) || retainUntil.Location() != time.UTC {
				t.Fatalf("got retainUntil=%v (loc=%v), want %v UTC", retainUntil, retainUntil.Location(), tc.wantUntil)
			}
		})
	}
}

func TestParseObjectRetentionXMLErrors(t *testing.T) {
	t.Parallel()
	oversized := `<Retention><!--` + strings.Repeat("a", int(s3.MaxConfigXMLBytes)+16) + `--></Retention>`
	deep := strings.Repeat("<a>", s3.MaxXMLDepth+3) + strings.Repeat("</a>", s3.MaxXMLDepth+3)

	cases := []struct {
		name       string
		raw        string
		nilReader  bool
		wantCode   string
		wantTarget error
	}{
		{name: "nil reader", nilReader: true, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty body", raw: "", wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "oversized body", raw: oversized, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "invalid utf-8", raw: "\xff<Retention/>", wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "xxe doctype", raw: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Retention><Mode>&xxe;</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "deep nesting", raw: deep, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "wrong root", raw: `<LegalHold><Status>ON</Status></LegalHold>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "wrong namespace", raw: `<Retention xmlns="http://other.example/"/>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "unknown child", raw: `<Retention><Unknown>1</Unknown></Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "stray chardata", raw: `<Retention>junk</Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "partial Mode only", raw: `<Retention><Mode>GOVERNANCE</Mode></Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "partial RetainUntilDate only", raw: `<Retention><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate Mode", raw: `<Retention><Mode>GOVERNANCE</Mode><Mode>COMPLIANCE</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate RetainUntilDate", raw: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate><RetainUntilDate>2027-12-07T00:00:00Z</RetainUntilDate></Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "invalid Mode", raw: `<Retention><Mode>governance</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty Mode and empty Date", raw: `<Retention><Mode></Mode><RetainUntilDate></RetainUntilDate></Retention>`, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "invalid date text", raw: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>not-a-date</RetainUntilDate></Retention>`, wantCode: "InvalidArgument", wantTarget: s3.ErrInvalidArgument},
		{name: "empty date element", raw: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate></RetainUntilDate></Retention>`, wantCode: "InvalidArgument", wantTarget: s3.ErrInvalidArgument},
		{name: "HTTP date rejected", raw: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>Mon, 07 Dec 2026 00:00:00 GMT</RetainUntilDate></Retention>`, wantCode: "InvalidArgument", wantTarget: s3.ErrInvalidArgument},
		{name: "date without timezone", raw: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T00:00:00</RetainUntilDate></Retention>`, wantCode: "InvalidArgument", wantTarget: s3.ErrInvalidArgument},
		{name: "zero Go time rejected", raw: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>0001-01-01T00:00:00Z</RetainUntilDate></Retention>`, wantCode: "InvalidArgument", wantTarget: s3.ErrInvalidArgument},
		{name: "year overflow via timezone offset", raw: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>9999-12-31T23:00:00-05:00</RetainUntilDate></Retention>`, wantCode: "InvalidArgument", wantTarget: s3.ErrInvalidArgument},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.nilReader {
				_, _, _, err = s3.ParseObjectRetentionXML(nil)
			} else {
				_, _, _, err = s3.ParseObjectRetentionXML(strings.NewReader(tc.raw))
			}
			assertObjectLockError(t, err, http.StatusBadRequest, tc.wantCode, tc.wantTarget)
		})
	}
}

func TestMarshalObjectRetentionXML(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("UTC+2", 2*3600)
	ts := time.Date(2026, 12, 7, 2, 0, 0, 0, loc)

	raw, err := s3.MarshalObjectRetentionXML(s3.ObjectLockModeGovernance, ts)
	if err != nil {
		t.Fatalf("MarshalObjectRetentionXML failed: %v", err)
	}
	want := xml.Header + `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`
	if string(raw) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", string(raw), want)
	}

	mode, parsedTS, isEmpty, err := s3.ParseObjectRetentionXML(bytes.NewReader(raw))
	if err != nil || isEmpty || mode != s3.ObjectLockModeGovernance || parsedTS == nil || !parsedTS.Equal(ts) {
		t.Fatalf("round-trip failed: mode=%q ts=%v isEmpty=%v err=%v", mode, parsedTS, isEmpty, err)
	}

	if _, err := s3.MarshalObjectRetentionXML("INVALID", ts); err == nil {
		t.Fatal("expected error for invalid mode")
	} else {
		assertObjectLockError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
	}
	if _, err := s3.MarshalObjectRetentionXML(s3.ObjectLockModeCompliance, time.Time{}); err == nil {
		t.Fatal("expected error for zero time")
	} else {
		assertObjectLockError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
	}
	if _, err := s3.MarshalObjectRetentionXML(s3.ObjectLockModeCompliance, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("expected error for year > 9999")
	} else {
		assertObjectLockError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
	}
}

func TestParseAndMarshalObjectLegalHoldXML(t *testing.T) {
	t.Parallel()
	for _, status := range []string{s3.ObjectLockLegalHoldOn, s3.ObjectLockLegalHoldOff} {
		t.Run("roundtrip "+status, func(t *testing.T) {
			raw, err := s3.MarshalObjectLegalHoldXML(status)
			if err != nil {
				t.Fatalf("MarshalObjectLegalHoldXML(%q) failed: %v", status, err)
			}
			want := xml.Header + `<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>` + status + `</Status></LegalHold>`
			if string(raw) != want {
				t.Fatalf("got:\n%s\nwant:\n%s", string(raw), want)
			}
			got, err := s3.ParseObjectLegalHoldXML(bytes.NewReader(raw))
			if err != nil || got != status {
				t.Fatalf("ParseObjectLegalHoldXML = (%q, %v), want %q", got, err, status)
			}
		})
	}

	// Without namespace
	got, err := s3.ParseObjectLegalHoldXML(strings.NewReader(`<LegalHold><Status>ON</Status></LegalHold>`))
	if err != nil || got != s3.ObjectLockLegalHoldOn {
		t.Fatalf("without namespace: got (%q, %v), want ON", got, err)
	}

	oversized := `<LegalHold><Status>ON</Status><!--` + strings.Repeat("a", int(s3.MaxConfigXMLBytes)+16) + `--></LegalHold>`
	badXML := []struct {
		name      string
		raw       string
		nilReader bool
	}{
		{name: "nil reader", nilReader: true},
		{name: "empty", raw: ""},
		{name: "oversized", raw: oversized},
		{name: "invalid utf-8", raw: "\xff<LegalHold><Status>ON</Status></LegalHold>"},
		{name: "xxe doctype", raw: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><LegalHold><Status>&xxe;</Status></LegalHold>`},
		{name: "wrong root", raw: `<Retention/>`},
		{name: "wrong namespace", raw: `<LegalHold xmlns="http://other.example/"><Status>ON</Status></LegalHold>`},
		{name: "missing Status", raw: `<LegalHold/>`},
		{name: "duplicate Status", raw: `<LegalHold><Status>ON</Status><Status>OFF</Status></LegalHold>`},
		{name: "unknown child", raw: `<LegalHold><Status>ON</Status><Extra/></LegalHold>`},
		{name: "stray chardata", raw: `<LegalHold>junk<Status>ON</Status></LegalHold>`},
		{name: "lowercase on", raw: `<LegalHold><Status>on</Status></LegalHold>`},
		{name: "padded ON", raw: `<LegalHold><Status> ON </Status></LegalHold>`},
		{name: "empty Status", raw: `<LegalHold><Status></Status></LegalHold>`},
		{name: "invalid value TRUE", raw: `<LegalHold><Status>TRUE</Status></LegalHold>`},
	}

	for _, tc := range badXML {
		t.Run("error "+tc.name, func(t *testing.T) {
			var parseErr error
			if tc.nilReader {
				_, parseErr = s3.ParseObjectLegalHoldXML(nil)
			} else {
				_, parseErr = s3.ParseObjectLegalHoldXML(strings.NewReader(tc.raw))
			}
			assertObjectLockError(t, parseErr, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
		})
	}

	for _, badStatus := range []string{"", "on", "off", "ENABLED", "TRUE"} {
		if _, err := s3.MarshalObjectLegalHoldXML(badStatus); err == nil {
			t.Fatalf("MarshalObjectLegalHoldXML(%q) succeeded, want error", badStatus)
		} else {
			assertObjectLockError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		}
	}
}

func TestParseBucketObjectLockAndBypassGovernanceHeaders(t *testing.T) {
	t.Parallel()
	happy := []struct {
		raw  string
		want bool
	}{
		{raw: "", want: false},
		{raw: "true", want: true},
		{raw: "TRUE", want: true},
		{raw: "True", want: true},
		{raw: " true ", want: true},
		{raw: "false", want: false},
		{raw: "FALSE", want: false},
		{raw: "False", want: false},
		{raw: "\tfalse\t", want: false},
	}
	for _, tc := range happy {
		gotBucket, err := s3.ParseBucketObjectLockHeader(tc.raw)
		if err != nil || gotBucket != tc.want {
			t.Fatalf("ParseBucketObjectLockHeader(%q) = (%v, %v), want (%v, nil)", tc.raw, gotBucket, err, tc.want)
		}
		gotBypass, err := s3.ParseBypassGovernanceHeader(tc.raw)
		if err != nil || gotBypass != tc.want {
			t.Fatalf("ParseBypassGovernanceHeader(%q) = (%v, %v), want (%v, nil)", tc.raw, gotBypass, err, tc.want)
		}
	}

	bad := []string{"   ", "1", "0", "yes", "no", "Enabled", "true\r\n", "true\x00", "\xff"}
	for _, raw := range bad {
		if _, err := s3.ParseBucketObjectLockHeader(raw); err == nil {
			t.Fatalf("ParseBucketObjectLockHeader(%q) succeeded, want error", raw)
		} else {
			assertObjectLockError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		}
		if _, err := s3.ParseBypassGovernanceHeader(raw); err == nil {
			t.Fatalf("ParseBypassGovernanceHeader(%q) succeeded, want error", raw)
		} else {
			assertObjectLockError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		}
	}
}

func TestParseObjectLockWriteHeaders(t *testing.T) {
	t.Parallel()
	wantUTC := time.Date(2027, 1, 15, 12, 30, 0, 0, time.UTC)
	wantNano := time.Date(2027, 1, 15, 12, 30, 0, 500000000, time.UTC)

	t.Run("nil and empty headers", func(t *testing.T) {
		for _, h := range []http.Header{nil, {}} {
			mode, until, hold, err := s3.ParseObjectLockWriteHeaders(h)
			if err != nil || mode != "" || until != nil || hold != "" {
				t.Fatalf("got (%q, %v, %q, %v), want all empty", mode, until, hold, err)
			}
		}
	})

	t.Run("retention and legal hold combined with mixed case header keys", func(t *testing.T) {
		h := http.Header{
			"x-amz-object-lock-mode":              {"COMPLIANCE"},
			"X-AMZ-OBJECT-LOCK-RETAIN-UNTIL-DATE": {"2027-01-15T14:30:00+02:00"},
			"X-Amz-Object-Lock-Legal-Hold":        {"ON"},
		}
		mode, until, hold, err := s3.ParseObjectLockWriteHeaders(h)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if mode != s3.ObjectLockModeCompliance || hold != s3.ObjectLockLegalHoldOn || until == nil || !until.Equal(wantUTC) || until.Location() != time.UTC {
			t.Fatalf("got (%q, %v, %q), want (COMPLIANCE, %v, ON)", mode, until, hold, wantUTC)
		}
	})

	t.Run("retention only with fractional seconds", func(t *testing.T) {
		h := http.Header{}
		h.Set(s3.HeaderObjectLockMode, s3.ObjectLockModeGovernance)
		h.Set(s3.HeaderObjectLockRetainUntilDate, "2027-01-15T12:30:00.5Z")
		mode, until, hold, err := s3.ParseObjectLockWriteHeaders(h)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if mode != s3.ObjectLockModeGovernance || hold != "" || until == nil || !until.Equal(wantNano) {
			t.Fatalf("got (%q, %v, %q), want (GOVERNANCE, %v, \"\")", mode, until, hold, wantNano)
		}
	})

	t.Run("legal hold OFF only", func(t *testing.T) {
		h := http.Header{}
		h.Set(s3.HeaderObjectLockLegalHold, s3.ObjectLockLegalHoldOff)
		mode, until, hold, err := s3.ParseObjectLockWriteHeaders(h)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if mode != "" || until != nil || hold != s3.ObjectLockLegalHoldOff {
			t.Fatalf("got (%q, %v, %q), want (\"\", nil, OFF)", mode, until, hold)
		}
	})

	badHeaders := []struct {
		name string
		h    http.Header
	}{
		{
			name: "mode without date",
			h:    http.Header{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}},
		},
		{
			name: "date without mode",
			h:    http.Header{"X-Amz-Object-Lock-Retain-Until-Date": {"2027-01-15T12:30:00Z"}},
		},
		{
			name: "invalid mode lowercase",
			h: http.Header{
				"X-Amz-Object-Lock-Mode":              {"governance"},
				"X-Amz-Object-Lock-Retain-Until-Date": {"2027-01-15T12:30:00Z"},
			},
		},
		{
			name: "invalid date HTTP format",
			h: http.Header{
				"X-Amz-Object-Lock-Mode":              {"GOVERNANCE"},
				"X-Amz-Object-Lock-Retain-Until-Date": {"Fri, 15 Jan 2027 12:30:00 GMT"},
			},
		},
		{
			name: "zero Go time",
			h: http.Header{
				"X-Amz-Object-Lock-Mode":              {"GOVERNANCE"},
				"X-Amz-Object-Lock-Retain-Until-Date": {"0001-01-01T00:00:00Z"},
			},
		},
		{
			name: "invalid legal hold",
			h:    http.Header{"X-Amz-Object-Lock-Legal-Hold": {"on"}},
		},
		{
			name: "empty mode header",
			h:    http.Header{"X-Amz-Object-Lock-Mode": {""}},
		},
		{
			name: "duplicate mode header mixed case",
			h: http.Header{
				"X-Amz-Object-Lock-Mode":              {"GOVERNANCE"},
				"x-amz-object-lock-mode":              {"COMPLIANCE"},
				"X-Amz-Object-Lock-Retain-Until-Date": {"2027-01-15T12:30:00Z"},
			},
		},
		{
			name: "control character in legal hold",
			h:    http.Header{"X-Amz-Object-Lock-Legal-Hold": {"ON\r\n"}},
		},
		{
			name: "invalid UTF-8 in date",
			h: http.Header{
				"X-Amz-Object-Lock-Mode":              {"GOVERNANCE"},
				"X-Amz-Object-Lock-Retain-Until-Date": {"\xff"},
			},
		},
	}

	for _, tc := range badHeaders {
		t.Run("error "+tc.name, func(t *testing.T) {
			_, _, _, err := s3.ParseObjectLockWriteHeaders(tc.h)
			assertObjectLockError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}
}

// TestObjectLockAWSSDKv2WireInterop verifies end-to-end wire compatibility between
// the Object Lock XML/header codecs and the real aws-sdk-go-v2 S3 client serializer
// and REST-XML deserializer across all Object Lock operations.
func TestObjectLockAWSSDKv2WireInterop(t *testing.T) {
	t.Parallel()
	var (
		storedConfig     s3.ObjectLockConfigXML
		storedRetMode    string
		storedRetUntil   *time.Time
		storedLegalHold  string
		lastBucketLocked bool
		lastBypass       bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case q.Has("object-lock") && r.Method == http.MethodPut:
			cfg, err := s3.ParseObjectLockConfigurationXML(r.Body)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			storedConfig = cfg
			w.WriteHeader(http.StatusOK)

		case q.Has("object-lock") && r.Method == http.MethodGet:
			var mode string
			var days, years int
			if storedConfig.Rule != nil {
				mode = storedConfig.Rule.DefaultRetention.Mode
				days = storedConfig.Rule.DefaultRetention.Days
				years = storedConfig.Rule.DefaultRetention.Years
			}
			body, err := s3.MarshalObjectLockConfigurationXML(storedConfig.ObjectLockEnabled == s3.ObjectLockEnabledValue, mode, days, years)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)

		case q.Has("retention") && r.Method == http.MethodPut:
			bypass, err := s3.ParseBypassGovernanceHeader(r.Header.Get(s3.HeaderBypassGovernanceRetention))
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			lastBypass = bypass
			mode, until, isEmpty, err := s3.ParseObjectRetentionXML(r.Body)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			if isEmpty {
				storedRetMode = ""
				storedRetUntil = nil
			} else {
				storedRetMode = mode
				storedRetUntil = until
			}
			w.WriteHeader(http.StatusOK)

		case q.Has("retention") && r.Method == http.MethodGet:
			body, err := s3.MarshalObjectRetentionXML(storedRetMode, *storedRetUntil)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)

		case q.Has("legal-hold") && r.Method == http.MethodPut:
			status, err := s3.ParseObjectLegalHoldXML(r.Body)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			storedLegalHold = status
			w.WriteHeader(http.StatusOK)

		case q.Has("legal-hold") && r.Method == http.MethodGet:
			body, err := s3.MarshalObjectLegalHoldXML(storedLegalHold)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)

		case r.Method == http.MethodPut && r.URL.Path == "/worm-bucket":
			enabled, err := s3.ParseBucketObjectLockHeader(r.Header.Get(s3.HeaderBucketObjectLockEnabled))
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			lastBucketLocked = enabled
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPut && r.URL.Path == "/worm-bucket/obj.bin":
			mode, until, hold, err := s3.ParseObjectLockWriteHeaders(r.Header)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			storedRetMode = mode
			storedRetUntil = until
			storedLegalHold = hold
			w.Header().Set("ETag", `"d41d8cd98f00b204e9800998ecf8427e"`)
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodHead && r.URL.Path == "/worm-bucket/obj.bin":
			if storedRetMode != "" && storedRetUntil != nil {
				w.Header().Set(s3.HeaderObjectLockMode, storedRetMode)
				w.Header().Set(s3.HeaderObjectLockRetainUntilDate, s3.FormatObjectLockTimestamp(*storedRetUntil))
			}
			if storedLegalHold != "" {
				w.Header().Set(s3.HeaderObjectLockLegalHold, storedLegalHold)
			}
			w.Header().Set("ETag", `"d41d8cd98f00b204e9800998ecf8427e"`)
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodDelete && r.URL.Path == "/worm-bucket/obj.bin":
			bypass, err := s3.ParseBypassGovernanceHeader(r.Header.Get(s3.HeaderBypassGovernanceRetention))
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "LOCKSDK")
				return
			}
			lastBypass = bypass
			w.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := awss3.New(awss3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("AKIA", "SECRET", ""),
	})
	ctx := context.Background()

	// 1. CreateBucket with ObjectLockEnabledForBucket: true
	if _, err := client.CreateBucket(ctx, &awss3.CreateBucketInput{
		Bucket:                     aws.String("worm-bucket"),
		ObjectLockEnabledForBucket: aws.Bool(true),
	}); err != nil {
		t.Fatalf("CreateBucket failed: %v", err)
	}
	if !lastBucketLocked {
		t.Fatal("expected ParseBucketObjectLockHeader to parse true from SDK CreateBucket")
	}

	// 2. PutObjectLockConfiguration / GetObjectLockConfiguration (enabled only, then with Days, then with Years)
	if _, err := client.PutObjectLockConfiguration(ctx, &awss3.PutObjectLockConfigurationInput{
		Bucket: aws.String("worm-bucket"),
		ObjectLockConfiguration: &awstypes.ObjectLockConfiguration{
			ObjectLockEnabled: awstypes.ObjectLockEnabledEnabled,
		},
	}); err != nil {
		t.Fatalf("PutObjectLockConfiguration (enabled only) failed: %v", err)
	}
	getCfg1, err := client.GetObjectLockConfiguration(ctx, &awss3.GetObjectLockConfigurationInput{
		Bucket: aws.String("worm-bucket"),
	})
	if err != nil {
		t.Fatalf("GetObjectLockConfiguration (enabled only) failed: %v", err)
	}
	if getCfg1.ObjectLockConfiguration == nil || getCfg1.ObjectLockConfiguration.ObjectLockEnabled != awstypes.ObjectLockEnabledEnabled || getCfg1.ObjectLockConfiguration.Rule != nil {
		t.Fatalf("unexpected GetObjectLockConfiguration (enabled only): %+v", getCfg1.ObjectLockConfiguration)
	}

	if _, err := client.PutObjectLockConfiguration(ctx, &awss3.PutObjectLockConfigurationInput{
		Bucket: aws.String("worm-bucket"),
		ObjectLockConfiguration: &awstypes.ObjectLockConfiguration{
			ObjectLockEnabled: awstypes.ObjectLockEnabledEnabled,
			Rule: &awstypes.ObjectLockRule{
				DefaultRetention: &awstypes.DefaultRetention{
					Mode: awstypes.ObjectLockRetentionModeGovernance,
					Days: aws.Int32(30),
				},
			},
		},
	}); err != nil {
		t.Fatalf("PutObjectLockConfiguration (days) failed: %v", err)
	}
	getCfg2, err := client.GetObjectLockConfiguration(ctx, &awss3.GetObjectLockConfigurationInput{
		Bucket: aws.String("worm-bucket"),
	})
	if err != nil {
		t.Fatalf("GetObjectLockConfiguration (days) failed: %v", err)
	}
	if getCfg2.ObjectLockConfiguration == nil || getCfg2.ObjectLockConfiguration.Rule == nil || getCfg2.ObjectLockConfiguration.Rule.DefaultRetention == nil {
		t.Fatalf("missing DefaultRetention in %+v", getCfg2.ObjectLockConfiguration)
	}
	dr := getCfg2.ObjectLockConfiguration.Rule.DefaultRetention
	if dr.Mode != awstypes.ObjectLockRetentionModeGovernance || aws.ToInt32(dr.Days) != 30 || dr.Years != nil {
		t.Fatalf("unexpected DefaultRetention: %+v", dr)
	}

	// 3. PutObject with Object Lock headers + HeadObject reading them back
	retainUntil := time.Date(2028, 6, 15, 10, 20, 30, 0, time.UTC)
	if _, err := client.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:                    aws.String("worm-bucket"),
		Key:                       aws.String("obj.bin"),
		Body:                      bytes.NewReader(nil),
		ObjectLockMode:            awstypes.ObjectLockModeCompliance,
		ObjectLockRetainUntilDate: aws.Time(retainUntil),
		ObjectLockLegalHoldStatus: awstypes.ObjectLockLegalHoldStatusOn,
	}); err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	headOut, err := client.HeadObject(ctx, &awss3.HeadObjectInput{
		Bucket: aws.String("worm-bucket"),
		Key:    aws.String("obj.bin"),
	})
	if err != nil {
		t.Fatalf("HeadObject failed: %v", err)
	}
	if headOut.ObjectLockMode != awstypes.ObjectLockModeCompliance ||
		headOut.ObjectLockLegalHoldStatus != awstypes.ObjectLockLegalHoldStatusOn ||
		headOut.ObjectLockRetainUntilDate == nil ||
		!headOut.ObjectLockRetainUntilDate.Equal(retainUntil) {
		t.Fatalf("unexpected HeadObject lock fields: mode=%q until=%v hold=%q",
			headOut.ObjectLockMode, headOut.ObjectLockRetainUntilDate, headOut.ObjectLockLegalHoldStatus)
	}

	// 4. PutObjectRetention / GetObjectRetention + empty <Retention/> clear with BypassGovernanceRetention
	retainUntil2 := time.Date(2029, 1, 2, 3, 4, 5, 250000000, time.UTC)
	if _, err := client.PutObjectRetention(ctx, &awss3.PutObjectRetentionInput{
		Bucket: aws.String("worm-bucket"),
		Key:    aws.String("obj.bin"),
		Retention: &awstypes.ObjectLockRetention{
			Mode:            awstypes.ObjectLockRetentionModeGovernance,
			RetainUntilDate: aws.Time(retainUntil2),
		},
	}); err != nil {
		t.Fatalf("PutObjectRetention failed: %v", err)
	}
	getRet, err := client.GetObjectRetention(ctx, &awss3.GetObjectRetentionInput{
		Bucket: aws.String("worm-bucket"),
		Key:    aws.String("obj.bin"),
	})
	if err != nil {
		t.Fatalf("GetObjectRetention failed: %v", err)
	}
	if getRet.Retention == nil || getRet.Retention.Mode != awstypes.ObjectLockRetentionModeGovernance || getRet.Retention.RetainUntilDate == nil || !getRet.Retention.RetainUntilDate.Equal(retainUntil2) {
		t.Fatalf("unexpected GetObjectRetention: %+v", getRet.Retention)
	}

	if _, err := client.PutObjectRetention(ctx, &awss3.PutObjectRetentionInput{
		Bucket:                    aws.String("worm-bucket"),
		Key:                       aws.String("obj.bin"),
		BypassGovernanceRetention: aws.Bool(true),
		Retention:                 &awstypes.ObjectLockRetention{},
	}); err != nil {
		t.Fatalf("PutObjectRetention clear failed: %v", err)
	}
	if !lastBypass || storedRetMode != "" || storedRetUntil != nil {
		t.Fatalf("expected cleared retention with bypass=true, got bypass=%v mode=%q until=%v", lastBypass, storedRetMode, storedRetUntil)
	}

	// 5. PutObjectLegalHold / GetObjectLegalHold
	if _, err := client.PutObjectLegalHold(ctx, &awss3.PutObjectLegalHoldInput{
		Bucket:    aws.String("worm-bucket"),
		Key:       aws.String("obj.bin"),
		LegalHold: &awstypes.ObjectLockLegalHold{Status: awstypes.ObjectLockLegalHoldStatusOff},
	}); err != nil {
		t.Fatalf("PutObjectLegalHold failed: %v", err)
	}
	getHold, err := client.GetObjectLegalHold(ctx, &awss3.GetObjectLegalHoldInput{
		Bucket: aws.String("worm-bucket"),
		Key:    aws.String("obj.bin"),
	})
	if err != nil {
		t.Fatalf("GetObjectLegalHold failed: %v", err)
	}
	if getHold.LegalHold == nil || getHold.LegalHold.Status != awstypes.ObjectLockLegalHoldStatusOff {
		t.Fatalf("unexpected GetObjectLegalHold: %+v", getHold.LegalHold)
	}

	// 6. DeleteObject with BypassGovernanceRetention: true
	lastBypass = false
	if _, err := client.DeleteObject(ctx, &awss3.DeleteObjectInput{
		Bucket:                    aws.String("worm-bucket"),
		Key:                       aws.String("obj.bin"),
		VersionId:                 aws.String("v1"),
		BypassGovernanceRetention: aws.Bool(true),
	}); err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}
	if !lastBypass {
		t.Fatal("expected ParseBypassGovernanceHeader to parse true from SDK DeleteObject")
	}
}

func FuzzParseObjectLockConfigurationXML(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`),
		[]byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`),
		[]byte(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>5</Years></DefaultRetention></Rule></ObjectLockConfiguration>`),
		[]byte(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>0</Days></DefaultRetention></Rule></ObjectLockConfiguration>`),
		[]byte(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><Years>1</Years></DefaultRetention></Rule></ObjectLockConfiguration>`),
		[]byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ObjectLockConfiguration><ObjectLockEnabled>&xxe;</ObjectLockEnabled></ObjectLockConfiguration>`),
		[]byte(strings.Repeat("<a>", 35) + strings.Repeat("</a>", 35)),
		[]byte(``),
		[]byte("\xff\xfe<ObjectLockConfiguration/>"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		cfg, err := s3.ParseObjectLockConfigurationXML(bytes.NewReader(raw))
		if err != nil {
			assertObjectLockFuzzError(t, err, true)
			return
		}
		if cfg.ObjectLockEnabled != s3.ObjectLockEnabledValue {
			t.Fatalf("unexpected ObjectLockEnabled %q", cfg.ObjectLockEnabled)
		}

		var mode string
		var days, years int
		if cfg.Rule != nil {
			dr := cfg.Rule.DefaultRetention
			if dr.Mode != s3.ObjectLockModeGovernance && dr.Mode != s3.ObjectLockModeCompliance {
				t.Fatalf("invalid decoded DefaultRetention Mode %q", dr.Mode)
			}
			if (dr.Days > 0) == (dr.Years > 0) || dr.Days < 0 || dr.Years < 0 {
				t.Fatalf("invalid decoded DefaultRetention period: days=%d years=%d", dr.Days, dr.Years)
			}
			mode, days, years = dr.Mode, dr.Days, dr.Years
		}

		encoded, mErr := s3.MarshalObjectLockConfigurationXML(true, mode, days, years)
		if mErr != nil {
			t.Fatalf("MarshalObjectLockConfigurationXML failed for parsed config %+v: %v", cfg, mErr)
		}
		rt, rtErr := s3.ParseObjectLockConfigurationXML(bytes.NewReader(encoded))
		if rtErr != nil {
			t.Fatalf("round-trip ParseObjectLockConfigurationXML failed: %v\nxml=%s", rtErr, string(encoded))
		}
		if (rt.Rule == nil) != (cfg.Rule == nil) || (rt.Rule != nil && rt.Rule.DefaultRetention != cfg.Rule.DefaultRetention) {
			t.Fatalf("round-trip mismatch: orig=%+v rt=%+v", cfg, rt)
		}
	})
}

func FuzzParseObjectRetentionXML(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<Retention/>`),
		[]byte(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></Retention>`),
		[]byte(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`),
		[]byte(`<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>2027-01-02T03:04:05.123456Z</RetainUntilDate></Retention>`),
		[]byte(`<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T05:30:00+05:30</RetainUntilDate></Retention>`),
		[]byte(`<Retention><Mode>GOVERNANCE</Mode></Retention>`),
		[]byte(`<Retention><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`),
		[]byte(`<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>0001-01-01T00:00:00Z</RetainUntilDate></Retention>`),
		[]byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Retention><Mode>&xxe;</Mode></Retention>`),
		[]byte(``),
		[]byte("\xff\xfe<Retention/>"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		mode, retainUntil, isEmpty, err := s3.ParseObjectRetentionXML(bytes.NewReader(raw))
		if err != nil {
			assertObjectLockFuzzError(t, err, true)
			return
		}
		if isEmpty {
			if mode != "" || retainUntil != nil {
				t.Fatalf("isEmpty=true must return empty mode and nil retainUntil, got (%q, %v)", mode, retainUntil)
			}
			return
		}
		if mode != s3.ObjectLockModeGovernance && mode != s3.ObjectLockModeCompliance {
			t.Fatalf("invalid decoded retention mode %q", mode)
		}
		if retainUntil == nil || retainUntil.IsZero() || retainUntil.Location() != time.UTC {
			t.Fatalf("invalid decoded retainUntil: %v", retainUntil)
		}

		encoded, mErr := s3.MarshalObjectRetentionXML(mode, *retainUntil)
		if mErr != nil {
			t.Fatalf("MarshalObjectRetentionXML failed for (%q, %v): %v", mode, *retainUntil, mErr)
		}
		rtMode, rtUntil, rtEmpty, rtErr := s3.ParseObjectRetentionXML(bytes.NewReader(encoded))
		if rtErr != nil || rtEmpty || rtMode != mode || rtUntil == nil || !rtUntil.Equal(*retainUntil) {
			t.Fatalf("round-trip mismatch: orig=(%q, %v) rt=(%q, %v, empty=%v, err=%v)", mode, *retainUntil, rtMode, rtUntil, rtEmpty, rtErr)
		}
	})
}

func FuzzParseObjectLegalHoldXML(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<LegalHold><Status>ON</Status></LegalHold>`),
		[]byte(`<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>OFF</Status></LegalHold>`),
		[]byte(`<LegalHold/>`),
		[]byte(`<LegalHold><Status>on</Status></LegalHold>`),
		[]byte(`<LegalHold><Status>ON</Status><Status>OFF</Status></LegalHold>`),
		[]byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><LegalHold><Status>&xxe;</Status></LegalHold>`),
		[]byte(strings.Repeat("<a>", 35) + strings.Repeat("</a>", 35)),
		[]byte(``),
		[]byte("\xff\xfe<LegalHold/>"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		status, err := s3.ParseObjectLegalHoldXML(bytes.NewReader(raw))
		if err != nil {
			assertObjectLockFuzzError(t, err, false)
			return
		}
		if status != s3.ObjectLockLegalHoldOn && status != s3.ObjectLockLegalHoldOff {
			t.Fatalf("invalid decoded legal hold status %q", status)
		}

		encoded, mErr := s3.MarshalObjectLegalHoldXML(status)
		if mErr != nil {
			t.Fatalf("MarshalObjectLegalHoldXML(%q) failed: %v", status, mErr)
		}
		rtStatus, rtErr := s3.ParseObjectLegalHoldXML(bytes.NewReader(encoded))
		if rtErr != nil || rtStatus != status {
			t.Fatalf("round-trip mismatch: orig=%q rt=(%q, %v)", status, rtStatus, rtErr)
		}
	})
}
