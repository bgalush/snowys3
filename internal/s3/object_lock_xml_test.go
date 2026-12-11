package s3_test

import (
	"bytes"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/s3"
)

func TestParseObjectLockConfigurationXML(t *testing.T) {
	t.Parallel()
	happy := []struct {
		name     string
		raw      string
		wantRule *s3.ObjectLockRuleXML
	}{
		{"enabled without namespace", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`, nil},
		{"enabled with namespace and comment", `<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><!-- enable --><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`, nil},
		{"governance with days", `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, &s3.ObjectLockRuleXML{DefaultRetention: s3.ObjectLockDefaultRetentionXML{Mode: s3.ObjectLockModeGovernance, Days: 30}}},
		{"compliance with years", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>7</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, &s3.ObjectLockRuleXML{DefaultRetention: s3.ObjectLockDefaultRetentionXML{Mode: s3.ObjectLockModeCompliance, Years: 7}}},
		{"max int32 days with whitespace", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days> 2147483647 </Days></DefaultRetention></Rule></ObjectLockConfiguration>`, &s3.ObjectLockRuleXML{DefaultRetention: s3.ObjectLockDefaultRetentionXML{Mode: s3.ObjectLockModeGovernance, Days: math.MaxInt32}}},
	}
	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseObjectLockConfigurationXML(strings.NewReader(tc.raw))
			if err != nil {
				t.Fatalf("ParseObjectLockConfigurationXML failed: %v", err)
			}
			if got.XMLNS != s3.S3XMLNamespace || got.ObjectLockEnabled != s3.ObjectLockEnabledValue {
				t.Fatalf("unexpected top-level fields: %+v", got)
			}
			if (tc.wantRule == nil) != (got.Rule == nil) || (tc.wantRule != nil && got.Rule.DefaultRetention != tc.wantRule.DefaultRetention) {
				t.Fatalf("got Rule=%+v, want %+v", got.Rule, tc.wantRule)
			}
		})
	}

	errCases := []struct {
		name       string
		raw        string
		wantCode   string
		wantTarget error
	}{
		{"missing ObjectLockEnabled", `<ObjectLockConfiguration/>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate ObjectLockEnabled", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"ObjectLockEnabled Disabled", `<ObjectLockConfiguration><ObjectLockEnabled>Disabled</ObjectLockEnabled></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"ObjectLockEnabled lowercase", `<ObjectLockConfiguration><ObjectLockEnabled>enabled</ObjectLockEnabled></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"ObjectLockEnabled padded", `<ObjectLockConfiguration><ObjectLockEnabled> Enabled </ObjectLockEnabled></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"unknown top-level child", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Extra>1</Extra></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"stray top-level chardata", `<ObjectLockConfiguration>junk<ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Rule", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>2</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"empty Rule", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule/></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"unknown child in Rule", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention><Foo/></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate DefaultRetention", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention><DefaultRetention><Mode>GOVERNANCE</Mode><Days>2</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"missing Mode", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Mode", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"invalid Mode", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>governance</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"unknown child in DefaultRetention", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><Months>2</Months></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"both Days and Years", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><Years>1</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"neither Days nor Years", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Days", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><Days>2</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Years", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>1</Years><Years>2</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"non-integer Days", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>ten</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"empty Days", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days></Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"overflow int32 Days", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>2147483648</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "MalformedXML", s3.ErrMalformedXML},
		{"zero Days", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>0</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "InvalidRetentionPeriod", s3.ErrInvalidArgument},
		{"negative Days", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>-5</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "InvalidRetentionPeriod", s3.ErrInvalidArgument},
		{"zero Years", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>0</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, "InvalidRetentionPeriod", s3.ErrInvalidArgument},
		{"negative Years", `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>-1</Years></DefaultRetention></Rule></ObjectLockConfiguration>`, "InvalidRetentionPeriod", s3.ErrInvalidArgument},
	}
	for _, tc := range errCases {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseObjectLockConfigurationXML(strings.NewReader(tc.raw))
			assertS3MappedError(t, err, http.StatusBadRequest, tc.wantCode, tc.wantTarget)
		})
	}
}

func TestParseObjectRetentionXML(t *testing.T) {
	t.Parallel()
	wantUTC := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	wantNano := time.Date(2026, 12, 7, 15, 4, 5, 123456789, time.UTC)

	happy := []struct {
		name        string
		raw         string
		wantMode    string
		wantUntil   *time.Time
		wantIsEmpty bool
	}{
		{"governance RFC3339 UTC", `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`, s3.ObjectLockModeGovernance, &wantUTC, false},
		{"compliance RFC3339Nano UTC", `<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>2026-12-07T15:04:05.123456789Z</RetainUntilDate></Retention>`, s3.ObjectLockModeCompliance, &wantNano, false},
		{"timezone offset normalized to UTC", `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T05:30:00+05:30</RetainUntilDate></Retention>`, s3.ObjectLockModeGovernance, &wantUTC, false},
		{"empty self-closing Retention", `<Retention/>`, "", nil, true},
		{"empty namespaced Retention", `<?xml version="1.0" encoding="UTF-8"?><Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><!-- clear --></Retention>`, "", nil, true},
	}
	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			mode, until, isEmpty, err := s3.ParseObjectRetentionXML(strings.NewReader(tc.raw))
			if err != nil || isEmpty != tc.wantIsEmpty || mode != tc.wantMode {
				t.Fatalf("got (%q, %v, %v, %v), want (%q, %v, %v, nil)", mode, until, isEmpty, err, tc.wantMode, tc.wantUntil, tc.wantIsEmpty)
			}
			if (tc.wantUntil == nil) != (until == nil) || (tc.wantUntil != nil && (!until.Equal(*tc.wantUntil) || until.Location() != time.UTC)) {
				t.Fatalf("got retainUntil=%v, want %v UTC", until, tc.wantUntil)
			}
		})
	}

	errCases := []struct {
		name       string
		raw        string
		wantCode   string
		wantTarget error
	}{
		{"unknown child", `<Retention><Unknown>1</Unknown></Retention>`, "MalformedXML", s3.ErrMalformedXML},
		{"stray chardata", `<Retention>junk</Retention>`, "MalformedXML", s3.ErrMalformedXML},
		{"partial Mode only", `<Retention><Mode>GOVERNANCE</Mode></Retention>`, "MalformedXML", s3.ErrMalformedXML},
		{"partial RetainUntilDate only", `<Retention><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Mode", `<Retention><Mode>GOVERNANCE</Mode><Mode>COMPLIANCE</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate RetainUntilDate", `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate><RetainUntilDate>2027-12-07T00:00:00Z</RetainUntilDate></Retention>`, "MalformedXML", s3.ErrMalformedXML},
		{"invalid Mode", `<Retention><Mode>governance</Mode><RetainUntilDate>2026-12-07T00:00:00Z</RetainUntilDate></Retention>`, "MalformedXML", s3.ErrMalformedXML},
		{"empty Mode and empty Date", `<Retention><Mode></Mode><RetainUntilDate></RetainUntilDate></Retention>`, "MalformedXML", s3.ErrMalformedXML},
		{"invalid date text", `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>not-a-date</RetainUntilDate></Retention>`, "InvalidArgument", s3.ErrInvalidArgument},
		{"empty date element", `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate></RetainUntilDate></Retention>`, "InvalidArgument", s3.ErrInvalidArgument},
		{"HTTP date rejected", `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>Mon, 07 Dec 2026 00:00:00 GMT</RetainUntilDate></Retention>`, "InvalidArgument", s3.ErrInvalidArgument},
		{"date without timezone", `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2026-12-07T00:00:00</RetainUntilDate></Retention>`, "InvalidArgument", s3.ErrInvalidArgument},
		{"zero Go time rejected", `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>0001-01-01T00:00:00Z</RetainUntilDate></Retention>`, "InvalidArgument", s3.ErrInvalidArgument},
		{"year overflow via timezone offset", `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>9999-12-31T23:00:00-05:00</RetainUntilDate></Retention>`, "InvalidArgument", s3.ErrInvalidArgument},
	}
	for _, tc := range errCases {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, _, _, err := s3.ParseObjectRetentionXML(strings.NewReader(tc.raw))
			assertS3MappedError(t, err, http.StatusBadRequest, tc.wantCode, tc.wantTarget)
		})
	}
}

func TestParseObjectLegalHoldXML(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>ON</Status></LegalHold>`, s3.ObjectLockLegalHoldOn},
		{`<LegalHold><Status>OFF</Status></LegalHold>`, s3.ObjectLockLegalHoldOff},
	} {
		got, err := s3.ParseObjectLegalHoldXML(strings.NewReader(tc.raw))
		if err != nil || got != tc.want {
			t.Fatalf("ParseObjectLegalHoldXML(%s) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
	}

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"missing Status", `<LegalHold/>`},
		{"duplicate Status", `<LegalHold><Status>ON</Status><Status>OFF</Status></LegalHold>`},
		{"unknown child", `<LegalHold><Status>ON</Status><Extra/></LegalHold>`},
		{"stray chardata", `<LegalHold>junk<Status>ON</Status></LegalHold>`},
		{"lowercase on", `<LegalHold><Status>on</Status></LegalHold>`},
		{"padded ON", `<LegalHold><Status> ON </Status></LegalHold>`},
		{"empty Status", `<LegalHold><Status></Status></LegalHold>`},
		{"invalid value TRUE", `<LegalHold><Status>TRUE</Status></LegalHold>`},
	} {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseObjectLegalHoldXML(strings.NewReader(tc.raw))
			assertS3MappedError(t, err, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
		})
	}
}

func TestMarshalObjectLockValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		enabled bool
		mode    string
		days    int
		years   int
	}{
		{"disabled", false, "", 0, 0},
		{"invalid mode", true, "BOGUS", 1, 0},
		{"mode without period", true, s3.ObjectLockModeGovernance, 0, 0},
		{"period without mode", true, "", 1, 0},
		{"both days and years", true, s3.ObjectLockModeGovernance, 1, 1},
		{"negative days", true, s3.ObjectLockModeGovernance, -1, 0},
		{"negative years", true, s3.ObjectLockModeCompliance, 0, -2},
	} {
		t.Run("config_"+tc.name, func(t *testing.T) {
			_, err := s3.MarshalObjectLockConfigurationXML(tc.enabled, tc.mode, tc.days, tc.years)
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}

	ts := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		mode string
		t    time.Time
	}{
		{"invalid mode", "INVALID", ts},
		{"zero time", s3.ObjectLockModeCompliance, time.Time{}},
		{"year > 9999", s3.ObjectLockModeCompliance, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		t.Run("retention_"+tc.name, func(t *testing.T) {
			_, err := s3.MarshalObjectRetentionXML(tc.mode, tc.t)
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}

	for _, badStatus := range []string{"", "on", "off", "ENABLED", "TRUE"} {
		_, err := s3.MarshalObjectLegalHoldXML(badStatus)
		assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
	}
}

func TestParseBucketObjectLockAndBypassGovernanceHeaders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"", false}, {"true", true}, {"TRUE", true}, {"True", true}, {" true ", true},
		{"false", false}, {"FALSE", false}, {"False", false}, {"\tfalse\t", false},
	} {
		if got, err := s3.ParseBucketObjectLockHeader(tc.raw); err != nil || got != tc.want {
			t.Fatalf("ParseBucketObjectLockHeader(%q) = (%v, %v), want (%v, nil)", tc.raw, got, err, tc.want)
		}
		if got, err := s3.ParseBypassGovernanceHeader(tc.raw); err != nil || got != tc.want {
			t.Fatalf("ParseBypassGovernanceHeader(%q) = (%v, %v), want (%v, nil)", tc.raw, got, err, tc.want)
		}
	}

	for _, raw := range []string{"   ", "1", "0", "yes", "no", "Enabled", "true\r\n", "true\x00", "\xff"} {
		_, err := s3.ParseBucketObjectLockHeader(raw)
		assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		_, err = s3.ParseBypassGovernanceHeader(raw)
		assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
	}
}

func TestParseObjectLockWriteHeaders(t *testing.T) {
	t.Parallel()
	wantUTC := time.Date(2027, 1, 15, 12, 30, 0, 0, time.UTC)
	wantNano := time.Date(2027, 1, 15, 12, 30, 0, 500000000, time.UTC)

	happy := []struct {
		name      string
		h         http.Header
		wantMode  string
		wantUntil *time.Time
		wantHold  string
	}{
		{"nil header", nil, "", nil, ""},
		{"empty header", http.Header{}, "", nil, ""},
		{"retention and legal hold mixed case", http.Header{"x-amz-object-lock-mode": {"COMPLIANCE"}, "X-AMZ-OBJECT-LOCK-RETAIN-UNTIL-DATE": {"2027-01-15T14:30:00+02:00"}, "X-Amz-Object-Lock-Legal-Hold": {"ON"}}, s3.ObjectLockModeCompliance, &wantUTC, s3.ObjectLockLegalHoldOn},
		{"retention fractional seconds", http.Header{"X-Amz-Object-Lock-Mode": {s3.ObjectLockModeGovernance}, "X-Amz-Object-Lock-Retain-Until-Date": {"2027-01-15T12:30:00.5Z"}}, s3.ObjectLockModeGovernance, &wantNano, ""},
		{"legal hold OFF only", http.Header{"X-Amz-Object-Lock-Legal-Hold": {s3.ObjectLockLegalHoldOff}}, "", nil, s3.ObjectLockLegalHoldOff},
	}
	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			mode, until, hold, err := s3.ParseObjectLockWriteHeaders(tc.h)
			if err != nil || mode != tc.wantMode || hold != tc.wantHold {
				t.Fatalf("got (%q, %v, %q, %v), want (%q, %v, %q, nil)", mode, until, hold, err, tc.wantMode, tc.wantUntil, tc.wantHold)
			}
			if (tc.wantUntil == nil) != (until == nil) || (tc.wantUntil != nil && (!until.Equal(*tc.wantUntil) || until.Location() != time.UTC)) {
				t.Fatalf("got until=%v, want %v UTC", until, tc.wantUntil)
			}
		})
	}

	badHeaders := []struct {
		name string
		h    http.Header
	}{
		{"mode without date", http.Header{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}}},
		{"date without mode", http.Header{"X-Amz-Object-Lock-Retain-Until-Date": {"2027-01-15T12:30:00Z"}}},
		{"invalid mode lowercase", http.Header{"X-Amz-Object-Lock-Mode": {"governance"}, "X-Amz-Object-Lock-Retain-Until-Date": {"2027-01-15T12:30:00Z"}}},
		{"invalid date HTTP format", http.Header{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}, "X-Amz-Object-Lock-Retain-Until-Date": {"Fri, 15 Jan 2027 12:30:00 GMT"}}},
		{"zero Go time", http.Header{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}, "X-Amz-Object-Lock-Retain-Until-Date": {"0001-01-01T00:00:00Z"}}},
		{"invalid legal hold", http.Header{"X-Amz-Object-Lock-Legal-Hold": {"on"}}},
		{"empty mode header", http.Header{"X-Amz-Object-Lock-Mode": {""}}},
		{"duplicate mode header mixed case", http.Header{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}, "x-amz-object-lock-mode": {"COMPLIANCE"}, "X-Amz-Object-Lock-Retain-Until-Date": {"2027-01-15T12:30:00Z"}}},
		{"control char in legal hold", http.Header{"X-Amz-Object-Lock-Legal-Hold": {"ON\r\n"}}},
		{"invalid UTF-8 in date", http.Header{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}, "X-Amz-Object-Lock-Retain-Until-Date": {"\xff"}}},
	}
	for _, tc := range badHeaders {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, _, _, err := s3.ParseObjectLockWriteHeaders(tc.h)
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}
}

func assertObjectLockConfigFuzzRoundTrip(t *testing.T, cfg s3.ObjectLockConfigXML) {
	t.Helper()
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
	encoded, err := s3.MarshalObjectLockConfigurationXML(true, mode, days, years)
	if err != nil {
		t.Fatalf("MarshalObjectLockConfigurationXML failed for %+v: %v", cfg, err)
	}
	rt, err := s3.ParseObjectLockConfigurationXML(bytes.NewReader(encoded))
	if err != nil || (rt.Rule == nil) != (cfg.Rule == nil) || (rt.Rule != nil && rt.Rule.DefaultRetention != cfg.Rule.DefaultRetention) {
		t.Fatalf("round-trip mismatch: orig=%+v rt=%+v err=%v", cfg, rt, err)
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
			assertFuzzErrorClean(t, err, map[int][]string{
				http.StatusBadRequest: {"MalformedXML", "InvalidArgument", "InvalidRetentionPeriod"},
			})
			return
		}
		assertObjectLockConfigFuzzRoundTrip(t, cfg)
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
			assertFuzzErrorClean(t, err, map[int][]string{
				http.StatusBadRequest: {"MalformedXML", "InvalidArgument", "InvalidRetentionPeriod"},
			})
			return
		}
		if isEmpty {
			if mode != "" || retainUntil != nil {
				t.Fatalf("isEmpty=true must return empty mode and nil retainUntil, got (%q, %v)", mode, retainUntil)
			}
			return
		}
		if (mode != s3.ObjectLockModeGovernance && mode != s3.ObjectLockModeCompliance) || retainUntil == nil || retainUntil.IsZero() || retainUntil.Location() != time.UTC {
			t.Fatalf("invalid decoded retention (%q, %v)", mode, retainUntil)
		}
		encoded, err := s3.MarshalObjectRetentionXML(mode, *retainUntil)
		if err != nil {
			t.Fatalf("MarshalObjectRetentionXML failed: %v", err)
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
			assertFuzzErrorClean(t, err, map[int][]string{http.StatusBadRequest: {"MalformedXML"}})
			return
		}
		if status != s3.ObjectLockLegalHoldOn && status != s3.ObjectLockLegalHoldOff {
			t.Fatalf("invalid decoded legal hold status %q", status)
		}
		encoded, err := s3.MarshalObjectLegalHoldXML(status)
		if err != nil {
			t.Fatalf("MarshalObjectLegalHoldXML(%q) failed: %v", status, err)
		}
		if rtStatus, rtErr := s3.ParseObjectLegalHoldXML(bytes.NewReader(encoded)); rtErr != nil || rtStatus != status {
			t.Fatalf("round-trip mismatch: orig=%q rt=(%q, %v)", status, rtStatus, rtErr)
		}
	})
}
