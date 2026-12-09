package s3_test

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/google/uuid"
)

func TestParseLifecycleConfigurationXMLHappyPaths(t *testing.T) {
	t.Parallel()
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ID>whole-bucket-expire</ID>
    <Filter/>
    <Status>Enabled</Status>
    <Expiration><Days>30</Days></Expiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
  <Rule>
    <ID>v1-prefix-rule</ID>
    <Prefix>legacy/</Prefix>
    <Status>Enabled</Status>
    <Expiration><Date>2027-06-01T00:00:00Z</Date></Expiration>
  </Rule>
  <Rule>
    <Prefix></Prefix>
    <Status>Disabled</Status>
    <Expiration><Date>2027-06-02T00:00:00.000Z</Date></Expiration>
  </Rule>
  <Rule>
    <ID>single-tag</ID>
    <Filter><Tag><Key>env</Key><Value>temp</Value></Tag></Filter>
    <Status>Enabled</Status>
    <NoncurrentVersionExpiration>
      <NoncurrentDays>14</NoncurrentDays>
      <NewerNoncurrentVersions>3</NewerNoncurrentVersions>
    </NoncurrentVersionExpiration>
  </Rule>
  <Rule>
    <ID>size-gt-only</ID>
    <Filter><ObjectSizeGreaterThan>0</ObjectSizeGreaterThan></Filter>
    <Status>Enabled</Status>
    <Expiration><Days>10</Days></Expiration>
  </Rule>
  <Rule>
    <ID>size-lt-only</ID>
    <Filter><ObjectSizeLessThan>4096</ObjectSizeLessThan></Filter>
    <Status>Enabled</Status>
    <Expiration><Days>15</Days></Expiration>
  </Rule>
  <Rule>
    <ID>and-filter-all</ID>
    <Filter>
      <And>
        <Prefix>logs/</Prefix>
        <Tag><Key>z</Key><Value>last</Value></Tag>
        <Tag><Key>a</Key><Value>first</Value></Tag>
        <ObjectSizeGreaterThan>100</ObjectSizeGreaterThan>
        <ObjectSizeLessThan>10000</ObjectSizeLessThan>
      </And>
    </Filter>
    <Status>Enabled</Status>
    <Expiration><Days>90</Days></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>45</NoncurrentDays></NoncurrentVersionExpiration>
  </Rule>
  <Rule>
    <ID>delete-markers</ID>
    <Filter><Prefix>versioned/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>
  </Rule>
</LifecycleConfiguration>`

	cfg, err := s3.ParseLifecycleConfigurationXML(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseLifecycleConfigurationXML failed: %v", err)
	}
	if len(cfg.Rules) != 8 {
		t.Fatalf("len(Rules) = %d, want 8", len(cfg.Rules))
	}

	// Rule 0: whole bucket + Expiration.Days + AbortIncompleteMultipartUpload.
	r0 := cfg.Rules[0]
	if r0.ID != "whole-bucket-expire" || !r0.Filter.IsEmpty() || r0.Status != lifecycle.StatusEnabled {
		t.Fatalf("unexpected rule 0: %+v", r0)
	}
	if r0.Expiration == nil || r0.Expiration.Days == nil || *r0.Expiration.Days != 30 {
		t.Fatalf("unexpected rule 0 expiration: %+v", r0.Expiration)
	}
	if r0.AbortIncompleteMultipartUpload == nil || r0.AbortIncompleteMultipartUpload.DaysAfterInitiation != 7 {
		t.Fatalf("unexpected rule 0 abort: %+v", r0.AbortIncompleteMultipartUpload)
	}

	// Rule 1: legacy v1 <Prefix> normalized to Filter.Prefix + UTC midnight Date.
	r1 := cfg.Rules[1]
	if r1.Filter.Prefix != "legacy/" {
		t.Fatalf("rule 1 prefix = %q, want %q", r1.Filter.Prefix, "legacy/")
	}
	wantDate1 := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	if r1.Expiration == nil || r1.Expiration.Date == nil || !r1.Expiration.Date.Equal(wantDate1) {
		t.Fatalf("rule 1 date = %+v, want %v", r1.Expiration, wantDate1)
	}

	// Rule 2: omitted ID gets deterministic UUID; empty v1 <Prefix> normalized to empty filter.
	r2 := cfg.Rules[2]
	if _, uErr := uuid.Parse(r2.ID); uErr != nil {
		t.Fatalf("rule 2 auto ID %q is not a valid UUID: %v", r2.ID, uErr)
	}
	if !r2.Filter.IsEmpty() || r2.Status != lifecycle.StatusDisabled {
		t.Fatalf("unexpected rule 2: %+v", r2)
	}

	// Rule 6: And filter tags sorted deterministically.
	r6 := cfg.Rules[6]
	wantTags := []lifecycle.Tag{{Key: "a", Value: "first"}, {Key: "z", Value: "last"}}
	if !reflect.DeepEqual(r6.Filter.Tags, wantTags) {
		t.Fatalf("rule 6 tags = %+v, want %+v", r6.Filter.Tags, wantTags)
	}

	// Rule 7: ExpiredObjectDeleteMarker=true.
	r7 := cfg.Rules[7]
	if r7.Expiration == nil || r7.Expiration.ExpiredObjectDeleteMarker == nil || !*r7.Expiration.ExpiredObjectDeleteMarker {
		t.Fatalf("unexpected rule 7 expiration: %+v", r7.Expiration)
	}

	// Marshal -> re-parse round-trip must be exact and deterministic.
	marshaled1, err := s3.MarshalLifecycleConfigurationXML(cfg)
	if err != nil {
		t.Fatalf("MarshalLifecycleConfigurationXML: %v", err)
	}
	marshaled2, err := s3.MarshalLifecycleConfigurationXML(cfg)
	if err != nil {
		t.Fatalf("second MarshalLifecycleConfigurationXML: %v", err)
	}
	if !bytes.Equal(marshaled1, marshaled2) {
		t.Fatal("MarshalLifecycleConfigurationXML is not deterministic")
	}

	reparsed, err := s3.ParseLifecycleConfigurationXML(bytes.NewReader(marshaled1))
	if err != nil {
		t.Fatalf("re-parse marshaled XML failed: %v\nxml:\n%s", err, marshaled1)
	}
	if !reflect.DeepEqual(reparsed, cfg) {
		t.Fatalf("XML round-trip mismatch:\ngot:  %+v\nwant: %+v", reparsed, cfg)
	}
}

func TestParseLifecycleConfigurationXMLTransitionsReturn501(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "Transition only",
			raw: `<LifecycleConfiguration>
  <Rule>
    <ID>glacier</ID>
    <Filter><Prefix>archive/</Prefix></Filter>
    <Status>Enabled</Status>
    <Transition><Days>30</Days><StorageClass>GLACIER</StorageClass></Transition>
  </Rule>
</LifecycleConfiguration>`,
		},
		{
			name: "NoncurrentVersionTransition only",
			raw: `<LifecycleConfiguration>
  <Rule>
    <ID>nc-glacier</ID>
    <Filter/>
    <Status>Enabled</Status>
    <NoncurrentVersionTransition><NoncurrentDays>30</NoncurrentDays><StorageClass>DEEP_ARCHIVE</StorageClass></NoncurrentVersionTransition>
  </Rule>
</LifecycleConfiguration>`,
		},
		{
			name: "Transition combined with valid Expiration",
			raw: `<LifecycleConfiguration>
  <Rule>
    <ID>mixed</ID>
    <Filter/>
    <Status>Disabled</Status>
    <Expiration><Days>90</Days></Expiration>
    <Transition><Days>30</Days><StorageClass>STANDARD_IA</StorageClass></Transition>
  </Rule>
</LifecycleConfiguration>`,
		},
		{
			name: "Transition in second rule after valid first rule",
			raw: `<LifecycleConfiguration>
  <Rule>
    <ID>ok</ID>
    <Filter/>
    <Status>Enabled</Status>
    <Expiration><Days>10</Days></Expiration>
  </Rule>
  <Rule>
    <ID>bad</ID>
    <Filter/>
    <Status>Enabled</Status>
    <NoncurrentVersionTransition><NoncurrentDays>15</NoncurrentDays><StorageClass>GLACIER</StorageClass></NoncurrentVersionTransition>
  </Rule>
</LifecycleConfiguration>`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.ParseLifecycleConfigurationXML(strings.NewReader(tc.raw))
			if err == nil {
				t.Fatal("expected 501 NotImplemented error, got nil")
			}
			if !errors.Is(err, s3.ErrNotImplemented) {
				t.Fatalf("errors.Is(%v, ErrNotImplemented) = false", err)
			}
			mapped := s3.MapError(err)
			if mapped == nil || mapped.Status != http.StatusNotImplemented || mapped.Code != "NotImplemented" {
				t.Fatalf("MapError(%v) = %+v, want 501 NotImplemented", err, mapped)
			}
		})
	}
}

func TestParseLifecycleConfigurationXMLErrors(t *testing.T) {
	t.Parallel()
	oversized := `<LifecycleConfiguration><Rule><ID>` + strings.Repeat("a", int(s3.MaxLifecycleXMLBytes)+16) + `</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`
	deep := strings.Repeat("<a>", s3.MaxXMLDepth+3) + strings.Repeat("</a>", s3.MaxXMLDepth+3)

	var tooManyBuilder strings.Builder
	tooManyBuilder.WriteString("<LifecycleConfiguration>")
	for i := 0; i < lifecycle.MaxRules+1; i++ {
		fmt.Fprintf(&tooManyBuilder, "<Rule><ID>r%d</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule>", i)
	}
	tooManyBuilder.WriteString("</LifecycleConfiguration>")

	cases := []struct {
		name       string
		raw        string
		nilReader  bool
		wantCode   string
		wantTarget error
	}{
		{
			name:       "nil reader",
			nilReader:  true,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "empty body",
			raw:        "",
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "oversized body > 256 KiB",
			raw:        oversized,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "xxe doctype rejected",
			raw:        `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><LifecycleConfiguration><Rule><ID>&xxe;</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "deep nesting rejected",
			raw:        deep,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "wrong root element",
			raw:        `<Tagging><TagSet/></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "wrong namespace",
			raw:        `<LifecycleConfiguration xmlns="http://evil.example/ns"><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "empty LifecycleConfiguration (0 rules)",
			raw:        `<LifecycleConfiguration></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "1001 rules exceeds max 1000",
			raw:        tooManyBuilder.String(),
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "unknown element in LifecycleConfiguration",
			raw:        `<LifecycleConfiguration><Extra/><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "unknown element in Rule",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration><Unknown/></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "both Filter and top-level Prefix rejected",
			raw:        `<LifecycleConfiguration><Rule><Prefix>a/</Prefix><Filter><Prefix>a/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "neither Filter nor Prefix rejected",
			raw:        `<LifecycleConfiguration><Rule><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "multiple direct children in Filter without And",
			raw:        `<LifecycleConfiguration><Rule><Filter><Prefix>a/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "empty And inside Filter",
			raw:        `<LifecycleConfiguration><Rule><Filter><And/></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "duplicate ID across rules returns 400 InvalidArgument",
			raw:        `<LifecycleConfiguration><Rule><ID>same</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule><Rule><ID>same</ID><Filter/><Status>Disabled</Status><Expiration><Days>2</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "ID exceeds 255 bytes",
			raw:        `<LifecycleConfiguration><Rule><ID>` + strings.Repeat("x", 256) + `</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "invalid Status value",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "missing Status",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "no actions in Rule",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "Expiration Days non-integer",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>abc</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "Expiration Days zero",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>0</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "Expiration Date invalid syntax",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Date>2027-01-01</Date></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "Expiration Date non-midnight UTC",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Date>2027-01-01T12:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "Expiration Date non-UTC offset",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Date>2027-01-01T00:00:00+02:00</Date></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "ExpiredObjectDeleteMarker invalid boolean",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>TRUE</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "ExpiredObjectDeleteMarker combined with Days",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "ExpiredObjectDeleteMarker with Tag filter",
			raw:        `<LifecycleConfiguration><Rule><Filter><Tag><Key>k</Key><Value>v</Value></Tag></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "AbortIncompleteMultipartUpload with size filter",
			raw:        `<LifecycleConfiguration><Rule><Filter><ObjectSizeGreaterThan>10</ObjectSizeGreaterThan></Filter><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>5</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "ObjectSizeGreaterThan >= ObjectSizeLessThan",
			raw:        `<LifecycleConfiguration><Rule><Filter><And><ObjectSizeGreaterThan>100</ObjectSizeGreaterThan><ObjectSizeLessThan>100</ObjectSizeLessThan></And></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "NoncurrentVersionExpiration missing NoncurrentDays",
			raw:        `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><NoncurrentVersionExpiration><NewerNoncurrentVersions>2</NewerNoncurrentVersions></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "empty Tag Key in Filter",
			raw:        `<LifecycleConfiguration><Rule><Filter><Tag><Key></Key><Value>v</Value></Tag></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "InvalidTag",
			wantTarget: s3.ErrInvalidTag,
		},
		{
			name:       "duplicate Tag Key in And",
			raw:        `<LifecycleConfiguration><Rule><Filter><And><Tag><Key>dup</Key><Value>1</Value></Tag><Tag><Key>dup</Key><Value>2</Value></Tag></And></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.nilReader {
				_, err = s3.ParseLifecycleConfigurationXML(nil)
			} else {
				_, err = s3.ParseLifecycleConfigurationXML(strings.NewReader(tc.raw))
			}
			if err == nil {
				t.Fatalf("ParseLifecycleConfigurationXML succeeded, want 400 %s", tc.wantCode)
			}
			if !errors.Is(err, tc.wantTarget) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantTarget)
			}
			mapped := s3.MapError(err)
			if mapped == nil || mapped.Status != http.StatusBadRequest || mapped.Code != tc.wantCode {
				t.Fatalf("MapError(%v) = %+v, want 400 %s", err, mapped, tc.wantCode)
			}
		})
	}
}

func TestNoSuchLifecycleConfigurationError(t *testing.T) {
	t.Parallel()
	err := s3.NoSuchLifecycleConfigurationError()
	if !errors.Is(err, s3.ErrNoSuchLifecycleConfiguration) {
		t.Fatalf("errors.Is(%v, ErrNoSuchLifecycleConfiguration) = false", err)
	}
	mapped := s3.MapError(err)
	if mapped == nil || mapped.Status != http.StatusNotFound || mapped.Code != "NoSuchLifecycleConfiguration" {
		t.Fatalf("MapError = %+v, want 404 NoSuchLifecycleConfiguration", mapped)
	}
}

func TestMarshalLifecycleConfigurationXMLCanonicalShape(t *testing.T) {
	t.Parallel()
	days := 7
	cfg := lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:         "r1",
				Status:     lifecycle.StatusEnabled,
				Filter:     lifecycle.Filter{},
				Expiration: &lifecycle.Expiration{Days: &days},
			},
		},
	}

	got, err := s3.MarshalLifecycleConfigurationXML(cfg)
	if err != nil {
		t.Fatalf("MarshalLifecycleConfigurationXML: %v", err)
	}
	want := xml.Header +
		`<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<Rule><ID>r1</ID><Filter></Filter><Status>Enabled</Status><Expiration><Days>7</Days></Expiration></Rule>` +
		`</LifecycleConfiguration>`
	if string(got) != want {
		t.Fatalf("MarshalLifecycleConfigurationXML =\n%s\nwant:\n%s", string(got), want)
	}

	// Invalid configuration rejected cleanly.
	if _, err := s3.MarshalLifecycleConfigurationXML(lifecycle.Configuration{}); !errors.Is(err, s3.ErrMalformedXML) {
		t.Fatalf("MarshalLifecycleConfigurationXML(empty) = %v, want ErrMalformedXML", err)
	}
}

func FuzzParseLifecycleConfigurationXML(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ID>r1</ID><Filter/><Status>Enabled</Status><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>`),
		[]byte(`<LifecycleConfiguration><Rule><Prefix>logs/</Prefix><Status>Enabled</Status><Expiration><Date>2027-01-01T00:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>`),
		[]byte(`<LifecycleConfiguration><Rule><Filter><And><Prefix>p/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag><ObjectSizeGreaterThan>0</ObjectSizeGreaterThan><ObjectSizeLessThan>100</ObjectSizeLessThan></And></Filter><Status>Disabled</Status><NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays><NewerNoncurrentVersions>2</NewerNoncurrentVersions></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>`),
		[]byte(`<LifecycleConfiguration><Rule><Filter><Prefix>tmp/</Prefix></Filter><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>3</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>`),
		[]byte(`<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>`),
		[]byte(`<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Transition><Days>30</Days><StorageClass>GLACIER</StorageClass></Transition></Rule></LifecycleConfiguration>`),
		[]byte(`<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><NoncurrentVersionTransition><NoncurrentDays>30</NoncurrentDays><StorageClass>GLACIER</StorageClass></NoncurrentVersionTransition></Rule></LifecycleConfiguration>`),
		[]byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><LifecycleConfiguration><Rule><ID>&xxe;</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`),
		[]byte(strings.Repeat("<a>", 35) + strings.Repeat("</a>", 35)),
		[]byte(``),
		[]byte("\xff\xfe<LifecycleConfiguration/>"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		cfg, err := s3.ParseLifecycleConfigurationXML(bytes.NewReader(raw))
		if err != nil {
			assertMappedStatusAndXML(t, err, map[int][]string{
				http.StatusBadRequest:     {"MalformedXML", "InvalidArgument", "InvalidTag"},
				http.StatusNotImplemented: {"NotImplemented"},
			})
			return
		}

		if err := cfg.Validate(); err != nil {
			t.Fatalf("parsed lifecycle config failed Validate(): %v", err)
		}

		// XML round-trip invariant.
		marshaled, mErr := s3.MarshalLifecycleConfigurationXML(cfg)
		if mErr != nil {
			t.Fatalf("MarshalLifecycleConfigurationXML failed: %v", mErr)
		}
		reparsed, rErr := s3.ParseLifecycleConfigurationXML(bytes.NewReader(marshaled))
		if rErr != nil {
			t.Fatalf("ParseLifecycleConfigurationXML round-trip failed: %v\nxml=%s", rErr, marshaled)
		}
		if !reflect.DeepEqual(reparsed, cfg) {
			t.Fatalf("XML round-trip mismatch:\ngot:  %+v\nwant: %+v", reparsed, cfg)
		}

		// JSON round-trip invariant.
		jsonStr, jErr := lifecycle.EncodeConfigurationJSON(cfg)
		if jErr != nil {
			t.Fatalf("EncodeConfigurationJSON failed: %v", jErr)
		}
		decoded, dErr := lifecycle.DecodeConfigurationJSON(jsonStr)
		if dErr != nil {
			t.Fatalf("DecodeConfigurationJSON failed: %v", dErr)
		}
		if !reflect.DeepEqual(decoded, cfg) {
			t.Fatalf("JSON round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, cfg)
		}
	})
}
