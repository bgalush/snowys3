package s3_test

import (
	"bytes"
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
    <NoncurrentVersionExpiration><NoncurrentDays>14</NoncurrentDays><NewerNoncurrentVersions>3</NewerNoncurrentVersions></NoncurrentVersionExpiration>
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
	if err != nil || len(cfg.Rules) != 8 {
		t.Fatalf("ParseLifecycleConfigurationXML = (%d rules, %v), want 8 rules", len(cfg.Rules), err)
	}

	r0 := cfg.Rules[0]
	if r0.ID != "whole-bucket-expire" || !r0.Filter.IsEmpty() || r0.Status != lifecycle.StatusEnabled ||
		r0.Expiration == nil || r0.Expiration.Days == nil || *r0.Expiration.Days != 30 ||
		r0.AbortIncompleteMultipartUpload == nil || r0.AbortIncompleteMultipartUpload.DaysAfterInitiation != 7 {
		t.Fatalf("unexpected rule 0: %+v", r0)
	}

	r1 := cfg.Rules[1]
	wantDate1 := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	if r1.Filter.Prefix != "legacy/" || r1.Expiration == nil || r1.Expiration.Date == nil || !r1.Expiration.Date.Equal(wantDate1) {
		t.Fatalf("unexpected rule 1: %+v", r1)
	}

	r2 := cfg.Rules[2]
	if _, uErr := uuid.Parse(r2.ID); uErr != nil || !r2.Filter.IsEmpty() || r2.Status != lifecycle.StatusDisabled {
		t.Fatalf("unexpected rule 2 (auto UUID + disabled): %+v (uuid err=%v)", r2, uErr)
	}

	wantTags := []lifecycle.Tag{{Key: "a", Value: "first"}, {Key: "z", Value: "last"}}
	if !reflect.DeepEqual(cfg.Rules[6].Filter.Tags, wantTags) {
		t.Fatalf("rule 6 tags = %+v, want %+v", cfg.Rules[6].Filter.Tags, wantTags)
	}
	if r7 := cfg.Rules[7]; r7.Expiration == nil || r7.Expiration.ExpiredObjectDeleteMarker == nil || !*r7.Expiration.ExpiredObjectDeleteMarker {
		t.Fatalf("unexpected rule 7: %+v", r7)
	}
}

func TestParseLifecycleConfigurationXMLErrors(t *testing.T) {
	t.Parallel()
	var tooMany strings.Builder
	tooMany.WriteString("<LifecycleConfiguration>")
	for i := 0; i < lifecycle.MaxRules+1; i++ {
		fmt.Fprintf(&tooMany, "<Rule><ID>r%d</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule>", i)
	}
	tooMany.WriteString("</LifecycleConfiguration>")

	cases := []struct {
		name       string
		raw        string
		wantStatus int
		wantCode   string
		wantTarget error
	}{
		{"Transition returns 501", `<LifecycleConfiguration><Rule><ID>glacier</ID><Filter><Prefix>archive/</Prefix></Filter><Status>Enabled</Status><Transition><Days>30</Days><StorageClass>GLACIER</StorageClass></Transition></Rule></LifecycleConfiguration>`, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"NoncurrentVersionTransition returns 501", `<LifecycleConfiguration><Rule><ID>nc</ID><Filter/><Status>Enabled</Status><NoncurrentVersionTransition><NoncurrentDays>30</NoncurrentDays><StorageClass>DEEP_ARCHIVE</StorageClass></NoncurrentVersionTransition></Rule></LifecycleConfiguration>`, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"Transition combined with valid Expiration returns 501", `<LifecycleConfiguration><Rule><ID>mixed</ID><Filter/><Status>Disabled</Status><Expiration><Days>90</Days></Expiration><Transition><Days>30</Days><StorageClass>STANDARD_IA</StorageClass></Transition></Rule></LifecycleConfiguration>`, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"empty LifecycleConfiguration (0 rules)", `<LifecycleConfiguration></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"1001 rules exceeds max 1000", tooMany.String(), http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"unknown element in LifecycleConfiguration", `<LifecycleConfiguration><Extra/><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"unknown element in Rule", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration><Unknown/></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"both Filter and top-level Prefix", `<LifecycleConfiguration><Rule><Prefix>a/</Prefix><Filter><Prefix>a/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"neither Filter nor Prefix", `<LifecycleConfiguration><Rule><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"multiple direct children in Filter without And", `<LifecycleConfiguration><Rule><Filter><Prefix>a/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"empty And inside Filter", `<LifecycleConfiguration><Rule><Filter><And/></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate ID across rules", `<LifecycleConfiguration><Rule><ID>same</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule><Rule><ID>same</ID><Filter/><Status>Disabled</Status><Expiration><Days>2</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"ID exceeds 255 bytes", `<LifecycleConfiguration><Rule><ID>` + strings.Repeat("x", 256) + `</ID><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"invalid Status value", `<LifecycleConfiguration><Rule><Filter/><Status>enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"missing Status", `<LifecycleConfiguration><Rule><Filter/><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"no actions in Rule", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"Expiration Days non-integer", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>abc</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"Expiration Days zero", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>0</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"Expiration Date invalid syntax", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Date>2027-01-01</Date></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"Expiration Date non-midnight UTC", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Date>2027-01-01T12:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"Expiration Date non-UTC offset", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Date>2027-01-01T00:00:00+02:00</Date></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"ExpiredObjectDeleteMarker invalid boolean", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>TRUE</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"ExpiredObjectDeleteMarker combined with Days", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"ExpiredObjectDeleteMarker with Tag filter", `<LifecycleConfiguration><Rule><Filter><Tag><Key>k</Key><Value>v</Value></Tag></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"AbortIncompleteMultipartUpload with size filter", `<LifecycleConfiguration><Rule><Filter><ObjectSizeGreaterThan>10</ObjectSizeGreaterThan></Filter><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>5</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"ObjectSizeGreaterThan >= ObjectSizeLessThan", `<LifecycleConfiguration><Rule><Filter><And><ObjectSizeGreaterThan>100</ObjectSizeGreaterThan><ObjectSizeLessThan>100</ObjectSizeLessThan></And></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"NoncurrentVersionExpiration missing NoncurrentDays", `<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><NoncurrentVersionExpiration><NewerNoncurrentVersions>2</NewerNoncurrentVersions></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"empty Tag Key in Filter", `<LifecycleConfiguration><Rule><Filter><Tag><Key></Key><Value>v</Value></Tag></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "InvalidTag", s3.ErrInvalidTag},
		{"duplicate Tag Key in And", `<LifecycleConfiguration><Rule><Filter><And><Tag><Key>dup</Key><Value>1</Value></Tag><Tag><Key>dup</Key><Value>2</Value></Tag></And></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.ParseLifecycleConfigurationXML(strings.NewReader(tc.raw))
			assertS3MappedError(t, err, tc.wantStatus, tc.wantCode, tc.wantTarget)
		})
	}

	assertS3MappedError(t, s3.NoSuchLifecycleConfigurationError(), http.StatusNotFound, "NoSuchLifecycleConfiguration", s3.ErrNoSuchLifecycleConfiguration)
	_, err := s3.MarshalLifecycleConfigurationXML(lifecycle.Configuration{})
	assertS3MappedError(t, err, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
}

func assertLifecycleRoundTrip(t *testing.T, cfg lifecycle.Configuration) {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("parsed lifecycle config failed Validate(): %v", err)
	}
	marshaled, err := s3.MarshalLifecycleConfigurationXML(cfg)
	if err != nil {
		t.Fatalf("MarshalLifecycleConfigurationXML failed: %v", err)
	}
	reparsed, err := s3.ParseLifecycleConfigurationXML(bytes.NewReader(marshaled))
	if err != nil {
		t.Fatalf("ParseLifecycleConfigurationXML round-trip failed: %v\nxml=%s", err, marshaled)
	}
	if !reflect.DeepEqual(reparsed, cfg) {
		t.Fatalf("XML round-trip mismatch:\ngot:  %+v\nwant: %+v", reparsed, cfg)
	}
	jsonStr, err := lifecycle.EncodeConfigurationJSON(cfg)
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON failed: %v", err)
	}
	decoded, err := lifecycle.DecodeConfigurationJSON(jsonStr)
	if err != nil {
		t.Fatalf("DecodeConfigurationJSON failed: %v", err)
	}
	if !reflect.DeepEqual(decoded, cfg) {
		t.Fatalf("JSON round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, cfg)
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
			assertFuzzErrorClean(t, err, map[int][]string{
				http.StatusBadRequest:     {"MalformedXML", "InvalidArgument", "InvalidTag"},
				http.StatusNotImplemented: {"NotImplemented"},
			})
			return
		}
		assertLifecycleRoundTrip(t, cfg)
	})
}
