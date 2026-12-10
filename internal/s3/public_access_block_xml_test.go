package s3_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestParseAndMarshalPublicAccessBlockXML(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		name string
		xml  string
		want storage.PublicAccessBlock
	}{
		{
			name: "all flags explicit",
			xml: `<?xml version="1.0" encoding="UTF-8"?>
<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <BlockPublicAcls>true</BlockPublicAcls>
  <IgnorePublicAcls>false</IgnorePublicAcls>
  <BlockPublicPolicy>true</BlockPublicPolicy>
  <RestrictPublicBuckets>false</RestrictPublicBuckets>
</PublicAccessBlockConfiguration>`,
			want: storage.PublicAccessBlock{
				BlockPublicAcls:       true,
				IgnorePublicAcls:      false,
				BlockPublicPolicy:     true,
				RestrictPublicBuckets: false,
			},
		},
		{
			name: "partial flags default omitted to false",
			xml:  `<PublicAccessBlockConfiguration><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`,
			want: storage.PublicAccessBlock{
				RestrictPublicBuckets: true,
			},
		},
		{
			name: "empty root defaults all to false",
			xml:  `<PublicAccessBlockConfiguration/>`,
			want: storage.PublicAccessBlock{},
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParsePublicAccessBlockXML(strings.NewReader(tc.xml))
			if err != nil {
				t.Fatalf("ParsePublicAccessBlockXML: %v", err)
			}
			if got != tc.want {
				t.Fatalf("ParsePublicAccessBlockXML = %+v, want %+v", got, tc.want)
			}

			marshaled, err := s3.MarshalPublicAccessBlockXML(got)
			if err != nil {
				t.Fatalf("MarshalPublicAccessBlockXML: %v", err)
			}
			if !strings.Contains(string(marshaled), `xmlns="http://s3.amazonaws.com/doc/2006-03-01/"`) {
				t.Fatalf("marshaled XML missing S3 namespace: %s", string(marshaled))
			}
			reparsed, err := s3.ParsePublicAccessBlockXML(bytes.NewReader(marshaled))
			if err != nil {
				t.Fatalf("re-parse marshaled XML: %v", err)
			}
			if reparsed != got {
				t.Fatalf("round-trip mismatch: got %+v, want %+v", reparsed, got)
			}
		})
	}

	invalidCases := []struct {
		name string
		xml  string
	}{
		{name: "empty body", xml: ""},
		{name: "malformed xml", xml: "<PublicAccessBlockConfiguration><BlockPublicAcls>true"},
		{name: "wrong root", xml: "<WrongRoot><BlockPublicAcls>true</BlockPublicAcls></WrongRoot>"},
		{name: "invalid bool yes", xml: "<PublicAccessBlockConfiguration><BlockPublicAcls>yes</BlockPublicAcls></PublicAccessBlockConfiguration>"},
		{name: "invalid bool 1", xml: "<PublicAccessBlockConfiguration><IgnorePublicAcls>1</IgnorePublicAcls></PublicAccessBlockConfiguration>"},
		{name: "invalid bool uppercase", xml: "<PublicAccessBlockConfiguration><BlockPublicPolicy>TRUE</BlockPublicPolicy></PublicAccessBlockConfiguration>"},
		{name: "empty bool", xml: "<PublicAccessBlockConfiguration><RestrictPublicBuckets></RestrictPublicBuckets></PublicAccessBlockConfiguration>"},
		{name: "duplicate element", xml: "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><BlockPublicAcls>false</BlockPublicAcls></PublicAccessBlockConfiguration>"},
		{name: "unknown element", xml: "<PublicAccessBlockConfiguration><Extra>true</Extra></PublicAccessBlockConfiguration>"},
		{name: "unexpected chardata", xml: "<PublicAccessBlockConfiguration>unexpected</PublicAccessBlockConfiguration>"},
		{name: "doctype rejected", xml: `<!DOCTYPE foo><PublicAccessBlockConfiguration/>`},
		{name: "exceeds max config bytes", xml: "<PublicAccessBlockConfiguration>" + strings.Repeat(" ", int(s3.MaxConfigXMLBytes)+10) + "</PublicAccessBlockConfiguration>"},
	}

	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			_, err := s3.ParsePublicAccessBlockXML(strings.NewReader(tc.xml))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if !errors.Is(err, s3.ErrMalformedXML) {
				t.Fatalf("err = %v, want ErrMalformedXML", err)
			}
		})
	}
}

func TestMarshalPolicyStatusXML(t *testing.T) {
	t.Parallel()
	body, err := s3.MarshalPolicyStatusXML(true)
	if err != nil {
		t.Fatalf("MarshalPolicyStatusXML(true): %v", err)
	}
	want := `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<PolicyStatus xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsPublic>true</IsPublic></PolicyStatus>`
	if string(body) != want {
		t.Fatalf("MarshalPolicyStatusXML(true) = %q, want %q", string(body), want)
	}
}
