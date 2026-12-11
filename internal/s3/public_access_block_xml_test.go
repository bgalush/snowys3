package s3_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestParsePublicAccessBlockXML(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		name string
		xml  string
		want storage.PublicAccessBlock
	}{
		{
			name: "all flags explicit",
			xml: `<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <BlockPublicAcls>true</BlockPublicAcls>
  <IgnorePublicAcls>false</IgnorePublicAcls>
  <BlockPublicPolicy>true</BlockPublicPolicy>
  <RestrictPublicBuckets>false</RestrictPublicBuckets>
</PublicAccessBlockConfiguration>`,
			want: storage.PublicAccessBlock{BlockPublicAcls: true, BlockPublicPolicy: true},
		},
		{
			name: "partial flags default omitted to false",
			xml:  `<PublicAccessBlockConfiguration><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`,
			want: storage.PublicAccessBlock{RestrictPublicBuckets: true},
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
			if err != nil || got != tc.want {
				t.Fatalf("ParsePublicAccessBlockXML = (%+v, %v), want (%+v, nil)", got, err, tc.want)
			}
		})
	}

	invalidCases := []struct {
		name string
		xml  string
	}{
		{"invalid bool yes", "<PublicAccessBlockConfiguration><BlockPublicAcls>yes</BlockPublicAcls></PublicAccessBlockConfiguration>"},
		{"invalid bool 1", "<PublicAccessBlockConfiguration><IgnorePublicAcls>1</IgnorePublicAcls></PublicAccessBlockConfiguration>"},
		{"invalid bool uppercase", "<PublicAccessBlockConfiguration><BlockPublicPolicy>TRUE</BlockPublicPolicy></PublicAccessBlockConfiguration>"},
		{"empty bool", "<PublicAccessBlockConfiguration><RestrictPublicBuckets></RestrictPublicBuckets></PublicAccessBlockConfiguration>"},
		{"duplicate element", "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><BlockPublicAcls>false</BlockPublicAcls></PublicAccessBlockConfiguration>"},
		{"unknown element", "<PublicAccessBlockConfiguration><Extra>true</Extra></PublicAccessBlockConfiguration>"},
		{"unexpected chardata", "<PublicAccessBlockConfiguration>unexpected</PublicAccessBlockConfiguration>"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			_, err := s3.ParsePublicAccessBlockXML(strings.NewReader(tc.xml))
			assertS3MappedError(t, err, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
		})
	}
}
