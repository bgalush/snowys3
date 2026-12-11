package s3_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/s3"
)

func TestParseTaggingXML(t *testing.T) {
	t.Parallel()
	happy := []struct {
		name string
		raw  string
		want map[string]string
	}{
		{
			name: "special values entities and unicode",
			raw: `<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet>
  <Tag><Key>env</Key><Value>prod</Value></Tag>
  <Tag><Key>empty-val</Key><Value></Value></Tag>
  <Tag><Key>self-close</Key><Value/></Tag>
  <Tag><Key> spaced key </Key><Value>a&amp;b&lt;c&gt;</Value></Tag>
  <Tag><Key>日本語</Key><Value>値123</Value></Tag>
</TagSet></Tagging>`,
			want: map[string]string{"env": "prod", "empty-val": "", "self-close": "", " spaced key ": "a&b<c>", "日本語": "値123"},
		},
		{name: "empty self-closing TagSet", raw: `<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet/></Tagging>`, want: map[string]string{}},
	}
	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseTaggingXML(strings.NewReader(tc.raw))
			if err != nil || got == nil || !maps.Equal(got, tc.want) {
				t.Fatalf("ParseTaggingXML = (%#v, %v), want (%#v, nil)", got, err, tc.want)
			}
		})
	}

	errCases := []struct {
		name       string
		raw        string
		wantCode   string
		wantTarget error
	}{
		{"missing TagSet", `<Tagging></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate TagSet", `<Tagging><TagSet/><TagSet/></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"unknown element in Tagging", `<Tagging><TagSet/><Unexpected/></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"unknown element in TagSet", `<Tagging><TagSet><NotATag/></TagSet></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"unknown element in Tag", `<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value><Extra>x</Extra></Tag></TagSet></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"missing Key in Tag", `<Tagging><TagSet><Tag><Value>v</Value></Tag></TagSet></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"missing Value in Tag", `<Tagging><TagSet><Tag><Key>k</Key></Tag></TagSet></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Key inside Tag", `<Tagging><TagSet><Tag><Key>k1</Key><Key>k2</Key><Value>v</Value></Tag></TagSet></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Value inside Tag", `<Tagging><TagSet><Tag><Key>k</Key><Value>v1</Value><Value>v2</Value></Tag></TagSet></Tagging>`, "MalformedXML", s3.ErrMalformedXML},
		{"empty Key returns InvalidTag", `<Tagging><TagSet><Tag><Key></Key><Value>v</Value></Tag></TagSet></Tagging>`, "InvalidTag", s3.ErrInvalidTag},
		{"duplicate Key across Tag entries", `<Tagging><TagSet><Tag><Key>dup</Key><Value>1</Value></Tag><Tag><Key>dup</Key><Value>2</Value></Tag></TagSet></Tagging>`, "InvalidTag", s3.ErrInvalidTag},
		{"duplicate Key identical value", `<Tagging><TagSet><Tag><Key>dup</Key><Value>same</Value></Tag><Tag><Key>dup</Key><Value>same</Value></Tag></TagSet></Tagging>`, "InvalidTag", s3.ErrInvalidTag},
	}
	for _, tc := range errCases {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseTaggingXML(strings.NewReader(tc.raw))
			assertS3MappedError(t, err, http.StatusBadRequest, tc.wantCode, tc.wantTarget)
			if errors.Is(tc.wantTarget, s3.ErrInvalidTag) && errors.Is(err, s3.ErrMalformedXML) {
				t.Fatalf("InvalidTag error unexpectedly matched ErrMalformedXML: %v", err)
			}
		})
	}
}

func TestParseTaggingHeader(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		name string
		raw  string
		want map[string]string
	}{
		{"empty header", "", map[string]string{}},
		{"single pair", "env=prod", map[string]string{"env": "prod"}},
		{"empty value", "flag=", map[string]string{"flag": ""}},
		{"bare key", "bar", map[string]string{"bar": ""}},
		{"pair and bare key", "foo=bar&bar", map[string]string{"foo": "bar", "bar": ""}},
		{"url encoded bare key", "key+one&key%20two=val", map[string]string{"key one": "", "key two": "val"}},
		{"whitespace bare key", "   ", map[string]string{"   ": ""}},
		{"value with equals", "expr=a=b", map[string]string{"expr": "a=b"}},
		{"url encoded multiple pairs", "key+one=hello+world&key%20two=a%2Bb%2Fc%3Ad%40e&utf8=%E6%97%A5%E6%9C%AC%E8%AA%9E&empty=", map[string]string{"key one": "hello world", "key two": "a+b/c:d@e", "utf8": "日本語", "empty": ""}},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseTaggingHeader(tc.raw)
			if err != nil || got == nil || !maps.Equal(got, tc.want) {
				t.Fatalf("ParseTaggingHeader(%q) = (%#v, %v), want (%#v, nil)", tc.raw, got, err, tc.want)
			}
		})
	}

	errorCases := []struct {
		name       string
		raw        string
		wantCode   string
		wantTarget error
	}{
		{"leading ampersand", "&a=1", "InvalidArgument", s3.ErrInvalidArgument},
		{"trailing ampersand", "a=1&", "InvalidArgument", s3.ErrInvalidArgument},
		{"double ampersand", "a=1&&b=2", "InvalidArgument", s3.ErrInvalidArgument},
		{"bad percent bare key", "%ZZ", "InvalidArgument", s3.ErrInvalidArgument},
		{"bad percent key", "%ZZ=1", "InvalidArgument", s3.ErrInvalidArgument},
		{"bad percent value", "a=%2", "InvalidArgument", s3.ErrInvalidArgument},
		{"invalid utf-8 raw", "a=\xff", "InvalidArgument", s3.ErrInvalidArgument},
		{"invalid utf-8 decoded", "a=%FF%FE", "InvalidArgument", s3.ErrInvalidArgument},
		{"invalid utf-8 decoded bare", "%FF%FE", "InvalidArgument", s3.ErrInvalidArgument},
		{"control char crlf", "a=1\r\nInject: 1", "InvalidArgument", s3.ErrInvalidArgument},
		{"control char crlf bare", "bar\r\n", "InvalidArgument", s3.ErrInvalidArgument},
		{"control char nul", "a=1\x00", "InvalidArgument", s3.ErrInvalidArgument},
		{"oversized header", "k=" + strings.Repeat("v", int(s3.MaxConfigXMLBytes)+16), "InvalidArgument", s3.ErrInvalidArgument},
		{"empty key", "=val", "InvalidTag", s3.ErrInvalidTag},
		{"empty key second pair", "a=1&=2", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate key", "a=1&a=2", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate pair and bare", "bar=1&bar", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate bare and pair", "bar&bar=1", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate bare keys", "bar&bar", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate percent/plus key", "a%20b=1&a+b=2", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate percent/plus bare", "a%20b&a+b", "InvalidTag", s3.ErrInvalidTag},
	}
	for _, tc := range errorCases {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseTaggingHeader(tc.raw)
			assertS3MappedError(t, err, http.StatusBadRequest, tc.wantCode, tc.wantTarget)
		})
	}
}

func TestParseTaggingDirective(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw     string
		replace bool
		wantErr bool
	}{
		{"", false, false},
		{"COPY", false, false},
		{" COPY ", false, false},
		{"REPLACE", true, false},
		{" REPLACE ", true, false},
		{"copy", false, true},
		{"replace", false, true},
		{"MERGE", false, true},
	} {
		replace, err := s3.ParseTaggingDirective(tc.raw)
		if tc.wantErr {
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
			continue
		}
		if err != nil || replace != tc.replace {
			t.Fatalf("ParseTaggingDirective(%q) = (%v, %v), want (%v, nil)", tc.raw, replace, err, tc.replace)
		}
	}
}

func TestValidateTagSet(t *testing.T) {
	t.Parallel()
	makeNTags := func(n int) map[string]string {
		m := make(map[string]string, n)
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("k%02d", i)] = fmt.Sprintf("v%02d", i)
		}
		return m
	}

	for _, tc := range []struct {
		name string
		tags map[string]string
		max  int
	}{
		{"nil", nil, s3.MaxObjectTags},
		{"empty zero limit", map[string]string{}, 0},
		{"exact 10 object tags", makeNTags(s3.MaxObjectTags), s3.MaxObjectTags},
		{"exact 50 bucket tags", makeNTags(s3.MaxBucketTags), s3.MaxBucketTags},
		{"128 ascii key 256 ascii val", map[string]string{strings.Repeat("k", 128): strings.Repeat("v", 256)}, s3.MaxObjectTags},
		{"128 unicode key 256 unicode val", map[string]string{strings.Repeat("日", 128): strings.Repeat("値", 256)}, s3.MaxObjectTags},
		{"allowed punctuation and space", map[string]string{"A0 +-=._:/@z": "09 +-=._:/@Z"}, s3.MaxObjectTags},
		{"empty value allowed", map[string]string{"flag": ""}, s3.MaxObjectTags},
	} {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if err := s3.ValidateTagSet(tc.tags, tc.max); err != nil {
				t.Fatalf("ValidateTagSet(%s) = %v, want nil", tc.name, err)
			}
		})
	}

	for _, tc := range []struct {
		name string
		tags map[string]string
		max  int
	}{
		{"11 object tags", makeNTags(s3.MaxObjectTags + 1), s3.MaxObjectTags},
		{"51 bucket tags", makeNTags(s3.MaxBucketTags + 1), s3.MaxBucketTags},
		{"negative limit", map[string]string{}, -1},
		{"empty key", map[string]string{"": "v"}, s3.MaxObjectTags},
		{"key 129 ascii", map[string]string{strings.Repeat("k", 129): "v"}, s3.MaxObjectTags},
		{"key 129 unicode", map[string]string{strings.Repeat("日", 129): "v"}, s3.MaxObjectTags},
		{"val 257 ascii", map[string]string{"k": strings.Repeat("v", 257)}, s3.MaxObjectTags},
		{"val 257 unicode", map[string]string{"k": strings.Repeat("値", 257)}, s3.MaxObjectTags},
		{"invalid utf-8 key", map[string]string{"bad\xff": "v"}, s3.MaxObjectTags},
		{"invalid utf-8 val", map[string]string{"k": "bad\xff"}, s3.MaxObjectTags},
		{"tab in key", map[string]string{"a\tb": "v"}, s3.MaxObjectTags},
		{"newline in value", map[string]string{"k": "a\nb"}, s3.MaxObjectTags},
		{"nul in value", map[string]string{"k": "a\x00b"}, s3.MaxObjectTags},
		{"bang in key", map[string]string{"bad!": "v"}, s3.MaxObjectTags},
		{"asterisk in key", map[string]string{"bad*": "v"}, s3.MaxObjectTags},
		{"ampersand in value", map[string]string{"k": "a&b"}, s3.MaxObjectTags},
		{"angle bracket in value", map[string]string{"k": "<tag>"}, s3.MaxObjectTags},
		{"question mark in key", map[string]string{"k?": "v"}, s3.MaxObjectTags},
		{"comma in value", map[string]string{"k": "a,b"}, s3.MaxObjectTags},
		{"quote in value", map[string]string{"k": `a"b`}, s3.MaxObjectTags},
		{"backslash in key", map[string]string{`a\b`: "v"}, s3.MaxObjectTags},
		{"percent in value", map[string]string{"k": "100%"}, s3.MaxObjectTags},
	} {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			err := s3.ValidateTagSet(tc.tags, tc.max)
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidTag", s3.ErrInvalidTag)
		})
	}
}

func assertTagSetFuzzInvariants(t *testing.T, tags map[string]string, maxTags int) {
	t.Helper()
	if tags == nil {
		t.Fatal("tag parser returned nil map on success")
	}
	for k, v := range tags {
		if k == "" || !utf8.ValidString(k) || !utf8.ValidString(v) {
			t.Fatalf("tag parser returned invalid tag (%q=%q)", k, v)
		}
	}
	if s3.ValidateTagSet(tags, maxTags) != nil {
		return
	}
	marshaled, err := s3.MarshalTaggingXML(tags)
	if err != nil {
		t.Fatalf("MarshalTaggingXML failed for validated tags: %v", err)
	}
	reparsed, err := s3.ParseTaggingXML(bytes.NewReader(marshaled))
	if err != nil || !maps.Equal(reparsed, tags) {
		t.Fatalf("round-trip mismatch: got (%#v, %v), want %#v", reparsed, err, tags)
	}
}

func FuzzParseTaggingXML(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet><Tag><Key>env</Key><Value>prod</Value></Tag></TagSet></Tagging>`),
		[]byte(`<Tagging><TagSet/></Tagging>`),
		[]byte(`<Tagging><TagSet><Tag><Key>k</Key><Value/></Tag><Tag><Key>k2</Key><Value>a+b=c/d:e@f</Value></Tag></TagSet></Tagging>`),
		[]byte(`<Tagging><TagSet><Tag><Key>dup</Key><Value>1</Value></Tag><Tag><Key>dup</Key><Value>2</Value></Tag></TagSet></Tagging>`),
		[]byte(`<Tagging><TagSet><Tag><Key></Key><Value>v</Value></Tag></TagSet></Tagging>`),
		[]byte(`<Tagging></Tagging>`),
		[]byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Tagging><TagSet><Tag><Key>k</Key><Value>&xxe;</Value></Tag></TagSet></Tagging>`),
		[]byte(strings.Repeat("<a>", 35) + strings.Repeat("</a>", 35)),
		[]byte(``),
		[]byte("\xff\xfe<Tagging/>"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		tags, err := s3.ParseTaggingXML(bytes.NewReader(raw))
		if err != nil {
			assertFuzzErrorClean(t, err, map[int][]string{http.StatusBadRequest: {"MalformedXML", "InvalidTag"}})
			return
		}
		assertTagSetFuzzInvariants(t, tags, s3.MaxBucketTags)
	})
}

func FuzzParseTaggingHeader(f *testing.F) {
	seeds := []string{
		"", "env=prod", "key+one=hello+world&k2=a%2Bb%2Fc%3Ad%40e&empty=",
		"a=1&a=2", "a%20b=1&a+b=2", "=val", "keyonly", "a=1&&b=2",
		"a=%ZZ", "a=%FF%FE", "a=1\r\nX-Inject: 1", "utf8=%E6%97%A5%E6%9C%AC%E8%AA%9E",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		tags, err := s3.ParseTaggingHeader(raw)
		if err != nil {
			assertFuzzErrorClean(t, err, map[int][]string{http.StatusBadRequest: {"InvalidArgument", "InvalidTag"}})
			return
		}
		assertTagSetFuzzInvariants(t, tags, s3.MaxObjectTags)
	})
}
