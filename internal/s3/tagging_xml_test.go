package s3_test

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/s3"
)

func TestParseTaggingXMLHappyAndEmpty(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want map[string]string
	}{
		{
			name: "namespaced multiple tags with empty and special values",
			raw: `<?xml version="1.0" encoding="UTF-8"?>
<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TagSet>
    <Tag><Key>env</Key><Value>prod</Value></Tag>
    <Tag><Key>empty-val</Key><Value></Value></Tag>
    <Tag><Key>self-close</Key><Value/></Tag>
    <Tag><Key>path/key:1@host</Key><Value>a+b=c_d.e-f</Value></Tag>
    <Tag><Key> spaced key </Key><Value> spaced value </Value></Tag>
    <Tag><Key>xml-entity</Key><Value>a&amp;b&lt;c&gt;</Value></Tag>
    <Tag><Key>日本語</Key><Value>値123</Value></Tag>
  </TagSet>
</Tagging>`,
			want: map[string]string{
				"env":             "prod",
				"empty-val":       "",
				"self-close":      "",
				"path/key:1@host": "a+b=c_d.e-f",
				" spaced key ":    " spaced value ",
				"xml-entity":      "a&b<c>",
				"日本語":             "値123",
			},
		},
		{
			name: "unnamespaced single tag",
			raw:  `<Tagging><TagSet><Tag><Key>team</Key><Value>storage</Value></Tag></TagSet></Tagging>`,
			want: map[string]string{"team": "storage"},
		},
		{
			name: "empty self-closing TagSet",
			raw:  `<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet/></Tagging>`,
			want: map[string]string{},
		},
		{
			name: "empty TagSet element",
			raw:  `<Tagging><TagSet></TagSet></Tagging>`,
			want: map[string]string{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseTaggingXML(strings.NewReader(tc.raw))
			if err != nil {
				t.Fatalf("ParseTaggingXML failed: %v", err)
			}
			if got == nil {
				t.Fatal("ParseTaggingXML returned nil map, want non-nil")
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("ParseTaggingXML = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestParseTaggingXMLErrors(t *testing.T) {
	t.Parallel()
	oversized := `<Tagging><TagSet><Tag><Key>k</Key><Value>` + strings.Repeat("a", int(s3.MaxConfigXMLBytes)+16) + `</Value></Tag></TagSet></Tagging>`
	deep := strings.Repeat("<a>", s3.MaxXMLDepth+3) + strings.Repeat("</a>", s3.MaxXMLDepth+3)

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
			name:       "whitespace only",
			raw:        "   \n\t  ",
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "oversized body",
			raw:        oversized,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "invalid utf-8",
			raw:        "\xff\xfe<Tagging><TagSet/></Tagging>",
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "xxe doctype rejected",
			raw:        `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Tagging><TagSet><Tag><Key>k</Key><Value>&xxe;</Value></Tag></TagSet></Tagging>`,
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
			raw:        `<Delete><Object><Key>a</Key></Object></Delete>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "wrong xml namespace",
			raw:        `<Tagging xmlns="http://evil.example/ns"><TagSet/></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "missing TagSet",
			raw:        `<Tagging></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "duplicate TagSet",
			raw:        `<Tagging><TagSet/><TagSet/></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "unknown element in Tagging",
			raw:        `<Tagging><TagSet/><Unexpected/></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "unknown element in TagSet",
			raw:        `<Tagging><TagSet><NotATag/></TagSet></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "unknown element in Tag",
			raw:        `<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value><Extra>x</Extra></Tag></TagSet></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "missing Key in Tag",
			raw:        `<Tagging><TagSet><Tag><Value>v</Value></Tag></TagSet></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "missing Value in Tag",
			raw:        `<Tagging><TagSet><Tag><Key>k</Key></Tag></TagSet></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "duplicate Key inside single Tag",
			raw:        `<Tagging><TagSet><Tag><Key>k1</Key><Key>k2</Key><Value>v</Value></Tag></TagSet></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "duplicate Value inside single Tag",
			raw:        `<Tagging><TagSet><Tag><Key>k</Key><Value>v1</Value><Value>v2</Value></Tag></TagSet></Tagging>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "unclosed xml tag",
			raw:        `<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag>`,
			wantCode:   "MalformedXML",
			wantTarget: s3.ErrMalformedXML,
		},
		{
			name:       "empty Key rejected as InvalidTag",
			raw:        `<Tagging><TagSet><Tag><Key></Key><Value>v</Value></Tag></TagSet></Tagging>`,
			wantCode:   "InvalidTag",
			wantTarget: s3.ErrInvalidTag,
		},
		{
			name:       "duplicate Key across Tag entries rejected as InvalidTag",
			raw:        `<Tagging><TagSet><Tag><Key>dup</Key><Value>1</Value></Tag><Tag><Key>dup</Key><Value>2</Value></Tag></TagSet></Tagging>`,
			wantCode:   "InvalidTag",
			wantTarget: s3.ErrInvalidTag,
		},
		{
			name:       "duplicate Key with identical value rejected as InvalidTag",
			raw:        `<Tagging><TagSet><Tag><Key>dup</Key><Value>same</Value></Tag><Tag><Key>dup</Key><Value>same</Value></Tag></TagSet></Tagging>`,
			wantCode:   "InvalidTag",
			wantTarget: s3.ErrInvalidTag,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.nilReader {
				_, err = s3.ParseTaggingXML(nil)
			} else {
				_, err = s3.ParseTaggingXML(strings.NewReader(tc.raw))
			}
			if err == nil {
				t.Fatalf("ParseTaggingXML succeeded, want %s", tc.wantCode)
			}
			if !errors.Is(err, tc.wantTarget) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantTarget)
			}
			if errors.Is(tc.wantTarget, s3.ErrInvalidTag) && errors.Is(err, s3.ErrMalformedXML) {
				t.Fatalf("InvalidTag error unexpectedly matched ErrMalformedXML: %v", err)
			}
			mapped := s3.MapError(err)
			if mapped == nil || mapped.Status != http.StatusBadRequest || mapped.Code != tc.wantCode {
				t.Fatalf("MapError(%v) = %+v, want 400 %s", err, mapped, tc.wantCode)
			}
		})
	}
}

func TestMarshalTaggingXMLDeterministicAndRoundTrip(t *testing.T) {
	t.Parallel()
	// Empty and nil maps both emit canonical empty <TagSet></TagSet> with S3 xmlns.
	for name, input := range map[string]map[string]string{
		"nil":   nil,
		"empty": {},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := s3.MarshalTaggingXML(input)
			if err != nil {
				t.Fatalf("MarshalTaggingXML: %v", err)
			}
			want := xml.Header + `<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet></TagSet></Tagging>`
			if string(data) != want {
				t.Fatalf("MarshalTaggingXML = %q, want %q", string(data), want)
			}
			parsed, err := s3.ParseTaggingXML(bytes.NewReader(data))
			if err != nil || len(parsed) != 0 {
				t.Fatalf("round-trip empty = (%#v, %v)", parsed, err)
			}
		})
	}

	tags := map[string]string{
		"zeta":  "last",
		"alpha": "first",
		"mid":   "a+b=c/d:e@f",
		"empty": "",
		"日本語":   "値",
	}

	first, err := s3.MarshalTaggingXML(tags)
	if err != nil {
		t.Fatalf("MarshalTaggingXML: %v", err)
	}
	want := xml.Header +
		`<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
		`<TagSet>` +
		`<Tag><Key>alpha</Key><Value>first</Value></Tag>` +
		`<Tag><Key>empty</Key><Value></Value></Tag>` +
		`<Tag><Key>mid</Key><Value>a+b=c/d:e@f</Value></Tag>` +
		`<Tag><Key>zeta</Key><Value>last</Value></Tag>` +
		`<Tag><Key>日本語</Key><Value>値</Value></Tag>` +
		`</TagSet></Tagging>`
	if string(first) != want {
		t.Fatalf("MarshalTaggingXML =\n%s\nwant:\n%s", string(first), want)
	}

	for i := 0; i < 20; i++ {
		again, err := s3.MarshalTaggingXML(tags)
		if err != nil {
			t.Fatalf("MarshalTaggingXML repeat %d: %v", i, err)
		}
		if !bytes.Equal(first, again) {
			t.Fatalf("MarshalTaggingXML non-deterministic on iteration %d", i)
		}
	}

	roundTripped, err := s3.ParseTaggingXML(bytes.NewReader(first))
	if err != nil {
		t.Fatalf("ParseTaggingXML round-trip: %v", err)
	}
	if !maps.Equal(roundTripped, tags) {
		t.Fatalf("round-trip = %#v, want %#v", roundTripped, tags)
	}
}

func TestParseTaggingHeader(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		name string
		raw  string
		want map[string]string
	}{
		{
			name: "empty header",
			raw:  "",
			want: map[string]string{},
		},
		{
			name: "single pair",
			raw:  "env=prod",
			want: map[string]string{"env": "prod"},
		},
		{
			name: "empty value",
			raw:  "flag=",
			want: map[string]string{"flag": ""},
		},
		{
			name: "bare key without equals",
			raw:  "bar",
			want: map[string]string{"bar": ""},
		},
		{
			name: "pair and bare key without equals",
			raw:  "foo=bar&bar",
			want: map[string]string{"foo": "bar", "bar": ""},
		},
		{
			name: "url encoded bare key",
			raw:  "key+one&key%20two=val",
			want: map[string]string{"key one": "", "key two": "val"},
		},
		{
			name: "whitespace bare key",
			raw:  "   ",
			want: map[string]string{"   ": ""},
		},
		{
			name: "value containing unencoded equals",
			raw:  "expr=a=b",
			want: map[string]string{"expr": "a=b"},
		},
		{
			name: "multiple pairs with url query encoding",
			raw:  "key+one=hello+world&key%20two=a%2Bb%2Fc%3Ad%40e&utf8=%E6%97%A5%E6%9C%AC%E8%AA%9E&empty=",
			want: map[string]string{
				"key one": "hello world",
				"key two": "a+b/c:d@e",
				"utf8":    "日本語",
				"empty":   "",
			},
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseTaggingHeader(tc.raw)
			if err != nil {
				t.Fatalf("ParseTaggingHeader(%q): %v", tc.raw, err)
			}
			if got == nil {
				t.Fatalf("ParseTaggingHeader(%q) returned nil map", tc.raw)
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("ParseTaggingHeader(%q) = %#v, want %#v", tc.raw, got, tc.want)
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
		{"bad percent in bare key", "%ZZ", "InvalidArgument", s3.ErrInvalidArgument},
		{"bad percent in key", "%ZZ=1", "InvalidArgument", s3.ErrInvalidArgument},
		{"bad percent in value", "a=%2", "InvalidArgument", s3.ErrInvalidArgument},
		{"invalid utf-8 raw", "a=\xff", "InvalidArgument", s3.ErrInvalidArgument},
		{"invalid utf-8 percent decoded", "a=%FF%FE", "InvalidArgument", s3.ErrInvalidArgument},
		{"invalid utf-8 percent decoded bare key", "%FF%FE", "InvalidArgument", s3.ErrInvalidArgument},
		{"control char crlf", "a=1\r\nInject: 1", "InvalidArgument", s3.ErrInvalidArgument},
		{"control char crlf bare key", "bar\r\n", "InvalidArgument", s3.ErrInvalidArgument},
		{"control char nul", "a=1\x00", "InvalidArgument", s3.ErrInvalidArgument},
		{"oversized header", "k=" + strings.Repeat("v", int(s3.MaxConfigXMLBytes)+16), "InvalidArgument", s3.ErrInvalidArgument},
		{"empty key", "=val", "InvalidTag", s3.ErrInvalidTag},
		{"empty key in second pair", "a=1&=2", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate key", "a=1&a=2", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate pair and bare key", "bar=1&bar", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate bare key and pair", "bar&bar=1", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate bare keys", "bar&bar", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate key via percent/plus equivalence", "a%20b=1&a+b=2", "InvalidTag", s3.ErrInvalidTag},
		{"duplicate bare key via percent/plus equivalence", "a%20b&a+b", "InvalidTag", s3.ErrInvalidTag},
	}

	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.ParseTaggingHeader(tc.raw)
			if err == nil {
				t.Fatalf("ParseTaggingHeader(%q) succeeded, want %s", tc.raw, tc.wantCode)
			}
			if !errors.Is(err, tc.wantTarget) {
				t.Fatalf("ParseTaggingHeader(%q) err=%v, want target %v", tc.raw, err, tc.wantTarget)
			}
			mapped := s3.MapError(err)
			if mapped == nil || mapped.Status != http.StatusBadRequest || mapped.Code != tc.wantCode {
				t.Fatalf("MapError(%v) = %+v, want 400 %s", err, mapped, tc.wantCode)
			}
		})
	}
}

func TestParseTaggingDirective(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"", "COPY", " COPY "} {
		replace, err := s3.ParseTaggingDirective(raw)
		if err != nil || replace {
			t.Fatalf("ParseTaggingDirective(%q) = (%v, %v), want (false, nil)", raw, replace, err)
		}
	}
	for _, raw := range []string{"REPLACE", " REPLACE "} {
		replace, err := s3.ParseTaggingDirective(raw)
		if err != nil || !replace {
			t.Fatalf("ParseTaggingDirective(%q) = (%v, %v), want (true, nil)", raw, replace, err)
		}
	}
	for _, raw := range []string{"copy", "replace", "MERGE"} {
		if _, err := s3.ParseTaggingDirective(raw); !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("ParseTaggingDirective(%q) err=%v, want ErrInvalidArgument", raw, err)
		}
	}
}

func TestValidateTagSet(t *testing.T) {
	t.Parallel()
	// Empty/nil tag sets are valid.
	if err := s3.ValidateTagSet(nil, s3.MaxObjectTags); err != nil {
		t.Fatalf("ValidateTagSet(nil) = %v", err)
	}
	if err := s3.ValidateTagSet(map[string]string{}, 0); err != nil {
		t.Fatalf("ValidateTagSet(empty, 0) = %v", err)
	}

	// Exact object (10) and bucket (50) tag count limits.
	makeNTags := func(n int) map[string]string {
		m := make(map[string]string, n)
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("k%02d", i)] = fmt.Sprintf("v%02d", i)
		}
		return m
	}
	if err := s3.ValidateTagSet(makeNTags(s3.MaxObjectTags), s3.MaxObjectTags); err != nil {
		t.Fatalf("ValidateTagSet(10, 10) = %v", err)
	}
	if err := s3.ValidateTagSet(makeNTags(s3.MaxObjectTags+1), s3.MaxObjectTags); !errors.Is(err, s3.ErrInvalidTag) {
		t.Fatalf("ValidateTagSet(11, 10) = %v, want ErrInvalidTag", err)
	}
	if err := s3.ValidateTagSet(makeNTags(s3.MaxBucketTags), s3.MaxBucketTags); err != nil {
		t.Fatalf("ValidateTagSet(50, 50) = %v", err)
	}
	if err := s3.ValidateTagSet(makeNTags(s3.MaxBucketTags+1), s3.MaxBucketTags); !errors.Is(err, s3.ErrInvalidTag) {
		t.Fatalf("ValidateTagSet(51, 50) = %v, want ErrInvalidTag", err)
	}
	if err := s3.ValidateTagSet(map[string]string{}, -1); !errors.Is(err, s3.ErrInvalidTag) {
		t.Fatalf("ValidateTagSet(empty, -1) = %v, want ErrInvalidTag", err)
	}

	// Exact length boundaries (ASCII and multi-byte Unicode runes) and allowed special charset.
	validTagSets := []struct {
		name string
		tags map[string]string
	}{
		{"key 128 ascii, val 256 ascii", map[string]string{strings.Repeat("k", 128): strings.Repeat("v", 256)}},
		{"key 128 unicode runes, val 256 unicode runes", map[string]string{strings.Repeat("日", 128): strings.Repeat("値", 256)}},
		{"all allowed punctuation and space", map[string]string{"A0 +-=._:/@z": "09 +-=._:/@Z"}},
		{"empty value allowed", map[string]string{"flag": ""}},
	}
	for _, tc := range validTagSets {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if err := s3.ValidateTagSet(tc.tags, s3.MaxObjectTags); err != nil {
				t.Fatalf("ValidateTagSet(%s) = %v, want nil", tc.name, err)
			}
		})
	}

	// Invalid key/value lengths, UTF-8, and forbidden characters.
	invalidTagSets := []struct {
		name string
		tags map[string]string
	}{
		{"empty key", map[string]string{"": "v"}},
		{"key 129 ascii", map[string]string{strings.Repeat("k", 129): "v"}},
		{"key 129 unicode", map[string]string{strings.Repeat("日", 129): "v"}},
		{"val 257 ascii", map[string]string{"k": strings.Repeat("v", 257)}},
		{"val 257 unicode", map[string]string{"k": strings.Repeat("値", 257)}},
		{"invalid utf-8 key", map[string]string{"bad\xff": "v"}},
		{"invalid utf-8 val", map[string]string{"k": "bad\xff"}},
		{"tab in key", map[string]string{"a\tb": "v"}},
		{"newline in value", map[string]string{"k": "a\nb"}},
		{"nul in value", map[string]string{"k": "a\x00b"}},
		{"bang in key", map[string]string{"bad!": "v"}},
		{"asterisk in key", map[string]string{"bad*": "v"}},
		{"ampersand in value", map[string]string{"k": "a&b"}},
		{"angle bracket in value", map[string]string{"k": "<tag>"}},
		{"question mark in key", map[string]string{"k?": "v"}},
		{"comma in value", map[string]string{"k": "a,b"}},
		{"quote in value", map[string]string{"k": `a"b`}},
		{"backslash in key", map[string]string{`a\b`: "v"}},
		{"percent in value", map[string]string{"k": "100%"}},
	}
	for _, tc := range invalidTagSets {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			err := s3.ValidateTagSet(tc.tags, s3.MaxObjectTags)
			if !errors.Is(err, s3.ErrInvalidTag) {
				t.Fatalf("ValidateTagSet(%s) = %v, want ErrInvalidTag", tc.name, err)
			}
			mapped := s3.MapError(err)
			if mapped == nil || mapped.Status != http.StatusBadRequest || mapped.Code != "InvalidTag" {
				t.Fatalf("MapError(%v) = %+v, want 400 InvalidTag", err, mapped)
			}
		})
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
			assertMappedStatusAndXML(t, err, map[int][]string{
				http.StatusBadRequest: {"MalformedXML", "InvalidTag"},
			})
			return
		}
		if tags == nil {
			t.Fatal("ParseTaggingXML returned nil map on success")
		}
		for k, v := range tags {
			if k == "" || !utf8.ValidString(k) || !utf8.ValidString(v) {
				t.Fatalf("ParseTaggingXML returned invalid tag (%q=%q)", k, v)
			}
		}

		if s3.ValidateTagSet(tags, s3.MaxBucketTags) == nil {
			marshaled, mErr := s3.MarshalTaggingXML(tags)
			if mErr != nil {
				t.Fatalf("MarshalTaggingXML failed for validated tags: %v", mErr)
			}
			reparsed, rErr := s3.ParseTaggingXML(bytes.NewReader(marshaled))
			if rErr != nil {
				t.Fatalf("ParseTaggingXML round-trip failed: %v (xml=%s)", rErr, marshaled)
			}
			if !maps.Equal(reparsed, tags) {
				t.Fatalf("round-trip mismatch: got %#v, want %#v", reparsed, tags)
			}
		}
	})
}

func FuzzParseTaggingHeader(f *testing.F) {
	seeds := []string{
		"",
		"env=prod",
		"key+one=hello+world&k2=a%2Bb%2Fc%3Ad%40e&empty=",
		"a=1&a=2",
		"a%20b=1&a+b=2",
		"=val",
		"keyonly",
		"a=1&&b=2",
		"a=%ZZ",
		"a=%FF%FE",
		"a=1\r\nX-Inject: 1",
		"utf8=%E6%97%A5%E6%9C%AC%E8%AA%9E",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		tags, err := s3.ParseTaggingHeader(raw)
		if err != nil {
			assertMappedStatusAndXML(t, err, map[int][]string{
				http.StatusBadRequest: {"InvalidArgument", "InvalidTag"},
			})
			return
		}
		if tags == nil {
			t.Fatal("ParseTaggingHeader returned nil map on success")
		}
		for k, v := range tags {
			if k == "" || !utf8.ValidString(k) || !utf8.ValidString(v) {
				t.Fatalf("ParseTaggingHeader returned invalid tag (%q=%q)", k, v)
			}
		}

		if s3.ValidateTagSet(tags, s3.MaxObjectTags) == nil {
			marshaled, mErr := s3.MarshalTaggingXML(tags)
			if mErr != nil {
				t.Fatalf("MarshalTaggingXML failed: %v", mErr)
			}
			reparsed, rErr := s3.ParseTaggingXML(bytes.NewReader(marshaled))
			if rErr != nil {
				t.Fatalf("ParseTaggingXML round-trip failed: %v", rErr)
			}
			if !maps.Equal(reparsed, tags) {
				t.Fatalf("round-trip mismatch: got %#v, want %#v", reparsed, tags)
			}
		}
	})
}

func assertMappedStatusAndXML(t *testing.T, err error, allowed map[int][]string) {
	t.Helper()
	mapped := s3.MapError(err)
	if mapped == nil {
		t.Fatalf("MapError(%v) = nil", err)
	}
	codes, ok := allowed[mapped.Status]
	if !ok {
		t.Fatalf("unexpected mapped status %d (%s) for err=%v", mapped.Status, mapped.Code, err)
	}
	codeMatch := false
	for _, c := range codes {
		if mapped.Code == c {
			codeMatch = true
			break
		}
	}
	if !codeMatch {
		t.Fatalf("unexpected mapped code %q (status=%d) for err=%v, want one of %v", mapped.Code, mapped.Status, err, codes)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "http://s3.test/bucket", nil)
	s3.WriteError(rec, req, mapped, "FUZZREQID")
	var parsed s3.ErrorResponse
	if uErr := xml.Unmarshal(rec.Body.Bytes(), &parsed); uErr != nil {
		t.Fatalf("WriteError produced unparseable XML: %v (body=%q)", uErr, rec.Body.String())
	}
}
