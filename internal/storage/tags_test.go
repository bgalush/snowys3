package storage_test

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestValidateTagAndLimits(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		name string
		k, v string
	}{
		{name: "simple ascii", k: "env", v: "prod"},
		{name: "empty value", k: "flag", v: ""},
		{name: "all allowed punctuation", k: "a+-=._:/@ 09AZ", v: "v+-=._:/@ 09AZ"},
		{name: "unicode letters and digits", k: "環境_café_١٢٣", v: "日本語テスト 42"},
		{name: "max key length 128 multibyte runes", k: strings.Repeat("é", storage.MaxTagKeyLength), v: "ok"},
		{name: "max value length 256 multibyte runes", k: "k", v: strings.Repeat("日", storage.MaxTagValueLength)},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := storage.ValidateTag(tc.k, tc.v); err != nil {
				t.Fatalf("ValidateTag(%q, %q) = %v, want nil", tc.k, tc.v, err)
			}
		})
	}

	invalidCases := []struct {
		name string
		k, v string
	}{
		{name: "empty key", k: "", v: "val"},
		{name: "key exceeds 128 runes", k: strings.Repeat("a", storage.MaxTagKeyLength+1), v: "val"},
		{name: "value exceeds 256 runes", k: "k", v: strings.Repeat("v", storage.MaxTagValueLength+1)},
		{name: "invalid key char asterisk", k: "a*b", v: "v"},
		{name: "invalid key char question", k: "a?b", v: "v"},
		{name: "invalid key char bang", k: "a!b", v: "v"},
		{name: "invalid key char semicolon", k: "a;b", v: "v"},
		{name: "invalid key char newline", k: "a\nb", v: "v"},
		{name: "invalid key char tab", k: "a\tb", v: "v"},
		{name: "invalid value char angle", k: "k", v: "<script>"},
		{name: "invalid value char ampersand", k: "k", v: "a&b"},
		{name: "invalid value char null", k: "k", v: "a\x00b"},
		{name: "invalid utf8 key", k: string([]byte{0xff, 0xfe}), v: "v"},
		{name: "invalid utf8 value", k: "k", v: string([]byte{0xff, 0xfe})},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := storage.ValidateTag(tc.k, tc.v); !errors.Is(err, storage.ErrInvalidTag) {
				t.Fatalf("ValidateTag(%q, %q) = %v, want ErrInvalidTag", tc.k, tc.v, err)
			}
		})
	}

	// Object tag count limit: 10 allowed, 11 rejected.
	objTags := make(map[string]string, storage.MaxObjectTags)
	for i := range storage.MaxObjectTags {
		objTags[fmt.Sprintf("k%d", i)] = fmt.Sprintf("v%d", i)
	}
	if err := storage.ValidateObjectTags(objTags); err != nil {
		t.Fatalf("ValidateObjectTags(10 tags): %v", err)
	}
	objTags["extra"] = "too-many"
	if err := storage.ValidateObjectTags(objTags); !errors.Is(err, storage.ErrInvalidTag) {
		t.Fatalf("ValidateObjectTags(11 tags) = %v, want ErrInvalidTag", err)
	}

	// Bucket tag count limit: 50 allowed, 51 rejected.
	bktTags := make(map[string]string, storage.MaxBucketTags)
	for i := range storage.MaxBucketTags {
		bktTags[fmt.Sprintf("bk%d", i)] = fmt.Sprintf("bv%d", i)
	}
	if err := storage.ValidateBucketTags(bktTags); err != nil {
		t.Fatalf("ValidateBucketTags(50 tags): %v", err)
	}
	bktTags["extra"] = "too-many"
	if err := storage.ValidateBucketTags(bktTags); !errors.Is(err, storage.ErrInvalidTag) {
		t.Fatalf("ValidateBucketTags(51 tags) = %v, want ErrInvalidTag", err)
	}
}

func TestParseTaggingQuery(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		raw     string
		want    map[string]string
		wantErr error
	}{
		{name: "empty", raw: "", want: map[string]string{}},
		{name: "single pair", raw: "env=prod", want: map[string]string{"env": "prod"}},
		{name: "multiple pairs with spaces and escapes", raw: "k1=hello+world&k2=a%20b&k3=x%3Dy", want: map[string]string{"k1": "hello world", "k2": "a b", "k3": "x=y"}},
		{name: "empty value", raw: "empty=", want: map[string]string{"empty": ""}},
		{name: "bare key without equals", raw: "bar", want: map[string]string{"bar": ""}},
		{name: "pair and bare key without equals", raw: "foo=bar&bar", want: map[string]string{"foo": "bar", "bar": ""}},
		{name: "equals inside value", raw: "expr=a=b=c", want: map[string]string{"expr": "a=b=c"}},
		{name: "duplicate raw key", raw: "a=1&a=2", wantErr: storage.ErrInvalidTag},
		{name: "duplicate pair and bare key", raw: "bar=1&bar", wantErr: storage.ErrInvalidTag},
		{name: "duplicate bare key and pair", raw: "bar&bar=1", wantErr: storage.ErrInvalidTag},
		{name: "duplicate bare keys", raw: "bar&bar", wantErr: storage.ErrInvalidTag},
		{name: "duplicate after unescape", raw: "a+b=1&a%20b=2", wantErr: storage.ErrInvalidTag},
		{name: "trailing ampersand", raw: "a=1&", wantErr: storage.ErrInvalidTag},
		{name: "leading ampersand", raw: "&a=1", wantErr: storage.ErrInvalidTag},
		{name: "double ampersand", raw: "a=1&&b=2", wantErr: storage.ErrInvalidTag},
		{name: "malformed percent escape in bare key", raw: "%ZZ", wantErr: storage.ErrInvalidTag},
		{name: "malformed percent escape in key", raw: "%ZZ=1", wantErr: storage.ErrInvalidTag},
		{name: "malformed percent escape in value", raw: "a=%ZZ", wantErr: storage.ErrInvalidTag},
		{name: "invalid char after unescape", raw: "a=bad%21", wantErr: storage.ErrInvalidTag},
		{name: "invalid char in bare key", raw: "bar%21", wantErr: storage.ErrInvalidTag},
		{name: "control char in bare key", raw: "bar\r\n", wantErr: storage.ErrInvalidTag},
		{name: "empty key", raw: "=val", wantErr: storage.ErrInvalidTag},
		{name: "more than 10 tags", raw: "k0=0&k1=1&k2=2&k3=3&k4=4&k5=5&k6=6&k7=7&k8=8&k9=9&k10=10", wantErr: storage.ErrInvalidTag},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := storage.ParseTaggingQuery(tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ParseTaggingQuery(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseTaggingQuery(%q) unexpected err: %v", tc.raw, err)
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("ParseTaggingQuery(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestParseTaggingDirectiveAndJSONRoundTrip(t *testing.T) {
	t.Parallel()
	if rep, err := storage.ParseTaggingDirective(""); err != nil || rep {
		t.Fatalf("ParseTaggingDirective('') = (%v, %v), want (false, nil)", rep, err)
	}
	if rep, err := storage.ParseTaggingDirective("COPY"); err != nil || rep {
		t.Fatalf("ParseTaggingDirective('COPY') = (%v, %v), want (false, nil)", rep, err)
	}
	if rep, err := storage.ParseTaggingDirective("REPLACE"); err != nil || !rep {
		t.Fatalf("ParseTaggingDirective('REPLACE') = (%v, %v), want (true, nil)", rep, err)
	}
	if _, err := storage.ParseTaggingDirective("MERGE"); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("ParseTaggingDirective('MERGE') err = %v, want ErrInvalidArgument", err)
	}

	encoded, err := storage.EncodeTagsJSON(nil)
	if err != nil || encoded != "{}" {
		t.Fatalf("EncodeTagsJSON(nil) = (%q, %v), want ('{}', nil)", encoded, err)
	}
	decoded, err := storage.DecodeTagsJSON("")
	if err != nil || decoded == nil || len(decoded) != 0 {
		t.Fatalf("DecodeTagsJSON('') = (%v, %v), want empty non-nil map", decoded, err)
	}

	orig := map[string]string{"env": "prod", "owner": "alice@example.com", "empty": ""}
	encoded, err = storage.EncodeTagsJSON(orig)
	if err != nil {
		t.Fatalf("EncodeTagsJSON: %v", err)
	}
	decoded, err = storage.DecodeTagsJSON(encoded)
	if err != nil {
		t.Fatalf("DecodeTagsJSON: %v", err)
	}
	if !maps.Equal(decoded, orig) {
		t.Fatalf("DecodeTagsJSON round-trip = %v, want %v", decoded, orig)
	}

	if _, err := storage.DecodeTagsJSON("{not-json"); err == nil {
		t.Fatal("DecodeTagsJSON invalid JSON = nil, want error")
	}

	// Verify S3 error mappings for newly added sentinels.
	errChecks := []struct {
		err    error
		status int
		code   string
	}{
		{storage.ErrInvalidTag, http.StatusBadRequest, "InvalidTag"},
		{storage.ErrNoSuchTagSet, http.StatusNotFound, "NoSuchTagSet"},
		{storage.ErrMethodNotAllowed, http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{storage.ErrNoSuchVersion, http.StatusNotFound, "NoSuchVersion"},
	}
	for _, ec := range errChecks {
		if got := storage.StatusCode(ec.err); got != ec.status {
			t.Fatalf("StatusCode(%v) = %d, want %d", ec.err, got, ec.status)
		}
		if got := storage.ErrorCode(ec.err); got != ec.code {
			t.Fatalf("ErrorCode(%v) = %q, want %q", ec.err, got, ec.code)
		}
	}
}

func FuzzParseTaggingQuery(f *testing.F) {
	f.Add("")
	f.Add("k1=v1&k2=v2")
	f.Add("a+b=c%20d&empty=&onlykey")
	f.Add("dup=1&dup=2")
	f.Add("bad=%ZZ")
	f.Add("bad=val!")

	f.Fuzz(func(t *testing.T, raw string) {
		tags, err := storage.ParseTaggingQuery(raw)
		if err != nil {
			return
		}
		if err := storage.ValidateObjectTags(tags); err != nil {
			t.Fatalf("ParseTaggingQuery(%q) returned invalid tags %v: %v", raw, tags, err)
		}
		encoded, err := storage.EncodeTagsJSON(tags)
		if err != nil {
			t.Fatalf("EncodeTagsJSON(%v): %v", tags, err)
		}
		decoded, err := storage.DecodeTagsJSON(encoded)
		if err != nil {
			t.Fatalf("DecodeTagsJSON(%q): %v", encoded, err)
		}
		if !maps.Equal(decoded, tags) {
			t.Fatalf("JSON round-trip mismatch: got %v, want %v", decoded, tags)
		}
	})
}
