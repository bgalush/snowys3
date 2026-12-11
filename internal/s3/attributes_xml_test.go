package s3_test

import (
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestParseObjectAttributesHeader(t *testing.T) {
	t.Parallel()
	happy := []struct {
		name   string
		values []string
		want   s3.ObjectAttributeSet
	}{
		{"all attributes comma separated", []string{"ETag, Checksum, ObjectParts, StorageClass, ObjectSize"}, s3.ObjectAttributeSet{ETag: true, Checksum: true, ObjectParts: true, StorageClass: true, ObjectSize: true}},
		{"repeated headers", []string{"ETag", "ObjectSize", "StorageClass"}, s3.ObjectAttributeSet{ETag: true, StorageClass: true, ObjectSize: true}},
		{"mixed with duplicates and OWS", []string{" ETag , Checksum ", "ETag", "ObjectParts,Checksum"}, s3.ObjectAttributeSet{ETag: true, Checksum: true, ObjectParts: true}},
	}
	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseObjectAttributesHeader(tc.values)
			if err != nil || got != tc.want || got.Empty() {
				t.Fatalf("ParseObjectAttributesHeader(%v) = (%+v, %v), want %+v", tc.values, got, err, tc.want)
			}
		})
	}

	bad := []struct {
		name   string
		values []string
	}{
		{"nil slice", nil},
		{"empty slice", []string{}},
		{"empty string", []string{""}},
		{"whitespace only", []string{"  \t  "}},
		{"trailing comma", []string{"ETag,"}},
		{"leading comma", []string{",ETag"}},
		{"double comma", []string{"ETag,,ObjectSize"}},
		{"second header empty", []string{"ETag", ""}},
		{"unknown attribute", []string{"ETag,UnknownAttr"}},
		{"wrong case lowercase", []string{"etag"}},
		{"wrong case uppercase", []string{"ETAG"}},
		{"control char CR/LF/NUL", []string{"ETag\r\n"}},
		{"invalid UTF-8", []string{"\xff\xfe"}},
	}
	for _, tc := range bad {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseObjectAttributesHeader(tc.values)
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}
}

func TestParseObjectAttributesPartsHeaders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		maxPartsRaw string
		markerRaw   string
		wantMax     int
		wantMarker  int
	}{
		{"defaults", "", "", 1000, 0},
		{"min max-parts", "1", "", 1, 0},
		{"max bounds with OWS", " 1000 ", " 10000 ", 1000, 10000},
	} {
		gotMax, gotMarker, err := s3.ParseObjectAttributesPartsHeaders(tc.maxPartsRaw, tc.markerRaw)
		if err != nil || gotMax != tc.wantMax || gotMarker != tc.wantMarker {
			t.Fatalf("%s: got (%d, %d, %v), want (%d, %d, nil)", tc.name, gotMax, gotMarker, err, tc.wantMax, tc.wantMarker)
		}
	}

	for _, tc := range []struct {
		name        string
		maxPartsRaw string
		markerRaw   string
	}{
		{"max-parts zero", "0", ""},
		{"max-parts negative", "-1", ""},
		{"max-parts over 1000", "1001", ""},
		{"max-parts non-integer", "abc", ""},
		{"max-parts plus sign", "+5", ""},
		{"max-parts whitespace", "   ", ""},
		{"max-parts overflow", "99999999999999999999999", ""},
		{"max-parts control char", "10\n", ""},
		{"marker negative", "", "-1"},
		{"marker non-integer", "", "foo"},
		{"marker plus sign", "", "+1"},
		{"marker overflow", "", "99999999999999999999999"},
		{"marker invalid UTF-8", "", "\xff"},
	} {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, _, err := s3.ParseObjectAttributesPartsHeaders(tc.maxPartsRaw, tc.markerRaw)
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}
}

func TestMarshalGetObjectAttributesXMLSubsets(t *testing.T) {
	t.Parallel()
	zeroSize := int64(0)
	nonZeroSize := int64(15728640)
	allParts := []s3.ObjectAttributePartXML{
		s3.BuildObjectAttributePartXML(3, 5242880, storage.ChecksumCRC32C, "p3=="),
		s3.BuildObjectAttributePartXML(1, 5242880, storage.ChecksumCRC32C, "p1=="),
		s3.BuildObjectAttributePartXML(2, 5242880, storage.ChecksumCRC32C, "p2=="),
	}

	cases := []struct {
		name   string
		doc    s3.GetObjectAttributesOutputXML
		req    s3.ObjectAttributeSet
		want   []string
		forbid []string
	}{
		{
			name: "zero byte object unquoted ETag and omits absent fields",
			doc: s3.GetObjectAttributesOutputXML{
				ETag:        `"d41d8cd98f00b204e9800998ecf8427e"`,
				Checksum:    s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumNone, "", ""),
				ObjectParts: s3.BuildGetObjectAttributesPartsXML(nil, 1000, 0),
				ObjectSize:  &zeroSize,
			},
			req:    s3.ObjectAttributeSet{ETag: true, Checksum: true, ObjectParts: true, StorageClass: true, ObjectSize: true},
			want:   []string{`<ETag>d41d8cd98f00b204e9800998ecf8427e</ETag>`, `<StorageClass>STANDARD</StorageClass>`, `<ObjectSize>0</ObjectSize>`},
			forbid: []string{`<ETag>"`, `<Checksum>`, `<ObjectParts>`},
		},
		{
			name: "partial subset omits unrequested fields",
			doc: s3.GetObjectAttributesOutputXML{
				ETag:         `"abc123-3"`,
				Checksum:     s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumCRC32C, "objcrc==-3", "COMPOSITE"),
				ObjectParts:  s3.BuildGetObjectAttributesPartsXML(allParts, 2, 0),
				StorageClass: "STANDARD",
				ObjectSize:   &nonZeroSize,
			},
			req:    s3.ObjectAttributeSet{ETag: true},
			want:   []string{`<ETag>abc123-3</ETag>`},
			forbid: []string{`<Checksum>`, `<ObjectParts>`, `<StorageClass>`, `<ObjectSize>`},
		},
		{
			name:   "checksum without digest omitted",
			doc:    s3.GetObjectAttributesOutputXML{Checksum: &s3.GetObjectAttributesChecksumXML{ChecksumType: "FULL_OBJECT"}},
			req:    s3.ObjectAttributeSet{Checksum: true},
			forbid: []string{`<Checksum>`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := s3.MarshalGetObjectAttributesXML(tc.doc, tc.req)
			if err != nil {
				t.Fatalf("MarshalGetObjectAttributesXML: %v", err)
			}
			xmlStr := string(raw)
			for _, w := range tc.want {
				if !strings.Contains(xmlStr, w) {
					t.Fatalf("missing %s in %s", w, xmlStr)
				}
			}
			for _, f := range tc.forbid {
				if strings.Contains(xmlStr, f) {
					t.Fatalf("unexpected %s in %s", f, xmlStr)
				}
			}
		})
	}
}

func TestBuildGetObjectAttributesPartsAndChecksum(t *testing.T) {
	t.Parallel()
	allParts := []s3.ObjectAttributePartXML{
		s3.BuildObjectAttributePartXML(3, 5242880, storage.ChecksumCRC32C, "p3=="),
		s3.BuildObjectAttributePartXML(1, 5242880, storage.ChecksumCRC32C, "p1=="),
		s3.BuildObjectAttributePartXML(2, 5242880, storage.ChecksumCRC32C, "p2=="),
	}

	page1 := s3.BuildGetObjectAttributesPartsXML(allParts, 2, 0)
	if page1 == nil || page1.TotalPartsCount != 3 || !page1.IsTruncated || page1.NextPartNumberMarker != 2 || len(page1.Parts) != 2 || page1.Parts[0].PartNumber != 1 {
		t.Fatalf("unexpected page1: %+v", page1)
	}
	page2 := s3.BuildGetObjectAttributesPartsXML(allParts, 2, 2)
	if page2 == nil || page2.IsTruncated || page2.NextPartNumberMarker != 0 || len(page2.Parts) != 1 || page2.Parts[0].PartNumber != 3 {
		t.Fatalf("unexpected page2: %+v", page2)
	}
	clamped := s3.BuildGetObjectAttributesPartsXML(allParts, 5000, -3)
	if clamped == nil || clamped.MaxParts != s3.MaxObjectAttributesParts || clamped.PartNumberMarker != 0 {
		t.Fatalf("unexpected clamped: %+v", clamped)
	}
	if s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumCRC32, "   ", "FULL_OBJECT") != nil ||
		s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumAlgorithm("MD5"), "abc", "FULL_OBJECT") != nil {
		t.Fatal("expected nil for empty value or invalid checksum algorithm")
	}
}

func TestListBucketsTokenAndQuery(t *testing.T) {
	t.Parallel()
	if tok := s3.EncodeListBucketsToken(""); tok != "" {
		t.Fatalf("EncodeListBucketsToken(\"\") = %q, want empty", tok)
	}
	for _, name := range []string{"abc", "app-a", "my.dotted.bucket", strings.Repeat("b", 63)} {
		tok := s3.EncodeListBucketsToken(name)
		if tok == "" || strings.ContainsAny(tok, "+/=") {
			t.Fatalf("invalid encoded token %q for %q", tok, name)
		}
		if got, err := s3.DecodeListBucketsToken(tok); err != nil || got != name {
			t.Fatalf("DecodeListBucketsToken(%q) = (%q, %v), want %q", tok, got, err, name)
		}
	}

	canonical := s3.EncodeListBucketsToken("abcd")
	nonCanonical := canonical[:len(canonical)-1] + string(canonical[len(canonical)-1]+1)
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"invalid base64", "not!valid!token"},
		{"padded base64url", base64.URLEncoding.EncodeToString([]byte("v1:app-a"))},
		{"missing version prefix", base64.RawURLEncoding.EncodeToString([]byte("app-a"))},
		{"non-canonical trailing bits", nonCanonical},
		{"embedded LF", canonical[:4] + "\n" + canonical[4:]},
		{"empty bucket", base64.RawURLEncoding.EncodeToString([]byte("v1:"))},
		{"short bucket", base64.RawURLEncoding.EncodeToString([]byte("v1:ab"))},
		{"reserved snowy", base64.RawURLEncoding.EncodeToString([]byte("v1:snowy"))},
		{"uppercase bucket", base64.RawURLEncoding.EncodeToString([]byte("v1:BadBucket"))},
		{"underscore bucket", base64.RawURLEncoding.EncodeToString([]byte("v1:bad_bucket"))},
		{"oversized token", strings.Repeat("A", s3.MaxListBucketsContinuationTokenBytes+1)},
	} {
		t.Run("bad_token_"+tc.name, func(t *testing.T) {
			_, err := s3.DecodeListBucketsToken(tc.raw)
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}

	validTok := s3.EncodeListBucketsToken("app-b")
	for _, tc := range []struct {
		name string
		q    url.Values
		want s3.ListBucketsQuery
	}{
		{"defaults", url.Values{}, s3.ListBucketsQuery{MaxBuckets: 10000}},
		{"all params", url.Values{"max-buckets": {"2"}, "continuation-token": {validTok}, "prefix": {"app-"}}, s3.ListBucketsQuery{MaxBuckets: 2, HasMaxBuckets: true, ContinuationToken: "app-b", Prefix: "app-", HasPrefix: true}},
		{"empty token and empty prefix", url.Values{"continuation-token": {""}, "prefix": {""}}, s3.ListBucketsQuery{MaxBuckets: 10000, HasPrefix: true}},
	} {
		got, err := s3.ParseListBucketsQuery(tc.q)
		if err != nil || got != tc.want {
			t.Fatalf("ParseListBucketsQuery(%s) = (%+v, %v), want %+v", tc.name, got, err, tc.want)
		}
	}

	for _, tc := range []struct {
		name string
		q    url.Values
	}{
		{"max-buckets zero", url.Values{"max-buckets": {"0"}}},
		{"max-buckets negative", url.Values{"max-buckets": {"-5"}}},
		{"max-buckets over 10000", url.Values{"max-buckets": {"10001"}}},
		{"max-buckets empty", url.Values{"max-buckets": {""}}},
		{"max-buckets non-int", url.Values{"max-buckets": {"ten"}}},
		{"max-buckets leading space", url.Values{"max-buckets": {" 5"}}},
		{"max-buckets duplicate", url.Values{"max-buckets": {"1", "2"}}},
		{"continuation-token malformed", url.Values{"continuation-token": {"not-a-valid-token"}}},
		{"continuation-token duplicate", url.Values{"continuation-token": {validTok, validTok}}},
		{"prefix control char", url.Values{"prefix": {"app-\r\n"}}},
		{"prefix invalid UTF-8", url.Values{"prefix": {"\xff"}}},
		{"prefix duplicate", url.Values{"prefix": {"a", "b"}}},
	} {
		t.Run("bad_query_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseListBucketsQuery(tc.q)
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		})
	}
}

func FuzzParseObjectAttributesHeader(f *testing.F) {
	f.Add("ETag", "")
	f.Add("ETag,Checksum,ObjectParts,StorageClass,ObjectSize", "")
	f.Add("ETag, Checksum", "ObjectParts,StorageClass")
	f.Add("", "")
	f.Add("ETag,", "ObjectSize")
	f.Add("etag", "")
	f.Add("Unknown", "ETag")
	f.Add("ETag\r\n", "")
	f.Add("\xff\xfe", "")

	f.Fuzz(func(t *testing.T, v1, v2 string) {
		vals := []string{v1}
		if v2 != "" {
			vals = append(vals, v2)
		}

		set, err := s3.ParseObjectAttributesHeader(vals)
		if err != nil {
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
			return
		}
		if set.Empty() {
			t.Fatalf("ParseObjectAttributesHeader(%q) returned empty set without error", vals)
		}

		size := int64(0)
		raw, err := s3.MarshalGetObjectAttributesXML(s3.GetObjectAttributesOutputXML{
			ETag:         `"abc"`,
			Checksum:     s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumCRC32, "AAAAAQ==", "FULL_OBJECT"),
			ObjectParts:  s3.BuildGetObjectAttributesPartsXML([]s3.ObjectAttributePartXML{s3.BuildObjectAttributePartXML(1, 5, storage.ChecksumCRC32, "AAAAAQ==")}, 10, 0),
			StorageClass: s3.DefaultStorageClass,
			ObjectSize:   &size,
		}, set)
		if err != nil {
			t.Fatalf("MarshalGetObjectAttributesXML failed for valid set %+v: %v", set, err)
		}
		var parsed s3.GetObjectAttributesOutputXML
		if uErr := xml.Unmarshal(raw, &parsed); uErr != nil {
			t.Fatalf("marshaled GetObjectAttributesResponse is invalid XML: %v\n%s", uErr, string(raw))
		}
	})
}

func FuzzDecodeListBucketsToken(f *testing.F) {
	f.Add(s3.EncodeListBucketsToken("app-a"), "app-a")
	f.Add(s3.EncodeListBucketsToken("my.dotted.bucket"), "my.dotted.bucket")
	f.Add("", "")
	f.Add("Zm9v", "foo")
	f.Add("not!valid", "bad_bucket")
	f.Add(base64.RawURLEncoding.EncodeToString([]byte("v1:snowy")), "snowy")
	f.Add(strings.Repeat("a", 1025), strings.Repeat("b", 63))

	f.Fuzz(func(t *testing.T, rawToken, bucketName string) {
		if decoded, err := s3.DecodeListBucketsToken(rawToken); err != nil {
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		} else if !naming.ValidBucketName(decoded) || s3.EncodeListBucketsToken(decoded) != rawToken {
			t.Fatalf("accepted invalid/non-canonical token: raw=%q decoded=%q", rawToken, decoded)
		}

		encoded := s3.EncodeListBucketsToken(bucketName)
		if naming.ValidBucketName(bucketName) {
			if rt, err := s3.DecodeListBucketsToken(encoded); err != nil || rt != bucketName {
				t.Fatalf("round-trip failed for %q: token=%q got=(%q, %v)", bucketName, encoded, rt, err)
			}
		} else if bucketName != "" {
			if _, err := s3.DecodeListBucketsToken(encoded); err == nil {
				t.Fatalf("DecodeListBucketsToken accepted encoded invalid bucket name %q", bucketName)
			}
		}
	})
}
