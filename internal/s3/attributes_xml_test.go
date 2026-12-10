package s3_test

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	awstypes "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
)

func assertInvalidArgument(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected 400 InvalidArgument error, got nil")
	}
	if !errors.Is(err, s3.ErrInvalidArgument) {
		t.Fatalf("error %v does not wrap ErrInvalidArgument", err)
	}
	mapped := s3.MapError(err)
	if mapped == nil || mapped.Status != http.StatusBadRequest || mapped.Code != "InvalidArgument" {
		t.Fatalf("MapError(%v) = %+v, want 400 InvalidArgument", err, mapped)
	}
}

func TestParseObjectAttributesHeaderHappy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		values []string
		want   s3.ObjectAttributeSet
	}{
		{
			name:   "single ETag",
			values: []string{"ETag"},
			want:   s3.ObjectAttributeSet{ETag: true},
		},
		{
			name:   "single Checksum",
			values: []string{"Checksum"},
			want:   s3.ObjectAttributeSet{Checksum: true},
		},
		{
			name:   "single ObjectParts",
			values: []string{"ObjectParts"},
			want:   s3.ObjectAttributeSet{ObjectParts: true},
		},
		{
			name:   "single StorageClass",
			values: []string{"StorageClass"},
			want:   s3.ObjectAttributeSet{StorageClass: true},
		},
		{
			name:   "single ObjectSize",
			values: []string{"ObjectSize"},
			want:   s3.ObjectAttributeSet{ObjectSize: true},
		},
		{
			name:   "comma separated all attributes with spaces",
			values: []string{"ETag, Checksum, ObjectParts, StorageClass, ObjectSize"},
			want: s3.ObjectAttributeSet{
				ETag:         true,
				Checksum:     true,
				ObjectParts:  true,
				StorageClass: true,
				ObjectSize:   true,
			},
		},
		{
			name:   "repeated headers as sent by aws-sdk-go-v2",
			values: []string{"ETag", "ObjectSize", "StorageClass"},
			want: s3.ObjectAttributeSet{
				ETag:         true,
				StorageClass: true,
				ObjectSize:   true,
			},
		},
		{
			name:   "mixed comma separated repeated and duplicates",
			values: []string{" ETag , Checksum ", "ETag", "ObjectParts,Checksum"},
			want: s3.ObjectAttributeSet{
				ETag:        true,
				Checksum:    true,
				ObjectParts: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseObjectAttributesHeader(tc.values)
			if err != nil {
				t.Fatalf("ParseObjectAttributesHeader(%v) unexpected error: %v", tc.values, err)
			}
			if got != tc.want {
				t.Fatalf("ParseObjectAttributesHeader(%v) = %+v, want %+v", tc.values, got, tc.want)
			}
			if got.Empty() {
				t.Fatalf("expected non-empty ObjectAttributeSet")
			}
		})
	}
}

func TestParseObjectAttributesHeaderErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		values []string
	}{
		{name: "nil slice", values: nil},
		{name: "empty slice", values: []string{}},
		{name: "empty string", values: []string{""}},
		{name: "whitespace only", values: []string{"  \t  "}},
		{name: "trailing comma", values: []string{"ETag,"}},
		{name: "leading comma", values: []string{",ETag"}},
		{name: "double comma", values: []string{"ETag,,ObjectSize"}},
		{name: "second header empty", values: []string{"ETag", ""}},
		{name: "unknown attribute", values: []string{"MD5"}},
		{name: "unknown mixed with valid", values: []string{"ETag,UnknownAttr"}},
		{name: "wrong case lowercase", values: []string{"etag"}},
		{name: "wrong case uppercase", values: []string{"ETAG"}},
		{name: "wrong case objectsize", values: []string{"objectSize"}},
		{name: "control char CR", values: []string{"ETag\r"}},
		{name: "control char LF", values: []string{"ETag\n"}},
		{name: "control char NUL", values: []string{"ETag\x00"}},
		{name: "invalid UTF-8", values: []string{"\xff\xfe"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.ParseObjectAttributesHeader(tc.values)
			assertInvalidArgument(t, err)
		})
	}
}

func TestParseObjectAttributesPartsHeaders(t *testing.T) {
	t.Parallel()
	happy := []struct {
		name        string
		maxPartsRaw string
		markerRaw   string
		wantMax     int
		wantMarker  int
	}{
		{name: "defaults when omitted", maxPartsRaw: "", markerRaw: "", wantMax: 1000, wantMarker: 0},
		{name: "min max-parts", maxPartsRaw: "1", markerRaw: "", wantMax: 1, wantMarker: 0},
		{name: "max max-parts", maxPartsRaw: "1000", markerRaw: "0", wantMax: 1000, wantMarker: 0},
		{name: "custom bounds with OWS", maxPartsRaw: " 25 ", markerRaw: " 12 ", wantMax: 25, wantMarker: 12},
		{name: "large valid marker", maxPartsRaw: "500", markerRaw: "10000", wantMax: 500, wantMarker: 10000},
	}

	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			gotMax, gotMarker, err := s3.ParseObjectAttributesPartsHeaders(tc.maxPartsRaw, tc.markerRaw)
			if err != nil {
				t.Fatalf("ParseObjectAttributesPartsHeaders(%q, %q) unexpected error: %v", tc.maxPartsRaw, tc.markerRaw, err)
			}
			if gotMax != tc.wantMax || gotMarker != tc.wantMarker {
				t.Fatalf("got (%d, %d), want (%d, %d)", gotMax, gotMarker, tc.wantMax, tc.wantMarker)
			}
		})
	}

	bad := []struct {
		name        string
		maxPartsRaw string
		markerRaw   string
	}{
		{name: "max-parts zero", maxPartsRaw: "0"},
		{name: "max-parts negative", maxPartsRaw: "-1"},
		{name: "max-parts over 1000", maxPartsRaw: "1001"},
		{name: "max-parts non-integer", maxPartsRaw: "abc"},
		{name: "max-parts plus sign", maxPartsRaw: "+5"},
		{name: "max-parts float", maxPartsRaw: "1.5"},
		{name: "max-parts whitespace only", maxPartsRaw: "   "},
		{name: "max-parts overflow", maxPartsRaw: "99999999999999999999999"},
		{name: "max-parts control char", maxPartsRaw: "10\n"},
		{name: "max-parts invalid UTF-8", maxPartsRaw: "\xff"},
		{name: "marker negative", markerRaw: "-1"},
		{name: "marker non-integer", markerRaw: "foo"},
		{name: "marker plus sign", markerRaw: "+1"},
		{name: "marker whitespace only", markerRaw: "   "},
		{name: "marker overflow", markerRaw: "99999999999999999999999"},
		{name: "marker control char", markerRaw: "1\x00"},
		{name: "marker invalid UTF-8", markerRaw: "\xff"},
	}

	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := s3.ParseObjectAttributesPartsHeaders(tc.maxPartsRaw, tc.markerRaw)
			assertInvalidArgument(t, err)
		})
	}
}

func TestMarshalGetObjectAttributesXMLSubsetsAndZeroByte(t *testing.T) {
	t.Parallel()
	zeroSize := int64(0)
	nonZeroSize := int64(15728640)

	allParts := []s3.ObjectAttributePartXML{
		s3.BuildObjectAttributePartXML(3, 5242880, storage.ChecksumCRC32C, "p3crc=="),
		s3.BuildObjectAttributePartXML(1, 5242880, storage.ChecksumCRC32C, "p1crc=="),
		s3.BuildObjectAttributePartXML(2, 5242880, storage.ChecksumCRC32C, "p2crc=="),
	}

	t.Run("zero byte object emits ObjectSize 0 and omits Checksum and ObjectParts", func(t *testing.T) {
		doc := s3.GetObjectAttributesOutputXML{
			ETag:         `"d41d8cd98f00b204e9800998ecf8427e"`,
			Checksum:     s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumNone, "", ""),
			ObjectParts:  s3.BuildGetObjectAttributesPartsXML(nil, 1000, 0),
			StorageClass: "",
			ObjectSize:   &zeroSize,
		}
		req := s3.ObjectAttributeSet{
			ETag:         true,
			Checksum:     true,
			ObjectParts:  true,
			StorageClass: true,
			ObjectSize:   true,
		}
		raw, err := s3.MarshalGetObjectAttributesXML(doc, req)
		if err != nil {
			t.Fatalf("MarshalGetObjectAttributesXML failed: %v", err)
		}
		xmlStr := string(raw)
		if !strings.HasPrefix(xmlStr, xml.Header) {
			t.Fatalf("missing xml.Header in %q", xmlStr)
		}
		if !strings.Contains(xmlStr, `<GetObjectAttributesResponse xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`) {
			t.Fatalf("missing canonical root element in %s", xmlStr)
		}
		if !strings.Contains(xmlStr, `<ETag>d41d8cd98f00b204e9800998ecf8427e</ETag>`) {
			t.Fatalf("expected unquoted ETag in %s", xmlStr)
		}
		if strings.Contains(xmlStr, `<ETag>"`) {
			t.Fatalf("ETag must NOT be quoted in %s", xmlStr)
		}
		if !strings.Contains(xmlStr, `<StorageClass>STANDARD</StorageClass>`) {
			t.Fatalf("expected default STANDARD StorageClass in %s", xmlStr)
		}
		if !strings.Contains(xmlStr, `<ObjectSize>0</ObjectSize>`) {
			t.Fatalf("expected ObjectSize 0 in %s", xmlStr)
		}
		if strings.Contains(xmlStr, `<Checksum>`) {
			t.Fatalf("expected Checksum omitted when object has no stored checksum: %s", xmlStr)
		}
		if strings.Contains(xmlStr, `<ObjectParts>`) {
			t.Fatalf("expected ObjectParts omitted for single-part object: %s", xmlStr)
		}
	})

	t.Run("partial attribute subset emits strictly requested elements", func(t *testing.T) {
		doc := s3.GetObjectAttributesOutputXML{
			ETag:         `"abc123-3"`,
			Checksum:     s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumCRC32C, "objcrc==-3", "COMPOSITE"),
			ObjectParts:  s3.BuildGetObjectAttributesPartsXML(allParts, 2, 0),
			StorageClass: "STANDARD",
			ObjectSize:   &nonZeroSize,
		}
		raw, err := s3.MarshalGetObjectAttributesXML(doc, s3.ObjectAttributeSet{ETag: true})
		if err != nil {
			t.Fatalf("MarshalGetObjectAttributesXML failed: %v", err)
		}
		xmlStr := string(raw)
		if !strings.Contains(xmlStr, `<ETag>abc123-3</ETag>`) {
			t.Fatalf("expected unquoted ETag in %s", xmlStr)
		}
		for _, forbidden := range []string{"<Checksum>", "<ObjectParts>", "<StorageClass>", "<ObjectSize>"} {
			if strings.Contains(xmlStr, forbidden) {
				t.Fatalf("unrequested element %s emitted in %s", forbidden, xmlStr)
			}
		}
	})

	t.Run("checksum struct without digest is omitted", func(t *testing.T) {
		doc := s3.GetObjectAttributesOutputXML{
			Checksum: &s3.GetObjectAttributesChecksumXML{ChecksumType: "FULL_OBJECT"},
		}
		raw, err := s3.MarshalGetObjectAttributesXML(doc, s3.ObjectAttributeSet{Checksum: true})
		if err != nil {
			t.Fatalf("MarshalGetObjectAttributesXML failed: %v", err)
		}
		if strings.Contains(string(raw), "<Checksum>") {
			t.Fatalf("expected empty Checksum omitted in %s", string(raw))
		}
	})

	t.Run("paginated ObjectParts sorts parts and sets truncation markers", func(t *testing.T) {
		page1 := s3.BuildGetObjectAttributesPartsXML(allParts, 2, 0)
		if page1 == nil {
			t.Fatal("expected non-nil page1")
		}
		if page1.TotalPartsCount != 3 || page1.PartNumberMarker != 0 || page1.NextPartNumberMarker != 2 || page1.MaxParts != 2 || !page1.IsTruncated {
			t.Fatalf("unexpected page1 metadata: %+v", page1)
		}
		if len(page1.Parts) != 2 || page1.Parts[0].PartNumber != 1 || page1.Parts[1].PartNumber != 2 {
			t.Fatalf("unexpected page1 parts: %+v", page1.Parts)
		}

		raw1, err := s3.MarshalGetObjectAttributesXML(
			s3.GetObjectAttributesOutputXML{ObjectParts: page1},
			s3.ObjectAttributeSet{ObjectParts: true},
		)
		if err != nil {
			t.Fatalf("marshal page1 failed: %v", err)
		}
		xml1 := string(raw1)
		for _, want := range []string{
			`<PartsCount>3</PartsCount>`,
			`<PartNumberMarker>0</PartNumberMarker>`,
			`<NextPartNumberMarker>2</NextPartNumberMarker>`,
			`<MaxParts>2</MaxParts>`,
			`<IsTruncated>true</IsTruncated>`,
			`<PartNumber>1</PartNumber>`,
			`<ChecksumCRC32C>p1crc==</ChecksumCRC32C>`,
			`<PartNumber>2</PartNumber>`,
			`<ChecksumCRC32C>p2crc==</ChecksumCRC32C>`,
		} {
			if !strings.Contains(xml1, want) {
				t.Fatalf("page1 XML missing %s:\n%s", want, xml1)
			}
		}

		page2 := s3.BuildGetObjectAttributesPartsXML(allParts, 2, 2)
		if page2 == nil {
			t.Fatal("expected non-nil page2")
		}
		if page2.TotalPartsCount != 3 || page2.PartNumberMarker != 2 || page2.NextPartNumberMarker != 0 || page2.IsTruncated {
			t.Fatalf("unexpected page2 metadata: %+v", page2)
		}
		if len(page2.Parts) != 1 || page2.Parts[0].PartNumber != 3 {
			t.Fatalf("unexpected page2 parts: %+v", page2.Parts)
		}
		raw2, err := s3.MarshalGetObjectAttributesXML(
			s3.GetObjectAttributesOutputXML{ObjectParts: page2},
			s3.ObjectAttributeSet{ObjectParts: true},
		)
		if err != nil {
			t.Fatalf("marshal page2 failed: %v", err)
		}
		xml2 := string(raw2)
		if !strings.Contains(xml2, `<IsTruncated>false</IsTruncated>`) {
			t.Fatalf("page2 XML missing IsTruncated=false:\n%s", xml2)
		}
		if strings.Contains(xml2, `<NextPartNumberMarker>`) {
			t.Fatalf("page2 XML should omit NextPartNumberMarker when not truncated:\n%s", xml2)
		}

		pastEnd := s3.BuildGetObjectAttributesPartsXML(allParts, 2, 5)
		if pastEnd == nil || pastEnd.TotalPartsCount != 3 || pastEnd.IsTruncated || len(pastEnd.Parts) != 0 {
			t.Fatalf("unexpected pastEnd parts: %+v", pastEnd)
		}

		clamped := s3.BuildGetObjectAttributesPartsXML(allParts, 5000, -3)
		if clamped == nil || clamped.MaxParts != s3.MaxObjectAttributesParts || clamped.PartNumberMarker != 0 {
			t.Fatalf("unexpected clamped parts: %+v", clamped)
		}
	})
}

func TestGetObjectAttributesChecksumAllAlgorithms(t *testing.T) {
	t.Parallel()
	cases := []struct {
		alg          storage.ChecksumAlgorithm
		val          string
		checksumType string
		wantTag      string
	}{
		{alg: storage.ChecksumCRC32, val: "y/Q5Jg==", checksumType: "FULL_OBJECT", wantTag: "<ChecksumCRC32>y/Q5Jg==</ChecksumCRC32>"},
		{alg: storage.ChecksumCRC32C, val: "AAAAAQ==", checksumType: "COMPOSITE", wantTag: "<ChecksumCRC32C>AAAAAQ==</ChecksumCRC32C>"},
		{alg: storage.ChecksumSHA1, val: "2jmj7l5rSw0yVb/vlWAYkK/YBwk=", checksumType: "COMPOSITE", wantTag: "<ChecksumSHA1>2jmj7l5rSw0yVb/vlWAYkK/YBwk=</ChecksumSHA1>"},
		{alg: storage.ChecksumSHA256, val: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", checksumType: "FULL_OBJECT", wantTag: "<ChecksumSHA256>47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</ChecksumSHA256>"},
		{alg: storage.ChecksumCRC64NVME, val: "AAAAAAAAAAA=", checksumType: "FULL_OBJECT", wantTag: "<ChecksumCRC64NVME>AAAAAAAAAAA=</ChecksumCRC64NVME>"},
	}

	for _, tc := range cases {
		t.Run(string(tc.alg), func(t *testing.T) {
			part := s3.BuildObjectAttributePartXML(1, 1024, tc.alg, tc.val)
			out := s3.GetObjectAttributesOutputXML{
				Checksum:    s3.BuildGetObjectAttributesChecksumXML(tc.alg, tc.val, tc.checksumType),
				ObjectParts: s3.BuildGetObjectAttributesPartsXML([]s3.ObjectAttributePartXML{part}, 10, 0),
			}
			raw, err := s3.MarshalGetObjectAttributesXML(out, s3.ObjectAttributeSet{
				Checksum:    true,
				ObjectParts: true,
			})
			if err != nil {
				t.Fatalf("MarshalGetObjectAttributesXML(%s) failed: %v", tc.alg, err)
			}
			xmlStr := string(raw)
			if strings.Count(xmlStr, tc.wantTag) != 2 {
				t.Fatalf("expected %s twice (object + part) in:\n%s", tc.wantTag, xmlStr)
			}
			wantTypeTag := "<ChecksumType>" + tc.checksumType + "</ChecksumType>"
			if !strings.Contains(xmlStr, wantTypeTag) {
				t.Fatalf("expected %s in:\n%s", wantTypeTag, xmlStr)
			}
		})
	}

	if got := s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumCRC32, "   ", "FULL_OBJECT"); got != nil {
		t.Fatalf("expected nil for empty value, got %+v", got)
	}
	if got := s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumAlgorithm("MD5"), "abc", "FULL_OBJECT"); got != nil {
		t.Fatalf("expected nil for invalid algorithm, got %+v", got)
	}
}

// TestGetObjectAttributesAWSSDKv2WireInterop verifies end-to-end compatibility
// between ParseObjectAttributesHeader / ParseObjectAttributesPartsHeaders /
// MarshalGetObjectAttributesXML and the real aws-sdk-go-v2 S3 client serializer
// and REST-XML deserializer (including <PartsCount> -> TotalPartsCount and
// unquoted <ETag>).
func TestGetObjectAttributesAWSSDKv2WireInterop(t *testing.T) {
	t.Parallel()
	totalSize := int64(15728640)
	allParts := []s3.ObjectAttributePartXML{
		s3.BuildObjectAttributePartXML(1, 5242880, storage.ChecksumCRC32C, "p1=="),
		s3.BuildObjectAttributePartXML(2, 5242880, storage.ChecksumCRC32C, "p2=="),
		s3.BuildObjectAttributePartXML(3, 5242880, storage.ChecksumCRC32C, "p3=="),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attrs, err := s3.ParseObjectAttributesHeader(r.Header.Values("x-amz-object-attributes"))
		if err != nil {
			s3.WriteMappedError(w, r, err, r.URL.Path, "SDKTEST")
			return
		}
		maxParts, marker, err := s3.ParseObjectAttributesPartsHeaders(
			r.Header.Get("x-amz-max-parts"),
			r.Header.Get("x-amz-part-number-marker"),
		)
		if err != nil {
			s3.WriteMappedError(w, r, err, r.URL.Path, "SDKTEST")
			return
		}
		doc := s3.GetObjectAttributesOutputXML{
			ETag:         `"deadbeef-3"`,
			Checksum:     s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumCRC32C, "obj==-3", "COMPOSITE"),
			ObjectParts:  s3.BuildGetObjectAttributesPartsXML(allParts, maxParts, marker),
			StorageClass: s3.DefaultStorageClass,
			ObjectSize:   &totalSize,
		}
		body, err := s3.MarshalGetObjectAttributesXML(doc, attrs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	client := awss3.New(awss3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("AKIA", "SECRET", ""),
	})

	resp, err := client.GetObjectAttributes(context.Background(), &awss3.GetObjectAttributesInput{
		Bucket: aws.String("test-bucket"),
		Key:    aws.String("multi.bin"),
		ObjectAttributes: []awstypes.ObjectAttributes{
			awstypes.ObjectAttributesEtag,
			awstypes.ObjectAttributesChecksum,
			awstypes.ObjectAttributesObjectParts,
			awstypes.ObjectAttributesStorageClass,
			awstypes.ObjectAttributesObjectSize,
		},
		MaxParts:         aws.Int32(2),
		PartNumberMarker: aws.String("0"),
	})
	if err != nil {
		t.Fatalf("aws-sdk-go-v2 GetObjectAttributes failed: %v", err)
	}

	if aws.ToString(resp.ETag) != "deadbeef-3" {
		t.Fatalf("ETag = %q, want %q", aws.ToString(resp.ETag), "deadbeef-3")
	}
	if resp.Checksum == nil || aws.ToString(resp.Checksum.ChecksumCRC32C) != "obj==-3" || resp.Checksum.ChecksumType != awstypes.ChecksumTypeComposite {
		t.Fatalf("unexpected Checksum: %+v", resp.Checksum)
	}
	if resp.StorageClass != awstypes.StorageClassStandard {
		t.Fatalf("StorageClass = %q, want STANDARD", resp.StorageClass)
	}
	if aws.ToInt64(resp.ObjectSize) != totalSize {
		t.Fatalf("ObjectSize = %d, want %d", aws.ToInt64(resp.ObjectSize), totalSize)
	}
	if resp.ObjectParts == nil {
		t.Fatal("expected non-nil ObjectParts")
	}
	if aws.ToInt32(resp.ObjectParts.TotalPartsCount) != 3 {
		t.Fatalf("TotalPartsCount = %v, want 3", resp.ObjectParts.TotalPartsCount)
	}
	if aws.ToInt32(resp.ObjectParts.MaxParts) != 2 {
		t.Fatalf("MaxParts = %v, want 2", resp.ObjectParts.MaxParts)
	}
	if aws.ToString(resp.ObjectParts.PartNumberMarker) != "0" {
		t.Fatalf("PartNumberMarker = %q, want 0", aws.ToString(resp.ObjectParts.PartNumberMarker))
	}
	if aws.ToString(resp.ObjectParts.NextPartNumberMarker) != "2" {
		t.Fatalf("NextPartNumberMarker = %q, want 2", aws.ToString(resp.ObjectParts.NextPartNumberMarker))
	}
	if !aws.ToBool(resp.ObjectParts.IsTruncated) {
		t.Fatalf("IsTruncated = %v, want true", resp.ObjectParts.IsTruncated)
	}
	if len(resp.ObjectParts.Parts) != 2 {
		t.Fatalf("len(Parts) = %d, want 2", len(resp.ObjectParts.Parts))
	}
	if aws.ToInt32(resp.ObjectParts.Parts[0].PartNumber) != 1 || aws.ToInt64(resp.ObjectParts.Parts[0].Size) != 5242880 || aws.ToString(resp.ObjectParts.Parts[0].ChecksumCRC32C) != "p1==" {
		t.Fatalf("unexpected part[0]: %+v", resp.ObjectParts.Parts[0])
	}
	if aws.ToInt32(resp.ObjectParts.Parts[1].PartNumber) != 2 || aws.ToString(resp.ObjectParts.Parts[1].ChecksumCRC32C) != "p2==" {
		t.Fatalf("unexpected part[1]: %+v", resp.ObjectParts.Parts[1])
	}
}

func TestListBucketsTokenRoundTripAndErrors(t *testing.T) {
	t.Parallel()
	if tok := s3.EncodeListBucketsToken(""); tok != "" {
		t.Fatalf("EncodeListBucketsToken(\"\") = %q, want empty", tok)
	}

	validNames := []string{
		"abc",
		"app-a",
		"my.dotted.bucket",
		strings.Repeat("b", 63),
	}
	for _, name := range validNames {
		tok := s3.EncodeListBucketsToken(name)
		if tok == "" {
			t.Fatalf("EncodeListBucketsToken(%q) returned empty token", name)
		}
		if strings.ContainsAny(tok, "+/=") {
			t.Fatalf("token %q is not unpadded base64url", tok)
		}
		got, err := s3.DecodeListBucketsToken(tok)
		if err != nil {
			t.Fatalf("DecodeListBucketsToken(%q) failed: %v", tok, err)
		}
		if got != name {
			t.Fatalf("round-trip got %q, want %q", got, name)
		}
	}

	// Non-canonical trailing bits in RawURLEncoding: "v1:abc" = 6 bytes -> 8 chars;
	// "v1:abcd" = 7 bytes -> 10 chars, where last char carries 4 unused low bits.
	canonical := s3.EncodeListBucketsToken("abcd")
	nonCanonical := canonical[:len(canonical)-1] + string(canonical[len(canonical)-1]+1)
	if nonCanonical == canonical {
		t.Fatal("failed to construct non-canonical token")
	}

	badTokens := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "invalid base64 chars", raw: "not!valid!token"},
		{name: "padded base64url", raw: base64.URLEncoding.EncodeToString([]byte("v1:app-a"))},
		{name: "standard base64 without version prefix", raw: base64.RawURLEncoding.EncodeToString([]byte("app-a"))},
		{name: "plain base64 word", raw: "Zm9v"},
		{name: "non-canonical trailing bits", raw: nonCanonical},
		{name: "embedded LF in base64", raw: canonical[:4] + "\n" + canonical[4:]},
		{name: "embedded CRLF in base64", raw: canonical[:4] + "\r\n" + canonical[4:]},
		{name: "version prefix with empty bucket", raw: base64.RawURLEncoding.EncodeToString([]byte("v1:"))},
		{name: "version prefix with short bucket", raw: base64.RawURLEncoding.EncodeToString([]byte("v1:ab"))},
		{name: "version prefix with reserved snowy", raw: base64.RawURLEncoding.EncodeToString([]byte("v1:snowy"))},
		{name: "version prefix with uppercase bucket", raw: base64.RawURLEncoding.EncodeToString([]byte("v1:BadBucket"))},
		{name: "version prefix with underscore", raw: base64.RawURLEncoding.EncodeToString([]byte("v1:bad_bucket"))},
		{name: "oversized token", raw: strings.Repeat("A", s3.MaxListBucketsContinuationTokenBytes+1)},
	}

	for _, tc := range badTokens {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.DecodeListBucketsToken(tc.raw)
			assertInvalidArgument(t, err)
		})
	}
}

func TestParseListBucketsQuery(t *testing.T) {
	t.Parallel()
	validTok := s3.EncodeListBucketsToken("app-b")

	happy := []struct {
		name string
		q    url.Values
		want s3.ListBucketsQuery
	}{
		{
			name: "empty query uses defaults",
			q:    url.Values{},
			want: s3.ListBucketsQuery{MaxBuckets: 10000, HasMaxBuckets: false},
		},
		{
			name: "max-buckets min bound",
			q:    url.Values{"max-buckets": {"1"}},
			want: s3.ListBucketsQuery{MaxBuckets: 1, HasMaxBuckets: true},
		},
		{
			name: "max-buckets max bound",
			q:    url.Values{"max-buckets": {"10000"}},
			want: s3.ListBucketsQuery{MaxBuckets: 10000, HasMaxBuckets: true},
		},
		{
			name: "all pagination parameters",
			q: url.Values{
				"max-buckets":        {"2"},
				"continuation-token": {validTok},
				"prefix":             {"app-"},
			},
			want: s3.ListBucketsQuery{
				MaxBuckets:        2,
				HasMaxBuckets:     true,
				ContinuationToken: "app-b",
				Prefix:            "app-",
				HasPrefix:         true,
			},
		},
		{
			name: "empty continuation-token treated as absent",
			q: url.Values{
				"continuation-token": {""},
				"prefix":             {"logs"},
			},
			want: s3.ListBucketsQuery{
				MaxBuckets:        10000,
				HasMaxBuckets:     false,
				ContinuationToken: "",
				Prefix:            "logs",
				HasPrefix:         true,
			},
		},
		{
			name: "empty prefix preserves HasPrefix",
			q: url.Values{
				"prefix": {""},
			},
			want: s3.ListBucketsQuery{
				MaxBuckets:    10000,
				HasMaxBuckets: false,
				Prefix:        "",
				HasPrefix:     true,
			},
		},
	}

	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseListBucketsQuery(tc.q)
			if err != nil {
				t.Fatalf("ParseListBucketsQuery(%v) unexpected error: %v", tc.q, err)
			}
			if got != tc.want {
				t.Fatalf("ParseListBucketsQuery(%v) = %+v, want %+v", tc.q, got, tc.want)
			}
		})
	}

	bad := []struct {
		name string
		q    url.Values
	}{
		{name: "max-buckets zero", q: url.Values{"max-buckets": {"0"}}},
		{name: "max-buckets negative", q: url.Values{"max-buckets": {"-5"}}},
		{name: "max-buckets over 10000", q: url.Values{"max-buckets": {"10001"}}},
		{name: "max-buckets empty", q: url.Values{"max-buckets": {""}}},
		{name: "max-buckets non-integer", q: url.Values{"max-buckets": {"ten"}}},
		{name: "max-buckets leading space", q: url.Values{"max-buckets": {" 5"}}},
		{name: "max-buckets plus sign", q: url.Values{"max-buckets": {"+5"}}},
		{name: "max-buckets duplicate", q: url.Values{"max-buckets": {"1", "2"}}},
		{name: "continuation-token malformed", q: url.Values{"continuation-token": {"not-a-valid-token"}}},
		{name: "continuation-token duplicate", q: url.Values{"continuation-token": {validTok, validTok}}},
		{name: "prefix control char", q: url.Values{"prefix": {"app-\r\n"}}},
		{name: "prefix invalid UTF-8", q: url.Values{"prefix": {"\xff"}}},
		{name: "prefix duplicate", q: url.Values{"prefix": {"a", "b"}}},
	}

	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.ParseListBucketsQuery(tc.q)
			assertInvalidArgument(t, err)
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
			assertInvalidArgument(t, err)
			return
		}
		if set.Empty() {
			t.Fatalf("ParseObjectAttributesHeader(%q) returned empty set without error", vals)
		}

		// Re-serializing the parsed set back through MarshalGetObjectAttributesXML must always succeed.
		size := int64(0)
		raw, mErr := s3.MarshalGetObjectAttributesXML(s3.GetObjectAttributesOutputXML{
			ETag:         `"abc"`,
			Checksum:     s3.BuildGetObjectAttributesChecksumXML(storage.ChecksumCRC32, "AAAAAQ==", "FULL_OBJECT"),
			ObjectParts:  s3.BuildGetObjectAttributesPartsXML([]s3.ObjectAttributePartXML{s3.BuildObjectAttributePartXML(1, 5, storage.ChecksumCRC32, "AAAAAQ==")}, 10, 0),
			StorageClass: s3.DefaultStorageClass,
			ObjectSize:   &size,
		}, set)
		if mErr != nil {
			t.Fatalf("MarshalGetObjectAttributesXML failed for valid set %+v: %v", set, mErr)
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
		decoded, err := s3.DecodeListBucketsToken(rawToken)
		if err != nil {
			assertInvalidArgument(t, err)
		} else {
			if !naming.ValidBucketName(decoded) {
				t.Fatalf("DecodeListBucketsToken(%q) accepted invalid bucket name %q", rawToken, decoded)
			}
			if reencoded := s3.EncodeListBucketsToken(decoded); reencoded != rawToken {
				t.Fatalf("non-canonical token accepted: raw=%q decoded=%q reencoded=%q", rawToken, decoded, reencoded)
			}
		}

		encoded := s3.EncodeListBucketsToken(bucketName)
		if naming.ValidBucketName(bucketName) {
			roundTripped, rtErr := s3.DecodeListBucketsToken(encoded)
			if rtErr != nil || roundTripped != bucketName {
				t.Fatalf("round-trip failed for valid bucket %q: token=%q got=(%q, %v)", bucketName, encoded, roundTripped, rtErr)
			}
		} else if bucketName != "" {
			if _, rtErr := s3.DecodeListBucketsToken(encoded); rtErr == nil {
				t.Fatalf("DecodeListBucketsToken accepted encoded invalid bucket name %q", bucketName)
			}
		}
	})
}
