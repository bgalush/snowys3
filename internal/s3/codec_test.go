package s3_test

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- S3 Content-MD5 test fixture
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestMapErrorMappings(t *testing.T) {
	t.Parallel()
	if got := s3.MapError(nil); got != nil {
		t.Fatalf("MapError(nil) = %+v, want nil", got)
	}

	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		// s3auth sentinels
		{"s3auth InvalidAccessKeyID", s3auth.ErrInvalidAccessKeyID, http.StatusForbidden, "InvalidAccessKeyId"},
		{"s3auth ExpiredToken", s3auth.ErrExpiredToken, http.StatusForbidden, "ExpiredToken"},
		{"s3auth InvalidToken", s3auth.ErrInvalidToken, http.StatusForbidden, "InvalidToken"},
		{"s3auth AccessDenied", s3auth.ErrAccessDenied, http.StatusForbidden, "AccessDenied"},

		// storage sentinels
		{"storage NoSuchBucket", storage.ErrNoSuchBucket, http.StatusNotFound, "NoSuchBucket"},
		{"storage BucketAlreadyExists", storage.ErrBucketAlreadyExists, http.StatusConflict, "BucketAlreadyExists"},
		{"storage BucketNotEmpty", storage.ErrBucketNotEmpty, http.StatusConflict, "BucketNotEmpty"},
		{"storage InvalidBucketName", storage.ErrInvalidBucketName, http.StatusBadRequest, "InvalidBucketName"},
		{"storage InvalidStorageType", storage.ErrInvalidStorageType, http.StatusBadRequest, "InvalidArgument"},
		{"storage NoSuchKey", storage.ErrNoSuchKey, http.StatusNotFound, "NoSuchKey"},
		{"storage InvalidKey", storage.ErrInvalidKey, http.StatusBadRequest, "InvalidKey"},
		{"storage MetadataTooLarge", storage.ErrMetadataTooLarge, http.StatusBadRequest, "MetadataTooLarge"},
		{"storage InvalidRange", storage.ErrInvalidRange, http.StatusRequestedRangeNotSatisfiable, "InvalidRange"},
		{"storage PreconditionFailed", storage.ErrPreconditionFailed, http.StatusPreconditionFailed, "PreconditionFailed"},
		{"storage NotModified", storage.ErrNotModified, http.StatusNotModified, "NotModified"},
		{"storage NoSuchUpload", storage.ErrNoSuchUpload, http.StatusNotFound, "NoSuchUpload"},
		{"storage InvalidPart", storage.ErrInvalidPart, http.StatusBadRequest, "InvalidPart"},
		{"storage InvalidPartOrder", storage.ErrInvalidPartOrder, http.StatusBadRequest, "InvalidPartOrder"},
		{"storage EntityTooSmall", storage.ErrEntityTooSmall, http.StatusBadRequest, "EntityTooSmall"},
		{"storage QuotaExceeded", storage.ErrQuotaExceeded, http.StatusForbidden, "QuotaExceeded"},
		{"storage InsufficientStorage", storage.ErrInsufficientStorage, http.StatusInsufficientStorage, "InsufficientStorage"},
		{"storage Conflict", storage.ErrConflict, http.StatusConflict, "Conflict"},
		{"storage CorruptedObject", storage.ErrCorruptedObject, http.StatusInternalServerError, "InternalError"},
		{"storage BadDigest", storage.ErrBadDigest, http.StatusBadRequest, "BadDigest"},
		{"storage InvalidDigest", storage.ErrInvalidDigest, http.StatusBadRequest, "InvalidDigest"},
		{"storage InvalidArgument", storage.ErrInvalidArgument, http.StatusBadRequest, "InvalidArgument"},

		// wrapped storage sentinel and storage.S3Error
		{"wrapped NoSuchKey", fmt.Errorf("lookup failed: %w", storage.ErrNoSuchKey), http.StatusNotFound, "NoSuchKey"},
		{"storage.S3Error InsufficientStorage", storage.NewS3Error(storage.ErrInsufficientStorage, "disk floor reached"), http.StatusInsufficientStorage, "InsufficientStorage"},
		{"storage.S3Error CorruptedObject", storage.NewS3Error(storage.ErrCorruptedObject, "raw /var/lib/snowy/cas/deadbeef"), http.StatusInternalServerError, "InternalError"},

		// s3 sentinels
		{"s3 MalformedXML", s3.ErrMalformedXML, http.StatusBadRequest, "MalformedXML"},
		{"s3 MalformedPolicy", s3.ErrMalformedPolicy, http.StatusBadRequest, "MalformedPolicy"},
		{"s3 NoSuchBucketPolicy", s3.ErrNoSuchBucketPolicy, http.StatusNotFound, "NoSuchBucketPolicy"},
		{"s3 NoSuchCORSConfiguration", s3.ErrNoSuchCORSConfiguration, http.StatusNotFound, "NoSuchCORSConfiguration"},
		{"s3 AccessControlListNotSupported", s3.ErrAccessControlListNotSupported, http.StatusBadRequest, "AccessControlListNotSupported"},
		{"s3 NotImplemented", s3.ErrNotImplemented, http.StatusNotImplemented, "NotImplemented"},
		{"s3 InvalidArgument", s3.ErrInvalidArgument, http.StatusBadRequest, "InvalidArgument"},
		{"s3 InvalidRequest", s3.ErrInvalidRequest, http.StatusBadRequest, "InvalidRequest"},
		{"s3 InvalidRange", s3.ErrInvalidRange, http.StatusRequestedRangeNotSatisfiable, "InvalidRange"},
		{"s3 InvalidDigest", s3.ErrInvalidDigest, http.StatusBadRequest, "InvalidDigest"},
		{"s3 BadDigest", s3.ErrBadDigest, http.StatusBadRequest, "BadDigest"},
		{"s3 EntityTooLarge", s3.ErrEntityTooLarge, http.StatusBadRequest, "EntityTooLarge"},
		{"s3 MetadataTooLarge", s3.ErrMetadataTooLarge, http.StatusBadRequest, "MetadataTooLarge"},
		{"s3 KeyTooLong", s3.ErrKeyTooLong, http.StatusBadRequest, "KeyTooLongError"},
		{"s3 MethodNotAllowed", s3.ErrMethodNotAllowed, http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"s3 CORSForbidden", s3.ErrCORSForbidden, http.StatusForbidden, "AccessForbidden"},

		// unknown error must sanitize to 500 InternalError
		{"unknown internal error", errors.New("sqlite: database disk image is malformed at /secret/path"), http.StatusInternalServerError, "InternalError"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s3.MapError(tc.err)
			if got == nil {
				t.Fatalf("MapError(%v) = nil", tc.err)
			}
			if got.Status != tc.wantStatus || got.Code != tc.wantCode {
				t.Fatalf("MapError(%v) = (%d, %q), want (%d, %q)", tc.err, got.Status, got.Code, tc.wantStatus, tc.wantCode)
			}
			if tc.wantStatus == http.StatusInternalServerError && strings.Contains(got.Message, "/secret/path") {
				t.Fatalf("internal error leaked path in message: %q", got.Message)
			}
			if tc.wantStatus == http.StatusInternalServerError && strings.Contains(got.Message, "/var/lib/snowy") {
				t.Fatalf("corrupted object error leaked internal path in message: %q", got.Message)
			}
		})
	}
}

func TestWriteErrorEscapingHeadAndNotModified(t *testing.T) {
	t.Parallel()
	// XML special chars in Message & Resource must be marshaled safely (no XML injection).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://s3.test/bucket/a<b&c>d", nil)
	apiErr := s3.NewError(http.StatusBadRequest, "InvalidArgument", `bad <tag> & "quote" 'single'`)
	apiErr.Resource = `/bucket/a<b&c>d`
	s3.WriteError(rec, req, apiErr, "REQ12345")

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/xml" {
		t.Fatalf("Content-Type = %q, want application/xml", ct)
	}
	if rid := rec.Header().Get("x-amz-request-id"); rid != "REQ12345" {
		t.Fatalf("x-amz-request-id = %q, want REQ12345", rid)
	}
	var parsed s3.ErrorResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal error XML: %v (body=%s)", err, rec.Body.String())
	}
	if parsed.Code != "InvalidArgument" || parsed.Message != apiErr.Message || parsed.Resource != apiErr.Resource || parsed.RequestID != "REQ12345" {
		t.Fatalf("parsed = %+v", parsed)
	}

	// HEAD must emit headers + status with empty body and auto-generated request ID.
	headRec := httptest.NewRecorder()
	headReq := httptest.NewRequest(http.MethodHead, "http://s3.test/missing/key", nil)
	s3.WriteMappedError(headRec, headReq, storage.ErrNoSuchKey, "/missing/key", "")
	if headRec.Code != http.StatusNotFound {
		t.Fatalf("HEAD status = %d, want 404", headRec.Code)
	}
	if headRec.Header().Get("Content-Type") != "application/xml" {
		t.Fatalf("HEAD Content-Type = %q", headRec.Header().Get("Content-Type"))
	}
	if len(headRec.Header().Get("x-amz-request-id")) != 32 {
		t.Fatalf("HEAD auto x-amz-request-id = %q, want 32 hex chars", headRec.Header().Get("x-amz-request-id"))
	}
	if headRec.Body.Len() != 0 {
		t.Fatalf("HEAD body len = %d, want 0", headRec.Body.Len())
	}

	// 304 NotModified must emit empty body and no application/xml body.
	nmRec := httptest.NewRecorder()
	nmReq := httptest.NewRequest(http.MethodGet, "http://s3.test/bucket/key", nil)
	s3.WriteMappedError(nmRec, nmReq, storage.ErrNotModified, "/bucket/key", "REQ304")
	if nmRec.Code != http.StatusNotModified || nmRec.Body.Len() != 0 {
		t.Fatalf("304 response = (%d, body=%q), want (304, empty)", nmRec.Code, nmRec.Body.String())
	}
	if nmRec.Header().Get("x-amz-request-id") != "REQ304" {
		t.Fatalf("304 x-amz-request-id = %q", nmRec.Header().Get("x-amz-request-id"))
	}
}

func TestDecodeXMLSecurityBounds(t *testing.T) {
	t.Parallel()
	type doc struct {
		XMLName xml.Name `xml:"Root"`
		Value   string   `xml:"Value"`
	}

	// Standard predefined entities work.
	var okDoc doc
	if err := s3.DecodeXML(strings.NewReader(`<Root><Value>a &amp; b &lt;c&gt; &quot;d&quot; &apos;e&apos; &#x21;</Value></Root>`), 1024, "Root", &okDoc); err != nil {
		t.Fatalf("valid predefined entities: %v", err)
	}
	if okDoc.Value != `a & b <c> "d" 'e' !` {
		t.Fatalf("decoded value = %q", okDoc.Value)
	}

	// Depth exactly 32 succeeds; depth 33 fails.
	depth32 := strings.Repeat("<a>", 32) + strings.Repeat("</a>", 32)
	var dummy struct{}
	if err := s3.DecodeXML(strings.NewReader(depth32), 4096, "a", &dummy); err != nil {
		t.Fatalf("depth 32 failed: %v", err)
	}
	depth33 := strings.Repeat("<a>", 33) + strings.Repeat("</a>", 33)
	if err := s3.DecodeXML(strings.NewReader(depth33), 4096, "a", &dummy); !errors.Is(err, s3.ErrMalformedXML) {
		t.Fatalf("depth 33 err = %v, want ErrMalformedXML", err)
	}

	// Oversized body fails.
	oversized := `<Root><Value>` + strings.Repeat("x", 100) + `</Value></Root>`
	if err := s3.DecodeXML(strings.NewReader(oversized), 64, "Root", &okDoc); !errors.Is(err, s3.ErrMalformedXML) {
		t.Fatalf("oversized err = %v, want ErrMalformedXML", err)
	}

	badInputs := []struct {
		name string
		xml  string
	}{
		{"empty", ""},
		{"whitespace", "   \n\t  "},
		{"invalid utf8", "<Root>\xff\xfe</Root>"},
		{"doctype xxe", `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Root><Value>&xxe;</Value></Root>`},
		{"billion laughs", `<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><Root><Value>&lol2;</Value></Root>`},
		{"standalone entity directive", `<!ENTITY foo "bar"><Root/>`},
		{"undefined entity", `<Root><Value>&custom;</Value></Root>`},
		{"unexpected proc inst", `<?evil payload?><Root/>`},
		{"multiple roots", `<Root/><Root/>`},
		{"wrong root", `<Other/>`},
		{"wrong namespace", `<Root xmlns="http://evil.example/"/>`},
		{"trailing text", `<Root/>trailing`},
		{"unclosed tag", `<Root><Value>hi</Root>`},
	}

	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			var out doc
			err := s3.DecodeXML(strings.NewReader(tc.xml), 4096, "Root", &out)
			if !errors.Is(err, s3.ErrMalformedXML) {
				t.Fatalf("DecodeXML(%s) err = %v, want ErrMalformedXML", tc.name, err)
			}
			if mapped := s3.MapError(err); mapped.Status != http.StatusBadRequest || mapped.Code != "MalformedXML" {
				t.Fatalf("mapped = %+v, want 400 MalformedXML", mapped)
			}
		})
	}
}

func TestDecodeCompleteMultipartUpload(t *testing.T) {
	t.Parallel()
	validXML := `<?xml version="1.0" encoding="UTF-8"?>
<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Part><PartNumber>2</PartNumber><ETag>"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"</ETag><ChecksumCRC32C>AAAAAA==</ChecksumCRC32C></Part>
  <Part><PartNumber>1</PartNumber><ETag>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</ETag></Part>
</CompleteMultipartUpload>`

	parts, err := s3.DecodeCompleteMultipartUpload(strings.NewReader(validXML))
	if err != nil {
		t.Fatalf("DecodeCompleteMultipartUpload valid: %v", err)
	}
	if len(parts) != 2 || parts[0].PartNumber != 2 || parts[0].ChecksumAlgorithm != storage.ChecksumCRC32C || parts[0].ChecksumValue != "AAAAAA==" || parts[1].PartNumber != 1 || parts[1].ChecksumAlgorithm != storage.ChecksumNone {
		t.Fatalf("parts = %+v, want order preserved [2 (CRC32C), 1]", parts)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"no parts", `<CompleteMultipartUpload></CompleteMultipartUpload>`},
		{"missing part number", `<CompleteMultipartUpload><Part><ETag>"abc"</ETag></Part></CompleteMultipartUpload>`},
		{"part number zero", `<CompleteMultipartUpload><Part><PartNumber>0</PartNumber><ETag>"abc"</ETag></Part></CompleteMultipartUpload>`},
		{"part number > 10000", `<CompleteMultipartUpload><Part><PartNumber>10001</PartNumber><ETag>"abc"</ETag></Part></CompleteMultipartUpload>`},
		{"empty etag", `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>""</ETag></Part></CompleteMultipartUpload>`},
		{"non-numeric part number", `<CompleteMultipartUpload><Part><PartNumber>one</PartNumber><ETag>"abc"</ETag></Part></CompleteMultipartUpload>`},
		{"multiple checksums on one part", `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"abc"</ETag><ChecksumCRC32>AAAAAA==</ChecksumCRC32><ChecksumCRC32C>AAAAAA==</ChecksumCRC32C></Part></CompleteMultipartUpload>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s3.DecodeCompleteMultipartUpload(strings.NewReader(tc.body)); !errors.Is(err, s3.ErrMalformedXML) {
				t.Fatalf("err = %v, want ErrMalformedXML", err)
			}
		})
	}

	// Exceeding 10000 parts (within 1 MiB) must be rejected.
	var manyParts strings.Builder
	manyParts.WriteString(`<CompleteMultipartUpload>`)
	for i := 1; i <= 10001; i++ {
		manyParts.WriteString(`<Part><PartNumber>1</PartNumber><ETag>a</ETag></Part>`)
	}
	manyParts.WriteString(`</CompleteMultipartUpload>`)
	if _, err := s3.DecodeCompleteMultipartUpload(strings.NewReader(manyParts.String())); !errors.Is(err, s3.ErrMalformedXML) {
		t.Fatalf("10001 parts err = %v, want ErrMalformedXML", err)
	}
}

func TestDecodeDeleteObjects(t *testing.T) {
	t.Parallel()
	validXML := `<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Quiet>true</Quiet>
  <Object><Key> a &amp; b.txt </Key></Object>
  <Object><Key>dir/file.bin</Key><VersionId>null</VersionId></Object>
</Delete>`

	req, err := s3.DecodeDeleteObjects(strings.NewReader(validXML))
	if err != nil {
		t.Fatalf("DecodeDeleteObjects valid: %v", err)
	}
	if !req.Quiet || len(req.Objects) != 2 {
		t.Fatalf("req = %+v", req)
	}
	if req.Objects[0].Key != " a & b.txt " {
		t.Fatalf("key[0] = %q, want spaces and & preserved", req.Objects[0].Key)
	}
	if req.Objects[1].Key != "dir/file.bin" || req.Objects[1].VersionID != "null" {
		t.Fatalf("obj[1] = %+v", req.Objects[1])
	}

	// 0 objects rejected.
	if _, err := s3.DecodeDeleteObjects(strings.NewReader(`<Delete><Quiet>false</Quiet></Delete>`)); !errors.Is(err, s3.ErrMalformedXML) {
		t.Fatalf("0 objects err = %v, want ErrMalformedXML", err)
	}

	// Empty key rejected.
	if _, err := s3.DecodeDeleteObjects(strings.NewReader(`<Delete><Object><Key></Key></Object></Delete>`)); !errors.Is(err, s3.ErrMalformedXML) {
		t.Fatalf("empty key err = %v, want ErrMalformedXML", err)
	}

	// 1001 objects rejected.
	var many strings.Builder
	many.WriteString(`<Delete>`)
	for i := 0; i < 1001; i++ {
		many.WriteString(`<Object><Key>k</Key></Object>`)
	}
	many.WriteString(`</Delete>`)
	if _, err := s3.DecodeDeleteObjects(strings.NewReader(many.String())); !errors.Is(err, s3.ErrMalformedXML) {
		t.Fatalf("1001 objects err = %v, want ErrMalformedXML", err)
	}
}

func TestDecodeAndRoundTripCORSConfiguration(t *testing.T) {
	t.Parallel()
	xmlDoc := `<?xml version="1.0" encoding="UTF-8"?>
<CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <CORSRule>
    <ID>app-cors</ID>
    <AllowedOrigin>https://*.example.com</AllowedOrigin>
    <AllowedMethod>GET</AllowedMethod>
    <AllowedMethod>PUT</AllowedMethod>
    <AllowedHeader>Authorization</AllowedHeader>
    <AllowedHeader>x-amz-*</AllowedHeader>
    <ExposeHeader>ETag</ExposeHeader>
    <ExposeHeader>x-amz-request-id</ExposeHeader>
    <MaxAgeSeconds>3600</MaxAgeSeconds>
  </CORSRule>
</CORSConfiguration>`

	rules, err := s3.DecodeCORSConfiguration(strings.NewReader(xmlDoc))
	if err != nil {
		t.Fatalf("DecodeCORSConfiguration: %v", err)
	}
	if len(rules) != 1 || rules[0].ID != "app-cors" || rules[0].MaxAgeSeconds == nil || *rules[0].MaxAgeSeconds != 3600 {
		t.Fatalf("rules = %+v", rules)
	}

	jsonStr, err := s3.MarshalCORSRulesJSON(rules)
	if err != nil {
		t.Fatalf("MarshalCORSRulesJSON: %v", err)
	}
	if err := actions.ValidateCORSRulesJSON(jsonStr); err != nil {
		t.Fatalf("actions.ValidateCORSRulesJSON(%s): %v", jsonStr, err)
	}

	reparsed, err := s3.ParseCORSRulesJSON(jsonStr)
	if err != nil {
		t.Fatalf("ParseCORSRulesJSON: %v", err)
	}
	if len(reparsed) != 1 || reparsed[0].AllowedOrigins[0] != "https://*.example.com" {
		t.Fatalf("reparsed = %+v", reparsed)
	}

	encodedXML, err := s3.MarshalXML(s3.BuildCORSConfiguration(reparsed))
	if err != nil {
		t.Fatalf("MarshalXML(CORSConfiguration): %v", err)
	}
	if !strings.Contains(string(encodedXML), `xmlns="http://s3.amazonaws.com/doc/2006-03-01/"`) {
		t.Fatalf("missing S3 namespace: %s", encodedXML)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty rules", `<CORSConfiguration></CORSConfiguration>`},
		{"missing origin", `<CORSConfiguration><CORSRule><AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>`},
		{"missing method", `<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin></CORSRule></CORSConfiguration>`},
		{"unsupported method", `<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>PATCH</AllowedMethod></CORSRule></CORSConfiguration>`},
		{"two wildcards in origin", `<CORSConfiguration><CORSRule><AllowedOrigin>https://*.*.example.com</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>`},
		{"two wildcards in header", `<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedHeader>x-*-*</AllowedHeader></CORSRule></CORSConfiguration>`},
		{"negative max age", `<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod><MaxAgeSeconds>-1</MaxAgeSeconds></CORSRule></CORSConfiguration>`},
		{"invalid expose header", `<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod><ExposeHeader>Bad Header</ExposeHeader></CORSRule></CORSConfiguration>`},
		{"oversized id", `<CORSConfiguration><CORSRule><ID>` + strings.Repeat("a", 256) + `</ID><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s3.DecodeCORSConfiguration(strings.NewReader(tc.body)); !errors.Is(err, s3.ErrMalformedXML) {
				t.Fatalf("err = %v, want ErrMalformedXML", err)
			}
		})
	}
}

func TestXMLEncodersAndURLEncoding(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 10, 20, 30, 0, time.UTC)
	owner := s3.Owner{ID: "1", DisplayName: "alice"}

	// EncodeS3URL round-trips identically with both QueryUnescape and PathUnescape.
	sampleKey := "dir/a+b c%20&<>/雪\x07.txt"
	encodedKey := s3.EncodeS3URL(sampleKey)
	if !strings.Contains(encodedKey, "dir/") || strings.Contains(encodedKey, "+") || strings.Contains(encodedKey, " ") {
		t.Fatalf("EncodeS3URL(%q) = %q", sampleKey, encodedKey)
	}
	if uq, err := url.QueryUnescape(encodedKey); err != nil || uq != sampleKey {
		t.Fatalf("QueryUnescape(%q) = (%q, %v), want %q", encodedKey, uq, err, sampleKey)
	}
	if up, err := url.PathUnescape(encodedKey); err != nil || up != sampleKey {
		t.Fatalf("PathUnescape(%q) = (%q, %v), want %q", encodedKey, up, err, sampleKey)
	}

	if _, err := s3.ValidateEncodingType("url"); err != nil {
		t.Fatalf("ValidateEncodingType(url): %v", err)
	}
	if _, err := s3.ValidateEncodingType(""); err != nil {
		t.Fatalf("ValidateEncodingType(''): %v", err)
	}
	if _, err := s3.ValidateEncodingType("base64"); !errors.Is(err, s3.ErrInvalidArgument) {
		t.Fatalf("ValidateEncodingType(base64) err = %v", err)
	}

	// 1. ListAllMyBucketsResult (empty and populated)
	emptyBucketsXML, err := s3.MarshalXML(s3.BuildListAllMyBucketsResult(owner, nil))
	if err != nil || !strings.Contains(string(emptyBucketsXML), "<Buckets></Buckets>") {
		t.Fatalf("empty ListAllMyBucketsResult = %s (err=%v)", emptyBucketsXML, err)
	}
	bucketsXML, err := s3.MarshalXML(s3.BuildListAllMyBucketsResult(owner, []storage.Bucket{
		{Name: "photos", CreatedAt: now},
	}))
	if err != nil || !strings.Contains(string(bucketsXML), "<Name>photos</Name>") || !strings.Contains(string(bucketsXML), "2026-12-06T10:20:30.000Z") {
		t.Fatalf("ListAllMyBucketsResult = %s (err=%v)", bucketsXML, err)
	}

	// 2. ListBucketResult v1 & v2 (with encoding-type=url and fetch-owner)
	listOut := storage.ListObjectsOutput{
		Name:                  "photos",
		Prefix:                "a+b/",
		Delimiter:             "/",
		ContinuationToken:     "opaque+token==",
		NextContinuationToken: "next+token==",
		StartAfter:            "a+b/0",
		MaxKeys:               10,
		KeyCount:              2,
		IsTruncated:           true,
		Contents: []storage.Object{
			{
				Key:       "a+b/hello world.txt",
				Size:      42,
				ETag:      "d41d8cd98f00b204e9800998ecf8427e",
				UpdatedAt: now,
				Checksum:  storage.ChecksumValues{Algorithm: storage.ChecksumCRC32C, Value: "4waSgw=="},
			},
		},
		CommonPrefixes: []storage.CommonPrefix{{Prefix: "a+b/sub dir/"}},
	}

	v1XML, err := s3.MarshalXML(s3.BuildListBucketResultV1(listOut, "a+b/0", "a+b/next+key", "url", &owner))
	if err != nil {
		t.Fatalf("MarshalXML(v1): %v", err)
	}
	v1Str := string(v1XML)
	for _, want := range []string{
		`xmlns="http://s3.amazonaws.com/doc/2006-03-01/"`,
		`<EncodingType>url</EncodingType>`,
		`<Prefix>a%2Bb/</Prefix>`,
		`<Marker>a%2Bb/0</Marker>`,
		`<NextMarker>a%2Bb/next%2Bkey</NextMarker>`,
		`<Key>a%2Bb/hello%20world.txt</Key>`,
		`<Prefix>a%2Bb/sub%20dir/</Prefix>`,
		`<ETag>&#34;d41d8cd98f00b204e9800998ecf8427e&#34;</ETag>`,
		`<Owner><ID>1</ID><DisplayName>alice</DisplayName></Owner>`,
	} {
		if !strings.Contains(v1Str, want) {
			t.Fatalf("ListBucketResultV1 missing %q in %s", want, v1Str)
		}
	}

	v2NoOwnerXML, err := s3.MarshalXML(s3.BuildListBucketResultV2(listOut, "url", false, &owner))
	if err != nil {
		t.Fatalf("MarshalXML(v2 no owner): %v", err)
	}
	if strings.Contains(string(v2NoOwnerXML), "<Owner>") {
		t.Fatalf("ListBucketResultV2(fetchOwner=false) must omit Owner: %s", v2NoOwnerXML)
	}
	if !strings.Contains(string(v2NoOwnerXML), "<ContinuationToken>opaque+token==</ContinuationToken>") ||
		!strings.Contains(string(v2NoOwnerXML), "<NextContinuationToken>next+token==</NextContinuationToken>") {
		t.Fatalf("ListBucketResultV2 must NOT URL-encode continuation tokens: %s", v2NoOwnerXML)
	}

	v2OwnerXML, err := s3.MarshalXML(s3.BuildListBucketResultV2(listOut, "", true, &owner))
	if err != nil || !strings.Contains(string(v2OwnerXML), "<Owner>") || !strings.Contains(string(v2OwnerXML), "<Key>a+b/hello world.txt</Key>") {
		t.Fatalf("ListBucketResultV2(fetchOwner=true) = %s (err=%v)", v2OwnerXML, err)
	}

	// Empty ContinuationToken is emitted when explicitly requested (HasContinuationToken=true)
	// and omitted when not supplied.
	v2EmptyTok, err := s3.MarshalXML(s3.BuildListBucketResultV2(storage.ListObjectsOutput{
		Name:                 "photos",
		MaxKeys:              1000,
		HasContinuationToken: true,
	}, "", false, nil))
	if err != nil || !strings.Contains(string(v2EmptyTok), "<ContinuationToken></ContinuationToken>") {
		t.Fatalf("ListBucketResultV2(HasContinuationToken=true) = %s (err=%v)", v2EmptyTok, err)
	}
	v2NoTok, err := s3.MarshalXML(s3.BuildListBucketResultV2(storage.ListObjectsOutput{
		Name:    "photos",
		MaxKeys: 1000,
	}, "", false, nil))
	if err != nil || strings.Contains(string(v2NoTok), "<ContinuationToken>") {
		t.Fatalf("ListBucketResultV2(HasContinuationToken=false) should omit ContinuationToken: %s (err=%v)", v2NoTok, err)
	}

	// 3. CopyObjectResult, CopyPartResult, Initiate/CompleteMultipartUploadResult
	obj := storage.Object{
		Key:       "dst.bin",
		ETag:      "0123456789abcdef0123456789abcdef",
		UpdatedAt: now,
		Checksum: storage.ChecksumValues{
			Algorithm: storage.ChecksumSHA256,
			Type:      storage.ChecksumTypeFullObject,
			Value:     "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=",
		},
	}
	copyXML, err := s3.MarshalXML(s3.BuildCopyObjectResult(obj))
	if err != nil || !strings.Contains(string(copyXML), "<CopyObjectResult") || !strings.Contains(string(copyXML), "<ChecksumSHA256>") || !strings.Contains(string(copyXML), "<ChecksumType>FULL_OBJECT</ChecksumType>") {
		t.Fatalf("CopyObjectResult = %s (err=%v)", copyXML, err)
	}

	part := storage.MultipartPart{
		PartNumber: 1,
		Size:       5242880,
		ETag:       "0123456789abcdef0123456789abcdef",
		UpdatedAt:  now,
		Checksum:   storage.ChecksumValues{Algorithm: storage.ChecksumCRC64NVME, Value: "rosUhgp5mIg="},
	}
	copyPartXML, err := s3.MarshalXML(s3.BuildCopyPartResult(part))
	if err != nil || !strings.Contains(string(copyPartXML), "<CopyPartResult") || !strings.Contains(string(copyPartXML), "<ChecksumCRC64NVME>") {
		t.Fatalf("CopyPartResult = %s (err=%v)", copyPartXML, err)
	}

	initXML, err := s3.MarshalXML(s3.BuildInitiateMultipartUploadResult(storage.MultipartUpload{
		Bucket:   "photos",
		Key:      "big.bin",
		UploadID: "up-1",
	}))
	if err != nil || !strings.Contains(string(initXML), "<UploadId>up-1</UploadId>") {
		t.Fatalf("InitiateMultipartUploadResult = %s (err=%v)", initXML, err)
	}

	completeXML, err := s3.MarshalXML(s3.BuildCompleteMultipartUploadResult("http://s3.test/photos/dst.bin", "photos", obj))
	if err != nil || !strings.Contains(string(completeXML), "<CompleteMultipartUploadResult") || !strings.Contains(string(completeXML), "<Location>http://s3.test/photos/dst.bin</Location>") || !strings.Contains(string(completeXML), "<ChecksumType>FULL_OBJECT</ChecksumType>") {
		t.Fatalf("CompleteMultipartUploadResult = %s (err=%v)", completeXML, err)
	}

	// 4. ListMultipartUploadsResult & ListPartsResult
	lmuXML, err := s3.MarshalXML(s3.BuildListMultipartUploadsResult(storage.ListMultipartUploadsOutput{
		Bucket:     "photos",
		Prefix:     "a+b/",
		MaxUploads: 1000,
		Uploads: []storage.MultipartUpload{
			{Key: "a+b/item 1.bin", UploadID: "u1", ChecksumAlgorithm: storage.ChecksumCRC64NVME, ChecksumType: storage.ChecksumTypeFullObject, CreatedAt: now},
		},
	}, "url", &owner))
	if err != nil || !strings.Contains(string(lmuXML), "<Key>a%2Bb/item%201.bin</Key>") || !strings.Contains(string(lmuXML), "<ChecksumAlgorithm>CRC64NVME</ChecksumAlgorithm>") || !strings.Contains(string(lmuXML), "<ChecksumType>FULL_OBJECT</ChecksumType>") {
		t.Fatalf("ListMultipartUploadsResult = %s (err=%v)", lmuXML, err)
	}

	lpXML, err := s3.MarshalXML(s3.BuildListPartsResult(storage.ListPartsOutput{
		Bucket:            "photos",
		Key:               "big.bin",
		UploadID:          "u1",
		ChecksumAlgorithm: storage.ChecksumCRC64NVME,
		ChecksumType:      storage.ChecksumTypeFullObject,
		MaxParts:          1000,
		Parts:             []storage.MultipartPart{part},
	}, &owner))
	if err != nil || !strings.Contains(string(lpXML), "<ListPartsResult") || !strings.Contains(string(lpXML), "<PartNumber>1</PartNumber>") || !strings.Contains(string(lpXML), "<ChecksumAlgorithm>CRC64NVME</ChecksumAlgorithm>") || !strings.Contains(string(lpXML), "<ChecksumType>FULL_OBJECT</ChecksumType>") {
		t.Fatalf("ListPartsResult = %s (err=%v)", lpXML, err)
	}

	// 5. DeleteResult, LocationConstraint, OwnershipControls, VersioningConfiguration
	delXML, err := s3.MarshalXML(s3.BuildDeleteResult(
		[]s3.DeletedObject{{Key: "ok.txt"}},
		[]s3.DeleteError{{Key: "deny.txt", Code: "AccessDenied", Message: "Access Denied"}},
	))
	if err != nil || !strings.Contains(string(delXML), "<Deleted><Key>ok.txt</Key></Deleted>") || !strings.Contains(string(delXML), "<Code>AccessDenied</Code>") {
		t.Fatalf("DeleteResult = %s (err=%v)", delXML, err)
	}

	locXML, err := s3.MarshalXML(s3.BuildLocationConstraint("us-east-1"))
	if err != nil || !strings.Contains(string(locXML), ">us-east-1</LocationConstraint>") {
		t.Fatalf("LocationConstraint = %s (err=%v)", locXML, err)
	}

	ownXML, err := s3.MarshalXML(s3.BuildBucketOwnerEnforcedControls())
	if err != nil || !strings.Contains(string(ownXML), "<ObjectOwnership>BucketOwnerEnforced</ObjectOwnership>") {
		t.Fatalf("OwnershipControls = %s (err=%v)", ownXML, err)
	}

	verXML, err := s3.MarshalXML(s3.BuildVersioningConfiguration(""))
	if err != nil || !strings.Contains(string(verXML), `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></VersioningConfiguration>`) {
		t.Fatalf("VersioningConfiguration = %s (err=%v)", verXML, err)
	}

	// WriteXML respects HEAD empty body.
	rec := httptest.NewRecorder()
	headReq := httptest.NewRequest(http.MethodHead, "http://s3.test/", nil)
	if err := s3.WriteXML(rec, headReq, http.StatusOK, s3.BuildVersioningConfiguration("")); err != nil {
		t.Fatalf("WriteXML HEAD: %v", err)
	}
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "application/xml" {
		t.Fatalf("WriteXML HEAD = (%d, %q, len=%d)", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
	}
}

func TestCopyAndRenameSourceParsers(t *testing.T) {
	t.Parallel()
	// Valid x-amz-copy-source cases
	for _, tc := range []struct {
		raw        string
		wantBucket string
		wantKey    string
		wantVer    string
	}{
		{"src-bucket/dir/file.txt", "src-bucket", "dir/file.txt", ""},
		{"/src-bucket/dir/my%20file%2B1%3Fq.txt", "src-bucket", "dir/my file+1?q.txt", ""},
		{"/src-bucket/key.bin?versionId=null", "src-bucket", "key.bin", "null"},
		{"src-bucket/key?versionId=v1", "src-bucket", "key", "v1"},
		{"src.bucket/a//b/雪.parquet", "src.bucket", "a//b/雪.parquet", ""},
	} {
		got, err := s3.ParseCopySource(tc.raw)
		if err != nil {
			t.Fatalf("ParseCopySource(%q) unexpected error: %v", tc.raw, err)
		}
		if got.Bucket != tc.wantBucket || got.Key != tc.wantKey || got.VersionID != tc.wantVer {
			t.Fatalf("ParseCopySource(%q) = %+v, want {%q %q %q}", tc.raw, got, tc.wantBucket, tc.wantKey, tc.wantVer)
		}
	}

	// Invalid x-amz-copy-source cases
	for _, raw := range []string{
		"",
		"/",
		"src-bucket",
		"src-bucket/",
		"//src-bucket/key",
		"snowy/key",
		"../etc/passwd",
		"a%2Fb/key",
		"src-bucket/key?versionId=",
		"src-bucket/key?versionId=v%001",
		"src-bucket/key?versionId=null&versionId=null",
		"src-bucket/key?other=1",
		"src-bucket/key?",
		"src-bucket/%ZZ",
		"src-bucket/%FF",
		"src-bucket/a%00b",
		"src-bucket/a\r\nb",
	} {
		if _, err := s3.ParseCopySource(raw); !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("ParseCopySource(%q) err = %v, want ErrInvalidArgument", raw, err)
		}
	}
	if _, err := s3.ParseCopySource("src-bucket/" + strings.Repeat("k", s3.MaxObjectKeyBytes+1)); !errors.Is(err, s3.ErrKeyTooLong) {
		t.Fatalf("oversized copy key err = %v, want ErrKeyTooLong", err)
	}

	// Valid x-amz-rename-source cases (literal URL-encoded keys in the destination bucket)
	for _, tc := range []struct {
		raw     string
		bucket  string
		wantKey string
	}{
		{"staging.parquet", "data", "staging.parquet"},
		{"dir/sub/my%20file%2B1.parquet", "data", "dir/sub/my file+1.parquet"},
		{"/test-rename-literal-src", "data", "/test-rename-literal-src"},
		{"/data/staging.parquet", "data", "/data/staging.parquet"},
		{"/other-bucket/staging.parquet", "data", "/other-bucket/staging.parquet"},
		{"//data/staging.parquet", "data", "//data/staging.parquet"},
	} {
		got, err := s3.ParseRenameSource(tc.raw, tc.bucket)
		if err != nil || got != tc.wantKey {
			t.Fatalf("ParseRenameSource(%q, %q) = (%q, %v), want (%q, nil)", tc.raw, tc.bucket, got, err, tc.wantKey)
		}
	}

	// Invalid x-amz-rename-source cases
	for _, raw := range []string{
		"",
		"staging.parquet?versionId=null",
		"staging.parquet?versionId=v1",
		"staging.parquet?foo=bar",
		"%ZZ",
		"%FF",
		"a%00b",
		"a\nb",
	} {
		if _, err := s3.ParseRenameSource(raw, "data"); !errors.Is(err, s3.ErrInvalidArgument) {
			t.Fatalf("ParseRenameSource(%q, data) err = %v, want ErrInvalidArgument", raw, err)
		}
	}
	if _, err := s3.ParseRenameSource(strings.Repeat("a", s3.MaxObjectKeyBytes+1), "data"); !errors.Is(err, s3.ErrKeyTooLong) {
		t.Fatalf("oversized rename key err = %v, want ErrKeyTooLong", err)
	}
}

func TestRangePreconditionsMetadataAndChecksums(t *testing.T) {
	t.Parallel()
	// Ranges
	rr, err := s3.ResolveHTTPRange("bytes=0-9", 100)
	if err != nil || rr.Start != 0 || rr.End != 9 || rr.Length != 10 {
		t.Fatalf("ResolveHTTPRange = %+v, err=%v", rr, err)
	}
	if _, err := s3.ResolveHTTPRange("0-9", 100); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("bare range without bytes= err = %v, want ErrInvalidRange", err)
	}
	if _, err := s3.ResolveHTTPRange("bytes=0-0", 0); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("0-byte object range err = %v, want ErrInvalidRange", err)
	}
	if br, err := s3.ParseCopySourceRange("BYTES=5-15"); err != nil || br.Start != 5 || br.End != 15 {
		t.Fatalf("ParseCopySourceRange = (%+v, %v)", br, err)
	}
	if _, err := s3.ParseCopySourceRange("bytes=5-"); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("open copy range err = %v, want ErrInvalidRange", err)
	}

	// Metadata directive
	if rep, err := s3.ParseMetadataDirective(""); err != nil || rep {
		t.Fatalf("empty directive = (%v, %v)", rep, err)
	}
	if rep, err := s3.ParseMetadataDirective("REPLACE"); err != nil || !rep {
		t.Fatalf("REPLACE directive = (%v, %v)", rep, err)
	}
	if _, err := s3.ParseMetadataDirective("INVALID"); !errors.Is(err, s3.ErrInvalidArgument) {
		t.Fatalf("invalid directive err = %v", err)
	}

	// Preconditions
	h := make(http.Header)
	h.Add("If-Match", `"etag1"`)
	h.Add("If-Match", `"etag2"`)
	h.Set("If-None-Match", `"etag3"`)
	h.Set("If-Modified-Since", "Sun, 06 Dec 2026 10:00:00 GMT")
	h.Set("If-Unmodified-Since", "2026-12-06T12:00:00Z")
	cond, err := s3.ParsePreconditions(h)
	if err != nil {
		t.Fatalf("ParsePreconditions: %v", err)
	}
	if cond.IfMatch != `"etag1", "etag2"` || cond.IfNoneMatch != `"etag3"` || cond.IfModifiedSince == nil || cond.IfUnmodifiedSince == nil {
		t.Fatalf("cond = %+v", cond)
	}

	badDateHdr := http.Header{"If-Modified-Since": {"not-a-date"}}
	if _, err := s3.ParsePreconditions(badDateHdr); !errors.Is(err, s3.ErrInvalidArgument) {
		t.Fatalf("bad If-Modified-Since err = %v", err)
	}

	copyCondHdr := http.Header{
		"x-amz-copy-source-if-match":          {`"abc"`},
		"x-amz-copy-source-if-modified-since": {"Sun, 06 Dec 2026 10:00:00 GMT"},
	}
	cc, err := s3.ParseCopySourcePreconditions(copyCondHdr)
	if err != nil || cc.IfMatch != `"abc"` || cc.IfModifiedSince == nil {
		t.Fatalf("ParseCopySourcePreconditions = (%+v, %v)", cc, err)
	}

	renameCondHdr := http.Header{
		"x-amz-rename-source-if-none-match": {"*"},
	}
	rc, err := s3.ParseRenameSourcePreconditions(renameCondHdr)
	if err != nil || rc.IfNoneMatch != "*" {
		t.Fatalf("ParseRenameSourcePreconditions = (%+v, %v)", rc, err)
	}

	// User metadata extraction + 2048-byte limit
	metaHdr := http.Header{
		"X-Amz-Meta-Author": {"alice", "bob"},
		"x-amz-meta-Empty":  {""},
		"Content-Type":      {"text/plain"},
	}
	meta, err := s3.ExtractUserMetadata(metaHdr)
	if err != nil {
		t.Fatalf("ExtractUserMetadata: %v", err)
	}
	if meta["author"] != "alice,bob" || meta["empty"] != "" || len(meta) != 2 {
		t.Fatalf("meta = %+v", meta)
	}
	tooLargeMeta := http.Header{"X-Amz-Meta-Big": {strings.Repeat("x", 2040)}}
	if _, err := s3.ExtractUserMetadata(tooLargeMeta); !errors.Is(err, storage.ErrMetadataTooLarge) {
		t.Fatalf("oversized metadata err = %v, want ErrMetadataTooLarge", err)
	}
	if _, err := s3.ExtractUserMetadata(http.Header{"X-Amz-Meta-": {"val"}}); !errors.Is(err, s3.ErrInvalidArgument) {
		t.Fatalf("empty meta key err = %v, want ErrInvalidArgument", err)
	}

	// Checksums
	sum := md5.Sum([]byte("123456789")) // #nosec G401 -- test fixture
	md5B64 := base64.StdEncoding.EncodeToString(sum[:])

	// Upfront CRC32C + Content-MD5 + matching SDK algorithm
	chkHdr := make(http.Header)
	chkHdr.Set("Content-MD5", md5B64)
	chkHdr.Set("x-amz-sdk-checksum-algorithm", "CRC32C")
	chkHdr.Set("x-amz-checksum-crc32c", "4waSgw==")
	spec, err := s3.ParseChecksumHeaders(chkHdr)
	if err != nil {
		t.Fatalf("ParseChecksumHeaders valid: %v", err)
	}
	if spec.ContentMD5 != md5B64 || spec.Algorithm != storage.ChecksumCRC32C || spec.Expected != "4waSgw==" {
		t.Fatalf("spec = %+v", spec)
	}

	// Trailer checksum declaration
	trailerHdr := http.Header{
		"X-Amz-Sdk-Checksum-Algorithm": {"SHA256"},
		"X-Amz-Trailer":                {"x-amz-checksum-sha256"},
	}
	tSpec, err := s3.ParseChecksumHeaders(trailerHdr)
	if err != nil || tSpec.Algorithm != storage.ChecksumSHA256 || tSpec.Expected != "" {
		t.Fatalf("trailer spec = (%+v, %v)", tSpec, err)
	}

	// Invalid checksum combinations
	badChecksums := []struct {
		name string
		hdr  http.Header
		want error
	}{
		{"invalid Content-MD5", http.Header{"Content-Md5": {"not-base64"}}, storage.ErrInvalidDigest},
		{"empty Content-MD5", http.Header{"Content-Md5": {""}}, storage.ErrInvalidDigest},
		{"multiple checksum value headers", http.Header{"X-Amz-Checksum-Crc32": {"y/Q5Jg=="}, "X-Amz-Checksum-Crc32c": {"4waSgw=="}}, s3.ErrInvalidArgument},
		{"algorithm disagrees with header", http.Header{"X-Amz-Checksum-Algorithm": {"CRC32"}, "X-Amz-Checksum-Crc32c": {"4waSgw=="}}, s3.ErrInvalidArgument},
		{"both header and trailer", http.Header{"X-Amz-Checksum-Crc32c": {"4waSgw=="}, "X-Amz-Trailer": {"x-amz-checksum-crc32c"}}, s3.ErrInvalidArgument},
		{"unsupported trailer", http.Header{"X-Amz-Trailer": {"x-amz-checksum-md5"}}, s3.ErrInvalidArgument},
		{"multiple trailers", http.Header{"X-Amz-Trailer": {"x-amz-checksum-crc32, x-amz-checksum-crc32c"}}, s3.ErrInvalidArgument},
		{"wrong crc32 length", http.Header{"X-Amz-Checksum-Crc32": {"AAAA"}}, storage.ErrInvalidDigest},
	}
	for _, tc := range badChecksums {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s3.ParseChecksumHeaders(tc.hdr); !errors.Is(err, tc.want) {
				t.Fatalf("ParseChecksumHeaders(%s) err = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestBucketPolicyAdapter(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		name   string
		policy string
		want   storage.AnonymousAccess
	}{
		{
			name: "download Principal star string",
			policy: `{
				"Version": "2012-10-17",
				"Statement": [{
					"Effect": "Allow",
					"Principal": "*",
					"Action": "s3:GetObject",
					"Resource": "arn:aws:s3:::public-media/*"
				}]
			}`,
			want: storage.AccessDownload,
		},
		{
			name: "download Principal AWS object single statement",
			policy: `{
				"Version": "2008-10-17",
				"Id": "policy-1",
				"Statement": {
					"Sid": "ReadAll",
					"Effect": "Allow",
					"Principal": {"AWS": ["*"]},
					"Action": ["s3:getobject"],
					"Resource": ["arn:aws:s3:::public-media/*"]
				}
			}`,
			want: storage.AccessDownload,
		},
		{
			name: "public two statements with GetBucketLocation",
			policy: `{
				"Version": "2012-10-17",
				"Statement": [
					{
						"Effect": "Allow",
						"Principal": {"AWS": "*"},
						"Action": "s3:GetObject",
						"Resource": "arn:aws:s3:::public-media/*"
					},
					{
						"Effect": "Allow",
						"Principal": "*",
						"Action": ["s3:ListBucket", "s3:GetBucketLocation"],
						"Resource": "arn:aws:s3:::public-media"
					}
				]
			}`,
			want: storage.AccessPublic,
		},
		{
			name: "public combined single statement without GetBucketLocation",
			policy: `{
				"Version": "2012-10-17",
				"Statement": [{
					"Effect": "Allow",
					"Principal": "*",
					"Action": ["s3:GetObject", "s3:ListBucket"],
					"Resource": ["arn:aws:s3:::public-media", "arn:aws:s3:::public-media/*"]
				}]
			}`,
			want: storage.AccessPublic,
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s3.ParseBucketPolicy("public-media", strings.NewReader(tc.policy))
			if err != nil {
				t.Fatalf("ParseBucketPolicy: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}

	// RenderBucketPolicy round-trip for download & public, 404 for private.
	if _, err := s3.RenderBucketPolicy("public-media", storage.AccessPrivate); !errors.Is(err, s3.ErrNoSuchBucketPolicy) {
		t.Fatalf("RenderBucketPolicy(private) err = %v, want ErrNoSuchBucketPolicy", err)
	}
	for _, access := range []storage.AnonymousAccess{storage.AccessDownload, storage.AccessPublic} {
		raw, err := s3.RenderBucketPolicy("public-media", access)
		if err != nil {
			t.Fatalf("RenderBucketPolicy(%s): %v", access, err)
		}
		roundTripped, err := s3.ParseBucketPolicy("public-media", bytes.NewReader(raw))
		if err != nil || roundTripped != access {
			t.Fatalf("round-trip(%s) = (%q, %v), want (%q, nil)", access, roundTripped, err, access)
		}
	}

	// Unsupported / malformed policies MUST fail with 400 MalformedPolicy without silent downgrades.
	invalidPolicies := []struct {
		name   string
		policy string
	}{
		{"empty", ""},
		{"oversized", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*","Sid":"` + strings.Repeat("a", 65*1024) + `"}]}`},
		{"deny statement", `{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"condition block", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}`},
		{"empty condition block", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*","Condition":{}}]}`},
		{"put object write action", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"delete object action", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"wildcard action", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"specific user ARN principal", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:user/alice"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"mixed wildcard and user ARN", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":["*","arn:aws:iam::123456789012:root"]},"Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"service principal", `{"Statement":[{"Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"not principal", `{"Statement":[{"Effect":"Allow","NotPrincipal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"key prefix restriction", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/public/*"}]}`},
		{"single object restriction", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/index.html"}]}`},
		{"wrong bucket resource", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::other-bucket/*"}]}`},
		{"get object on bucket ARN without slash star", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media"}]}`},
		{"list bucket only without get object", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:ListBucket","Resource":"arn:aws:s3:::public-media"}]}`},
		{"get bucket location only", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetBucketLocation","Resource":"arn:aws:s3:::public-media"}]}`},
		{"get object + get bucket location without list bucket", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"},{"Effect":"Allow","Principal":"*","Action":"s3:GetBucketLocation","Resource":"arn:aws:s3:::public-media"}]}`},
		{"duplicate Effect key smuggling", `{"Statement":[{"Effect":"Deny","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"trailing json garbage", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]} trailing`},
		{"unknown top field", `{"Extra":true,"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"empty statement array", `{"Statement":[]}`},
	}

	for _, tc := range invalidPolicies {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s3.ParseBucketPolicy("public-media", strings.NewReader(tc.policy)); !errors.Is(err, s3.ErrMalformedPolicy) {
				t.Fatalf("ParseBucketPolicy(%s) err = %v, want ErrMalformedPolicy", tc.name, err)
			} else if mapped := s3.MapError(err); mapped.Status != http.StatusBadRequest || mapped.Code != "MalformedPolicy" {
				t.Fatalf("mapped = %+v, want 400 MalformedPolicy", mapped)
			}
		})
	}
}

func TestCORSPreflightAndResponseHeaders(t *testing.T) {
	t.Parallel()
	maxAge := 1800
	rules := []s3.CORSRule{
		{
			ID:             "specific",
			AllowedOrigins: []string{"https://*.example.com"},
			AllowedMethods: []string{"GET", "PUT"},
			AllowedHeaders: []string{"Authorization", "x-amz-*"},
			ExposeHeaders:  []string{"ETag", "x-amz-request-id"},
			MaxAgeSeconds:  &maxAge,
		},
		{
			ID:             "wildcard-get",
			AllowedOrigins: []string{"*"},
			AllowedMethods: []string{"GET", "HEAD"},
		},
	}

	// Unauthenticated preflight match against wildcard subdomain + headers.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodOptions, "http://s3.test/private-bucket/object.bin", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", "PUT")
	req.Header.Set("Access-Control-Request-Headers", "authorization, X-Amz-Content-Sha256")
	s3.WriteCORSPreflight(rec, req, rules, "REQ-CORS-1")

	if rec.Code != http.StatusOK {
		t.Fatalf("preflight status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("ACAO = %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Methods") != "GET, PUT" {
		t.Fatalf("ACAM = %q", rec.Header().Get("Access-Control-Allow-Methods"))
	}
	if rec.Header().Get("Access-Control-Allow-Headers") != "authorization, X-Amz-Content-Sha256" {
		t.Fatalf("ACAH = %q", rec.Header().Get("Access-Control-Allow-Headers"))
	}
	if rec.Header().Get("Access-Control-Expose-Headers") != "ETag, x-amz-request-id" {
		t.Fatalf("ACEH = %q", rec.Header().Get("Access-Control-Expose-Headers"))
	}
	if rec.Header().Get("Access-Control-Max-Age") != "1800" {
		t.Fatalf("ACMA = %q", rec.Header().Get("Access-Control-Max-Age"))
	}
	if rec.Header().Get("Vary") != s3.CORSVaryHeaderValue {
		t.Fatalf("Vary = %q, want %q", rec.Header().Get("Vary"), s3.CORSVaryHeaderValue)
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("unexpected ACAC = %q", rec.Header().Get("Access-Control-Allow-Credentials"))
	}

	// Preflight against wildcard origin rule never pairs ACAC: true with "*".
	wildRec := httptest.NewRecorder()
	wildRec.Header().Set("Access-Control-Allow-Credentials", "true")
	wildReq := httptest.NewRequest(http.MethodOptions, "http://s3.test/b/k", nil)
	wildReq.Header.Set("Origin", "https://other.org")
	wildReq.Header.Set("Access-Control-Request-Method", "GET")
	s3.WriteCORSPreflight(wildRec, wildReq, rules, "REQ-WILD")
	if wildRec.Code != http.StatusOK || wildRec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("wild preflight = (%d, ACAO=%q)", wildRec.Code, wildRec.Header().Get("Access-Control-Allow-Origin"))
	}
	if wildRec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("wildcard ACAO paired with ACAC=%q", wildRec.Header().Get("Access-Control-Allow-Credentials"))
	}

	// Preflight rejections: missing rules, disallowed method, disallowed header -> 403; missing Origin/method -> 400.
	rejectCases := []struct {
		name       string
		origin     string
		method     string
		reqHeaders []string
		rules      []s3.CORSRule
		wantStatus int
	}{
		{"missing origin", "", "GET", nil, rules, http.StatusBadRequest},
		{"missing method", "https://app.example.com", "", nil, rules, http.StatusBadRequest},
		{"control char origin", "https://app.example.com\r\nX: 1", "GET", nil, rules, http.StatusBadRequest},
		{"no rules", "https://app.example.com", "GET", nil, nil, http.StatusForbidden},
		{"disallowed method", "https://other.org", "DELETE", nil, rules, http.StatusForbidden},
		{"disallowed header", "https://app.example.com", "PUT", []string{"X-Custom-Disallowed"}, rules, http.StatusForbidden},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			res := s3.EvaluateCORSPreflight(tc.origin, tc.method, tc.reqHeaders, tc.rules)
			if res.Allowed || res.StatusCode != tc.wantStatus || res.Error == nil {
				t.Fatalf("EvaluateCORSPreflight = %+v, want status %d", res, tc.wantStatus)
			}
			if res.Headers.Get("Vary") != s3.CORSVaryHeaderValue {
				t.Fatalf("Vary = %q", res.Headers.Get("Vary"))
			}
		})
	}

	// Normal request ApplyCORSHeaders preserves existing Vary and strips ACAC on "*".
	getRec := httptest.NewRecorder()
	getRec.Header().Set("Vary", "Accept-Encoding")
	getRec.Header().Set("Access-Control-Allow-Credentials", "true")
	getReq := httptest.NewRequest(http.MethodGet, "http://s3.test/b/k", nil)
	getReq.Header.Set("Origin", "https://random.org")
	if !s3.ApplyCORSHeaders(getRec, getReq, rules) {
		t.Fatal("ApplyCORSHeaders returned false, want true")
	}
	if getRec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("ACAO = %q, want *", getRec.Header().Get("Access-Control-Allow-Origin"))
	}
	if getRec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("ACAC not cleared for wildcard origin")
	}
	wantVary := "Accept-Encoding, " + s3.CORSVaryHeaderValue
	if getRec.Header().Get("Vary") != wantVary {
		t.Fatalf("Vary = %q, want %q", getRec.Header().Get("Vary"), wantVary)
	}

	// ParseCORSRulesJSON edge cases
	if got, err := s3.ParseCORSRulesJSON(""); err != nil || got != nil {
		t.Fatalf("empty ParseCORSRulesJSON = (%v, %v)", got, err)
	}
	if got, err := s3.ParseCORSRulesJSON("[]"); err != nil || len(got) != 0 {
		t.Fatalf("[] ParseCORSRulesJSON = (%v, %v)", got, err)
	}
	for _, bad := range []string{
		`null`,
		`[null]`,
		`{"AllowedOrigins":["*"]}`,
		`[{"AllowedOrigins":["https://good.com"],"allowedorigins":["*"],"AllowedMethods":["GET"]}]`,
		`[{"UnknownField":1,"AllowedOrigins":["*"],"AllowedMethods":["GET"]}]`,
	} {
		if _, err := s3.ParseCORSRulesJSON(bad); err == nil {
			t.Fatalf("ParseCORSRulesJSON(%s) unexpectedly succeeded", bad)
		}
	}
}

func TestParseOwnershipControlsXML(t *testing.T) {
	t.Parallel()

	got, err := s3.ParseOwnershipControlsXML(strings.NewReader(`<?xml version="1.0" encoding="UTF-8"?>
<OwnershipControls xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ObjectOwnership>BucketOwnerEnforced</ObjectOwnership>
  </Rule>
</OwnershipControls>`))
	if err != nil || got != s3.ObjectOwnershipBucketOwnerEnforced {
		t.Fatalf("ParseOwnershipControlsXML(BucketOwnerEnforced) = (%q, %v), want (%q, nil)", got, err, s3.ObjectOwnershipBucketOwnerEnforced)
	}

	for _, mode := range []string{"BucketOwnerPreferred", "ObjectWriter"} {
		body := fmt.Sprintf(`<OwnershipControls><Rule><ObjectOwnership>%s</ObjectOwnership></Rule></OwnershipControls>`, mode)
		_, err := s3.ParseOwnershipControlsXML(strings.NewReader(body))
		apiErr := s3.MapError(err)
		if !errors.Is(err, s3.ErrNotImplemented) || apiErr == nil || apiErr.Status != http.StatusNotImplemented || apiErr.Code != "NotImplemented" {
			t.Fatalf("ParseOwnershipControlsXML(%s) = %v (mapped=%+v), want 501 NotImplemented", mode, err, apiErr)
		}
	}

	for _, bad := range []string{
		``,
		`<WrongRoot/>`,
		`<OwnershipControls/>`,
		`<OwnershipControls><Rule/></OwnershipControls>`,
		`<OwnershipControls><Rule><ObjectOwnership>InvalidMode</ObjectOwnership></Rule></OwnershipControls>`,
		`<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
		`<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
		`<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership><Extra/></Rule></OwnershipControls>`,
		`<OwnershipControls>stray<Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
		`<OwnershipControls><Rule>stray<ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
	} {
		if _, err := s3.ParseOwnershipControlsXML(strings.NewReader(bad)); !errors.Is(err, s3.ErrMalformedXML) {
			t.Fatalf("ParseOwnershipControlsXML(%q) err = %v, want ErrMalformedXML", bad, err)
		}
	}
}
