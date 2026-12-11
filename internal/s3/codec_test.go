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

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sigv4"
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
		// sigv4 sentinels
		{"sigv4 InvalidAccessKeyId", fmt.Errorf("verify: %w", sigv4.ErrInvalidAccessKeyID), http.StatusForbidden, "InvalidAccessKeyId"},
		{"sigv4 ExpiredToken", sigv4.ErrExpiredToken, http.StatusForbidden, "ExpiredToken"},
		{"sigv4 InvalidToken", sigv4.ErrInvalidToken, http.StatusForbidden, "InvalidToken"},
		{"sigv4 SignatureDoesNotMatch", sigv4.ErrSignatureDoesNotMatch, http.StatusForbidden, "SignatureDoesNotMatch"},
		{"sigv4 RequestTimeTooSkewed", sigv4.ErrRequestTimeTooSkewed, http.StatusForbidden, "RequestTimeTooSkewed"},
		{"sigv4 AccessDenied", sigv4.ErrAccessDenied, http.StatusForbidden, "AccessDenied"},
		{"sigv4 AuthorizationHeaderMalformed", sigv4.ErrAuthorizationHeaderMalformed, http.StatusBadRequest, "AuthorizationHeaderMalformed"},
		{"sigv4 InvalidPolicyDocument", sigv4.ErrInvalidPolicyDocument, http.StatusBadRequest, "InvalidPolicyDocument"},
		{"sigv4 EntityTooLarge", sigv4.ErrEntityTooLarge, http.StatusBadRequest, "EntityTooLarge"},
		{"sigv4 EntityTooSmall", sigv4.ErrEntityTooSmall, http.StatusBadRequest, "EntityTooSmall"},
		{"sigv4 BadDigest", sigv4.ErrBadDigest, http.StatusBadRequest, "BadDigest"},
		{"sigv4 InvalidDigest", sigv4.ErrInvalidDigest, http.StatusBadRequest, "InvalidDigest"},
		{"sigv4 IncompleteBody", sigv4.ErrIncompleteBody, http.StatusBadRequest, "IncompleteBody"},
		{"sigv4 MissingContentLength", sigv4.ErrMissingContentLength, http.StatusLengthRequired, "MissingContentLength"},
		{"sigv4 InvalidArgument", sigv4.ErrInvalidArgument, http.StatusBadRequest, "InvalidArgument"},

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
		{"storage ObjectLockConfigurationNotFoundError", fmt.Errorf("wrapped: %w", storage.ErrObjectLockConfigurationNotFound), http.StatusNotFound, "ObjectLockConfigurationNotFoundError"},
		{"storage NoSuchObjectLockConfiguration", storage.ErrNoSuchObjectLockConfiguration, http.StatusNotFound, "NoSuchObjectLockConfiguration"},
		{"storage ObjectLocked", storage.ErrObjectLocked, http.StatusForbidden, "AccessDenied"},
		{"storage InvalidRetentionDate", storage.ErrInvalidRetentionDate, http.StatusBadRequest, "InvalidArgument"},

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
			assertS3MappedError(t, tc.err, tc.wantStatus, tc.wantCode)
			if tc.wantStatus == http.StatusInternalServerError {
				msg := s3.MapError(tc.err).Message
				if strings.Contains(msg, "/secret/path") || strings.Contains(msg, "/var/lib/snowy") {
					t.Fatalf("internal error leaked path in message: %q", msg)
				}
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

	if rec.Code != http.StatusBadRequest || rec.Header().Get("Content-Type") != "application/xml" || rec.Header().Get("x-amz-request-id") != "REQ12345" {
		t.Fatalf("unexpected headers/status: %d %v", rec.Code, rec.Header())
	}
	var parsed s3.ErrorResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal error XML: %v (body=%s)", err, rec.Body.String())
	}
	if parsed.Code != "InvalidArgument" || parsed.Message != apiErr.Message || parsed.Resource != apiErr.Resource || parsed.RequestID != "REQ12345" {
		t.Fatalf("parsed = %+v", parsed)
	}

	// WriteMappedError GET serializes mapped sentinel into ErrorResponse XML.
	mappedRec := httptest.NewRecorder()
	s3.WriteMappedError(mappedRec, httptest.NewRequest(http.MethodGet, "http://s3.test/bucket/key", nil), fmt.Errorf("verify: %w", sigv4.ErrSignatureDoesNotMatch), "/bucket/key", "REQMAP")
	var mappedDoc s3.ErrorResponse
	if mappedRec.Code != http.StatusForbidden || xml.Unmarshal(mappedRec.Body.Bytes(), &mappedDoc) != nil ||
		mappedDoc.Code != "SignatureDoesNotMatch" || mappedDoc.Resource != "/bucket/key" || mappedDoc.RequestID != "REQMAP" {
		t.Fatalf("WriteMappedError GET = (%d, %+v)", mappedRec.Code, mappedDoc)
	}

	// HEAD must emit headers + status with empty body and auto-generated request ID.
	headRec := httptest.NewRecorder()
	s3.WriteMappedError(headRec, httptest.NewRequest(http.MethodHead, "http://s3.test/missing/key", nil), storage.ErrNoSuchKey, "/missing/key", "")
	if headRec.Code != http.StatusNotFound || headRec.Header().Get("Content-Type") != "application/xml" ||
		len(headRec.Header().Get("x-amz-request-id")) != 32 || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD error = (%d, ct=%q, rid=%q, bodyLen=%d)", headRec.Code, headRec.Header().Get("Content-Type"), headRec.Header().Get("x-amz-request-id"), headRec.Body.Len())
	}

	// 304 NotModified must emit empty body.
	nmRec := httptest.NewRecorder()
	s3.WriteMappedError(nmRec, httptest.NewRequest(http.MethodGet, "http://s3.test/bucket/key", nil), storage.ErrNotModified, "/bucket/key", "REQ304")
	if nmRec.Code != http.StatusNotModified || nmRec.Body.Len() != 0 || nmRec.Header().Get("x-amz-request-id") != "REQ304" {
		t.Fatalf("304 response = (%d, body=%q, rid=%q)", nmRec.Code, nmRec.Body.String(), nmRec.Header().Get("x-amz-request-id"))
	}
}

func TestDecodeXMLSecurityBounds(t *testing.T) {
	t.Parallel()
	type doc struct {
		XMLName xml.Name `xml:"Root"`
		Value   string   `xml:"Value"`
	}

	var okDoc doc
	if err := s3.DecodeXML(strings.NewReader(`<Root><Value>a &amp; b &lt;c&gt; &quot;d&quot; &apos;e&apos; &#x21;</Value></Root>`), 1024, "Root", &okDoc); err != nil || okDoc.Value != `a & b <c> "d" 'e' !` {
		t.Fatalf("valid predefined entities = (%q, %v)", okDoc.Value, err)
	}

	// Depth exactly 32 succeeds; depth 33 fails; nil reader & oversized body fail.
	var dummy struct{}
	if err := s3.DecodeXML(strings.NewReader(strings.Repeat("<a>", 32)+strings.Repeat("</a>", 32)), 4096, "a", &dummy); err != nil {
		t.Fatalf("depth 32 failed: %v", err)
	}
	assertS3MappedError(t, s3.DecodeXML(strings.NewReader(strings.Repeat("<a>", 33)+strings.Repeat("</a>", 33)), 4096, "a", &dummy), http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
	assertS3MappedError(t, s3.DecodeXML(nil, 1024, "Root", &okDoc), http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
	assertS3MappedError(t, s3.DecodeXML(strings.NewReader(`<Root><Value>`+strings.Repeat("x", 100)+`</Value></Root>`), 64, "Root", &okDoc), http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)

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
			assertS3MappedError(t, err, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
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
	if err != nil || len(parts) != 2 || parts[0].PartNumber != 2 || parts[0].ChecksumAlgorithm != storage.ChecksumCRC32C || parts[0].ChecksumValue != "AAAAAA==" || parts[1].PartNumber != 1 || parts[1].ChecksumAlgorithm != storage.ChecksumNone {
		t.Fatalf("parts = (%+v, %v), want [2 (CRC32C), 1]", parts, err)
	}

	var manyParts strings.Builder
	manyParts.WriteString(`<CompleteMultipartUpload>`)
	for i := 0; i < 10001; i++ {
		manyParts.WriteString(`<Part><PartNumber>1</PartNumber><ETag>a</ETag></Part>`)
	}
	manyParts.WriteString(`</CompleteMultipartUpload>`)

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
		{"10001 parts exceeds limit", manyParts.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.DecodeCompleteMultipartUpload(strings.NewReader(tc.body))
			assertS3MappedError(t, err, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
		})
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
	if err != nil || !req.Quiet || len(req.Objects) != 2 || req.Objects[0].Key != " a & b.txt " || req.Objects[1].Key != "dir/file.bin" || req.Objects[1].VersionID != "null" {
		t.Fatalf("DecodeDeleteObjects = (%+v, %v)", req, err)
	}

	var many strings.Builder
	many.WriteString(`<Delete>`)
	for i := 0; i < 1001; i++ {
		many.WriteString(`<Object><Key>k</Key></Object>`)
	}
	many.WriteString(`</Delete>`)

	for _, tc := range []struct {
		name string
		body string
	}{
		{"0 objects", `<Delete><Quiet>false</Quiet></Delete>`},
		{"empty key", `<Delete><Object><Key></Key></Object></Delete>`},
		{"1001 objects", many.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.DecodeDeleteObjects(strings.NewReader(tc.body))
			assertS3MappedError(t, err, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
		})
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
	if err != nil || len(rules) != 1 || rules[0].ID != "app-cors" || rules[0].MaxAgeSeconds == nil || *rules[0].MaxAgeSeconds != 3600 {
		t.Fatalf("DecodeCORSConfiguration = (%+v, %v)", rules, err)
	}
	jsonStr, err := s3.MarshalCORSRulesJSON(rules)
	if err != nil {
		t.Fatalf("MarshalCORSRulesJSON: %v", err)
	}
	if err := actions.ValidateCORSRulesJSON(jsonStr); err != nil {
		t.Fatalf("actions.ValidateCORSRulesJSON(%s): %v", jsonStr, err)
	}
	if reparsed, err := s3.ParseCORSRulesJSON(jsonStr); err != nil || len(reparsed) != 1 || reparsed[0].AllowedOrigins[0] != "https://*.example.com" {
		t.Fatalf("ParseCORSRulesJSON = (%+v, %v)", reparsed, err)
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
			_, err := s3.DecodeCORSConfiguration(strings.NewReader(tc.body))
			assertS3MappedError(t, err, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
		})
	}
}

func TestS3URLEncodingAndListContinuationToken(t *testing.T) {
	t.Parallel()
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

	for _, valid := range []string{"url", ""} {
		if _, err := s3.ValidateEncodingType(valid); err != nil {
			t.Fatalf("ValidateEncodingType(%q): %v", valid, err)
		}
	}
	_, err := s3.ValidateEncodingType("base64")
	assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)

	// ContinuationToken semantics: opaque tokens are never URL-encoded; empty token echoed only when requested.
	v2Opaque, err := s3.MarshalXML(s3.BuildListBucketResultV2(storage.ListObjectsOutput{
		Name: "photos", MaxKeys: 10, ContinuationToken: "opaque+token==", NextContinuationToken: "next+token==",
	}, "url", false, nil))
	if err != nil || !strings.Contains(string(v2Opaque), "<ContinuationToken>opaque+token==</ContinuationToken>") ||
		!strings.Contains(string(v2Opaque), "<NextContinuationToken>next+token==</NextContinuationToken>") {
		t.Fatalf("ListBucketResultV2 continuation token encoding mismatch: %s (err=%v)", v2Opaque, err)
	}
	v2EmptyTok, err := s3.MarshalXML(s3.BuildListBucketResultV2(storage.ListObjectsOutput{Name: "photos", MaxKeys: 1000, HasContinuationToken: true}, "", false, nil))
	if err != nil || !strings.Contains(string(v2EmptyTok), "<ContinuationToken></ContinuationToken>") {
		t.Fatalf("HasContinuationToken=true = %s (err=%v)", v2EmptyTok, err)
	}
	v2NoTok, err := s3.MarshalXML(s3.BuildListBucketResultV2(storage.ListObjectsOutput{Name: "photos", MaxKeys: 1000}, "", false, nil))
	if err != nil || strings.Contains(string(v2NoTok), "<ContinuationToken>") {
		t.Fatalf("HasContinuationToken=false should omit ContinuationToken: %s (err=%v)", v2NoTok, err)
	}

	// WriteXML respects HEAD empty body.
	rec := httptest.NewRecorder()
	if err := s3.WriteXML(rec, httptest.NewRequest(http.MethodHead, "http://s3.test/", nil), http.StatusOK, s3.BuildVersioningConfiguration("")); err != nil {
		t.Fatalf("WriteXML HEAD: %v", err)
	}
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "application/xml" {
		t.Fatalf("WriteXML HEAD = (%d, %q, len=%d)", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
	}
}

func TestCopyAndRenameSourceParsers(t *testing.T) {
	t.Parallel()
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
		if err != nil || got.Bucket != tc.wantBucket || got.Key != tc.wantKey || got.VersionID != tc.wantVer {
			t.Fatalf("ParseCopySource(%q) = (%+v, %v), want {%q %q %q}", tc.raw, got, err, tc.wantBucket, tc.wantKey, tc.wantVer)
		}
	}

	for _, raw := range []string{
		"", "/", "src-bucket", "src-bucket/", "//src-bucket/key", "snowy/key", "../etc/passwd", "a%2Fb/key",
		"src-bucket/key?versionId=", "src-bucket/key?versionId=v%001", "src-bucket/key?versionId=null&versionId=null",
		"src-bucket/key?other=1", "src-bucket/key?", "src-bucket/%ZZ", "src-bucket/%FF", "src-bucket/a%00b", "src-bucket/a\r\nb",
	} {
		_, err := s3.ParseCopySource(raw)
		assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
	}
	_, err := s3.ParseCopySource("src-bucket/" + strings.Repeat("k", s3.MaxObjectKeyBytes+1))
	assertS3MappedError(t, err, http.StatusBadRequest, "KeyTooLongError", s3.ErrKeyTooLong)

	for _, tc := range []struct {
		raw     string
		wantKey string
	}{
		{"staging.parquet", "staging.parquet"},
		{"dir/sub/my%20file%2B1.parquet", "dir/sub/my file+1.parquet"},
		{"/test-rename-literal-src", "/test-rename-literal-src"},
		{"/data/staging.parquet", "/data/staging.parquet"},
		{"/other-bucket/staging.parquet", "/other-bucket/staging.parquet"},
		{"//data/staging.parquet", "//data/staging.parquet"},
	} {
		if got, err := s3.ParseRenameSource(tc.raw, "data"); err != nil || got != tc.wantKey {
			t.Fatalf("ParseRenameSource(%q) = (%q, %v), want %q", tc.raw, got, err, tc.wantKey)
		}
	}

	for _, raw := range []string{"", "staging.parquet?versionId=null", "staging.parquet?versionId=v1", "staging.parquet?foo=bar", "%ZZ", "%FF", "a%00b", "a\nb"} {
		_, err := s3.ParseRenameSource(raw, "data")
		assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
	}
	_, err = s3.ParseRenameSource(strings.Repeat("a", s3.MaxObjectKeyBytes+1), "data")
	assertS3MappedError(t, err, http.StatusBadRequest, "KeyTooLongError", s3.ErrKeyTooLong)
}

func TestParseHTTPRange(t *testing.T) {
	t.Parallel()
	if rr, err := s3.ResolveHTTPRange("bytes=0-9", 100); err != nil || rr.Start != 0 || rr.End != 9 || rr.Length != 10 {
		t.Fatalf("ResolveHTTPRange = (%+v, %v)", rr, err)
	}
	for _, tc := range []struct {
		hdr  string
		size int64
	}{
		{"0-9", 100},
		{"bytes=0-0", 0},
	} {
		if _, err := s3.ResolveHTTPRange(tc.hdr, tc.size); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("ResolveHTTPRange(%q, %d) err = %v, want ErrInvalidRange", tc.hdr, tc.size, err)
		}
	}
	if br, err := s3.ParseCopySourceRange("BYTES=5-15"); err != nil || br.Start != 5 || br.End != 15 {
		t.Fatalf("ParseCopySourceRange = (%+v, %v)", br, err)
	}
	if _, err := s3.ParseCopySourceRange("bytes=5-"); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("open copy range err = %v, want ErrInvalidRange", err)
	}
}

func TestParsePreconditionsAndMetadataDirective(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw     string
		replace bool
		wantErr bool
	}{
		{"", false, false},
		{"REPLACE", true, false},
		{"INVALID", false, true},
	} {
		rep, err := s3.ParseMetadataDirective(tc.raw)
		if tc.wantErr {
			assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
			continue
		}
		if err != nil || rep != tc.replace {
			t.Fatalf("ParseMetadataDirective(%q) = (%v, %v), want (%v, nil)", tc.raw, rep, err, tc.replace)
		}
	}

	h := http.Header{
		"If-Match":            {`"etag1"`, `"etag2"`},
		"If-None-Match":       {`"etag3"`},
		"If-Modified-Since":   {"Sun, 06 Dec 2026 10:00:00 GMT"},
		"If-Unmodified-Since": {"2026-12-06T12:00:00Z"},
	}
	cond, err := s3.ParsePreconditions(h)
	if err != nil || cond.IfMatch != `"etag1", "etag2"` || cond.IfNoneMatch != `"etag3"` || cond.IfModifiedSince == nil || cond.IfUnmodifiedSince == nil {
		t.Fatalf("ParsePreconditions = (%+v, %v)", cond, err)
	}
	_, err = s3.ParsePreconditions(http.Header{"If-Modified-Since": {"not-a-date"}})
	assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)

	cc, err := s3.ParseCopySourcePreconditions(http.Header{
		"x-amz-copy-source-if-match":          {`"abc"`},
		"x-amz-copy-source-if-modified-since": {"Sun, 06 Dec 2026 10:00:00 GMT"},
	})
	if err != nil || cc.IfMatch != `"abc"` || cc.IfModifiedSince == nil {
		t.Fatalf("ParseCopySourcePreconditions = (%+v, %v)", cc, err)
	}
	rc, err := s3.ParseRenameSourcePreconditions(http.Header{"x-amz-rename-source-if-none-match": {"*"}})
	if err != nil || rc.IfNoneMatch != "*" {
		t.Fatalf("ParseRenameSourcePreconditions = (%+v, %v)", rc, err)
	}
}

func TestMetadataAndChecksumHeaderBounds(t *testing.T) {
	t.Parallel()
	meta, err := s3.ExtractUserMetadata(http.Header{
		"X-Amz-Meta-Author": {"alice", "bob"},
		"x-amz-meta-Empty":  {""},
		"Content-Type":      {"text/plain"},
	})
	if err != nil || meta["author"] != "alice,bob" || meta["empty"] != "" || len(meta) != 2 {
		t.Fatalf("ExtractUserMetadata = (%+v, %v)", meta, err)
	}
	if _, err := s3.ExtractUserMetadata(http.Header{"X-Amz-Meta-Big": {strings.Repeat("x", 2040)}}); !errors.Is(err, storage.ErrMetadataTooLarge) {
		t.Fatalf("oversized metadata err = %v, want ErrMetadataTooLarge", err)
	}
	if _, err := s3.ExtractUserMetadata(http.Header{"X-Amz-Meta-": {"val"}}); !errors.Is(err, s3.ErrInvalidArgument) {
		t.Fatalf("empty meta key err = %v, want ErrInvalidArgument", err)
	}

	sum := md5.Sum([]byte("123456789")) // #nosec G401 -- test fixture
	md5B64 := base64.StdEncoding.EncodeToString(sum[:])

	chkHdr := http.Header{
		"Content-Md5":                  {md5B64},
		"X-Amz-Sdk-Checksum-Algorithm": {"CRC32C"},
		"X-Amz-Checksum-Crc32c":        {"4waSgw=="},
	}
	if spec, err := s3.ParseChecksumHeaders(chkHdr); err != nil || spec.ContentMD5 != md5B64 || spec.Algorithm != storage.ChecksumCRC32C || spec.Expected != "4waSgw==" {
		t.Fatalf("ParseChecksumHeaders upfront = (%+v, %v)", spec, err)
	}
	if tSpec, err := s3.ParseChecksumHeaders(http.Header{"X-Amz-Sdk-Checksum-Algorithm": {"SHA256"}, "X-Amz-Trailer": {"x-amz-checksum-sha256"}}); err != nil || tSpec.Algorithm != storage.ChecksumSHA256 || tSpec.Expected != "" {
		t.Fatalf("ParseChecksumHeaders trailer = (%+v, %v)", tSpec, err)
	}

	for _, tc := range []struct {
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
	} {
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
		{"download Principal star string", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`, storage.AccessDownload},
		{"download Principal AWS object single statement", `{"Version":"2008-10-17","Id":"policy-1","Statement":{"Sid":"ReadAll","Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:getobject"],"Resource":["arn:aws:s3:::public-media/*"]}}`, storage.AccessDownload},
		{"public two statements with GetBucketLocation", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"},{"Effect":"Allow","Principal":"*","Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":"arn:aws:s3:::public-media"}]}`, storage.AccessPublic},
		{"public combined single statement", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::public-media","arn:aws:s3:::public-media/*"]}]}`, storage.AccessPublic},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := s3.ParseBucketPolicy("public-media", strings.NewReader(tc.policy)); err != nil || got != tc.want {
				t.Fatalf("ParseBucketPolicy = (%q, %v), want %q", got, err, tc.want)
			}
		})
	}

	if _, err := s3.RenderBucketPolicy("public-media", storage.AccessPrivate); !errors.Is(err, s3.ErrNoSuchBucketPolicy) {
		t.Fatalf("RenderBucketPolicy(private) err = %v, want ErrNoSuchBucketPolicy", err)
	}
	for _, access := range []storage.AnonymousAccess{storage.AccessDownload, storage.AccessPublic} {
		raw, err := s3.RenderBucketPolicy("public-media", access)
		if err != nil {
			t.Fatalf("RenderBucketPolicy(%s): %v", access, err)
		}
		if rt, err := s3.ParseBucketPolicy("public-media", bytes.NewReader(raw)); err != nil || rt != access {
			t.Fatalf("round-trip(%s) = (%q, %v)", access, rt, err)
		}
	}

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
		{"get object on bucket ARN", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media"}]}`},
		{"list bucket only", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:ListBucket","Resource":"arn:aws:s3:::public-media"}]}`},
		{"get bucket location only", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetBucketLocation","Resource":"arn:aws:s3:::public-media"}]}`},
		{"get object + get bucket location without list", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"},{"Effect":"Allow","Principal":"*","Action":"s3:GetBucketLocation","Resource":"arn:aws:s3:::public-media"}]}`},
		{"duplicate Effect key smuggling", `{"Statement":[{"Effect":"Deny","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"trailing json garbage", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]} trailing`},
		{"unknown top field", `{"Extra":true,"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`},
		{"empty statement array", `{"Statement":[]}`},
	}
	for _, tc := range invalidPolicies {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseBucketPolicy("public-media", strings.NewReader(tc.policy))
			assertS3MappedError(t, err, http.StatusBadRequest, "MalformedPolicy", s3.ErrMalformedPolicy)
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
		{ID: "wildcard-get", AllowedOrigins: []string{"*"}, AllowedMethods: []string{"GET", "HEAD"}},
	}

	preflightCases := []struct {
		name       string
		origin     string
		method     string
		reqHeaders []string
		rules      []s3.CORSRule
		wantStatus int
		wantACAO   string
		wantACAM   string
		wantACAH   string
		wantMaxAge string
	}{
		{"wildcard subdomain match", "https://app.example.com", "PUT", []string{"authorization, X-Amz-Content-Sha256"}, rules, http.StatusOK, "https://app.example.com", "GET, PUT", "authorization, X-Amz-Content-Sha256", "1800"},
		{"wildcard origin match", "https://other.org", "GET", nil, rules, http.StatusOK, "*", "GET, HEAD", "", ""},
		{"missing origin", "", "GET", nil, rules, http.StatusBadRequest, "", "", "", ""},
		{"missing method", "https://app.example.com", "", nil, rules, http.StatusBadRequest, "", "", "", ""},
		{"control char origin", "https://app.example.com\r\nX: 1", "GET", nil, rules, http.StatusBadRequest, "", "", "", ""},
		{"no rules", "https://app.example.com", "GET", nil, nil, http.StatusForbidden, "", "", "", ""},
		{"disallowed method", "https://other.org", "DELETE", nil, rules, http.StatusForbidden, "", "", "", ""},
		{"disallowed header", "https://app.example.com", "PUT", []string{"X-Custom-Disallowed"}, rules, http.StatusForbidden, "", "", "", ""},
	}
	for _, tc := range preflightCases {
		t.Run(tc.name, func(t *testing.T) {
			res := s3.EvaluateCORSPreflight(tc.origin, tc.method, tc.reqHeaders, tc.rules)
			if res.StatusCode != tc.wantStatus || res.Allowed != (tc.wantStatus == http.StatusOK) || res.Headers.Get("Vary") != s3.CORSVaryHeaderValue {
				t.Fatalf("EvaluateCORSPreflight = %+v, want status %d", res, tc.wantStatus)
			}
			if res.Allowed && (res.Headers.Get("Access-Control-Allow-Origin") != tc.wantACAO ||
				res.Headers.Get("Access-Control-Allow-Methods") != tc.wantACAM ||
				res.Headers.Get("Access-Control-Allow-Headers") != tc.wantACAH ||
				res.Headers.Get("Access-Control-Max-Age") != tc.wantMaxAge ||
				res.Headers.Get("Access-Control-Allow-Credentials") != "") {
				t.Fatalf("unexpected allowed headers: %+v", res.Headers)
			}
		})
	}

	// Normal request ApplyCORSHeaders preserves existing Vary and strips ACAC on "*".
	getRec := httptest.NewRecorder()
	getRec.Header().Set("Vary", "Accept-Encoding")
	getRec.Header().Set("Access-Control-Allow-Credentials", "true")
	getReq := httptest.NewRequest(http.MethodGet, "http://s3.test/b/k", nil)
	getReq.Header.Set("Origin", "https://random.org")
	if !s3.ApplyCORSHeaders(getRec, getReq, rules) ||
		getRec.Header().Get("Access-Control-Allow-Origin") != "*" ||
		getRec.Header().Get("Access-Control-Allow-Credentials") != "" ||
		getRec.Header().Get("Vary") != "Accept-Encoding, "+s3.CORSVaryHeaderValue {
		t.Fatalf("ApplyCORSHeaders unexpected headers: %+v", getRec.Header())
	}

	// ParseCORSRulesJSON edge cases.
	if got, err := s3.ParseCORSRulesJSON(""); err != nil || got != nil {
		t.Fatalf("empty ParseCORSRulesJSON = (%v, %v)", got, err)
	}
	if got, err := s3.ParseCORSRulesJSON("[]"); err != nil || len(got) != 0 {
		t.Fatalf("[] ParseCORSRulesJSON = (%v, %v)", got, err)
	}
	for _, bad := range []string{
		`null`, `[null]`, `{"AllowedOrigins":["*"]}`,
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
	got, err := s3.ParseOwnershipControlsXML(strings.NewReader(`<?xml version="1.0" encoding="UTF-8"?><OwnershipControls xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`))
	if err != nil || got != s3.ObjectOwnershipBucketOwnerEnforced {
		t.Fatalf("ParseOwnershipControlsXML = (%q, %v)", got, err)
	}

	for _, mode := range []string{"BucketOwnerPreferred", "ObjectWriter"} {
		_, err := s3.ParseOwnershipControlsXML(strings.NewReader(fmt.Sprintf(`<OwnershipControls><Rule><ObjectOwnership>%s</ObjectOwnership></Rule></OwnershipControls>`, mode)))
		assertS3MappedError(t, err, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented)
	}

	for _, bad := range []string{
		`<OwnershipControls/>`,
		`<OwnershipControls><Rule/></OwnershipControls>`,
		`<OwnershipControls><Rule><ObjectOwnership>InvalidMode</ObjectOwnership></Rule></OwnershipControls>`,
		`<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
		`<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
		`<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership><Extra/></Rule></OwnershipControls>`,
		`<OwnershipControls>stray<Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
		`<OwnershipControls><Rule>stray<ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
	} {
		_, err := s3.ParseOwnershipControlsXML(strings.NewReader(bad))
		assertS3MappedError(t, err, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML)
	}
}
