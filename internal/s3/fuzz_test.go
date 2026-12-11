package s3_test

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
)

func FuzzS3XMLDecoders(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"abc"</ETag></Part></CompleteMultipartUpload>`),
		[]byte(`<Delete><Quiet>true</Quiet><Object><Key>dir/a&amp;b.txt</Key></Object></Delete>`),
		[]byte(`<CORSConfiguration><CORSRule><AllowedOrigin>https://*.example.com</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedHeader>*</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>300</MaxAgeSeconds></CORSRule></CORSConfiguration>`),
		[]byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Delete><Object><Key>&xxe;</Key></Object></Delete>`),
		[]byte(strings.Repeat("<a>", 35) + strings.Repeat("</a>", 35)),
		[]byte(``),
		[]byte("\xff\xfe<Delete/>"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		verifyXMLDecoderInvariants(t, raw)
	})
}

func verifyXMLDecoderInvariants(t *testing.T, raw []byte) {
	t.Helper()
	malformedOnly := map[int][]string{http.StatusBadRequest: {"MalformedXML"}}

	if parts, err := s3.DecodeCompleteMultipartUpload(bytes.NewReader(raw)); err == nil {
		verifyCompleteMultipartParts(t, parts)
	} else {
		assertFuzzErrorClean(t, err, malformedOnly)
	}

	if delReq, err := s3.DecodeDeleteObjects(bytes.NewReader(raw)); err == nil {
		verifyDeleteObjectsRequest(t, delReq)
	} else {
		assertFuzzErrorClean(t, err, malformedOnly)
	}

	if rules, err := s3.DecodeCORSConfiguration(bytes.NewReader(raw)); err == nil {
		verifyDecodedCORSRules(t, rules)
	} else {
		assertFuzzErrorClean(t, err, malformedOnly)
	}
}

func verifyCompleteMultipartParts(t *testing.T, parts []storage.CompletePart) {
	t.Helper()
	if len(parts) < 1 || len(parts) > s3.MaxCompleteMultipartParts {
		t.Fatalf("CompleteMultipartUpload parts out of bounds: %d", len(parts))
	}
	for _, p := range parts {
		if p.PartNumber < 1 || p.PartNumber > s3.MaxCompleteMultipartParts || strings.TrimSpace(p.ETag) == "" {
			t.Fatalf("invalid decoded part: %+v", p)
		}
	}
}

func verifyDeleteObjectsRequest(t *testing.T, delReq s3.DeleteObjectsRequest) {
	t.Helper()
	if len(delReq.Objects) < 1 || len(delReq.Objects) > s3.MaxDeleteObjects {
		t.Fatalf("DeleteObjects count out of bounds: %d", len(delReq.Objects))
	}
	for _, obj := range delReq.Objects {
		if obj.Key == "" || !utf8.ValidString(obj.Key) {
			t.Fatalf("invalid decoded delete object: %+v", obj)
		}
	}
}

func verifyDecodedCORSRules(t *testing.T, rules []s3.CORSRule) {
	t.Helper()
	if len(rules) < 1 || len(rules) > s3.MaxCORSRules {
		t.Fatalf("CORS rules out of bounds: %d", len(rules))
	}
	jsonStr, err := s3.MarshalCORSRulesJSON(rules)
	if err != nil {
		t.Fatalf("MarshalCORSRulesJSON failed for decoded CORS rules: %v", err)
	}
	if err := actions.ValidateCORSRulesJSON(jsonStr); err != nil {
		t.Fatalf("actions.ValidateCORSRulesJSON failed: %v (json=%s)", err, jsonStr)
	}
	if _, err := s3.ParseCORSRulesJSON(jsonStr); err != nil {
		t.Fatalf("ParseCORSRulesJSON round-trip failed: %v", err)
	}
}

func FuzzS3Headers(f *testing.F) {
	f.Add("/src-bucket/dir/file%201.txt?versionId=null", "staging.parquet", "data", "bytes=0-10", "X-Amz-Meta-Foo", "bar", "x-amz-checksum-crc32c")
	f.Add("src-bucket/a+b.bin", "/data/dir/file%2B1.bin", "data", "bytes=5-5", "If-Match", `"etag1"`, "")
	f.Add("../etc/passwd", "/other/file.txt", "data", "bytes=10-5", "Content-MD5", "JfnnlDI7RTiF9RgfG2JNCw==", "x-amz-checksum-md5")
	f.Add("src-bucket/key?versionId=v2", "key?versionId=null", "data", "bytes=0-", "If-Modified-Since", "Sun, 06 Dec 2026 10:00:00 GMT", "x-amz-checksum-sha256")
	f.Add("src-bucket/%FF%00", "%ZZ", "snowy", "items=0-5", "X-Amz-Checksum-Crc32", "y/Q5Jg==", "x-amz-checksum-crc32")

	f.Fuzz(func(t *testing.T, rawCopy, rawRename, destBucket, rawRange, hdrKey, hdrVal, rawTrailer string) {
		verifyS3HeaderInvariants(t, rawCopy, rawRename, destBucket, rawRange, hdrKey, hdrVal, rawTrailer)
	})
}

func verifyS3HeaderInvariants(t *testing.T, rawCopy, rawRename, destBucket, rawRange, hdrKey, hdrVal, rawTrailer string) {
	t.Helper()
	verifyCopyAndRenameSourceInvariants(t, rawCopy, rawRename, destBucket, rawRange)

	_, _ = s3.ParseMetadataDirective(hdrVal)
	_, _ = s3.ParseHTTPTime(hdrVal)

	h := http.Header{}
	if hdrKey != "" {
		h[hdrKey] = []string{hdrVal}
	}
	if rawTrailer != "" {
		h["X-Amz-Trailer"] = []string{rawTrailer}
	}

	_, _ = s3.ParsePreconditions(h)
	_, _ = s3.ParseCopySourcePreconditions(h)
	_, _ = s3.ParseRenameSourcePreconditions(h)
	verifyUserMetadataAndChecksumInvariants(t, h)
}

func verifyCopyAndRenameSourceInvariants(t *testing.T, rawCopy, rawRename, destBucket, rawRange string) {
	t.Helper()
	if cs, err := s3.ParseCopySource(rawCopy); err == nil {
		if !naming.ValidBucketName(cs.Bucket) || !validFuzzKey(cs.Key) {
			t.Fatalf("ParseCopySource accepted invalid bucket/key: %+v", cs)
		}
		if cs.VersionID != "" && !validFuzzKey(cs.VersionID) {
			t.Fatalf("ParseCopySource accepted invalid versionId %q", cs.VersionID)
		}
	}
	if rk, err := s3.ParseRenameSource(rawRename, destBucket); err == nil {
		if !naming.ValidBucketName(destBucket) || !validFuzzKey(rk) {
			t.Fatalf("ParseRenameSource accepted invalid destBucket/key (%q, %q)", destBucket, rk)
		}
	}
	if br, err := s3.ParseCopySourceRange(rawRange); err == nil {
		if br.Start < 0 || br.End < br.Start || br.Suffix != 0 {
			t.Fatalf("ParseCopySourceRange accepted non-closed range: %+v", br)
		}
	}
}

func validFuzzKey(s string) bool {
	return s != "" && len(s) <= s3.MaxObjectKeyBytes && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func verifyUserMetadataAndChecksumInvariants(t *testing.T, h http.Header) {
	t.Helper()
	if meta, err := s3.ExtractUserMetadata(h); err == nil {
		total := 0
		for k, v := range meta {
			if k == "" || k != strings.ToLower(k) {
				t.Fatalf("ExtractUserMetadata returned unnormalized key %q", k)
			}
			total += len("x-amz-meta-") + len(k) + len(v)
		}
		if total > storage.MaxUserMetadataBytes {
			t.Fatalf("ExtractUserMetadata exceeded max bytes: %d", total)
		}
	}
	if spec, err := s3.ParseChecksumHeaders(h); err == nil {
		if _, vErr := storage.NewChecksumValidator(spec); vErr != nil {
			t.Fatalf("ParseChecksumHeaders returned invalid ChecksumSpec %+v: %v", spec, vErr)
		}
	}
}

func FuzzHTTPRange(f *testing.F) {
	f.Add("bytes=0-0", int64(1))
	f.Add("bytes=0-99", int64(50))
	f.Add("bytes=10-", int64(100))
	f.Add("bytes=-10", int64(100))
	f.Add("bytes=-999", int64(5))
	f.Add("bytes=0-10", int64(0))
	f.Add("0-10", int64(100))
	f.Add("bytes=10-5", int64(100))
	f.Add("bytes=0-1,2-3", int64(100))
	f.Add("bytes=9223372036854775807-9223372036854775807", int64(100))

	f.Fuzz(func(t *testing.T, header string, objectSize int64) {
		verifyHTTPRangeInvariants(t, header, objectSize)
	})
}

func verifyHTTPRangeInvariants(t *testing.T, header string, objectSize int64) {
	t.Helper()
	trimmed := strings.TrimSpace(header)
	hasBytesPrefix := len(trimmed) >= 6 && strings.EqualFold(trimmed[:6], "bytes=")

	if br, parseErr := s3.ParseHTTPRange(header); parseErr == nil {
		validSuffix := br.Suffix > 0 && br.End == -1
		validOffset := br.Suffix == 0 && br.Start >= 0 && (br.End == -1 || br.End >= br.Start)
		if !hasBytesPrefix || (!validSuffix && !validOffset) {
			t.Fatalf("ParseHTTPRange(%q) returned invalid ByteRange %+v", header, br)
		}
	} else if !errors.Is(parseErr, storage.ErrInvalidRange) {
		t.Fatalf("ParseHTTPRange(%q) unexpected error: %v", header, parseErr)
	}

	rr, resErr := s3.ResolveHTTPRange(header, objectSize)
	if resErr != nil {
		if !errors.Is(resErr, storage.ErrInvalidRange) {
			t.Fatalf("ResolveHTTPRange(%q, %d) unexpected error: %v", header, objectSize, resErr)
		}
		return
	}
	if !hasBytesPrefix || objectSize <= 0 || rr.Start < 0 || rr.End < rr.Start || rr.End >= objectSize ||
		rr.Length != rr.End-rr.Start+1 || rr.Total != objectSize || !strings.HasPrefix(rr.ContentRangeHeader(), "bytes ") {
		t.Fatalf("ResolveHTTPRange(%q, %d) invalid resolved range %+v", header, objectSize, rr)
	}
}

func FuzzBucketPolicy(f *testing.F) {
	f.Add("public-media", []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`))
	f.Add("public-media", []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::public-media","arn:aws:s3:::public-media/*"]}]}`))
	f.Add("public-media", []byte(`{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*"}]}`))
	f.Add("public-media", []byte(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::public-media/*"}]}`))
	f.Add("public-media", []byte(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/prefix/*"}]}`))
	f.Add("public-media", []byte(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-media/*","Condition":{}}]}`))
	f.Add("snowy", []byte(`{"Statement":[]}`))

	f.Fuzz(func(t *testing.T, bucket string, policyJSON []byte) {
		access, err := s3.ParseBucketPolicy(bucket, bytes.NewReader(policyJSON))
		if err != nil {
			assertFuzzErrorClean(t, err, map[int][]string{http.StatusBadRequest: nil})
			return
		}
		if !naming.ValidBucketName(bucket) || (access != storage.AccessDownload && access != storage.AccessPublic) {
			t.Fatalf("ParseBucketPolicy accepted invalid (%q, %q)", bucket, access)
		}
		rendered, err := s3.RenderBucketPolicy(bucket, access)
		if err != nil {
			t.Fatalf("RenderBucketPolicy(%q, %q): %v", bucket, access, err)
		}
		if roundTripped, err := s3.ParseBucketPolicy(bucket, bytes.NewReader(rendered)); err != nil || roundTripped != access {
			t.Fatalf("policy round-trip(%q, %q) = (%q, %v)", bucket, access, roundTripped, err)
		}
	})
}

func FuzzCORSEval(f *testing.F) {
	f.Add(`[{"AllowedOrigins":["https://*.example.com"],"AllowedMethods":["GET","PUT"],"AllowedHeaders":["Authorization","x-amz-*"],"ExposeHeaders":["ETag"],"MaxAgeSeconds":3600}]`, "https://app.example.com", "PUT", "Authorization, x-amz-date")
	f.Add(`[{"AllowedOrigins":["*"],"AllowedMethods":["GET","HEAD"]}]`, "https://any.origin", "GET", "")
	f.Add(`[]`, "https://any.origin", "GET", "")
	f.Add(`null`, "https://any.origin", "DELETE", "X-Bad")
	f.Add(`[{"AllowedOrigins":["*"],"AllowedMethods":["GET"]}]`, "https://evil.com\r\nInject: 1", "GET", "X-Test")

	f.Fuzz(func(t *testing.T, rulesJSON, origin, method, reqHeaders string) {
		verifyCORSInvariants(t, rulesJSON, origin, method, reqHeaders)
	})
}

func verifyCORSInvariants(t *testing.T, rulesJSON, origin, method, reqHeaders string) {
	t.Helper()
	rules, err := s3.ParseCORSRulesJSON(rulesJSON)
	if err == nil && len(rules) > 0 {
		verifyParsedCORSRules(t, rules)
	}

	var reqHeaderSlice []string
	if reqHeaders != "" {
		reqHeaderSlice = []string{reqHeaders}
	}

	res := s3.EvaluateCORSPreflight(origin, method, reqHeaderSlice, rules)
	assertSafeCORSHeaders(t, res.Headers, true)
	assertPreflightResult(t, res)

	if normalHdrs := s3.EvaluateCORSHeaders(origin, method, rules); normalHdrs != nil {
		assertSafeCORSHeaders(t, normalHdrs, true)
		if normalHdrs.Get("Access-Control-Allow-Origin") == "" {
			t.Fatalf("EvaluateCORSHeaders returned empty ACAO")
		}
	}
}

func verifyParsedCORSRules(t *testing.T, rules []s3.CORSRule) {
	t.Helper()
	if err := s3.ValidateCORSRules(rules); err != nil {
		t.Fatalf("ParseCORSRulesJSON returned invalid rules: %v", err)
	}
	encoded, err := s3.MarshalCORSRulesJSON(rules)
	if err != nil {
		t.Fatalf("MarshalCORSRulesJSON failed: %v", err)
	}
	if err := actions.ValidateCORSRulesJSON(encoded); err != nil {
		t.Fatalf("actions.ValidateCORSRulesJSON rejected marshaled rules: %v", err)
	}
}

func assertPreflightResult(t *testing.T, res s3.CORSPreflightResult) {
	t.Helper()
	if res.Allowed {
		if res.StatusCode != http.StatusOK || res.Error != nil ||
			res.Headers.Get("Access-Control-Allow-Origin") == "" ||
			res.Headers.Get("Access-Control-Allow-Methods") == "" {
			t.Fatalf("invalid allowed preflight: %+v", res)
		}
		return
	}
	if (res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusForbidden) || res.Error == nil {
		t.Fatalf("rejected preflight had status=%d err=%v", res.StatusCode, res.Error)
	}
}

func assertSafeCORSHeaders(t *testing.T, h http.Header, requireVary bool) {
	t.Helper()
	if h.Get("Access-Control-Allow-Origin") == "*" && strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true") {
		t.Fatalf("CORS paired Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true")
	}
	for k, vals := range h {
		for _, v := range vals {
			if strings.ContainsAny(v, "\r\n\x00") {
				t.Fatalf("header %q contains control char injection: %q", k, v)
			}
		}
	}
	if !requireVary {
		return
	}
	vary := strings.ToLower(h.Get("Vary"))
	for _, want := range []string{"origin", "access-control-request-method", "access-control-request-headers"} {
		if !strings.Contains(vary, want) {
			t.Fatalf("Vary %q missing %q", vary, want)
		}
	}
}
