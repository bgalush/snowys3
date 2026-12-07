package s3_test

import (
	"bytes"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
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
		if parts, err := s3.DecodeCompleteMultipartUpload(bytes.NewReader(raw)); err == nil {
			if len(parts) < 1 || len(parts) > s3.MaxCompleteMultipartParts {
				t.Fatalf("CompleteMultipartUpload parts out of bounds: %d", len(parts))
			}
			for _, p := range parts {
				if p.PartNumber < 1 || p.PartNumber > s3.MaxCompleteMultipartParts || strings.TrimSpace(p.ETag) == "" {
					t.Fatalf("invalid decoded part: %+v", p)
				}
			}
		} else {
			assertXMLErrorMapsCleanly(t, err)
		}

		if delReq, err := s3.DecodeDeleteObjects(bytes.NewReader(raw)); err == nil {
			if len(delReq.Objects) < 1 || len(delReq.Objects) > s3.MaxDeleteObjects {
				t.Fatalf("DeleteObjects count out of bounds: %d", len(delReq.Objects))
			}
			for _, obj := range delReq.Objects {
				if obj.Key == "" || !utf8.ValidString(obj.Key) {
					t.Fatalf("invalid decoded delete object: %+v", obj)
				}
			}
		} else {
			assertXMLErrorMapsCleanly(t, err)
		}

		if rules, err := s3.DecodeCORSConfiguration(bytes.NewReader(raw)); err == nil {
			if len(rules) < 1 || len(rules) > s3.MaxCORSRules {
				t.Fatalf("CORS rules out of bounds: %d", len(rules))
			}
			jsonStr, mErr := s3.MarshalCORSRulesJSON(rules)
			if mErr != nil {
				t.Fatalf("MarshalCORSRulesJSON failed for decoded CORS rules: %v", mErr)
			}
			if vErr := actions.ValidateCORSRulesJSON(jsonStr); vErr != nil {
				t.Fatalf("actions.ValidateCORSRulesJSON failed: %v (json=%s)", vErr, jsonStr)
			}
			if _, pErr := s3.ParseCORSRulesJSON(jsonStr); pErr != nil {
				t.Fatalf("ParseCORSRulesJSON round-trip failed: %v", pErr)
			}
		} else {
			assertXMLErrorMapsCleanly(t, err)
		}
	})
}

func assertXMLErrorMapsCleanly(t *testing.T, err error) {
	t.Helper()
	mapped := s3.MapError(err)
	if mapped == nil || mapped.Status != http.StatusBadRequest || mapped.Code != "MalformedXML" {
		t.Fatalf("expected 400 MalformedXML, got %+v (err=%v)", mapped, err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://s3.test/bucket", nil)
	s3.WriteError(rec, req, mapped, "FUZZREQID")
	var parsed s3.ErrorResponse
	if uErr := xml.Unmarshal(rec.Body.Bytes(), &parsed); uErr != nil {
		t.Fatalf("WriteError produced unparseable XML: %v (body=%q)", uErr, rec.Body.String())
	}
}

func FuzzS3Headers(f *testing.F) {
	f.Add("/src-bucket/dir/file%201.txt?versionId=null", "staging.parquet", "data", "bytes=0-10", "X-Amz-Meta-Foo", "bar", "x-amz-checksum-crc32c")
	f.Add("src-bucket/a+b.bin", "/data/dir/file%2B1.bin", "data", "bytes=5-5", "If-Match", `"etag1"`, "")
	f.Add("../etc/passwd", "/other/file.txt", "data", "bytes=10-5", "Content-MD5", "JfnnlDI7RTiF9RgfG2JNCw==", "x-amz-checksum-md5")
	f.Add("src-bucket/key?versionId=v2", "key?versionId=null", "data", "bytes=0-", "If-Modified-Since", "Sun, 06 Dec 2026 10:00:00 GMT", "x-amz-checksum-sha256")
	f.Add("src-bucket/%FF%00", "%ZZ", "snowy", "items=0-5", "X-Amz-Checksum-Crc32", "y/Q5Jg==", "x-amz-checksum-crc32")

	f.Fuzz(func(t *testing.T, rawCopy, rawRename, destBucket, rawRange, hdrKey, hdrVal, rawTrailer string) {
		if cs, err := s3.ParseCopySource(rawCopy); err == nil {
			if !naming.ValidBucketName(cs.Bucket) {
				t.Fatalf("ParseCopySource accepted invalid bucket %q", cs.Bucket)
			}
			if cs.Key == "" || len(cs.Key) > s3.MaxObjectKeyBytes || !utf8.ValidString(cs.Key) || strings.ContainsRune(cs.Key, 0) {
				t.Fatalf("ParseCopySource accepted invalid key %q", cs.Key)
			}
			if cs.VersionID != "" && (!utf8.ValidString(cs.VersionID) || len(cs.VersionID) > s3.MaxObjectKeyBytes || strings.ContainsRune(cs.VersionID, 0)) {
				t.Fatalf("ParseCopySource accepted invalid versionId %q", cs.VersionID)
			}
		}

		if rk, err := s3.ParseRenameSource(rawRename, destBucket); err == nil {
			if !naming.ValidBucketName(destBucket) {
				t.Fatalf("ParseRenameSource accepted invalid destBucket %q", destBucket)
			}
			if rk == "" || len(rk) > s3.MaxObjectKeyBytes || !utf8.ValidString(rk) || strings.ContainsRune(rk, 0) {
				t.Fatalf("ParseRenameSource accepted invalid key %q", rk)
			}
		}

		if br, err := s3.ParseCopySourceRange(rawRange); err == nil {
			if br.Start < 0 || br.End < br.Start || br.Suffix != 0 {
				t.Fatalf("ParseCopySourceRange accepted non-closed range: %+v", br)
			}
		}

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
	})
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
		trimmed := strings.TrimSpace(header)
		hasBytesPrefix := len(trimmed) >= 6 && strings.EqualFold(trimmed[:6], "bytes=")

		br, parseErr := s3.ParseHTTPRange(header)
		if parseErr == nil {
			if !hasBytesPrefix {
				t.Fatalf("ParseHTTPRange(%q) accepted missing bytes= prefix", header)
			}
			validSuffix := br.Suffix > 0 && br.End == -1
			validOffset := br.Suffix == 0 && br.Start >= 0 && (br.End == -1 || br.End >= br.Start)
			if !validSuffix && !validOffset {
				t.Fatalf("ParseHTTPRange(%q) returned impossible ByteRange %+v", header, br)
			}
		} else if !errors.Is(parseErr, storage.ErrInvalidRange) {
			t.Fatalf("ParseHTTPRange(%q) unexpected error: %v", header, parseErr)
		}

		rr, resErr := s3.ResolveHTTPRange(header, objectSize)
		if resErr == nil {
			if !hasBytesPrefix {
				t.Fatalf("ResolveHTTPRange(%q, %d) accepted missing bytes= prefix", header, objectSize)
			}
			if objectSize <= 0 {
				t.Fatalf("ResolveHTTPRange(%q, %d) succeeded on non-positive objectSize", header, objectSize)
			}
			if rr.Start < 0 || rr.End < rr.Start || rr.End >= objectSize {
				t.Fatalf("ResolveHTTPRange(%q, %d) out-of-bounds %+v", header, objectSize, rr)
			}
			if rr.Length != rr.End-rr.Start+1 || rr.Total != objectSize {
				t.Fatalf("ResolveHTTPRange(%q, %d) inconsistent %+v", header, objectSize, rr)
			}
			if !strings.HasPrefix(rr.ContentRangeHeader(), "bytes ") {
				t.Fatalf("invalid Content-Range header: %q", rr.ContentRangeHeader())
			}
		} else if !errors.Is(resErr, storage.ErrInvalidRange) {
			t.Fatalf("ResolveHTTPRange(%q, %d) unexpected error: %v", header, objectSize, resErr)
		}
	})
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
			mapped := s3.MapError(err)
			if mapped == nil || mapped.Status != http.StatusBadRequest {
				t.Fatalf("ParseBucketPolicy error mapped to %+v, want 400", mapped)
			}
			return
		}

		if !naming.ValidBucketName(bucket) {
			t.Fatalf("ParseBucketPolicy accepted invalid bucket %q", bucket)
		}
		if access != storage.AccessDownload && access != storage.AccessPublic {
			t.Fatalf("ParseBucketPolicy returned unsupported access %q", access)
		}

		rendered, rErr := s3.RenderBucketPolicy(bucket, access)
		if rErr != nil {
			t.Fatalf("RenderBucketPolicy(%q, %q): %v", bucket, access, rErr)
		}
		roundTripped, rtErr := s3.ParseBucketPolicy(bucket, bytes.NewReader(rendered))
		if rtErr != nil || roundTripped != access {
			t.Fatalf("policy round-trip(%q, %q) = (%q, %v)", bucket, access, roundTripped, rtErr)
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
		rules, err := s3.ParseCORSRulesJSON(rulesJSON)
		if err == nil && len(rules) > 0 {
			if vErr := s3.ValidateCORSRules(rules); vErr != nil {
				t.Fatalf("ParseCORSRulesJSON returned invalid rules: %v", vErr)
			}
			encoded, mErr := s3.MarshalCORSRulesJSON(rules)
			if mErr != nil {
				t.Fatalf("MarshalCORSRulesJSON failed: %v", mErr)
			}
			if aErr := actions.ValidateCORSRulesJSON(encoded); aErr != nil {
				t.Fatalf("actions.ValidateCORSRulesJSON rejected marshaled rules: %v", aErr)
			}
		}

		var reqHeaderSlice []string
		if reqHeaders != "" {
			reqHeaderSlice = []string{reqHeaders}
		}

		res := s3.EvaluateCORSPreflight(origin, method, reqHeaderSlice, rules)
		assertSafeCORSHeaders(t, res.Headers, true)
		if res.Allowed {
			if res.StatusCode != http.StatusOK || res.Error != nil {
				t.Fatalf("allowed preflight had status=%d err=%v", res.StatusCode, res.Error)
			}
			if res.Headers.Get("Access-Control-Allow-Origin") == "" || res.Headers.Get("Access-Control-Allow-Methods") == "" {
				t.Fatalf("allowed preflight missing ACAO/ACAM: %+v", res.Headers)
			}
		} else {
			if (res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusForbidden) || res.Error == nil {
				t.Fatalf("rejected preflight had status=%d err=%v", res.StatusCode, res.Error)
			}
		}

		normalHdrs := s3.EvaluateCORSHeaders(origin, method, rules)
		if normalHdrs != nil {
			assertSafeCORSHeaders(t, normalHdrs, true)
			if normalHdrs.Get("Access-Control-Allow-Origin") == "" {
				t.Fatalf("EvaluateCORSHeaders returned empty ACAO")
			}
		}
	})
}

func assertSafeCORSHeaders(t *testing.T, h http.Header, requireVary bool) {
	t.Helper()
	acao := h.Get("Access-Control-Allow-Origin")
	acac := h.Get("Access-Control-Allow-Credentials")
	if acao == "*" && strings.EqualFold(acac, "true") {
		t.Fatalf("CORS paired Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true")
	}
	for k, vals := range h {
		for _, v := range vals {
			if strings.ContainsAny(v, "\r\n\x00") {
				t.Fatalf("header %q contains control char injection: %q", k, v)
			}
		}
	}
	if requireVary {
		vary := strings.ToLower(h.Get("Vary"))
		for _, want := range []string{"origin", "access-control-request-method", "access-control-request-headers"} {
			if !strings.Contains(vary, want) {
				t.Fatalf("Vary %q missing %q", vary, want)
			}
		}
	}
}
