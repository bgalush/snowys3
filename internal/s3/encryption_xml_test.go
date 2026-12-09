package s3_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	awstypes "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/sse"
)

func assertEncryptionError(t *testing.T, err error, wantStatus int, wantCode string, wantTarget error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d %s, got nil", wantStatus, wantCode)
	}
	if !errors.Is(err, wantTarget) {
		t.Fatalf("errors.Is(%v, %v) = false", err, wantTarget)
	}
	mapped := s3.MapError(err)
	if mapped == nil || mapped.Status != wantStatus || mapped.Code != wantCode {
		t.Fatalf("MapError(%v) = %+v, want %d %s", err, mapped, wantStatus, wantCode)
	}
}

func testCustomerKeyMaterial(t *testing.T) (raw []byte, keyB64, md5B64 string) {
	t.Helper()
	raw = make([]byte, sse.KeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	keyB64 = base64.StdEncoding.EncodeToString(raw)
	sum := md5.Sum(raw)
	md5B64 = base64.StdEncoding.EncodeToString(sum[:])
	return raw, keyB64, md5B64
}

func TestParseBucketEncryptionXMLHappy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "minimal without namespace",
			raw:  `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
		},
		{
			name: "canonical with xml header namespace and comment",
			raw: `<?xml version="1.0" encoding="UTF-8"?>
<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <!-- default SSE-S3 -->
  <Rule>
    <ApplyServerSideEncryptionByDefault>
      <SSEAlgorithm>AES256</SSEAlgorithm>
    </ApplyServerSideEncryptionByDefault>
  </Rule>
</ServerSideEncryptionConfiguration>`,
		},
		{
			name: "with BucketKeyEnabled false",
			raw:  `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>false</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alg, err := s3.ParseBucketEncryptionXML(strings.NewReader(tc.raw))
			if err != nil {
				t.Fatalf("ParseBucketEncryptionXML failed: %v", err)
			}
			if alg != s3.SSEAlgorithmAES256 {
				t.Fatalf("algorithm = %q, want %q", alg, s3.SSEAlgorithmAES256)
			}
		})
	}
}

func TestParseBucketEncryptionXMLErrors(t *testing.T) {
	t.Parallel()
	oversized := `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule><!--` +
		strings.Repeat("x", int(s3.MaxConfigXMLBytes)+32) +
		`--></ServerSideEncryptionConfiguration>`
	deep := strings.Repeat("<a>", s3.MaxXMLDepth+3) + strings.Repeat("</a>", s3.MaxXMLDepth+3)

	cases := []struct {
		name       string
		raw        string
		nilReader  bool
		wantStatus int
		wantCode   string
		wantTarget error
	}{
		{
			name:       "aws:kms returns 501 NotImplemented",
			raw:        `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>arn:aws:kms:us-east-1:123456789012:key/test</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>`,
			wantStatus: http.StatusNotImplemented,
			wantCode:   "NotImplemented",
			wantTarget: s3.ErrNotImplemented,
		},
		{
			name:       "aws:kms:dsse returns 501 NotImplemented",
			raw:        `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms:dsse</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
			wantStatus: http.StatusNotImplemented,
			wantCode:   "NotImplemented",
			wantTarget: s3.ErrNotImplemented,
		},
		{name: "nil reader", nilReader: true, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty body", raw: "", wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "oversized body", raw: oversized, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "invalid utf-8", raw: "\xff<ServerSideEncryptionConfiguration/>", wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "xxe doctype", raw: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>&xxe;</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "deep nesting", raw: deep, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "wrong root element", raw: `<EncryptionConfiguration/>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "wrong namespace", raw: `<ServerSideEncryptionConfiguration xmlns="http://other.example/"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty config no rules", raw: `<ServerSideEncryptionConfiguration/>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "multiple rules", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "unknown top-level element", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule><Extra/></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "stray top-level text", raw: `<ServerSideEncryptionConfiguration>junk<Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty Rule", raw: `<ServerSideEncryptionConfiguration><Rule/></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate ApplyServerSideEncryptionByDefault", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "invalid BucketKeyEnabled", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>yes</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "missing SSEAlgorithm", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault/></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "duplicate SSEAlgorithm", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "lowercase aes256", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aes256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "empty SSEAlgorithm", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm></SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "AES256 with KMSMasterKeyID", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><KMSMasterKeyID>key-123</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
		{name: "unknown child inside Apply", raw: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><Bogus>1</Bogus></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, wantStatus: http.StatusBadRequest, wantCode: "MalformedXML", wantTarget: s3.ErrMalformedXML},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.nilReader {
				_, err = s3.ParseBucketEncryptionXML(nil)
			} else {
				_, err = s3.ParseBucketEncryptionXML(strings.NewReader(tc.raw))
			}
			assertEncryptionError(t, err, tc.wantStatus, tc.wantCode, tc.wantTarget)
		})
	}
}

func TestMarshalBucketEncryptionXMLAndNotFoundError(t *testing.T) {
	t.Parallel()
	raw, err := s3.MarshalBucketEncryptionXML(s3.SSEAlgorithmAES256)
	if err != nil {
		t.Fatalf("MarshalBucketEncryptionXML: %v", err)
	}
	want := xml.Header + `<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`
	if string(raw) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", string(raw), want)
	}

	alg, err := s3.ParseBucketEncryptionXML(bytes.NewReader(raw))
	if err != nil || alg != s3.SSEAlgorithmAES256 {
		t.Fatalf("round-trip failed: alg=%q err=%v", alg, err)
	}

	for _, bad := range []string{"", "aes256", "aws:kms", "aws:kms:dsse"} {
		if _, err := s3.MarshalBucketEncryptionXML(bad); err == nil {
			t.Fatalf("MarshalBucketEncryptionXML(%q) succeeded, want error", bad)
		} else {
			assertEncryptionError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		}
	}

	notFound := s3.ServerSideEncryptionConfigurationNotFoundError()
	assertEncryptionError(t, notFound, http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError", s3.ErrServerSideEncryptionConfigurationNotFound)
}

func TestParseSSERequestHeaders(t *testing.T) {
	t.Parallel()
	rawKey, keyB64, md5B64 := testCustomerKeyMaterial(t)
	defer clear(rawKey)

	t.Run("nil and empty headers", func(t *testing.T) {
		for _, h := range []http.Header{nil, {}} {
			req, err := s3.ParseSSERequestHeaders(h)
			if err != nil || req.Algorithm != "" || req.Customer != nil {
				t.Fatalf("got (%+v, %v), want empty", req, err)
			}
		}
	})

	t.Run("SSE-S3 AES256 mixed case", func(t *testing.T) {
		h := http.Header{"x-amz-server-side-encryption": {"AES256"}}
		req, err := s3.ParseSSERequestHeaders(h)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if req.Algorithm != s3.SSEAlgorithmAES256 || req.Customer != nil {
			t.Fatalf("got %+v, want AES256 SSE-S3", req)
		}
	})

	t.Run("SSE-C valid triple and Clear zeroing", func(t *testing.T) {
		h := http.Header{
			"X-Amz-Server-Side-Encryption-Customer-Algorithm": {"AES256"},
			"x-amz-server-side-encryption-customer-key":       {keyB64},
			"X-AMZ-SERVER-SIDE-ENCRYPTION-CUSTOMER-KEY-MD5":   {md5B64},
		}
		req, err := s3.ParseSSERequestHeaders(h)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if req.Algorithm != "" || req.Customer == nil {
			t.Fatalf("got %+v, want Customer populated", req)
		}
		if req.Customer.Algorithm != s3.SSEAlgorithmAES256 || req.Customer.KeyMD5 != md5B64 || !bytes.Equal(req.Customer.Key, rawKey) {
			t.Fatalf("customer key mismatch: %+v", req.Customer)
		}
		keyRef := req.Customer.Key
		req.Clear()
		if req.Customer != nil {
			t.Fatal("expected Clear() to nil Customer")
		}
		for i, b := range keyRef {
			if b != 0 {
				t.Fatalf("key byte %d not zeroed after Clear()", i)
			}
		}
	})

	shortKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	wrongMD5 := base64.StdEncoding.EncodeToString(make([]byte, 16))

	errorCases := []struct {
		name       string
		h          http.Header
		wantStatus int
		wantCode   string
		wantTarget error
	}{
		{
			name:       "aws:kms returns 501",
			h:          http.Header{s3.HeaderSSEAlgorithm: {"aws:kms"}},
			wantStatus: http.StatusNotImplemented,
			wantCode:   "NotImplemented",
			wantTarget: s3.ErrNotImplemented,
		},
		{
			name: "aws:kms with key id returns 501",
			h: http.Header{
				s3.HeaderSSEAlgorithm: {"aws:kms"},
				s3.HeaderSSEKMSKeyID:  {"arn:aws:kms:us-east-1:123:key/abc"},
			},
			wantStatus: http.StatusNotImplemented,
			wantCode:   "NotImplemented",
			wantTarget: s3.ErrNotImplemented,
		},
		{
			name:       "aws:kms:dsse returns 501",
			h:          http.Header{s3.HeaderSSEAlgorithm: {"aws:kms:dsse"}},
			wantStatus: http.StatusNotImplemented,
			wantCode:   "NotImplemented",
			wantTarget: s3.ErrNotImplemented,
		},
		{
			name:       "unsupported SSE algorithm",
			h:          http.Header{s3.HeaderSSEAlgorithm: {"AES128"}},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "simultaneous SSE-S3 and SSE-C",
			h: http.Header{
				s3.HeaderSSEAlgorithm:         {"AES256"},
				s3.HeaderSSECustomerAlgorithm: {"AES256"},
				s3.HeaderSSECustomerKey:       {keyB64},
				s3.HeaderSSECustomerKeyMD5:    {md5B64},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "AES256 with KMS key id header",
			h: http.Header{
				s3.HeaderSSEAlgorithm: {"AES256"},
				s3.HeaderSSEKMSKeyID:  {"key-1"},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "KMS key id without algorithm",
			h:          http.Header{s3.HeaderSSEKMSKeyID: {"key-1"}},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "partial SSE-C alg only",
			h:          http.Header{s3.HeaderSSECustomerAlgorithm: {"AES256"}},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "partial SSE-C missing MD5",
			h: http.Header{
				s3.HeaderSSECustomerAlgorithm: {"AES256"},
				s3.HeaderSSECustomerKey:       {keyB64},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "partial SSE-C missing key",
			h: http.Header{
				s3.HeaderSSECustomerAlgorithm: {"AES256"},
				s3.HeaderSSECustomerKeyMD5:    {md5B64},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "partial SSE-C missing alg",
			h: http.Header{
				s3.HeaderSSECustomerKey:    {keyB64},
				s3.HeaderSSECustomerKeyMD5: {md5B64},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "SSE-C invalid algorithm",
			h: http.Header{
				s3.HeaderSSECustomerAlgorithm: {"aws:kms"},
				s3.HeaderSSECustomerKey:       {keyB64},
				s3.HeaderSSECustomerKeyMD5:    {md5B64},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "SSE-C invalid key length",
			h: http.Header{
				s3.HeaderSSECustomerAlgorithm: {"AES256"},
				s3.HeaderSSECustomerKey:       {shortKey},
				s3.HeaderSSECustomerKeyMD5:    {md5B64},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "SSE-C MD5 mismatch",
			h: http.Header{
				s3.HeaderSSECustomerAlgorithm: {"AES256"},
				s3.HeaderSSECustomerKey:       {keyB64},
				s3.HeaderSSECustomerKeyMD5:    {wrongMD5},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "duplicate SSE-S3 header",
			h: http.Header{
				"X-Amz-Server-Side-Encryption": {"AES256"},
				"x-amz-server-side-encryption": {"AES256"},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "control char in SSE header",
			h:          http.Header{s3.HeaderSSEAlgorithm: {"AES256\r\n"}},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name: "BucketKeyEnabled with AES256 rejected",
			h: http.Header{
				s3.HeaderSSEAlgorithm:        {"AES256"},
				s3.HeaderSSEBucketKeyEnabled: {"true"},
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "BucketKeyEnabled without KMS rejected",
			h:          http.Header{s3.HeaderSSEBucketKeyEnabled: {"false"}},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
		{
			name:       "invalid BucketKeyEnabled boolean rejected",
			h:          http.Header{s3.HeaderSSEBucketKeyEnabled: {"yes"}},
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantTarget: s3.ErrInvalidArgument,
		},
	}

	for _, tc := range errorCases {
		t.Run("error "+tc.name, func(t *testing.T) {
			req, err := s3.ParseSSERequestHeaders(tc.h)
			defer req.Clear()
			assertEncryptionError(t, err, tc.wantStatus, tc.wantCode, tc.wantTarget)
			if strings.Contains(err.Error(), keyB64) {
				t.Fatalf("error leaked customer key: %v", err)
			}
		})
	}
}

func TestParseCopySourceSSECHeaders(t *testing.T) {
	t.Parallel()
	rawKey, keyB64, md5B64 := testCustomerKeyMaterial(t)
	defer clear(rawKey)

	if got, err := s3.ParseCopySourceSSECHeaders(nil); err != nil || got != nil {
		t.Fatalf("nil header = (%+v, %v), want nil, nil", got, err)
	}
	if got, err := s3.ParseCopySourceSSECHeaders(http.Header{}); err != nil || got != nil {
		t.Fatalf("empty header = (%+v, %v), want nil, nil", got, err)
	}

	h := http.Header{
		"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Algorithm": {"AES256"},
		"x-amz-copy-source-server-side-encryption-customer-key":       {keyB64},
		"X-AMZ-COPY-SOURCE-SERVER-SIDE-ENCRYPTION-CUSTOMER-KEY-MD5":   {md5B64},
	}
	got, err := s3.ParseCopySourceSSECHeaders(h)
	if err != nil {
		t.Fatalf("ParseCopySourceSSECHeaders valid: %v", err)
	}
	defer got.Clear()
	if got == nil || got.Algorithm != s3.SSEAlgorithmAES256 || got.KeyMD5 != md5B64 || !bytes.Equal(got.Key, rawKey) {
		t.Fatalf("unexpected copy-source key: %+v", got)
	}

	badHeaders := []http.Header{
		{s3.HeaderCopySourceSSECustomerAlgorithm: {"AES256"}},
		{s3.HeaderCopySourceSSECustomerAlgorithm: {"AES256"}, s3.HeaderCopySourceSSECustomerKey: {keyB64}},
		{s3.HeaderCopySourceSSECustomerAlgorithm: {"AES256"}, s3.HeaderCopySourceSSECustomerKey: {keyB64}, s3.HeaderCopySourceSSECustomerKeyMD5: {base64.StdEncoding.EncodeToString(make([]byte, 16))}},
		{s3.HeaderCopySourceSSECustomerAlgorithm: {"AES128"}, s3.HeaderCopySourceSSECustomerKey: {keyB64}, s3.HeaderCopySourceSSECustomerKeyMD5: {md5B64}},
	}
	for i, bh := range badHeaders {
		res, parseErr := s3.ParseCopySourceSSECHeaders(bh)
		res.Clear()
		assertEncryptionError(t, parseErr, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		if strings.Contains(parseErr.Error(), keyB64) {
			t.Fatalf("case %d leaked customer key: %v", i, parseErr)
		}
	}
}

// TestEncryptionAWSSDKv2WireInterop verifies wire compatibility between our
// encryption XML/header codecs and aws-sdk-go-v2's S3 REST-XML serializer/deserializer.
func TestEncryptionAWSSDKv2WireInterop(t *testing.T) {
	t.Parallel()
	var (
		storedAlg       string
		lastPutSSES3    string
		lastPutSSECMD5  string
		lastCopySrcMD5  string
		lastCopyDestMD5 string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case q.Has("encryption") && r.Method == http.MethodPut:
			alg, err := s3.ParseBucketEncryptionXML(r.Body)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "ENCSDK")
				return
			}
			storedAlg = alg
			w.WriteHeader(http.StatusOK)

		case q.Has("encryption") && r.Method == http.MethodGet:
			if storedAlg == "" {
				s3.WriteMappedError(w, r, s3.ServerSideEncryptionConfigurationNotFoundError(), r.URL.Path, "ENCSDK")
				return
			}
			body, err := s3.MarshalBucketEncryptionXML(storedAlg)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "ENCSDK")
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)

		case r.Method == http.MethodPut && r.Header.Get("x-amz-copy-source") != "":
			destSSE, err := s3.ParseSSERequestHeaders(r.Header)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "ENCSDK")
				return
			}
			defer destSSE.Clear()
			srcSSEC, err := s3.ParseCopySourceSSECHeaders(r.Header)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "ENCSDK")
				return
			}
			defer srcSSEC.Clear()
			if srcSSEC != nil {
				lastCopySrcMD5 = srcSSEC.KeyMD5
			}
			if destSSE.Customer != nil {
				lastCopyDestMD5 = destSSE.Customer.KeyMD5
				w.Header().Set(s3.HeaderSSECustomerAlgorithm, destSSE.Customer.Algorithm)
				w.Header().Set(s3.HeaderSSECustomerKeyMD5, destSSE.Customer.KeyMD5)
			}
			_ = s3.WriteXML(w, r, http.StatusOK, s3.CopyObjectResult{
				XMLNS:        s3.S3XMLNamespace,
				ETag:         `"d41d8cd98f00b204e9800998ecf8427e"`,
				LastModified: "2026-12-07T00:00:00.000Z",
			})

		case r.Method == http.MethodPut && r.URL.Path == "/enc-bucket/obj.bin":
			sseReq, err := s3.ParseSSERequestHeaders(r.Header)
			if err != nil {
				s3.WriteMappedError(w, r, err, r.URL.Path, "ENCSDK")
				return
			}
			defer sseReq.Clear()
			lastPutSSES3 = sseReq.Algorithm
			if sseReq.Customer != nil {
				lastPutSSECMD5 = sseReq.Customer.KeyMD5
				w.Header().Set(s3.HeaderSSECustomerAlgorithm, sseReq.Customer.Algorithm)
				w.Header().Set(s3.HeaderSSECustomerKeyMD5, sseReq.Customer.KeyMD5)
			} else if sseReq.Algorithm != "" {
				w.Header().Set(s3.HeaderSSEAlgorithm, sseReq.Algorithm)
			}
			w.Header().Set("ETag", `"d41d8cd98f00b204e9800998ecf8427e"`)
			w.WriteHeader(http.StatusOK)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := awss3.New(awss3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("AKIA", "SECRET", ""),
	})
	ctx := context.Background()

	// 1. PutBucketEncryption / GetBucketEncryption AES256 round-trip.
	if _, err := client.PutBucketEncryption(ctx, &awss3.PutBucketEncryptionInput{
		Bucket: aws.String("enc-bucket"),
		ServerSideEncryptionConfiguration: &awstypes.ServerSideEncryptionConfiguration{
			Rules: []awstypes.ServerSideEncryptionRule{
				{
					ApplyServerSideEncryptionByDefault: &awstypes.ServerSideEncryptionByDefault{
						SSEAlgorithm: awstypes.ServerSideEncryptionAes256,
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("PutBucketEncryption AES256: %v", err)
	}

	getOut, err := client.GetBucketEncryption(ctx, &awss3.GetBucketEncryptionInput{
		Bucket: aws.String("enc-bucket"),
	})
	if err != nil {
		t.Fatalf("GetBucketEncryption: %v", err)
	}
	if getOut.ServerSideEncryptionConfiguration == nil ||
		len(getOut.ServerSideEncryptionConfiguration.Rules) != 1 ||
		getOut.ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault == nil ||
		getOut.ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm != awstypes.ServerSideEncryptionAes256 {
		t.Fatalf("unexpected GetBucketEncryption output: %+v", getOut.ServerSideEncryptionConfiguration)
	}

	// 2. PutBucketEncryption aws:kms rejected with NotImplemented.
	if _, err := client.PutBucketEncryption(ctx, &awss3.PutBucketEncryptionInput{
		Bucket: aws.String("enc-bucket"),
		ServerSideEncryptionConfiguration: &awstypes.ServerSideEncryptionConfiguration{
			Rules: []awstypes.ServerSideEncryptionRule{
				{
					ApplyServerSideEncryptionByDefault: &awstypes.ServerSideEncryptionByDefault{
						SSEAlgorithm:   awstypes.ServerSideEncryptionAwsKms,
						KMSMasterKeyID: aws.String("arn:aws:kms:us-east-1:123456789012:key/test"),
					},
					BucketKeyEnabled: aws.Bool(true),
				},
			},
		},
	}); err == nil || !strings.Contains(err.Error(), "NotImplemented") {
		t.Fatalf("PutBucketEncryption aws:kms err = %v, want NotImplemented", err)
	}

	// 3. PutObject with SSE-S3.
	putS3Out, err := client.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:               aws.String("enc-bucket"),
		Key:                  aws.String("obj.bin"),
		Body:                 strings.NewReader("hello"),
		ServerSideEncryption: awstypes.ServerSideEncryptionAes256,
	})
	if err != nil {
		t.Fatalf("PutObject SSE-S3: %v", err)
	}
	if lastPutSSES3 != s3.SSEAlgorithmAES256 || putS3Out.ServerSideEncryption != awstypes.ServerSideEncryptionAes256 {
		t.Fatalf("SSE-S3 round-trip mismatch: server=%q sdk=%q", lastPutSSES3, putS3Out.ServerSideEncryption)
	}

	// 4. PutObject with SSE-C.
	rawKey1, key1B64, md51B64 := testCustomerKeyMaterial(t)
	defer clear(rawKey1)
	rawKey2, key2B64, md52B64 := testCustomerKeyMaterial(t)
	defer clear(rawKey2)

	putCOut, err := client.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:               aws.String("enc-bucket"),
		Key:                  aws.String("obj.bin"),
		Body:                 strings.NewReader("secret"),
		SSECustomerAlgorithm: aws.String(s3.SSEAlgorithmAES256),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(md51B64),
	})
	if err != nil {
		t.Fatalf("PutObject SSE-C: %v", err)
	}
	if lastPutSSECMD5 != md51B64 || aws.ToString(putCOut.SSECustomerKeyMD5) != md51B64 {
		t.Fatalf("SSE-C PutObject mismatch: server=%q sdk=%q", lastPutSSECMD5, aws.ToString(putCOut.SSECustomerKeyMD5))
	}

	// 5. CopyObject with both source SSE-C and destination SSE-C.
	copyOut, err := client.CopyObject(ctx, &awss3.CopyObjectInput{
		Bucket:                         aws.String("enc-bucket"),
		Key:                            aws.String("copy.bin"),
		CopySource:                     aws.String("enc-bucket/obj.bin"),
		CopySourceSSECustomerAlgorithm: aws.String(s3.SSEAlgorithmAES256),
		CopySourceSSECustomerKey:       aws.String(key1B64),
		CopySourceSSECustomerKeyMD5:    aws.String(md51B64),
		SSECustomerAlgorithm:           aws.String(s3.SSEAlgorithmAES256),
		SSECustomerKey:                 aws.String(key2B64),
		SSECustomerKeyMD5:              aws.String(md52B64),
	})
	if err != nil {
		t.Fatalf("CopyObject SSE-C: %v", err)
	}
	if lastCopySrcMD5 != md51B64 || lastCopyDestMD5 != md52B64 || aws.ToString(copyOut.SSECustomerKeyMD5) != md52B64 {
		t.Fatalf("CopyObject SSE-C mismatch: src=%q dest=%q sdk=%q", lastCopySrcMD5, lastCopyDestMD5, aws.ToString(copyOut.SSECustomerKeyMD5))
	}
}

func FuzzParseBucketEncryptionXML(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`),
		[]byte(`<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>k</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>`),
		[]byte(`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms:dsse</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`),
		[]byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>&xxe;</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`),
		[]byte(``),
		[]byte("\xff\xfe<ServerSideEncryptionConfiguration/>"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		alg, err := s3.ParseBucketEncryptionXML(bytes.NewReader(raw))
		if err == nil {
			if alg != s3.SSEAlgorithmAES256 {
				t.Fatalf("ParseBucketEncryptionXML accepted unsupported alg %q", alg)
			}
			marshaled, mErr := s3.MarshalBucketEncryptionXML(alg)
			if mErr != nil {
				t.Fatalf("MarshalBucketEncryptionXML(%q): %v", alg, mErr)
			}
			rtAlg, rtErr := s3.ParseBucketEncryptionXML(bytes.NewReader(marshaled))
			if rtErr != nil || rtAlg != alg {
				t.Fatalf("round-trip failed: (%q, %v)", rtAlg, rtErr)
			}
			return
		}

		mapped := s3.MapError(err)
		if mapped == nil || (mapped.Status != http.StatusBadRequest && mapped.Status != http.StatusNotImplemented) {
			t.Fatalf("unexpected mapped error %+v (err=%v)", mapped, err)
		}
		if mapped.Code != "MalformedXML" && mapped.Code != "NotImplemented" {
			t.Fatalf("unexpected error code %q (err=%v)", mapped.Code, err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "http://s3.test/bucket?encryption", nil)
		s3.WriteError(rec, req, mapped, "ENCFUZZ")
		var parsed s3.ErrorResponse
		if uErr := xml.Unmarshal(rec.Body.Bytes(), &parsed); uErr != nil {
			t.Fatalf("WriteError produced unparseable XML: %v", uErr)
		}
	})
}

func FuzzParseSSERequestHeaders(f *testing.F) {
	key32 := bytes.Repeat([]byte{0x42}, sse.KeySize)
	keyB64 := base64.StdEncoding.EncodeToString(key32)
	sum := md5.Sum(key32)
	md5B64 := base64.StdEncoding.EncodeToString(sum[:])

	f.Add("AES256", "", "", "", "", "", "")
	f.Add("aws:kms", "", "", "", "", "", "")
	f.Add("", "AES256", keyB64, md5B64, "", "", "")
	f.Add("", "", "", "", "AES256", keyB64, md5B64)
	f.Add("AES256", "AES256", keyB64, md5B64, "AES256", keyB64, md5B64)
	f.Add("", "AES256", "short", "bad", "AES256", "bad\r\n", "")

	f.Fuzz(func(t *testing.T, sseAlg, custAlg, custKey, custMD5, srcAlg, srcKey, srcMD5 string) {
		h := http.Header{}
		if sseAlg != "" {
			h[s3.HeaderSSEAlgorithm] = []string{sseAlg}
		}
		if custAlg != "" {
			h[s3.HeaderSSECustomerAlgorithm] = []string{custAlg}
		}
		if custKey != "" {
			h[s3.HeaderSSECustomerKey] = []string{custKey}
		}
		if custMD5 != "" {
			h[s3.HeaderSSECustomerKeyMD5] = []string{custMD5}
		}
		if srcAlg != "" {
			h[s3.HeaderCopySourceSSECustomerAlgorithm] = []string{srcAlg}
		}
		if srcKey != "" {
			h[s3.HeaderCopySourceSSECustomerKey] = []string{srcKey}
		}
		if srcMD5 != "" {
			h[s3.HeaderCopySourceSSECustomerKeyMD5] = []string{srcMD5}
		}

		req, err := s3.ParseSSERequestHeaders(h)
		if err == nil {
			defer req.Clear()
			if req.Algorithm != "" && req.Customer != nil {
				t.Fatalf("ParseSSERequestHeaders returned both SSE-S3 and SSE-C")
			}
			if req.Algorithm != "" && req.Algorithm != s3.SSEAlgorithmAES256 {
				t.Fatalf("ParseSSERequestHeaders returned invalid algorithm %q", req.Algorithm)
			}
			if req.Customer != nil {
				if req.Customer.Algorithm != s3.SSEAlgorithmAES256 || len(req.Customer.Key) != sse.KeySize || req.Customer.KeyMD5 == "" {
					t.Fatalf("ParseSSERequestHeaders returned invalid customer key: %+v", req.Customer)
				}
			}
		} else {
			mapped := s3.MapError(err)
			if mapped == nil || (mapped.Status != http.StatusBadRequest && mapped.Status != http.StatusNotImplemented) {
				t.Fatalf("ParseSSERequestHeaders unexpected mapped error %+v", mapped)
			}
		}

		src, srcErr := s3.ParseCopySourceSSECHeaders(h)
		if srcErr == nil {
			defer src.Clear()
			if src != nil && (src.Algorithm != s3.SSEAlgorithmAES256 || len(src.Key) != sse.KeySize || src.KeyMD5 == "") {
				t.Fatalf("ParseCopySourceSSECHeaders returned invalid key: %+v", src)
			}
		} else {
			mapped := s3.MapError(srcErr)
			if mapped == nil || mapped.Status != http.StatusBadRequest {
				t.Fatalf("ParseCopySourceSSECHeaders unexpected mapped error %+v", mapped)
			}
		}
	})
}
