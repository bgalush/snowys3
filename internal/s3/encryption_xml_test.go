package s3_test

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/sse"
)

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

func TestParseBucketEncryptionXML(t *testing.T) {
	t.Parallel()
	happy := []struct {
		name string
		raw  string
	}{
		{"minimal without namespace", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`},
		{"canonical with namespace and comment", `<?xml version="1.0" encoding="UTF-8"?><ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><!-- default --><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`},
		{"with BucketKeyEnabled false", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>false</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>`},
	}
	for _, tc := range happy {
		t.Run(tc.name, func(t *testing.T) {
			alg, err := s3.ParseBucketEncryptionXML(strings.NewReader(tc.raw))
			if err != nil || alg != s3.SSEAlgorithmAES256 {
				t.Fatalf("ParseBucketEncryptionXML = (%q, %v), want (%q, nil)", alg, err, s3.SSEAlgorithmAES256)
			}
		})
	}

	errCases := []struct {
		name       string
		raw        string
		wantStatus int
		wantCode   string
		wantTarget error
	}{
		{"aws:kms returns 501", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>arn:aws:kms:us-east-1:123456789012:key/test</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>`, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"aws:kms:dsse returns 501", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms:dsse</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"empty config no rules", `<ServerSideEncryptionConfiguration/>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"multiple rules", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"unknown top-level element", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule><Extra/></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"stray top-level text", `<ServerSideEncryptionConfiguration>junk<Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"empty Rule", `<ServerSideEncryptionConfiguration><Rule/></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate Apply", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"invalid BucketKeyEnabled", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>yes</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"missing SSEAlgorithm", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault/></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"duplicate SSEAlgorithm", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"lowercase aes256", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aes256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"empty SSEAlgorithm", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm></SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"AES256 with KMSMasterKeyID", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><KMSMasterKeyID>key-123</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
		{"unknown child inside Apply", `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><Bogus>1</Bogus></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`, http.StatusBadRequest, "MalformedXML", s3.ErrMalformedXML},
	}
	for _, tc := range errCases {
		t.Run("error_"+tc.name, func(t *testing.T) {
			_, err := s3.ParseBucketEncryptionXML(strings.NewReader(tc.raw))
			assertS3MappedError(t, err, tc.wantStatus, tc.wantCode, tc.wantTarget)
		})
	}

	for _, bad := range []string{"", "aes256", "aws:kms", "aws:kms:dsse"} {
		_, err := s3.MarshalBucketEncryptionXML(bad)
		assertS3MappedError(t, err, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
	}
	assertS3MappedError(t, s3.ServerSideEncryptionConfigurationNotFoundError(), http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError", s3.ErrServerSideEncryptionConfigurationNotFound)
}

func TestParseSSERequestHeaders(t *testing.T) {
	t.Parallel()
	rawKey, keyB64, md5B64 := testCustomerKeyMaterial(t)
	defer clear(rawKey)

	t.Run("valid headers and Clear zeroing", func(t *testing.T) {
		for _, h := range []http.Header{nil, {}} {
			req, err := s3.ParseSSERequestHeaders(h)
			if err != nil || req.Algorithm != "" || req.Customer != nil {
				t.Fatalf("empty = (%+v, %v), want empty", req, err)
			}
		}
		if req, err := s3.ParseSSERequestHeaders(http.Header{"x-amz-server-side-encryption": {"AES256"}}); err != nil || req.Algorithm != s3.SSEAlgorithmAES256 || req.Customer != nil {
			t.Fatalf("SSE-S3 = (%+v, %v)", req, err)
		}
		req, err := s3.ParseSSERequestHeaders(http.Header{
			"X-Amz-Server-Side-Encryption-Customer-Algorithm": {"AES256"},
			"x-amz-server-side-encryption-customer-key":       {keyB64},
			"X-AMZ-SERVER-SIDE-ENCRYPTION-CUSTOMER-KEY-MD5":   {md5B64},
		})
		if err != nil || req.Algorithm != "" || req.Customer == nil ||
			req.Customer.Algorithm != s3.SSEAlgorithmAES256 || req.Customer.KeyMD5 != md5B64 || !bytes.Equal(req.Customer.Key, rawKey) {
			t.Fatalf("SSE-C = (%+v, %v)", req, err)
		}
		keyRef := req.Customer.Key
		req.Clear()
		if req.Customer != nil || !bytes.Equal(keyRef, make([]byte, len(keyRef))) {
			t.Fatal("Clear() did not nil Customer and zero key bytes")
		}
	})

	errorCases := []struct {
		name       string
		h          http.Header
		wantStatus int
		wantCode   string
		wantTarget error
	}{
		{"aws:kms returns 501", http.Header{s3.HeaderSSEAlgorithm: {"aws:kms"}}, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"aws:kms with key id returns 501", http.Header{s3.HeaderSSEAlgorithm: {"aws:kms"}, s3.HeaderSSEKMSKeyID: {"arn:aws:kms:us-east-1:123:key/abc"}}, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"aws:kms:dsse returns 501", http.Header{s3.HeaderSSEAlgorithm: {"aws:kms:dsse"}}, http.StatusNotImplemented, "NotImplemented", s3.ErrNotImplemented},
		{"unsupported SSE algorithm", http.Header{s3.HeaderSSEAlgorithm: {"AES128"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"simultaneous SSE-S3 and SSE-C", http.Header{s3.HeaderSSEAlgorithm: {"AES256"}, s3.HeaderSSECustomerAlgorithm: {"AES256"}, s3.HeaderSSECustomerKey: {keyB64}, s3.HeaderSSECustomerKeyMD5: {md5B64}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"AES256 with KMS key id", http.Header{s3.HeaderSSEAlgorithm: {"AES256"}, s3.HeaderSSEKMSKeyID: {"key-1"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"KMS key id without algorithm", http.Header{s3.HeaderSSEKMSKeyID: {"key-1"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"partial SSE-C alg only", http.Header{s3.HeaderSSECustomerAlgorithm: {"AES256"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"partial SSE-C missing MD5", http.Header{s3.HeaderSSECustomerAlgorithm: {"AES256"}, s3.HeaderSSECustomerKey: {keyB64}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"partial SSE-C missing key", http.Header{s3.HeaderSSECustomerAlgorithm: {"AES256"}, s3.HeaderSSECustomerKeyMD5: {md5B64}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"partial SSE-C missing alg", http.Header{s3.HeaderSSECustomerKey: {keyB64}, s3.HeaderSSECustomerKeyMD5: {md5B64}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"SSE-C invalid algorithm", http.Header{s3.HeaderSSECustomerAlgorithm: {"aws:kms"}, s3.HeaderSSECustomerKey: {keyB64}, s3.HeaderSSECustomerKeyMD5: {md5B64}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"duplicate SSE-S3 header", http.Header{"X-Amz-Server-Side-Encryption": {"AES256"}, "x-amz-server-side-encryption": {"AES256"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"control char in SSE header", http.Header{s3.HeaderSSEAlgorithm: {"AES256\r\n"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"BucketKeyEnabled with AES256", http.Header{s3.HeaderSSEAlgorithm: {"AES256"}, s3.HeaderSSEBucketKeyEnabled: {"true"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"BucketKeyEnabled without KMS", http.Header{s3.HeaderSSEBucketKeyEnabled: {"false"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
		{"invalid BucketKeyEnabled bool", http.Header{s3.HeaderSSEBucketKeyEnabled: {"yes"}}, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument},
	}
	for _, tc := range errorCases {
		t.Run("error_"+tc.name, func(t *testing.T) {
			req, err := s3.ParseSSERequestHeaders(tc.h)
			defer req.Clear()
			assertS3MappedError(t, err, tc.wantStatus, tc.wantCode, tc.wantTarget)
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

	for _, h := range []http.Header{nil, {}} {
		if got, err := s3.ParseCopySourceSSECHeaders(h); err != nil || got != nil {
			t.Fatalf("empty = (%+v, %v), want nil, nil", got, err)
		}
	}

	got, err := s3.ParseCopySourceSSECHeaders(http.Header{
		"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Algorithm": {"AES256"},
		"x-amz-copy-source-server-side-encryption-customer-key":       {keyB64},
		"X-AMZ-COPY-SOURCE-SERVER-SIDE-ENCRYPTION-CUSTOMER-KEY-MD5":   {md5B64},
	})
	if err != nil {
		t.Fatalf("ParseCopySourceSSECHeaders valid: %v", err)
	}
	defer got.Clear()
	if got == nil || got.Algorithm != s3.SSEAlgorithmAES256 || got.KeyMD5 != md5B64 || !bytes.Equal(got.Key, rawKey) {
		t.Fatalf("unexpected copy-source key: %+v", got)
	}

	for i, bh := range []http.Header{
		{s3.HeaderCopySourceSSECustomerAlgorithm: {"AES256"}},
		{s3.HeaderCopySourceSSECustomerAlgorithm: {"AES256"}, s3.HeaderCopySourceSSECustomerKey: {keyB64}},
		{s3.HeaderCopySourceSSECustomerAlgorithm: {"AES128"}, s3.HeaderCopySourceSSECustomerKey: {keyB64}, s3.HeaderCopySourceSSECustomerKeyMD5: {md5B64}},
	} {
		res, parseErr := s3.ParseCopySourceSSECHeaders(bh)
		res.Clear()
		assertS3MappedError(t, parseErr, http.StatusBadRequest, "InvalidArgument", s3.ErrInvalidArgument)
		if strings.Contains(parseErr.Error(), keyB64) {
			t.Fatalf("case %d leaked customer key: %v", i, parseErr)
		}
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
		if err != nil {
			assertFuzzErrorClean(t, err, map[int][]string{
				http.StatusBadRequest:     {"MalformedXML"},
				http.StatusNotImplemented: {"NotImplemented"},
			})
			return
		}
		if alg != s3.SSEAlgorithmAES256 {
			t.Fatalf("ParseBucketEncryptionXML accepted unsupported alg %q", alg)
		}
		marshaled, err := s3.MarshalBucketEncryptionXML(alg)
		if err != nil {
			t.Fatalf("MarshalBucketEncryptionXML(%q): %v", alg, err)
		}
		if rtAlg, rtErr := s3.ParseBucketEncryptionXML(bytes.NewReader(marshaled)); rtErr != nil || rtAlg != alg {
			t.Fatalf("round-trip failed: (%q, %v)", rtAlg, rtErr)
		}
	})
}

func assertSSEHeaderFuzzInvariants(t *testing.T, h http.Header) {
	t.Helper()
	req, err := s3.ParseSSERequestHeaders(h)
	if err != nil {
		assertFuzzErrorClean(t, err, map[int][]string{
			http.StatusBadRequest:     nil,
			http.StatusNotImplemented: nil,
		})
	} else {
		defer req.Clear()
		if req.Algorithm != "" && req.Customer != nil {
			t.Fatalf("ParseSSERequestHeaders returned both SSE-S3 and SSE-C")
		}
		if req.Algorithm != "" && req.Algorithm != s3.SSEAlgorithmAES256 {
			t.Fatalf("ParseSSERequestHeaders returned invalid algorithm %q", req.Algorithm)
		}
		if req.Customer != nil && (req.Customer.Algorithm != s3.SSEAlgorithmAES256 || len(req.Customer.Key) != sse.KeySize || req.Customer.KeyMD5 == "") {
			t.Fatalf("ParseSSERequestHeaders returned invalid customer key: %+v", req.Customer)
		}
	}

	src, srcErr := s3.ParseCopySourceSSECHeaders(h)
	if srcErr != nil {
		assertFuzzErrorClean(t, srcErr, map[int][]string{http.StatusBadRequest: nil})
		return
	}
	defer src.Clear()
	if src != nil && (src.Algorithm != s3.SSEAlgorithmAES256 || len(src.Key) != sse.KeySize || src.KeyMD5 == "") {
		t.Fatalf("ParseCopySourceSSECHeaders returned invalid key: %+v", src)
	}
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
		for _, kv := range [][2]string{
			{s3.HeaderSSEAlgorithm, sseAlg},
			{s3.HeaderSSECustomerAlgorithm, custAlg},
			{s3.HeaderSSECustomerKey, custKey},
			{s3.HeaderSSECustomerKeyMD5, custMD5},
			{s3.HeaderCopySourceSSECustomerAlgorithm, srcAlg},
			{s3.HeaderCopySourceSSECustomerKey, srcKey},
			{s3.HeaderCopySourceSSECustomerKeyMD5, srcMD5},
		} {
			if kv[1] != "" {
				h[kv[0]] = []string{kv[1]}
			}
		}
		assertSSEHeaderFuzzInvariants(t, h)
	})
}
