package sse_test

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/sse"
)

func TestParseCustomerKeyAndVerifyMD5(t *testing.T) {
	t.Parallel()
	rawKey := randomBytes(t, sse.KeySize)
	defer clear(rawKey)

	keyB64 := base64.StdEncoding.EncodeToString(rawKey)
	sum := md5.Sum(rawKey)
	md5B64 := base64.StdEncoding.EncodeToString(sum[:])

	gotKey, gotMD5, err := sse.ParseCustomerKey(sse.AlgorithmAES256, keyB64, md5B64)
	if err != nil {
		t.Fatalf("ParseCustomerKey valid: %v", err)
	}
	defer clear(gotKey)

	if !bytes.Equal(gotKey, rawKey) {
		t.Fatal("decoded customer key mismatch")
	}
	if gotMD5 != md5B64 {
		t.Fatalf("canonicalMD5 = %q, want %q", gotMD5, md5B64)
	}

	if !sse.VerifyCustomerKeyMD5(gotMD5, md5B64) {
		t.Fatal("VerifyCustomerKeyMD5 should return true for identical MD5")
	}
	if sse.VerifyCustomerKeyMD5(gotMD5, base64.StdEncoding.EncodeToString(make([]byte, 16))) {
		t.Fatal("VerifyCustomerKeyMD5 should return false for different MD5")
	}
	if sse.VerifyCustomerKeyMD5("", md5B64) || sse.VerifyCustomerKeyMD5(md5B64, "") || sse.VerifyCustomerKeyMD5("", "") {
		t.Fatal("VerifyCustomerKeyMD5 must return false for empty inputs")
	}

	shortKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	longKey := base64.StdEncoding.EncodeToString(make([]byte, 33))
	wrongSum := md5.Sum(make([]byte, 32))
	wrongMD5 := base64.StdEncoding.EncodeToString(wrongSum[:])
	unpaddedMD5 := base64.RawStdEncoding.EncodeToString(sum[:])

	badCases := []struct {
		name   string
		alg    string
		keyB64 string
		md5B64 string
	}{
		{name: "wrong algorithm lowercase", alg: "aes256", keyB64: keyB64, md5B64: md5B64},
		{name: "wrong algorithm kms", alg: "aws:kms", keyB64: keyB64, md5B64: md5B64},
		{name: "empty algorithm", alg: "", keyB64: keyB64, md5B64: md5B64},
		{name: "empty key", alg: sse.AlgorithmAES256, keyB64: "", md5B64: md5B64},
		{name: "empty md5", alg: sse.AlgorithmAES256, keyB64: keyB64, md5B64: ""},
		{name: "invalid base64 key", alg: sse.AlgorithmAES256, keyB64: "!!!not-base64!!!", md5B64: md5B64},
		{name: "short 16-byte key", alg: sse.AlgorithmAES256, keyB64: shortKey, md5B64: md5B64},
		{name: "long 33-byte key", alg: sse.AlgorithmAES256, keyB64: longKey, md5B64: md5B64},
		{name: "wrong md5", alg: sse.AlgorithmAES256, keyB64: keyB64, md5B64: wrongMD5},
		{name: "unpadded md5", alg: sse.AlgorithmAES256, keyB64: keyB64, md5B64: unpaddedMD5},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			k, m, err := sse.ParseCustomerKey(tc.alg, tc.keyB64, tc.md5B64)
			if !errors.Is(err, sse.ErrInvalidCustomerKey) {
				t.Fatalf("ParseCustomerKey(%s) err = %v, want ErrInvalidCustomerKey", tc.name, err)
			}
			if k != nil || m != "" {
				t.Fatalf("ParseCustomerKey(%s) returned non-empty key/md5 on error", tc.name)
			}
			if tc.keyB64 != "" && strings.Contains(err.Error(), tc.keyB64) {
				t.Fatalf("error leaked customer key: %v", err)
			}
		})
	}
}
