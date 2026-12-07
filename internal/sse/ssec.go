package sse

import (
	"crypto/md5" //nolint:gosec // G501: S3 SSE-C protocol mandates MD5 verification of customer-provided keys
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

// AlgorithmAES256 is the canonical S3 SSE algorithm value for AES-256 encryption.
const AlgorithmAES256 = "AES256"

// ParseCustomerKey validates an S3 SSE-C customer encryption header triple:
// alg must be "AES256", keyB64 must strictly decode to 32 bytes, and keyMD5B64
// must match the standard base64 MD5 digest of the raw 32-byte key using
// constant-time comparison.
//
// Any decoded key bytes are zeroed on error. Callers MUST clear the returned key
// slice via defer clear(key) immediately after cipher initialization.
func ParseCustomerKey(alg, keyB64, keyMD5B64 string) (key []byte, canonicalMD5 string, err error) {
	if alg != AlgorithmAES256 {
		return nil, "", fmt.Errorf("%w: algorithm must be %s", ErrInvalidCustomerKey, AlgorithmAES256)
	}
	if keyB64 == "" || keyMD5B64 == "" {
		return nil, "", fmt.Errorf("%w: customer key and MD5 are required", ErrInvalidCustomerKey)
	}

	decoded, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		clear(decoded)
		return nil, "", fmt.Errorf("%w: invalid base64 customer key", ErrInvalidCustomerKey)
	}
	if len(decoded) != KeySize {
		clear(decoded)
		return nil, "", fmt.Errorf("%w: customer key must decode to 32 bytes", ErrInvalidCustomerKey)
	}

	sum := md5.Sum(decoded) //nolint:gosec // G401: S3 SSE-C specification requires MD5 digest of customer key
	canonical := base64.StdEncoding.EncodeToString(sum[:])

	if !VerifyCustomerKeyMD5(canonical, keyMD5B64) {
		clear(decoded)
		return nil, "", fmt.Errorf("%w: customer key MD5 does not match key", ErrInvalidCustomerKey)
	}

	return decoded, canonical, nil
}

// VerifyCustomerKeyMD5 performs a constant-time comparison of two base64-encoded
// SSE-C customer key MD5 digests, returning false if either digest is empty.
func VerifyCustomerKeyMD5(storedMD5, providedMD5 string) bool {
	if storedMD5 == "" || providedMD5 == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(storedMD5), []byte(providedMD5)) == 1
}
