package sse

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// KeySize is the required byte length for AES-256 master keys, DEKs, and SSE-C customer keys.
	KeySize = 32
	// NoncePrefixSize is the byte length of the per-blob random nonce prefix.
	NoncePrefixSize = 8
	// NonceSize is the AES-GCM standard 96-bit nonce length.
	NonceSize = 12
	// GCMTagSize is the AES-GCM authentication tag length in bytes.
	GCMTagSize = 16

	encV1Prefix   = "encv1:"
	sseS3HKDFInfo = "snowy-sse-s3-kek-v1" //nolint:gosec // G101: public HKDF domain separation label, not a credential
	dekAADPrefix  = "s3dek:v1:"
)

var (
	// ErrMissingSecretKey indicates encryption or decryption was attempted on a disabled KeyRing.
	ErrMissingSecretKey = errors.New("sse: secret key is not configured")
	// ErrInvalidSecretKey indicates a master secret key failed format or length validation.
	ErrInvalidSecretKey = errors.New("sse: invalid secret key")
	// ErrInvalidDEK indicates a data encryption key is not 32 bytes.
	ErrInvalidDEK = errors.New("sse: data encryption key must be 32 bytes")
	// ErrInvalidNoncePrefix indicates a blob nonce prefix is not 8 bytes.
	ErrInvalidNoncePrefix = errors.New("sse: nonce prefix must be 8 bytes")
	// ErrInvalidWrappedDEK indicates a wrapped DEK string lacks a recognized format prefix.
	ErrInvalidWrappedDEK = errors.New("sse: invalid wrapped DEK format")
	// ErrDEKDecryptFailed indicates AES-256-GCM authentication or decoding failed for a wrapped DEK.
	ErrDEKDecryptFailed = errors.New("sse: failed to decrypt wrapped DEK")
	// ErrDecryptFailed indicates AES-256-GCM stream decryption or authentication failed.
	ErrDecryptFailed = errors.New("sse: failed to decrypt encrypted stream")
	// ErrInvalidCustomerKey indicates an SSE-C customer key failed validation or MD5 verification.
	ErrInvalidCustomerKey = errors.New("sse: invalid SSE-C customer key")
	// ErrInvalidChunkSize indicates a chunk size is not positive.
	ErrInvalidChunkSize = errors.New("sse: chunk size must be positive")
	// ErrInvalidRange indicates a requested plaintext range is out of bounds.
	ErrInvalidRange = errors.New("sse: invalid byte range")
	// ErrChunkIndexOverflow indicates a stream exceeds the maximum 2^32 chunk count.
	ErrChunkIndexOverflow = errors.New("sse: stream exceeds maximum chunk count")
	// ErrCiphertextSizeMismatch indicates encrypted size does not match EncryptedSize(plaintextSize, chunkSize).
	ErrCiphertextSizeMismatch = errors.New("sse: ciphertext size does not match expected chunked format")
	// ErrRotationRequiresPersistentKey indicates key rotation was requested without persistent keys.
	ErrRotationRequiresPersistentKey = errors.New("sse: key rotation requires persistent secret keys")
)

// KeyRing wraps and unwraps per-blob AES-256 Data Encryption Keys (DEKs) using
// HKDF-SHA256 derived AES-256-GCM Key Encryption Keys (KEKs).
type KeyRing struct {
	persistent bool
	current    cipher.AEAD
	previous   []cipher.AEAD
}

// ParseSecretKey parses a 32-byte master secret key formatted as base64:<32-bytes>,
// hex:<64-hex-chars>, bare 64-char hex, or 32 raw bytes. Callers MUST clear the
// returned slice when no longer needed.
func ParseSecretKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: must not be empty", ErrInvalidSecretKey)
	}

	if b64, ok := strings.CutPrefix(trimmed, "base64:"); ok {
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(decoded) != KeySize {
			clear(decoded)
			return nil, fmt.Errorf("%w: base64: key must decode to 32 bytes", ErrInvalidSecretKey)
		}
		return decoded, nil
	}

	if hexPart, ok := strings.CutPrefix(trimmed, "hex:"); ok {
		decoded, err := hex.DecodeString(hexPart)
		if err != nil || len(decoded) != KeySize {
			clear(decoded)
			return nil, fmt.Errorf("%w: hex: key must decode to 32 bytes (64 hex characters)", ErrInvalidSecretKey)
		}
		return decoded, nil
	}

	if len(trimmed) == KeySize*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
		clear(decoded)
	}

	if len(trimmed) == KeySize {
		return []byte(trimmed), nil
	}

	return nil, fmt.Errorf("%w: must be a base64:-encoded 32-byte key, 64-char hex key, or 32 raw bytes", ErrInvalidSecretKey)
}

// ParseSecretKeyList parses a comma-separated list of master secret keys
// (such as --previous-secret-keys), validating every entry eagerly without
// echoing key material in errors. An empty or whitespace-only input returns nil, nil.
func ParseSecretKeyList(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	parts := strings.Split(trimmed, ",")
	keys := make([]string, 0, len(parts))
	for i, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			return nil, fmt.Errorf("%w: previous secret key entry %d must not be empty", ErrInvalidSecretKey, i)
		}
		decoded, err := ParseSecretKey(entry)
		clear(decoded)
		if err != nil {
			return nil, fmt.Errorf("previous secret key entry %d: %w", i, err)
		}
		keys = append(keys, entry)
	}
	return keys, nil
}

// NewKeyRing constructs a KeyRing. When persistent is false, the ring is disabled
// (CanEncrypt() == false, HasPersistentKey() == false) and fails closed with
// ErrMissingSecretKey on WrapDEK/UnwrapDEK/RewrapDEK. Any non-empty secretKey or
// previousKeys are validated eagerly at construction time.
func NewKeyRing(persistent bool, secretKey string, previousKeys ...string) (*KeyRing, error) {
	var current cipher.AEAD
	if persistent {
		if strings.TrimSpace(secretKey) == "" {
			return nil, fmt.Errorf("%w: persistent secret key is required", ErrMissingSecretKey)
		}
		aead, err := deriveKEKAEAD(secretKey)
		if err != nil {
			return nil, fmt.Errorf("sse: current secret key: %w", err)
		}
		current = aead
	} else if strings.TrimSpace(secretKey) != "" {
		ikm, err := ParseSecretKey(secretKey)
		clear(ikm)
		if err != nil {
			return nil, fmt.Errorf("sse: secret key: %w", err)
		}
	}

	prevAEADs := make([]cipher.AEAD, 0, len(previousKeys))
	for i, prev := range previousKeys {
		aead, err := deriveKEKAEAD(prev)
		if err != nil {
			return nil, fmt.Errorf("sse: previous secret key %d: %w", i, err)
		}
		prevAEADs = append(prevAEADs, aead)
	}

	return &KeyRing{
		persistent: persistent,
		current:    current,
		previous:   prevAEADs,
	}, nil
}

// NewEphemeralKeyRing constructs an in-memory KeyRing backed by 32 random bytes
// from crypto/rand for --dev ephemeral mode (HasPersistentKey() == false,
// CanEncrypt() == true).
func NewEphemeralKeyRing() (*KeyRing, error) {
	ikm := make([]byte, KeySize)
	defer clear(ikm)
	if _, err := rand.Read(ikm); err != nil {
		return nil, fmt.Errorf("sse: generate ephemeral key: %w", err)
	}
	aead, err := deriveKEKAEADFromBytes(ikm)
	if err != nil {
		return nil, fmt.Errorf("sse: derive ephemeral KEK: %w", err)
	}
	return &KeyRing{
		persistent: false,
		current:    aead,
	}, nil
}

// HasPersistentKey reports whether the KeyRing is backed by a configured persistent master key.
func (r *KeyRing) HasPersistentKey() bool {
	return r != nil && r.persistent && r.current != nil
}

// CanEncrypt reports whether the KeyRing can wrap and unwrap DEKs (persistent or ephemeral).
func (r *KeyRing) CanEncrypt() bool {
	return r != nil && r.current != nil
}

// PreviousKeyCount reports the number of previous KEKs loaded for rotation decryption.
func (r *KeyRing) PreviousKeyCount() int {
	if r == nil {
		return 0
	}
	return len(r.previous)
}

// GenerateDEK returns a fresh 32-byte random AES-256 Data Encryption Key.
// Callers MUST clear the returned slice via defer clear(dek).
func GenerateDEK() ([]byte, error) {
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		clear(dek)
		return nil, fmt.Errorf("sse: generate DEK: %w", err)
	}
	return dek, nil
}

// GenerateNoncePrefix returns a fresh 8-byte random blob nonce prefix.
func GenerateNoncePrefix() ([]byte, error) {
	prefix := make([]byte, NoncePrefixSize)
	if _, err := rand.Read(prefix); err != nil {
		clear(prefix)
		return nil, fmt.Errorf("sse: generate nonce prefix: %w", err)
	}
	return prefix, nil
}

// EncodeNoncePrefix encodes an 8-byte blob nonce prefix as standard base64 for SQLite persistence.
func EncodeNoncePrefix(noncePrefix []byte) (string, error) {
	if len(noncePrefix) != NoncePrefixSize {
		return "", ErrInvalidNoncePrefix
	}
	return base64.StdEncoding.EncodeToString(noncePrefix), nil
}

// DecodeNoncePrefix decodes a persisted base64 (standard or raw) 8-byte blob nonce prefix.
func DecodeNoncePrefix(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, ErrInvalidNoncePrefix
	}
	var (
		raw []byte
		err error
	)
	if strings.ContainsRune(trimmed, '=') {
		raw, err = base64.StdEncoding.DecodeString(trimmed)
	} else {
		raw, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil || len(raw) != NoncePrefixSize {
		clear(raw)
		return nil, ErrInvalidNoncePrefix
	}
	return raw, nil
}

// WrapDEK seals a 32-byte DEK under the current KEK with a random 12-byte GCM nonce
// and AAD bound to the 8-byte blob nonce prefix ("s3dek:v1:<hex(noncePrefix)>").
func (r *KeyRing) WrapDEK(dek, noncePrefix []byte) (string, error) {
	if !r.CanEncrypt() {
		return "", ErrMissingSecretKey
	}
	if len(dek) != KeySize {
		return "", ErrInvalidDEK
	}
	if len(noncePrefix) != NoncePrefixSize {
		return "", ErrInvalidNoncePrefix
	}

	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("sse: generate wrap nonce: %w", err)
	}

	aad := dekAAD(noncePrefix)
	sealed := r.current.Seal(nonce, nonce, dek, aad)
	return encV1Prefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// UnwrapDEK decrypts and authenticates an encv1: wrapped DEK, trying the current KEK
// first (usedPrevious=false) and then each previous KEK in order (usedPrevious=true).
// Callers MUST zero the returned dek slice via defer clear(dek).
func (r *KeyRing) UnwrapDEK(wrapped string, noncePrefix []byte) (dek []byte, usedPrevious bool, err error) {
	if !r.CanEncrypt() {
		return nil, false, ErrMissingSecretKey
	}
	if len(noncePrefix) != NoncePrefixSize {
		return nil, false, ErrInvalidNoncePrefix
	}

	payload, ok := strings.CutPrefix(wrapped, encV1Prefix)
	if !ok {
		return nil, false, ErrInvalidWrappedDEK
	}

	raw, err := base64.RawStdEncoding.DecodeString(payload)
	if err != nil || len(raw) != NonceSize+KeySize+GCMTagSize {
		return nil, false, ErrDEKDecryptFailed
	}

	nonce := raw[:NonceSize]
	ciphertext := raw[NonceSize:]
	aad := dekAAD(noncePrefix)

	if plaintext, openErr := r.current.Open(nil, nonce, ciphertext, aad); openErr == nil {
		if len(plaintext) != KeySize {
			clear(plaintext)
			return nil, false, ErrDEKDecryptFailed
		}
		return plaintext, false, nil
	}

	for _, prev := range r.previous {
		if plaintext, openErr := prev.Open(nil, nonce, ciphertext, aad); openErr == nil {
			if len(plaintext) != KeySize {
				clear(plaintext)
				return nil, false, ErrDEKDecryptFailed
			}
			return plaintext, true, nil
		}
	}

	return nil, false, ErrDEKDecryptFailed
}

// RewrapDEK checks whether wrapped was encrypted under a previous KEK and, if so,
// unwraps the DEK, re-wraps it under the current KEK, zeroes the plaintext DEK on
// defer, and returns (newWrapped, true, nil). If already wrapped under the current KEK,
// it returns (wrapped, false, nil) without re-encrypting.
func (r *KeyRing) RewrapDEK(wrapped string, noncePrefix []byte) (newWrapped string, rotated bool, err error) {
	if !r.CanEncrypt() {
		return "", false, ErrMissingSecretKey
	}

	dek, usedPrevious, err := r.UnwrapDEK(wrapped, noncePrefix)
	if err != nil {
		return "", false, err
	}
	defer clear(dek)

	if !usedPrevious {
		return wrapped, false, nil
	}

	reWrapped, err := r.WrapDEK(dek, noncePrefix)
	if err != nil {
		return "", false, err
	}
	return reWrapped, true, nil
}

func dekAAD(noncePrefix []byte) []byte {
	return []byte(dekAADPrefix + hex.EncodeToString(noncePrefix))
}

func deriveKEKAEAD(rawKey string) (cipher.AEAD, error) {
	ikm, err := ParseSecretKey(rawKey)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)
	return deriveKEKAEADFromBytes(ikm)
}

func deriveKEKAEADFromBytes(ikm []byte) (cipher.AEAD, error) {
	subkey, err := hkdf.Key(sha256.New, ikm, nil, sseS3HKDFInfo, KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive KEK: %w", err)
	}
	defer clear(subkey)

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	return gcm, nil
}
