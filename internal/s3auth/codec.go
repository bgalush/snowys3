package s3auth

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
	plainPrefix       = "plain:"
	encV1Prefix       = "encv1:"
	s3CredHKDFInfo    = "snowy-s3-credential-v1" // #nosec G101 -- public HKDF domain separation label, not a credential
	s3CredKeySize     = 32
	s3CredNonceSize   = 12
	s3CredGCMOverhead = 16
)

var (
	// ErrMissingSecretKey indicates an encv1: credential cannot be decoded without a persistent secret key.
	ErrMissingSecretKey = errors.New("missing persistent secret key for encrypted S3 credential")
	// ErrInvalidSecretFormat indicates a stored credential secret lacks a recognized format prefix.
	ErrInvalidSecretFormat = errors.New("invalid stored S3 credential secret format")
	// ErrSecretDecrypt indicates AES-256-GCM authentication or decoding failed for an encv1: secret.
	ErrSecretDecrypt = errors.New("failed to decrypt S3 credential secret")
)

// SecretCodec encodes and decodes S3 secret access keys using either plain:
// (for ephemeral/unkeyed development mode) or encv1: AES-256-GCM with an
// HKDF-SHA256 derived subkey and row-bound AAD.
type SecretCodec struct {
	hasPersistentKey bool
	currentKey       cipher.AEAD
	previousKeys     []cipher.AEAD
}

// NewSecretCodec constructs a SecretCodec. When hasPersistentKey is false and
// secretKey is empty, the codec operates in plain:-only mode and fails closed
// if asked to decode an encv1: payload. Any non-empty secretKey or previousKeys
// are validated eagerly at construction time.
func NewSecretCodec(hasPersistentKey bool, secretKey string, previousKeys ...string) (*SecretCodec, error) {
	var current cipher.AEAD
	if hasPersistentKey {
		if strings.TrimSpace(secretKey) == "" {
			return nil, errors.New("s3auth: persistent secret key is required when hasPersistentKey is true")
		}
		aead, err := deriveS3CredAEAD(secretKey)
		if err != nil {
			return nil, fmt.Errorf("s3auth: current secret key: %w", err)
		}
		current = aead
	} else if strings.TrimSpace(secretKey) != "" {
		if _, err := parseSecretKey(secretKey); err != nil {
			return nil, fmt.Errorf("s3auth: secret key: %w", err)
		}
	}

	prevAEADs := make([]cipher.AEAD, 0, len(previousKeys))
	for i, prev := range previousKeys {
		aead, err := deriveS3CredAEAD(prev)
		if err != nil {
			return nil, fmt.Errorf("s3auth: previous secret key %d: %w", i, err)
		}
		prevAEADs = append(prevAEADs, aead)
	}

	return &SecretCodec{
		hasPersistentKey: hasPersistentKey,
		currentKey:       current,
		previousKeys:     prevAEADs,
	}, nil
}

// HasPersistentKey reports whether the codec encrypts secrets with encv1:.
func (c *SecretCodec) HasPersistentKey() bool {
	return c != nil && c.hasPersistentKey
}

// EncodeSecret formats rawSecret for storage in s3_credentials.secret_access_key,
// encrypting with AES-256-GCM (encv1:) when persistent or prefixing plain: otherwise.
func (c *SecretCodec) EncodeSecret(accessKeyID string, userID int64, rawSecret string) (string, error) {
	if c == nil {
		return "", ErrMissingSecretKey
	}
	if !c.hasPersistentKey {
		return plainPrefix + rawSecret, nil
	}
	if c.currentKey == nil {
		return "", ErrMissingSecretKey
	}

	nonce := make([]byte, s3CredNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("s3auth: generate nonce: %w", err)
	}

	aad := credentialAAD(userID, accessKeyID)
	sealed := c.currentKey.Seal(nonce, nonce, []byte(rawSecret), aad)
	return encV1Prefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// DecodeSecret decodes a stored secret_access_key value. Calling callers MUST
// zero the returned byte slice with clear(secret) after deriving signing keys.
func (c *SecretCodec) DecodeSecret(accessKeyID string, userID int64, stored string) ([]byte, error) {
	if raw, ok := strings.CutPrefix(stored, plainPrefix); ok {
		return []byte(raw), nil
	}

	payload, ok := strings.CutPrefix(stored, encV1Prefix)
	if !ok {
		return nil, ErrInvalidSecretFormat
	}

	if c == nil || !c.hasPersistentKey || c.currentKey == nil {
		return nil, ErrMissingSecretKey
	}

	raw, err := base64.RawStdEncoding.DecodeString(payload)
	if err != nil || len(raw) < s3CredNonceSize+s3CredGCMOverhead {
		return nil, ErrSecretDecrypt
	}

	nonce := raw[:s3CredNonceSize]
	ciphertext := raw[s3CredNonceSize:]
	aad := credentialAAD(userID, accessKeyID)

	if plaintext, err := c.currentKey.Open(nil, nonce, ciphertext, aad); err == nil {
		return plaintext, nil
	}
	for _, prev := range c.previousKeys {
		if plaintext, err := prev.Open(nil, nonce, ciphertext, aad); err == nil {
			return plaintext, nil
		}
	}

	return nil, ErrSecretDecrypt
}

// ReencodeSecret checks whether an encv1: stored credential secret was encrypted
// under a previous master key and, if so, decrypts it, re-encrypts it under the
// current persistent key with a fresh nonce, zeroes the plaintext secret on defer,
// and returns (newStored, true, nil). If stored is already encrypted under the
// current key, it returns (stored, false, nil) without re-encrypting.
func (c *SecretCodec) ReencodeSecret(accessKeyID string, userID int64, stored string) (newStored string, rotated bool, err error) {
	if c == nil || !c.hasPersistentKey || c.currentKey == nil {
		return "", false, ErrMissingSecretKey
	}

	payload, ok := strings.CutPrefix(stored, encV1Prefix)
	if !ok {
		return "", false, ErrInvalidSecretFormat
	}

	raw, err := base64.RawStdEncoding.DecodeString(payload)
	if err != nil || len(raw) < s3CredNonceSize+s3CredGCMOverhead {
		return "", false, ErrSecretDecrypt
	}

	nonce := raw[:s3CredNonceSize]
	ciphertext := raw[s3CredNonceSize:]
	aad := credentialAAD(userID, accessKeyID)

	if plaintext, openErr := c.currentKey.Open(nil, nonce, ciphertext, aad); openErr == nil {
		clear(plaintext)
		return stored, false, nil
	}

	for _, prev := range c.previousKeys {
		plaintext, openErr := prev.Open(nil, nonce, ciphertext, aad)
		if openErr != nil {
			continue
		}
		defer clear(plaintext)

		newNonce := make([]byte, s3CredNonceSize)
		if _, randErr := rand.Read(newNonce); randErr != nil {
			return "", false, fmt.Errorf("s3auth: generate nonce: %w", randErr)
		}
		sealed := c.currentKey.Seal(newNonce, newNonce, plaintext, aad)
		return encV1Prefix + base64.RawStdEncoding.EncodeToString(sealed), true, nil
	}

	return "", false, ErrSecretDecrypt
}

func credentialAAD(userID int64, accessKeyID string) []byte {
	return []byte(fmt.Sprintf("s3cred:v1:%d:%s", userID, accessKeyID))
}

func deriveS3CredAEAD(rawKey string) (cipher.AEAD, error) {
	ikm, err := parseSecretKey(rawKey)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)

	subkey, err := hkdf.Key(sha256.New, ikm, nil, s3CredHKDFInfo, s3CredKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive subkey: %w", err)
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

func parseSecretKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("secret key must not be empty")
	}

	if b64, ok := strings.CutPrefix(trimmed, "base64:"); ok {
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(decoded) != s3CredKeySize {
			return nil, errors.New("invalid secret key: base64: key must decode to 32 bytes")
		}
		return decoded, nil
	}

	if hexPart, ok := strings.CutPrefix(trimmed, "hex:"); ok {
		decoded, err := hex.DecodeString(hexPart)
		if err != nil || len(decoded) != s3CredKeySize {
			return nil, errors.New("invalid secret key: hex: key must decode to 32 bytes (64 hex characters)")
		}
		return decoded, nil
	}

	if len(trimmed) == s3CredKeySize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == s3CredKeySize {
			return decoded, nil
		}
	}

	if len(trimmed) == s3CredKeySize {
		return []byte(trimmed), nil
	}

	return nil, errors.New("invalid secret key: must be a base64:-encoded 32-byte key, 64-char hex key, or 32 raw bytes")
}
