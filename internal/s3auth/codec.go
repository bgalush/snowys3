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
	plainPrefix            = "plain:"
	encV1Prefix            = "encv1:"
	s3CredHKDFInfo         = "snowy-s3-credential-v1"    // #nosec G101 -- public HKDF domain separation label, not a credential
	s3SessionTokenHKDFInfo = "snowy-s3-session-token-v1" // #nosec G101 -- public HKDF domain separation label, not a credential
	s3CredKeySize          = 32
	s3CredNonceSize        = 12
	s3CredGCMOverhead      = 16
)

var (
	// ErrMissingSecretKey indicates an encv1: credential cannot be decoded without a persistent secret key.
	ErrMissingSecretKey = errors.New("missing persistent secret key for encrypted S3 credential")
	// ErrInvalidSecretFormat indicates a stored credential secret lacks a recognized format prefix.
	ErrInvalidSecretFormat = errors.New("invalid stored S3 credential secret format")
	// ErrSecretDecrypt indicates AES-256-GCM authentication or decoding failed for an encv1: secret.
	ErrSecretDecrypt = errors.New("failed to decrypt S3 credential secret")
)

// SecretCodec encodes and decodes S3 secret access keys and session tokens using
// either plain: (for ephemeral/unkeyed development mode) or encv1: AES-256-GCM
// with distinct domain-separated HKDF-SHA256 derived subkeys and row-bound AAD.
type SecretCodec struct {
	hasPersistentKey    bool
	currentKey          cipher.AEAD
	previousKeys        []cipher.AEAD
	currentSessionKey   cipher.AEAD
	previousSessionKeys []cipher.AEAD
}

// NewSecretCodec constructs a SecretCodec. When hasPersistentKey is false and
// secretKey is empty, the codec operates in plain:-only mode and fails closed
// if asked to decode an encv1: payload. Any non-empty secretKey or previousKeys
// are validated eagerly at construction time.
func NewSecretCodec(hasPersistentKey bool, secretKey string, previousKeys ...string) (*SecretCodec, error) {
	var (
		current        cipher.AEAD
		currentSession cipher.AEAD
	)
	if hasPersistentKey {
		if strings.TrimSpace(secretKey) == "" {
			return nil, errors.New("s3auth: persistent secret key is required when hasPersistentKey is true")
		}
		aead, err := deriveS3CredAEAD(secretKey, s3CredHKDFInfo)
		if err != nil {
			return nil, fmt.Errorf("s3auth: current secret key: %w", err)
		}
		sessAEAD, err := deriveS3CredAEAD(secretKey, s3SessionTokenHKDFInfo)
		if err != nil {
			return nil, fmt.Errorf("s3auth: current session token key: %w", err)
		}
		current = aead
		currentSession = sessAEAD
	} else if strings.TrimSpace(secretKey) != "" {
		if _, err := parseSecretKey(secretKey); err != nil {
			return nil, fmt.Errorf("s3auth: secret key: %w", err)
		}
	}

	prevAEADs := make([]cipher.AEAD, 0, len(previousKeys))
	prevSessAEADs := make([]cipher.AEAD, 0, len(previousKeys))
	for i, prev := range previousKeys {
		aead, err := deriveS3CredAEAD(prev, s3CredHKDFInfo)
		if err != nil {
			return nil, fmt.Errorf("s3auth: previous secret key %d: %w", i, err)
		}
		sessAEAD, err := deriveS3CredAEAD(prev, s3SessionTokenHKDFInfo)
		if err != nil {
			return nil, fmt.Errorf("s3auth: previous session token key %d: %w", i, err)
		}
		prevAEADs = append(prevAEADs, aead)
		prevSessAEADs = append(prevSessAEADs, sessAEAD)
	}

	return &SecretCodec{
		hasPersistentKey:    hasPersistentKey,
		currentKey:          current,
		previousKeys:        prevAEADs,
		currentSessionKey:   currentSession,
		previousSessionKeys: prevSessAEADs,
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
	return encodeValue(c.hasPersistentKey, c.currentKey, credentialAAD(userID, accessKeyID), rawSecret)
}

// DecodeSecret decodes a stored secret_access_key value. Callers MUST zero the
// returned byte slice with clear(secret) after deriving signing keys.
func (c *SecretCodec) DecodeSecret(accessKeyID string, userID int64, stored string) ([]byte, error) {
	if c == nil {
		return decodeValue(false, nil, nil, credentialAAD(userID, accessKeyID), stored)
	}
	return decodeValue(c.hasPersistentKey, c.currentKey, c.previousKeys, credentialAAD(userID, accessKeyID), stored)
}

// ReencodeSecret upgrades a legacy plain: stored credential secret or re-wraps an
// encv1: stored secret encrypted under a previous master key onto the current
// persistent key with a fresh nonce, zeroing plaintext on defer. If stored is
// already encrypted under the current key, it returns (stored, false, nil).
func (c *SecretCodec) ReencodeSecret(accessKeyID string, userID int64, stored string) (newStored string, rotated bool, err error) {
	if c == nil {
		return "", false, ErrMissingSecretKey
	}
	return reencodeValue(c.hasPersistentKey, c.currentKey, c.previousKeys, credentialAAD(userID, accessKeyID), stored)
}

// EncodeSessionToken formats rawToken for storage in s3_credentials.session_token,
// encrypting with AES-256-GCM (encv1:) using a domain-separated HKDF subkey and AAD
// when persistent, or prefixing plain: when unkeyed.
func (c *SecretCodec) EncodeSessionToken(accessKeyID string, userID int64, rawToken string) (string, error) {
	if c == nil {
		return "", ErrMissingSecretKey
	}
	return encodeValue(c.hasPersistentKey, c.currentSessionKey, sessionTokenAAD(userID, accessKeyID), rawToken)
}

// DecodeSessionToken decodes a stored session_token value, handling encv1:
// (failing closed without a persistent key), plain:, and legacy unprefixed
// session tokens. Callers MUST zero the returned byte slice with clear(token)
// immediately after constant-time comparison.
func (c *SecretCodec) DecodeSessionToken(accessKeyID string, userID int64, stored string) ([]byte, error) {
	if stored == "" {
		return nil, ErrInvalidSecretFormat
	}
	if strings.HasPrefix(stored, encV1Prefix) {
		if c == nil {
			return decodeValue(false, nil, nil, sessionTokenAAD(userID, accessKeyID), stored)
		}
		return decodeValue(c.hasPersistentKey, c.currentSessionKey, c.previousSessionKeys, sessionTokenAAD(userID, accessKeyID), stored)
	}
	if raw, ok := strings.CutPrefix(stored, plainPrefix); ok {
		return []byte(raw), nil
	}
	// Legacy pre-v1 rows stored session_token bare without a plain: prefix.
	return []byte(stored), nil
}

// ReencodeSessionToken upgrades a legacy plain: or unprefixed session_token, or
// re-wraps a previous-key encv1: session_token, onto the current persistent key.
// An empty stored value returns ("", false, nil) without rotation.
func (c *SecretCodec) ReencodeSessionToken(accessKeyID string, userID int64, stored string) (newStored string, rotated bool, err error) {
	if c == nil || !c.hasPersistentKey || c.currentSessionKey == nil {
		return "", false, ErrMissingSecretKey
	}
	if stored == "" {
		return "", false, nil
	}
	if strings.HasPrefix(stored, encV1Prefix) || strings.HasPrefix(stored, plainPrefix) {
		return reencodeValue(c.hasPersistentKey, c.currentSessionKey, c.previousSessionKeys, sessionTokenAAD(userID, accessKeyID), stored)
	}
	// Legacy pre-v1 bare session_token: upgrade in-place to encv1:.
	plaintext := []byte(stored)
	defer clear(plaintext)
	sealed, err := sealValue(c.currentSessionKey, sessionTokenAAD(userID, accessKeyID), plaintext)
	if err != nil {
		return "", false, err
	}
	return sealed, true, nil
}

func encodeValue(hasPersistentKey bool, current cipher.AEAD, aad []byte, raw string) (string, error) {
	if !hasPersistentKey {
		return plainPrefix + raw, nil
	}
	if current == nil {
		return "", ErrMissingSecretKey
	}
	return sealValue(current, aad, []byte(raw))
}

func decodeValue(hasPersistentKey bool, current cipher.AEAD, prevs []cipher.AEAD, aad []byte, stored string) ([]byte, error) {
	if raw, ok := strings.CutPrefix(stored, plainPrefix); ok {
		return []byte(raw), nil
	}

	payload, ok := strings.CutPrefix(stored, encV1Prefix)
	if !ok {
		return nil, ErrInvalidSecretFormat
	}

	if !hasPersistentKey || current == nil {
		return nil, ErrMissingSecretKey
	}

	raw, err := base64.RawStdEncoding.DecodeString(payload)
	if err != nil || len(raw) < s3CredNonceSize+s3CredGCMOverhead {
		return nil, ErrSecretDecrypt
	}

	nonce := raw[:s3CredNonceSize]
	ciphertext := raw[s3CredNonceSize:]

	if plaintext, err := current.Open(nil, nonce, ciphertext, aad); err == nil {
		return plaintext, nil
	}
	for _, prev := range prevs {
		if plaintext, err := prev.Open(nil, nonce, ciphertext, aad); err == nil {
			return plaintext, nil
		}
	}

	return nil, ErrSecretDecrypt
}

func reencodeValue(hasPersistentKey bool, current cipher.AEAD, prevs []cipher.AEAD, aad []byte, stored string) (string, bool, error) {
	if !hasPersistentKey || current == nil {
		return "", false, ErrMissingSecretKey
	}

	if rawPlain, ok := strings.CutPrefix(stored, plainPrefix); ok {
		plaintext := []byte(rawPlain)
		defer clear(plaintext)
		sealed, err := sealValue(current, aad, plaintext)
		if err != nil {
			return "", false, err
		}
		return sealed, true, nil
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

	if plaintext, openErr := current.Open(nil, nonce, ciphertext, aad); openErr == nil {
		clear(plaintext)
		return stored, false, nil
	}

	for _, prev := range prevs {
		plaintext, openErr := prev.Open(nil, nonce, ciphertext, aad)
		if openErr != nil {
			continue
		}
		defer clear(plaintext)

		sealed, sealErr := sealValue(current, aad, plaintext)
		if sealErr != nil {
			return "", false, sealErr
		}
		return sealed, true, nil
	}

	return "", false, ErrSecretDecrypt
}

func sealValue(aead cipher.AEAD, aad, plaintext []byte) (string, error) {
	nonce := make([]byte, s3CredNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("s3auth: generate nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, plaintext, aad)
	return encV1Prefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

func credentialAAD(userID int64, accessKeyID string) []byte {
	return []byte(fmt.Sprintf("s3cred:v1:%d:%s", userID, accessKeyID))
}

func sessionTokenAAD(userID int64, accessKeyID string) []byte {
	return []byte(fmt.Sprintf("s3cred:session_token:v1:%d:%s", userID, accessKeyID))
}

func deriveS3CredAEAD(rawKey, info string) (cipher.AEAD, error) {
	ikm, err := parseSecretKey(rawKey)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)

	subkey, err := hkdf.Key(sha256.New, ikm, nil, info, s3CredKeySize)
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
