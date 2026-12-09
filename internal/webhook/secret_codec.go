package webhook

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
	// SecretFieldSigning is the AAD field label for webhooks.encrypted_secret.
	SecretFieldSigning = "secret"
	// SecretFieldAuthToken is the AAD field label for webhooks.encrypted_auth_token.
	SecretFieldAuthToken = "auth_token"

	encV1Prefix           = "encv1:"
	webhookSecretHKDFInfo = "snowy-webhook-secret-v1" //nolint:gosec // G101: public HKDF domain separation label, not a credential
	secretKeySize         = 32
	secretNonceSize       = 12
	secretGCMOverhead     = 16
)

var (
	// ErrMissingSecretKey indicates encrypting or decrypting a webhook secret requires a configured key.
	ErrMissingSecretKey = errors.New("webhook: persistent secret key is required to encrypt webhook secrets")
	// ErrInvalidSecretFormat indicates a stored encrypted secret lacks the expected encv1: prefix.
	ErrInvalidSecretFormat = errors.New("webhook: invalid stored webhook secret format")
	// ErrSecretDecrypt indicates AES-256-GCM authentication or decoding failed for an encrypted webhook secret.
	ErrSecretDecrypt = errors.New("webhook: failed to decrypt stored webhook secret")
)

// SecretCodec encrypts and decrypts webhook signing secrets and bearer auth tokens
// at rest using AES-256-GCM with an HKDF-SHA256 subkey ("snowy-webhook-secret-v1")
// and row/field-bound AAD.
type SecretCodec struct {
	hasPersistentKey bool
	currentKey       cipher.AEAD
	previousKeys     []cipher.AEAD
}

// NewSecretCodec constructs a SecretCodec. When hasPersistentKey is false and secretKey
// is empty, the codec is disabled and fails closed whenever asked to encrypt or decrypt
// a secret. Any non-empty secretKey or previousKeys are validated eagerly.
func NewSecretCodec(hasPersistentKey bool, secretKey string, previousKeys ...string) (*SecretCodec, error) {
	var current cipher.AEAD
	if hasPersistentKey {
		if strings.TrimSpace(secretKey) == "" {
			return nil, errors.New("webhook: persistent secret key is required when hasPersistentKey is true")
		}
		aead, err := deriveWebhookSecretAEAD(secretKey)
		if err != nil {
			return nil, fmt.Errorf("webhook: current secret key: %w", err)
		}
		current = aead
	} else if strings.TrimSpace(secretKey) != "" {
		raw, err := parseSecretKey(secretKey)
		clear(raw)
		if err != nil {
			return nil, fmt.Errorf("webhook: secret key: %w", err)
		}
	}

	prevAEADs := make([]cipher.AEAD, 0, len(previousKeys))
	for i, prev := range previousKeys {
		aead, err := deriveWebhookSecretAEAD(prev)
		if err != nil {
			return nil, fmt.Errorf("webhook: previous secret key %d: %w", i, err)
		}
		prevAEADs = append(prevAEADs, aead)
	}

	return &SecretCodec{
		hasPersistentKey: hasPersistentKey,
		currentKey:       current,
		previousKeys:     prevAEADs,
	}, nil
}

// NewEphemeralSecretCodec constructs a process-local SecretCodec backed by a fresh
// CSPRNG key for --dev mode when no persistent --secret-key is configured.
func NewEphemeralSecretCodec() (*SecretCodec, error) {
	ikm := make([]byte, secretKeySize)
	if _, err := rand.Read(ikm); err != nil {
		return nil, fmt.Errorf("webhook: generate ephemeral key: %w", err)
	}
	defer clear(ikm)

	aead, err := deriveWebhookSecretAEADFromBytes(ikm)
	if err != nil {
		return nil, err
	}
	return &SecretCodec{
		hasPersistentKey: false,
		currentKey:       aead,
	}, nil
}

// HasPersistentKey reports whether the codec is backed by a persistent --secret-key.
func (c *SecretCodec) HasPersistentKey() bool {
	return c != nil && c.hasPersistentKey
}

// Enabled reports whether the codec can encrypt and decrypt webhook secrets
// (either persistent or ephemeral --dev mode).
func (c *SecretCodec) Enabled() bool {
	return c != nil && c.currentKey != nil
}

// EncodeSecret encrypts plaintext for storage in webhooks.<field>, returning ""
// when plaintext is empty.
func (c *SecretCodec) EncodeSecret(name, field string, plaintext []byte) (string, error) {
	if len(plaintext) == 0 {
		return "", nil
	}
	if c == nil || c.currentKey == nil {
		return "", ErrMissingSecretKey
	}

	nonce := make([]byte, secretNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("webhook: generate nonce: %w", err)
	}

	aad := webhookSecretAAD(name, field)
	sealed := c.currentKey.Seal(nonce, nonce, plaintext, aad)
	return encV1Prefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// DecodeSecret decrypts a stored encv1: webhook secret. Callers MUST zero the
// returned slice with clear(secret) immediately after use.
func (c *SecretCodec) DecodeSecret(name, field, stored string) ([]byte, error) {
	if stored == "" {
		return nil, nil
	}

	payload, ok := strings.CutPrefix(stored, encV1Prefix)
	if !ok {
		return nil, ErrInvalidSecretFormat
	}
	if c == nil || c.currentKey == nil {
		return nil, ErrMissingSecretKey
	}

	raw, err := base64.RawStdEncoding.DecodeString(payload)
	if err != nil || len(raw) < secretNonceSize+secretGCMOverhead {
		return nil, ErrSecretDecrypt
	}

	nonce := raw[:secretNonceSize]
	ciphertext := raw[secretNonceSize:]
	aad := webhookSecretAAD(name, field)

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

// ReencodeSecret checks whether an encv1: stored webhook secret was encrypted
// under a previous master key and, if so, decrypts it, re-encrypts it under the
// current persistent key with a fresh nonce, zeroes plaintext on defer, and
// returns (newStored, true, nil). Already-current values return (stored, false, nil).
func (c *SecretCodec) ReencodeSecret(name, field, stored string) (newStored string, rotated bool, err error) {
	if c == nil || !c.hasPersistentKey || c.currentKey == nil {
		return "", false, ErrMissingSecretKey
	}
	if stored == "" {
		return "", false, nil
	}

	payload, ok := strings.CutPrefix(stored, encV1Prefix)
	if !ok {
		return "", false, ErrInvalidSecretFormat
	}

	raw, err := base64.RawStdEncoding.DecodeString(payload)
	if err != nil || len(raw) < secretNonceSize+secretGCMOverhead {
		return "", false, ErrSecretDecrypt
	}

	nonce := raw[:secretNonceSize]
	ciphertext := raw[secretNonceSize:]
	aad := webhookSecretAAD(name, field)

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

		newNonce := make([]byte, secretNonceSize)
		if _, randErr := rand.Read(newNonce); randErr != nil {
			return "", false, fmt.Errorf("webhook: generate nonce: %w", randErr)
		}
		sealed := c.currentKey.Seal(newNonce, newNonce, plaintext, aad)
		return encV1Prefix + base64.RawStdEncoding.EncodeToString(sealed), true, nil
	}

	return "", false, ErrSecretDecrypt
}

func webhookSecretAAD(name, field string) []byte {
	return []byte("webhook:v1:" + name + ":" + field)
}

func deriveWebhookSecretAEAD(rawKey string) (cipher.AEAD, error) {
	ikm, err := parseSecretKey(rawKey)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)
	return deriveWebhookSecretAEADFromBytes(ikm)
}

func deriveWebhookSecretAEADFromBytes(ikm []byte) (cipher.AEAD, error) {
	subkey, err := hkdf.Key(sha256.New, ikm, nil, webhookSecretHKDFInfo, secretKeySize)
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
		if err != nil || len(decoded) != secretKeySize {
			clear(decoded)
			return nil, errors.New("invalid secret key: base64: key must decode to 32 bytes")
		}
		return decoded, nil
	}

	if hexPart, ok := strings.CutPrefix(trimmed, "hex:"); ok {
		decoded, err := hex.DecodeString(hexPart)
		if err != nil || len(decoded) != secretKeySize {
			clear(decoded)
			return nil, errors.New("invalid secret key: hex: key must decode to 32 bytes (64 hex characters)")
		}
		return decoded, nil
	}

	if len(trimmed) == secretKeySize*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == secretKeySize {
			return decoded, nil
		}
		clear(decoded)
	}

	if len(trimmed) == secretKeySize {
		return []byte(trimmed), nil
	}

	return nil, errors.New("invalid secret key: must be a base64:-encoded 32-byte key, 64-char hex key, or 32 raw bytes")
}
