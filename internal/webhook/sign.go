package webhook

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// Standard Webhooks header names (https://www.standardwebhooks.com/).
	HeaderWebhookID        = "webhook-id"
	HeaderWebhookTimestamp = "webhook-timestamp"
	HeaderWebhookSignature = "webhook-signature"

	// StandardWebhooksSecretPrefix is the optional Standard Webhooks base64 key prefix.
	StandardWebhooksSecretPrefix = "whsec_"
	// SignatureVersionPrefix identifies Standard Webhooks v1 HMAC-SHA256 signatures.
	SignatureVersionPrefix = "v1,"
)

var (
	// ErrInvalidSecret indicates a webhook signing secret is empty or has malformed whsec_ base64.
	ErrInvalidSecret = errors.New("webhook: invalid signing secret")
	// ErrInvalidSignature indicates Standard Webhooks signature verification failed.
	ErrInvalidSignature = errors.New("webhook: invalid signature")
	// ErrTimestampOutOfRange indicates a webhook-timestamp header is outside the allowed clock skew window.
	ErrTimestampOutOfRange = errors.New("webhook: signature timestamp outside tolerance")
)

// GenerateDeliveryID returns a unique Standard Webhooks message ID ("msg_<hex>").
func GenerateDeliveryID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fallback to timestamp entropy only if OS CSPRNG fails unexpectedly.
		return fmt.Sprintf("msg_%d", time.Now().UTC().UnixNano())
	}
	return "msg_" + hex.EncodeToString(b[:])
}

// DecodeSecret decodes a Standard Webhooks signing secret.
// Secrets prefixed with "whsec_" are decoded from standard base64; all other non-empty
// secrets are returned as raw key bytes. Callers should zero the returned slice when done.
func DecodeSecret(secret []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, fmt.Errorf("%w: secret must not be empty", ErrInvalidSecret)
	}
	if bytes.HasPrefix(secret, []byte(StandardWebhooksSecretPrefix)) {
		encoded := bytes.TrimPrefix(secret, []byte(StandardWebhooksSecretPrefix))
		if len(encoded) == 0 {
			return nil, fmt.Errorf("%w: whsec_ secret payload is empty", ErrInvalidSecret)
		}
		decoded, err := base64.StdEncoding.DecodeString(string(encoded))
		if err != nil {
			// Also accept unpadded base64 for operator convenience if valid.
			decoded, err = base64.RawStdEncoding.DecodeString(string(encoded))
			if err != nil {
				return nil, fmt.Errorf("%w: invalid base64 after whsec_ prefix", ErrInvalidSecret)
			}
		}
		if len(decoded) == 0 {
			return nil, fmt.Errorf("%w: decoded whsec_ secret is empty", ErrInvalidSecret)
		}
		return decoded, nil
	}

	out := make([]byte, len(secret))
	copy(out, secret)
	return out, nil
}

// ComputeSignature computes the Standard Webhooks v1 HMAC-SHA256 signature value
// ("v1,<base64(HMAC-SHA256(key, '<id>.<timestamp>.<body>'))>").
func ComputeSignature(deliveryID string, ts time.Time, secret, body []byte) (string, error) {
	deliveryID = strings.TrimSpace(deliveryID)
	if deliveryID == "" {
		return "", fmt.Errorf("%w: delivery ID must not be empty", ErrInvalidSignature)
	}
	key, err := DecodeSecret(secret)
	if err != nil {
		return "", err
	}
	defer clear(key)

	unixSec := strconv.FormatInt(ts.UTC().Unix(), 10)
	sig := computeHMAC(key, deliveryID, unixSec, body)
	return SignatureVersionPrefix + base64.StdEncoding.EncodeToString(sig), nil
}

// SignHeaders populates the Standard Webhooks headers (webhook-id, webhook-timestamp,
// and webhook-signature) on headers.
func SignHeaders(headers http.Header, deliveryID string, ts time.Time, secret, body []byte) error {
	if headers == nil {
		return errors.New("webhook: headers must not be nil")
	}
	deliveryID = strings.TrimSpace(deliveryID)
	sig, err := ComputeSignature(deliveryID, ts, secret, body)
	if err != nil {
		return err
	}
	headers.Set(HeaderWebhookID, deliveryID)
	headers.Set(HeaderWebhookTimestamp, strconv.FormatInt(ts.UTC().Unix(), 10))
	headers.Set(HeaderWebhookSignature, sig)
	return nil
}

// VerifySignature validates Standard Webhooks HMAC-SHA256 headers against secret and body.
// If tolerance > 0, the webhook-timestamp header must be within ±tolerance of now.
// Multiple space-delimited signatures in webhook-signature are supported for secret rotation.
func VerifySignature(headers http.Header, secret, body []byte, now time.Time, tolerance time.Duration) error {
	if headers == nil {
		return fmt.Errorf("%w: missing headers", ErrInvalidSignature)
	}
	deliveryID := strings.TrimSpace(headers.Get(HeaderWebhookID))
	rawTS := strings.TrimSpace(headers.Get(HeaderWebhookTimestamp))
	rawSig := strings.TrimSpace(headers.Get(HeaderWebhookSignature))
	if deliveryID == "" || rawTS == "" || rawSig == "" {
		return fmt.Errorf("%w: missing required webhook-id, webhook-timestamp, or webhook-signature header", ErrInvalidSignature)
	}

	unixSec, err := strconv.ParseInt(rawTS, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: invalid webhook-timestamp", ErrInvalidSignature)
	}
	if tolerance > 0 {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		diff := now.UTC().Sub(time.Unix(unixSec, 0).UTC())
		if diff < 0 {
			diff = -diff
		}
		if diff > tolerance {
			return ErrTimestampOutOfRange
		}
	}

	key, err := DecodeSecret(secret)
	if err != nil {
		return err
	}
	defer clear(key)

	expected := computeHMAC(key, deliveryID, rawTS, body)
	for candidate := range strings.FieldsSeq(rawSig) {
		b64Sig, ok := strings.CutPrefix(candidate, SignatureVersionPrefix)
		if !ok || b64Sig == "" {
			continue
		}
		got, decErr := base64.StdEncoding.DecodeString(b64Sig)
		if decErr != nil {
			continue
		}
		if hmac.Equal(expected, got) {
			return nil
		}
	}
	return ErrInvalidSignature
}

// SetBearerAuth sets the Authorization: Bearer <token> header when token is non-empty.
func SetBearerAuth(headers http.Header, token string) {
	if headers == nil {
		return
	}
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return
	}
	headers.Set("Authorization", "Bearer "+trimmed)
}

// SetBearerAuthBytes sets the Authorization: Bearer <token> header from a byte slice
// so callers can keep decrypted tokens in clearable []byte buffers up to the Go
// net/http http.Header (map[string][]string) boundary.
func SetBearerAuthBytes(headers http.Header, token []byte) {
	if headers == nil {
		return
	}
	trimmed := bytes.TrimSpace(token)
	if len(trimmed) == 0 {
		return
	}
	buf := make([]byte, len("Bearer ")+len(trimmed))
	copy(buf, "Bearer ")
	copy(buf[len("Bearer "):], trimmed)
	headers.Set("Authorization", string(buf))
	clear(buf)
}

func computeHMAC(key []byte, deliveryID, unixSec string, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(deliveryID))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write([]byte(unixSec))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return mac.Sum(nil)
}
