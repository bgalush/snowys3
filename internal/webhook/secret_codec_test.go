package webhook

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func randomTestMasterKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(b)
}

func TestTargetNameAndARN(t *testing.T) {
	t.Parallel()
	valid := []string{"a", "1", "ci", "ops-alerts", "prod-siem-1", strings.Repeat("a", 63)}
	for _, name := range valid {
		if !ValidTargetName(name) {
			t.Errorf("ValidTargetName(%q) = false, want true", name)
		}
		arn := TargetARN(name)
		if arn != "arn:snowy:webhook::"+name {
			t.Errorf("TargetARN(%q) = %q", name, arn)
		}
		parsed, ok := ParseTargetARN(arn)
		if !ok || parsed != name {
			t.Errorf("ParseTargetARN(%q) = (%q, %v), want (%q, true)", arn, parsed, ok, name)
		}
	}

	invalid := []string{"", "-abc", "abc-", "ABC", "a_b", "a.b", "a/b", "a b", strings.Repeat("a", 64)}
	for _, name := range invalid {
		if ValidTargetName(name) {
			t.Errorf("ValidTargetName(%q) = true, want false", name)
		}
		if _, ok := ParseTargetARN("arn:snowy:webhook::" + name); ok {
			t.Errorf("ParseTargetARN(invalid %q) = ok, want false", name)
		}
	}
	if _, ok := ParseTargetARN("arn:aws:sns:us-east-1:123:topic"); ok {
		t.Errorf("ParseTargetARN(aws sns) = ok, want false")
	}
}

func TestSecretCodecRoundTripAADAndRotation(t *testing.T) {
	t.Parallel()
	k1 := randomTestMasterKey(t)
	k2 := randomTestMasterKey(t)
	k3 := randomTestMasterKey(t)

	c1, err := NewSecretCodec(true, k1)
	if err != nil {
		t.Fatalf("NewSecretCodec(k1): %v", err)
	}
	if !c1.HasPersistentKey() || !c1.Enabled() {
		t.Fatalf("expected persistent+enabled codec")
	}

	// Empty plaintext encodes to empty string and decodes to nil.
	emptyEnc, err := c1.EncodeSecret("ops", SecretFieldSigning, nil)
	if err != nil || emptyEnc != "" {
		t.Fatalf("EncodeSecret(empty) = (%q, %v), want ('', nil)", emptyEnc, err)
	}
	if dec, err := c1.DecodeSecret("ops", SecretFieldSigning, ""); err != nil || len(dec) != 0 {
		t.Fatalf("DecodeSecret(empty) = (%q, %v), want (nil, nil)", dec, err)
	}

	encSecret, err := c1.EncodeSecret("ops", SecretFieldSigning, []byte("whsec_c2VjcmV0"))
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}
	if !strings.HasPrefix(encSecret, "encv1:") || strings.Contains(encSecret, "whsec_c2VjcmV0") {
		t.Fatalf("unexpected encoded format: %q", encSecret)
	}

	// Same key decrypts cleanly.
	plain, err := c1.DecodeSecret("ops", SecretFieldSigning, encSecret)
	if err != nil {
		t.Fatalf("DecodeSecret(k1): %v", err)
	}
	if !bytes.Equal(plain, []byte("whsec_c2VjcmV0")) {
		t.Fatalf("decrypted = %q, want whsec_c2VjcmV0", plain)
	}
	clear(plain)

	// Cross-row or cross-field AAD tamper fails closed.
	if _, err := c1.DecodeSecret("other-target", SecretFieldSigning, encSecret); !errors.Is(err, ErrSecretDecrypt) {
		t.Fatalf("wrong target AAD err = %v, want ErrSecretDecrypt", err)
	}
	if _, err := c1.DecodeSecret("ops", SecretFieldAuthToken, encSecret); !errors.Is(err, ErrSecretDecrypt) {
		t.Fatalf("wrong field AAD err = %v, want ErrSecretDecrypt", err)
	}

	// Rotation codec (k2 current, k1 previous) decrypts k1 and re-wraps onto k2.
	cRot, err := NewSecretCodec(true, k2, k1)
	if err != nil {
		t.Fatalf("NewSecretCodec(k2, k1): %v", err)
	}
	plain2, err := cRot.DecodeSecret("ops", SecretFieldSigning, encSecret)
	if err != nil || string(plain2) != "whsec_c2VjcmV0" {
		t.Fatalf("DecodeSecret via previous key = (%q, %v)", plain2, err)
	}
	clear(plain2)

	rewrapped, rotated, err := cRot.ReencodeSecret("ops", SecretFieldSigning, encSecret)
	if err != nil || !rotated || rewrapped == encSecret {
		t.Fatalf("ReencodeSecret = (%q, %v, %v), want rotated=true", rewrapped, rotated, err)
	}

	// Second pass is a no-op (already on current key).
	same, rotated2, err := cRot.ReencodeSecret("ops", SecretFieldSigning, rewrapped)
	if err != nil || rotated2 || same != rewrapped {
		t.Fatalf("ReencodeSecret pass 2 = (%q, %v, %v), want rotated=false", same, rotated2, err)
	}

	// Dropping k1 still decrypts rewrapped secret using k2 only.
	c2Only, err := NewSecretCodec(true, k2)
	if err != nil {
		t.Fatalf("NewSecretCodec(k2): %v", err)
	}
	plain3, err := c2Only.DecodeSecret("ops", SecretFieldSigning, rewrapped)
	if err != nil || string(plain3) != "whsec_c2VjcmV0" {
		t.Fatalf("DecodeSecret(k2 only) = (%q, %v)", plain3, err)
	}
	clear(plain3)

	// Unrelated key k3 fails closed.
	c3, err := NewSecretCodec(true, k3)
	if err != nil {
		t.Fatalf("NewSecretCodec(k3): %v", err)
	}
	if _, err := c3.DecodeSecret("ops", SecretFieldSigning, rewrapped); !errors.Is(err, ErrSecretDecrypt) {
		t.Fatalf("DecodeSecret(k3) err = %v, want ErrSecretDecrypt", err)
	}
}

func TestSecretCodecDisabledAndEphemeralModes(t *testing.T) {
	t.Parallel()
	disabled, err := NewSecretCodec(false, "")
	if err != nil {
		t.Fatalf("NewSecretCodec(disabled): %v", err)
	}
	if disabled.HasPersistentKey() || disabled.Enabled() {
		t.Fatalf("disabled codec reported persistent=%v enabled=%v", disabled.HasPersistentKey(), disabled.Enabled())
	}
	if _, err := disabled.EncodeSecret("ops", SecretFieldSigning, []byte("secret")); !errors.Is(err, ErrMissingSecretKey) {
		t.Fatalf("disabled EncodeSecret err = %v, want ErrMissingSecretKey", err)
	}
	if _, err := disabled.DecodeSecret("ops", SecretFieldSigning, "encv1:AAAA"); !errors.Is(err, ErrMissingSecretKey) {
		t.Fatalf("disabled DecodeSecret err = %v, want ErrMissingSecretKey", err)
	}

	eph, err := NewEphemeralSecretCodec()
	if err != nil {
		t.Fatalf("NewEphemeralSecretCodec: %v", err)
	}
	if eph.HasPersistentKey() || !eph.Enabled() {
		t.Fatalf("ephemeral codec reported persistent=%v enabled=%v", eph.HasPersistentKey(), eph.Enabled())
	}
	enc, err := eph.EncodeSecret("dev-hook", SecretFieldAuthToken, []byte("tok-123"))
	if err != nil {
		t.Fatalf("ephemeral EncodeSecret: %v", err)
	}
	plain, err := eph.DecodeSecret("dev-hook", SecretFieldAuthToken, enc)
	if err != nil || string(plain) != "tok-123" {
		t.Fatalf("ephemeral DecodeSecret = (%q, %v)", plain, err)
	}
	clear(plain)

	// Ephemeral codec cannot participate in persistent key rotation.
	if _, _, err := eph.ReencodeSecret("dev-hook", SecretFieldAuthToken, enc); !errors.Is(err, ErrMissingSecretKey) {
		t.Fatalf("ephemeral ReencodeSecret err = %v, want ErrMissingSecretKey", err)
	}
}
