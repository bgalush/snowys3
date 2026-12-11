package webhook

import (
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

func mustNewCodec(t *testing.T, primary string, prev ...string) *SecretCodec {
	t.Helper()
	c, err := NewSecretCodec(true, primary, prev...)
	if err != nil {
		t.Fatalf("NewSecretCodec: %v", err)
	}
	return c
}

func mustEncode(t *testing.T, c *SecretCodec, target, field, plain string) string {
	t.Helper()
	enc, err := c.EncodeSecret(target, field, []byte(plain))
	if err != nil {
		t.Fatalf("EncodeSecret(%s/%s): %v", target, field, err)
	}
	return enc
}

func mustDecode(t *testing.T, c *SecretCodec, target, field, enc, want string) {
	t.Helper()
	plain, err := c.DecodeSecret(target, field, enc)
	if err != nil || string(plain) != want {
		t.Fatalf("DecodeSecret(%s/%s) = (%q, %v), want %q", target, field, plain, err, want)
	}
	clear(plain)
}

func TestTargetNameAndARN(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"a", "1", "ci", "ops-alerts", "prod-siem-1", strings.Repeat("a", 63)} {
		arn := TargetARN(name)
		parsed, ok := ParseTargetARN(arn)
		if !ValidTargetName(name) || arn != "arn:snowy:webhook::"+name || !ok || parsed != name {
			t.Errorf("valid target %q failed round-trip: arn=%q parsed=(%q,%v)", name, arn, parsed, ok)
		}
	}
	for _, name := range []string{"", "-abc", "abc-", "ABC", "a_b", "a.b", "a/b", "a b", strings.Repeat("a", 64)} {
		if ValidTargetName(name) {
			t.Errorf("ValidTargetName(%q) = true, want false", name)
		}
		if _, ok := ParseTargetARN("arn:snowy:webhook::" + name); ok {
			t.Errorf("ParseTargetARN(invalid %q) = ok, want false", name)
		}
	}
	if _, ok := ParseTargetARN("arn:aws:sns:us-east-1:123:topic"); ok {
		t.Error("ParseTargetARN(aws sns) = ok, want false")
	}
}

func TestSecretCodecRoundTripAADAndRotation(t *testing.T) {
	t.Parallel()
	k1, k2, k3 := randomTestMasterKey(t), randomTestMasterKey(t), randomTestMasterKey(t)
	c1 := mustNewCodec(t, k1)
	if !c1.HasPersistentKey() || !c1.Enabled() {
		t.Fatal("expected persistent+enabled codec")
	}

	// Empty plaintext encodes to empty string and decodes to nil.
	if enc := mustEncode(t, c1, "ops", SecretFieldSigning, ""); enc != "" {
		t.Fatalf("empty EncodeSecret = %q, want empty", enc)
	}
	mustDecode(t, c1, "ops", SecretFieldSigning, "", "")

	const secret = "whsec_c2VjcmV0"
	encSecret := mustEncode(t, c1, "ops", SecretFieldSigning, secret)
	if !strings.HasPrefix(encSecret, "encv1:") || strings.Contains(encSecret, secret) {
		t.Fatalf("unexpected encoded format: %q", encSecret)
	}
	mustDecode(t, c1, "ops", SecretFieldSigning, encSecret, secret)

	// Cross-row or cross-field AAD tamper fails closed.
	if _, err := c1.DecodeSecret("other-target", SecretFieldSigning, encSecret); !errors.Is(err, ErrSecretDecrypt) {
		t.Fatalf("wrong target AAD err = %v, want ErrSecretDecrypt", err)
	}
	if _, err := c1.DecodeSecret("ops", SecretFieldAuthToken, encSecret); !errors.Is(err, ErrSecretDecrypt) {
		t.Fatalf("wrong field AAD err = %v, want ErrSecretDecrypt", err)
	}

	// Rotation codec decrypts k1, re-wraps onto k2, and is idempotent on pass 2.
	cRot := mustNewCodec(t, k2, k1)
	mustDecode(t, cRot, "ops", SecretFieldSigning, encSecret, secret)

	rewrapped, rotated, err := cRot.ReencodeSecret("ops", SecretFieldSigning, encSecret)
	if err != nil || !rotated || rewrapped == encSecret {
		t.Fatalf("ReencodeSecret = (%q, %v, %v), want rotated=true", rewrapped, rotated, err)
	}
	same, rotated2, err := cRot.ReencodeSecret("ops", SecretFieldSigning, rewrapped)
	if err != nil || rotated2 || same != rewrapped {
		t.Fatalf("ReencodeSecret pass 2 = (%q, %v, %v), want rotated=false", same, rotated2, err)
	}

	// Unrelated key k3 fails closed.
	if _, err := mustNewCodec(t, k3).DecodeSecret("ops", SecretFieldSigning, rewrapped); !errors.Is(err, ErrSecretDecrypt) {
		t.Fatalf("DecodeSecret(k3) err = %v, want ErrSecretDecrypt", err)
	}
}

func TestSecretCodecDisabledAndEphemeralModes(t *testing.T) {
	t.Parallel()
	disabled, err := NewSecretCodec(false, "")
	if err != nil || disabled.HasPersistentKey() || disabled.Enabled() {
		t.Fatalf("NewSecretCodec(disabled) = (%v, %v)", disabled, err)
	}
	if _, err := disabled.EncodeSecret("ops", SecretFieldSigning, []byte("secret")); !errors.Is(err, ErrMissingSecretKey) {
		t.Fatalf("disabled EncodeSecret err = %v, want ErrMissingSecretKey", err)
	}
	if _, err := disabled.DecodeSecret("ops", SecretFieldSigning, "encv1:AAAA"); !errors.Is(err, ErrMissingSecretKey) {
		t.Fatalf("disabled DecodeSecret err = %v, want ErrMissingSecretKey", err)
	}

	eph, err := NewEphemeralSecretCodec()
	if err != nil || eph.HasPersistentKey() || !eph.Enabled() {
		t.Fatalf("NewEphemeralSecretCodec = (%v, %v)", eph, err)
	}
	enc := mustEncode(t, eph, "dev-hook", SecretFieldAuthToken, "tok-123")
	mustDecode(t, eph, "dev-hook", SecretFieldAuthToken, enc, "tok-123")
	if _, _, err := eph.ReencodeSecret("dev-hook", SecretFieldAuthToken, enc); !errors.Is(err, ErrMissingSecretKey) {
		t.Fatalf("ephemeral ReencodeSecret err = %v, want ErrMissingSecretKey", err)
	}
}
