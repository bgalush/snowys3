package sse_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sse"
)

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read(%d): %v", n, err)
	}
	return b
}

func newB64Key(t *testing.T) string {
	t.Helper()
	return "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
}

func newHexKey(t *testing.T) string {
	t.Helper()
	return "hex:" + hex.EncodeToString(randomBytes(t, 32))
}

func mustKeyRing(t *testing.T, persistent bool, key string, prev ...string) *sse.KeyRing {
	t.Helper()
	ring, err := sse.NewKeyRing(persistent, key, prev...)
	if err != nil {
		t.Fatalf("NewKeyRing(persistent=%v): %v", persistent, err)
	}
	return ring
}

func assertSSEErr(t *testing.T, label string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s: err = %v, want %v", label, got, want)
	}
}

func assertUnwrapDEK(t *testing.T, label string, ring *sse.KeyRing, wrapped string, prefix, wantDEK []byte, wantPrev bool) {
	t.Helper()
	got, usedPrev, err := ring.UnwrapDEK(wrapped, prefix)
	if err != nil || usedPrev != wantPrev || !bytes.Equal(got, wantDEK) {
		t.Fatalf("%s: usedPrev=%v (want %v) err=%v match=%v", label, usedPrev, wantPrev, err, bytes.Equal(got, wantDEK))
	}
	clear(got)
}

func wrapFreshDEK(t *testing.T, ring *sse.KeyRing) (dek, prefix []byte, wrapped string) {
	t.Helper()
	var err error
	if dek, err = sse.GenerateDEK(); err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	t.Cleanup(func() { clear(dek) })
	if prefix, err = sse.GenerateNoncePrefix(); err != nil {
		t.Fatalf("GenerateNoncePrefix: %v", err)
	}
	if wrapped, err = ring.WrapDEK(dek, prefix); err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	return dek, prefix, wrapped
}

func TestParseSecretKeyFormatsAndErrors(t *testing.T) {
	t.Parallel()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte('a' + (i % 26)) // printable non-whitespace for raw-32 format
	}
	b64 := "base64:" + base64.StdEncoding.EncodeToString(raw)

	for _, tc := range []struct{ name, in string }{
		{"base64 prefixed", b64},
		{"base64 with whitespace", "  " + b64 + "\n"},
		{"hex prefixed", "hex:" + hex.EncodeToString(raw)},
		{"hex bare", hex.EncodeToString(raw)},
		{"raw 32 bytes", string(raw)},
	} {
		got, err := sse.ParseSecretKey(tc.in)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("ParseSecretKey(%s) failed: err=%v", tc.name, err)
		}
		clear(got)
	}

	secretLeakProbe := "base64:bm90LTMyLWJ5dGVz"
	for _, tc := range []struct{ name, in string }{
		{"empty", ""},
		{"whitespace only", "   \t\n"},
		{"short base64", secretLeakProbe},
		{"invalid base64", "base64:!!!not-base64!!!"},
		{"short hex prefixed", "hex:deadbeef"},
		{"invalid hex prefixed", "hex:" + strings.Repeat("z", 64)},
		{"too short raw", "short-key"},
		{"64 non-hex chars", strings.Repeat("g", 64)},
	} {
		_, err := sse.ParseSecretKey(tc.in)
		assertSSEErr(t, "ParseSecretKey("+tc.name+")", err, sse.ErrInvalidSecretKey)
		if tc.in == secretLeakProbe && strings.Contains(err.Error(), "bm90LTMyLWJ5dGVz") {
			t.Fatalf("error leaked secret key material: %v", err)
		}
	}
}

func TestParseSecretKeyList(t *testing.T) {
	t.Parallel()
	k1, k2, k3 := newB64Key(t), newHexKey(t), hex.EncodeToString(randomBytes(t, 32))

	if empty, err := sse.ParseSecretKeyList("   "); err != nil || len(empty) != 0 {
		t.Fatalf("ParseSecretKeyList(whitespace) = (%v, %v), want nil, nil", empty, err)
	}
	got, err := sse.ParseSecretKeyList(k1 + " , " + k2 + "," + k3)
	if err != nil || len(got) != 3 || got[0] != k1 || got[1] != k2 || got[2] != k3 {
		t.Fatalf("ParseSecretKeyList = (%q, %v), want [%q, %q, %q]", got, err, k1, k2, k3)
	}

	for _, bad := range []string{k1 + ",", "," + k1, k1 + ",," + k2, k1 + ",bad-secret-value"} {
		_, err := sse.ParseSecretKeyList(bad)
		assertSSEErr(t, "ParseSecretKeyList("+bad+")", err, sse.ErrInvalidSecretKey)
		if strings.Contains(err.Error(), "bad-secret-value") {
			t.Fatalf("error leaked secret input: %v", err)
		}
	}
}

func TestKeyRingDisabledAndEphemeral(t *testing.T) {
	t.Parallel()
	disabled := mustKeyRing(t, false, "")
	if disabled.CanEncrypt() || disabled.HasPersistentKey() {
		t.Fatalf("disabled ring reported CanEncrypt=%v HasPersistentKey=%v", disabled.CanEncrypt(), disabled.HasPersistentKey())
	}

	dek := randomBytes(t, sse.KeySize)
	defer clear(dek)
	prefix := randomBytes(t, sse.NoncePrefixSize)

	_, wrapErr := disabled.WrapDEK(dek, prefix)
	assertSSEErr(t, "disabled.WrapDEK", wrapErr, sse.ErrMissingSecretKey)
	_, _, unwrapErr := disabled.UnwrapDEK("encv1:AAAA", prefix)
	assertSSEErr(t, "disabled.UnwrapDEK", unwrapErr, sse.ErrMissingSecretKey)
	_, _, rewrapErr := disabled.RewrapDEK("encv1:AAAA", prefix)
	assertSSEErr(t, "disabled.RewrapDEK", rewrapErr, sse.ErrMissingSecretKey)

	var nilRing *sse.KeyRing
	if nilRing.CanEncrypt() || nilRing.HasPersistentKey() || nilRing.PreviousKeyCount() != 0 {
		t.Fatal("nil KeyRing must report false/0")
	}
	_, nilWrapErr := nilRing.WrapDEK(dek, prefix)
	assertSSEErr(t, "nilRing.WrapDEK", nilWrapErr, sse.ErrMissingSecretKey)

	// Persistent requires non-empty secret key; bad keys rejected eagerly.
	for _, tc := range []struct {
		name       string
		persistent bool
		key        string
		prev       []string
		wantErr    error
	}{
		{"persistent empty", true, "", nil, sse.ErrMissingSecretKey},
		{"non-persistent bad", false, "bad-key", nil, sse.ErrInvalidSecretKey},
		{"persistent bad prev", true, newB64Key(t), []string{"bad-prev"}, sse.ErrInvalidSecretKey},
	} {
		_, err := sse.NewKeyRing(tc.persistent, tc.key, tc.prev...)
		assertSSEErr(t, "NewKeyRing("+tc.name+")", err, tc.wantErr)
	}

	// Ephemeral rings for --dev mode generate distinct random keys.
	eph1, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}
	if !eph1.CanEncrypt() || eph1.HasPersistentKey() {
		t.Fatalf("ephemeral ring CanEncrypt=%v HasPersistentKey=%v, want true/false", eph1.CanEncrypt(), eph1.HasPersistentKey())
	}
	wrapped, err := eph1.WrapDEK(dek, prefix)
	if err != nil {
		t.Fatalf("eph1.WrapDEK: %v", err)
	}
	assertUnwrapDEK(t, "eph1.UnwrapDEK", eph1, wrapped, prefix, dek, false)

	eph2, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing #2: %v", err)
	}
	_, _, err = eph2.UnwrapDEK(wrapped, prefix)
	assertSSEErr(t, "eph2.UnwrapDEK", err, sse.ErrDEKDecryptFailed)
}

func TestKeyRingWrapUnwrapAndDomainSeparation(t *testing.T) {
	t.Parallel()
	k1Raw := randomBytes(t, 32)
	k1B64 := "base64:" + base64.StdEncoding.EncodeToString(k1Raw)
	k1Hex := "hex:" + hex.EncodeToString(k1Raw)

	ring1 := mustKeyRing(t, true, k1B64)
	if !ring1.HasPersistentKey() || !ring1.CanEncrypt() {
		t.Fatal("ring1 should be persistent and able to encrypt")
	}

	dek, prefix, w1 := wrapFreshDEK(t, ring1)
	w2, err := ring1.WrapDEK(dek, prefix)
	if err != nil || !strings.HasPrefix(w1, "encv1:") || w1 == w2 {
		t.Fatalf("expected distinct encv1: ciphertexts, got %q and %q (err=%v)", w1, w2, err)
	}

	// Same key in hex: format unwraps identically.
	assertUnwrapDEK(t, "hex format unwrap", mustKeyRing(t, true, k1Hex), w1, prefix, dek, false)

	// Invalid DEK / noncePrefix lengths.
	_, err = ring1.WrapDEK(dek[:16], prefix)
	assertSSEErr(t, "WrapDEK short DEK", err, sse.ErrInvalidDEK)
	_, err = ring1.WrapDEK(dek, prefix[:4])
	assertSSEErr(t, "WrapDEK short noncePrefix", err, sse.ErrInvalidNoncePrefix)

	// HKDF domain separation check against s3auth.SecretCodec with the EXACT same master key.
	credCodec, err := s3auth.NewSecretCodec(true, k1B64)
	if err != nil {
		t.Fatalf("s3auth.NewSecretCodec: %v", err)
	}
	credWrapped, err := credCodec.EncodeSecret("AKIA1", 1, strings.Repeat("x", 32))
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}

	otherPrefix := append([]byte(nil), prefix...)
	otherPrefix[0] ^= 0x01
	for _, tc := range []struct {
		name    string
		wrapped string
		prefix  []byte
		wantErr error
	}{
		{"wrong noncePrefix AAD", w1, otherPrefix, sse.ErrDEKDecryptFailed},
		{"bad prefix plain:", "plain:foo", prefix, sse.ErrInvalidWrappedDEK},
		{"corrupt base64", "encv1:!!!", prefix, sse.ErrDEKDecryptFailed},
		{"short payload", "encv1:AAAA", prefix, sse.ErrDEKDecryptFailed},
		{"HKDF domain separation vs s3auth", credWrapped, prefix, sse.ErrDEKDecryptFailed},
	} {
		_, _, err := ring1.UnwrapDEK(tc.wrapped, tc.prefix)
		assertSSEErr(t, "UnwrapDEK("+tc.name+")", err, tc.wantErr)
	}
}

func TestKeyRingRotationAndRewrap(t *testing.T) {
	t.Parallel()
	k1B64, k2B64, k3Hex := newB64Key(t), newB64Key(t), hex.EncodeToString(randomBytes(t, 32))

	dek, prefix, w1 := wrapFreshDEK(t, mustKeyRing(t, true, k1B64))

	// Rotate k1 -> k2 -> k3 with previous keys loaded.
	ring3 := mustKeyRing(t, true, k3Hex, k2B64, k1B64)
	if ring3.PreviousKeyCount() != 2 {
		t.Fatalf("PreviousKeyCount = %d, want 2", ring3.PreviousKeyCount())
	}
	assertUnwrapDEK(t, "UnwrapDEK from prev", ring3, w1, prefix, dek, true)

	// RewrapDEK promotes k1 ciphertext onto k3; second pass is an idempotent no-op.
	rewrapped, rotated, err := ring3.RewrapDEK(w1, prefix)
	if err != nil || !rotated || rewrapped == w1 {
		t.Fatalf("RewrapDEK from k1: rotated=%v err=%v", rotated, err)
	}
	if rewrappedAgain, rotatedAgain, err := ring3.RewrapDEK(rewrapped, prefix); err != nil || rotatedAgain || rewrappedAgain != rewrapped {
		t.Fatalf("RewrapDEK second pass: rotated=%v same=%v err=%v", rotatedAgain, rewrappedAgain == rewrapped, err)
	}

	// After dropping previous keys, rewrapped DEK still unwraps under k3 alone; old w1 fails.
	ring3Only := mustKeyRing(t, true, k3Hex)
	assertUnwrapDEK(t, "ring3Only.UnwrapDEK", ring3Only, rewrapped, prefix, dek, false)
	_, _, err = ring3Only.UnwrapDEK(w1, prefix)
	assertSSEErr(t, "ring3Only.UnwrapDEK(old w1)", err, sse.ErrDEKDecryptFailed)
}

func TestEncodeDecodeNoncePrefix(t *testing.T) {
	t.Parallel()
	prefix := randomBytes(t, sse.NoncePrefixSize)
	encoded, err := sse.EncodeNoncePrefix(prefix)
	if err != nil {
		t.Fatalf("EncodeNoncePrefix: %v", err)
	}
	for _, tc := range []struct{ name, in string }{
		{"std", encoded},
		{"raw", base64.RawStdEncoding.EncodeToString(prefix)},
	} {
		decoded, err := sse.DecodeNoncePrefix(tc.in)
		if err != nil || !bytes.Equal(decoded, prefix) {
			t.Fatalf("DecodeNoncePrefix(%s) = (%x, %v), want %x", tc.name, decoded, err, prefix)
		}
	}

	_, err = sse.EncodeNoncePrefix(prefix[:4])
	assertSSEErr(t, "EncodeNoncePrefix(short)", err, sse.ErrInvalidNoncePrefix)
	for _, bad := range []string{"", "!!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		_, err := sse.DecodeNoncePrefix(bad)
		assertSSEErr(t, "DecodeNoncePrefix("+bad+")", err, sse.ErrInvalidNoncePrefix)
	}
}
