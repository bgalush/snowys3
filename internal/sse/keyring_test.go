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

func TestParseSecretKeyFormatsAndErrors(t *testing.T) {
	t.Parallel()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte('a' + (i % 26)) // printable non-whitespace for raw-32 format
	}
	b64 := "base64:" + base64.StdEncoding.EncodeToString(raw)
	hexPrefixed := "hex:" + hex.EncodeToString(raw)
	hexBare := hex.EncodeToString(raw)
	rawStr := string(raw)

	for _, tc := range []struct {
		name string
		in   string
	}{
		{name: "base64 prefixed", in: b64},
		{name: "base64 with whitespace", in: "  " + b64 + "\n"},
		{name: "hex prefixed", in: hexPrefixed},
		{name: "hex bare", in: hexBare},
		{name: "raw 32 bytes", in: rawStr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := sse.ParseSecretKey(tc.in)
			if err != nil {
				t.Fatalf("ParseSecretKey(%s): %v", tc.name, err)
			}
			defer clear(got)
			if !bytes.Equal(got, raw) {
				t.Fatalf("decoded key mismatch")
			}
		})
	}

	secretLeakProbe := "base64:bm90LTMyLWJ5dGVz"
	badCases := []struct {
		name string
		in   string
	}{
		{name: "empty", in: ""},
		{name: "whitespace only", in: "   \t\n"},
		{name: "short base64", in: secretLeakProbe},
		{name: "invalid base64", in: "base64:!!!not-base64!!!"},
		{name: "short hex prefixed", in: "hex:deadbeef"},
		{name: "invalid hex prefixed", in: "hex:" + strings.Repeat("z", 64)},
		{name: "too short raw", in: "short-key"},
		{name: "64 non-hex chars", in: strings.Repeat("g", 64)},
	}
	for _, tc := range badCases {
		t.Run("error "+tc.name, func(t *testing.T) {
			_, err := sse.ParseSecretKey(tc.in)
			if !errors.Is(err, sse.ErrInvalidSecretKey) {
				t.Fatalf("ParseSecretKey(%s) err = %v, want ErrInvalidSecretKey", tc.name, err)
			}
			if tc.in == secretLeakProbe && strings.Contains(err.Error(), "bm90LTMyLWJ5dGVz") {
				t.Fatalf("error leaked secret key material: %v", err)
			}
		})
	}
}

func TestParseSecretKeyList(t *testing.T) {
	t.Parallel()
	k1 := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	k2 := "hex:" + hex.EncodeToString(randomBytes(t, 32))
	k3 := hex.EncodeToString(randomBytes(t, 32))

	empty, err := sse.ParseSecretKeyList("   ")
	if err != nil || len(empty) != 0 {
		t.Fatalf("ParseSecretKeyList(whitespace) = (%v, %v), want nil, nil", empty, err)
	}

	got, err := sse.ParseSecretKeyList(k1 + " , " + k2 + "," + k3)
	if err != nil {
		t.Fatalf("ParseSecretKeyList valid: %v", err)
	}
	if len(got) != 3 || got[0] != k1 || got[1] != k2 || got[2] != k3 {
		t.Fatalf("ParseSecretKeyList = %q, want [%q, %q, %q]", got, k1, k2, k3)
	}

	for _, bad := range []string{
		k1 + ",",
		"," + k1,
		k1 + ",," + k2,
		k1 + ",bad-secret-value",
	} {
		_, err := sse.ParseSecretKeyList(bad)
		if !errors.Is(err, sse.ErrInvalidSecretKey) {
			t.Fatalf("ParseSecretKeyList(%q) err = %v, want ErrInvalidSecretKey", bad, err)
		}
		if strings.Contains(err.Error(), "bad-secret-value") {
			t.Fatalf("error leaked secret input: %v", err)
		}
	}
}

func TestKeyRingDisabledAndEphemeral(t *testing.T) {
	t.Parallel()
	disabled, err := sse.NewKeyRing(false, "")
	if err != nil {
		t.Fatalf("NewKeyRing(false, \"\"): %v", err)
	}
	if disabled.CanEncrypt() || disabled.HasPersistentKey() {
		t.Fatalf("disabled ring reported CanEncrypt=%v HasPersistentKey=%v", disabled.CanEncrypt(), disabled.HasPersistentKey())
	}

	dek := randomBytes(t, sse.KeySize)
	defer clear(dek)
	prefix := randomBytes(t, sse.NoncePrefixSize)

	if _, err := disabled.WrapDEK(dek, prefix); !errors.Is(err, sse.ErrMissingSecretKey) {
		t.Fatalf("disabled.WrapDEK err = %v, want ErrMissingSecretKey", err)
	}
	if _, _, err := disabled.UnwrapDEK("encv1:AAAA", prefix); !errors.Is(err, sse.ErrMissingSecretKey) {
		t.Fatalf("disabled.UnwrapDEK err = %v, want ErrMissingSecretKey", err)
	}
	if _, _, err := disabled.RewrapDEK("encv1:AAAA", prefix); !errors.Is(err, sse.ErrMissingSecretKey) {
		t.Fatalf("disabled.RewrapDEK err = %v, want ErrMissingSecretKey", err)
	}

	// Nil KeyRing also fails closed.
	var nilRing *sse.KeyRing
	if nilRing.CanEncrypt() || nilRing.HasPersistentKey() || nilRing.PreviousKeyCount() != 0 {
		t.Fatal("nil KeyRing must report false/0")
	}
	if _, err := nilRing.WrapDEK(dek, prefix); !errors.Is(err, sse.ErrMissingSecretKey) {
		t.Fatalf("nilRing.WrapDEK err = %v, want ErrMissingSecretKey", err)
	}

	// Persistent requires non-empty secret key; bad keys rejected eagerly.
	if _, err := sse.NewKeyRing(true, ""); !errors.Is(err, sse.ErrMissingSecretKey) {
		t.Fatalf("NewKeyRing(true, \"\") err = %v, want ErrMissingSecretKey", err)
	}
	if _, err := sse.NewKeyRing(false, "bad-key"); !errors.Is(err, sse.ErrInvalidSecretKey) {
		t.Fatalf("NewKeyRing(false, bad) err = %v, want ErrInvalidSecretKey", err)
	}
	if _, err := sse.NewKeyRing(true, "base64:"+base64.StdEncoding.EncodeToString(randomBytes(t, 32)), "bad-prev"); !errors.Is(err, sse.ErrInvalidSecretKey) {
		t.Fatalf("NewKeyRing(true, ok, bad-prev) err = %v, want ErrInvalidSecretKey", err)
	}

	// Ephemeral ring for --dev mode.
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
	gotDEK, usedPrev, err := eph1.UnwrapDEK(wrapped, prefix)
	if err != nil || usedPrev || !bytes.Equal(gotDEK, dek) {
		t.Fatalf("eph1.UnwrapDEK = (%x, %v, %v)", gotDEK, usedPrev, err)
	}
	clear(gotDEK)

	// Second ephemeral ring generates a distinct random key.
	eph2, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing #2: %v", err)
	}
	if _, _, err := eph2.UnwrapDEK(wrapped, prefix); !errors.Is(err, sse.ErrDEKDecryptFailed) {
		t.Fatalf("eph2.UnwrapDEK err = %v, want ErrDEKDecryptFailed", err)
	}
}

func TestKeyRingWrapUnwrapRotationAndDomainSeparation(t *testing.T) {
	t.Parallel()
	k1Raw := randomBytes(t, 32)
	k2Raw := randomBytes(t, 32)
	k3Raw := randomBytes(t, 32)

	k1B64 := "base64:" + base64.StdEncoding.EncodeToString(k1Raw)
	k1Hex := "hex:" + hex.EncodeToString(k1Raw)
	k2B64 := "base64:" + base64.StdEncoding.EncodeToString(k2Raw)
	k3Hex := hex.EncodeToString(k3Raw)

	ring1, err := sse.NewKeyRing(true, k1B64)
	if err != nil {
		t.Fatalf("NewKeyRing k1: %v", err)
	}
	if !ring1.HasPersistentKey() || !ring1.CanEncrypt() {
		t.Fatal("ring1 should be persistent and able to encrypt")
	}

	dek, err := sse.GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	defer clear(dek)
	prefix, err := sse.GenerateNoncePrefix()
	if err != nil {
		t.Fatalf("GenerateNoncePrefix: %v", err)
	}

	w1, err := ring1.WrapDEK(dek, prefix)
	if err != nil {
		t.Fatalf("WrapDEK #1: %v", err)
	}
	w2, err := ring1.WrapDEK(dek, prefix)
	if err != nil {
		t.Fatalf("WrapDEK #2: %v", err)
	}
	if !strings.HasPrefix(w1, "encv1:") || w1 == w2 {
		t.Fatalf("expected distinct encv1: ciphertexts, got %q and %q", w1, w2)
	}

	// Same key in hex: format unwraps identically.
	ring1Hex, err := sse.NewKeyRing(true, k1Hex)
	if err != nil {
		t.Fatalf("NewKeyRing k1Hex: %v", err)
	}
	unwrapped, usedPrev, err := ring1Hex.UnwrapDEK(w1, prefix)
	if err != nil || usedPrev || !bytes.Equal(unwrapped, dek) {
		t.Fatalf("UnwrapDEK via hex format failed: usedPrev=%v err=%v", usedPrev, err)
	}
	clear(unwrapped)

	// Wrong noncePrefix fails AAD verification.
	otherPrefix := append([]byte(nil), prefix...)
	otherPrefix[0] ^= 0x01
	if _, _, err := ring1.UnwrapDEK(w1, otherPrefix); !errors.Is(err, sse.ErrDEKDecryptFailed) {
		t.Fatalf("UnwrapDEK wrong noncePrefix err = %v, want ErrDEKDecryptFailed", err)
	}

	// Invalid DEK / noncePrefix lengths & corrupt wrapped values.
	if _, err := ring1.WrapDEK(dek[:16], prefix); !errors.Is(err, sse.ErrInvalidDEK) {
		t.Fatalf("WrapDEK short DEK err = %v, want ErrInvalidDEK", err)
	}
	if _, err := ring1.WrapDEK(dek, prefix[:4]); !errors.Is(err, sse.ErrInvalidNoncePrefix) {
		t.Fatalf("WrapDEK short noncePrefix err = %v, want ErrInvalidNoncePrefix", err)
	}
	if _, _, err := ring1.UnwrapDEK("plain:foo", prefix); !errors.Is(err, sse.ErrInvalidWrappedDEK) {
		t.Fatalf("UnwrapDEK bad prefix err = %v, want ErrInvalidWrappedDEK", err)
	}
	if _, _, err := ring1.UnwrapDEK("encv1:!!!", prefix); !errors.Is(err, sse.ErrDEKDecryptFailed) {
		t.Fatalf("UnwrapDEK corrupt base64 err = %v, want ErrDEKDecryptFailed", err)
	}
	if _, _, err := ring1.UnwrapDEK("encv1:AAAA", prefix); !errors.Is(err, sse.ErrDEKDecryptFailed) {
		t.Fatalf("UnwrapDEK short payload err = %v, want ErrDEKDecryptFailed", err)
	}

	// Rotate k1 -> k2 -> k3 with previous keys loaded.
	ring3, err := sse.NewKeyRing(true, k3Hex, k2B64, k1B64)
	if err != nil {
		t.Fatalf("NewKeyRing k3 with prevs: %v", err)
	}
	if ring3.PreviousKeyCount() != 2 {
		t.Fatalf("PreviousKeyCount = %d, want 2", ring3.PreviousKeyCount())
	}

	gotFromPrev, usedPrev, err := ring3.UnwrapDEK(w1, prefix)
	if err != nil || !usedPrev || !bytes.Equal(gotFromPrev, dek) {
		t.Fatalf("UnwrapDEK from previous key: usedPrev=%v err=%v", usedPrev, err)
	}
	clear(gotFromPrev)

	// RewrapDEK promotes k1 ciphertext onto k3.
	rewrapped, rotated, err := ring3.RewrapDEK(w1, prefix)
	if err != nil || !rotated || rewrapped == w1 {
		t.Fatalf("RewrapDEK from k1: rotated=%v err=%v", rotated, err)
	}

	// Calling RewrapDEK a second time is an idempotent no-op.
	rewrappedAgain, rotatedAgain, err := ring3.RewrapDEK(rewrapped, prefix)
	if err != nil || rotatedAgain || rewrappedAgain != rewrapped {
		t.Fatalf("RewrapDEK second pass: rotated=%v same=%v err=%v", rotatedAgain, rewrappedAgain == rewrapped, err)
	}

	// After dropping previous keys, rewrapped DEK still unwraps under k3 alone.
	ring3Only, err := sse.NewKeyRing(true, k3Hex)
	if err != nil {
		t.Fatalf("NewKeyRing k3 only: %v", err)
	}
	finalDEK, usedPrev, err := ring3Only.UnwrapDEK(rewrapped, prefix)
	if err != nil || usedPrev || !bytes.Equal(finalDEK, dek) {
		t.Fatalf("ring3Only.UnwrapDEK: usedPrev=%v err=%v", usedPrev, err)
	}
	clear(finalDEK)
	if _, _, err := ring3Only.UnwrapDEK(w1, prefix); !errors.Is(err, sse.ErrDEKDecryptFailed) {
		t.Fatalf("ring3Only.UnwrapDEK(old w1) err = %v, want ErrDEKDecryptFailed", err)
	}

	// HKDF domain separation check against s3auth.SecretCodec with the EXACT same master key.
	credCodec, err := s3auth.NewSecretCodec(true, k1B64)
	if err != nil {
		t.Fatalf("s3auth.NewSecretCodec: %v", err)
	}
	credWrapped, err := credCodec.EncodeSecret("AKIA1", 1, strings.Repeat("x", 32))
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}
	if _, _, err := ring1.UnwrapDEK(credWrapped, prefix); !errors.Is(err, sse.ErrDEKDecryptFailed) {
		t.Fatalf("expected HKDF domain separation to reject s3auth payload, got %v", err)
	}
}

func TestEncodeDecodeNoncePrefix(t *testing.T) {
	t.Parallel()
	prefix := randomBytes(t, sse.NoncePrefixSize)
	encoded, err := sse.EncodeNoncePrefix(prefix)
	if err != nil {
		t.Fatalf("EncodeNoncePrefix: %v", err)
	}
	decoded, err := sse.DecodeNoncePrefix(encoded)
	if err != nil || !bytes.Equal(decoded, prefix) {
		t.Fatalf("DecodeNoncePrefix(std) = (%x, %v), want %x", decoded, err, prefix)
	}

	// Raw (unpadded) base64 is also accepted.
	rawB64 := base64.RawStdEncoding.EncodeToString(prefix)
	decodedRaw, err := sse.DecodeNoncePrefix(rawB64)
	if err != nil || !bytes.Equal(decodedRaw, prefix) {
		t.Fatalf("DecodeNoncePrefix(raw) = (%x, %v), want %x", decodedRaw, err, prefix)
	}

	if _, err := sse.EncodeNoncePrefix(prefix[:4]); !errors.Is(err, sse.ErrInvalidNoncePrefix) {
		t.Fatalf("EncodeNoncePrefix(short) err = %v", err)
	}
	for _, bad := range []string{"", "!!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := sse.DecodeNoncePrefix(bad); !errors.Is(err, sse.ErrInvalidNoncePrefix) {
			t.Fatalf("DecodeNoncePrefix(%q) err = %v, want ErrInvalidNoncePrefix", bad, err)
		}
	}
}
