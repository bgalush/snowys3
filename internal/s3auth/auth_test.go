package s3auth_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func openAuthTestDB(t *testing.T) (*laraveltest.Client, context.Context) {
	t.Helper()
	client := tests.New(t)
	return client, client.Context()
}

func randomKeyBytes(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func TestSecretCodecLifecycleAndRotation(t *testing.T) {
	t.Parallel()
	plainCodec, err := s3auth.NewSecretCodec(false, "")
	if err != nil {
		t.Fatalf("NewSecretCodec(false, \"\"): %v", err)
	}
	if plainCodec.HasPersistentKey() {
		t.Fatal("HasPersistentKey() = true, want false")
	}

	encodedPlain, err := plainCodec.EncodeSecret("SNOWY1", 1, "raw-secret-value")
	if err != nil {
		t.Fatalf("EncodeSecret plain: %v", err)
	}
	if encodedPlain != "plain:raw-secret-value" {
		t.Fatalf("encodedPlain = %q, want %q", encodedPlain, "plain:raw-secret-value")
	}
	decodedPlain, err := plainCodec.DecodeSecret("SNOWY1", 1, encodedPlain)
	if err != nil {
		t.Fatalf("DecodeSecret plain: %v", err)
	}
	if string(decodedPlain) != "raw-secret-value" {
		t.Fatalf("decodedPlain = %q, want %q", decodedPlain, "raw-secret-value")
	}

	// Construction validation failures.
	if _, err := s3auth.NewSecretCodec(true, ""); err == nil {
		t.Fatal("NewSecretCodec(true, \"\") succeeded, want error")
	}
	if _, err := s3auth.NewSecretCodec(true, "too-short"); err == nil {
		t.Fatal("NewSecretCodec(true, \"too-short\") succeeded, want error")
	}
	key1Raw := randomKeyBytes(t)
	key1B64 := "base64:" + base64.StdEncoding.EncodeToString(key1Raw)
	key1HexPrefix := "hex:" + hex.EncodeToString(key1Raw)
	key1HexBare := hex.EncodeToString(key1Raw)
	key1BytesStr := string(key1Raw)

	if _, err := s3auth.NewSecretCodec(false, "", "bad-prev"); err == nil {
		t.Fatal("NewSecretCodec with invalid previousKey succeeded, want error")
	}
	if _, err := s3auth.NewSecretCodec(true, key1B64, "bad-prev"); err == nil {
		t.Fatal("NewSecretCodec(true) with invalid previousKey succeeded, want error")
	}

	// Persistent AES-256-GCM mode and key-format interoperability.
	codec1, err := s3auth.NewSecretCodec(true, key1B64)
	if err != nil {
		t.Fatalf("NewSecretCodec key1B64: %v", err)
	}
	if !codec1.HasPersistentKey() {
		t.Fatal("codec1.HasPersistentKey() = false, want true")
	}

	enc1, err := codec1.EncodeSecret("SNOWYABC", 42, "super-secret-40chars")
	if err != nil {
		t.Fatalf("EncodeSecret encv1: %v", err)
	}
	if !strings.HasPrefix(enc1, "encv1:") {
		t.Fatalf("enc1 = %q, want encv1: prefix", enc1)
	}
	enc2, err := codec1.EncodeSecret("SNOWYABC", 42, "super-secret-40chars")
	if err != nil {
		t.Fatalf("EncodeSecret second call: %v", err)
	}
	if enc1 == enc2 {
		t.Fatal("expected distinct nonces to produce distinct encv1 ciphertexts")
	}

	for _, altFmt := range []struct {
		name string
		key  string
	}{
		{name: "hex_prefixed", key: key1HexPrefix},
		{name: "hex_bare", key: key1HexBare},
		{name: "raw_bytes", key: key1BytesStr},
	} {
		// Note: raw bytes containing spaces at ends would be trimmed by parseSecretKey,
		// so skip raw_bytes comparison only if leading/trailing whitespace happened randomly.
		if altFmt.name == "raw_bytes" && strings.TrimSpace(altFmt.key) != altFmt.key {
			continue
		}
		altCodec, altErr := s3auth.NewSecretCodec(true, altFmt.key)
		if altErr != nil {
			t.Fatalf("NewSecretCodec(%s): %v", altFmt.name, altErr)
		}
		got, decErr := altCodec.DecodeSecret("SNOWYABC", 42, enc1)
		if decErr != nil {
			t.Fatalf("DecodeSecret(%s): %v", altFmt.name, decErr)
		}
		if string(got) != "super-secret-40chars" {
			t.Fatalf("DecodeSecret(%s) = %q, want super-secret-40chars", altFmt.name, got)
		}
	}

	// Row AAD tamper rejection.
	if _, err := codec1.DecodeSecret("SNOWYOTHER", 42, enc1); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("DecodeSecret with wrong accessKeyID err = %v, want ErrSecretDecrypt", err)
	}
	if _, err := codec1.DecodeSecret("SNOWYABC", 99, enc1); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("DecodeSecret with wrong userID err = %v, want ErrSecretDecrypt", err)
	}

	// Corrupt ciphertext / format errors.
	if _, err := codec1.DecodeSecret("SNOWYABC", 42, "encv1:not-valid-base64!!!"); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("DecodeSecret corrupt base64 err = %v, want ErrSecretDecrypt", err)
	}
	if _, err := codec1.DecodeSecret("SNOWYABC", 42, "encv1:AAAA"); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("DecodeSecret short payload err = %v, want ErrSecretDecrypt", err)
	}
	if _, err := codec1.DecodeSecret("SNOWYABC", 42, "noprefix"); !errors.Is(err, s3auth.ErrInvalidSecretFormat) {
		t.Fatalf("DecodeSecret missing prefix err = %v, want ErrInvalidSecretFormat", err)
	}

	// Fail-closed: encv1: encountered when HasPersistentKey() == false.
	if _, err := plainCodec.DecodeSecret("SNOWYABC", 42, enc1); !errors.Is(err, s3auth.ErrMissingSecretKey) {
		t.Fatalf("plainCodec.DecodeSecret(encv1) err = %v, want ErrMissingSecretKey", err)
	}
	var nilCodec *s3auth.SecretCodec
	if _, err := nilCodec.DecodeSecret("SNOWYABC", 42, enc1); !errors.Is(err, s3auth.ErrMissingSecretKey) {
		t.Fatalf("nilCodec.DecodeSecret(encv1) err = %v, want ErrMissingSecretKey", err)
	}

	// Key rotation via previousKeys.
	key2B64 := "base64:" + base64.StdEncoding.EncodeToString(randomKeyBytes(t))
	codec2NoPrev, err := s3auth.NewSecretCodec(true, key2B64)
	if err != nil {
		t.Fatalf("NewSecretCodec key2: %v", err)
	}
	if _, err := codec2NoPrev.DecodeSecret("SNOWYABC", 42, enc1); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("codec2NoPrev.DecodeSecret(enc1) err = %v, want ErrSecretDecrypt", err)
	}
	codec2WithPrev, err := s3auth.NewSecretCodec(true, key2B64, key1B64)
	if err != nil {
		t.Fatalf("NewSecretCodec key2+prev: %v", err)
	}
	rotatedGot, err := codec2WithPrev.DecodeSecret("SNOWYABC", 42, enc1)
	if err != nil {
		t.Fatalf("codec2WithPrev.DecodeSecret(enc1): %v", err)
	}
	if string(rotatedGot) != "super-secret-40chars" {
		t.Fatalf("rotatedGot = %q, want super-secret-40chars", rotatedGot)
	}

	// Persistent codec can still decode legacy plain: entries.
	if got, err := codec2WithPrev.DecodeSecret("SNOWY1", 1, encodedPlain); err != nil || string(got) != "raw-secret-value" {
		t.Fatalf("codec2WithPrev.DecodeSecret(plain) = %q, %v", got, err)
	}

	// ReencodeSecret rotates previous-key secrets onto current key and skips already-current ones.
	reencoded, rotated, err := codec2WithPrev.ReencodeSecret("SNOWYABC", 42, enc1)
	if err != nil {
		t.Fatalf("codec2WithPrev.ReencodeSecret(enc1): %v", err)
	}
	if !rotated || reencoded == enc1 || !strings.HasPrefix(reencoded, "encv1:") {
		t.Fatalf("ReencodeSecret(enc1) = (%q, %v), want new encv1: with rotated=true", reencoded, rotated)
	}
	// After rotation, key2 alone (without previous keys) can decrypt it.
	gotAfterRotate, err := codec2NoPrev.DecodeSecret("SNOWYABC", 42, reencoded)
	if err != nil || string(gotAfterRotate) != "super-secret-40chars" {
		t.Fatalf("codec2NoPrev.DecodeSecret(reencoded) = (%q, %v), want super-secret-40chars", gotAfterRotate, err)
	}
	// Calling ReencodeSecret again on already-current ciphertext is a no-op.
	sameVal, rotatedAgain, err := codec2WithPrev.ReencodeSecret("SNOWYABC", 42, reencoded)
	if err != nil || rotatedAgain || sameVal != reencoded {
		t.Fatalf("ReencodeSecret(reencoded) = (%q, %v, %v), want unchanged with rotated=false", sameVal, rotatedAgain, err)
	}
	// ReencodeSecret upgrades legacy plain: secrets onto encv1: under the current key.
	upgradedPlain, upgraded, err := codec2WithPrev.ReencodeSecret("SNOWY1", 1, encodedPlain)
	if err != nil || !upgraded || !strings.HasPrefix(upgradedPlain, "encv1:") {
		t.Fatalf("ReencodeSecret(plain) = (%q, %v, %v), want encv1: with rotated=true", upgradedPlain, upgraded, err)
	}
	gotUpgraded, err := codec2NoPrev.DecodeSecret("SNOWY1", 1, upgradedPlain)
	if err != nil || string(gotUpgraded) != "raw-secret-value" {
		t.Fatalf("codec2NoPrev.DecodeSecret(upgradedPlain) = (%q, %v), want raw-secret-value", gotUpgraded, err)
	}
	// Unkeyed / missing-prefix / unknown-key errors.
	if _, _, err := plainCodec.ReencodeSecret("SNOWYABC", 42, enc1); !errors.Is(err, s3auth.ErrMissingSecretKey) {
		t.Fatalf("plainCodec.ReencodeSecret err = %v, want ErrMissingSecretKey", err)
	}
	if _, _, err := codec2WithPrev.ReencodeSecret("SNOWY1", 1, "unprefixed-secret"); !errors.Is(err, s3auth.ErrInvalidSecretFormat) {
		t.Fatalf("ReencodeSecret(unprefixed) err = %v, want ErrInvalidSecretFormat", err)
	}
	if _, _, err := codec2NoPrev.ReencodeSecret("SNOWYABC", 42, enc1); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("codec2NoPrev.ReencodeSecret(enc1) err = %v, want ErrSecretDecrypt", err)
	}

	// Session token encryption: distinct HKDF subkey + AAD, plain fallback, fail-closed, and upgrade/rotation.
	plainTok, err := plainCodec.EncodeSessionToken("SNOWYABC", 42, "raw-session-token")
	if err != nil || plainTok != "plain:raw-session-token" {
		t.Fatalf("plainCodec.EncodeSessionToken = (%q, %v), want plain:raw-session-token", plainTok, err)
	}
	encTok1, err := codec1.EncodeSessionToken("SNOWYABC", 42, "sts-secret-token")
	if err != nil || !strings.HasPrefix(encTok1, "encv1:") {
		t.Fatalf("codec1.EncodeSessionToken = (%q, %v), want encv1:", encTok1, err)
	}
	// Cross-field swap between secret_access_key and session_token MUST fail GCM authentication.
	if _, err := codec1.DecodeSessionToken("SNOWYABC", 42, enc1); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("DecodeSessionToken(secret ciphertext) err = %v, want ErrSecretDecrypt", err)
	}
	if _, err := codec1.DecodeSecret("SNOWYABC", 42, encTok1); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("DecodeSecret(session token ciphertext) err = %v, want ErrSecretDecrypt", err)
	}
	// Row-bound AAD prevents swapping session_token across access keys or users.
	if _, err := codec1.DecodeSessionToken("SNOWYOTHER", 42, encTok1); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("DecodeSessionToken wrong accessKey err = %v, want ErrSecretDecrypt", err)
	}
	if _, err := codec1.DecodeSessionToken("SNOWYABC", 99, encTok1); !errors.Is(err, s3auth.ErrSecretDecrypt) {
		t.Fatalf("DecodeSessionToken wrong userID err = %v, want ErrSecretDecrypt", err)
	}
	// Unkeyed codec fails closed on encv1: session tokens.
	if _, err := plainCodec.DecodeSessionToken("SNOWYABC", 42, encTok1); !errors.Is(err, s3auth.ErrMissingSecretKey) {
		t.Fatalf("plainCodec.DecodeSessionToken(encTok1) err = %v, want ErrMissingSecretKey", err)
	}
	// ReencodeSessionToken rotates previous-key tokens and upgrades plain: tokens.
	rotTok, tokRotated, err := codec2WithPrev.ReencodeSessionToken("SNOWYABC", 42, encTok1)
	if err != nil || !tokRotated || !strings.HasPrefix(rotTok, "encv1:") {
		t.Fatalf("ReencodeSessionToken(encTok1) = (%q, %v, %v), want rotated encv1:", rotTok, tokRotated, err)
	}
	gotTok, err := codec2NoPrev.DecodeSessionToken("SNOWYABC", 42, rotTok)
	if err != nil || string(gotTok) != "sts-secret-token" {
		t.Fatalf("codec2NoPrev.DecodeSessionToken(rotTok) = (%q, %v), want sts-secret-token", gotTok, err)
	}
	if sameTok, again, err := codec2NoPrev.ReencodeSessionToken("SNOWYABC", 42, rotTok); err != nil || again || sameTok != rotTok {
		t.Fatalf("ReencodeSessionToken idempotent = (%q, %v, %v)", sameTok, again, err)
	}
	upgTok, tokUpg, err := codec2NoPrev.ReencodeSessionToken("SNOWYABC", 42, plainTok)
	if err != nil || !tokUpg || !strings.HasPrefix(upgTok, "encv1:") {
		t.Fatalf("ReencodeSessionToken(plainTok) = (%q, %v, %v), want upgraded encv1:", upgTok, tokUpg, err)
	}
	gotUpgTok, err := codec2NoPrev.DecodeSessionToken("SNOWYABC", 42, upgTok)
	if err != nil || string(gotUpgTok) != "raw-session-token" {
		t.Fatalf("codec2NoPrev.DecodeSessionToken(upgTok) = (%q, %v), want raw-session-token", gotUpgTok, err)
	}
	// Legacy bare (unprefixed) session_token remains decodable and upgrades cleanly to encv1:.
	gotBareTok, err := codec2NoPrev.DecodeSessionToken("SNOWYABC", 42, "legacy-bare-sts-token")
	if err != nil || string(gotBareTok) != "legacy-bare-sts-token" {
		t.Fatalf("DecodeSessionToken(bare) = (%q, %v), want legacy-bare-sts-token", gotBareTok, err)
	}
	upgBare, bareUpg, err := codec2NoPrev.ReencodeSessionToken("SNOWYABC", 42, "legacy-bare-sts-token")
	if err != nil || !bareUpg || !strings.HasPrefix(upgBare, "encv1:") {
		t.Fatalf("ReencodeSessionToken(bare) = (%q, %v, %v), want upgraded encv1:", upgBare, bareUpg, err)
	}
	gotUpgBare, err := codec2NoPrev.DecodeSessionToken("SNOWYABC", 42, upgBare)
	if err != nil || string(gotUpgBare) != "legacy-bare-sts-token" {
		t.Fatalf("DecodeSessionToken(upgBare) = (%q, %v), want legacy-bare-sts-token", gotUpgBare, err)
	}
}

func TestLookupCredentialAndSessionToken(t *testing.T) {
	t.Parallel()
	client, ctx := openAuthTestDB(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	client.TravelTo(now)

	codec, err := s3auth.NewSecretCodec(true, "base64:"+base64.StdEncoding.EncodeToString(randomKeyBytes(t)))
	if err != nil {
		t.Fatalf("NewSecretCodec: %v", err)
	}

	activeUser := models.User{Username: "alice", Kind: models.KindHuman, Role: models.RoleMember}
	if err := model.Create(ctx, &activeUser); err != nil {
		t.Fatalf("create activeUser: %v", err)
	}
	disabledUser := models.User{
		Username:   "bob",
		Kind:       models.KindHuman,
		Role:       models.RoleMember,
		DisabledAt: new(now.Add(-time.Hour)),
	}
	if err := model.Create(ctx, &disabledUser); err != nil {
		t.Fatalf("create disabledUser: %v", err)
	}

	encSecret, err := codec.EncodeSecret("SNOWYALICE000001", activeUser.ID, "secret-alice")
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}
	sessTok, err := codec.EncodeSessionToken("SNOWYALICE000001", activeUser.ID, "sts-token-123")
	if err != nil {
		t.Fatalf("EncodeSessionToken: %v", err)
	}
	if !strings.HasPrefix(sessTok, "encv1:") {
		t.Fatalf("EncodeSessionToken = %q, want encv1: prefix", sessTok)
	}
	activeCred := models.S3Credential{
		UserID:          activeUser.ID,
		Name:            "active",
		AccessKeyID:     "SNOWYALICE000001",
		SecretAccessKey: encSecret,
		SessionToken:    &sessTok,
		Grants:          models.CredentialGrants{Inherit: true},
		ExpiresAt:       new(now.Add(time.Hour)),
	}
	if err := model.Create(ctx, &activeCred); err != nil {
		t.Fatalf("create activeCred: %v", err)
	}

	expiredCred := models.S3Credential{
		UserID:          activeUser.ID,
		Name:            "expired",
		AccessKeyID:     "SNOWYEXPIRED0001",
		SecretAccessKey: "plain:sec",
		Grants:          models.CredentialGrants{Inherit: true},
		ExpiresAt:       new(now), // boundary: !ExpiresAt.After(now) -> expired
	}
	if err := model.Create(ctx, &expiredCred); err != nil {
		t.Fatalf("create expiredCred: %v", err)
	}

	disabledOwnerCred := models.S3Credential{
		UserID:          disabledUser.ID,
		Name:            "disabled-owner",
		AccessKeyID:     "SNOWYDISABLED001",
		SecretAccessKey: "plain:sec",
		Grants:          models.CredentialGrants{Inherit: true},
	}
	if err := model.Create(ctx, &disabledOwnerCred); err != nil {
		t.Fatalf("create disabledOwnerCred: %v", err)
	}

	if _, err := s3auth.LookupCredential(ctx, codec, "SNOWYUNKNOWN0001"); !errors.Is(err, s3auth.ErrInvalidAccessKeyID) {
		t.Fatalf("unknown access key err = %v, want ErrInvalidAccessKeyID", err)
	}
	if _, err := s3auth.LookupCredential(ctx, codec, "SNOWYEXPIRED0001"); !errors.Is(err, s3auth.ErrExpiredToken) {
		t.Fatalf("expired cred err = %v, want ErrExpiredToken", err)
	}
	if _, err := s3auth.LookupCredential(ctx, codec, "SNOWYDISABLED001"); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("disabled owner err = %v, want ErrAccessDenied", err)
	}

	loaded, err := s3auth.LookupCredential(ctx, codec, "SNOWYALICE000001")
	if err != nil {
		t.Fatalf("LookupCredential active: %v", err)
	}
	sec, err := loaded.DecodeSecret()
	if err != nil {
		t.Fatalf("loaded.DecodeSecret: %v", err)
	}
	if string(sec) != "secret-alice" {
		t.Fatalf("loaded secret = %q, want secret-alice", sec)
	}

	// Session token verification.
	if err := loaded.VerifySessionToken("sts-token-123"); err != nil {
		t.Fatalf("VerifySessionToken valid: %v", err)
	}
	if err := loaded.VerifySessionToken(""); !errors.Is(err, s3auth.ErrInvalidToken) {
		t.Fatalf("VerifySessionToken missing err = %v, want ErrInvalidToken", err)
	}
	if err := loaded.VerifySessionToken("wrong"); !errors.Is(err, s3auth.ErrInvalidToken) {
		t.Fatalf("VerifySessionToken wrong err = %v, want ErrInvalidToken", err)
	}
	// Fail closed when verifying an encv1: session token with an unkeyed codec.
	unkeyedCodec, err := s3auth.NewSecretCodec(false, "")
	if err != nil {
		t.Fatalf("NewSecretCodec unkeyed: %v", err)
	}
	unkeyedCred := s3auth.NewCredential(loaded.Model, loaded.Owner, unkeyedCodec)
	if err := unkeyedCred.VerifySessionToken("sts-token-123"); !errors.Is(err, s3auth.ErrMissingSecretKey) {
		t.Fatalf("unkeyed VerifySessionToken err = %v, want ErrMissingSecretKey", err)
	}

	// Long-term key must reject any X-Amz-Security-Token.
	longTerm := s3auth.NewCredential(expiredCred, activeUser, codec)
	if err := longTerm.VerifySessionToken(""); err != nil {
		t.Fatalf("longTerm.VerifySessionToken(\"\"): %v", err)
	}
	if err := longTerm.VerifySessionToken("unexpected"); !errors.Is(err, s3auth.ErrInvalidToken) {
		t.Fatalf("longTerm.VerifySessionToken(unexpected) err = %v, want ErrInvalidToken", err)
	}
}

func TestAuthorizeCapabilityMatrixAndFilterListBuckets(t *testing.T) {
	t.Parallel()
	_, ctx := openAuthTestDB(t)
	now := time.Now().UTC()

	admin := models.User{Username: "admin1", Kind: models.KindHuman, Role: models.RoleAdmin}
	member := models.User{Username: "member1", Kind: models.KindHuman, Role: models.RoleMember}
	auditor := models.User{Username: "auditor1", Kind: models.KindService, Role: models.RoleAuditor}
	for _, u := range []*models.User{&admin, &member, &auditor} {
		if err := model.Create(ctx, u); err != nil {
			t.Fatalf("create user %s: %v", u.Username, err)
		}
	}

	// Insert buckets directly so bucket_grants FKs are valid.
	insertBucket := func(name string, ownerID *int64, anon storage.AnonymousAccess) storage.Bucket {
		if err := db.Table("buckets").Insert(ctx, db.Values{
			"name":             name,
			"storage_type":     "cas",
			"owner_id":         ownerID,
			"anonymous_access": string(anon),
			"created_at":       now,
			"updated_at":       now,
		}); err != nil {
			t.Fatalf("insert bucket %s: %v", name, err)
		}
		id, err := db.SelectOne[int64](ctx, "SELECT id FROM buckets WHERE name = ?", name)
		if err != nil {
			t.Fatalf("select bucket id %s: %v", name, err)
		}
		return storage.Bucket{ID: id, Name: name, StorageType: storage.StorageCAS, OwnerID: ownerID, AnonymousAccess: anon}
	}

	ownedBucket := insertBucket("member-owned", &member.ID, storage.AccessPrivate)
	sharedBucket := insertBucket("shared", &admin.ID, storage.AccessPrivate)
	publicBucket := insertBucket("public-bkt", &admin.ID, storage.AccessPublic)
	backupsBucket := insertBucket("backups", &admin.ID, storage.AccessPrivate)

	// Member gets [read, list] on sharedBucket; auditor gets [read] on sharedBucket.
	memberGrant := models.BucketGrant{
		BucketID:    sharedBucket.ID,
		UserID:      member.ID,
		Permissions: db.NewJSON([]models.GrantPermission{models.PermRead, models.PermList}),
	}
	if err := model.Create(ctx, &memberGrant); err != nil {
		t.Fatalf("create memberGrant: %v", err)
	}
	auditorGrant := models.BucketGrant{
		BucketID:    sharedBucket.ID,
		UserID:      auditor.ID,
		Permissions: db.NewJSON([]models.GrantPermission{models.PermRead}),
	}
	if err := model.Create(ctx, &auditorGrant); err != nil {
		t.Fatalf("create auditorGrant: %v", err)
	}

	codec, _ := s3auth.NewSecretCodec(false, "")

	// Nil guards.
	if err := s3auth.Authorize(ctx, nil, &ownedBucket, s3auth.AuthzRequest{Action: models.PermRead}); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("Authorize(nil cred) err = %v, want ErrAccessDenied", err)
	}
	adminInherit := s3auth.NewCredential(models.S3Credential{Grants: models.CredentialGrants{Inherit: true}}, admin, codec)
	if err := s3auth.Authorize(ctx, adminInherit, nil, s3auth.AuthzRequest{Action: models.PermRead}); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("Authorize(nil bucket) err = %v, want ErrAccessDenied", err)
	}

	// Restic backup credential on admin: read/write/list anywhere, delete only under locks/.
	resticCred := s3auth.NewCredential(models.S3Credential{
		UserID: admin.ID,
		Grants: models.CredentialGrants{Rules: []models.CredentialGrant{
			{Bucket: "backups", KeyPrefix: "", Actions: []models.GrantPermission{models.PermRead, models.PermWrite, models.PermList}},
			{Bucket: "backups", KeyPrefix: "locks/", Actions: []models.GrantPermission{models.PermDelete}},
		}},
	}, admin, codec)
	if err := s3auth.Authorize(ctx, resticCred, &backupsBucket, s3auth.AuthzRequest{Action: models.PermWrite, Key: "snapshots/s1"}); err != nil {
		t.Fatalf("restic write snapshots/s1: %v", err)
	}
	if err := s3auth.Authorize(ctx, resticCred, &backupsBucket, s3auth.AuthzRequest{Action: models.PermDelete, Key: "locks/l1"}); err != nil {
		t.Fatalf("restic delete locks/l1: %v", err)
	}
	if err := s3auth.Authorize(ctx, resticCred, &backupsBucket, s3auth.AuthzRequest{Action: models.PermDelete, Key: "snapshots/s1"}); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("restic delete snapshots/s1 err = %v, want ErrAccessDenied", err)
	}

	// Prefix-scoped list on sharedBucket for member.
	teamACred := s3auth.NewCredential(models.S3Credential{
		UserID: member.ID,
		Grants: models.CredentialGrants{Rules: []models.CredentialGrant{
			{Bucket: "shared", KeyPrefix: "team-a/", Actions: []models.GrantPermission{models.PermRead, models.PermList, models.PermWrite}},
		}},
	}, member, codec)
	if err := s3auth.Authorize(ctx, teamACred, &sharedBucket, s3auth.AuthzRequest{Action: models.PermList, Key: "team-a/", IsList: true}); err != nil {
		t.Fatalf("list team-a/: %v", err)
	}
	if err := s3auth.Authorize(ctx, teamACred, &sharedBucket, s3auth.AuthzRequest{Action: models.PermList, Key: "team-a/2026/", IsList: true}); err != nil {
		t.Fatalf("list team-a/2026/: %v", err)
	}
	if err := s3auth.Authorize(ctx, teamACred, &sharedBucket, s3auth.AuthzRequest{Action: models.PermList, Key: "", IsList: true}); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("list empty prefix err = %v, want ErrAccessDenied", err)
	}
	// Intersection check: cred grants PermWrite on sharedBucket, but member's BucketGrant lacks PermWrite -> denied!
	if err := s3auth.Authorize(ctx, teamACred, &sharedBucket, s3auth.AuthzRequest{Action: models.PermWrite, Key: "team-a/file.txt"}); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("cred write without owner grant err = %v, want ErrAccessDenied", err)
	}

	// Authenticated auditor without bucket_grants is denied even on AccessPublic bucket.
	auditorInherit := s3auth.NewCredential(models.S3Credential{UserID: auditor.ID, Grants: models.CredentialGrants{Inherit: true}}, auditor, codec)
	if err := s3auth.Authorize(ctx, auditorInherit, &publicBucket, s3auth.AuthzRequest{Action: models.PermRead, Key: "a.txt"}); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("auditor on public bucket without grant err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.Authorize(ctx, auditorInherit, &sharedBucket, s3auth.AuthzRequest{Action: models.PermRead, Key: "a.txt"}); err != nil {
		t.Fatalf("auditor read on sharedBucket with grant: %v", err)
	}

	// Member owning bucket gets all 5 permissions when credential inherits.
	memberInherit := s3auth.NewCredential(models.S3Credential{UserID: member.ID, Grants: models.CredentialGrants{Inherit: true}}, member, codec)
	for _, act := range models.AllGrantPermissions() {
		if err := s3auth.Authorize(ctx, memberInherit, &ownedBucket, s3auth.AuthzRequest{Action: act, Key: "k"}); err != nil {
			t.Fatalf("memberInherit on ownedBucket (%s): %v", act, err)
		}
	}

	// AuthorizeAnonymous checks.
	if err := s3auth.AuthorizeAnonymous(&ownedBucket, storage.AccessDownload); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("anon on private bucket err = %v, want ErrAccessDenied", err)
	}
	dlBucket := storage.Bucket{AnonymousAccess: storage.AccessDownload}
	if err := s3auth.AuthorizeAnonymous(&dlBucket, storage.AccessDownload); err != nil {
		t.Fatalf("anon download on AccessDownload: %v", err)
	}
	if err := s3auth.AuthorizeAnonymous(&dlBucket, storage.AccessPublic); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("anon list on AccessDownload err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.AuthorizeAnonymous(&publicBucket, storage.AccessPublic); err != nil {
		t.Fatalf("anon public on AccessPublic: %v", err)
	}
	restrictedPublic := publicBucket
	restrictedPublic.PublicAccessBlock = &storage.PublicAccessBlock{RestrictPublicBuckets: true}
	if err := s3auth.AuthorizeAnonymous(&restrictedPublic, storage.AccessDownload); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("anon download on RestrictPublicBuckets err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.AuthorizeAnonymous(&restrictedPublic, storage.AccessPublic); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("anon public on RestrictPublicBuckets err = %v, want ErrAccessDenied", err)
	}
	restrictedDL := dlBucket
	restrictedDL.PublicAccessBlock = &storage.PublicAccessBlock{RestrictPublicBuckets: true}
	if err := s3auth.AuthorizeAnonymous(&restrictedDL, storage.AccessDownload); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("anon download on AccessDownload + RestrictPublicBuckets err = %v, want ErrAccessDenied", err)
	}
	// Authenticated owner remains unaffected by RestrictPublicBuckets.
	restrictedOwned := ownedBucket
	restrictedOwned.AnonymousAccess = storage.AccessPublic
	restrictedOwned.PublicAccessBlock = &storage.PublicAccessBlock{RestrictPublicBuckets: true}
	if err := s3auth.Authorize(ctx, memberInherit, &restrictedOwned, s3auth.AuthzRequest{Action: models.PermRead, Key: "k"}); err != nil {
		t.Fatalf("owner authz on RestrictPublicBuckets bucket: %v", err)
	}

	// CanCreateBucket / CanDeleteBucket checks.
	if err := s3auth.CanCreateBucket(ctx, memberInherit, false); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("member create bucket disallowed err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.CanCreateBucket(ctx, memberInherit, true); err != nil {
		t.Fatalf("member create bucket allowed: %v", err)
	}
	if err := s3auth.CanCreateBucket(ctx, auditorInherit, true); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("auditor create bucket err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.CanCreateBucket(ctx, resticCred, true); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("bucket-scoped cred create bucket err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.CanDeleteBucket(ctx, memberInherit, &ownedBucket); err != nil {
		t.Fatalf("member delete owned bucket: %v", err)
	}
	if err := s3auth.CanDeleteBucket(ctx, memberInherit, &sharedBucket); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("member delete non-owned bucket err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.CanDeleteBucket(ctx, adminInherit, &sharedBucket); err != nil {
		t.Fatalf("admin delete bucket: %v", err)
	}
	// Prefix-scoped grants must NOT authorize bucket creation or deletion.
	if err := s3auth.CanDeleteBucket(ctx, resticCred, &backupsBucket); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("prefix-scoped delete grant must not allow CanDeleteBucket: got %v, want ErrAccessDenied", err)
	}
	unscopedDeleteCred := s3auth.NewCredential(models.S3Credential{
		UserID: admin.ID,
		Grants: models.CredentialGrants{Rules: []models.CredentialGrant{
			{Bucket: "backups", KeyPrefix: "", Actions: []models.GrantPermission{models.PermDelete}},
		}},
	}, admin, codec)
	if err := s3auth.CanDeleteBucket(ctx, unscopedDeleteCred, &backupsBucket); err != nil {
		t.Fatalf("unscoped bucket delete grant should allow CanDeleteBucket: %v", err)
	}
	prefixWildcardCred := s3auth.NewCredential(models.S3Credential{
		UserID: admin.ID,
		Grants: models.CredentialGrants{Rules: []models.CredentialGrant{
			{Bucket: "*", KeyPrefix: "tmp/", Actions: []models.GrantPermission{models.PermWrite, models.PermManage, models.PermDelete}},
		}},
	}, admin, codec)
	if err := s3auth.CanCreateBucket(ctx, prefixWildcardCred, true); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("prefix-scoped wildcard grant must not allow CanCreateBucket: got %v, want ErrAccessDenied", err)
	}
	if err := s3auth.CanDeleteBucket(ctx, prefixWildcardCred, &backupsBucket); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("prefix-scoped wildcard grant must not allow CanDeleteBucket: got %v, want ErrAccessDenied", err)
	}
	unscopedWildcardCred := s3auth.NewCredential(models.S3Credential{
		UserID: admin.ID,
		Grants: models.CredentialGrants{Rules: []models.CredentialGrant{
			{Bucket: "*", KeyPrefix: "", Actions: []models.GrantPermission{models.PermWrite}},
		}},
	}, admin, codec)
	if err := s3auth.CanCreateBucket(ctx, unscopedWildcardCred, true); err != nil {
		t.Fatalf("unscoped wildcard write grant should allow CanCreateBucket: %v", err)
	}

	// CanManageBucketConfig checks (admin or bucket owner only; never collaborators or auditors).
	if err := s3auth.CanManageBucketConfig(ctx, adminInherit, &sharedBucket); err != nil {
		t.Fatalf("admin CanManageBucketConfig: %v", err)
	}
	if err := s3auth.CanManageBucketConfig(ctx, memberInherit, &ownedBucket); err != nil {
		t.Fatalf("owner CanManageBucketConfig: %v", err)
	}
	if err := s3auth.CanManageBucketConfig(ctx, memberInherit, &sharedBucket); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("non-owner collaborator CanManageBucketConfig err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.CanManageBucketConfig(ctx, auditorInherit, &sharedBucket); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("auditor CanManageBucketConfig err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.CanManageBucketConfig(ctx, prefixWildcardCred, &backupsBucket); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("prefix-scoped cred CanManageBucketConfig err = %v, want ErrAccessDenied", err)
	}
	if err := s3auth.CanManageBucketConfig(ctx, unscopedDeleteCred, &backupsBucket); !errors.Is(err, s3auth.ErrAccessDenied) {
		t.Fatalf("delete-only cred CanManageBucketConfig err = %v, want ErrAccessDenied", err)
	}
	unscopedManageCred := s3auth.NewCredential(models.S3Credential{
		UserID: admin.ID,
		Grants: models.CredentialGrants{Rules: []models.CredentialGrant{
			{Bucket: "backups", KeyPrefix: "", Actions: []models.GrantPermission{models.PermManage}},
		}},
	}, admin, codec)
	if err := s3auth.CanManageBucketConfig(ctx, unscopedManageCred, &backupsBucket); err != nil {
		t.Fatalf("unscoped manage cred CanManageBucketConfig: %v", err)
	}

	// FilterListBuckets checks.
	allBuckets := []storage.Bucket{ownedBucket, sharedBucket, publicBucket, backupsBucket}
	adminVisible, err := s3auth.FilterListBuckets(ctx, resticCred, allBuckets)
	if err != nil {
		t.Fatalf("FilterListBuckets resticCred: %v", err)
	}
	if len(adminVisible) != 1 || adminVisible[0].Name != "backups" {
		t.Fatalf("resticCred visible = %+v, want [backups]", adminVisible)
	}

	memberVisible, err := s3auth.FilterListBuckets(ctx, memberInherit, allBuckets)
	if err != nil {
		t.Fatalf("FilterListBuckets memberInherit: %v", err)
	}
	if len(memberVisible) != 2 || memberVisible[0].Name != "member-owned" || memberVisible[1].Name != "shared" {
		t.Fatalf("memberInherit visible = %+v, want [member-owned, shared]", memberVisible)
	}

	// Write-only cred on sharedBucket where member only has [read, list] -> intersection is empty -> 0 buckets.
	disjointCred := s3auth.NewCredential(models.S3Credential{
		UserID: member.ID,
		Grants: models.CredentialGrants{Rules: []models.CredentialGrant{
			{Bucket: "shared", Actions: []models.GrantPermission{models.PermWrite}},
		}},
	}, member, codec)
	disjointVisible, err := s3auth.FilterListBuckets(ctx, disjointCred, allBuckets)
	if err != nil {
		t.Fatalf("FilterListBuckets disjointCred: %v", err)
	}
	if len(disjointVisible) != 0 {
		t.Fatalf("disjointCred visible = %+v, want empty", disjointVisible)
	}
}

func TestCredentialGrantsAndPolicies(t *testing.T) {
	t.Parallel()
	// ParseCredentialGrants & DB Value/Scan/JSON round-trip.
	inherit, err := models.ParseCredentialGrants("inherit")
	if err != nil || !inherit.Inherit {
		t.Fatalf("ParseCredentialGrants(\"inherit\") = %+v, %v", inherit, err)
	}
	if b, err := json.Marshal(inherit); err != nil || string(b) != `"inherit"` {
		t.Fatalf("Marshal inherit = %s, %v", b, err)
	}

	scoped, err := models.ParseCredentialGrants([]any{
		map[string]any{
			"bucket":     "photos",
			"key_prefix": "2026/",
			"actions":    []any{"read", "list", "read"},
		},
	})
	if err != nil {
		t.Fatalf("ParseCredentialGrants scoped: %v", err)
	}
	if scoped.Inherit || len(scoped.Rules) != 1 || len(scoped.Rules[0].Actions) != 2 {
		t.Fatalf("unexpected scoped grants: %+v", scoped)
	}
	val, err := scoped.Value()
	if err != nil {
		t.Fatalf("scoped.Value: %v", err)
	}
	var scanned models.CredentialGrants
	if err := scanned.Scan(val); err != nil {
		t.Fatalf("scanned.Scan: %v", err)
	}
	if scanned.Inherit || len(scanned.Rules) != 1 || scanned.Rules[0].Bucket != "photos" {
		t.Fatalf("scanned = %+v", scanned)
	}

	for _, bad := range []any{
		nil,
		"all",
		[]any{},
		[]any{map[string]any{"bucket": "INVALID_BUCKET", "actions": []any{"read"}}},
		[]any{map[string]any{"bucket": "snowy", "actions": []any{"read"}}},
		[]any{map[string]any{"bucket": "*", "key_prefix": "bad\x00key", "actions": []any{"read"}}},
		[]any{map[string]any{"bucket": "*", "actions": []any{}}},
		[]any{map[string]any{"bucket": "*", "actions": []any{"admin"}}},
	} {
		if _, err := models.ParseCredentialGrants(bad); err == nil {
			t.Fatalf("ParseCredentialGrants(%#v) succeeded, want error", bad)
		}
	}

	// Direct RBAC policy sanity checks.
	admin := &models.User{ID: 1, Role: models.RoleAdmin}
	member := &models.User{ID: 2, Role: models.RoleMember}
	other := &models.User{ID: 3, Role: models.RoleMember}
	auditor := &models.User{ID: 4, Role: models.RoleAuditor}
	ctx := context.Background()

	if ok, _ := auth.Allows(ctx, auditor, models.ViewAnyUser()); !ok {
		t.Fatal("auditor should satisfy ViewAnyUser")
	}
	if ok, _ := auth.Allows(ctx, member, models.ViewAnyUser()); ok {
		t.Fatal("member should not satisfy ViewAnyUser")
	}
	if ok, _ := auth.Allows(ctx, member, models.ViewUser(member)); !ok {
		t.Fatal("member should satisfy ViewUser(self)")
	}
	if ok, _ := auth.Allows(ctx, member, models.ViewUser(other)); ok {
		t.Fatal("member should not satisfy ViewUser(other)")
	}
	if ok, _ := auth.Allows(ctx, auditor, models.ViewTokensForUser(auditor.ID)); !ok {
		t.Fatal("auditor should satisfy ViewTokensForUser(self)")
	}
	if ok, _ := auth.Allows(ctx, auditor, models.CreateTokenForUser(auditor.ID)); ok {
		t.Fatal("auditor should not satisfy CreateTokenForUser")
	}
	if ok, _ := auth.Allows(ctx, auditor, models.ManageToken(&models.APIToken{UserID: auditor.ID})); ok {
		t.Fatal("auditor should not satisfy ManageToken")
	}
	if ok, _ := auth.Allows(ctx, member, models.CreateTokenForUser(member.ID)); !ok {
		t.Fatal("member should satisfy CreateTokenForUser(self)")
	}
	if ok, _ := auth.Allows(ctx, member, models.ManageToken(&models.APIToken{UserID: member.ID})); !ok {
		t.Fatal("member should satisfy ManageToken(self)")
	}
	if ok, _ := auth.Allows(ctx, auditor, models.CreateKeyForUser(auditor.ID)); ok {
		t.Fatal("auditor should not satisfy CreateKeyForUser")
	}
	if ok, _ := auth.Allows(ctx, member, models.CreateKeyForUser(member.ID)); !ok {
		t.Fatal("member should satisfy CreateKeyForUser(self)")
	}
	if ok, _ := auth.Allows(ctx, admin, models.ManageKey(&models.S3Credential{UserID: member.ID})); !ok {
		t.Fatal("admin should satisfy ManageKey for any user")
	}

	// Verify factories work end-to-end with laraveltest.Client.
	client := tests.New(t)
	fAdmin := client.Create(factories.Admin)
	fService := client.Create(factories.ServiceUser)
	fAuditor := client.Create(factories.Auditor)
	fDisabled := client.Create(factories.DisabledUser)
	fTok := client.Create(factories.APIToken)
	fCred := client.Create(factories.S3Credential)
	if fAdmin.Role != models.RoleAdmin || !fAdmin.IsHumanAdmin() {
		t.Fatalf("Admin factory produced unexpected user: %+v", fAdmin)
	}
	if fService.Kind != models.KindService || fService.Password != nil {
		t.Fatalf("ServiceUser factory produced unexpected user: %+v", fService)
	}
	if fAuditor.Role != models.RoleAuditor {
		t.Fatalf("Auditor factory produced unexpected user: %+v", fAuditor)
	}
	if fDisabled.IsEnabled() {
		t.Fatalf("DisabledUser factory should be disabled: %+v", fDisabled)
	}
	if fTok.TokenID == "" || fCred.AccessKeyID == "" {
		t.Fatalf("Token/Cred factory missing keys: tok=%+v cred=%+v", fTok, fCred)
	}
}
