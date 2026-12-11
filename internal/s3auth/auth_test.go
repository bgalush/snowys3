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

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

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

func newB64Key(t *testing.T) string {
	t.Helper()
	return "base64:" + base64.StdEncoding.EncodeToString(randomKeyBytes(t))
}

func mustSecretCodec(t *testing.T, persistent bool, key string, prev ...string) *s3auth.SecretCodec {
	t.Helper()
	codec, err := s3auth.NewSecretCodec(persistent, key, prev...)
	if err != nil {
		t.Fatalf("NewSecretCodec(persistent=%v): %v", persistent, err)
	}
	return codec
}

func mustEncodeSecret(t *testing.T, c *s3auth.SecretCodec, ak string, uid int64, raw string) string {
	t.Helper()
	enc, err := c.EncodeSecret(ak, uid, raw)
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}
	return enc
}

func mustEncodeSessionToken(t *testing.T, c *s3auth.SecretCodec, ak string, uid int64, raw string) string {
	t.Helper()
	enc, err := c.EncodeSessionToken(ak, uid, raw)
	if err != nil {
		t.Fatalf("EncodeSessionToken: %v", err)
	}
	return enc
}

func assertErrIs(t *testing.T, label string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s: got err=%v, want %v", label, got, want)
	}
}

func assertDecodesTo(t *testing.T, label string, got []byte, err error, want string) {
	t.Helper()
	if err != nil || string(got) != want {
		t.Fatalf("%s = (%q, %v), want %q", label, got, err, want)
	}
}

func assertReencoded(t *testing.T, label, out string, rotated bool, err error, wantPrefix string) {
	t.Helper()
	if err != nil || !rotated || !strings.HasPrefix(out, wantPrefix) {
		t.Fatalf("%s = (%q, rotated=%v, err=%v), want rotated %s", label, out, rotated, err, wantPrefix)
	}
}

func TestSecretCodecEncryptDecryptAndAAD(t *testing.T) {
	t.Parallel()
	plainCodec := mustSecretCodec(t, false, "")
	if plainCodec.HasPersistentKey() {
		t.Fatal("HasPersistentKey() = true, want false")
	}

	encodedPlain := mustEncodeSecret(t, plainCodec, "SNOWY1", 1, "raw-secret-value")
	if encodedPlain != "plain:raw-secret-value" {
		t.Fatalf("encodedPlain = %q, want plain:raw-secret-value", encodedPlain)
	}
	gotPlain, err := plainCodec.DecodeSecret("SNOWY1", 1, encodedPlain)
	assertDecodesTo(t, "DecodeSecret plain", gotPlain, err, "raw-secret-value")

	key1Raw := randomKeyBytes(t)
	codec1 := mustSecretCodec(t, true, "base64:"+base64.StdEncoding.EncodeToString(key1Raw))
	if !codec1.HasPersistentKey() {
		t.Fatal("codec1.HasPersistentKey() = false, want true")
	}

	enc1 := mustEncodeSecret(t, codec1, "SNOWYABC", 42, "super-secret-40chars")
	enc2 := mustEncodeSecret(t, codec1, "SNOWYABC", 42, "super-secret-40chars")
	if !strings.HasPrefix(enc1, "encv1:") || enc1 == enc2 {
		t.Fatalf("expected distinct encv1: ciphertexts, got %q and %q", enc1, enc2)
	}

	// Key-format interoperability across hex_prefixed, hex_bare, and raw_bytes.
	for _, altFmt := range []struct {
		name string
		key  string
	}{
		{"hex_prefixed", "hex:" + hex.EncodeToString(key1Raw)},
		{"hex_bare", hex.EncodeToString(key1Raw)},
		{"raw_bytes", string(key1Raw)},
	} {
		// Skip raw_bytes only if random bytes have leading/trailing whitespace trimmed by parseSecretKey.
		if altFmt.name == "raw_bytes" && strings.TrimSpace(altFmt.key) != altFmt.key {
			continue
		}
		got, decErr := mustSecretCodec(t, true, altFmt.key).DecodeSecret("SNOWYABC", 42, enc1)
		assertDecodesTo(t, "DecodeSecret("+altFmt.name+")", got, decErr, "super-secret-40chars")
	}

	// Session token encryption: plain fallback, persistent encv1:, and legacy bare tokens.
	if plainTok := mustEncodeSessionToken(t, plainCodec, "SNOWYABC", 42, "raw-session-token"); plainTok != "plain:raw-session-token" {
		t.Fatalf("plainCodec.EncodeSessionToken = %q, want plain:raw-session-token", plainTok)
	}
	encTok1 := mustEncodeSessionToken(t, codec1, "SNOWYABC", 42, "sts-secret-token")
	if !strings.HasPrefix(encTok1, "encv1:") {
		t.Fatalf("codec1.EncodeSessionToken = %q, want encv1:", encTok1)
	}
	gotBare, err := codec1.DecodeSessionToken("SNOWYABC", 42, "legacy-bare-sts-token")
	assertDecodesTo(t, "DecodeSessionToken(bare)", gotBare, err, "legacy-bare-sts-token")

	// Row-bound AAD and HKDF cross-field swap rejections.
	for _, tc := range []struct {
		name string
		fn   func() ([]byte, error)
	}{
		{"secret wrong accessKeyID", func() ([]byte, error) { return codec1.DecodeSecret("SNOWYOTHER", 42, enc1) }},
		{"secret wrong userID", func() ([]byte, error) { return codec1.DecodeSecret("SNOWYABC", 99, enc1) }},
		{"swap secret as session token", func() ([]byte, error) { return codec1.DecodeSessionToken("SNOWYABC", 42, enc1) }},
		{"swap session token as secret", func() ([]byte, error) { return codec1.DecodeSecret("SNOWYABC", 42, encTok1) }},
		{"session token wrong accessKeyID", func() ([]byte, error) { return codec1.DecodeSessionToken("SNOWYOTHER", 42, encTok1) }},
		{"session token wrong userID", func() ([]byte, error) { return codec1.DecodeSessionToken("SNOWYABC", 99, encTok1) }},
	} {
		_, err := tc.fn()
		assertErrIs(t, tc.name, err, s3auth.ErrSecretDecrypt)
	}
}

func TestSecretCodecRotationAndReencode(t *testing.T) {
	t.Parallel()
	plainCodec := mustSecretCodec(t, false, "")
	key1B64, key2B64 := newB64Key(t), newB64Key(t)

	codec1 := mustSecretCodec(t, true, key1B64)
	codec2NoPrev := mustSecretCodec(t, true, key2B64)
	codec2WithPrev := mustSecretCodec(t, true, key2B64, key1B64)

	encodedPlain := mustEncodeSecret(t, plainCodec, "SNOWY1", 1, "raw-secret-value")
	plainTok := mustEncodeSessionToken(t, plainCodec, "SNOWYABC", 42, "raw-session-token")
	enc1 := mustEncodeSecret(t, codec1, "SNOWYABC", 42, "super-secret-40chars")
	encTok1 := mustEncodeSessionToken(t, codec1, "SNOWYABC", 42, "sts-secret-token")

	// Key rotation via previousKeys + legacy plain: readability.
	_, err := codec2NoPrev.DecodeSecret("SNOWYABC", 42, enc1)
	assertErrIs(t, "codec2NoPrev.DecodeSecret(enc1)", err, s3auth.ErrSecretDecrypt)

	gotRot, err := codec2WithPrev.DecodeSecret("SNOWYABC", 42, enc1)
	assertDecodesTo(t, "codec2WithPrev.DecodeSecret(enc1)", gotRot, err, "super-secret-40chars")
	gotPlain, err := codec2WithPrev.DecodeSecret("SNOWY1", 1, encodedPlain)
	assertDecodesTo(t, "codec2WithPrev.DecodeSecret(plain)", gotPlain, err, "raw-secret-value")

	// ReencodeSecret: rotate previous-key ciphertext, verify idempotency, and upgrade legacy plain:.
	reencoded, rotated, err := codec2WithPrev.ReencodeSecret("SNOWYABC", 42, enc1)
	assertReencoded(t, "ReencodeSecret(enc1)", reencoded, rotated && reencoded != enc1, err, "encv1:")
	gotAfterRotate, err := codec2NoPrev.DecodeSecret("SNOWYABC", 42, reencoded)
	assertDecodesTo(t, "codec2NoPrev.DecodeSecret(reencoded)", gotAfterRotate, err, "super-secret-40chars")

	if sameVal, again, err := codec2WithPrev.ReencodeSecret("SNOWYABC", 42, reencoded); err != nil || again || sameVal != reencoded {
		t.Fatalf("ReencodeSecret idempotent = (%q, %v, %v)", sameVal, again, err)
	}

	upgradedPlain, upgraded, err := codec2WithPrev.ReencodeSecret("SNOWY1", 1, encodedPlain)
	assertReencoded(t, "ReencodeSecret(plain)", upgradedPlain, upgraded, err, "encv1:")
	gotUpgraded, err := codec2NoPrev.DecodeSecret("SNOWY1", 1, upgradedPlain)
	assertDecodesTo(t, "codec2NoPrev.DecodeSecret(upgradedPlain)", gotUpgraded, err, "raw-secret-value")

	// ReencodeSessionToken: rotate previous-key, verify idempotency, upgrade plain: and legacy bare tokens.
	rotTok, tokRotated, err := codec2WithPrev.ReencodeSessionToken("SNOWYABC", 42, encTok1)
	assertReencoded(t, "ReencodeSessionToken(encTok1)", rotTok, tokRotated, err, "encv1:")
	gotTok, err := codec2NoPrev.DecodeSessionToken("SNOWYABC", 42, rotTok)
	assertDecodesTo(t, "codec2NoPrev.DecodeSessionToken(rotTok)", gotTok, err, "sts-secret-token")

	if sameTok, again, err := codec2NoPrev.ReencodeSessionToken("SNOWYABC", 42, rotTok); err != nil || again || sameTok != rotTok {
		t.Fatalf("ReencodeSessionToken idempotent = (%q, %v, %v)", sameTok, again, err)
	}

	for _, tc := range []struct{ name, input, want string }{
		{"plain session token", plainTok, "raw-session-token"},
		{"legacy bare session token", "legacy-bare-sts-token", "legacy-bare-sts-token"},
	} {
		upg, didUpg, err := codec2NoPrev.ReencodeSessionToken("SNOWYABC", 42, tc.input)
		assertReencoded(t, "ReencodeSessionToken("+tc.name+")", upg, didUpg, err, "encv1:")
		got, err := codec2NoPrev.DecodeSessionToken("SNOWYABC", 42, upg)
		assertDecodesTo(t, "DecodeSessionToken("+tc.name+")", got, err, tc.want)
	}
}

func TestSecretCodecUnkeyedAndTamperFailClosed(t *testing.T) {
	t.Parallel()
	plainCodec := mustSecretCodec(t, false, "")
	key1B64, key2B64 := newB64Key(t), newB64Key(t)

	for _, tc := range []struct {
		name       string
		persistent bool
		key        string
		prev       []string
	}{
		{"persistent empty key", true, "", nil},
		{"persistent short key", true, "too-short", nil},
		{"non-persistent bad prev", false, "", []string{"bad-prev"}},
		{"persistent bad prev", true, key1B64, []string{"bad-prev"}},
	} {
		if _, err := s3auth.NewSecretCodec(tc.persistent, tc.key, tc.prev...); err == nil {
			t.Fatalf("NewSecretCodec(%s) succeeded, want error", tc.name)
		}
	}

	codec1 := mustSecretCodec(t, true, key1B64)
	codec2NoPrev := mustSecretCodec(t, true, key2B64)
	codec2WithPrev := mustSecretCodec(t, true, key2B64, key1B64)
	enc1 := mustEncodeSecret(t, codec1, "SNOWYABC", 42, "super-secret-40chars")
	encTok1 := mustEncodeSessionToken(t, codec1, "SNOWYABC", 42, "sts-secret-token")

	var nilCodec *s3auth.SecretCodec
	for _, tc := range []struct {
		name    string
		codec   *s3auth.SecretCodec
		input   string
		wantErr error
	}{
		{"corrupt base64", codec1, "encv1:not-valid-base64!!!", s3auth.ErrSecretDecrypt},
		{"short payload", codec1, "encv1:AAAA", s3auth.ErrSecretDecrypt},
		{"missing prefix", codec1, "noprefix", s3auth.ErrInvalidSecretFormat},
		{"plainCodec fail-closed", plainCodec, enc1, s3auth.ErrMissingSecretKey},
		{"nilCodec fail-closed", nilCodec, enc1, s3auth.ErrMissingSecretKey},
	} {
		_, err := tc.codec.DecodeSecret("SNOWYABC", 42, tc.input)
		assertErrIs(t, "DecodeSecret("+tc.name+")", err, tc.wantErr)
	}

	_, err := plainCodec.DecodeSessionToken("SNOWYABC", 42, encTok1)
	assertErrIs(t, "plainCodec.DecodeSessionToken(encTok1)", err, s3auth.ErrMissingSecretKey)

	for _, tc := range []struct {
		name    string
		codec   *s3auth.SecretCodec
		ak      string
		userID  int64
		input   string
		wantErr error
	}{
		{"unkeyed codec", plainCodec, "SNOWYABC", 42, enc1, s3auth.ErrMissingSecretKey},
		{"missing prefix", codec2WithPrev, "SNOWY1", 1, "unprefixed-secret", s3auth.ErrInvalidSecretFormat},
		{"unknown key", codec2NoPrev, "SNOWYABC", 42, enc1, s3auth.ErrSecretDecrypt},
	} {
		_, _, err := tc.codec.ReencodeSecret(tc.ak, tc.userID, tc.input)
		assertErrIs(t, "ReencodeSecret("+tc.name+")", err, tc.wantErr)
	}
}

func TestLookupCredentialAndSessionToken(t *testing.T) {
	t.Parallel()
	client, ctx := openAuthTestDB(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	client.TravelTo(now)
	codec := mustSecretCodec(t, true, newB64Key(t))

	activeUser := models.User{Username: "alice", Kind: models.KindHuman, Role: models.RoleMember}
	disabledUser := models.User{Username: "bob", Kind: models.KindHuman, Role: models.RoleMember, DisabledAt: new(now.Add(-time.Hour))}
	for _, u := range []*models.User{&activeUser, &disabledUser} {
		if err := model.Create(ctx, u); err != nil {
			t.Fatalf("create user %s: %v", u.Username, err)
		}
	}

	encSecret := mustEncodeSecret(t, codec, "SNOWYALICE000001", activeUser.ID, "secret-alice")
	sessTok := mustEncodeSessionToken(t, codec, "SNOWYALICE000001", activeUser.ID, "sts-token-123")
	if !strings.HasPrefix(sessTok, "encv1:") {
		t.Fatalf("EncodeSessionToken = %q, want encv1: prefix", sessTok)
	}

	activeCred := models.S3Credential{
		UserID: activeUser.ID, Name: "active", AccessKeyID: "SNOWYALICE000001",
		SecretAccessKey: encSecret, SessionToken: &sessTok,
		Grants: models.CredentialGrants{Inherit: true}, ExpiresAt: new(now.Add(time.Hour)),
	}
	expiredCred := models.S3Credential{
		UserID: activeUser.ID, Name: "expired", AccessKeyID: "SNOWYEXPIRED0001",
		SecretAccessKey: "plain:sec", Grants: models.CredentialGrants{Inherit: true},
		ExpiresAt: new(now), // boundary: !ExpiresAt.After(now) -> expired
	}
	disabledOwnerCred := models.S3Credential{
		UserID: disabledUser.ID, Name: "disabled-owner", AccessKeyID: "SNOWYDISABLED001",
		SecretAccessKey: "plain:sec", Grants: models.CredentialGrants{Inherit: true},
	}
	for _, c := range []*models.S3Credential{&activeCred, &expiredCred, &disabledOwnerCred} {
		if err := model.Create(ctx, c); err != nil {
			t.Fatalf("create cred %s: %v", c.Name, err)
		}
	}

	for _, tc := range []struct {
		name    string
		ak      string
		wantErr error
	}{
		{"unknown access key", "SNOWYUNKNOWN0001", s3auth.ErrInvalidAccessKeyID},
		{"expired cred", "SNOWYEXPIRED0001", s3auth.ErrExpiredToken},
		{"disabled owner", "SNOWYDISABLED001", s3auth.ErrAccessDenied},
	} {
		_, err := s3auth.LookupCredential(ctx, codec, tc.ak)
		assertErrIs(t, tc.name, err, tc.wantErr)
	}

	loaded, err := s3auth.LookupCredential(ctx, codec, "SNOWYALICE000001")
	if err != nil {
		t.Fatalf("LookupCredential active: %v", err)
	}
	sec, err := loaded.DecodeSecret()
	assertDecodesTo(t, "loaded.DecodeSecret", sec, err, "secret-alice")

	unkeyedCred := s3auth.NewCredential(loaded.Model, loaded.Owner, mustSecretCodec(t, false, ""))
	longTerm := s3auth.NewCredential(expiredCred, activeUser, codec)

	for _, tc := range []struct {
		name    string
		cred    *s3auth.Credential
		token   string
		wantErr error
	}{
		{"valid session token", loaded, "sts-token-123", nil},
		{"missing session token", loaded, "", s3auth.ErrInvalidToken},
		{"wrong session token", loaded, "wrong", s3auth.ErrInvalidToken},
		{"unkeyed codec fail-closed", unkeyedCred, "sts-token-123", s3auth.ErrMissingSecretKey},
		{"long-term empty token", longTerm, "", nil},
		{"long-term unexpected token", longTerm, "unexpected", s3auth.ErrInvalidToken},
	} {
		assertErrIs(t, "VerifySessionToken("+tc.name+")", tc.cred.VerifySessionToken(tc.token), tc.wantErr)
	}
}

type authzFixture struct {
	ownedBucket, sharedBucket, publicBucket, backupsBucket, dlBucket        storage.Bucket
	restrictedPublic, restrictedDL, restrictedOwned                         storage.Bucket
	adminInherit, memberInherit, auditorInherit                             *s3auth.Credential
	resticCred, teamACred, unscopedDelete, prefixWildcard, unscopedWildcard *s3auth.Credential
	unscopedManage, disjointWriteCred                                       *s3auth.Credential
}

func newAuthzFixture(t *testing.T, ctx context.Context) authzFixture {
	t.Helper()
	now := time.Now().UTC()

	admin := models.User{Username: "admin1", Kind: models.KindHuman, Role: models.RoleAdmin}
	member := models.User{Username: "member1", Kind: models.KindHuman, Role: models.RoleMember}
	auditor := models.User{Username: "auditor1", Kind: models.KindService, Role: models.RoleAuditor}
	for _, u := range []*models.User{&admin, &member, &auditor} {
		if err := model.Create(ctx, u); err != nil {
			t.Fatalf("create user %s: %v", u.Username, err)
		}
	}

	insertBucket := func(name string, ownerID *int64, anon storage.AnonymousAccess) storage.Bucket {
		if err := db.Table("buckets").Insert(ctx, db.Values{
			"name": name, "storage_type": "cas", "owner_id": ownerID,
			"anonymous_access": string(anon), "created_at": now, "updated_at": now,
		}); err != nil {
			t.Fatalf("insert bucket %s: %v", name, err)
		}
		id, err := db.SelectOne[int64](ctx, "SELECT id FROM buckets WHERE name = ?", name)
		if err != nil {
			t.Fatalf("select bucket id %s: %v", name, err)
		}
		return storage.Bucket{ID: id, Name: name, StorageType: storage.StorageCAS, OwnerID: ownerID, AnonymousAccess: anon}
	}

	f := authzFixture{
		ownedBucket:   insertBucket("member-owned", &member.ID, storage.AccessPrivate),
		sharedBucket:  insertBucket("shared", &admin.ID, storage.AccessPrivate),
		publicBucket:  insertBucket("public-bkt", &admin.ID, storage.AccessPublic),
		backupsBucket: insertBucket("backups", &admin.ID, storage.AccessPrivate),
		dlBucket:      storage.Bucket{AnonymousAccess: storage.AccessDownload},
	}
	f.restrictedPublic = f.publicBucket
	f.restrictedPublic.PublicAccessBlock = &storage.PublicAccessBlock{RestrictPublicBuckets: true}
	f.restrictedDL = f.dlBucket
	f.restrictedDL.PublicAccessBlock = &storage.PublicAccessBlock{RestrictPublicBuckets: true}
	f.restrictedOwned = f.ownedBucket
	f.restrictedOwned.AnonymousAccess = storage.AccessPublic
	f.restrictedOwned.PublicAccessBlock = &storage.PublicAccessBlock{RestrictPublicBuckets: true}

	// Member gets [read, list] on sharedBucket; auditor gets [read] on sharedBucket.
	for _, g := range []*models.BucketGrant{
		{BucketID: f.sharedBucket.ID, UserID: member.ID, Permissions: db.NewJSON([]models.GrantPermission{models.PermRead, models.PermList})},
		{BucketID: f.sharedBucket.ID, UserID: auditor.ID, Permissions: db.NewJSON([]models.GrantPermission{models.PermRead})},
	} {
		if err := model.Create(ctx, g); err != nil {
			t.Fatalf("create bucket grant: %v", err)
		}
	}

	codec := mustSecretCodec(t, false, "")
	inheritCred := func(u models.User) *s3auth.Credential {
		return s3auth.NewCredential(models.S3Credential{UserID: u.ID, Grants: models.CredentialGrants{Inherit: true}}, u, codec)
	}
	scopedCred := func(u models.User, rules ...models.CredentialGrant) *s3auth.Credential {
		return s3auth.NewCredential(models.S3Credential{UserID: u.ID, Grants: models.CredentialGrants{Rules: rules}}, u, codec)
	}
	rule := func(bucket, prefix string, acts ...models.GrantPermission) models.CredentialGrant {
		return models.CredentialGrant{Bucket: bucket, KeyPrefix: prefix, Actions: acts}
	}

	f.adminInherit = inheritCred(admin)
	f.memberInherit = inheritCred(member)
	f.auditorInherit = inheritCred(auditor)
	f.resticCred = scopedCred(admin, rule("backups", "", models.PermRead, models.PermWrite, models.PermList), rule("backups", "locks/", models.PermDelete))
	f.teamACred = scopedCred(member, rule("shared", "team-a/", models.PermRead, models.PermList, models.PermWrite))
	f.unscopedDelete = scopedCred(admin, rule("backups", "", models.PermDelete))
	f.prefixWildcard = scopedCred(admin, rule("*", "tmp/", models.PermWrite, models.PermManage, models.PermDelete))
	f.unscopedWildcard = scopedCred(admin, rule("*", "", models.PermWrite))
	f.unscopedManage = scopedCred(admin, rule("backups", "", models.PermManage))
	f.disjointWriteCred = scopedCred(member, rule("shared", "", models.PermWrite))
	return f
}

func TestAuthorizeCapabilityMatrixAndFilterListBuckets(t *testing.T) {
	t.Parallel()
	_, ctx := openAuthTestDB(t)
	f := newAuthzFixture(t, ctx)

	// Authorize capability matrix (nil guards, prefix rules, grant intersection, public-bucket isolation, PAB).
	for _, tc := range []struct {
		name    string
		cred    *s3auth.Credential
		bucket  *storage.Bucket
		req     s3auth.AuthzRequest
		wantErr error
	}{
		{"nil cred", nil, &f.ownedBucket, s3auth.AuthzRequest{Action: models.PermRead}, s3auth.ErrAccessDenied},
		{"nil bucket", f.adminInherit, nil, s3auth.AuthzRequest{Action: models.PermRead}, s3auth.ErrAccessDenied},
		{"restic write snapshots", f.resticCred, &f.backupsBucket, s3auth.AuthzRequest{Action: models.PermWrite, Key: "snapshots/s1"}, nil},
		{"restic delete locks", f.resticCred, &f.backupsBucket, s3auth.AuthzRequest{Action: models.PermDelete, Key: "locks/l1"}, nil},
		{"restic delete snapshots denied", f.resticCred, &f.backupsBucket, s3auth.AuthzRequest{Action: models.PermDelete, Key: "snapshots/s1"}, s3auth.ErrAccessDenied},
		{"team-a list exact prefix", f.teamACred, &f.sharedBucket, s3auth.AuthzRequest{Action: models.PermList, Key: "team-a/", IsList: true}, nil},
		{"team-a list sub-prefix", f.teamACred, &f.sharedBucket, s3auth.AuthzRequest{Action: models.PermList, Key: "team-a/2026/", IsList: true}, nil},
		{"team-a list empty prefix denied", f.teamACred, &f.sharedBucket, s3auth.AuthzRequest{Action: models.PermList, Key: "", IsList: true}, s3auth.ErrAccessDenied},
		{"team-a write denied by owner grant intersection", f.teamACred, &f.sharedBucket, s3auth.AuthzRequest{Action: models.PermWrite, Key: "team-a/file.txt"}, s3auth.ErrAccessDenied},
		{"auditor denied on public bucket without grant", f.auditorInherit, &f.publicBucket, s3auth.AuthzRequest{Action: models.PermRead, Key: "a.txt"}, s3auth.ErrAccessDenied},
		{"auditor allowed on shared bucket with grant", f.auditorInherit, &f.sharedBucket, s3auth.AuthzRequest{Action: models.PermRead, Key: "a.txt"}, nil},
		{"owner unaffected by RestrictPublicBuckets", f.memberInherit, &f.restrictedOwned, s3auth.AuthzRequest{Action: models.PermRead, Key: "k"}, nil},
	} {
		assertErrIs(t, tc.name, s3auth.Authorize(ctx, tc.cred, tc.bucket, tc.req), tc.wantErr)
	}

	// Member owning bucket gets all 5 permissions when credential inherits.
	for _, act := range models.AllGrantPermissions() {
		assertErrIs(t, "memberInherit ownedBucket "+string(act), s3auth.Authorize(ctx, f.memberInherit, &f.ownedBucket, s3auth.AuthzRequest{Action: act, Key: "k"}), nil)
	}

	// AuthorizeAnonymous checks (private, download, public, and RestrictPublicBuckets).
	for _, tc := range []struct {
		name    string
		bucket  *storage.Bucket
		access  storage.AnonymousAccess
		wantErr error
	}{
		{"private bucket", &f.ownedBucket, storage.AccessDownload, s3auth.ErrAccessDenied},
		{"download on AccessDownload", &f.dlBucket, storage.AccessDownload, nil},
		{"public on AccessDownload denied", &f.dlBucket, storage.AccessPublic, s3auth.ErrAccessDenied},
		{"public on AccessPublic", &f.publicBucket, storage.AccessPublic, nil},
		{"download on RestrictPublicBuckets", &f.restrictedPublic, storage.AccessDownload, s3auth.ErrAccessDenied},
		{"public on RestrictPublicBuckets", &f.restrictedPublic, storage.AccessPublic, s3auth.ErrAccessDenied},
		{"download on AccessDownload + RestrictPublicBuckets", &f.restrictedDL, storage.AccessDownload, s3auth.ErrAccessDenied},
	} {
		assertErrIs(t, "AuthorizeAnonymous("+tc.name+")", s3auth.AuthorizeAnonymous(tc.bucket, tc.access), tc.wantErr)
	}

	// CanCreateBucket, CanDeleteBucket, and CanManageBucketConfig checks.
	for _, tc := range []struct {
		name    string
		err     error
		wantErr error
	}{
		{"create member disallowed", s3auth.CanCreateBucket(ctx, f.memberInherit, false), s3auth.ErrAccessDenied},
		{"create member allowed", s3auth.CanCreateBucket(ctx, f.memberInherit, true), nil},
		{"create auditor denied", s3auth.CanCreateBucket(ctx, f.auditorInherit, true), s3auth.ErrAccessDenied},
		{"create bucket-scoped denied", s3auth.CanCreateBucket(ctx, f.resticCred, true), s3auth.ErrAccessDenied},
		{"create prefix-scoped wildcard denied", s3auth.CanCreateBucket(ctx, f.prefixWildcard, true), s3auth.ErrAccessDenied},
		{"create unscoped wildcard write allowed", s3auth.CanCreateBucket(ctx, f.unscopedWildcard, true), nil},
		{"delete member owned", s3auth.CanDeleteBucket(ctx, f.memberInherit, &f.ownedBucket), nil},
		{"delete member non-owned denied", s3auth.CanDeleteBucket(ctx, f.memberInherit, &f.sharedBucket), s3auth.ErrAccessDenied},
		{"delete admin any", s3auth.CanDeleteBucket(ctx, f.adminInherit, &f.sharedBucket), nil},
		{"delete prefix-scoped restic denied", s3auth.CanDeleteBucket(ctx, f.resticCred, &f.backupsBucket), s3auth.ErrAccessDenied},
		{"delete unscoped bucket grant allowed", s3auth.CanDeleteBucket(ctx, f.unscopedDelete, &f.backupsBucket), nil},
		{"delete prefix-scoped wildcard denied", s3auth.CanDeleteBucket(ctx, f.prefixWildcard, &f.backupsBucket), s3auth.ErrAccessDenied},
		{"manage admin", s3auth.CanManageBucketConfig(ctx, f.adminInherit, &f.sharedBucket), nil},
		{"manage owner", s3auth.CanManageBucketConfig(ctx, f.memberInherit, &f.ownedBucket), nil},
		{"manage non-owner collaborator denied", s3auth.CanManageBucketConfig(ctx, f.memberInherit, &f.sharedBucket), s3auth.ErrAccessDenied},
		{"manage auditor denied", s3auth.CanManageBucketConfig(ctx, f.auditorInherit, &f.sharedBucket), s3auth.ErrAccessDenied},
		{"manage prefix-scoped denied", s3auth.CanManageBucketConfig(ctx, f.prefixWildcard, &f.backupsBucket), s3auth.ErrAccessDenied},
		{"manage delete-only denied", s3auth.CanManageBucketConfig(ctx, f.unscopedDelete, &f.backupsBucket), s3auth.ErrAccessDenied},
		{"manage unscoped manage allowed", s3auth.CanManageBucketConfig(ctx, f.unscopedManage, &f.backupsBucket), nil},
	} {
		assertErrIs(t, tc.name, tc.err, tc.wantErr)
	}

	// FilterListBuckets checks.
	allBuckets := []storage.Bucket{f.ownedBucket, f.sharedBucket, f.publicBucket, f.backupsBucket}
	for _, tc := range []struct {
		name string
		cred *s3auth.Credential
		want []string
	}{
		{"resticCred", f.resticCred, []string{"backups"}},
		{"memberInherit", f.memberInherit, []string{"member-owned", "shared"}},
		{"disjointCred", f.disjointWriteCred, nil},
	} {
		assertVisibleBucketNames(t, tc.name, ctx, tc.cred, allBuckets, tc.want)
	}
}

func assertVisibleBucketNames(t *testing.T, label string, ctx context.Context, cred *s3auth.Credential, all []storage.Bucket, want []string) {
	t.Helper()
	got, err := s3auth.FilterListBuckets(ctx, cred, all)
	if err != nil {
		t.Fatalf("FilterListBuckets(%s): %v", label, err)
	}
	if len(got) != len(want) {
		t.Fatalf("FilterListBuckets(%s) = %+v, want %v", label, got, want)
	}
	for i, w := range want {
		if got[i].Name != w {
			t.Fatalf("FilterListBuckets(%s)[%d] = %q, want %q", label, i, got[i].Name, w)
		}
	}
}

func TestCredentialGrantsParsing(t *testing.T) {
	t.Parallel()
	inherit, err := models.ParseCredentialGrants("inherit")
	if err != nil || !inherit.Inherit {
		t.Fatalf("ParseCredentialGrants(\"inherit\") = %+v, %v", inherit, err)
	}
	if b, err := json.Marshal(inherit); err != nil || string(b) != `"inherit"` {
		t.Fatalf("Marshal inherit = %s, %v", b, err)
	}

	scoped, err := models.ParseCredentialGrants([]any{
		map[string]any{"bucket": "photos", "key_prefix": "2026/", "actions": []any{"read", "list", "read"}},
	})
	if err != nil || scoped.Inherit || len(scoped.Rules) != 1 || len(scoped.Rules[0].Actions) != 2 {
		t.Fatalf("ParseCredentialGrants scoped = (%+v, %v)", scoped, err)
	}
	val, err := scoped.Value()
	if err != nil {
		t.Fatalf("scoped.Value: %v", err)
	}
	var scanned models.CredentialGrants
	if err := scanned.Scan(val); err != nil || scanned.Inherit || len(scanned.Rules) != 1 || scanned.Rules[0].Bucket != "photos" {
		t.Fatalf("scanned = (%+v, %v)", scanned, err)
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
}
