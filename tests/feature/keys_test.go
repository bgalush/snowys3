package feature_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestKeysRBACCRUDAndPatchNullableFields(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "ops-admin"
	})
	auditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "sec-auditor"
	})
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})
	bob := client.Create(factories.User, func(u *models.User) {
		u.Username = "bob"
	})

	// Unauthenticated requests return 401.
	client.GetJSON("/snowy/api/v1/keys").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/keys", map[string]any{}).AssertUnauthorized()
	client.GetJSON("/snowy/api/v1/keys/SNOWY000000000000000").AssertUnauthorized()
	client.PatchJSON("/snowy/api/v1/keys/SNOWY000000000000000", map[string]any{}).AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/keys/SNOWY000000000000000").AssertUnauthorized()

	// Auditor is read-only: POST/PATCH/DELETE return 403.
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":   "auditor-key",
		"grants": "inherit",
	}).AssertForbidden()

	// Member Alice creates two keys: one with "inherit" + overrides, one with scoped grants.
	futureExp := client.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	aliceKey1Res := client.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":                "alice-primary",
		"grants":              "inherit",
		"default_bucket_type": "filetree",
		"expires_at":          futureExp,
	}).
		AssertCreated().
		AssertJSONPath("credential.name", "alice-primary").
		AssertJSONPath("credential.user_id", alice.ID).
		AssertJSONPath("credential.username", alice.Username).
		AssertJSONPath("credential.grants", "inherit").
		AssertJSONPath("credential.default_bucket_type", "filetree").
		AssertJSONMissingPath("credential.secret_access_key").
		AssertJSONMissingPath("credential.session_token").
		JSON[actions.CreateKeyResult]()

	if !strings.HasPrefix(aliceKey1Res.Credential.AccessKeyID, "SNOWY") || len(aliceKey1Res.Credential.AccessKeyID) != 20 {
		t.Fatalf("unexpected access_key_id %q", aliceKey1Res.Credential.AccessKeyID)
	}
	if len(aliceKey1Res.SecretAccessKey) != 40 {
		t.Fatalf("unexpected secret_access_key length %d", len(aliceKey1Res.SecretAccessKey))
	}

	aliceKey2Res := client.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name": "alice-restic",
		"grants": []map[string]any{
			{"bucket": "backups", "key_prefix": "", "actions": []string{"read", "write", "list"}},
			{"bucket": "backups", "key_prefix": "locks/", "actions": []string{"delete"}},
		},
	}).
		AssertCreated().
		AssertJSONPath("credential.grants.0.bucket", "backups").
		AssertJSONPath("credential.grants.1.key_prefix", "locks/").
		JSON[actions.CreateKeyResult]()

	// Duplicate key name for same user returns 409 Conflict.
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":   "alice-primary",
		"grants": "inherit",
	}).AssertStatus(409)

	// Member cannot create a key for another user.
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":   "for-bob",
		"user":   bob.Username,
		"grants": "inherit",
	}).AssertForbidden()

	// Admin can create a key for Bob.
	bobKeyRes := client.ActingAs(&admin).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":   "bob-ci",
		"user":   bob.Username,
		"grants": "inherit",
	}).AssertCreated().JSON[actions.CreateKeyResult]()

	// GET /keys: member sees own keys only; ?user=<other> and ?all=true -> 403.
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/keys").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.access_key_id", aliceKey1Res.Credential.AccessKeyID).
		AssertJSONPath("items.0.username", alice.Username).
		AssertJSONPath("items.1.access_key_id", aliceKey2Res.Credential.AccessKeyID).
		AssertJSONPath("items.1.username", alice.Username).
		AssertJSONMissingPath("items.0.secret_access_key").
		AssertJSONMissingPath("items.0.session_token")

	client.ActingAs(&alice).GetJSON("/snowy/api/v1/keys?user=" + bob.Username).AssertForbidden()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/keys?all=true").AssertForbidden()

	// GET /keys: defaults to caller's own keys for admin and auditor; ?all=true returns all keys with usernames.
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/keys").
		AssertOK().
		AssertJSONCount("items", 0)

	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/keys?all=true").
		AssertOK().
		AssertJSONCount("items", 3).
		AssertJSONPath("items.0.username", alice.Username).
		AssertJSONPath("items.2.username", bob.Username).
		AssertJSONMissingPath("items.0.secret_access_key").
		AssertJSONMissingPath("items.0.session_token")

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys?user="+bob.Username).
		AssertOK().
		AssertJSONCount("items", 1).
		AssertJSONPath("items.0.access_key_id", bobKeyRes.Credential.AccessKeyID).
		AssertJSONPath("items.0.username", bob.Username)

	// GET /keys/{key}: admin, auditor, and owning member succeed (no secret); non-owning member -> 403.
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/keys/"+aliceKey1Res.Credential.AccessKeyID).
		AssertOK().
		AssertJSONPath("username", alice.Username).
		AssertJSONMissingPath("secret_access_key").
		AssertJSONMissingPath("session_token")
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/keys/"+aliceKey1Res.Credential.AccessKeyID).
		AssertOK().
		AssertJSONPath("username", alice.Username).
		AssertJSONMissingPath("secret_access_key")
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys/"+aliceKey1Res.Credential.AccessKeyID).
		AssertOK().
		AssertJSONPath("username", alice.Username)
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/keys/" + aliceKey1Res.Credential.AccessKeyID).AssertForbidden()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys/SNOWYDOESNOTEXIST000").AssertNotFound()

	// PATCH /keys/{key}: auditor and non-owning member receive 403.
	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/keys/"+aliceKey1Res.Credential.AccessKeyID, map[string]any{
		"name": "auditor-cant-edit",
	}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/keys/"+aliceKey1Res.Credential.AccessKeyID, map[string]any{
		"name": "bob-cant-edit",
	}).AssertForbidden()

	// Idempotent same-name PATCH succeeds (200); duplicate sibling name -> 409.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/keys/"+aliceKey1Res.Credential.AccessKeyID, map[string]any{
		"name": "alice-primary",
	}).AssertOK().AssertJSONPath("name", "alice-primary")

	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/keys/"+aliceKey1Res.Credential.AccessKeyID, map[string]any{
		"name": "alice-restic",
	}).AssertStatus(409)

	// Clearing default_bucket_type and expires_at to null persists NULL.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/keys/"+aliceKey1Res.Credential.AccessKeyID, map[string]any{
		"name":                "alice-primary-updated",
		"default_bucket_type": nil,
		"expires_at":          nil,
	}).
		AssertOK().
		AssertJSONPath("name", "alice-primary-updated").
		AssertJSONPath("default_bucket_type", nil).
		AssertJSONPath("expires_at", nil).
		AssertJSONMissingPath("secret_access_key")

	client.AssertDatabaseHas("s3_credentials", db.Values{
		"access_key_id":       aliceKey1Res.Credential.AccessKeyID,
		"name":                "alice-primary-updated",
		"default_bucket_type": nil,
		"expires_at":          nil,
	})

	// DELETE /keys/{key}: auditor and non-owning member receive 403; owning member and admin succeed.
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/keys/" + aliceKey1Res.Credential.AccessKeyID).AssertForbidden()
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/keys/" + aliceKey1Res.Credential.AccessKeyID).AssertForbidden()
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/keys/" + aliceKey1Res.Credential.AccessKeyID).AssertNoContent()
	client.AssertDatabaseMissing("s3_credentials", db.Values{"access_key_id": aliceKey1Res.Credential.AccessKeyID})
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/keys/" + bobKeyRes.Credential.AccessKeyID).AssertNoContent()
}

func TestKeysGrantsAndFieldValidation(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})

	invalidGrantsPayloads := []struct {
		name   string
		grants any
	}{
		{"invalid string", "all"},
		{"empty array", []any{}},
		{"invalid bucket name", []map[string]any{{"bucket": "Bad_Bucket", "actions": []string{"read"}}}},
		{"nul byte in key_prefix", []map[string]any{{"bucket": "*", "key_prefix": "a\x00b", "actions": []string{"read"}}}},
		{"empty actions", []map[string]any{{"bucket": "*", "actions": []string{}}}},
		{"unknown action", []map[string]any{{"bucket": "*", "actions": []string{"fly"}}}},
	}

	for _, tc := range invalidGrantsPayloads {
		t.Run(tc.name, func(t *testing.T) {
			client.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
				"name":   "valid-key-name",
				"grants": tc.grants,
			}).AssertUnprocessable().AssertInvalid("grants")
		})
	}

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":                "bad-bucket-type",
		"grants":              "inherit",
		"default_bucket_type": "s3glacier",
	}).AssertUnprocessable().AssertInvalid("default_bucket_type")

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":       "past-expiry",
		"grants":     "inherit",
		"expires_at": client.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
	}).AssertUnprocessable().AssertInvalid("expires_at")
}

func TestKeysPlainVsEncv1SecretEncryptionAndFailClosed(t *testing.T) {
	t.Parallel()

	// 1. When HasPersistentSecretKey == false (default test harness), secrets are stored as plain:.
	plainClient := tests.New(t)
	alice := plainClient.Create(factories.User, func(u *models.User) {
		u.Username = "alice-plain"
	})

	plainSvc := services.From(plainClient.Context())
	if plainSvc.HasPersistentSecretKey {
		t.Fatal("expected default tests.New to have HasPersistentSecretKey == false")
	}

	plainCreated := plainClient.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":   "plain-key",
		"grants": "inherit",
	}).AssertCreated().JSON[actions.CreateKeyResult]()

	plainRow, err := model.Query[models.S3Credential]().
		WhereEq("access_key_id", plainCreated.Credential.AccessKeyID).
		First(plainClient.Context())
	if err != nil {
		t.Fatalf("query plain credential: %v", err)
	}
	if plainRow.SecretAccessKey != "plain:"+plainCreated.SecretAccessKey {
		t.Fatalf("stored secret = %q, want plain:%s", plainRow.SecretAccessKey, plainCreated.SecretAccessKey)
	}

	// 2. When HasPersistentSecretKey == true, secrets are encrypted as encv1: and decryptable via S3SecretCodec.
	encClient := tests.New(t)
	bob := encClient.Create(factories.User, func(u *models.User) {
		u.Username = "bob-enc"
	})

	persistentKey := crypt.GenerateKey(crypt.AES256CBC)
	encCodec, err := s3auth.NewSecretCodec(true, persistentKey)
	if err != nil {
		t.Fatalf("NewSecretCodec(true): %v", err)
	}
	encSvc := services.From(encClient.Context())
	encSvc.HasPersistentSecretKey = true
	encSvc.S3SecretCodec = encCodec

	encCreated := encClient.ActingAs(&bob).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":   "enc-key",
		"grants": "inherit",
	}).AssertCreated().JSON[actions.CreateKeyResult]()

	encRow, err := model.Query[models.S3Credential]().
		WhereEq("access_key_id", encCreated.Credential.AccessKeyID).
		First(encClient.Context())
	if err != nil {
		t.Fatalf("query encv1 credential: %v", err)
	}
	if !strings.HasPrefix(encRow.SecretAccessKey, "encv1:") {
		t.Fatalf("expected encv1: prefix in stored secret, got %q", encRow.SecretAccessKey)
	}
	if strings.Contains(encRow.SecretAccessKey, encCreated.SecretAccessKey) {
		t.Fatal("encv1: stored value must not contain raw secret plaintext")
	}

	decoded, err := encSvc.S3SecretCodec.DecodeSecret(encCreated.Credential.AccessKeyID, bob.ID, encRow.SecretAccessKey)
	if err != nil {
		t.Fatalf("DecodeSecret with persistent key: %v", err)
	}
	defer clear(decoded)
	if string(decoded) != encCreated.SecretAccessKey {
		t.Fatalf("decoded secret = %q, want %q", string(decoded), encCreated.SecretAccessKey)
	}

	// 3. Fail-closed: decoding an encv1: credential without a persistent key returns ErrMissingSecretKey.
	unkeyedCodec, err := s3auth.NewSecretCodec(false, "")
	if err != nil {
		t.Fatalf("NewSecretCodec(false): %v", err)
	}
	if _, err := unkeyedCodec.DecodeSecret(encCreated.Credential.AccessKeyID, bob.ID, encRow.SecretAccessKey); !errors.Is(err, s3auth.ErrMissingSecretKey) {
		t.Fatalf("unkeyed DecodeSecret err = %v, want ErrMissingSecretKey", err)
	}

	lookedUp, err := s3auth.LookupCredential(encClient.Context(), unkeyedCodec, encCreated.Credential.AccessKeyID)
	if err != nil {
		t.Fatalf("LookupCredential: %v", err)
	}
	if _, err := lookedUp.DecodeSecret(); !errors.Is(err, s3auth.ErrMissingSecretKey) {
		t.Fatalf("LookupCredential + DecodeSecret without persistent key err = %v, want ErrMissingSecretKey", err)
	}
}

func TestKeysDefaultScopingNameLookupAndAuthPrecedence(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "ops-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "sec-auditor" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "bob" })

	adminKey := client.ActingAs(&admin).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":   "admin-own",
		"grants": "inherit",
	}).AssertCreated().AssertJSONPath("credential.username", admin.Username).JSON[actions.CreateKeyResult]()

	aliceKey := client.ActingAs(&alice).PostJSON("/snowy/api/v1/keys", map[string]any{
		"name":   "shared-name",
		"grants": "inherit",
	}).AssertCreated().AssertJSONPath("credential.username", alice.Username).JSON[actions.CreateKeyResult]()

	// Bare GET /keys defaults to caller's own keys even for admin.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys").
		AssertOK().
		AssertJSONCount("items", 1).
		AssertJSONPath("items.0.access_key_id", adminKey.Credential.AccessKeyID).
		AssertJSONPath("items.0.username", admin.Username)

	// ?all=true returns keys across all users with owner usernames; ?all=true&user= fails 422.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys?all=true").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.username", admin.Username).
		AssertJSONPath("items.1.username", alice.Username)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys?all=true&user=" + alice.Username).
		AssertUnprocessable().AssertInvalid("all")
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys?all=maybe").
		AssertUnprocessable().AssertInvalid("all")

	// Name lookup on GET: owning member without ?user=, admin and auditor with ?user=.
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/keys/shared-name").
		AssertOK().
		AssertJSONPath("access_key_id", aliceKey.Credential.AccessKeyID).
		AssertJSONPath("username", alice.Username)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys/shared-name?user="+alice.Username).
		AssertOK().
		AssertJSONPath("access_key_id", aliceKey.Credential.AccessKeyID).
		AssertJSONPath("username", alice.Username)
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/keys/shared-name?user="+alice.Username).
		AssertOK().
		AssertJSONPath("access_key_id", aliceKey.Credential.AccessKeyID).
		AssertJSONPath("username", alice.Username)

	// Access key ID with mismatched ?user= returns 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys/" + aliceKey.Credential.AccessKeyID + "?user=" + bob.Username).
		AssertNotFound()

	// Member Bob gets 403 with ?user=alice, and 404 (no cross-user leak) without ?user=.
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/keys/shared-name?user=" + alice.Username).AssertForbidden()
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/keys/shared-name").AssertNotFound()

	// Auth precedes validation on PATCH by name or ID.
	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/keys/shared-name?user="+alice.Username, map[string]any{
		"name": "Bad_Slug",
	}).AssertForbidden()
	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/keys/nonexistent", map[string]any{
		"name": "Bad_Slug",
	}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/keys/shared-name?user="+alice.Username, map[string]any{
		"name": "Bad_Slug",
	}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/keys/shared-name", map[string]any{
		"name": "Bad_Slug",
	}).AssertNotFound()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/keys/shared-name", map[string]any{
		"name": "Bad_Slug",
	}).AssertUnprocessable().AssertInvalid("name")

	// PATCH and DELETE by name work for owner and for admin with ?user=.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/keys/shared-name", map[string]any{
		"name": "alice-renamed",
	}).AssertOK().AssertJSONPath("name", "alice-renamed").AssertJSONPath("username", alice.Username)

	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/keys/alice-renamed?user="+alice.Username, map[string]any{
		"name": "admin-renamed",
	}).AssertOK().AssertJSONPath("name", "admin-renamed").AssertJSONPath("username", alice.Username)

	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/keys/admin-renamed?user=" + alice.Username).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/keys/admin-renamed?user=" + alice.Username).AssertForbidden()
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/keys/admin-renamed?user=" + alice.Username).AssertNoContent()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/keys/admin-renamed").AssertNotFound()
}
