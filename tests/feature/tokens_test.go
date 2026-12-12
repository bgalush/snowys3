package feature_test

import (
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestBearerTokenAuthExpiryAndDisabledUser(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "ops-admin"
	})
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})

	// Create a short-lived token (expires in 1 hour) and a non-expiring token.
	shortRes := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name":       "short-lived",
		"expires_at": client.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	permRes := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "permanent",
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	// Malformed / wrong-secret / unknown tokens are rejected with 401.
	for _, badTok := range []string{
		"not-a-snowy-token",
		"snowy_tok_onlyonepart",
		"snowy_tok_" + shortRes.TokenInfo.TokenID + "_wrongsecretvalue",
		"snowy_tok_NonExistentTokenID1234_someRandomSecretValue",
	} {
		client.WithToken(badTok).GetJSON("/snowy/api/v1/whoami").AssertUnauthorized()
	}

	// Valid bearer tokens succeed.
	client.WithToken(shortRes.Token).GetJSON("/snowy/api/v1/whoami").
		AssertOK().
		AssertJSONPath("user.username", alice.Username).
		AssertJSONPath("auth.type", "bearer").
		AssertJSONPath("auth.token.token_id", shortRes.TokenInfo.TokenID).
		AssertJSONPath("auth.token.name", "short-lived").
		AssertJSONMissingPath("auth.token.token_hash")

	// Advance clock past expiry: short-lived token is rejected while permanent token remains valid.
	client.Travel(2 * time.Hour)
	client.WithToken(shortRes.Token).GetJSON("/snowy/api/v1/whoami").AssertUnauthorized()
	client.WithToken(permRes.Token).GetJSON("/snowy/api/v1/whoami").AssertOK()

	// Disabling alice immediately invalidates her active bearer token.
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/users/"+alice.Username, map[string]any{
		"disabled": true,
	}).AssertOK()

	client.WithToken(permRes.Token).GetJSON("/snowy/api/v1/whoami").AssertUnauthorized()
}

func TestBearerTokenDebouncedLastUsedAt(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})

	created := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "cli-token",
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	// First authenticated request sets last_used_at.
	firstWhoami := client.WithToken(created.Token).GetJSON("/snowy/api/v1/whoami").
		AssertOK().
		AssertJSONPath("auth.type", "bearer").
		AssertJSONPath("auth.token.token_id", created.TokenInfo.TokenID).
		AssertJSONMissingPath("auth.token.token_hash").
		JSON[actions.WhoamiResponse]()
	if firstWhoami.Auth.Token == nil || firstWhoami.Auth.Token.LastUsedAt == nil {
		t.Fatalf("expected auth.token.last_used_at in /whoami response, got %+v", firstWhoami.Auth)
	}

	tok1, err := model.Query[models.APIToken]().
		WhereEq("token_id", created.TokenInfo.TokenID).
		First(client.Context())
	if err != nil {
		t.Fatalf("query token after first request: %v", err)
	}
	if tok1.LastUsedAt == nil {
		t.Fatal("expected last_used_at to be populated on first bearer request")
	}
	firstUsed := *tok1.LastUsedAt

	// Second request within <60s must NOT rewrite last_used_at.
	client.Travel(30 * time.Second)
	secondWhoami := client.WithToken(created.Token).GetJSON("/snowy/api/v1/whoami").AssertOK().JSON[actions.WhoamiResponse]()
	if secondWhoami.Auth.Token == nil || secondWhoami.Auth.Token.LastUsedAt == nil || !secondWhoami.Auth.Token.LastUsedAt.Equal(firstUsed) {
		t.Fatalf("expected /whoami auth.token.last_used_at to stay debounced at %v, got %+v", firstUsed, secondWhoami.Auth.Token)
	}

	tok2, err := model.Query[models.APIToken]().
		WhereEq("token_id", created.TokenInfo.TokenID).
		First(client.Context())
	if err != nil {
		t.Fatalf("query token after <60s request: %v", err)
	}
	if tok2.LastUsedAt == nil || !tok2.LastUsedAt.Equal(firstUsed) {
		t.Fatalf("last_used_at changed within debounce window: got %v, want %v", tok2.LastUsedAt, firstUsed)
	}

	// Advance past 60s total (30s + 31s = 61s): next request updates last_used_at.
	client.Travel(31 * time.Second)
	client.WithToken(created.Token).GetJSON("/snowy/api/v1/whoami").AssertOK()

	tok3, err := model.Query[models.APIToken]().
		WhereEq("token_id", created.TokenInfo.TokenID).
		First(client.Context())
	if err != nil {
		t.Fatalf("query token after >=60s request: %v", err)
	}
	if tok3.LastUsedAt == nil || !tok3.LastUsedAt.After(firstUsed) {
		t.Fatalf("expected last_used_at to advance after 61s: first=%v got=%v", firstUsed, tok3.LastUsedAt)
	}
}

func TestTokensCRUDSelfAdminAndMemberRBAC(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "ops-admin"
	})
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})
	bob := client.Create(factories.User, func(u *models.User) {
		u.Username = "bob"
	})

	// Unauthenticated access returns 401.
	client.GetJSON("/snowy/api/v1/auth/tokens").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": "unauth"}).AssertUnauthorized()
	client.PatchJSON("/snowy/api/v1/auth/tokens/missing", map[string]any{"name": "x"}).AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/auth/tokens/missing").AssertUnauthorized()

	// Alice creates two tokens (second with expires_at).
	futureExp := client.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	t1 := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "ci-token",
	}).
		AssertCreated().
		AssertJSONPath("token_info.name", "ci-token").
		AssertJSONPath("token_info.user_id", alice.ID).
		AssertJSONMissingPath("token_info.token_hash").
		JSON[actions.CreateTokenResult]()

	if !strings.HasPrefix(t1.Token, "snowy_tok_") {
		t.Fatalf("expected snowy_tok_ prefix, got %q", t1.Token)
	}

	t2 := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name":       "temp-token",
		"expires_at": futureExp,
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	// Duplicate token name for same user returns 409 Conflict.
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "ci-token",
	}).AssertStatus(409)

	// Invalid slug or past expires_at returns 422.
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "Bad_Token",
	}).AssertUnprocessable().AssertInvalid("name")
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name":       "past-tok",
		"expires_at": client.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
	}).AssertUnprocessable().AssertInvalid("expires_at")

	// Alice lists her tokens ordered by id ASC with no secrets.
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/auth/tokens").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.token_id", t1.TokenInfo.TokenID).
		AssertJSONPath("items.1.token_id", t2.TokenInfo.TokenID).
		AssertJSONMissingPath("items.0.token_hash").
		AssertJSONMissingPath("items.0.token")

	// Idempotent same-name PATCH succeeds (200); colliding with sibling name fails (409).
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/auth/tokens/"+t1.TokenInfo.TokenID, map[string]any{
		"name": "ci-token",
	}).AssertOK().AssertJSONPath("name", "ci-token")

	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/auth/tokens/"+t1.TokenInfo.TokenID, map[string]any{
		"name": "temp-token",
	}).AssertStatus(409)

	// PATCH by name clears expires_at to null and renames token.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/auth/tokens/temp-token", map[string]any{
		"name":       "promoted-token",
		"expires_at": nil,
	}).
		AssertOK().
		AssertJSONPath("name", "promoted-token").
		AssertJSONPath("expires_at", nil)

	client.AssertDatabaseHas("api_tokens", db.Values{
		"token_id":   t2.TokenInfo.TokenID,
		"name":       "promoted-token",
		"expires_at": nil,
	})

	// Member Bob cannot view, create, patch, or delete Alice's tokens via ?user= or token_id.
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/auth/tokens?user=" + alice.Username).AssertForbidden()
	client.ActingAs(&bob).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "bobs-for-alice",
		"user": alice.Username,
	}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/auth/tokens/"+t1.TokenInfo.TokenID, map[string]any{
		"name": "hijacked",
	}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/auth/tokens/ci-token?user="+alice.Username, map[string]any{
		"name": "hijacked",
	}).AssertForbidden()
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/auth/tokens/" + t1.TokenInfo.TokenID).AssertForbidden()
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/auth/tokens/ci-token?user=" + alice.Username).AssertForbidden()

	// Admin can create, list, patch, and delete tokens for Alice.
	adminForAlice := client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "admin-minted",
		"user": alice.Username,
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/auth/tokens?user="+alice.Username).
		AssertOK().
		AssertJSONCount("items", 3)

	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/auth/tokens/"+adminForAlice.TokenInfo.TokenID, map[string]any{
		"name": "admin-renamed",
	}).AssertOK().AssertJSONPath("name", "admin-renamed")

	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/auth/tokens/admin-renamed?user=" + alice.Username).
		AssertNoContent()
	client.WithToken(adminForAlice.Token).GetJSON("/snowy/api/v1/whoami").AssertUnauthorized()

	// Alice deletes her own token by token_id, and missing token returns 404.
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/auth/tokens/" + t1.TokenInfo.TokenID).AssertNoContent()
	client.WithToken(t1.Token).GetJSON("/snowy/api/v1/whoami").AssertUnauthorized()
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/auth/tokens/" + t1.TokenInfo.TokenID).AssertNotFound()
}

func TestAuditorTokensReadOnlyAndLogout(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "ops-admin"
	})
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})
	auditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "sec-auditor"
	})

	// Admin mints a time-limited token for the auditor.
	exp := client.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	audTok := client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name":       "audit-session",
		"user":       auditor.Username,
		"expires_at": exp,
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	// Auditor can list its own tokens, but not another user's tokens.
	client.WithToken(audTok.Token).GetJSON("/snowy/api/v1/auth/tokens").
		AssertOK().
		AssertJSONCount("items", 1).
		AssertJSONPath("items.0.token_id", audTok.TokenInfo.TokenID)
	client.WithToken(audTok.Token).GetJSON("/snowy/api/v1/auth/tokens?user=" + alice.Username).
		AssertForbidden()

	// Auditor cannot mint new tokens, mutate/remove expiry on its own token, or delete tokens via /auth/tokens.
	client.WithToken(audTok.Token).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "self-minted-permanent",
	}).AssertForbidden()
	client.WithToken(audTok.Token).PatchJSON("/snowy/api/v1/auth/tokens/"+audTok.TokenInfo.TokenID, map[string]any{
		"expires_at": nil,
	}).AssertForbidden()
	client.WithToken(audTok.Token).DeleteJSON("/snowy/api/v1/auth/tokens/" + audTok.TokenInfo.TokenID).
		AssertForbidden()

	// Auditor can still revoke its presenting session token via POST /snowy/api/v1/logout.
	client.WithToken(audTok.Token).PostJSON("/snowy/api/v1/logout", nil).AssertNoContent()
	client.WithToken(audTok.Token).GetJSON("/snowy/api/v1/whoami").AssertUnauthorized()
}

func TestTokensAuthPrecedesValidation(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})
	bob := client.Create(factories.User, func(u *models.User) {
		u.Username = "bob"
	})
	auditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "sec-auditor"
	})

	aliceTok := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "alice-tok",
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	// Auditor receives 403 (never 422) even when sending invalid payloads to POST or PATCH /auth/tokens.
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "Bad_Slug",
	}).AssertForbidden()
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{}).AssertForbidden()
	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/auth/tokens/"+aliceTok.TokenInfo.TokenID, map[string]any{
		"name": "Bad_Slug",
	}).AssertForbidden()
	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/auth/tokens/nonexistent", map[string]any{
		"name": "Bad_Slug",
	}).AssertForbidden()

	// Member targeting another user receives 403 (never 422) on invalid payloads to POST or PATCH /auth/tokens.
	client.ActingAs(&bob).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "Bad_Slug",
		"user": alice.Username,
	}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/auth/tokens/"+aliceTok.TokenInfo.TokenID, map[string]any{
		"name": "Bad_Slug",
	}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/auth/tokens/alice-tok?user="+alice.Username, map[string]any{
		"name": "Bad_Slug",
	}).AssertForbidden()
	// Without ?user=, name-addressed lookup resolves against Bob's own namespace -> 404 (not 422, and no leak of Alice's token).
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/auth/tokens/alice-tok", map[string]any{
		"name": "Bad_Slug",
	}).AssertNotFound()
	// Owner PATCHing own token by name with invalid payload still receives 422 validation error.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/auth/tokens/alice-tok", map[string]any{
		"name": "Bad_Slug",
	}).AssertUnprocessable().AssertInvalid("name")
}
