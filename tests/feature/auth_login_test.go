package feature_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestLoginSuccessUniformRejectionsAndTokenNameValidation(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})
	disabled := client.Create(factories.DisabledUser, func(u *models.User) {
		u.Username = "disabled-alice"
	})
	svcUser := client.Create(factories.ServiceUser, func(u *models.User) {
		u.Username = "ci-runner"
	})

	// Valid human login succeeds with 200 and snowy_tok_<id>_<secret>.
	res := client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username":   alice.Username,
		"password":   "password",
		"token_name": "laptop-cli",
	}).
		AssertOK().
		AssertJSONPath("user.username", alice.Username).
		AssertJSONPath("user.kind", "human").
		AssertJSONPath("user.role", "member").
		AssertJSONPath("token_info.name", "laptop-cli").
		AssertJSONMissingPath("user.password").
		AssertJSONMissingPath("user.remember_token").
		AssertJSONMissingPath("token_info.token_hash")

	login := res.JSON[actions.LoginResult]()
	tokenID, secret, ok := actions.ParseBearerToken(login.Token)
	if !ok || len(tokenID) != 24 || strings.Contains(tokenID, "_") || secret == "" {
		t.Fatalf("unexpected bearer token format %q", login.Token)
	}
	if login.TokenInfo.TokenID != tokenID || login.TokenInfo.UserID != alice.ID {
		t.Fatalf("token_info mismatch: %+v (tokenID=%q, userID=%d)", login.TokenInfo, tokenID, alice.ID)
	}

	sum := sha256.Sum256([]byte(login.Token))
	client.AssertDatabaseHas("api_tokens", db.Values{
		"user_id":    alice.ID,
		"token_id":   tokenID,
		"name":       "laptop-cli",
		"token_hash": hex.EncodeToString(sum[:]),
	})

	// Duplicate token_name for same user returns 409 Conflict.
	client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username":   alice.Username,
		"password":   "password",
		"token_name": "laptop-cli",
	}).AssertStatus(409)

	// Past expires_at returns 422 on expires_at.
	client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username":   alice.Username,
		"password":   "password",
		"expires_at": client.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
	}).AssertUnprocessable().AssertInvalid("expires_at")

	// Invalid token_name slug returns 422 on token_name.
	client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username":   alice.Username,
		"password":   "password",
		"token_name": "Bad_Name",
	}).AssertUnprocessable().AssertInvalid("token_name")

	// Uniform 401 across unknown user, wrong password, disabled user, service account, and >72-byte password.
	for i, tc := range []struct {
		name     string
		username string
		password string
	}{
		{"unknown user", "nonexistent-user", "password"},
		{"wrong password", alice.Username, "wrong-password"},
		{"disabled user", disabled.Username, "password"},
		{"service account", svcUser.Username, "password"},
		{">72-byte password", alice.Username, strings.Repeat("a", 80)},
	} {
		// Use distinct IPs per subcase so we verify uniform 401 without tripping per-IP/user_ip throttling.
		ip := fmt.Sprintf("198.51.100.%d", 10+i)
		client.WithIP(ip).PostJSON("/snowy/api/v1/login", map[string]any{
			"username": tc.username,
			"password": tc.password,
		}).
			AssertUnauthorized().
			AssertJSONPath("message", "Invalid credentials.")
	}
}

func TestLoginDualKeyRateLimitingAndTravelRecovery(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})
	bob := client.Create(factories.User, func(u *models.User) {
		u.Username = "bob"
	})

	// 1. (username + ip) limit = 5/min: 5 failures -> 401, 6th -> 429 with Retry-After.
	ip1 := "203.0.113.10"
	for range 5 {
		client.WithIP(ip1).PostJSON("/snowy/api/v1/login", map[string]any{
			"username": alice.Username,
			"password": "wrong-password",
		}).AssertUnauthorized()
	}
	client.WithIP(ip1).PostJSON("/snowy/api/v1/login", map[string]any{
		"username": alice.Username,
		"password": "password",
	}).AssertTooManyRequests().AssertHeaderPresent("Retry-After")

	// Different IP can still attempt alice (user limit 10/min not reached yet) and ip1 can still attempt bob.
	client.WithIP(ip1).PostJSON("/snowy/api/v1/login", map[string]any{
		"username": bob.Username,
		"password": "password",
	}).AssertOK()

	// Advance clock by 61s: (alice + ip1) recovers and succeeds.
	client.Travel(61 * time.Second)
	client.WithIP(ip1).PostJSON("/snowy/api/v1/login", map[string]any{
		"username": alice.Username,
		"password": "password",
	}).AssertOK()

	// 2. (username) limit = 10/min across independent IPs.
	// Note: successful login above cleared user_ip and user keys for alice.
	for range 5 {
		client.WithIP("203.0.113.21").PostJSON("/snowy/api/v1/login", map[string]any{
			"username": alice.Username,
			"password": "wrong-password",
		}).AssertUnauthorized()
	}
	for range 5 {
		client.WithIP("203.0.113.22").PostJSON("/snowy/api/v1/login", map[string]any{
			"username": alice.Username,
			"password": "wrong-password",
		}).AssertUnauthorized()
	}
	// A brand new third IP attacking alice hits the global username limit (10/min).
	client.WithIP("203.0.113.23").PostJSON("/snowy/api/v1/login", map[string]any{
		"username": alice.Username,
		"password": "password",
	}).AssertTooManyRequests().AssertHeaderPresent("Retry-After")

	// 3. (ip) limit = 20/min across distinct usernames.
	attackerIP := "203.0.113.99"
	for i := range 20 {
		client.WithIP(attackerIP).PostJSON("/snowy/api/v1/login", map[string]any{
			"username": fmt.Sprintf("spray-user-%02d", i),
			"password": "wrong-password",
		}).AssertUnauthorized()
	}
	client.WithIP(attackerIP).PostJSON("/snowy/api/v1/login", map[string]any{
		"username": bob.Username,
		"password": "password",
	}).AssertTooManyRequests().AssertHeaderPresent("Retry-After")

	client.Travel(61 * time.Second)
	client.WithIP(attackerIP).PostJSON("/snowy/api/v1/login", map[string]any{
		"username": bob.Username,
		"password": "password",
	}).AssertOK()
}

func TestLogoutRevokesOnlyPresentingTokenAndWhoami(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})

	// Unauthenticated /whoami and /logout return 401.
	client.GetJSON("/snowy/api/v1/whoami").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/logout", nil).AssertUnauthorized()

	loginA := client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username":   alice.Username,
		"password":   "password",
		"token_name": "session-a",
	}).AssertOK().JSON[actions.LoginResult]()

	loginB := client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username":   alice.Username,
		"password":   "password",
		"token_name": "session-b",
	}).AssertOK().JSON[actions.LoginResult]()

	// /whoami returns structured {user, auth, capabilities, server} envelope without secrets.
	client.WithToken(loginA.Token).
		GetJSON("/snowy/api/v1/whoami").
		AssertOK().
		AssertJSONPath("user.username", alice.Username).
		AssertJSONPath("user.kind", "human").
		AssertJSONPath("user.role", "member").
		AssertJSONPath("auth.type", "bearer").
		AssertJSONPath("auth.token.token_id", loginA.TokenInfo.TokenID).
		AssertJSONPath("auth.token.name", "session-a").
		AssertJSONMissingPath("user.password").
		AssertJSONMissingPath("user.remember_token").
		AssertJSONMissingPath("auth.token.token_hash").
		AssertJSONMissingPath("auth.token.token")

	// Logout with token A revokes ONLY token A.
	client.WithToken(loginA.Token).
		PostJSON("/snowy/api/v1/logout", nil).
		AssertNoContent()

	client.WithToken(loginA.Token).
		GetJSON("/snowy/api/v1/whoami").
		AssertUnauthorized()

	// Sibling token B remains valid.
	client.WithToken(loginB.Token).
		GetJSON("/snowy/api/v1/whoami").
		AssertOK().
		AssertJSONPath("user.username", alice.Username).
		AssertJSONPath("auth.type", "bearer").
		AssertJSONPath("auth.token.token_id", loginB.TokenInfo.TokenID).
		AssertJSONPath("auth.token.name", "session-b")
}

func TestWhoamiCapabilitiesRoleFlagMatrixAndReadOnlyTokenLookup(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "cap-admin" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "cap-member" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "cap-auditor" })

	allAdminCaps := actions.WhoamiCapabilities{
		BucketsCreate:      true,
		UsersList:          true,
		UsersManage:        true,
		KeysListAll:        true,
		KeysManageOwn:      true,
		KeysManageAll:      true,
		TokensManageOwn:    true,
		TokensManageAll:    true,
		WebhooksView:       true,
		WebhooksManage:     true,
		WebhooksDeliveries: true,
		BackupsManage:      true,
		EncryptionRotate:   true,
		MetricsView:        true,
	}

	svc := services.From(client.Context())
	for _, tc := range []struct {
		name              string
		actor             *models.User
		allowMemberCreate bool
		metricsPublic     bool
		want              actions.WhoamiCapabilities
	}{
		{
			name:              "admin flags false",
			actor:             &admin,
			allowMemberCreate: false,
			metricsPublic:     false,
			want:              allAdminCaps,
		},
		{
			name:              "admin flags true",
			actor:             &admin,
			allowMemberCreate: true,
			metricsPublic:     true,
			want:              allAdminCaps,
		},
		{
			name:              "member allow_create=false metrics_public=false",
			actor:             &member,
			allowMemberCreate: false,
			metricsPublic:     false,
			want: actions.WhoamiCapabilities{
				KeysManageOwn:   true,
				TokensManageOwn: true,
				WebhooksView:    true,
			},
		},
		{
			name:              "member allow_create=true metrics_public=true",
			actor:             &member,
			allowMemberCreate: true,
			metricsPublic:     true,
			want: actions.WhoamiCapabilities{
				BucketsCreate:   true,
				KeysManageOwn:   true,
				TokensManageOwn: true,
				WebhooksView:    true,
				MetricsView:     true,
			},
		},
		{
			name:              "auditor metrics_public=false",
			actor:             &auditor,
			allowMemberCreate: true,
			metricsPublic:     false,
			want: actions.WhoamiCapabilities{
				UsersList:          true,
				KeysListAll:        true,
				WebhooksView:       true,
				WebhooksDeliveries: true,
				MetricsView:        true,
			},
		},
		{
			name:              "auditor metrics_public=true",
			actor:             &auditor,
			allowMemberCreate: false,
			metricsPublic:     true,
			want: actions.WhoamiCapabilities{
				UsersList:          true,
				KeysListAll:        true,
				WebhooksView:       true,
				WebhooksDeliveries: true,
				MetricsView:        true,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc.Security.AllowMemberBucketCreate = tc.allowMemberCreate
			svc.Telemetry.MetricsPublic = tc.metricsPublic

			got := client.ActingAs(tc.actor).
				GetJSON("/snowy/api/v1/whoami").
				AssertOK().
				AssertJSONPath("auth.type", "session").
				AssertJSONMissingPath("auth.token").
				JSON[actions.WhoamiResponse]()

			if got.User.Username != tc.actor.Username || got.User.Role != tc.actor.Role {
				t.Fatalf("whoami user = %+v, want username=%s role=%s", got.User, tc.actor.Username, tc.actor.Role)
			}
			if got.Capabilities != tc.want {
				t.Fatalf("capabilities = %+v, want %+v", got.Capabilities, tc.want)
			}
		})
	}

	// Direct actions.GetWhoami resolves bearer metadata read-only (never mutating last_used_at)
	// and never exposes another user's token if mismatched.
	exp := client.Now().Add(12 * time.Hour).UTC().Format(time.RFC3339)
	memberTok := client.ActingAs(&member).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name":       "readonly-check",
		"expires_at": exp,
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	memberCtx := auth.WithUser(client.Context(), &member)
	res, err := actions.GetWhoami(memberCtx, memberTok.Token)
	if err != nil {
		t.Fatalf("actions.GetWhoami: %v", err)
	}
	if res.Auth.Type != "bearer" || res.Auth.Token == nil || res.Auth.Token.TokenID != memberTok.TokenInfo.TokenID || res.Auth.Token.Name != "readonly-check" {
		t.Fatalf("unexpected direct GetWhoami auth: %+v", res.Auth)
	}
	if res.Auth.Token.ExpiresAt == nil {
		t.Fatal("expected expires_at on auth.token")
	}

	stored, err := model.Query[models.APIToken]().WhereEq("token_id", memberTok.TokenInfo.TokenID).First(client.Context())
	if err != nil {
		t.Fatalf("query token after direct GetWhoami: %v", err)
	}
	if stored.LastUsedAt != nil {
		t.Fatalf("direct GetWhoami mutated last_used_at = %v, want nil", stored.LastUsedAt)
	}

	// Cross-user token mismatch must never resolve another user's token metadata.
	adminCtx := auth.WithUser(client.Context(), &admin)
	mismatched, err := actions.GetWhoami(adminCtx, memberTok.Token)
	if err != nil {
		t.Fatalf("actions.GetWhoami(mismatched): %v", err)
	}
	if mismatched.Auth.Type != "bearer" || mismatched.Auth.Token != nil {
		t.Fatalf("mismatched GetWhoami leaked token: %+v", mismatched.Auth)
	}
}

func TestWhoamiServerDefaultsKeyedVsUnkeyed(t *testing.T) {
	t.Parallel()

	// 1. Production server with persistent --master-key and custom policy defaults.
	keyedSrv := tests.StartServer(t,
		tests.WithBootstrapAdmin("ops-admin", "KeyedAdminPass123!"),
		tests.WithMasterKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
		tests.WithDefaultBucketType(storage.StorageFiletree),
		tests.WithDefaultBlockPublicAccess(true),
		tests.WithMetricsPublic(true),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.Storage.DefaultBucketMaxBytes = 1048576
			cfg.Storage.DefaultBucketMaxObjects = 250
			cfg.Security.AllowMemberBucketCreate = false
		}),
	)

	adminTok := tests.LoginAdmin(t, keyedSrv, "ops-admin", "KeyedAdminPass123!")

	var keyedAdminWhoami actions.WhoamiResponse
	tests.DoServerJSON(t, keyedSrv.Handler, http.MethodGet, "/snowy/api/v1/whoami", adminTok, nil, nil).
		AssertStatus(t, http.StatusOK).
		Decode(t, &keyedAdminWhoami)

	if !keyedAdminWhoami.Server.EncryptionAvailable || keyedAdminWhoami.Server.DevMode ||
		keyedAdminWhoami.Server.DefaultBucketType != storage.StorageFiletree ||
		keyedAdminWhoami.Server.DefaultBucketMaxBytes != 1048576 ||
		keyedAdminWhoami.Server.DefaultBucketMaxObjects != 250 ||
		!keyedAdminWhoami.Server.DefaultBlockPublicAccess {
		t.Fatalf("unexpected keyed server info: %+v", keyedAdminWhoami.Server)
	}
	if keyedAdminWhoami.Auth.Type != "bearer" || keyedAdminWhoami.Auth.Token == nil || keyedAdminWhoami.Auth.Token.LastUsedAt == nil {
		t.Fatalf("expected bearer auth metadata with last_used_at, got %+v", keyedAdminWhoami.Auth)
	}
	if !keyedAdminWhoami.Capabilities.EncryptionRotate || !keyedAdminWhoami.Capabilities.BucketsCreate {
		t.Fatalf("expected admin capabilities true, got %+v", keyedAdminWhoami.Capabilities)
	}

	// Create a member and verify server flags drive member capabilities.
	tests.DoServerJSON(t, keyedSrv.Handler, http.MethodPost, "/snowy/api/v1/users", adminTok, nil, map[string]any{
		"username": "keyed-member",
		"kind":     "human",
		"role":     "member",
		"password": "MemberPass123!",
	}).AssertStatus(t, http.StatusCreated)
	memberTok := tests.LoginAdmin(t, keyedSrv, "keyed-member", "MemberPass123!")

	var keyedMemberWhoami actions.WhoamiResponse
	tests.DoServerJSON(t, keyedSrv.Handler, http.MethodGet, "/snowy/api/v1/whoami", memberTok, nil, nil).
		AssertStatus(t, http.StatusOK).
		Decode(t, &keyedMemberWhoami)
	if keyedMemberWhoami.Capabilities.BucketsCreate || !keyedMemberWhoami.Capabilities.MetricsView || keyedMemberWhoami.Capabilities.EncryptionRotate {
		t.Fatalf("unexpected keyed member capabilities: %+v", keyedMemberWhoami.Capabilities)
	}
	if !keyedMemberWhoami.Server.EncryptionAvailable {
		t.Fatalf("expected server.encryption_available=true for member too, got %+v", keyedMemberWhoami.Server)
	}

	// 2. Unkeyed --dev server: encryption_available=false even though admin capabilities.encryption_rotate=true.
	devSrv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithBootstrapAdmin("dev-admin", "DevAdminPass123!"),
		tests.WithDefaultBlockPublicAccess(false),
	)
	devTok := tests.LoginAdmin(t, devSrv, "dev-admin", "DevAdminPass123!")

	var devWhoami actions.WhoamiResponse
	tests.DoServerJSON(t, devSrv.Handler, http.MethodGet, "/snowy/api/v1/whoami", devTok, nil, nil).
		AssertStatus(t, http.StatusOK).
		Decode(t, &devWhoami)

	if devWhoami.Server.EncryptionAvailable || !devWhoami.Server.DevMode ||
		devWhoami.Server.DefaultBucketType != storage.StorageMemory ||
		devWhoami.Server.DefaultBlockPublicAccess {
		t.Fatalf("unexpected dev server info: %+v", devWhoami.Server)
	}
	if !devWhoami.Capabilities.EncryptionRotate {
		t.Fatalf("admin capabilities.encryption_rotate must reflect RBAC (true) even when server.encryption_available=false: %+v", devWhoami.Capabilities)
	}
}
