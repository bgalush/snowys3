package feature_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/models"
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

	// /whoami returns current user without secrets.
	client.WithToken(loginA.Token).
		GetJSON("/snowy/api/v1/whoami").
		AssertOK().
		AssertJSONPath("username", alice.Username).
		AssertJSONPath("kind", "human").
		AssertJSONPath("role", "member").
		AssertJSONMissingPath("password").
		AssertJSONMissingPath("remember_token")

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
		AssertJSONPath("username", alice.Username)
}
