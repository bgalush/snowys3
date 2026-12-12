package feature_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestProductionBootstrapTokenRedemptionAndRejection(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	srv := tests.StartServer(t,
		tests.WithWorkerConcurrency(1),
		tests.WithBootstrapStderr(&stderr),
	)

	setupToken := tests.ExtractSetupToken(t, stderr.String())
	if !strings.HasPrefix(setupToken, "snowy_setup_") {
		t.Fatalf("unexpected setup token %q", setupToken)
	}

	appCtx := srv.App.Context(context.Background())
	if userCount, err := db.Table("users").Count(appCtx); err != nil || userCount != 0 {
		t.Fatalf("initial users count = (%d, %v), want (0, nil)", userCount, err)
	}
	if bootCount, err := db.Table("server_bootstrap").WhereNull("consumed_at").Count(appCtx); err != nil || bootCount != 1 {
		t.Fatalf("initial unconsumed server_bootstrap count = (%d, %v), want (1, nil)", bootCount, err)
	}

	// Invalid setup token -> 401; invalid username slug -> 422.
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", nil, map[string]any{
		"setup_token": "snowy_setup_wrong_token", "username": "root-admin", "password": "super-secret-pass",
	}).AssertStatus(t, http.StatusUnauthorized)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", nil, map[string]any{
		"setup_token": setupToken, "username": "Admin_User", "password": "super-secret-pass",
	}).AssertStatus(t, http.StatusUnprocessableEntity)

	// Valid setup token redeems once with 201 Created without leaking secret hash fields.
	rec := tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", nil, map[string]any{
		"setup_token": setupToken, "username": "root-admin", "password": "super-secret-pass",
	}).AssertStatus(t, http.StatusCreated)
	assertBootstrapResponseClean(t, rec.Body.Bytes())

	var redeemed actions.BootstrapRedeemResult
	rec.Decode(t, &redeemed)
	if redeemed.User.Username != "root-admin" || redeemed.User.Kind != models.KindHuman || redeemed.User.Role != models.RoleAdmin ||
		!strings.HasPrefix(redeemed.Token, "snowy_tok_") ||
		redeemed.TokenInfo.Name != "bootstrap" || redeemed.TokenInfo.UserID != redeemed.User.ID {
		t.Fatalf("unexpected redeemed bootstrap result: %+v", redeemed)
	}

	// Returned bearer token works immediately; second /bootstrap returns 409 Conflict.
	var whoami actions.WhoamiResponse
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/whoami", redeemed.Token, nil, nil).
		AssertStatus(t, http.StatusOK).
		Decode(t, &whoami)
	if whoami.User.Username != "root-admin" || whoami.User.Role != models.RoleAdmin ||
		whoami.Auth.Type != "bearer" || whoami.Auth.Token == nil ||
		whoami.Auth.Token.TokenID != redeemed.TokenInfo.TokenID || whoami.Auth.Token.Name != "bootstrap" ||
		!whoami.Capabilities.UsersManage || !whoami.Capabilities.BucketsCreate ||
		whoami.Server.EncryptionAvailable || whoami.Server.DevMode {
		t.Fatalf("unexpected post-bootstrap whoami response: %+v", whoami)
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", nil, map[string]any{
		"setup_token": setupToken, "username": "second-admin", "password": "another-secret-pass",
	}).AssertStatus(t, http.StatusConflict)
}

func assertBootstrapResponseClean(t *testing.T, raw []byte) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("unmarshal raw bootstrap response: %v", err)
	}
	if userMap, ok := body["user"].(map[string]any); ok {
		if _, hasPass := userMap["password"]; hasPass {
			t.Fatalf("bootstrap response leaked password field: %v", userMap)
		}
	}
	if tokMap, ok := body["token_info"].(map[string]any); ok {
		if _, hasHash := tokMap["token_hash"]; hasHash {
			t.Fatalf("bootstrap response leaked token_hash field: %v", tokMap)
		}
	}
}

func TestConcurrentBootstrapRace(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	srv := tests.StartServer(t,
		tests.WithWorkerConcurrency(1),
		tests.WithBootstrapStderr(&stderr),
	)
	setupToken := tests.ExtractSetupToken(t, stderr.String())

	type result struct {
		status int
		body   string
	}
	ready := make(chan struct{})
	results := make(chan result, 2)
	var wg sync.WaitGroup

	for _, username := range []string{"race-admin-1", "race-admin-2"} {
		wg.Go(func() {
			<-ready
			payload, _ := json.Marshal(map[string]any{
				"setup_token": setupToken, "username": username, "password": "super-secret-pass",
			})
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9000/snowy/api/v1/bootstrap", bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			rec := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rec, req)
			results <- result{status: rec.Code, body: rec.Body.String()}
		})
	}
	close(ready)
	wg.Wait()
	close(results)

	var statuses []int
	var bodies []string
	for res := range results {
		statuses = append(statuses, res.status)
		bodies = append(bodies, res.body)
	}
	slices.Sort(statuses)
	if !slices.Equal(statuses, []int{http.StatusCreated, http.StatusConflict}) {
		t.Fatalf("concurrent bootstrap statuses = %v (bodies=%v), want [201, 409]", statuses, bodies)
	}

	appCtx := srv.App.Context(context.Background())
	if userCount, err := db.Table("users").Count(appCtx); err != nil || userCount != 1 {
		t.Fatalf("users count after concurrent bootstrap = (%d, %v), want (1, nil)", userCount, err)
	}
	if unconsumed, err := db.Table("server_bootstrap").WhereNull("consumed_at").Count(appCtx); err != nil || unconsumed != 0 {
		t.Fatalf("unconsumed server_bootstrap count = (%d, %v), want (0, nil)", unconsumed, err)
	}
}

func TestDeclarativeBootstrapAdminIdempotentOnRestart(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	srv1 := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithBootstrapAdmin("ops-admin", "initial-password-123"),
		tests.WithWorkerConcurrency(1),
	)
	tests.LoginAdmin(t, srv1, "ops-admin", "initial-password-123")
	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}

	// Restart on the same DataDir with a different bootstrap password: must be a no-op.
	srv2 := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithBootstrapAdmin("ops-admin", "overwritten-password-999"),
		tests.WithWorkerConcurrency(1),
	)
	tests.DoServerJSON(t, srv2.Handler, http.MethodPost, "/snowy/api/v1/login", "", nil, map[string]any{
		"username": "ops-admin", "password": "overwritten-password-999",
	}).AssertStatus(t, http.StatusUnauthorized)
	tests.LoginAdmin(t, srv2, "ops-admin", "initial-password-123")

	if count, err := db.Table("users").Count(srv2.App.Context(context.Background())); err != nil || count != 1 {
		t.Fatalf("users count after restart = (%d, %v), want (1, nil)", count, err)
	}
}

func TestDevBootstrapAdminStderrSeeding(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	srv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithWorkerConcurrency(1),
		tests.WithBootstrapStderr(&stderr),
	)
	password := extractDevAdminPassword(t, stderr.String())
	tests.LoginAdmin(t, srv, "admin", password)

	// Also verify EnsureStartupBootstrap directly in isolated feature test context and idempotency.
	client := tests.New(t)
	var directErr bytes.Buffer
	if err := actions.EnsureStartupBootstrap(client.Context(), actions.StartupBootstrapConfig{
		Dev: true, Stderr: &directErr,
	}); err != nil {
		t.Fatalf("EnsureStartupBootstrap(Dev: true): %v", err)
	}
	directPass := extractDevAdminPassword(t, directErr.String())
	client.PostJSON("/snowy/api/v1/login", map[string]any{"username": "admin", "password": directPass}).AssertOK()

	directErr.Reset()
	if err := actions.EnsureStartupBootstrap(client.Context(), actions.StartupBootstrapConfig{
		Dev: true, Stderr: &directErr,
	}); err != nil {
		t.Fatalf("second EnsureStartupBootstrap: %v", err)
	}
	if directErr.Len() != 0 {
		t.Fatalf("expected second EnsureStartupBootstrap to be a no-op, got stderr %q", directErr.String())
	}
}

func TestBootstrapValidatesSetupTokenBeforeBcryptAndEnforcesDeclarativePasswordLength(t *testing.T) {
	t.Parallel()

	// 1. Declarative bootstrap MUST reject passwords shorter than 8 runes (including 4 multibyte runes = 8 bytes).
	for _, shortPass := range []string{"short77", "éééé"} {
		_, err := tests.TryNewServer(t, tests.WithBootstrapAdmin("ops-admin", shortPass), tests.WithWorkerConcurrency(1))
		if err == nil || !strings.Contains(err.Error(), "at least 8 characters") {
			t.Fatalf("server.New with declarative password %q err = %v, want min-length error", shortPass, err)
		}
	}
	unicodeSrv := tests.StartServer(t, tests.WithBootstrapAdmin("ops-admin", "éééééééé"), tests.WithWorkerConcurrency(1))
	_ = unicodeSrv.Close()

	// 2. Startup setup-token log uses configured scoped logger; invalid setup_token fails before password validation/bcrypt.
	var logBuf, stderr bytes.Buffer
	srv := tests.StartServer(t,
		tests.WithWorkerConcurrency(1),
		tests.WithLogger(slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))),
		tests.WithBootstrapStderr(&stderr),
	)
	assertBodyContains(t, logBuf.String(), `"msg":"server awaiting initial bootstrap via POST /snowy/api/v1/bootstrap"`)

	_, redeemErr := actions.RedeemBootstrapToken(srv.App.Context(context.Background()), actions.BootstrapRedeemInput{
		SetupToken: "snowy_setup_invalid_token",
		Username:   "root-admin",
		Password:   strings.Repeat("a", hash.MaxBytes+10),
	})
	if redeemErr == nil || !strings.Contains(redeemErr.Error(), "Invalid setup token") {
		t.Fatalf("RedeemBootstrapToken(invalid token, >72B password) err = %v, want Invalid setup token", redeemErr)
	}
}

func extractDevAdminPassword(t *testing.T, output string) string {
	t.Helper()
	const prefix = "Dev admin credentials: username=admin password="
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(trimmed, prefix); ok && val != "" {
			return strings.TrimSpace(val)
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				Password string `json:"password"`
			}
			if json.Unmarshal([]byte(trimmed), &notice) == nil && notice.Password != "" {
				return notice.Password
			}
		}
	}
	t.Fatalf("dev admin password not found in output %q", output)
	return ""
}
