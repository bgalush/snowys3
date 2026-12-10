package feature_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestProductionBootstrapTokenRedemptionAndRejection(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	srv, err := tests.NewServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &stderr,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	setupToken := extractPrefixedLineValue(t, stderr.String(), "First-boot setup token (single-use): ")
	if !strings.HasPrefix(setupToken, "snowy_setup_") {
		t.Fatalf("unexpected setup token %q", setupToken)
	}

	appCtx := srv.App.Context(context.Background())
	userCount, err := db.Table("users").Count(appCtx)
	if err != nil || userCount != 0 {
		t.Fatalf("initial users count = (%d, %v), want (0, nil)", userCount, err)
	}
	bootCount, err := db.Table("server_bootstrap").WhereNull("consumed_at").Count(appCtx)
	if err != nil || bootCount != 1 {
		t.Fatalf("initial unconsumed server_bootstrap count = (%d, %v), want (1, nil)", bootCount, err)
	}

	// Invalid setup token returns 401 Unauthorized.
	rec := doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", map[string]any{
		"setup_token": "snowy_setup_wrong_token",
		"username":    "root-admin",
		"password":    "super-secret-pass",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid setup token status = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}

	// Invalid username slug returns 422 Unprocessable Entity.
	rec = doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", map[string]any{
		"setup_token": setupToken,
		"username":    "Admin_User",
		"password":    "super-secret-pass",
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid username status = %d, want 422 (body=%s)", rec.Code, rec.Body.String())
	}

	// Valid setup token redeems once with 201 Created and returns user + bearer token.
	rec = doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", map[string]any{
		"setup_token": setupToken,
		"username":    "root-admin",
		"password":    "super-secret-pass",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid bootstrap status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	var rawBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rawBody); err != nil {
		t.Fatalf("unmarshal raw bootstrap response: %v", err)
	}
	if userMap, ok := rawBody["user"].(map[string]any); ok {
		if _, hasPass := userMap["password"]; hasPass {
			t.Fatalf("bootstrap response leaked password field: %v", userMap)
		}
	}
	if tokMap, ok := rawBody["token_info"].(map[string]any); ok {
		if _, hasHash := tokMap["token_hash"]; hasHash {
			t.Fatalf("bootstrap response leaked token_hash field: %v", tokMap)
		}
	}

	var redeemed actions.BootstrapRedeemResult
	if err := json.Unmarshal(rec.Body.Bytes(), &redeemed); err != nil {
		t.Fatalf("unmarshal bootstrap result: %v", err)
	}
	if redeemed.User.Username != "root-admin" || redeemed.User.Kind != models.KindHuman || redeemed.User.Role != models.RoleAdmin {
		t.Fatalf("unexpected redeemed user: %+v", redeemed.User)
	}
	if !strings.HasPrefix(redeemed.Token, "snowy_tok_") {
		t.Fatalf("unexpected redeemed bearer token: %q", redeemed.Token)
	}
	if redeemed.TokenInfo.Name != "bootstrap" || redeemed.TokenInfo.UserID != redeemed.User.ID {
		t.Fatalf("unexpected redeemed token_info: %+v", redeemed.TokenInfo)
	}

	// Returned bearer token works immediately against /whoami.
	whoamiRec := doServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/whoami", redeemed.Token, nil)
	if whoamiRec.Code != http.StatusOK {
		t.Fatalf("whoami with bootstrap token = %d, want 200 (body=%s)", whoamiRec.Code, whoamiRec.Body.String())
	}

	// Second call to /bootstrap fails with 409 Conflict.
	rec2 := doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", map[string]any{
		"setup_token": setupToken,
		"username":    "second-admin",
		"password":    "another-secret-pass",
	})
	if rec2.Code != http.StatusConflict {
		t.Fatalf("second bootstrap status = %d, want 409 (body=%s)", rec2.Code, rec2.Body.String())
	}
}

func TestConcurrentBootstrapRace(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	srv, err := tests.NewServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &stderr,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	setupToken := extractPrefixedLineValue(t, stderr.String(), "First-boot setup token (single-use): ")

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
				"setup_token": setupToken,
				"username":    username,
				"password":    "super-secret-pass",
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
	if len(statuses) != 2 || statuses[0] != http.StatusCreated || statuses[1] != http.StatusConflict {
		t.Fatalf("concurrent bootstrap statuses = %v (bodies=%v), want [201, 409]", statuses, bodies)
	}

	appCtx := srv.App.Context(context.Background())
	userCount, err := db.Table("users").Count(appCtx)
	if err != nil || userCount != 1 {
		t.Fatalf("users count after concurrent bootstrap = (%d, %v), want (1, nil)", userCount, err)
	}
	unconsumed, err := db.Table("server_bootstrap").WhereNull("consumed_at").Count(appCtx)
	if err != nil || unconsumed != 0 {
		t.Fatalf("unconsumed server_bootstrap count = (%d, %v), want (0, nil)", unconsumed, err)
	}
}

func TestDeclarativeBootstrapAdminIdempotentOnRestart(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	srv1, err := tests.NewServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "ops-admin", BootstrapAdminPassword: "initial-password-123"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: logger},
	})
	if err != nil {
		t.Fatalf("first server.New: %v", err)
	}

	login1 := doServerJSON(t, srv1.Handler, http.MethodPost, "/snowy/api/v1/login", "", map[string]any{
		"username": "ops-admin",
		"password": "initial-password-123",
	})
	if login1.Code != http.StatusOK {
		_ = srv1.Close()
		t.Fatalf("initial login status = %d, want 200 (body=%s)", login1.Code, login1.Body.String())
	}
	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}

	// Restart on the same DataDir with a different bootstrap password: must be a no-op.
	srv2, err := tests.NewServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "ops-admin", BootstrapAdminPassword: "overwritten-password-999"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: logger},
	})
	if err != nil {
		t.Fatalf("second server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv2.Close() })

	badLogin := doServerJSON(t, srv2.Handler, http.MethodPost, "/snowy/api/v1/login", "", map[string]any{
		"username": "ops-admin",
		"password": "overwritten-password-999",
	})
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("login with restarted bootstrap password = %d, want 401", badLogin.Code)
	}

	goodLogin := doServerJSON(t, srv2.Handler, http.MethodPost, "/snowy/api/v1/login", "", map[string]any{
		"username": "ops-admin",
		"password": "initial-password-123",
	})
	if goodLogin.Code != http.StatusOK {
		t.Fatalf("login with original password after restart = %d, want 200 (body=%s)", goodLogin.Code, goodLogin.Body.String())
	}

	count, err := db.Table("users").Count(srv2.App.Context(context.Background()))
	if err != nil || count != 1 {
		t.Fatalf("users count after restart = (%d, %v), want (1, nil)", count, err)
	}
}

func TestDevBootstrapAdminStderrSeeding(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	srv, err := tests.NewServer(t, context.Background(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &stderr,
	})
	if err != nil {
		t.Fatalf("server.New --dev: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	password := extractPrefixedLineValue(t, stderr.String(), "Dev admin credentials: username=admin password=")
	if password == "" {
		t.Fatalf("expected non-empty dev admin password in stderr: %q", stderr.String())
	}

	loginRec := doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/login", "", map[string]any{
		"username": "admin",
		"password": password,
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("dev admin login status = %d, want 200 (body=%s)", loginRec.Code, loginRec.Body.String())
	}

	// Also verify EnsureStartupBootstrap directly in isolated feature test context and idempotency.
	client := tests.New(t)
	var directErr bytes.Buffer
	if err := actions.EnsureStartupBootstrap(client.Context(), actions.StartupBootstrapConfig{
		Dev:    true,
		Stderr: &directErr,
	}); err != nil {
		t.Fatalf("EnsureStartupBootstrap(Dev: true): %v", err)
	}
	directPass := extractPrefixedLineValue(t, directErr.String(), "Dev admin credentials: username=admin password=")
	if directPass == "" {
		t.Fatalf("expected direct dev admin password, got %q", directErr.String())
	}
	client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username": "admin",
		"password": directPass,
	}).AssertOK()

	directErr.Reset()
	if err := actions.EnsureStartupBootstrap(client.Context(), actions.StartupBootstrapConfig{
		Dev:    true,
		Stderr: &directErr,
	}); err != nil {
		t.Fatalf("second EnsureStartupBootstrap: %v", err)
	}
	if directErr.Len() != 0 {
		t.Fatalf("expected second EnsureStartupBootstrap to be a no-op, got stderr %q", directErr.String())
	}
}

func TestBootstrapValidatesSetupTokenBeforeBcryptAndEnforcesDeclarativePasswordLength(t *testing.T) {
	t.Parallel()

	// 1. Declarative bootstrap MUST reject passwords shorter than 8 characters (including 4 multibyte runes = 8 bytes).
	for _, shortPass := range []string{"short77", "éééé"} {
		_, err := server.New(context.Background(), server.Config{

			Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "ops-admin", BootstrapAdminPassword: shortPass}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		})
		if err == nil || !strings.Contains(err.Error(), "at least 8 characters") {
			t.Fatalf("server.New with declarative password %q err = %v, want min-length error", shortPass, err)
		}
	}
	// An 8-rune multibyte password succeeds.
	unicodeSrv, err := server.New(context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "ops-admin", BootstrapAdminPassword: "éééééééé"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("server.New with 8-rune multibyte declarative password: %v", err)
	}
	_ = unicodeSrv.Close()

	// 2. Startup setup-token log MUST use the configured scoped logger (respecting format/level),
	// and RedeemBootstrapToken MUST validate setup_token before password validation / bcrypt.
	var logBuf bytes.Buffer
	var stderr bytes.Buffer
	srv, err := server.New(context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))}, BootstrapStderr: &stderr,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if !strings.Contains(logBuf.String(), `"msg":"server awaiting initial bootstrap via POST /snowy/api/v1/bootstrap"`) {
		t.Fatalf("expected bootstrap awaiting log in configured JSON logger, got: %s", logBuf.String())
	}

	// Calling RedeemBootstrapToken directly with an invalid setup token and a password > hash.MaxBytes
	// MUST return 401 Unauthorized (never reaching password validation or bcrypt hashing).
	appCtx := srv.App.Context(context.Background())
	_, redeemErr := actions.RedeemBootstrapToken(appCtx, actions.BootstrapRedeemInput{
		SetupToken: "snowy_setup_invalid_token",
		Username:   "root-admin",
		Password:   strings.Repeat("a", hash.MaxBytes+10),
	})
	if redeemErr == nil || !strings.Contains(redeemErr.Error(), "Invalid setup token") {
		t.Fatalf("RedeemBootstrapToken(invalid token, >72B password) err = %v, want Invalid setup token", redeemErr)
	}
}

func extractPrefixedLineValue(t *testing.T, output, prefix string) string {
	t.Helper()
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(trimmed, prefix); ok {
			return strings.TrimSpace(val)
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				SetupToken string `json:"setup_token"`
				Password   string `json:"password"`
			}
			if err := json.Unmarshal([]byte(trimmed), &notice); err == nil {
				if strings.Contains(prefix, "setup token") && notice.SetupToken != "" {
					return notice.SetupToken
				}
				if strings.Contains(prefix, "password=") && notice.Password != "" {
					return notice.Password
				}
			}
		}
	}
	t.Fatalf("prefix %q not found in output %q", prefix, output)
	return ""
}

func doServerJSON(t *testing.T, handler http.Handler, method, target, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:9000"+target, reader)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}
