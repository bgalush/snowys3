package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/services"
)

func New(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()
	return NewWithEnv(t, nil, with...)
}

// NewWithEnv builds an isolated *laraveltest.Client backed by a pre-migrated
// SQLite template database, merging any caller-supplied env overrides into the
// default testing environment and registering cleanup for Notifications,
// VectorCleaner, and Vectors.
func NewWithEnv(t testing.TB, overrides map[string]string, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "db", "test.sqlite")
	testutil.SeedSQLiteDB(t, dbPath)
	env := map[string]string{
		"APP_ENV":           "testing",
		"APP_DEBUG":         "true",
		"APP_KEY":           crypt.GenerateKey(crypt.AES256CBC),
		"BCRYPT_ROUNDS":     "4",
		"CACHE_STORE":       "memory",
		"DATABASE_URL":      testutil.SQLiteURL(dbPath),
		"MAIL_MAILER":       "log",
		"OTEL_SDK_DISABLED": "true",
		"QUEUE_CONNECTION":  "sync",
		"SESSION_COOKIE":    "snowy_session",
		"SESSION_DRIVER":    "memory",
		"SESSION_HTTP_ONLY": "true",
		"SESSION_PATH":      "/snowy",
		"SESSION_SAME_SITE": "lax",
		"WORKFLOW_STORE":    "memory",
	}
	maps.Copy(env, overrides)
	defaults := []laraveltest.Option{laraveltest.Env(env)}

	client := laraveltest.New(t, bootstrap.OptionsForTesting(dataDir), append(defaults, with...)...)
	t.Cleanup(func() {
		svc := services.From(client.Context())
		if svc == nil {
			return
		}
		if svc.Notifications != nil {
			closeTestService(t, "notifications", svc.Notifications.Close)
		}
		if svc.VectorCleaner != nil {
			closeTestService(t, "vector cleaner", svc.VectorCleaner.Close)
		}
		if svc.Vectors != nil {
			closeTestService(t, "vectors", svc.Vectors.Close)
		}
	})
	return client
}

func closeTestService(t testing.TB, name string, closeFn func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := closeFn(ctx); err != nil {
		t.Errorf("close %s: %v", name, err)
	}
}

// ServerOption mutates a server.Config before constructing a test *server.Server.
type ServerOption func(*server.Config)

// WithDataDir sets the server's data directory (defaults to t.TempDir() when unset).
func WithDataDir(dir string) ServerOption {
	return func(cfg *server.Config) {
		cfg.Storage.DataDir = dir
	}
}

// WithDev toggles --dev mode on the test server.
func WithDev(dev bool) ServerOption {
	return func(cfg *server.Config) {
		cfg.Dev = dev
	}
}

// WithMasterKey sets the persistent master encryption key on the test server.
func WithMasterKey(key string) ServerOption {
	return func(cfg *server.Config) {
		cfg.Security.SecretKey = key
	}
}

// WithPreviousMasterKeys sets previous master encryption keys for key-rotation tests.
func WithPreviousMasterKeys(keys ...string) ServerOption {
	return func(cfg *server.Config) {
		cfg.Security.PreviousSecretKeys = slices.Clone(keys)
	}
}

// WithBootstrapAdmin configures declarative initial admin credentials.
func WithBootstrapAdmin(username, password string) ServerOption {
	return func(cfg *server.Config) {
		cfg.Security.BootstrapAdminUsername = username
		cfg.Security.BootstrapAdminPassword = password
	}
}

// WithBootstrapStderr captures first-boot setup token / dev password notices.
func WithBootstrapStderr(w io.Writer) ServerOption {
	return func(cfg *server.Config) {
		cfg.BootstrapStderr = w
	}
}

// WithAudit sets the server's audit configuration.
func WithAudit(auditCfg snowycfg.AuditConfig) ServerOption {
	return func(cfg *server.Config) {
		cfg.Audit = auditCfg
	}
}

// WithBackups configures scheduled backup interval and retention.
func WithBackups(interval time.Duration, retention int) ServerOption {
	return func(cfg *server.Config) {
		cfg.Maintenance.BackupInterval = interval
		cfg.Maintenance.BackupRetention = retention
	}
}

// WithWebhooks configures outbound webhook SSRF allowlists and plain-HTTP opt-in.
func WithWebhooks(allowedCIDRs []string, allowHTTP bool) ServerOption {
	return func(cfg *server.Config) {
		cfg.Telemetry.WebhookAllowedCIDRs = slices.Clone(allowedCIDRs)
		v := allowHTTP
		cfg.Telemetry.WebhookAllowHTTP = &v
	}
}

// WithPublicURL sets HTTP.PublicURL on the test server.
func WithPublicURL(rawURL string) ServerOption {
	return func(cfg *server.Config) {
		cfg.HTTP.PublicURL = rawURL
	}
}

// WithTrustedProxies sets HTTP.TrustedProxies on the test server.
func WithTrustedProxies(proxies ...string) ServerOption {
	return func(cfg *server.Config) {
		cfg.HTTP.TrustedProxies = slices.Clone(proxies)
	}
}

// WithDefaultBlockPublicAccess toggles default bucket Public Access Block.
func WithDefaultBlockPublicAccess(enabled bool) ServerOption {
	return func(cfg *server.Config) {
		cfg.Security.DefaultBlockPublicAccess = enabled
	}
}

// WithDefaultBucketType overrides the server's default bucket storage type.
func WithDefaultBucketType(kind storage.StorageType) ServerOption {
	return func(cfg *server.Config) {
		cfg.Storage.DefaultBucketType = kind
	}
}

// WithMetricsPublic controls whether /snowy/metrics allows anonymous scrapes.
func WithMetricsPublic(public bool) ServerOption {
	return func(cfg *server.Config) {
		cfg.Telemetry.MetricsPublic = public
	}
}

// WithLogger sets an explicit slog.Logger on the test server.
func WithLogger(logger *slog.Logger) ServerOption {
	return func(cfg *server.Config) {
		cfg.Telemetry.Logger = logger
	}
}

// WithLogOutput configures structured log level, format, and output writer.
func WithLogOutput(level, format string, w io.Writer) ServerOption {
	return func(cfg *server.Config) {
		cfg.Telemetry.LogLevel = level
		cfg.Telemetry.LogFormat = format
		cfg.Telemetry.LogWriter = w
		cfg.Telemetry.Logger = nil
	}
}

// WithWorkerConcurrency sets Maintenance.WorkerConcurrency.
func WithWorkerConcurrency(n int) ServerOption {
	return func(cfg *server.Config) {
		cfg.Maintenance.WorkerConcurrency = n
	}
}

// WithConfig applies an arbitrary config mutator for specialized server tests.
func WithConfig(fn func(*server.Config)) ServerOption {
	return func(cfg *server.Config) {
		if fn != nil {
			fn(cfg)
		}
	}
}

// NewServer constructs a *server.Server with fast test defaults (pre-migrated
// SQLite template, synchronous=OFF, minimum bcrypt rounds, and disabled shutdown
// backups) while preserving any caller-supplied config fields.
func NewServer(t testing.TB, ctx context.Context, cfg server.Config) (*server.Server, error) {
	t.Helper()
	if cfg.Security.HashingRounds == 0 {
		cfg.Security.HashingRounds = hash.MinRounds
	}
	if len(cfg.Storage.TemplateDB) == 0 {
		cfg.Storage.TemplateDB = testutil.MustTemplateDBBytes(t)
	}
	cfg.Storage.SQLiteSyncOff = true
	cfg.Maintenance.DisableShutdownBackup = true
	return server.New(ctx, cfg)
}

// TryNewServer constructs a *server.Server using functional ServerOptions and
// fast test defaults (auto-provisioning t.TempDir() when DataDir/DBDir are
// empty and silencing default loggers/bootstrap stderr unless overridden).
func TryNewServer(t testing.TB, opts ...ServerOption) (*server.Server, error) {
	t.Helper()
	var cfg server.Config
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.Storage.DataDir == "" && cfg.Storage.DBDir == "" {
		cfg.Storage.DataDir = t.TempDir()
	}
	if cfg.Telemetry.Logger == nil && cfg.Telemetry.LogWriter == nil {
		cfg.Telemetry.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.BootstrapStderr == nil {
		cfg.BootstrapStderr = io.Discard
	}
	return NewServer(t, t.Context(), cfg)
}

// StartServer constructs a test *server.Server via TryNewServer, fails the test
// on startup error, and registers srv.Close via t.Cleanup.
func StartServer(t testing.TB, opts ...ServerOption) *server.Server {
	t.Helper()
	srv, err := TryNewServer(t, opts...)
	if err != nil {
		t.Fatalf("tests.StartServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// JSONResp wraps an in-process *httptest.ResponseRecorder with chainable
// status assertion and JSON decoding helpers.
type JSONResp struct {
	*httptest.ResponseRecorder
}

// AssertStatus fails t if the response HTTP status code does not equal want.
func (r *JSONResp) AssertStatus(t testing.TB, want int) *JSONResp {
	t.Helper()
	if r.Code != want {
		t.Fatalf("HTTP status = %d, want %d (body=%s)", r.Code, want, r.Body.String())
	}
	return r
}

// Decode unmarshals the JSON response body into dst or fails t.
func (r *JSONResp) Decode(t testing.TB, dst any) {
	t.Helper()
	if err := json.Unmarshal(r.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode JSON response: %v (body=%s)", err, r.Body.String())
	}
}

// DoServerJSON dispatches an in-process HTTP JSON request to h (typically
// srv.Handler) with optional Bearer token, extra headers, and JSON body.
func DoServerJSON(t testing.TB, h http.Handler, method, path, token string, headers map[string]string, body any) *JSONResp {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("DoServerJSON marshal %s %s: %v", method, path, err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, reader)
	req.Host = "127.0.0.1"
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return &JSONResp{ResponseRecorder: rec}
}

// ExtractSetupToken parses the single-use first-boot setup token from either a
// plain-text or JSON startup notice written to bootstrap stderr.
func ExtractSetupToken(t testing.TB, bootstrapStderr string) string {
	t.Helper()
	const prefix = "First-boot setup token (single-use): "
	for line := range strings.SplitSeq(bootstrapStderr, "\n") {
		trimmed := strings.TrimSpace(line)
		if tok, ok := strings.CutPrefix(trimmed, prefix); ok && tok != "" {
			return strings.TrimSpace(tok)
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				SetupToken string `json:"setup_token"`
			}
			if err := json.Unmarshal([]byte(trimmed), &notice); err == nil && notice.SetupToken != "" {
				return notice.SetupToken
			}
		}
	}
	t.Fatalf("setup token missing in bootstrap stderr: %q", bootstrapStderr)
	return ""
}

// LoginAdmin authenticates an admin user via POST /snowy/api/v1/login against
// srv.Handler and returns the minted Bearer token.
func LoginAdmin(t testing.TB, srv *server.Server, username, password string) string {
	t.Helper()
	var resp struct {
		Token string `json:"token"`
	}
	DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/login", "", nil, map[string]string{
		"username": username,
		"password": password,
	}).AssertStatus(t, http.StatusOK).Decode(t, &resp)
	if resp.Token == "" {
		t.Fatal("POST /snowy/api/v1/login returned empty token")
	}
	return resp.Token
}

// BootstrapServerAdmin extracts the first-boot setup token from bootstrapStderr
// (handling both plain-text and JSON startup notices), redeems it via
// POST /snowy/api/v1/bootstrap, and returns (adminBearerToken, setupToken).
func BootstrapServerAdmin(t testing.TB, srv *server.Server, bootstrapStderr *bytes.Buffer) (adminToken string, setupToken string) {
	t.Helper()
	setupToken = ExtractSetupToken(t, bootstrapStderr.String())
	var resp struct {
		Token string `json:"token"`
	}
	DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", nil, map[string]any{
		"setup_token": setupToken,
		"username":    "admin",
		"password":    "Sup3rSecretPass!",
	}).AssertStatus(t, http.StatusCreated).Decode(t, &resp)
	if resp.Token == "" {
		t.Fatal("POST /snowy/api/v1/bootstrap returned empty token")
	}
	return resp.Token, setupToken
}
