package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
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

	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "db", "test.sqlite")
	testutil.SeedSQLiteDB(t, dbPath)
	defaults := []laraveltest.Option{
		laraveltest.Env(map[string]string{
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
		}),
	}

	client := laraveltest.New(t, bootstrap.OptionsForTesting(dataDir), append(defaults, with...)...)
	t.Cleanup(func() {
		if svc := services.From(client.Context()); svc != nil && svc.Notifications != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = svc.Notifications.Close(ctx)
			cancel()
		}
	})
	return client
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

// LoginAdmin authenticates an admin user via POST /snowy/api/v1/login against
// srv.Handler and returns the minted Bearer token.
func LoginAdmin(t testing.TB, srv *server.Server, username, password string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	if err != nil {
		t.Fatalf("marshal login payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/snowy/api/v1/login", bytes.NewReader(payload))
	req.Host = "127.0.0.1"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /snowy/api/v1/login = %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Token == "" {
		t.Fatalf("decode login response: err=%v body=%s", err, rec.Body.String())
	}
	return resp.Token
}

// BootstrapServerAdmin extracts the first-boot setup token from bootstrapStderr
// (handling both plain-text and JSON startup notices), redeems it via
// POST /snowy/api/v1/bootstrap, and returns (adminBearerToken, setupToken).
func BootstrapServerAdmin(t testing.TB, srv *server.Server, bootstrapStderr *bytes.Buffer) (adminToken string, setupToken string) {
	t.Helper()
	const prefix = "First-boot setup token (single-use): "
	for line := range strings.SplitSeq(bootstrapStderr.String(), "\n") {
		trimmed := strings.TrimSpace(line)
		if tok, ok := strings.CutPrefix(trimmed, prefix); ok && tok != "" {
			setupToken = strings.TrimSpace(tok)
			break
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				SetupToken string `json:"setup_token"`
			}
			if err := json.Unmarshal([]byte(trimmed), &notice); err == nil && notice.SetupToken != "" {
				setupToken = notice.SetupToken
				break
			}
		}
	}
	if setupToken == "" {
		t.Fatalf("setup token missing in bootstrap stderr: %q", bootstrapStderr.String())
	}

	payload, err := json.Marshal(map[string]any{
		"setup_token": setupToken,
		"username":    "admin",
		"password":    "Sup3rSecretPass!",
	})
	if err != nil {
		t.Fatalf("marshal bootstrap payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/snowy/api/v1/bootstrap", bytes.NewReader(payload))
	req.Host = "127.0.0.1"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /snowy/api/v1/bootstrap = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Token == "" {
		t.Fatalf("decode bootstrap response: err=%v body=%s", err, rec.Body.String())
	}
	return resp.Token, setupToken
}
