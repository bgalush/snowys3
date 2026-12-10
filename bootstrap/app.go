package bootstrap

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/middleware"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/commands"
	"github.com/bgalush/snowys3/database/migrations"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/jobs"
	snowymw "github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/routes"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/workflows"
)

var defaultTrustedProxies = []string{"127.0.0.1/8", "::1/128"}

// DefaultTrustedProxies returns a fresh copy of SnowyS3's loopback proxy trust list.
func DefaultTrustedProxies() []string {
	return slices.Clone(defaultTrustedProxies)
}

type Config struct {
	Dev         bool
	Storage     snowycfg.StorageConfig
	HTTP        snowycfg.HTTPConfig
	Security    snowycfg.SecurityConfig
	Audit       snowycfg.AuditConfig
	Maintenance snowycfg.MaintenanceConfig
	Telemetry   snowycfg.TelemetryConfig
}

func Options() laravel.Options {
	return buildOptions(
		[]string{"localhost", "127.0.0.1", "::1"},
		DefaultTrustedProxies(),
		services.Options{},
	)
}

// OptionsForTesting returns laravel.Options with storage directories isolated inside dataDir.
func OptionsForTesting(dataDir string) laravel.Options {
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		panic(fmt.Errorf("bootstrap: resolve testing layout dirs: %w", err))
	}
	if err := dirs.Ensure(); err != nil {
		panic(fmt.Errorf("bootstrap: ensure testing layout dirs: %w", err))
	}
	return buildOptions(
		[]string{"localhost", "127.0.0.1", "::1"},
		DefaultTrustedProxies(),
		services.Options{
			Dirs: dirs,
			Dev:  true,
			Storage: snowycfg.StorageConfig{
				DefaultBucketType: storage.StorageCAS,
			},
			Security: snowycfg.SecurityConfig{
				AllowMemberBucketCreate: true,
			},
			Maintenance: snowycfg.MaintenanceConfig{
				ScrubberInterval:  24 * time.Hour,
				BackupInterval:    24 * time.Hour,
				BackupRetention:   7,
				LifecycleInterval: time.Hour,
			},
		},
	)
}

func buildOptions(allowedHosts, trustedProxies []string, svcOpts services.Options) laravel.Options {
	buildSvc := services.NewWithOptions(svcOpts)
	return buildOptionsWithServiceFn(allowedHosts, trustedProxies, func(env *config.Env, app *laravel.App) any {
		svc, err := buildSvc(env, app)
		if err != nil {
			panic(fmt.Errorf("bootstrap: build services: %w", err))
		}
		return &svc
	})
}

func buildOptionsWithServiceFn(
	allowedHosts, trustedProxies []string,
	servicesFn func(env *config.Env, app *laravel.App) any,
) laravel.Options {
	if len(allowedHosts) == 0 {
		allowedHosts = []string{"localhost", "127.0.0.1", "::1"}
	}

	return laravel.Options{
		Env:        config.NewEnv(nil),
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
		Jobs:       jobs.All,
		Workflows:  workflows.All,
		Schedule:   commands.Schedule,
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Proxies = slices.Clone(trustedProxies)
			m.Replace(middleware.TrustHosts{Hosts: slices.Clone(allowedHosts)})
			m.API.Append(snowymw.Audit{})
		},
		Routes: laravel.Routes{
			APIPrefix: "/snowy/api/v1",
			Web:       routes.Web,
			API:       routes.API,
		},
		Services: servicesFn,
	}
}

func New(cfg Config) (*laravel.App, error) {
	if cfg.Storage.DataDir == "" && cfg.Storage.DBDir == "" {
		return nil, errors.New("DataDir is required")
	}

	dirs, err := layout.Resolve(layout.Options{
		DataDir:    cfg.Storage.DataDir,
		DBDir:      cfg.Storage.DBDir,
		CASDir:     cfg.Storage.CASDir,
		BucketsDir: cfg.Storage.BucketsDir,
		BackupDir:  cfg.Storage.BackupDir,
	})
	if err != nil {
		return nil, err
	}

	if err := dirs.Ensure(); err != nil {
		return nil, err
	}
	if _, err := sqlitex.SeedDBIfEmpty(dirs.DBPath(), cfg.Storage.TemplateDB); err != nil {
		return nil, fmt.Errorf("seed template sqlite db: %w", err)
	}
	if err := preparePrivateSQLiteFiles(dirs.DBPath()); err != nil {
		return nil, err
	}

	secretKey, persistentKey, err := resolveSecretKey(cfg.Security.SecretKey)
	if err != nil {
		return nil, err
	}
	svcSecretKey, sseKeyRing, secretCodec, webhookCodec, err := initEncryptionServices(cfg, secretKey, persistentKey)
	if err != nil {
		return nil, err
	}

	proxies := cfg.HTTP.TrustedProxies
	if proxies == nil {
		proxies = DefaultTrustedProxies()
	}
	if _, err := web.ParseProxies(proxies...); err != nil {
		return nil, fmt.Errorf("invalid trusted proxies: %w", err)
	}

	logger, logLevel, logFormat, err := ResolveLogger(LogConfig{
		Level:  cfg.Telemetry.LogLevel,
		Format: cfg.Telemetry.LogFormat,
		Dev:    cfg.Dev,
		Writer: cfg.Telemetry.LogWriter,
		Logger: cfg.Telemetry.Logger,
	})
	if err != nil {
		return nil, err
	}

	allowedHosts, appURL, wildcardWithoutExternalHost, err := resolveHostsAndURL(cfg)
	if err != nil {
		return nil, err
	}
	if !cfg.Dev && wildcardWithoutExternalHost {
		logger.Warn("listening on wildcard address in production without --public-url or --allowed-hosts; non-loopback Control-Plane Host headers will be rejected with 400")
	}

	lcfg, err := buildLaravelConfig(cfg, dirs, secretKey, appURL)
	if err != nil {
		return nil, err
	}

	metricsReg := cfg.Telemetry.Metrics
	if metricsReg == nil {
		metricsReg = metrics.NewRegistry()
	}
	webhookClient, err := initWebhookClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("init webhook client: %w", err)
	}
	auditDisp, err := initAuditDispatcher(cfg, persistentKey, svcSecretKey, logger, metricsReg, webhookClient)
	if err != nil {
		return nil, fmt.Errorf("init audit dispatcher: %w", err)
	}
	closeAuditOnErr := func() {
		if cfg.Audit.Dispatcher == nil {
			_ = auditDisp.Close()
		}
	}

	defaultBucketType := cfg.Storage.DefaultBucketType
	if defaultBucketType == "" {
		if cfg.Dev {
			defaultBucketType = storage.StorageMemory
		} else {
			defaultBucketType = storage.StorageCAS
		}
	} else if !defaultBucketType.Valid() {
		closeAuditOnErr()
		return nil, fmt.Errorf("invalid default bucket type %q", cfg.Storage.DefaultBucketType)
	}

	storageCfg := cfg.Storage
	storageCfg.DefaultBucketType = defaultBucketType

	secCfg := cfg.Security
	secCfg.SecretKey = svcSecretKey

	telemetryCfg := cfg.Telemetry
	telemetryCfg.LogLevel = logLevel
	telemetryCfg.LogFormat = logFormat
	telemetryCfg.Logger = logger
	telemetryCfg.Metrics = metricsReg
	telemetryCfg.WebhookClient = webhookClient

	svcOpts := services.Options{
		Dev:                    cfg.Dev,
		Dirs:                   dirs,
		HasPersistentSecretKey: persistentKey,
		Storage:                storageCfg,
		Security:               secCfg,
		Maintenance:            cfg.Maintenance,
		Telemetry:              telemetryCfg,
		S3SecretCodec:          secretCodec,
		WebhookSecretCodec:     webhookCodec,
		SSEKeyRing:             sseKeyRing,
		Audit:                  auditDisp,
	}

	svc, err := services.Build(svcOpts)
	if err != nil {
		closeAuditOnErr()
		return nil, err
	}

	opts := buildOptionsWithServiceFn(allowedHosts, proxies, func(_ *config.Env, app *laravel.App) any {
		svc.AttachApp(app)
		return &svc
	})
	opts.Config = lcfg
	opts.Logger = logger
	if cfg.Telemetry.TracerProvider != nil {
		opts.TracerProvider = cfg.Telemetry.TracerProvider
	}

	app, err := laravel.New(opts)
	if err != nil {
		closeAuditOnErr()
		return nil, err
	}
	return app, nil
}

func buildLaravelConfig(cfg Config, dirs layout.Dirs, secretKey, appURL string) (*config.Config, error) {
	lcfg := config.Default()
	lcfg.App.Name = "SnowyS3"
	if cfg.Dev {
		lcfg.App.Env = config.Local
	} else {
		lcfg.App.Env = config.Production
	}
	lcfg.App.Debug = cfg.Dev
	lcfg.App.Key = secretKey
	lcfg.App.URL = appURL
	lcfg.App.BasePath = dirs.DataDir
	dbURL := "sqlite://" + filepath.ToSlash(dirs.DBPath())
	if cfg.Storage.SQLiteSyncOff {
		dbURL += "?_pragma=synchronous(0)"
	}
	lcfg.Database.URL = dbURL
	lcfg.Database.MaxConnections = max(16, cfg.Maintenance.WorkerConcurrency+12)
	lcfg.Queue.Default = "database"
	lcfg.Workflow.Store = "database"
	lcfg.Cache.Store = "memory"
	lcfg.Session.Driver = "memory"
	if cfg.Security.HashingRounds != 0 {
		if cfg.Security.HashingRounds < hash.MinRounds || cfg.Security.HashingRounds > hash.MaxRounds {
			return nil, fmt.Errorf("invalid hashing rounds %d: must be between %d and %d", cfg.Security.HashingRounds, hash.MinRounds, hash.MaxRounds)
		}
		lcfg.Hashing.Rounds = cfg.Security.HashingRounds
	}
	if err := ConfigureTracing(lcfg, cfg.Telemetry); err != nil {
		return nil, err
	}
	return lcfg, nil
}

func resolveSecretKey(raw string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return crypt.GenerateKey(crypt.AES256CBC), false, nil
	}

	if strings.HasPrefix(trimmed, "base64:") {
		if _, err := crypt.New(trimmed, crypt.AES256CBC); err != nil {
			return "", false, fmt.Errorf("invalid secret key: %w", err)
		}
		return trimmed, true, nil
	}

	if hexPart, ok := strings.CutPrefix(trimmed, "hex:"); ok {
		decoded, err := hex.DecodeString(hexPart)
		if err != nil || len(decoded) != crypt.AES256CBC.KeySize() {
			return "", false, errors.New("invalid secret key: hex: key must decode to 32 bytes (64 hex characters)")
		}
		return "base64:" + base64.StdEncoding.EncodeToString(decoded), true, nil
	}

	if len(trimmed) == crypt.AES256CBC.KeySize()*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == crypt.AES256CBC.KeySize() {
			return "base64:" + base64.StdEncoding.EncodeToString(decoded), true, nil
		}
	}

	if len(trimmed) == crypt.AES256CBC.KeySize() {
		return trimmed, true, nil
	}

	return "", false, errors.New("invalid secret key: must be a base64:-encoded 32-byte key, 64-char hex key, or 32 raw bytes")
}

func initEncryptionServices(cfg Config, secretKey string, persistentKey bool) (string, *sse.KeyRing, *s3auth.SecretCodec, *webhook.SecretCodec, error) {
	if len(cfg.Security.PreviousSecretKeys) > 0 && !persistentKey {
		return "", nil, nil, nil, errors.New("previous-master-keys requires a persistent master-key")
	}

	var (
		svcSecretKey string
		sseKeyRing   *sse.KeyRing
		webhookCodec *webhook.SecretCodec
		err          error
	)
	switch {
	case persistentKey:
		svcSecretKey = secretKey
		sseKeyRing, err = sse.NewKeyRing(true, svcSecretKey, cfg.Security.PreviousSecretKeys...)
	case cfg.Dev:
		sseKeyRing, err = sse.NewEphemeralKeyRing()
	default:
		sseKeyRing, err = sse.NewKeyRing(false, "")
	}
	if err != nil {
		return "", nil, nil, nil, fmt.Errorf("init sse keyring: %w", err)
	}

	secretCodec, err := s3auth.NewSecretCodec(persistentKey, svcSecretKey, cfg.Security.PreviousSecretKeys...)
	if err != nil {
		return "", nil, nil, nil, fmt.Errorf("init s3 secret codec: %w", err)
	}

	switch {
	case persistentKey:
		webhookCodec, err = webhook.NewSecretCodec(true, svcSecretKey, cfg.Security.PreviousSecretKeys...)
	case cfg.Dev:
		webhookCodec, err = webhook.NewEphemeralSecretCodec()
	default:
		webhookCodec, err = webhook.NewSecretCodec(false, "")
	}
	if err != nil {
		return "", nil, nil, nil, fmt.Errorf("init webhook secret codec: %w", err)
	}
	return svcSecretKey, sseKeyRing, secretCodec, webhookCodec, nil
}

func resolveHostsAndURL(cfg Config) ([]string, string, bool, error) {
	hosts := make([]string, 0, 6+len(cfg.HTTP.AllowedHosts))
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		if h == "" || slices.Contains(hosts, h) {
			return
		}
		hosts = append(hosts, h)
	}

	addHost("localhost")
	addHost("127.0.0.1")
	addHost("::1")

	wildcardListen := false
	appURL := "http://127.0.0.1:9000"
	if cfg.HTTP.ListenAddr != "" {
		if host, port, err := net.SplitHostPort(cfg.HTTP.ListenAddr); err == nil {
			normHost := strings.ToLower(strings.TrimSpace(host))
			if normHost != "" && normHost != "0.0.0.0" && normHost != "::" && normHost != "*" {
				addHost(normHost)
				appURL = "http://" + net.JoinHostPort(normHost, port)
			} else {
				wildcardListen = true
				if port != "" {
					appURL = "http://localhost:" + port
				}
			}
		} else if !strings.Contains(cfg.HTTP.ListenAddr, ":") {
			addHost(cfg.HTTP.ListenAddr)
		}
	}

	s3Domain := strings.ToLower(strings.Trim(strings.TrimSpace(cfg.HTTP.S3Domain), "."))
	if s3Domain != "" {
		addHost(s3Domain)
	}

	if cfg.HTTP.PublicURL != "" {
		parsed, err := url.Parse(strings.TrimSpace(cfg.HTTP.PublicURL))
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return nil, "", false, fmt.Errorf("invalid public URL %q: must be an http:// or https:// URL with a hostname", cfg.HTTP.PublicURL)
		}
		pubHost := strings.ToLower(parsed.Hostname())
		if s3Domain != "" && strings.HasSuffix(pubHost, "."+s3Domain) {
			return nil, "", false, fmt.Errorf("public-url host %q cannot be a subdomain of s3-domain %q (conflicts with virtual-hosted S3 bucket routing)", parsed.Hostname(), s3Domain)
		}
		addHost(pubHost)
		appURL = strings.TrimRight(parsed.String(), "/")
	}

	for _, h := range cfg.HTTP.AllowedHosts {
		addHost(h)
	}

	wildcardWithoutExternalHost := wildcardListen && cfg.HTTP.PublicURL == "" && s3Domain == "" && len(cfg.HTTP.AllowedHosts) == 0
	return hosts, appURL, wildcardWithoutExternalHost, nil
}

func preparePrivateSQLiteFiles(dbPath string) error {
	if err := layout.EnsurePrivateFile(dbPath); err != nil {
		return err
	}
	return tightenSQLiteSidecars(dbPath)
}

func tightenSQLiteSidecars(dbPath string) error {
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := layout.TightenFileIfExists(path); err != nil {
			return err
		}
	}
	return nil
}

func Migrate(ctx context.Context, app *laravel.App) error {
	if err := app.Call(ctx, silentConsole(), "migrate", "--force"); err != nil {
		return err
	}

	if svc := services.From(app.Context(ctx)); svc != nil && svc.Dirs.DBDir != "" {
		return tightenSQLiteSidecars(svc.Dirs.DBPath())
	}
	return nil
}

// MigrateSQLiteFile opens a lightweight *laravel.App against dbPath, runs all
// pending canonical SnowyS3 migrations via Migrate, checkpoints the WAL, and
// closes the app cleanly. Used by offline restore when upgrading older snapshots.
func MigrateSQLiteFile(ctx context.Context, dbPath string) error {
	cleanPath := filepath.Clean(dbPath)
	lcfg := config.Default()
	lcfg.App.Name = "SnowyS3"
	lcfg.App.Env = config.Production
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = filepath.Dir(cleanPath)
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(cleanPath)
	lcfg.Database.MaxConnections = 1
	lcfg.Queue.Default = "database"
	lcfg.Workflow.Store = "database"
	lcfg.Cache.Store = "memory"
	lcfg.Session.Driver = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		return fmt.Errorf("init migration app: %w", err)
	}

	migrateErr := app.Call(ctx, silentConsole(), "migrate", "--force")
	var checkpointErr error
	if migrateErr == nil {
		checkpointErr = CheckpointWAL(ctx, app)
	}
	closeErr := app.Close()
	if err := errors.Join(migrateErr, checkpointErr, closeErr); err != nil {
		return err
	}
	return tightenSQLiteSidecars(cleanPath)
}

type walCheckpointResult struct {
	Busy         int `db:"busy"`
	Log          int `db:"log"`
	Checkpointed int `db:"checkpointed"`
}

// CheckpointWAL executes PRAGMA wal_checkpoint(TRUNCATE) on app's SQLite database
// so offline copies of snowy.sqlite taken after clean shutdown do not depend on
// uncheckpointed -wal/-shm sidecars.
func CheckpointWAL(ctx context.Context, app *laravel.App) error {
	if app == nil {
		return nil
	}
	res, err := db.SelectOne[walCheckpointResult](app.Context(ctx), "PRAGMA wal_checkpoint(TRUNCATE)")
	if err != nil {
		return err
	}
	if res.Busy != 0 {
		return fmt.Errorf("wal_checkpoint(TRUNCATE) busy (%d/%d frames checkpointed)", res.Checkpointed, res.Log)
	}
	return nil
}

func RunWorker(ctx context.Context, app *laravel.App, concurrency int) error {
	if concurrency < 1 {
		concurrency = 1
	}
	return app.Call(
		ctx,
		silentConsole(),
		"queue:work",
		"--concurrency="+strconv.Itoa(concurrency),
		"--sleep=1",
	)
}

func RunScheduler(ctx context.Context, app *laravel.App) error {
	return app.Call(ctx, silentConsole(), "schedule:work")
}

func silentConsole() *console.Console {
	return console.New(nil, io.Discard, io.Discard)
}
