package bootstrap

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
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
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/watch"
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
	DataDir            string
	DBDir              string
	CASDir             string
	BucketsDir         string
	BackupDir          string
	ListenAddr         string
	PublicURL          string
	S3Domain           string
	SecretKey          string
	PreviousSecretKeys []string
	AllowedHosts       []string
	TrustedProxies     []string
	Dev                bool
	WorkerConcurrency  int
	// HashingRounds overrides the bcrypt cost factor when > 0 (test-only; never expose via CLI flags or env vars).
	HashingRounds int
	// SQLiteSyncOff disables SQLite fsync via _pragma=synchronous(0) (test-only; never expose via CLI flags or env vars).
	SQLiteSyncOff bool
	// TemplateDB seeds an empty/missing DB file before opening SQLite (test-only; never expose via CLI flags or env vars).
	TemplateDB                []byte
	DefaultBucketType         storage.StorageType
	AllowMemberBucketCreate   bool
	DefaultBlockPublicAccess  bool
	MemoryMaxBytes            int64
	DiskMaxBytes              int64
	DiskMinFreeBytes          int64
	DefaultBucketMaxBytes     int64
	DefaultBucketMaxObjects   int64
	MultipartTTL              time.Duration
	ScrubberInterval          time.Duration
	ScrubberBudgetBytesPerSec float64
	BackupInterval            time.Duration
	BackupRetention           int
	LifecycleInterval         time.Duration
	WatchSpec                 watch.Spec
	WatchDebounce             time.Duration
	MetricsPublic             bool
	Metrics                   *metrics.Registry
	LogLevel                  string
	LogFormat                 string
	LogWriter                 io.Writer
	Logger                    *slog.Logger
	AuditLevel                string
	AuditMode                 string
	AuditLogPath              string
	AuditStdout               bool
	AuditLogMaxSize           *int64
	AuditLogMaxBackups        *int
	AuditLogMaxAge            *time.Duration
	AuditLogCompress          *bool
	AuditRedactPII            string
	AuditStdoutWriter         io.Writer
	AuditSinks                []audit.Sink
	AuditDispatcher           *audit.Dispatcher
	WebhookAllowedCIDRs       []string
	WebhookAllowHTTP          *bool
	WebhookTimeout            time.Duration
	WebhookQueueSize          int
	WebhookConcurrency        int
	WebhookBackoffs           []time.Duration
	WebhookClient             *webhook.Client
	NotificationDispatcher    *notifications.Dispatcher
	AuditWebhookURL           string
	AuditWebhookSecret        string
	AuditWebhookToken         string
	AuditWebhookBatchSize     int
	AuditWebhookFlushInterval time.Duration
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
	dirs, _ := layout.Resolve(layout.Options{DataDir: dataDir})
	_ = dirs.Ensure()
	return buildOptions(
		[]string{"localhost", "127.0.0.1", "::1"},
		DefaultTrustedProxies(),
		services.Options{
			Dirs:                    dirs,
			Dev:                     true,
			DefaultBucketType:       storage.StorageCAS,
			AllowMemberBucketCreate: true,
			ScrubberInterval:        24 * time.Hour,
			BackupInterval:          24 * time.Hour,
			BackupRetention:         7,
			LifecycleInterval:       time.Hour,
		},
	)
}

func buildOptions(allowedHosts, trustedProxies []string, svcOpts services.Options) laravel.Options {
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
		Services: laravel.BuildServices(services.NewWithOptions(svcOpts)),
	}
}

func New(cfg Config) (*laravel.App, error) {
	if cfg.DataDir == "" && cfg.DBDir == "" {
		return nil, errors.New("DataDir is required")
	}

	dirs, err := layout.Resolve(layout.Options{
		DataDir:    cfg.DataDir,
		DBDir:      cfg.DBDir,
		CASDir:     cfg.CASDir,
		BucketsDir: cfg.BucketsDir,
		BackupDir:  cfg.BackupDir,
	})
	if err != nil {
		return nil, err
	}

	if err := dirs.Ensure(); err != nil {
		return nil, err
	}
	if len(cfg.TemplateDB) > 0 {
		if info, statErr := os.Stat(dirs.DBPath()); os.IsNotExist(statErr) || (statErr == nil && info.Size() == 0) {
			if err := os.WriteFile(dirs.DBPath(), cfg.TemplateDB, 0o600); err != nil {
				return nil, fmt.Errorf("seed template sqlite db: %w", err)
			}
		}
	}
	if err := preparePrivateSQLiteFiles(dirs.DBPath()); err != nil {
		return nil, err
	}

	secretKey, persistentKey, err := resolveSecretKey(cfg.SecretKey)
	if err != nil {
		return nil, err
	}
	svcSecretKey, sseKeyRing, secretCodec, webhookCodec, err := initEncryptionServices(cfg, secretKey, persistentKey)
	if err != nil {
		return nil, err
	}

	proxies := cfg.TrustedProxies
	if proxies == nil {
		proxies = DefaultTrustedProxies()
	}
	if _, err := web.ParseProxies(proxies...); err != nil {
		return nil, fmt.Errorf("invalid trusted proxies: %w", err)
	}

	logger, logLevel, logFormat, err := ResolveLogger(LogConfig{
		Level:  cfg.LogLevel,
		Format: cfg.LogFormat,
		Dev:    cfg.Dev,
		Writer: cfg.LogWriter,
		Logger: cfg.Logger,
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
	if cfg.SQLiteSyncOff {
		dbURL += "?_pragma=synchronous(0)"
	}
	lcfg.Database.URL = dbURL
	lcfg.Database.MaxConnections = max(16, cfg.WorkerConcurrency+12)
	lcfg.Queue.Default = "database"
	lcfg.Workflow.Store = "database"
	lcfg.Cache.Store = "memory"
	lcfg.Session.Driver = "memory"
	if cfg.HashingRounds != 0 {
		if cfg.HashingRounds < hash.MinRounds || cfg.HashingRounds > hash.MaxRounds {
			return nil, fmt.Errorf("invalid hashing rounds %d: must be between %d and %d", cfg.HashingRounds, hash.MinRounds, hash.MaxRounds)
		}
		lcfg.Hashing.Rounds = cfg.HashingRounds
	}

	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		MemoryMaxBytes:   cfg.MemoryMaxBytes,
		DiskMaxBytes:     cfg.DiskMaxBytes,
		DiskMinFreeBytes: cfg.DiskMinFreeBytes,
		DBDir:            dirs.DBDir,
		CASDir:           dirs.CASDir,
		BucketsDir:       dirs.BucketsDir,
	})
	casBackend, err := cas.New(cas.Config{
		Dirs:         dirs,
		Gate:         gate,
		Quota:        qm,
		KeyRing:      sseKeyRing,
		DevMode:      cfg.Dev,
		MultipartTTL: cfg.MultipartTTL,
	})
	if err != nil {
		return nil, fmt.Errorf("init cas backend: %w", err)
	}
	ftBackend, err := filetree.New(filetree.Config{
		Dirs:         dirs,
		Gate:         gate,
		Quota:        qm,
		DevMode:      cfg.Dev,
		MultipartTTL: cfg.MultipartTTL,
	})
	if err != nil {
		return nil, fmt.Errorf("init filetree backend: %w", err)
	}
	memBackend := memory.NewWithOptions(gate, qm, cfg.MultipartTTL, sseKeyRing)
	store := storage.NewStore(casBackend, ftBackend, memBackend)
	metricsReg := cfg.Metrics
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
		if cfg.AuditDispatcher == nil {
			_ = auditDisp.Close()
		}
	}
	sweeper := maintenance.NewSweeper(maintenance.SweeperConfig{
		CAS:      casBackend,
		Filetree: ftBackend,
		Audit:    auditDisp,
		Logger:   logger,
	})
	scrubber := maintenance.NewScrubber(maintenance.ScrubberConfig{
		CAS:               casBackend,
		Filetree:          ftBackend,
		Metrics:           metricsReg,
		Audit:             auditDisp,
		BudgetBytesPerSec: cfg.ScrubberBudgetBytesPerSec,
		Logger:            logger,
	})
	backupMgr, err := backups.New(backups.Config{
		Dirs:             dirs,
		Quota:            qm,
		DiskMinFreeBytes: cfg.DiskMinFreeBytes,
		Retention:        cfg.BackupRetention,
		DevMode:          cfg.Dev,
		Audit:            auditDisp,
		Logger:           logger,
	})
	if err != nil {
		closeAuditOnErr()
		return nil, fmt.Errorf("init backups manager: %w", err)
	}
	watcher, err := watch.New(watch.Config{
		Spec:       cfg.WatchSpec,
		Dirs:       dirs,
		Store:      store,
		Reconciler: watch.NewFiletreeReconciler(dirs, gate),
		Debounce:   cfg.WatchDebounce,
		Audit:      auditDisp,
		Logger:     logger,
	})
	if err != nil {
		closeAuditOnErr()
		return nil, fmt.Errorf("init filetree watcher: %w", err)
	}

	defaultBucketType := cfg.DefaultBucketType
	if defaultBucketType == "" {
		if cfg.Dev {
			defaultBucketType = storage.StorageMemory
		} else {
			defaultBucketType = storage.StorageCAS
		}
	} else if !defaultBucketType.Valid() {
		closeAuditOnErr()
		return nil, fmt.Errorf("invalid default bucket type %q", cfg.DefaultBucketType)
	}

	svcOpts := services.Options{
		Dirs:                      dirs,
		HasPersistentSecretKey:    persistentKey,
		SecretKey:                 svcSecretKey,
		PreviousSecretKeys:        cfg.PreviousSecretKeys,
		S3SecretCodec:             secretCodec,
		WebhookSecretCodec:        webhookCodec,
		SSEKeyRing:                sseKeyRing,
		Dev:                       cfg.Dev,
		WriterGate:                gate,
		Quota:                     qm,
		CAS:                       casBackend,
		Filetree:                  ftBackend,
		Memory:                    memBackend,
		Store:                     store,
		DefaultBucketType:         defaultBucketType,
		AllowMemberBucketCreate:   cfg.AllowMemberBucketCreate,
		DefaultBlockPublicAccess:  cfg.DefaultBlockPublicAccess,
		MemoryMaxBytes:            cfg.MemoryMaxBytes,
		DiskMaxBytes:              cfg.DiskMaxBytes,
		DiskMinFreeBytes:          cfg.DiskMinFreeBytes,
		DefaultBucketMaxBytes:     cfg.DefaultBucketMaxBytes,
		DefaultBucketMaxObjects:   cfg.DefaultBucketMaxObjects,
		MultipartTTL:              cfg.MultipartTTL,
		ScrubberInterval:          cfg.ScrubberInterval,
		ScrubberBudgetBytesPerSec: cfg.ScrubberBudgetBytesPerSec,
		BackupInterval:            cfg.BackupInterval,
		BackupRetention:           cfg.BackupRetention,
		LifecycleInterval:         cfg.LifecycleInterval,
		Sweeper:                   sweeper,
		Scrubber:                  scrubber,
		Backups:                   backupMgr,
		WatchSpec:                 cfg.WatchSpec,
		Watcher:                   watcher,
		MetricsPublic:             cfg.MetricsPublic,
		Metrics:                   metricsReg,
		Audit:                     auditDisp,
		LogLevel:                  logLevel,
		LogFormat:                 logFormat,
		Logger:                    logger,
		WebhookClient:             webhookClient,
		WebhookQueueSize:          cfg.WebhookQueueSize,
		WebhookConcurrency:        cfg.WebhookConcurrency,
		WebhookBackoffs:           cfg.WebhookBackoffs,
		Notifications:             cfg.NotificationDispatcher,
	}

	opts := buildOptions(allowedHosts, proxies, svcOpts)
	opts.Config = lcfg
	opts.Logger = logger

	app, err := laravel.New(opts)
	if err != nil {
		closeAuditOnErr()
		return nil, err
	}
	return app, nil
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
	if len(cfg.PreviousSecretKeys) > 0 && !persistentKey {
		return "", nil, nil, nil, errors.New("previous-secret-keys requires a persistent secret-key")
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
		sseKeyRing, err = sse.NewKeyRing(true, svcSecretKey, cfg.PreviousSecretKeys...)
	case cfg.Dev:
		sseKeyRing, err = sse.NewEphemeralKeyRing()
	default:
		sseKeyRing, err = sse.NewKeyRing(false, "")
	}
	if err != nil {
		return "", nil, nil, nil, fmt.Errorf("init sse keyring: %w", err)
	}

	secretCodec, err := s3auth.NewSecretCodec(persistentKey, svcSecretKey, cfg.PreviousSecretKeys...)
	if err != nil {
		return "", nil, nil, nil, fmt.Errorf("init s3 secret codec: %w", err)
	}

	switch {
	case persistentKey:
		webhookCodec, err = webhook.NewSecretCodec(true, svcSecretKey, cfg.PreviousSecretKeys...)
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
	hosts := make([]string, 0, 6+len(cfg.AllowedHosts))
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
	if cfg.ListenAddr != "" {
		if host, port, err := net.SplitHostPort(cfg.ListenAddr); err == nil {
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
		} else if !strings.Contains(cfg.ListenAddr, ":") {
			addHost(cfg.ListenAddr)
		}
	}

	s3Domain := strings.ToLower(strings.Trim(strings.TrimSpace(cfg.S3Domain), "."))
	if s3Domain != "" {
		addHost(s3Domain)
	}

	if cfg.PublicURL != "" {
		parsed, err := url.Parse(strings.TrimSpace(cfg.PublicURL))
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return nil, "", false, fmt.Errorf("invalid public URL %q: must be an http:// or https:// URL with a hostname", cfg.PublicURL)
		}
		pubHost := strings.ToLower(parsed.Hostname())
		if s3Domain != "" && strings.HasSuffix(pubHost, "."+s3Domain) {
			return nil, "", false, fmt.Errorf("public-url host %q cannot be a subdomain of s3-domain %q (conflicts with virtual-hosted S3 bucket routing)", parsed.Hostname(), s3Domain)
		}
		addHost(pubHost)
		appURL = strings.TrimRight(parsed.String(), "/")
	}

	for _, h := range cfg.AllowedHosts {
		addHost(h)
	}

	wildcardWithoutExternalHost := wildcardListen && cfg.PublicURL == "" && s3Domain == "" && len(cfg.AllowedHosts) == 0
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
