package services

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/build"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/deviceauth"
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
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/internal/webhook"
)

const defaultMultipartTTL = 7 * 24 * time.Hour

type Options struct {
	Dev                    bool
	Dirs                   layout.Dirs
	HasPersistentSecretKey bool
	Storage                snowycfg.StorageConfig
	Security               snowycfg.SecurityConfig
	Maintenance            snowycfg.MaintenanceConfig
	Telemetry              snowycfg.TelemetryConfig

	S3SecretCodec      *s3auth.SecretCodec
	WebhookSecretCodec *webhook.SecretCodec
	SSEKeyRing         *sse.KeyRing
	RotateMu           *sync.Mutex
	WriterGate         *sqlitex.WriterGate
	Quota              *quota.Manager
	CAS                *cas.Backend
	Filetree           *filetree.FiletreeBackend
	Memory             *memory.Backend
	Store              *storage.Store
	Sweeper            *maintenance.Sweeper
	Scrubber           *maintenance.Scrubber
	Backups            *backups.Manager
	Watcher            *watch.Watcher
	Audit              *audit.Dispatcher
	Vectors            *vectors.Manager
	VectorCleaner      *vectors.Cleaner
	DeviceAuth         *deviceauth.Store
	EffectiveBaseURL   func(*http.Request) string
}

type Services struct {
	DataDir                string
	Dirs                   layout.Dirs
	Version                string
	Dev                    bool
	HasPersistentSecretKey bool

	Storage     snowycfg.StorageConfig
	Security    snowycfg.SecurityConfig
	Maintenance snowycfg.MaintenanceConfig
	Telemetry   snowycfg.TelemetryConfig

	S3SecretCodec      *s3auth.SecretCodec
	WebhookSecretCodec *webhook.SecretCodec
	SSEKeyRing         *sse.KeyRing
	RotateMu           *sync.Mutex
	WriterGate         *sqlitex.WriterGate
	Quota              *quota.Manager
	CAS                *cas.Backend
	Filetree           *filetree.FiletreeBackend
	Memory             *memory.Backend
	Store              *storage.Store
	Sweeper            *maintenance.Sweeper
	Scrubber           *maintenance.Scrubber
	Backups            *backups.Manager
	Watcher            *watch.Watcher
	Metrics            *metrics.Registry
	Audit              *audit.Dispatcher
	Logger             *slog.Logger
	WebhookClient      *webhook.Client
	Notifications      *notifications.Dispatcher
	Vectors            *vectors.Manager
	VectorCleaner      *vectors.Cleaner
	DeviceAuth         *deviceauth.Store
	EffectiveBaseURL   func(*http.Request) string

	app *atomic.Pointer[laravel.App]
}

// AttachApp binds the constructed *laravel.App so lazy background resolvers
// (such as bucket event webhook target lookup) can derive application contexts.
func (s *Services) AttachApp(app *laravel.App) {
	if s == nil || s.app == nil || app == nil {
		return
	}
	s.app.Store(app)
}

func New(env *config.Env, app *laravel.App) (Services, error) {
	return NewWithOptions(Options{})(env, app)
}

func NewWithOptions(opts Options) func(*config.Env, *laravel.App) (Services, error) {
	return func(_ *config.Env, app *laravel.App) (Services, error) {
		buildOpts := opts
		if buildOpts.Dirs.DataDir == "" && app != nil && app.Config() != nil {
			dirs, err := resolveDirs(buildOpts.Dirs, app.Config().App.BasePath)
			if err != nil {
				return Services{}, err
			}
			buildOpts.Dirs = dirs
		}
		svc, err := Build(buildOpts)
		if err != nil {
			return Services{}, err
		}
		svc.AttachApp(app)
		return svc, nil
	}
}

// Build eagerly constructs all configured SnowyS3 services and returns an error
// immediately if any configured component constructor fails.
func Build(opts Options) (Services, error) {
	dirs, err := resolveDirs(opts.Dirs, "")
	if err != nil {
		return Services{}, err
	}
	logger := opts.Telemetry.Logger
	if logger == nil {
		logger = slog.Default()
	}
	gate := opts.WriterGate
	if gate == nil {
		gate = sqlitex.NewWriterGate()
		gate.SetLogger(logger)
	}

	ttl := opts.Storage.MultipartTTL
	if ttl <= 0 {
		ttl = defaultMultipartTTL
	}

	qm := initQuotaManager(opts, dirs, logger)
	keyRing, err := initSSEKeyRing(opts)
	if err != nil {
		return Services{}, err
	}
	casB, ftB, memB, store, err := initStorage(opts, dirs, gate, qm, keyRing, logger, ttl)
	if err != nil {
		return Services{}, err
	}
	codec, err := initSecretCodec(opts)
	if err != nil {
		return Services{}, err
	}
	webhookCodec, err := initWebhookSecretCodec(opts)
	if err != nil {
		return Services{}, err
	}
	reg := opts.Telemetry.Metrics
	if reg == nil {
		reg = metrics.NewRegistry()
	}
	auditDisp := opts.Audit
	if auditDisp == nil {
		auditDisp = audit.NewNoopDispatcher()
	}
	sweeper := initSweeper(opts, casB, ftB, logger)
	scrubber := initScrubber(opts, casB, ftB, reg, logger)
	backupMgr, err := initBackups(opts, dirs, qm, logger)
	if err != nil {
		return Services{}, err
	}
	watcher, err := initWatcher(opts, dirs, gate, store, logger)
	if err != nil {
		return Services{}, err
	}

	rotateMu := opts.RotateMu
	if rotateMu == nil {
		rotateMu = &sync.Mutex{}
	}
	appPtr := new(atomic.Pointer[laravel.App])
	webhookClient := initWebhookClient(opts)
	notifDisp := opts.Telemetry.NotificationDispatcher
	if notifDisp == nil {
		notifDisp = initNotificationsDispatcher(opts, appPtr, webhookClient, webhookCodec, reg, logger)
	}
	vecMgr, vecCleaner, err := initVectors(opts, dirs, qm, memB, reg, logger)
	if err != nil {
		return Services{}, err
	}
	deviceAuth := opts.DeviceAuth
	if deviceAuth == nil {
		deviceAuth = deviceauth.NewStore(deviceauth.Config{
			Now: func() time.Time {
				if app := appPtr.Load(); app != nil {
					return date.Now(app.Context(context.Background()))
				}
				return time.Now()
			},
		})
	}

	storageCfg := opts.Storage
	storageCfg.DataDir = dirs.DataDir
	storageCfg.DBDir = dirs.DBDir
	storageCfg.CASDir = dirs.CASDir
	storageCfg.BucketsDir = dirs.BucketsDir
	storageCfg.BackupDir = dirs.BackupDir
	storageCfg.VectorsDir = dirs.VectorsDir
	storageCfg.DefaultBucketType = resolveDefaultBucketType(opts)
	storageCfg.MultipartTTL = ttl
	storageCfg.TemplateDB = nil

	telemetryCfg := opts.Telemetry
	telemetryCfg.Logger = logger
	telemetryCfg.Metrics = reg
	telemetryCfg.WebhookClient = webhookClient
	telemetryCfg.NotificationDispatcher = notifDisp

	return Services{
		DataDir:                dirs.DataDir,
		Dirs:                   dirs,
		Version:                build.Version,
		Dev:                    opts.Dev,
		HasPersistentSecretKey: opts.HasPersistentSecretKey,
		Storage:                storageCfg,
		Security: snowycfg.SecurityConfig{
			AllowMemberBucketCreate:  opts.Security.AllowMemberBucketCreate,
			DefaultBlockPublicAccess: opts.Security.DefaultBlockPublicAccess,
		},
		Maintenance:        opts.Maintenance,
		Telemetry:          telemetryCfg,
		S3SecretCodec:      codec,
		WebhookSecretCodec: webhookCodec,
		SSEKeyRing:         keyRing,
		RotateMu:           rotateMu,
		WriterGate:         gate,
		Quota:              qm,
		CAS:                casB,
		Filetree:           ftB,
		Memory:             memB,
		Store:              store,
		Sweeper:            sweeper,
		Scrubber:           scrubber,
		Backups:            backupMgr,
		Watcher:            watcher,
		Metrics:            reg,
		Audit:              auditDisp,
		Logger:             logger,
		WebhookClient:      webhookClient,
		Notifications:      notifDisp,
		Vectors:            vecMgr,
		VectorCleaner:      vecCleaner,
		DeviceAuth:         deviceAuth,
		EffectiveBaseURL:   opts.EffectiveBaseURL,
		app:                appPtr,
	}, nil
}

func initWebhookClient(opts Options) *webhook.Client {
	if opts.Telemetry.WebhookClient != nil {
		return opts.Telemetry.WebhookClient
	}
	var allowed []netip.Prefix
	if opts.Dev {
		allowed = webhook.DevLoopbackCIDRs()
	}
	return webhook.NewClient(webhook.ClientConfig{
		AllowHTTP:    opts.Dev,
		AllowedCIDRs: allowed,
	})
}

func resolveDirs(dirs layout.Dirs, basePath string) (layout.Dirs, error) {
	if dirs.DataDir != "" {
		return dirs, nil
	}
	resolved, err := layout.Resolve(layout.Options{DataDir: basePath})
	if err != nil {
		return layout.Dirs{}, fmt.Errorf("services: resolve layout dirs: %w", err)
	}
	return resolved, nil
}

func resolveDefaultBucketType(opts Options) storage.StorageType {
	if opts.Storage.DefaultBucketType.Valid() {
		return opts.Storage.DefaultBucketType
	}
	if opts.Dev {
		return storage.StorageMemory
	}
	return storage.StorageCAS
}

func initQuotaManager(opts Options, dirs layout.Dirs, logger *slog.Logger) *quota.Manager {
	if opts.Quota != nil {
		return opts.Quota
	}
	return quota.NewManager(quota.Config{
		MemoryMaxBytes:   opts.Storage.MemoryMaxBytes,
		DiskMaxBytes:     opts.Storage.DiskMaxBytes,
		DiskMinFreeBytes: opts.Storage.DiskMinFreeBytes,
		DBDir:            dirs.DBDir,
		CASDir:           dirs.CASDir,
		BucketsDir:       dirs.BucketsDir,
		VectorsDir:       dirs.VectorsDir,
		Logger:           logger,
	})
}

type vectorMemoryQuotaAdapter struct {
	qm   *quota.Manager
	memB *memory.Backend
}

func (a vectorMemoryQuotaAdapter) ReserveVectorMemory(deltaBytes int64) error {
	if a.qm == nil {
		return nil
	}
	var currentObjMem func() int64
	if a.memB != nil {
		currentObjMem = a.memB.CommittedMemoryBytes
	}
	return a.qm.ReserveVectorMemory(deltaBytes, currentObjMem)
}

func (a vectorMemoryQuotaAdapter) ReleaseVectorMemory(bytes int64) {
	if a.qm == nil {
		return
	}
	a.qm.ReleaseVectorMemory(bytes)
}

func initVectors(
	opts Options,
	dirs layout.Dirs,
	qm *quota.Manager,
	memB *memory.Backend,
	reg *metrics.Registry,
	logger *slog.Logger,
) (*vectors.Manager, *vectors.Cleaner, error) {
	var vecMetrics vectors.MetricsObserver
	if obs, ok := any(reg).(vectors.MetricsObserver); ok {
		vecMetrics = obs
	}

	mgr := opts.Vectors
	if mgr == nil {
		var diskCheck vectors.DiskFloorChecker
		if qm != nil {
			diskCheck = qm.CheckVectorsDiskFloor
		}
		var err error
		mgr, err = vectors.NewManager(vectors.Config{
			VectorsDBPath:    dirs.VectorsDBPath(),
			EnsureVectorsDir: dirs.EnsureVectorsDir,
			DiskFloorChecker: diskCheck,
			MemoryQuota:      vectorMemoryQuotaAdapter{qm: qm, memB: memB},
			Metrics:          vecMetrics,
			Logger:           logger,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("services: init vectors manager: %w", err)
		}
	}

	cleaner := opts.VectorCleaner
	if cleaner == nil {
		cleaner = vectors.NewCleaner(vectors.CleanerConfig{
			Manager: mgr,
			Metrics: vecMetrics,
			Logger:  logger,
		})
	}
	return mgr, cleaner, nil
}

func initStorage(
	opts Options,
	dirs layout.Dirs,
	gate *sqlitex.WriterGate,
	qm *quota.Manager,
	keyRing *sse.KeyRing,
	logger *slog.Logger,
	ttl time.Duration,
) (*cas.Backend, *filetree.FiletreeBackend, *memory.Backend, *storage.Store, error) {
	casB := opts.CAS
	if casB == nil && dirs.CASDir != "" {
		b, err := cas.New(cas.Config{
			Dirs:         dirs,
			Gate:         gate,
			Quota:        qm,
			KeyRing:      keyRing,
			Logger:       logger,
			DevMode:      opts.Dev,
			MultipartTTL: ttl,
		})
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("services: init cas backend: %w", err)
		}
		casB = b
	}

	ftB := opts.Filetree
	if ftB == nil && dirs.BucketsDir != "" {
		b, err := filetree.New(filetree.Config{
			Dirs:         dirs,
			Gate:         gate,
			Quota:        qm,
			Logger:       logger,
			DevMode:      opts.Dev,
			MultipartTTL: ttl,
		})
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("services: init filetree backend: %w", err)
		}
		ftB = b
	}

	memB := opts.Memory
	if memB == nil {
		memB = memory.NewWithOptions(gate, qm, ttl, keyRing)
	}

	store := opts.Store
	if store == nil {
		var casCore, ftCore, memCore storage.CoreBackend
		if casB != nil {
			casCore = casB
		}
		if ftB != nil {
			ftCore = ftB
		}
		if memB != nil {
			memCore = memB
		}
		store = storage.NewStore(casCore, ftCore, memCore)
	}
	return casB, ftB, memB, store, nil
}

func initSSEKeyRing(opts Options) (*sse.KeyRing, error) {
	if opts.SSEKeyRing != nil {
		return opts.SSEKeyRing, nil
	}
	if opts.HasPersistentSecretKey && opts.Security.SecretKey != "" {
		kr, err := sse.NewKeyRing(true, opts.Security.SecretKey, opts.Security.PreviousSecretKeys...)
		if err != nil {
			return nil, fmt.Errorf("services: initialize SSE key ring: %w", err)
		}
		return kr, nil
	}
	if opts.Dev {
		kr, err := sse.NewEphemeralKeyRing()
		if err != nil {
			return nil, fmt.Errorf("services: initialize ephemeral SSE key ring: %w", err)
		}
		return kr, nil
	}
	kr, err := sse.NewKeyRing(false, "")
	if err != nil {
		return nil, fmt.Errorf("services: initialize disabled SSE key ring: %w", err)
	}
	return kr, nil
}

func initSecretCodec(opts Options) (*s3auth.SecretCodec, error) {
	if opts.S3SecretCodec != nil {
		return opts.S3SecretCodec, nil
	}
	if opts.HasPersistentSecretKey && opts.Security.SecretKey == "" {
		return nil, nil
	}
	codec, err := s3auth.NewSecretCodec(opts.HasPersistentSecretKey, opts.Security.SecretKey, opts.Security.PreviousSecretKeys...)
	if err != nil {
		return nil, fmt.Errorf("services: initialize S3 secret codec: %w", err)
	}
	return codec, nil
}

func initWebhookSecretCodec(opts Options) (*webhook.SecretCodec, error) {
	if opts.WebhookSecretCodec != nil {
		return opts.WebhookSecretCodec, nil
	}
	if opts.HasPersistentSecretKey {
		if opts.Security.SecretKey == "" {
			return nil, nil
		}
		codec, err := webhook.NewSecretCodec(true, opts.Security.SecretKey, opts.Security.PreviousSecretKeys...)
		if err != nil {
			return nil, fmt.Errorf("services: initialize webhook secret codec: %w", err)
		}
		return codec, nil
	}
	if opts.Dev {
		codec, err := webhook.NewEphemeralSecretCodec()
		if err != nil {
			return nil, fmt.Errorf("services: initialize ephemeral webhook secret codec: %w", err)
		}
		return codec, nil
	}
	codec, err := webhook.NewSecretCodec(false, "")
	if err != nil {
		return nil, fmt.Errorf("services: initialize disabled webhook secret codec: %w", err)
	}
	return codec, nil
}

func initSweeper(opts Options, casB *cas.Backend, ftB *filetree.FiletreeBackend, logger *slog.Logger) *maintenance.Sweeper {
	if opts.Sweeper != nil {
		return opts.Sweeper
	}
	if casB == nil && ftB == nil {
		return nil
	}
	return maintenance.NewSweeper(maintenance.SweeperConfig{
		CAS:      casB,
		Filetree: ftB,
		Audit:    opts.Audit,
		Logger:   logger,
	})
}

func initScrubber(opts Options, casB *cas.Backend, ftB *filetree.FiletreeBackend, reg *metrics.Registry, logger *slog.Logger) *maintenance.Scrubber {
	if opts.Scrubber != nil {
		return opts.Scrubber
	}
	if casB == nil && ftB == nil {
		return nil
	}
	return maintenance.NewScrubber(maintenance.ScrubberConfig{
		CAS:               casB,
		Filetree:          ftB,
		Metrics:           reg,
		Audit:             opts.Audit,
		BudgetBytesPerSec: opts.Maintenance.ScrubberBudgetBytesPerSec,
		Logger:            logger,
	})
}

func initBackups(opts Options, dirs layout.Dirs, qm *quota.Manager, logger *slog.Logger) (*backups.Manager, error) {
	if opts.Backups != nil {
		return opts.Backups, nil
	}
	if dirs.BackupDir == "" {
		return nil, nil
	}
	mgr, err := backups.New(backups.Config{
		Dirs:             dirs,
		Quota:            qm,
		DiskMinFreeBytes: opts.Storage.DiskMinFreeBytes,
		Retention:        opts.Maintenance.BackupRetention,
		DevMode:          opts.Dev,
		Audit:            opts.Audit,
		Logger:           logger,
	})
	if err != nil {
		return nil, fmt.Errorf("services: init backups manager: %w", err)
	}
	return mgr, nil
}

func initWatcher(opts Options, dirs layout.Dirs, gate *sqlitex.WriterGate, store *storage.Store, logger *slog.Logger) (*watch.Watcher, error) {
	if opts.Watcher != nil {
		return opts.Watcher, nil
	}
	if !opts.Maintenance.WatchSpec.Enabled {
		return nil, nil
	}
	w, err := watch.New(watch.Config{
		Spec:       opts.Maintenance.WatchSpec,
		Dirs:       dirs,
		Store:      store,
		Reconciler: watch.NewFiletreeReconciler(dirs, gate),
		Debounce:   opts.Maintenance.WatchDebounce,
		Audit:      opts.Audit,
		Logger:     logger,
	})
	if err != nil {
		return nil, fmt.Errorf("services: init filetree watcher: %w", err)
	}
	return w, nil
}

// NotifyBucketCreated notifies the live filetree watcher (if enabled) when a bucket is created.
func (s *Services) NotifyBucketCreated(ctx context.Context, bucket storage.Bucket) error {
	if s == nil || s.Watcher == nil {
		return nil
	}
	return s.Watcher.OnBucketCreated(ctx, bucket)
}

// NotifyBucketDeleted prunes bucket Prometheus metrics and detaches any active filetree watcher.
func (s *Services) NotifyBucketDeleted(name string) {
	if s == nil {
		return
	}
	s.PruneBucketMetrics(name)
	if s.Watcher != nil {
		s.Watcher.OnBucketDeleted(name)
	}
}

// StorageSweeper returns the shared crash-orphan sweeper (implements maintenance.SweeperProvider).
func (s *Services) StorageSweeper() *maintenance.Sweeper {
	if s == nil {
		return nil
	}
	return s.Sweeper
}

// StorageScrubber returns the shared bit-rot scrubber (implements maintenance.ScrubberProvider).
func (s *Services) StorageScrubber() *maintenance.Scrubber {
	if s == nil {
		return nil
	}
	return s.Scrubber
}

// BackupManager returns the shared online SQLite backup manager (implements actions.BackupManagerProvider).
func (s *Services) BackupManager() *backups.Manager {
	if s == nil {
		return nil
	}
	return s.Backups
}

// ScheduledBackupsEnabled reports whether periodic scheduled backups are enabled
// (implements actions.ScheduledBackupsGuard).
func (s *Services) ScheduledBackupsEnabled() bool {
	return s != nil && s.Maintenance.BackupInterval > 0
}

// MetricsRegistry returns the shared Prometheus metrics registry (implements metrics.Provider).
func (s *Services) MetricsRegistry() *metrics.Registry {
	if s == nil {
		return nil
	}
	return s.Metrics
}

// PruneBucketMetrics deletes bucket-labeled Prometheus time series after bucket deletion
// (implements actions.BucketMetricsPruner).
func (s *Services) PruneBucketMetrics(name string) {
	if s != nil && s.Metrics != nil {
		s.Metrics.PruneBucket(name)
	}
}

// ResolveBaseURL returns the effective external base URL (without trailing slash) for r,
// preferring ProxyResolver.EffectiveBaseURL when wired and falling back to r.Root().
func (s *Services) ResolveBaseURL(r *web.Request) string {
	if s != nil && s.EffectiveBaseURL != nil && r != nil && r.Request != nil {
		if base := strings.TrimRight(strings.TrimSpace(s.EffectiveBaseURL(r.Request)), "/"); base != "" {
			return base
		}
	}
	if r != nil {
		return strings.TrimRight(r.Root(), "/")
	}
	return ""
}

func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}

type webhookTargetRow struct {
	Name               string `db:"name"`
	URL                string `db:"url"`
	EncryptedSecret    string `db:"encrypted_secret"`
	EncryptedAuthToken string `db:"encrypted_auth_token"`
	Enabled            bool   `db:"enabled"`
}

func initNotificationsDispatcher(
	opts Options,
	appPtr *atomic.Pointer[laravel.App],
	client *webhook.Client,
	codec *webhook.SecretCodec,
	reg *metrics.Registry,
	logger *slog.Logger,
) *notifications.Dispatcher {
	resolver := notifications.TargetResolverFunc(func(ctx context.Context, name string) (notifications.ResolvedTarget, bool, error) {
		var app *laravel.App
		if appPtr != nil {
			app = appPtr.Load()
		}
		if app == nil {
			return notifications.ResolvedTarget{}, false, nil
		}
		row, err := db.SelectOne[webhookTargetRow](app.Context(ctx), `
			SELECT name, url, encrypted_secret, encrypted_auth_token, enabled
			FROM webhooks
			WHERE name = ?
		`, name)
		if err != nil {
			if db.IsNotFound(err) {
				return notifications.ResolvedTarget{}, false, nil
			}
			return notifications.ResolvedTarget{}, false, err
		}
		return notifications.ResolvedTarget{
			Name:               row.Name,
			URL:                row.URL,
			EncryptedSecret:    row.EncryptedSecret,
			EncryptedAuthToken: row.EncryptedAuthToken,
			Enabled:            row.Enabled,
		}, true, nil
	})
	return notifications.NewDispatcher(notifications.Config{
		Client:      client,
		SecretCodec: codec,
		Resolver:    resolver,
		QueueSize:   opts.Telemetry.WebhookQueueSize,
		Concurrency: opts.Telemetry.WebhookConcurrency,
		Backoffs:    opts.Telemetry.WebhookBackoffs,
		Metrics:     reg,
		Logger:      logger,
	})
}
