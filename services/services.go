package services

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/build"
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
)

const defaultMultipartTTL = 7 * 24 * time.Hour

type Options struct {
	Dirs                      layout.Dirs
	HasPersistentSecretKey    bool
	SecretKey                 string
	PreviousSecretKeys        []string
	S3SecretCodec             *s3auth.SecretCodec
	WebhookSecretCodec        *webhook.SecretCodec
	SSEKeyRing                *sse.KeyRing
	RotateMu                  *sync.Mutex
	Dev                       bool
	WriterGate                *sqlitex.WriterGate
	Quota                     *quota.Manager
	CAS                       *cas.Backend
	Filetree                  *filetree.FiletreeBackend
	Memory                    *memory.Backend
	Store                     *storage.Store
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
	Sweeper                   *maintenance.Sweeper
	Scrubber                  *maintenance.Scrubber
	Backups                   *backups.Manager
	WatchSpec                 watch.Spec
	WatchDebounce             time.Duration
	Watcher                   *watch.Watcher
	MetricsPublic             bool
	Metrics                   *metrics.Registry
	Audit                     *audit.Dispatcher
	LogLevel                  string
	LogFormat                 string
	Logger                    *slog.Logger
	WebhookClient             *webhook.Client
	WebhookQueueSize          int
	WebhookConcurrency        int
	WebhookBackoffs           []time.Duration
	Notifications             *notifications.Dispatcher
}

type Services struct {
	DataDir                   string
	Dirs                      layout.Dirs
	Version                   string
	HasPersistentSecretKey    bool
	S3SecretCodec             *s3auth.SecretCodec
	WebhookSecretCodec        *webhook.SecretCodec
	SSEKeyRing                *sse.KeyRing
	RotateMu                  *sync.Mutex
	Dev                       bool
	WriterGate                *sqlitex.WriterGate
	Quota                     *quota.Manager
	CAS                       *cas.Backend
	Filetree                  *filetree.FiletreeBackend
	Memory                    *memory.Backend
	Store                     *storage.Store
	DefaultBucketType         storage.StorageType
	AllowMemberBucketCreate   bool
	DefaultBlockPublicAccess  bool
	DefaultBucketMaxBytes     int64
	DefaultBucketMaxObjects   int64
	MultipartTTL              time.Duration
	ScrubberInterval          time.Duration
	ScrubberBudgetBytesPerSec float64
	BackupInterval            time.Duration
	BackupRetention           int
	LifecycleInterval         time.Duration
	Sweeper                   *maintenance.Sweeper
	Scrubber                  *maintenance.Scrubber
	Backups                   *backups.Manager
	WatchSpec                 watch.Spec
	WatchDebounce             time.Duration
	Watcher                   *watch.Watcher
	MetricsPublic             bool
	Metrics                   *metrics.Registry
	Audit                     *audit.Dispatcher
	LogLevel                  string
	LogFormat                 string
	Logger                    *slog.Logger
	WebhookClient             *webhook.Client
	Notifications             *notifications.Dispatcher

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
	gate := opts.WriterGate
	if gate == nil {
		gate = sqlitex.NewWriterGate()
	}

	ttl := opts.MultipartTTL
	if ttl <= 0 {
		ttl = defaultMultipartTTL
	}

	qm := initQuotaManager(opts, dirs)
	keyRing, err := initSSEKeyRing(opts)
	if err != nil {
		return Services{}, err
	}
	casB, ftB, memB, store, err := initStorage(opts, dirs, gate, qm, keyRing, ttl)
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
	reg := opts.Metrics
	if reg == nil {
		reg = metrics.NewRegistry()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	auditDisp := opts.Audit
	if auditDisp == nil {
		auditDisp = audit.NewNoopDispatcher()
	}
	sweeper := initSweeper(opts, casB, ftB)
	scrubber := initScrubber(opts, casB, ftB, reg)
	backupMgr, err := initBackups(opts, dirs, qm)
	if err != nil {
		return Services{}, err
	}
	watcher, err := initWatcher(opts, dirs, gate, store)
	if err != nil {
		return Services{}, err
	}

	rotateMu := opts.RotateMu
	if rotateMu == nil {
		rotateMu = &sync.Mutex{}
	}
	appPtr := new(atomic.Pointer[laravel.App])
	webhookClient := initWebhookClient(opts)
	notifDisp := opts.Notifications
	if notifDisp == nil {
		notifDisp = initNotificationsDispatcher(opts, appPtr, webhookClient, webhookCodec, reg, logger)
	}

	return Services{
		DataDir:                   dirs.DataDir,
		Dirs:                      dirs,
		Version:                   build.Version,
		HasPersistentSecretKey:    opts.HasPersistentSecretKey,
		S3SecretCodec:             codec,
		WebhookSecretCodec:        webhookCodec,
		SSEKeyRing:                keyRing,
		RotateMu:                  rotateMu,
		Dev:                       opts.Dev,
		WriterGate:                gate,
		Quota:                     qm,
		CAS:                       casB,
		Filetree:                  ftB,
		Memory:                    memB,
		Store:                     store,
		DefaultBucketType:         resolveDefaultBucketType(opts),
		AllowMemberBucketCreate:   opts.AllowMemberBucketCreate,
		DefaultBlockPublicAccess:  opts.DefaultBlockPublicAccess,
		DefaultBucketMaxBytes:     opts.DefaultBucketMaxBytes,
		DefaultBucketMaxObjects:   opts.DefaultBucketMaxObjects,
		MultipartTTL:              ttl,
		ScrubberInterval:          opts.ScrubberInterval,
		ScrubberBudgetBytesPerSec: opts.ScrubberBudgetBytesPerSec,
		BackupInterval:            opts.BackupInterval,
		BackupRetention:           opts.BackupRetention,
		LifecycleInterval:         opts.LifecycleInterval,
		Sweeper:                   sweeper,
		Scrubber:                  scrubber,
		Backups:                   backupMgr,
		WatchSpec:                 opts.WatchSpec,
		Watcher:                   watcher,
		MetricsPublic:             opts.MetricsPublic,
		Metrics:                   reg,
		Audit:                     auditDisp,
		LogLevel:                  opts.LogLevel,
		LogFormat:                 opts.LogFormat,
		Logger:                    logger,
		WebhookClient:             webhookClient,
		Notifications:             notifDisp,
		app:                       appPtr,
	}, nil
}

func initWebhookClient(opts Options) *webhook.Client {
	if opts.WebhookClient != nil {
		return opts.WebhookClient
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
	if opts.DefaultBucketType.Valid() {
		return opts.DefaultBucketType
	}
	if opts.Dev {
		return storage.StorageMemory
	}
	return storage.StorageCAS
}

func initQuotaManager(opts Options, dirs layout.Dirs) *quota.Manager {
	if opts.Quota != nil {
		return opts.Quota
	}
	return quota.NewManager(quota.Config{
		MemoryMaxBytes:   opts.MemoryMaxBytes,
		DiskMaxBytes:     opts.DiskMaxBytes,
		DiskMinFreeBytes: opts.DiskMinFreeBytes,
		DBDir:            dirs.DBDir,
		CASDir:           dirs.CASDir,
		BucketsDir:       dirs.BucketsDir,
	})
}

func initStorage(
	opts Options,
	dirs layout.Dirs,
	gate *sqlitex.WriterGate,
	qm *quota.Manager,
	keyRing *sse.KeyRing,
	ttl time.Duration,
) (*cas.Backend, *filetree.FiletreeBackend, *memory.Backend, *storage.Store, error) {
	casB := opts.CAS
	if casB == nil && dirs.CASDir != "" {
		b, err := cas.New(cas.Config{
			Dirs:         dirs,
			Gate:         gate,
			Quota:        qm,
			KeyRing:      keyRing,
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
		store = storage.NewStore(casB, ftB, memB)
	}
	return casB, ftB, memB, store, nil
}

func initSSEKeyRing(opts Options) (*sse.KeyRing, error) {
	if opts.SSEKeyRing != nil {
		return opts.SSEKeyRing, nil
	}
	if opts.HasPersistentSecretKey && opts.SecretKey != "" {
		kr, err := sse.NewKeyRing(true, opts.SecretKey, opts.PreviousSecretKeys...)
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
	if opts.HasPersistentSecretKey && opts.SecretKey == "" {
		return nil, nil
	}
	codec, err := s3auth.NewSecretCodec(opts.HasPersistentSecretKey, opts.SecretKey, opts.PreviousSecretKeys...)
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
		if opts.SecretKey == "" {
			return nil, nil
		}
		codec, err := webhook.NewSecretCodec(true, opts.SecretKey, opts.PreviousSecretKeys...)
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

func initSweeper(opts Options, casB *cas.Backend, ftB *filetree.FiletreeBackend) *maintenance.Sweeper {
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
		Logger:   opts.Logger,
	})
}

func initScrubber(opts Options, casB *cas.Backend, ftB *filetree.FiletreeBackend, reg *metrics.Registry) *maintenance.Scrubber {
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
		BudgetBytesPerSec: opts.ScrubberBudgetBytesPerSec,
		Logger:            opts.Logger,
	})
}

func initBackups(opts Options, dirs layout.Dirs, qm *quota.Manager) (*backups.Manager, error) {
	if opts.Backups != nil {
		return opts.Backups, nil
	}
	if dirs.BackupDir == "" {
		return nil, nil
	}
	mgr, err := backups.New(backups.Config{
		Dirs:             dirs,
		Quota:            qm,
		DiskMinFreeBytes: opts.DiskMinFreeBytes,
		Retention:        opts.BackupRetention,
		DevMode:          opts.Dev,
		Audit:            opts.Audit,
		Logger:           opts.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("services: init backups manager: %w", err)
	}
	return mgr, nil
}

func initWatcher(opts Options, dirs layout.Dirs, gate *sqlitex.WriterGate, store *storage.Store) (*watch.Watcher, error) {
	if opts.Watcher != nil {
		return opts.Watcher, nil
	}
	if !opts.WatchSpec.Enabled {
		return nil, nil
	}
	w, err := watch.New(watch.Config{
		Spec:       opts.WatchSpec,
		Dirs:       dirs,
		Store:      store,
		Reconciler: watch.NewFiletreeReconciler(dirs, gate),
		Debounce:   opts.WatchDebounce,
		Audit:      opts.Audit,
		Logger:     opts.Logger,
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
	return s != nil && s.BackupInterval > 0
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
		QueueSize:   opts.WebhookQueueSize,
		Concurrency: opts.WebhookConcurrency,
		Backoffs:    opts.WebhookBackoffs,
		Metrics:     reg,
		Logger:      logger,
	})
}
