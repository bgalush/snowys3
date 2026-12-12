package config

import (
	"io"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/internal/webhook"
)

// StorageConfig configures data directories, default bucket kind, quotas, and multipart TTL.
type StorageConfig struct {
	DataDir                 string
	DBDir                   string
	CASDir                  string
	BucketsDir              string
	BackupDir               string
	VectorsDir              string
	DefaultBucketType       storage.StorageType
	MemoryMaxBytes          int64
	DiskMaxBytes            int64
	DiskMinFreeBytes        int64
	DefaultBucketMaxBytes   int64
	DefaultBucketMaxObjects int64
	MultipartTTL            time.Duration
	// SQLiteSyncOff disables SQLite fsync via _pragma=synchronous(0) (test-only; never expose via CLI flags or env vars).
	SQLiteSyncOff bool
	// TemplateDB seeds an empty/missing DB file before opening SQLite (test-only; never expose via CLI flags or env vars).
	TemplateDB []byte
}

// HTTPConfig configures HTTP/TLS listeners, routing domains, proxy trust, and shutdown timeouts.
type HTTPConfig struct {
	ListenAddr                 string
	PublicURL                  string
	S3Domain                   string
	WebsiteDomain              string
	WebsiteCustomDomains       []string
	WebsiteCompression         []string // nil = default [zstd, gzip]; non-nil empty []string{} = off
	WebsiteCompressionMinBytes *int64   // nil = default 1024 bytes
	AllowedHosts               []string
	TrustedProxies             []string
	TLSCert                    string
	TLSKey                     string
	HSTSMaxAge                 *int64
	ShutdownTimeout            time.Duration
	ShutdownBackupTimeout      time.Duration
}

// SecurityConfig configures encryption master keys, bootstrap admin credentials, and bucket defaults.
type SecurityConfig struct {
	SecretKey                string
	PreviousSecretKeys       []string
	BootstrapAdminUsername   string
	BootstrapAdminPassword   string
	AllowMemberBucketCreate  bool
	DefaultBlockPublicAccess bool
	// HashingRounds overrides the bcrypt cost factor when > 0 (test-only; never expose via CLI flags or env vars).
	HashingRounds int
}

// AuditConfig configures structured audit logging, file rotation, PII redaction, and audit webhooks.
type AuditConfig struct {
	Level                string
	Mode                 string
	LogPath              string
	Stdout               bool
	LogMaxSize           *int64
	LogMaxBackups        *int
	LogMaxAge            *time.Duration
	LogCompress          *bool
	RedactPII            string
	WebhookURL           string
	WebhookSecret        string
	WebhookToken         string
	WebhookBatchSize     int
	WebhookFlushInterval time.Duration

	// Optional runtime/test overrides:
	StdoutWriter io.Writer
	Sinks        []audit.Sink
	Dispatcher   *audit.Dispatcher
}

// MaintenanceConfig configures background workers, scrubber, backups, lifecycle, and live filetree watch.
type MaintenanceConfig struct {
	WorkerConcurrency         int
	ScrubberInterval          time.Duration
	ScrubberBudgetBytesPerSec float64
	BackupInterval            time.Duration
	BackupRetention           int
	LifecycleInterval         time.Duration
	Watch                     string
	WatchSpec                 watch.Spec
	WatchDebounce             time.Duration
	DisableBackgroundWorkers  bool
	// DisableShutdownBackup skips graceful-shutdown SQLite VACUUM INTO snapshots (test-only; never expose via CLI flags or env vars).
	DisableShutdownBackup bool
}

// TelemetryConfig configures logging, access logs, OTel tracing, Prometheus metrics exposure,
// and outbound webhook transport/delivery.
type TelemetryConfig struct {
	LogLevel            string
	LogFormat           string
	AccessLog           bool
	OTELEndpoint        string
	OTELServiceName     string
	OTELSampleRatio     *float64
	OTELHeaders         map[string]string
	MetricsPublic       bool
	WebhookAllowedCIDRs []string
	WebhookAllowHTTP    *bool
	WebhookTimeout      time.Duration
	WebhookQueueSize    int
	WebhookConcurrency  int
	WebhookBackoffs     []time.Duration

	// Optional runtime/test overrides:
	LogWriter              io.Writer
	Logger                 *slog.Logger
	Metrics                *metrics.Registry
	TracerProvider         trace.TracerProvider
	WebhookClient          *webhook.Client
	NotificationDispatcher *notifications.Dispatcher
}
