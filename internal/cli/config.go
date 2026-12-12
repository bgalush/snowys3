package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/pflag"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/internal/webhook"
)

const (
	DefaultListenAddr                       = "127.0.0.1:9000"
	DefaultWorkerConcurrency                = 4
	DefaultMemoryMaxBytes                   = "512MiB"
	DefaultDiskMaxBytes                     = "0"
	DefaultDiskMinFreeBytes                 = "1GiB"
	DefaultBucketMaxBytes                   = "0"
	DefaultBucketMaxObjects           int64 = 0
	DefaultMultipartTTL                     = "168h"
	DefaultScrubberInterval                 = "24h"
	DefaultScrubberBudget                   = "100MiB/min"
	DefaultBackupInterval                   = "24h"
	DefaultBackupRetention                  = 7
	DefaultLifecycleInterval                = "1h"
	DefaultLogLevel                         = "info"
	DefaultAuditMode                        = string(audit.ModeBestEffort)
	DefaultAuditLogMaxSize                  = "100MiB"
	DefaultAuditLogMaxBackups               = audit.DefaultMaxBackups
	DefaultAuditLogMaxAge                   = "30d"
	DefaultAuditLogCompress                 = true
	DefaultAuditRedactPII                   = string(audit.RedactNone)
	DefaultWebhookTimeout                   = "10s"
	DefaultWebhookQueueSize                 = notifications.DefaultQueueSize
	DefaultWebhookConcurrency               = notifications.DefaultConcurrency
	DefaultAuditWebhookBatchSize            = audit.DefaultWebhookBatchSize
	DefaultAuditWebhookFlushInterval        = "2s"
	DefaultHSTSMaxAge                 int64 = 31536000
	DefaultShutdownTimeout                  = "10s"
	DefaultShutdownBackupTimeout            = "10s"
	DefaultWebsiteCompression               = server.DefaultWebsiteCompression
	DefaultWebsiteCompressionMinBytes       = "1KiB"
)

// ServeConfig holds the fully resolved and validated configuration for `snowy serve`.
type ServeConfig struct {
	Dev             bool
	DataDirExplicit bool
	Storage         snowycfg.StorageConfig
	HTTP            snowycfg.HTTPConfig
	Security        snowycfg.SecurityConfig
	Audit           snowycfg.AuditConfig
	Maintenance     snowycfg.MaintenanceConfig
	Telemetry       snowycfg.TelemetryConfig

	ScrubberBudget ByteRate
}

// ToServerConfig builds a server.Config from the resolved CLI configuration.
func (c ServeConfig) ToServerConfig(dataDir string, stdout, stderr io.Writer) server.Config {
	storageCfg := c.Storage
	if dataDir != "" {
		storageCfg.DataDir = dataDir
	}
	auditCfg := c.Audit
	auditCfg.StdoutWriter = stdout
	telemetryCfg := c.Telemetry
	telemetryCfg.LogWriter = stderr
	return server.Config{
		Dev:             c.Dev,
		Storage:         storageCfg,
		HTTP:            c.HTTP,
		Security:        c.Security,
		Audit:           auditCfg,
		Maintenance:     c.Maintenance,
		Telemetry:       telemetryCfg,
		BootstrapStderr: stderr,
	}
}

type serveFlagValues struct {
	listen                     string
	dev                        bool
	dataDir                    string
	dbDir                      string
	casDir                     string
	bucketsDir                 string
	backupDir                  string
	vectorsDir                 string
	defaultBucketType          string
	workerConcurrency          int
	watch                      string
	masterKey                  string
	masterKeyFile              string
	previousMasterKeys         string
	previousMasterKeysFile     string
	bootstrapAdminUsername     string
	bootstrapAdminPassword     string
	bootstrapAdminPasswordFile string
	allowMemberBucketCreate    bool
	defaultBlockPublicAccess   bool
	memoryMaxBytes             string
	diskMaxBytes               string
	diskMinFreeBytes           string
	defaultBucketMaxBytes      string
	defaultBucketMaxObjects    int64
	multipartTTL               string
	scrubberInterval           string
	scrubberBudget             string
	backupInterval             string
	backupRetention            int
	lifecycleInterval          string
	s3Domain                   string
	websiteDomain              string
	websiteCustomDomains       string
	websiteCompression         string
	websiteCompressionMinBytes string
	publicURL                  string
	allowedHosts               string
	trustedProxies             string
	metricsPublic              bool
	tlsCert                    string
	tlsKey                     string
	hstsMaxAge                 int64
	shutdownTimeout            string
	shutdownBackupTimeout      string
	logLevel                   string
	logFormat                  string
	accessLog                  bool
	otelEndpoint               string
	otelServiceName            string
	otelSampleRatio            string
	otelHeaders                string
	otelHeadersFile            string
	auditLevel                 string
	auditMode                  string
	auditLogPath               string
	auditStdout                bool
	auditLogMaxSize            string
	auditLogMaxBackups         int
	auditLogMaxAge             string
	auditLogCompress           bool
	auditRedactPII             string
	webhookAllowedCIDRs        string
	webhookAllowHTTP           bool
	webhookTimeout             string
	webhookQueueSize           int
	webhookConcurrency         int
	auditWebhookURL            string
	auditWebhookSecret         string
	auditWebhookSecretFile     string
	auditWebhookToken          string
	auditWebhookTokenFile      string
	auditWebhookBatchSize      int
	auditWebhookFlushInterval  string
}

func (f *serveFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.listen, "listen", DefaultListenAddr, "Listen address (SNOWY_SERVER_LISTEN)")
	fs.BoolVar(&f.dev, "dev", false, "Run in ephemeral development mode (SNOWY_SERVER_DEV)")
	fs.StringVar(&f.dataDir, "data-dir", layout.DefaultDataDir, "Root data directory (SNOWY_SERVER_DATA_DIR)")
	fs.StringVar(&f.dbDir, "db-dir", "", "SQLite database directory override (SNOWY_SERVER_DB_DIR)")
	fs.StringVar(&f.casDir, "cas-dir", "", "CAS blob directory override (SNOWY_SERVER_CAS_DIR)")
	fs.StringVar(&f.bucketsDir, "buckets-dir", "", "Filetree buckets directory override (SNOWY_SERVER_BUCKETS_DIR)")
	fs.StringVar(&f.backupDir, "backup-dir", "", "SQLite backup directory override (SNOWY_SERVER_BACKUP_DIR)")
	fs.StringVar(&f.vectorsDir, "vectors-dir", "", "Persistent vector index directory override (SNOWY_SERVER_VECTORS_DIR)")
	fs.StringVar(&f.defaultBucketType, "default-bucket-type", "", "Default bucket type: cas, filetree, or memory (SNOWY_SERVER_DEFAULT_BUCKET_TYPE)")
	fs.IntVar(&f.workerConcurrency, "worker-concurrency", DefaultWorkerConcurrency, "Background queue worker concurrency (SNOWY_SERVER_WORKER_CONCURRENCY)")
	fs.StringVar(&f.watch, "watch", "", "Live-watch filetree buckets: '*', bucket name, or comma-separated names (SNOWY_SERVER_WATCH)")
	fs.StringVar(&f.masterKey, "master-key", "", "Server encryption master key (prefer --master-key-file or SNOWY_SERVER_MASTER_KEY_FILE over argv to avoid process-list exposure)")
	fs.StringVar(&f.masterKeyFile, "master-key-file", "", "Path to file containing server encryption master key (SNOWY_SERVER_MASTER_KEY_FILE)")
	fs.StringVar(&f.previousMasterKeys, "previous-master-keys", "", "Comma-separated previous server master keys for zero-downtime key rotation (prefer --previous-master-keys-file or SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE over argv)")
	fs.StringVar(&f.previousMasterKeysFile, "previous-master-keys-file", "", "Path to file containing comma-separated previous server master keys (SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE)")
	fs.StringVar(&f.bootstrapAdminUsername, "bootstrap-admin-username", "", "Declarative first-boot admin username (SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME)")
	fs.StringVar(&f.bootstrapAdminPassword, "bootstrap-admin-password", "", "Declarative first-boot admin password (prefer --bootstrap-admin-password-file or SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE)")
	fs.StringVar(&f.bootstrapAdminPasswordFile, "bootstrap-admin-password-file", "", "Path to file containing declarative first-boot admin password (SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE)")
	fs.BoolVar(&f.allowMemberBucketCreate, "allow-member-bucket-create", true, "Allow member principals to create buckets (SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE)")
	fs.BoolVar(&f.defaultBlockPublicAccess, "default-block-public-access", true, "Auto-enable all 4 Public Access Block flags on newly created buckets (SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS)")
	fs.StringVar(&f.memoryMaxBytes, "memory-max-bytes", DefaultMemoryMaxBytes, "Global RAM cap for memory buckets (SNOWY_SERVER_MEMORY_MAX_BYTES)")
	fs.StringVar(&f.diskMaxBytes, "disk-max-bytes", DefaultDiskMaxBytes, "Global persistent disk cap, 0 for unlimited (SNOWY_SERVER_DISK_MAX_BYTES)")
	fs.StringVar(&f.diskMinFreeBytes, "disk-min-free-bytes", DefaultDiskMinFreeBytes, "Minimum free filesystem space floor (SNOWY_SERVER_DISK_MIN_FREE_BYTES)")
	fs.StringVar(&f.defaultBucketMaxBytes, "default-bucket-max-bytes", DefaultBucketMaxBytes, "Default per-bucket byte quota, 0 for unlimited (SNOWY_SERVER_DEFAULT_BUCKET_MAX_BYTES)")
	fs.Int64Var(&f.defaultBucketMaxObjects, "default-bucket-max-objects", DefaultBucketMaxObjects, "Default per-bucket object quota, 0 for unlimited (SNOWY_SERVER_DEFAULT_BUCKET_MAX_OBJECTS)")
	fs.StringVar(&f.multipartTTL, "multipart-ttl", DefaultMultipartTTL, "Abandoned multipart upload TTL (SNOWY_SERVER_MULTIPART_TTL)")
	fs.StringVar(&f.scrubberInterval, "scrubber-interval", DefaultScrubberInterval, "Bit-rot scrubber schedule interval (SNOWY_SERVER_SCRUBBER_INTERVAL)")
	fs.StringVar(&f.scrubberBudget, "scrubber-budget", DefaultScrubberBudget, "Bit-rot scrubber I/O rate budget (SNOWY_SERVER_SCRUBBER_BUDGET)")
	fs.StringVar(&f.backupInterval, "backup-interval", DefaultBackupInterval, "Online SQLite snapshot interval (SNOWY_SERVER_BACKUP_INTERVAL)")
	fs.IntVar(&f.backupRetention, "backup-retention", DefaultBackupRetention, "Number of online SQLite backups to retain (SNOWY_SERVER_BACKUP_RETENTION)")
	fs.StringVar(&f.lifecycleInterval, "lifecycle-interval", DefaultLifecycleInterval, "Bucket lifecycle evaluation interval, 0 to disable (SNOWY_SERVER_LIFECYCLE_INTERVAL)")
	fs.StringVar(&f.s3Domain, "s3-domain", "", "Base domain for virtual-hosted-style S3 requests (SNOWY_SERVER_S3_DOMAIN)")
	fs.StringVar(&f.websiteDomain, "website-domain", "", "Base domain for <bucket>.<website-domain> Static Website Hosting (SNOWY_SERVER_WEBSITE_DOMAIN)")
	fs.StringVar(&f.websiteCustomDomains, "website-custom-domains", "", "Comma-separated exact-FQDN hostnames authorized for Static Website Hosting (SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS)")
	fs.StringVar(&f.websiteCompression, "website-compression", DefaultWebsiteCompression, "Static Website Hosting response compression: ordered subset of zstd, gzip, or off (SNOWY_SERVER_WEBSITE_COMPRESSION)")
	fs.StringVar(&f.websiteCompressionMinBytes, "website-compression-min-bytes", DefaultWebsiteCompressionMinBytes, "Minimum uncompressed object size eligible for Static Website Hosting compression (SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES)")
	fs.StringVar(&f.publicURL, "public-url", "", "Explicit external base URL (SNOWY_SERVER_PUBLIC_URL)")
	fs.StringVar(&f.allowedHosts, "allowed-hosts", "", "Comma-separated additional trusted Control-Plane hostnames (SNOWY_SERVER_ALLOWED_HOSTS)")
	fs.StringVar(&f.trustedProxies, "trusted-proxies", strings.Join(bootstrap.DefaultTrustedProxies(), ","), "Comma-separated trusted proxy CIDRs/IPs (SNOWY_SERVER_TRUSTED_PROXIES)")
	fs.BoolVar(&f.metricsPublic, "metrics-public", false, "Expose /snowy/metrics without Bearer authentication (SNOWY_SERVER_METRICS_PUBLIC)")
	fs.StringVar(&f.tlsCert, "tls-cert", "", "Path to TLS certificate PEM file (SNOWY_SERVER_TLS_CERT)")
	fs.StringVar(&f.tlsKey, "tls-key", "", "Path to TLS private key PEM file (SNOWY_SERVER_TLS_KEY)")
	fs.Int64Var(&f.hstsMaxAge, "hsts-max-age", DefaultHSTSMaxAge, "Strict-Transport-Security max-age in seconds when serving native TLS, 0 to disable (SNOWY_SERVER_HSTS_MAX_AGE)")
	fs.StringVar(&f.shutdownTimeout, "shutdown-timeout", DefaultShutdownTimeout, "Graceful shutdown timeout budget for HTTP, workers, and WAL checkpoint (SNOWY_SERVER_SHUTDOWN_TIMEOUT)")
	fs.StringVar(&f.shutdownBackupTimeout, "shutdown-backup-timeout", DefaultShutdownBackupTimeout, "Graceful shutdown timeout budget for final SQLite snapshot backup (SNOWY_SERVER_SHUTDOWN_BACKUP_TIMEOUT)")
	fs.StringVar(&f.logLevel, "log-level", DefaultLogLevel, "Diagnostic stderr log level: debug, info, warn, or error (SNOWY_SERVER_LOG_LEVEL)")
	fs.StringVar(&f.logFormat, "log-format", "", "Diagnostic stderr log format: json or text; defaults to json in prod, text in --dev (SNOWY_SERVER_LOG_FORMAT)")
	fs.BoolVar(&f.accessLog, "access-log", false, "Emit structured HTTP access logs to stderr (SNOWY_SERVER_ACCESS_LOG)")
	fs.StringVar(&f.otelEndpoint, "otel-endpoint", "", "Opt-in OpenTelemetry OTLP/HTTP trace endpoint URL (SNOWY_SERVER_OTEL_ENDPOINT)")
	fs.StringVar(&f.otelServiceName, "otel-service-name", "", "OpenTelemetry service.name attribute when tracing is enabled (SNOWY_SERVER_OTEL_SERVICE_NAME)")
	fs.StringVar(&f.otelSampleRatio, "otel-sample-ratio", "", "OpenTelemetry trace sampling ratio in [0.0, 1.0] (SNOWY_SERVER_OTEL_SAMPLE_RATIO)")
	fs.StringVar(&f.otelHeaders, "otel-headers", "", "Comma-separated OTLP trace export headers key=value (prefer --otel-headers-file or SNOWY_SERVER_OTEL_HEADERS_FILE)")
	fs.StringVar(&f.otelHeadersFile, "otel-headers-file", "", "Path to file containing comma-separated OTLP trace export headers key=value (SNOWY_SERVER_OTEL_HEADERS_FILE)")
	fs.StringVar(&f.auditLevel, "audit-level", "", "Audit log scope: off, control, mutations, or all; defaults to mutations in prod, off in --dev (SNOWY_SERVER_AUDIT_LEVEL)")
	fs.StringVar(&f.auditMode, "audit-mode", DefaultAuditMode, "Audit delivery mode: best-effort or strict (SNOWY_SERVER_AUDIT_MODE)")
	fs.StringVar(&f.auditLogPath, "audit-log-path", "", "Dedicated JSONL audit log file path; switches away from stdout unless --audit-stdout=true (SNOWY_SERVER_AUDIT_LOG_PATH)")
	fs.BoolVar(&f.auditStdout, "audit-stdout", false, "Also emit JSONL audit events to stdout when --audit-log-path or --audit-webhook-url is set (SNOWY_SERVER_AUDIT_STDOUT)")
	fs.StringVar(&f.auditLogMaxSize, "audit-log-max-size", DefaultAuditLogMaxSize, "Maximum audit log file size before rotation, 0 to disable (SNOWY_SERVER_AUDIT_LOG_MAX_SIZE)")
	fs.IntVar(&f.auditLogMaxBackups, "audit-log-max-backups", DefaultAuditLogMaxBackups, "Maximum number of rotated audit log backups to retain, 0 for unlimited (SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS)")
	fs.StringVar(&f.auditLogMaxAge, "audit-log-max-age", DefaultAuditLogMaxAge, "Maximum age of rotated audit log backups, 0 to disable (SNOWY_SERVER_AUDIT_LOG_MAX_AGE)")
	fs.BoolVar(&f.auditLogCompress, "audit-log-compress", DefaultAuditLogCompress, "Gzip-compress rotated audit log backups (SNOWY_SERVER_AUDIT_LOG_COMPRESS)")
	fs.StringVar(&f.auditRedactPII, "audit-redact-pii", DefaultAuditRedactPII, "Audit PII redaction for key and source_ip: none, hmac, or omit (SNOWY_SERVER_AUDIT_REDACT_PII)")
	fs.StringVar(&f.webhookAllowedCIDRs, "webhook-allowed-cidrs", "", "Comma-separated CIDRs permitted for outbound webhooks in addition to public IPs (SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS)")
	fs.BoolVar(&f.webhookAllowHTTP, "webhook-allow-http", false, "Allow plain http:// outbound webhook URLs; auto-enabled in --dev (SNOWY_SERVER_WEBHOOK_ALLOW_HTTP)")
	fs.StringVar(&f.webhookTimeout, "webhook-timeout", DefaultWebhookTimeout, "Per-delivery outbound webhook HTTP timeout (SNOWY_SERVER_WEBHOOK_TIMEOUT)")
	fs.IntVar(&f.webhookQueueSize, "webhook-queue-size", DefaultWebhookQueueSize, "Bounded in-memory queue capacity for bucket event webhook notifications (SNOWY_SERVER_WEBHOOK_QUEUE_SIZE)")
	fs.IntVar(&f.webhookConcurrency, "webhook-concurrency", DefaultWebhookConcurrency, "Number of concurrent worker goroutines delivering bucket event webhooks (SNOWY_SERVER_WEBHOOK_CONCURRENCY)")
	fs.StringVar(&f.auditWebhookURL, "audit-webhook-url", "", "HTTP(S) webhook URL for NDJSON audit log delivery; switches away from stdout unless --audit-stdout=true (SNOWY_SERVER_AUDIT_WEBHOOK_URL)")
	fs.StringVar(&f.auditWebhookSecret, "audit-webhook-secret", "", "Standard Webhooks HMAC-SHA256 signing secret for audit webhook (prefer --audit-webhook-secret-file or SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE)")
	fs.StringVar(&f.auditWebhookSecretFile, "audit-webhook-secret-file", "", "Path to file containing audit webhook HMAC signing secret (SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE)")
	fs.StringVar(&f.auditWebhookToken, "audit-webhook-token", "", "Bearer auth token for audit webhook (prefer --audit-webhook-token-file or SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN_FILE)")
	fs.StringVar(&f.auditWebhookTokenFile, "audit-webhook-token-file", "", "Path to file containing audit webhook Bearer auth token (SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN_FILE)")
	fs.IntVar(&f.auditWebhookBatchSize, "audit-webhook-batch-size", DefaultAuditWebhookBatchSize, "Maximum NDJSON audit events per best-effort webhook batch (SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE)")
	fs.StringVar(&f.auditWebhookFlushInterval, "audit-webhook-flush-interval", DefaultAuditWebhookFlushInterval, "Maximum wait before flushing a partial best-effort audit webhook batch (SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL)")
}

type serveFlagSection struct {
	Title string
	Flags []string
}

var serveFlagSections = []serveFlagSection{
	{
		Title: "Core & Storage Flags",
		Flags: []string{
			"listen",
			"dev",
			"data-dir",
			"db-dir",
			"cas-dir",
			"buckets-dir",
			"backup-dir",
			"vectors-dir",
			"default-bucket-type",
			"worker-concurrency",
			"watch",
		},
	},
	{
		Title: "Auth & Secrets Flags",
		Flags: []string{
			"master-key",
			"master-key-file",
			"previous-master-keys",
			"previous-master-keys-file",
			"bootstrap-admin-username",
			"bootstrap-admin-password",
			"bootstrap-admin-password-file",
			"allow-member-bucket-create",
			"default-block-public-access",
		},
	},
	{
		Title: "Capacity & Maintenance Flags",
		Flags: []string{
			"memory-max-bytes",
			"disk-max-bytes",
			"disk-min-free-bytes",
			"default-bucket-max-bytes",
			"default-bucket-max-objects",
			"multipart-ttl",
			"scrubber-interval",
			"scrubber-budget",
			"backup-interval",
			"backup-retention",
			"lifecycle-interval",
		},
	},
	{
		Title: "HTTP, TLS & Proxy Flags",
		Flags: []string{
			"s3-domain",
			"website-domain",
			"website-custom-domains",
			"website-compression",
			"website-compression-min-bytes",
			"public-url",
			"allowed-hosts",
			"trusted-proxies",
			"metrics-public",
			"tls-cert",
			"tls-key",
			"hsts-max-age",
			"shutdown-timeout",
			"shutdown-backup-timeout",
		},
	},
	{
		Title: "Logging, OTel & Audit Flags",
		Flags: []string{
			"log-level",
			"log-format",
			"access-log",
			"otel-endpoint",
			"otel-service-name",
			"otel-sample-ratio",
			"otel-headers",
			"otel-headers-file",
			"audit-level",
			"audit-mode",
			"audit-log-path",
			"audit-stdout",
			"audit-log-max-size",
			"audit-log-max-backups",
			"audit-log-max-age",
			"audit-log-compress",
			"audit-redact-pii",
			"webhook-allowed-cidrs",
			"webhook-allow-http",
			"webhook-timeout",
			"webhook-queue-size",
			"webhook-concurrency",
			"audit-webhook-url",
			"audit-webhook-secret",
			"audit-webhook-secret-file",
			"audit-webhook-token",
			"audit-webhook-token-file",
			"audit-webhook-batch-size",
			"audit-webhook-flush-interval",
		},
	},
}

type envLookup func(string) (string, bool)

// ResolveServeConfigFromFlags reads parsed flag values from fs and resolves
// `snowy serve` config in strict flag > env > *_FILE > default order.
func ResolveServeConfigFromFlags(fs *pflag.FlagSet, lookup func(string) (string, bool)) (ServeConfig, error) {
	str := func(name string) string {
		v, _ := fs.GetString(name)
		return v
	}
	boolean := func(name string) bool {
		v, _ := fs.GetBool(name)
		return v
	}
	intVal := func(name string) int {
		v, _ := fs.GetInt(name)
		return v
	}
	int64Val := func(name string) int64 {
		v, _ := fs.GetInt64(name)
		return v
	}

	flags := serveFlagValues{
		listen:                     str("listen"),
		dev:                        boolean("dev"),
		dataDir:                    str("data-dir"),
		dbDir:                      str("db-dir"),
		casDir:                     str("cas-dir"),
		bucketsDir:                 str("buckets-dir"),
		backupDir:                  str("backup-dir"),
		vectorsDir:                 str("vectors-dir"),
		defaultBucketType:          str("default-bucket-type"),
		workerConcurrency:          intVal("worker-concurrency"),
		watch:                      str("watch"),
		masterKey:                  str("master-key"),
		masterKeyFile:              str("master-key-file"),
		previousMasterKeys:         str("previous-master-keys"),
		previousMasterKeysFile:     str("previous-master-keys-file"),
		bootstrapAdminUsername:     str("bootstrap-admin-username"),
		bootstrapAdminPassword:     str("bootstrap-admin-password"),
		bootstrapAdminPasswordFile: str("bootstrap-admin-password-file"),
		allowMemberBucketCreate:    boolean("allow-member-bucket-create"),
		defaultBlockPublicAccess:   boolean("default-block-public-access"),
		memoryMaxBytes:             str("memory-max-bytes"),
		diskMaxBytes:               str("disk-max-bytes"),
		diskMinFreeBytes:           str("disk-min-free-bytes"),
		defaultBucketMaxBytes:      str("default-bucket-max-bytes"),
		defaultBucketMaxObjects:    int64Val("default-bucket-max-objects"),
		multipartTTL:               str("multipart-ttl"),
		scrubberInterval:           str("scrubber-interval"),
		scrubberBudget:             str("scrubber-budget"),
		backupInterval:             str("backup-interval"),
		backupRetention:            intVal("backup-retention"),
		lifecycleInterval:          str("lifecycle-interval"),
		s3Domain:                   str("s3-domain"),
		websiteDomain:              str("website-domain"),
		websiteCustomDomains:       str("website-custom-domains"),
		websiteCompression:         str("website-compression"),
		websiteCompressionMinBytes: str("website-compression-min-bytes"),
		publicURL:                  str("public-url"),
		allowedHosts:               str("allowed-hosts"),
		trustedProxies:             str("trusted-proxies"),
		metricsPublic:              boolean("metrics-public"),
		tlsCert:                    str("tls-cert"),
		tlsKey:                     str("tls-key"),
		hstsMaxAge:                 int64Val("hsts-max-age"),
		shutdownTimeout:            str("shutdown-timeout"),
		shutdownBackupTimeout:      str("shutdown-backup-timeout"),
		logLevel:                   str("log-level"),
		logFormat:                  str("log-format"),
		accessLog:                  boolean("access-log"),
		otelEndpoint:               str("otel-endpoint"),
		otelServiceName:            str("otel-service-name"),
		otelSampleRatio:            str("otel-sample-ratio"),
		otelHeaders:                str("otel-headers"),
		otelHeadersFile:            str("otel-headers-file"),
		auditLevel:                 str("audit-level"),
		auditMode:                  str("audit-mode"),
		auditLogPath:               str("audit-log-path"),
		auditStdout:                boolean("audit-stdout"),
		auditLogMaxSize:            str("audit-log-max-size"),
		auditLogMaxBackups:         intVal("audit-log-max-backups"),
		auditLogMaxAge:             str("audit-log-max-age"),
		auditLogCompress:           boolean("audit-log-compress"),
		auditRedactPII:             str("audit-redact-pii"),
		webhookAllowedCIDRs:        str("webhook-allowed-cidrs"),
		webhookAllowHTTP:           boolean("webhook-allow-http"),
		webhookTimeout:             str("webhook-timeout"),
		webhookQueueSize:           intVal("webhook-queue-size"),
		webhookConcurrency:         intVal("webhook-concurrency"),
		auditWebhookURL:            str("audit-webhook-url"),
		auditWebhookSecret:         str("audit-webhook-secret"),
		auditWebhookSecretFile:     str("audit-webhook-secret-file"),
		auditWebhookToken:          str("audit-webhook-token"),
		auditWebhookTokenFile:      str("audit-webhook-token-file"),
		auditWebhookBatchSize:      intVal("audit-webhook-batch-size"),
		auditWebhookFlushInterval:  str("audit-webhook-flush-interval"),
	}
	return ResolveServeConfig(fs, &flags, lookup)
}

type serveFlagResolver struct {
	fs     *pflag.FlagSet
	lookup envLookup
	cfg    *ServeConfig
	err    error
}

func (r *serveFlagResolver) stringVal(flagName, envName, flagVal, def string, allowFile bool) (string, bool) {
	if r.err != nil {
		return "", false
	}
	val, explicit, err := resolveStringFlag(r.fs, r.lookup, flagName, envName, flagVal, def, allowFile)
	if err != nil {
		r.err = err
		return "", false
	}
	return val, explicit
}

func (r *serveFlagResolver) boolVal(flagName, envName string, flagVal, def bool) bool {
	if r.err != nil {
		return false
	}
	val, _, err := resolveBoolFlag(r.fs, r.lookup, flagName, envName, flagVal, def)
	if err != nil {
		r.err = err
		return false
	}
	return val
}

func (r *serveFlagResolver) intVal(flagName, envName string, flagVal, def int) int {
	if r.err != nil {
		return 0
	}
	val, _, err := resolveIntFlag(r.fs, r.lookup, flagName, envName, flagVal, def)
	if err != nil {
		r.err = err
		return 0
	}
	return val
}

func (r *serveFlagResolver) int64Val(flagName, envName string, flagVal, def int64) int64 {
	if r.err != nil {
		return 0
	}
	val, _, err := resolveInt64Flag(r.fs, r.lookup, flagName, envName, flagVal, def)
	if err != nil {
		r.err = err
		return 0
	}
	return val
}

func (r *serveFlagResolver) byteSizeVal(flagName, envName, flagVal, def string, positiveOnly bool) int64 {
	raw, _ := r.stringVal(flagName, envName, flagVal, def, false)
	if r.err != nil {
		return 0
	}
	v, err := ParseByteSize(raw)
	if positiveOnly && (err != nil || v <= 0) {
		r.err = fmt.Errorf("invalid %s %q: must be a positive byte size", flagName, raw)
		return 0
	}
	if err != nil {
		r.err = fmt.Errorf("invalid %s %q: %w", flagName, raw, err)
		return 0
	}
	return v
}

func (r *serveFlagResolver) durationVal(flagName, envName, flagVal, def string, positiveOnly bool) time.Duration {
	raw, _ := r.stringVal(flagName, envName, flagVal, def, false)
	if r.err != nil {
		return 0
	}
	v, err := ParseDuration(raw)
	if positiveOnly && (err != nil || v <= 0) {
		r.err = fmt.Errorf("invalid %s %q: must be a positive duration", flagName, raw)
		return 0
	}
	if err != nil {
		r.err = fmt.Errorf("invalid %s %q: %w", flagName, raw, err)
		return 0
	}
	return v
}

func resolveStringFlag(fs *pflag.FlagSet, lookup envLookup, flagName, envName, flagVal, def string, allowFile bool) (string, bool, error) {
	if fs.Changed(flagName) {
		return flagVal, true, nil
	}
	if v, ok := lookup(envName); ok && v != "" {
		return v, true, nil
	}
	if !allowFile {
		return def, false, nil
	}
	fileVar := envName + "_FILE"
	path, ok := lookup(fileVar)
	if !ok || strings.TrimSpace(path) == "" {
		return def, false, nil
	}
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	data, err := os.ReadFile(cleanPath) //nolint:gosec // G304: operator-configured *_FILE secret path
	if err != nil {
		return "", false, fmt.Errorf("read %s (%s): %w", fileVar, path, err)
	}
	defer clear(data)
	return strings.TrimSpace(string(data)), true, nil
}

func resolveBoolFlag(fs *pflag.FlagSet, lookup envLookup, flagName, envName string, flagVal, def bool) (bool, bool, error) {
	if fs.Changed(flagName) {
		return flagVal, true, nil
	}
	if v, ok := lookup(envName); ok && strings.TrimSpace(v) != "" {
		parsed, err := parseBoolValue(envName, v)
		return parsed, true, err
	}
	return def, false, nil
}

func resolveIntFlag(fs *pflag.FlagSet, lookup envLookup, flagName, envName string, flagVal, def int) (int, bool, error) {
	if fs.Changed(flagName) {
		return flagVal, true, nil
	}
	if v, ok := lookup(envName); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, false, fmt.Errorf("invalid integer for %s: %q", envName, v)
		}
		return n, true, nil
	}
	return def, false, nil
}

func resolveInt64Flag(fs *pflag.FlagSet, lookup envLookup, flagName, envName string, flagVal, def int64) (int64, bool, error) {
	if fs.Changed(flagName) {
		return flagVal, true, nil
	}
	if v, ok := lookup(envName); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return 0, false, fmt.Errorf("invalid integer for %s: %q", envName, v)
		}
		return n, true, nil
	}
	return def, false, nil
}

// ResolveServeConfig resolves `snowy serve` configuration in strict precedence:
// CLI flag > SNOWY_SERVER_<NAME> > SNOWY_SERVER_<NAME>_FILE > default.
func ResolveServeConfig(fs *pflag.FlagSet, flags *serveFlagValues, lookup envLookup) (ServeConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	var cfg ServeConfig
	r := &serveFlagResolver{fs: fs, lookup: lookup, cfg: &cfg}

	r.resolveCoreFlags(flags)
	r.resolveStorageAndMaintenanceFlags(flags)
	r.resolveNetworkAndTLSFlags(flags)
	r.resolveLoggingAndAuditFlags(flags)
	r.resolveWebhookFlags(flags)

	if r.err != nil {
		return ServeConfig{}, r.err
	}
	return cfg, nil
}

func (r *serveFlagResolver) resolveCoreFlags(flags *serveFlagValues) {
	cfg := r.cfg
	cfg.HTTP.ListenAddr, _ = r.stringVal("listen", "SNOWY_SERVER_LISTEN", flags.listen, DefaultListenAddr, false)
	cfg.Dev = r.boolVal("dev", "SNOWY_SERVER_DEV", flags.dev, false)
	cfg.Storage.DataDir, cfg.DataDirExplicit = r.stringVal("data-dir", "SNOWY_SERVER_DATA_DIR", flags.dataDir, layout.DefaultDataDir, false)
	cfg.Storage.DBDir, _ = r.stringVal("db-dir", "SNOWY_SERVER_DB_DIR", flags.dbDir, "", false)
	cfg.Storage.CASDir, _ = r.stringVal("cas-dir", "SNOWY_SERVER_CAS_DIR", flags.casDir, "", false)
	cfg.Storage.BucketsDir, _ = r.stringVal("buckets-dir", "SNOWY_SERVER_BUCKETS_DIR", flags.bucketsDir, "", false)
	cfg.Storage.BackupDir, _ = r.stringVal("backup-dir", "SNOWY_SERVER_BACKUP_DIR", flags.backupDir, "", false)
	cfg.Storage.VectorsDir, _ = r.stringVal("vectors-dir", "SNOWY_SERVER_VECTORS_DIR", flags.vectorsDir, "", false)

	defaultBucketFallback := "cas"
	if cfg.Dev {
		defaultBucketFallback = "memory"
	}
	rawBucketType, _ := r.stringVal("default-bucket-type", "SNOWY_SERVER_DEFAULT_BUCKET_TYPE", flags.defaultBucketType, defaultBucketFallback, false)
	if r.err != nil {
		return
	}
	bucketType := storage.StorageType(strings.ToLower(strings.TrimSpace(rawBucketType)))
	if !bucketType.Valid() {
		r.err = fmt.Errorf("invalid default-bucket-type %q: must be cas, filetree, or memory", rawBucketType)
		return
	}
	cfg.Storage.DefaultBucketType = bucketType

	cfg.Maintenance.WorkerConcurrency = r.intVal("worker-concurrency", "SNOWY_SERVER_WORKER_CONCURRENCY", flags.workerConcurrency, DefaultWorkerConcurrency)
	if r.err == nil && cfg.Maintenance.WorkerConcurrency < 1 {
		r.err = fmt.Errorf("worker-concurrency must be >= 1, got %d", cfg.Maintenance.WorkerConcurrency)
		return
	}

	cfg.Maintenance.Watch, _ = r.stringVal("watch", "SNOWY_SERVER_WATCH", flags.watch, "", false)
	if r.err == nil && cfg.Maintenance.Watch != "" {
		spec, err := watch.ParseSpec(cfg.Maintenance.Watch)
		if err != nil {
			r.err = fmt.Errorf("invalid watch %q: %w", cfg.Maintenance.Watch, err)
			return
		}
		cfg.Maintenance.Watch = spec.String()
		cfg.Maintenance.WatchSpec = spec
	}

	var err error
	if err = rejectLegacyMasterKeyEnvVars(r.lookup, true); err != nil {
		r.err = err
		return
	}
	cfg.Security.SecretKey, err = resolveOptionalSecretFlag(
		r.fs, r.lookup,
		"master-key", "master-key-file",
		"SNOWY_SERVER_MASTER_KEY",
		flags.masterKey, flags.masterKeyFile,
	)
	if err != nil {
		r.err = err
		return
	}
	rawPrevKeys, err := resolveOptionalSecretFlag(
		r.fs, r.lookup,
		"previous-master-keys", "previous-master-keys-file",
		"SNOWY_SERVER_PREVIOUS_MASTER_KEYS",
		flags.previousMasterKeys, flags.previousMasterKeysFile,
	)
	if err != nil {
		r.err = err
		return
	}
	if strings.TrimSpace(rawPrevKeys) != "" {
		prevKeys, parseErr := sse.ParseSecretKeyList(rawPrevKeys)
		if parseErr != nil {
			r.err = fmt.Errorf("invalid previous-master-keys: %w", parseErr)
			return
		}
		if strings.TrimSpace(cfg.Security.SecretKey) == "" {
			r.err = errors.New("previous-master-keys requires master-key to be set")
			return
		}
		cfg.Security.PreviousSecretKeys = prevKeys
	}
	cfg.Security.BootstrapAdminUsername, _ = r.stringVal("bootstrap-admin-username", "SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME", flags.bootstrapAdminUsername, "", false)
	if r.err != nil {
		return
	}
	cfg.Security.BootstrapAdminPassword, err = resolveOptionalSecretFlag(
		r.fs, r.lookup,
		"bootstrap-admin-password", "bootstrap-admin-password-file",
		"SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD",
		flags.bootstrapAdminPassword, flags.bootstrapAdminPasswordFile,
	)
	if err != nil {
		r.err = err
		return
	}
	if (cfg.Security.BootstrapAdminUsername != "") != (cfg.Security.BootstrapAdminPassword != "") {
		r.err = errors.New("both bootstrap-admin-username and bootstrap-admin-password must be set together")
		return
	}
	if cfg.Security.BootstrapAdminUsername != "" && !naming.ValidResourceSlug(cfg.Security.BootstrapAdminUsername) {
		r.err = fmt.Errorf("invalid bootstrap-admin-username %q: must match ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$", cfg.Security.BootstrapAdminUsername)
		return
	}
	if cfg.Security.BootstrapAdminPassword != "" && utf8.RuneCountInString(cfg.Security.BootstrapAdminPassword) < 8 {
		r.err = errors.New("bootstrap-admin-password must be at least 8 characters")
		return
	}
	cfg.Security.AllowMemberBucketCreate = r.boolVal("allow-member-bucket-create", "SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE", flags.allowMemberBucketCreate, true)
	cfg.Security.DefaultBlockPublicAccess = r.boolVal("default-block-public-access", "SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS", flags.defaultBlockPublicAccess, true)
}

func (r *serveFlagResolver) resolveStorageAndMaintenanceFlags(flags *serveFlagValues) {
	if r.err != nil {
		return
	}
	cfg := r.cfg
	cfg.Storage.MemoryMaxBytes = r.byteSizeVal("memory-max-bytes", "SNOWY_SERVER_MEMORY_MAX_BYTES", flags.memoryMaxBytes, DefaultMemoryMaxBytes, true)
	cfg.Storage.DiskMaxBytes = r.byteSizeVal("disk-max-bytes", "SNOWY_SERVER_DISK_MAX_BYTES", flags.diskMaxBytes, DefaultDiskMaxBytes, false)
	cfg.Storage.DiskMinFreeBytes = r.byteSizeVal("disk-min-free-bytes", "SNOWY_SERVER_DISK_MIN_FREE_BYTES", flags.diskMinFreeBytes, DefaultDiskMinFreeBytes, false)
	cfg.Storage.DefaultBucketMaxBytes = r.byteSizeVal("default-bucket-max-bytes", "SNOWY_SERVER_DEFAULT_BUCKET_MAX_BYTES", flags.defaultBucketMaxBytes, DefaultBucketMaxBytes, false)

	cfg.Storage.DefaultBucketMaxObjects = r.int64Val("default-bucket-max-objects", "SNOWY_SERVER_DEFAULT_BUCKET_MAX_OBJECTS", flags.defaultBucketMaxObjects, DefaultBucketMaxObjects)
	if r.err == nil && cfg.Storage.DefaultBucketMaxObjects < 0 {
		r.err = fmt.Errorf("default-bucket-max-objects must be >= 0, got %d", cfg.Storage.DefaultBucketMaxObjects)
		return
	}

	cfg.Storage.MultipartTTL = r.durationVal("multipart-ttl", "SNOWY_SERVER_MULTIPART_TTL", flags.multipartTTL, DefaultMultipartTTL, true)
	cfg.Maintenance.ScrubberInterval = r.durationVal("scrubber-interval", "SNOWY_SERVER_SCRUBBER_INTERVAL", flags.scrubberInterval, DefaultScrubberInterval, false)

	rawScrubBudget, _ := r.stringVal("scrubber-budget", "SNOWY_SERVER_SCRUBBER_BUDGET", flags.scrubberBudget, DefaultScrubberBudget, false)
	if r.err == nil {
		var err error
		if cfg.ScrubberBudget, err = ParseByteRate(rawScrubBudget); err != nil {
			r.err = fmt.Errorf("invalid scrubber-budget %q: %w", rawScrubBudget, err)
			return
		}
		cfg.Maintenance.ScrubberBudgetBytesPerSec = maintenance.BytesPerSecond(cfg.ScrubberBudget.Bytes, cfg.ScrubberBudget.Per)
	}

	cfg.Maintenance.BackupInterval = r.durationVal("backup-interval", "SNOWY_SERVER_BACKUP_INTERVAL", flags.backupInterval, DefaultBackupInterval, false)
	cfg.Maintenance.BackupRetention = r.intVal("backup-retention", "SNOWY_SERVER_BACKUP_RETENTION", flags.backupRetention, DefaultBackupRetention)
	if r.err == nil && cfg.Maintenance.BackupRetention < 0 {
		r.err = fmt.Errorf("backup-retention must be >= 0, got %d", cfg.Maintenance.BackupRetention)
		return
	}
	cfg.Maintenance.LifecycleInterval = r.durationVal("lifecycle-interval", "SNOWY_SERVER_LIFECYCLE_INTERVAL", flags.lifecycleInterval, DefaultLifecycleInterval, false)
}

func (r *serveFlagResolver) resolveNetworkAndTLSFlags(flags *serveFlagValues) {
	if r.err != nil {
		return
	}
	cfg := r.cfg
	cfg.HTTP.S3Domain, _ = r.stringVal("s3-domain", "SNOWY_SERVER_S3_DOMAIN", flags.s3Domain, "", false)
	cfg.HTTP.WebsiteDomain, _ = r.stringVal("website-domain", "SNOWY_SERVER_WEBSITE_DOMAIN", flags.websiteDomain, "", false)
	rawWebCustom, _ := r.stringVal("website-custom-domains", "SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS", flags.websiteCustomDomains, "", false)
	cfg.HTTP.PublicURL, _ = r.stringVal("public-url", "SNOWY_SERVER_PUBLIC_URL", flags.publicURL, "", false)
	if r.err != nil {
		return
	}
	if err := server.ValidatePublicURLAndS3Domain(cfg.HTTP.PublicURL, cfg.HTTP.S3Domain); err != nil {
		r.err = err
		return
	}
	var customDomains []string
	if rawWebCustom != "" {
		customDomains = parseCSV(rawWebCustom)
	}
	normWebDomain, normCustomDomains, err := server.ValidateWebsiteRoutingConfig(cfg.HTTP.PublicURL, cfg.HTTP.S3Domain, cfg.HTTP.WebsiteDomain, customDomains)
	if err != nil {
		r.err = err
		return
	}
	cfg.HTTP.WebsiteDomain = normWebDomain
	cfg.HTTP.WebsiteCustomDomains = normCustomDomains

	r.resolveWebsiteCompressionFlags(flags)
	if r.err != nil {
		return
	}

	if rawAllowed, _ := r.stringVal("allowed-hosts", "SNOWY_SERVER_ALLOWED_HOSTS", flags.allowedHosts, "", false); r.err != nil {
		return
	} else if rawAllowed != "" {
		cfg.HTTP.AllowedHosts = parseCSV(rawAllowed)
	}

	if r.fs.Changed("trusted-proxies") {
		cfg.HTTP.TrustedProxies = parseCSV(flags.trustedProxies)
	} else if v, ok := r.lookup("SNOWY_SERVER_TRUSTED_PROXIES"); ok {
		cfg.HTTP.TrustedProxies = parseCSV(v)
	} else {
		cfg.HTTP.TrustedProxies = bootstrap.DefaultTrustedProxies()
	}

	if _, err := server.NewProxyResolver(cfg.HTTP.TrustedProxies, cfg.HTTP.PublicURL); err != nil {
		r.err = err
		return
	}

	cfg.Telemetry.MetricsPublic = r.boolVal("metrics-public", "SNOWY_SERVER_METRICS_PUBLIC", flags.metricsPublic, false)
	cfg.HTTP.TLSCert, _ = r.stringVal("tls-cert", "SNOWY_SERVER_TLS_CERT", flags.tlsCert, "", false)
	cfg.HTTP.TLSKey, _ = r.stringVal("tls-key", "SNOWY_SERVER_TLS_KEY", flags.tlsKey, "", false)
	if r.err == nil && (cfg.HTTP.TLSCert != "") != (cfg.HTTP.TLSKey != "") {
		r.err = errors.New("both --tls-cert and --tls-key must be set together")
		return
	}
	hstsMaxAge := r.int64Val("hsts-max-age", "SNOWY_SERVER_HSTS_MAX_AGE", flags.hstsMaxAge, DefaultHSTSMaxAge)
	if r.err == nil && hstsMaxAge < 0 {
		r.err = fmt.Errorf("hsts-max-age must be >= 0, got %d", hstsMaxAge)
		return
	}
	cfg.HTTP.HSTSMaxAge = &hstsMaxAge
	cfg.HTTP.ShutdownTimeout = r.durationVal("shutdown-timeout", "SNOWY_SERVER_SHUTDOWN_TIMEOUT", flags.shutdownTimeout, DefaultShutdownTimeout, true)
	cfg.HTTP.ShutdownBackupTimeout = r.durationVal("shutdown-backup-timeout", "SNOWY_SERVER_SHUTDOWN_BACKUP_TIMEOUT", flags.shutdownBackupTimeout, DefaultShutdownBackupTimeout, true)
}

func (r *serveFlagResolver) resolveWebsiteCompressionFlags(flags *serveFlagValues) {
	if r.err != nil {
		return
	}

	rawEncodings := DefaultWebsiteCompression
	if r.fs.Changed("website-compression") {
		rawEncodings = flags.websiteCompression
	} else if v, ok := r.lookup("SNOWY_SERVER_WEBSITE_COMPRESSION"); ok {
		rawEncodings = v
	}
	parsedEncodings, err := server.ParseWebsiteCompressionEncodings(rawEncodings)
	if err != nil {
		r.err = err
		return
	}

	rawMinBytes := DefaultWebsiteCompressionMinBytes
	if r.fs.Changed("website-compression-min-bytes") {
		rawMinBytes = flags.websiteCompressionMinBytes
	} else if v, ok := r.lookup("SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES"); ok {
		rawMinBytes = v
	}
	parsedMinBytes, err := ParseByteSize(rawMinBytes)
	if err != nil {
		r.err = fmt.Errorf("invalid website-compression-min-bytes %q: %w", rawMinBytes, err)
		return
	}

	encodings, minBytes, err := server.ValidateWebsiteCompressionConfig(parsedEncodings, &parsedMinBytes)
	if err != nil {
		r.err = err
		return
	}
	r.cfg.HTTP.WebsiteCompression = encodings
	r.cfg.HTTP.WebsiteCompressionMinBytes = &minBytes
}

func (r *serveFlagResolver) resolveLoggingAndAuditFlags(flags *serveFlagValues) {
	if r.err != nil {
		return
	}
	cfg := r.cfg

	rawLogLevel, _ := r.stringVal("log-level", "SNOWY_SERVER_LOG_LEVEL", flags.logLevel, DefaultLogLevel, false)
	if r.err != nil {
		return
	}
	_, logLevel, err := bootstrap.ParseLogLevel(rawLogLevel)
	if err != nil {
		r.err = err
		return
	}
	cfg.Telemetry.LogLevel = logLevel

	defaultLogFormat := bootstrap.LogFormatJSON
	if cfg.Dev {
		defaultLogFormat = bootstrap.LogFormatText
	}
	rawLogFormat, _ := r.stringVal("log-format", "SNOWY_SERVER_LOG_FORMAT", flags.logFormat, defaultLogFormat, false)
	if r.err != nil {
		return
	}
	logFormat, err := bootstrap.ParseLogFormat(rawLogFormat, cfg.Dev)
	if err != nil {
		r.err = err
		return
	}
	cfg.Telemetry.LogFormat = logFormat
	cfg.Telemetry.AccessLog = r.boolVal("access-log", "SNOWY_SERVER_ACCESS_LOG", flags.accessLog, false)
	r.resolveOTELFlags(flags)
	if r.err != nil {
		return
	}

	defaultAuditLevel := string(audit.LevelMutations)
	if cfg.Dev {
		defaultAuditLevel = string(audit.LevelOff)
	}
	rawAuditLevel, _ := r.stringVal("audit-level", "SNOWY_SERVER_AUDIT_LEVEL", flags.auditLevel, defaultAuditLevel, false)
	if r.err != nil {
		return
	}
	auditLevel, err := audit.ParseLevel(rawAuditLevel)
	if err != nil {
		r.err = err
		return
	}
	cfg.Audit.Level = string(auditLevel)

	rawAuditMode, _ := r.stringVal("audit-mode", "SNOWY_SERVER_AUDIT_MODE", flags.auditMode, DefaultAuditMode, false)
	if r.err != nil {
		return
	}
	auditMode, err := audit.ParseMode(rawAuditMode)
	if err != nil {
		r.err = err
		return
	}
	cfg.Audit.Mode = string(auditMode)

	rawAuditLogPath, _ := r.stringVal("audit-log-path", "SNOWY_SERVER_AUDIT_LOG_PATH", flags.auditLogPath, "", false)
	if r.err != nil {
		return
	}
	cfg.Audit.LogPath = strings.TrimSpace(rawAuditLogPath)
	cfg.Audit.Stdout = r.boolVal("audit-stdout", "SNOWY_SERVER_AUDIT_STDOUT", flags.auditStdout, false)
	maxSize := r.byteSizeVal("audit-log-max-size", "SNOWY_SERVER_AUDIT_LOG_MAX_SIZE", flags.auditLogMaxSize, DefaultAuditLogMaxSize, false)
	cfg.Audit.LogMaxSize = &maxSize
	maxBackups := r.intVal("audit-log-max-backups", "SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS", flags.auditLogMaxBackups, DefaultAuditLogMaxBackups)
	if r.err == nil && maxBackups < 0 {
		r.err = fmt.Errorf("audit-log-max-backups must be >= 0, got %d", maxBackups)
		return
	}
	cfg.Audit.LogMaxBackups = &maxBackups
	maxAge := r.durationVal("audit-log-max-age", "SNOWY_SERVER_AUDIT_LOG_MAX_AGE", flags.auditLogMaxAge, DefaultAuditLogMaxAge, false)
	cfg.Audit.LogMaxAge = &maxAge
	compress := r.boolVal("audit-log-compress", "SNOWY_SERVER_AUDIT_LOG_COMPRESS", flags.auditLogCompress, DefaultAuditLogCompress)
	cfg.Audit.LogCompress = &compress

	rawRedactPII, _ := r.stringVal("audit-redact-pii", "SNOWY_SERVER_AUDIT_REDACT_PII", flags.auditRedactPII, DefaultAuditRedactPII, false)
	if r.err != nil {
		return
	}
	redactPII, err := audit.ParseRedactPII(rawRedactPII)
	if err != nil {
		r.err = err
		return
	}
	cfg.Audit.RedactPII = string(redactPII)

	if redactPII == audit.RedactHMAC {
		if strings.TrimSpace(cfg.Security.SecretKey) == "" {
			r.err = fmt.Errorf("--audit-redact-pii=hmac requires a persistent --master-key (or --master-key-file / SNOWY_SERVER_MASTER_KEY / *_FILE): %w", audit.ErrMissingMasterKey)
			return
		}
		decodedSecret, err := sse.ParseSecretKey(cfg.Security.SecretKey)
		clear(decodedSecret)
		if err != nil {
			r.err = fmt.Errorf("invalid --master-key for --audit-redact-pii=hmac: %w", err)
			return
		}
	}
}

func (r *serveFlagResolver) resolveOTELFlags(flags *serveFlagValues) {
	if r.err != nil {
		return
	}
	cfg := r.cfg

	rawEndpoint, _ := r.stringVal("otel-endpoint", "SNOWY_SERVER_OTEL_ENDPOINT", flags.otelEndpoint, "", false)
	if r.err != nil {
		return
	}
	if strings.TrimSpace(rawEndpoint) != "" {
		endpoint, err := bootstrap.ParseOTELEndpoint(rawEndpoint)
		if err != nil {
			r.err = err
			return
		}
		cfg.Telemetry.OTELEndpoint = endpoint
	}

	rawSvcName, _ := r.stringVal("otel-service-name", "SNOWY_SERVER_OTEL_SERVICE_NAME", flags.otelServiceName, "", false)
	if r.err != nil {
		return
	}
	cfg.Telemetry.OTELServiceName = strings.TrimSpace(rawSvcName)

	rawRatio, ratioExplicit := r.stringVal("otel-sample-ratio", "SNOWY_SERVER_OTEL_SAMPLE_RATIO", flags.otelSampleRatio, "", false)
	if r.err != nil {
		return
	}
	if ratioExplicit && strings.TrimSpace(rawRatio) != "" {
		ratio, err := bootstrap.ParseOTELSampleRatio(rawRatio)
		if err != nil {
			r.err = err
			return
		}
		cfg.Telemetry.OTELSampleRatio = &ratio
	}

	rawHeaders, err := resolveOptionalSecretFlag(
		r.fs, r.lookup,
		"otel-headers", "otel-headers-file",
		"SNOWY_SERVER_OTEL_HEADERS",
		flags.otelHeaders, flags.otelHeadersFile,
	)
	if err != nil {
		r.err = err
		return
	}
	if strings.TrimSpace(rawHeaders) != "" {
		headers, err := bootstrap.ParseOTELHeaders(rawHeaders)
		if err != nil {
			r.err = err
			return
		}
		cfg.Telemetry.OTELHeaders = headers
	}
}

func (r *serveFlagResolver) resolveWebhookFlags(flags *serveFlagValues) {
	if r.err != nil {
		return
	}
	cfg := r.cfg

	rawCIDRs, _ := r.stringVal("webhook-allowed-cidrs", "SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS", flags.webhookAllowedCIDRs, "", false)
	if r.err != nil {
		return
	}
	if strings.TrimSpace(rawCIDRs) != "" {
		cfg.Telemetry.WebhookAllowedCIDRs = parseCSV(rawCIDRs)
	}
	parsedCIDRs, err := webhook.ParseAllowedCIDRs(cfg.Telemetry.WebhookAllowedCIDRs)
	if err != nil {
		r.err = fmt.Errorf("invalid webhook-allowed-cidrs: %w", err)
		return
	}

	allowHTTP := r.boolVal("webhook-allow-http", "SNOWY_SERVER_WEBHOOK_ALLOW_HTTP", flags.webhookAllowHTTP, cfg.Dev)
	cfg.Telemetry.WebhookAllowHTTP = &allowHTTP
	cfg.Telemetry.WebhookTimeout = r.durationVal("webhook-timeout", "SNOWY_SERVER_WEBHOOK_TIMEOUT", flags.webhookTimeout, DefaultWebhookTimeout, true)
	cfg.Telemetry.WebhookQueueSize = r.intVal("webhook-queue-size", "SNOWY_SERVER_WEBHOOK_QUEUE_SIZE", flags.webhookQueueSize, DefaultWebhookQueueSize)
	if r.err == nil && cfg.Telemetry.WebhookQueueSize < 1 {
		r.err = fmt.Errorf("webhook-queue-size must be >= 1, got %d", cfg.Telemetry.WebhookQueueSize)
		return
	}
	cfg.Telemetry.WebhookConcurrency = r.intVal("webhook-concurrency", "SNOWY_SERVER_WEBHOOK_CONCURRENCY", flags.webhookConcurrency, DefaultWebhookConcurrency)
	if r.err == nil && cfg.Telemetry.WebhookConcurrency < 1 {
		r.err = fmt.Errorf("webhook-concurrency must be >= 1, got %d", cfg.Telemetry.WebhookConcurrency)
		return
	}
	if r.err != nil {
		return
	}

	rawWebhookURL, _ := r.stringVal("audit-webhook-url", "SNOWY_SERVER_AUDIT_WEBHOOK_URL", flags.auditWebhookURL, "", false)
	if r.err != nil {
		return
	}
	cfg.Audit.WebhookURL = strings.TrimSpace(rawWebhookURL)
	if cfg.Audit.WebhookURL != "" {
		effectiveCIDRs := parsedCIDRs
		if cfg.Dev {
			effectiveCIDRs = webhook.MergeAllowedCIDRs(parsedCIDRs, webhook.DevLoopbackCIDRs())
		}
		if _, err := webhook.ValidateURL(cfg.Audit.WebhookURL, webhook.PolicyOptions{
			AllowHTTP:    allowHTTP,
			AllowedCIDRs: effectiveCIDRs,
		}); err != nil {
			r.err = fmt.Errorf("invalid audit-webhook-url: %w", err)
			return
		}
	}

	cfg.Audit.WebhookSecret, err = resolveOptionalSecretFlag(
		r.fs, r.lookup,
		"audit-webhook-secret", "audit-webhook-secret-file",
		"SNOWY_SERVER_AUDIT_WEBHOOK_SECRET",
		flags.auditWebhookSecret, flags.auditWebhookSecretFile,
	)
	if err != nil {
		r.err = err
		return
	}
	if cfg.Audit.WebhookSecret != "" {
		decoded, decErr := webhook.DecodeSecret([]byte(cfg.Audit.WebhookSecret))
		clear(decoded)
		if decErr != nil {
			r.err = fmt.Errorf("invalid audit-webhook-secret: %w", decErr)
			return
		}
	}

	cfg.Audit.WebhookToken, err = resolveOptionalSecretFlag(
		r.fs, r.lookup,
		"audit-webhook-token", "audit-webhook-token-file",
		"SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN",
		flags.auditWebhookToken, flags.auditWebhookTokenFile,
	)
	if err != nil {
		r.err = err
		return
	}

	cfg.Audit.WebhookBatchSize = r.intVal("audit-webhook-batch-size", "SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE", flags.auditWebhookBatchSize, DefaultAuditWebhookBatchSize)
	if r.err == nil && cfg.Audit.WebhookBatchSize < 1 {
		r.err = fmt.Errorf("audit-webhook-batch-size must be >= 1, got %d", cfg.Audit.WebhookBatchSize)
		return
	}
	cfg.Audit.WebhookFlushInterval = r.durationVal("audit-webhook-flush-interval", "SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL", flags.auditWebhookFlushInterval, DefaultAuditWebhookFlushInterval, true)
}

func resolveOptionalSecretFlag(
	fs *pflag.FlagSet,
	lookup envLookup,
	valFlag, fileFlag, envName, valRaw, fileRaw string,
) (string, error) {
	valChanged := fs.Changed(valFlag)
	fileChanged := fs.Changed(fileFlag)
	if valChanged && fileChanged {
		return "", fmt.Errorf("--%s and --%s cannot be set together", valFlag, fileFlag)
	}
	if valChanged {
		return strings.TrimSpace(valRaw), nil
	}
	if fileChanged {
		return readSecretKeyFile("--"+fileFlag, fileRaw)
	}
	if v, ok := lookup(envName); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), nil
	}
	fileEnv := envName + "_FILE"
	if path, ok := lookup(fileEnv); ok && strings.TrimSpace(path) != "" {
		return readSecretKeyFile(fileEnv, path)
	}
	return "", nil
}

var legacyMasterKeyEnvRenames = [][2]string{
	{"SNOWY_SERVER_SECRET_KEY", "SNOWY_SERVER_MASTER_KEY"},
	{"SNOWY_SERVER_SECRET_KEY_FILE", "SNOWY_SERVER_MASTER_KEY_FILE"},
	{"SNOWY_SERVER_PREVIOUS_SECRET_KEYS", "SNOWY_SERVER_PREVIOUS_MASTER_KEYS"},
	{"SNOWY_SERVER_PREVIOUS_SECRET_KEYS_FILE", "SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE"},
}

func rejectLegacyMasterKeyEnvVars(lookup envLookup, includePrevious bool) error {
	if lookup == nil {
		return nil
	}
	limit := 2
	if includePrevious {
		limit = len(legacyMasterKeyEnvRenames)
	}
	for _, pair := range legacyMasterKeyEnvRenames[:limit] {
		if v, ok := lookup(pair[0]); ok && strings.TrimSpace(v) != "" {
			return fmt.Errorf("%s was renamed to %s; update your environment configuration", pair[0], pair[1])
		}
	}
	return nil
}

// RestoreConfig holds resolved split-volume directory and logging/audit inputs for `snowy restore`.
type RestoreConfig struct {
	SnapshotFile string
	Dirs         layout.Dirs
	Yes          bool
	LogLevel     string
	LogFormat    string
	AuditLevel   string
	AuditLogPath string
	AuditStdout  bool
}

type restoreFlagValues struct {
	dataDir      string
	dbDir        string
	casDir       string
	bucketsDir   string
	backupDir    string
	vectorsDir   string
	yes          bool
	logLevel     string
	logFormat    string
	auditLevel   string
	auditLogPath string
	auditStdout  bool
}

func (f *restoreFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.dataDir, "data-dir", layout.DefaultDataDir, "Root data directory (SNOWY_SERVER_DATA_DIR)")
	fs.StringVar(&f.dbDir, "db-dir", "", "SQLite database directory override (SNOWY_SERVER_DB_DIR)")
	fs.StringVar(&f.casDir, "cas-dir", "", "CAS blob directory override (SNOWY_SERVER_CAS_DIR)")
	fs.StringVar(&f.bucketsDir, "buckets-dir", "", "Filetree buckets directory override (SNOWY_SERVER_BUCKETS_DIR)")
	fs.StringVar(&f.backupDir, "backup-dir", "", "SQLite backup directory override (SNOWY_SERVER_BACKUP_DIR)")
	fs.StringVar(&f.vectorsDir, "vectors-dir", "", "Persistent vector index directory override (SNOWY_SERVER_VECTORS_DIR)")
	fs.BoolVarP(&f.yes, "yes", "y", false, "Confirm restore without interactive prompt")
	fs.StringVar(&f.logLevel, "log-level", DefaultLogLevel, "Diagnostic stderr log level: debug, info, warn, or error (SNOWY_SERVER_LOG_LEVEL)")
	fs.StringVar(&f.logFormat, "log-format", bootstrap.LogFormatJSON, "Diagnostic stderr log format: json or text (SNOWY_SERVER_LOG_FORMAT)")
	fs.StringVar(&f.auditLevel, "audit-level", "", "Audit log scope: off, control, mutations, or all (SNOWY_SERVER_AUDIT_LEVEL)")
	fs.StringVar(&f.auditLogPath, "audit-log-path", "", "Dedicated JSONL audit log file path for recording the restore system_mutation event (SNOWY_SERVER_AUDIT_LOG_PATH)")
	fs.BoolVar(&f.auditStdout, "audit-stdout", false, "Emit restore system_mutation audit JSONL event to stdout (SNOWY_SERVER_AUDIT_STDOUT)")
}

// ResolveRestoreConfigFromFlags reads parsed flag values from fs and resolves
// `snowy restore` configuration in strict flag > env > default order.
func ResolveRestoreConfigFromFlags(fs *pflag.FlagSet, snapshotFile string, lookup func(string) (string, bool)) (RestoreConfig, error) {
	str := func(name string) string {
		v, _ := fs.GetString(name)
		return v
	}
	boolean := func(name string) bool {
		v, _ := fs.GetBool(name)
		return v
	}
	flags := restoreFlagValues{
		dataDir:      str("data-dir"),
		dbDir:        str("db-dir"),
		casDir:       str("cas-dir"),
		bucketsDir:   str("buckets-dir"),
		backupDir:    str("backup-dir"),
		vectorsDir:   str("vectors-dir"),
		yes:          boolean("yes"),
		logLevel:     str("log-level"),
		logFormat:    str("log-format"),
		auditLevel:   str("audit-level"),
		auditLogPath: str("audit-log-path"),
		auditStdout:  boolean("audit-stdout"),
	}
	return ResolveRestoreConfig(fs, &flags, snapshotFile, lookup)
}

// ResolveRestoreConfig resolves split-volume flags and SNOWY_SERVER_* env vars for `snowy restore`.
func ResolveRestoreConfig(fs *pflag.FlagSet, flags *restoreFlagValues, snapshotFile string, lookup envLookup) (RestoreConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	pick := func(flagName, envName, flagVal, def string) string {
		if fs.Changed(flagName) {
			return flagVal
		}
		if v, ok := lookup(envName); ok && v != "" {
			return v
		}
		return def
	}

	dirs, err := layout.Resolve(layout.Options{
		DataDir:    pick("data-dir", "SNOWY_SERVER_DATA_DIR", flags.dataDir, layout.DefaultDataDir),
		DBDir:      pick("db-dir", "SNOWY_SERVER_DB_DIR", flags.dbDir, ""),
		CASDir:     pick("cas-dir", "SNOWY_SERVER_CAS_DIR", flags.casDir, ""),
		BucketsDir: pick("buckets-dir", "SNOWY_SERVER_BUCKETS_DIR", flags.bucketsDir, ""),
		BackupDir:  pick("backup-dir", "SNOWY_SERVER_BACKUP_DIR", flags.backupDir, ""),
		VectorsDir: pick("vectors-dir", "SNOWY_SERVER_VECTORS_DIR", flags.vectorsDir, ""),
	})
	if err != nil {
		return RestoreConfig{}, err
	}

	_, logLevel, err := bootstrap.ParseLogLevel(pick("log-level", "SNOWY_SERVER_LOG_LEVEL", flags.logLevel, DefaultLogLevel))
	if err != nil {
		return RestoreConfig{}, err
	}
	logFormat, err := bootstrap.ParseLogFormat(pick("log-format", "SNOWY_SERVER_LOG_FORMAT", flags.logFormat, bootstrap.LogFormatJSON), false)
	if err != nil {
		return RestoreConfig{}, err
	}
	auditLogPath := strings.TrimSpace(pick("audit-log-path", "SNOWY_SERVER_AUDIT_LOG_PATH", flags.auditLogPath, ""))
	auditStdout, _, err := resolveBoolFlag(fs, lookup, "audit-stdout", "SNOWY_SERVER_AUDIT_STDOUT", flags.auditStdout, false)
	if err != nil {
		return RestoreConfig{}, err
	}
	defaultAuditLevel := string(audit.LevelOff)
	if auditLogPath != "" || auditStdout {
		defaultAuditLevel = string(audit.LevelMutations)
	}
	auditLevel, err := audit.ParseLevel(pick("audit-level", "SNOWY_SERVER_AUDIT_LEVEL", flags.auditLevel, defaultAuditLevel))
	if err != nil {
		return RestoreConfig{}, err
	}

	return RestoreConfig{
		SnapshotFile: snapshotFile,
		Dirs:         dirs,
		Yes:          flags.yes,
		LogLevel:     logLevel,
		LogFormat:    logFormat,
		AuditLevel:   string(auditLevel),
		AuditLogPath: auditLogPath,
		AuditStdout:  auditStdout,
	}, nil
}
