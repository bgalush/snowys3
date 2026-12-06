package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

const (
	DefaultListenAddr              = "127.0.0.1:9000"
	DefaultWorkerConcurrency       = 4
	DefaultMemoryMaxBytes          = "512MiB"
	DefaultDiskMaxBytes            = "0"
	DefaultDiskMinFreeBytes        = "1GiB"
	DefaultBucketMaxBytes          = "0"
	DefaultBucketMaxObjects  int64 = 0
	DefaultMultipartTTL            = "168h"
	DefaultScrubberInterval        = "24h"
	DefaultScrubberBudget          = "100MiB/min"
	DefaultBackupInterval          = "24h"
	DefaultBackupRetention         = 7
)

// ServeConfig holds the fully resolved and validated configuration for `snowy serve`.
type ServeConfig struct {
	ListenAddr              string
	Dev                     bool
	DataDir                 string
	DataDirExplicit         bool
	DBDir                   string
	CASDir                  string
	BucketsDir              string
	BackupDir               string
	DefaultBucketType       string
	WorkerConcurrency       int
	Watch                   string
	SecretKey               string
	BootstrapAdminUsername  string
	BootstrapAdminPassword  string
	AllowMemberBucketCreate bool
	MemoryMaxBytes          int64
	DiskMaxBytes            int64
	DiskMinFreeBytes        int64
	DefaultBucketMaxBytes   int64
	DefaultBucketMaxObjects int64
	MultipartTTL            time.Duration
	ScrubberInterval        time.Duration
	ScrubberBudget          ByteRate
	BackupInterval          time.Duration
	BackupRetention         int
	S3Domain                string
	PublicURL               string
	AllowedHosts            []string
	TrustedProxies          []string
	MetricsPublic           bool
	TLSCert                 string
	TLSKey                  string

	// UnimplementedOverrides lists explicitly configured flags/env vars whose runtime
	// consumers are scheduled for Phases 1-3 so `snowy serve` fails fast rather than ignoring them.
	UnimplementedOverrides []string
}

type serveFlagValues struct {
	listen                  string
	dev                     bool
	dataDir                 string
	dbDir                   string
	casDir                  string
	bucketsDir              string
	backupDir               string
	defaultBucketType       string
	workerConcurrency       int
	watch                   string
	secretKey               string
	bootstrapAdminUsername  string
	bootstrapAdminPassword  string
	allowMemberBucketCreate bool
	memoryMaxBytes          string
	diskMaxBytes            string
	diskMinFreeBytes        string
	defaultBucketMaxBytes   string
	defaultBucketMaxObjects int64
	multipartTTL            string
	scrubberInterval        string
	scrubberBudget          string
	backupInterval          string
	backupRetention         int
	s3Domain                string
	publicURL               string
	allowedHosts            string
	trustedProxies          string
	metricsPublic           bool
	tlsCert                 string
	tlsKey                  string
}

func (f *serveFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.listen, "listen", DefaultListenAddr, "Listen address (SNOWY_SERVER_LISTEN)")
	fs.BoolVar(&f.dev, "dev", false, "Run in ephemeral development mode (SNOWY_SERVER_DEV)")
	fs.StringVar(&f.dataDir, "data-dir", layout.DefaultDataDir, "Root data directory (SNOWY_SERVER_DATA_DIR)")
	fs.StringVar(&f.dbDir, "db-dir", "", "SQLite database directory override (SNOWY_SERVER_DB_DIR)")
	fs.StringVar(&f.casDir, "cas-dir", "", "CAS blob directory override (SNOWY_SERVER_CAS_DIR)")
	fs.StringVar(&f.bucketsDir, "buckets-dir", "", "Filetree buckets directory override (SNOWY_SERVER_BUCKETS_DIR)")
	fs.StringVar(&f.backupDir, "backup-dir", "", "SQLite backup directory override (SNOWY_SERVER_BACKUP_DIR)")
	fs.StringVar(&f.defaultBucketType, "default-bucket-type", "", "Default bucket type: cas, filetree, or memory (SNOWY_SERVER_DEFAULT_BUCKET_TYPE)")
	fs.IntVar(&f.workerConcurrency, "worker-concurrency", DefaultWorkerConcurrency, "Background queue worker concurrency (SNOWY_SERVER_WORKER_CONCURRENCY)")
	fs.StringVar(&f.watch, "watch", "", "Live-watch filetree buckets: bucket name or '*' (SNOWY_SERVER_WATCH)")
	fs.StringVar(&f.secretKey, "secret-key", "", "Server encryption secret key (SNOWY_SERVER_SECRET_KEY / *_FILE)")
	fs.StringVar(&f.bootstrapAdminUsername, "bootstrap-admin-username", "", "Declarative first-boot admin username (SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME)")
	fs.StringVar(&f.bootstrapAdminPassword, "bootstrap-admin-password", "", "Declarative first-boot admin password (SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD / *_FILE)")
	fs.BoolVar(&f.allowMemberBucketCreate, "allow-member-bucket-create", true, "Allow member principals to create buckets (SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE)")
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
	fs.StringVar(&f.s3Domain, "s3-domain", "", "Base domain for virtual-hosted-style S3 requests (SNOWY_SERVER_S3_DOMAIN)")
	fs.StringVar(&f.publicURL, "public-url", "", "Explicit external base URL (SNOWY_SERVER_PUBLIC_URL)")
	fs.StringVar(&f.allowedHosts, "allowed-hosts", "", "Comma-separated additional trusted Control-Plane hostnames (SNOWY_SERVER_ALLOWED_HOSTS)")
	fs.StringVar(&f.trustedProxies, "trusted-proxies", strings.Join(bootstrap.DefaultTrustedProxies(), ","), "Comma-separated trusted proxy CIDRs/IPs (SNOWY_SERVER_TRUSTED_PROXIES)")
	fs.BoolVar(&f.metricsPublic, "metrics-public", false, "Expose /snowy/metrics without Bearer authentication (SNOWY_SERVER_METRICS_PUBLIC)")
	fs.StringVar(&f.tlsCert, "tls-cert", "", "Path to TLS certificate PEM file (SNOWY_SERVER_TLS_CERT)")
	fs.StringVar(&f.tlsKey, "tls-key", "", "Path to TLS private key PEM file (SNOWY_SERVER_TLS_KEY)")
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
		listen:                  str("listen"),
		dev:                     boolean("dev"),
		dataDir:                 str("data-dir"),
		dbDir:                   str("db-dir"),
		casDir:                  str("cas-dir"),
		bucketsDir:              str("buckets-dir"),
		backupDir:               str("backup-dir"),
		defaultBucketType:       str("default-bucket-type"),
		workerConcurrency:       intVal("worker-concurrency"),
		watch:                   str("watch"),
		secretKey:               str("secret-key"),
		bootstrapAdminUsername:  str("bootstrap-admin-username"),
		bootstrapAdminPassword:  str("bootstrap-admin-password"),
		allowMemberBucketCreate: boolean("allow-member-bucket-create"),
		memoryMaxBytes:          str("memory-max-bytes"),
		diskMaxBytes:            str("disk-max-bytes"),
		diskMinFreeBytes:        str("disk-min-free-bytes"),
		defaultBucketMaxBytes:   str("default-bucket-max-bytes"),
		defaultBucketMaxObjects: int64Val("default-bucket-max-objects"),
		multipartTTL:            str("multipart-ttl"),
		scrubberInterval:        str("scrubber-interval"),
		scrubberBudget:          str("scrubber-budget"),
		backupInterval:          str("backup-interval"),
		backupRetention:         intVal("backup-retention"),
		s3Domain:                str("s3-domain"),
		publicURL:               str("public-url"),
		allowedHosts:            str("allowed-hosts"),
		trustedProxies:          str("trusted-proxies"),
		metricsPublic:           boolean("metrics-public"),
		tlsCert:                 str("tls-cert"),
		tlsKey:                  str("tls-key"),
	}
	return ResolveServeConfig(fs, &flags, lookup)
}

// ResolveServeConfig resolves `snowy serve` configuration in strict precedence:
// CLI flag > SNOWY_SERVER_<NAME> > SNOWY_SERVER_<NAME>_FILE > default.
func ResolveServeConfig(fs *pflag.FlagSet, flags *serveFlagValues, lookup envLookup) (ServeConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	resolveString := func(flagName, envName, flagVal, def string, allowFile bool) (string, bool, error) {
		if fs.Changed(flagName) {
			return flagVal, true, nil
		}
		if v, ok := lookup(envName); ok && v != "" {
			return v, true, nil
		}
		if allowFile {
			fileVar := envName + "_FILE"
			if path, ok := lookup(fileVar); ok && strings.TrimSpace(path) != "" {
				cleanPath := filepath.Clean(strings.TrimSpace(path))
				data, err := os.ReadFile(cleanPath) //nolint:gosec // G304: operator-configured *_FILE secret path
				if err != nil {
					return "", false, fmt.Errorf("read %s (%s): %w", fileVar, path, err)
				}
				return strings.TrimSpace(string(data)), true, nil
			}
		}
		return def, false, nil
	}

	resolveBool := func(flagName, envName string, flagVal, def bool) (bool, bool, error) {
		if fs.Changed(flagName) {
			return flagVal, true, nil
		}
		if v, ok := lookup(envName); ok && strings.TrimSpace(v) != "" {
			parsed, err := parseBoolValue(envName, v)
			return parsed, true, err
		}
		return def, false, nil
	}

	resolveInt := func(flagName, envName string, flagVal, def int) (int, bool, error) {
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

	resolveInt64 := func(flagName, envName string, flagVal, def int64) (int64, bool, error) {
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

	var cfg ServeConfig
	var err error
	var explicit bool
	recordUnimplemented := func(flagName string, isExplicit bool) {
		if isExplicit {
			cfg.UnimplementedOverrides = append(cfg.UnimplementedOverrides, "--"+flagName)
		}
	}

	if cfg.ListenAddr, _, err = resolveString("listen", "SNOWY_SERVER_LISTEN", flags.listen, DefaultListenAddr, false); err != nil {
		return ServeConfig{}, err
	}
	if cfg.Dev, _, err = resolveBool("dev", "SNOWY_SERVER_DEV", flags.dev, false); err != nil {
		return ServeConfig{}, err
	}
	if cfg.DataDir, cfg.DataDirExplicit, err = resolveString("data-dir", "SNOWY_SERVER_DATA_DIR", flags.dataDir, layout.DefaultDataDir, false); err != nil {
		return ServeConfig{}, err
	}
	if cfg.DBDir, _, err = resolveString("db-dir", "SNOWY_SERVER_DB_DIR", flags.dbDir, "", false); err != nil {
		return ServeConfig{}, err
	}
	if cfg.CASDir, _, err = resolveString("cas-dir", "SNOWY_SERVER_CAS_DIR", flags.casDir, "", false); err != nil {
		return ServeConfig{}, err
	}
	if cfg.BucketsDir, _, err = resolveString("buckets-dir", "SNOWY_SERVER_BUCKETS_DIR", flags.bucketsDir, "", false); err != nil {
		return ServeConfig{}, err
	}
	if cfg.BackupDir, _, err = resolveString("backup-dir", "SNOWY_SERVER_BACKUP_DIR", flags.backupDir, "", false); err != nil {
		return ServeConfig{}, err
	}

	defaultBucketFallback := "cas"
	if cfg.Dev {
		defaultBucketFallback = "memory"
	}
	if cfg.DefaultBucketType, explicit, err = resolveString("default-bucket-type", "SNOWY_SERVER_DEFAULT_BUCKET_TYPE", flags.defaultBucketType, defaultBucketFallback, false); err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("default-bucket-type", explicit)
	cfg.DefaultBucketType = strings.ToLower(strings.TrimSpace(cfg.DefaultBucketType))
	switch cfg.DefaultBucketType {
	case "cas", "filetree", "memory":
	default:
		return ServeConfig{}, fmt.Errorf("invalid default-bucket-type %q: must be cas, filetree, or memory", cfg.DefaultBucketType)
	}

	if cfg.WorkerConcurrency, _, err = resolveInt("worker-concurrency", "SNOWY_SERVER_WORKER_CONCURRENCY", flags.workerConcurrency, DefaultWorkerConcurrency); err != nil {
		return ServeConfig{}, err
	}
	if cfg.WorkerConcurrency < 1 {
		return ServeConfig{}, fmt.Errorf("worker-concurrency must be >= 1, got %d", cfg.WorkerConcurrency)
	}

	if cfg.Watch, explicit, err = resolveString("watch", "SNOWY_SERVER_WATCH", flags.watch, "", false); err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("watch", explicit)

	if cfg.SecretKey, _, err = resolveString("secret-key", "SNOWY_SERVER_SECRET_KEY", flags.secretKey, "", true); err != nil {
		return ServeConfig{}, err
	}
	if cfg.BootstrapAdminUsername, explicit, err = resolveString("bootstrap-admin-username", "SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME", flags.bootstrapAdminUsername, "", false); err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("bootstrap-admin-username", explicit)

	if cfg.BootstrapAdminPassword, explicit, err = resolveString("bootstrap-admin-password", "SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD", flags.bootstrapAdminPassword, "", true); err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("bootstrap-admin-password", explicit)

	if (cfg.BootstrapAdminUsername != "") != (cfg.BootstrapAdminPassword != "") {
		return ServeConfig{}, errors.New("both bootstrap-admin-username and bootstrap-admin-password must be set together")
	}
	if cfg.BootstrapAdminUsername != "" && !naming.ValidResourceSlug(cfg.BootstrapAdminUsername) {
		return ServeConfig{}, fmt.Errorf("invalid bootstrap-admin-username %q: must match ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$", cfg.BootstrapAdminUsername)
	}

	if cfg.AllowMemberBucketCreate, explicit, err = resolveBool("allow-member-bucket-create", "SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE", flags.allowMemberBucketCreate, true); err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("allow-member-bucket-create", explicit)

	rawMem, explicit, err := resolveString("memory-max-bytes", "SNOWY_SERVER_MEMORY_MAX_BYTES", flags.memoryMaxBytes, DefaultMemoryMaxBytes, false)
	if err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("memory-max-bytes", explicit)
	if cfg.MemoryMaxBytes, err = ParseByteSize(rawMem); err != nil || cfg.MemoryMaxBytes <= 0 {
		return ServeConfig{}, fmt.Errorf("invalid memory-max-bytes %q: must be a positive byte size", rawMem)
	}

	rawDiskMax, explicit, err := resolveString("disk-max-bytes", "SNOWY_SERVER_DISK_MAX_BYTES", flags.diskMaxBytes, DefaultDiskMaxBytes, false)
	if err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("disk-max-bytes", explicit)
	if cfg.DiskMaxBytes, err = ParseByteSize(rawDiskMax); err != nil {
		return ServeConfig{}, fmt.Errorf("invalid disk-max-bytes %q: %w", rawDiskMax, err)
	}

	rawDiskFloor, explicit, err := resolveString("disk-min-free-bytes", "SNOWY_SERVER_DISK_MIN_FREE_BYTES", flags.diskMinFreeBytes, DefaultDiskMinFreeBytes, false)
	if err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("disk-min-free-bytes", explicit)
	if cfg.DiskMinFreeBytes, err = ParseByteSize(rawDiskFloor); err != nil {
		return ServeConfig{}, fmt.Errorf("invalid disk-min-free-bytes %q: %w", rawDiskFloor, err)
	}

	rawBucketBytes, explicit, err := resolveString("default-bucket-max-bytes", "SNOWY_SERVER_DEFAULT_BUCKET_MAX_BYTES", flags.defaultBucketMaxBytes, DefaultBucketMaxBytes, false)
	if err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("default-bucket-max-bytes", explicit)
	if cfg.DefaultBucketMaxBytes, err = ParseByteSize(rawBucketBytes); err != nil {
		return ServeConfig{}, fmt.Errorf("invalid default-bucket-max-bytes %q: %w", rawBucketBytes, err)
	}

	if cfg.DefaultBucketMaxObjects, explicit, err = resolveInt64("default-bucket-max-objects", "SNOWY_SERVER_DEFAULT_BUCKET_MAX_OBJECTS", flags.defaultBucketMaxObjects, DefaultBucketMaxObjects); err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("default-bucket-max-objects", explicit)
	if cfg.DefaultBucketMaxObjects < 0 {
		return ServeConfig{}, fmt.Errorf("default-bucket-max-objects must be >= 0, got %d", cfg.DefaultBucketMaxObjects)
	}

	rawTTL, explicit, err := resolveString("multipart-ttl", "SNOWY_SERVER_MULTIPART_TTL", flags.multipartTTL, DefaultMultipartTTL, false)
	if err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("multipart-ttl", explicit)
	if cfg.MultipartTTL, err = ParseDuration(rawTTL); err != nil || cfg.MultipartTTL <= 0 {
		return ServeConfig{}, fmt.Errorf("invalid multipart-ttl %q: must be a positive duration", rawTTL)
	}

	rawScrubInt, explicit, err := resolveString("scrubber-interval", "SNOWY_SERVER_SCRUBBER_INTERVAL", flags.scrubberInterval, DefaultScrubberInterval, false)
	if err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("scrubber-interval", explicit)
	if cfg.ScrubberInterval, err = ParseDuration(rawScrubInt); err != nil {
		return ServeConfig{}, fmt.Errorf("invalid scrubber-interval %q: %w", rawScrubInt, err)
	}

	rawScrubBudget, explicit, err := resolveString("scrubber-budget", "SNOWY_SERVER_SCRUBBER_BUDGET", flags.scrubberBudget, DefaultScrubberBudget, false)
	if err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("scrubber-budget", explicit)
	if cfg.ScrubberBudget, err = ParseByteRate(rawScrubBudget); err != nil {
		return ServeConfig{}, fmt.Errorf("invalid scrubber-budget %q: %w", rawScrubBudget, err)
	}

	rawBackupInt, explicit, err := resolveString("backup-interval", "SNOWY_SERVER_BACKUP_INTERVAL", flags.backupInterval, DefaultBackupInterval, false)
	if err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("backup-interval", explicit)
	if cfg.BackupInterval, err = ParseDuration(rawBackupInt); err != nil {
		return ServeConfig{}, fmt.Errorf("invalid backup-interval %q: %w", rawBackupInt, err)
	}

	if cfg.BackupRetention, explicit, err = resolveInt("backup-retention", "SNOWY_SERVER_BACKUP_RETENTION", flags.backupRetention, DefaultBackupRetention); err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("backup-retention", explicit)
	if cfg.BackupRetention < 0 {
		return ServeConfig{}, fmt.Errorf("backup-retention must be >= 0, got %d", cfg.BackupRetention)
	}

	if cfg.S3Domain, _, err = resolveString("s3-domain", "SNOWY_SERVER_S3_DOMAIN", flags.s3Domain, "", false); err != nil {
		return ServeConfig{}, err
	}
	if cfg.PublicURL, _, err = resolveString("public-url", "SNOWY_SERVER_PUBLIC_URL", flags.publicURL, "", false); err != nil {
		return ServeConfig{}, err
	}
	if err := server.ValidatePublicURLAndS3Domain(cfg.PublicURL, cfg.S3Domain); err != nil {
		return ServeConfig{}, err
	}

	if rawAllowed, _, err := resolveString("allowed-hosts", "SNOWY_SERVER_ALLOWED_HOSTS", flags.allowedHosts, "", false); err != nil {
		return ServeConfig{}, err
	} else if rawAllowed != "" {
		cfg.AllowedHosts = parseCSV(rawAllowed)
	}

	if fs.Changed("trusted-proxies") {
		cfg.TrustedProxies = parseCSV(flags.trustedProxies)
	} else if v, ok := lookup("SNOWY_SERVER_TRUSTED_PROXIES"); ok {
		cfg.TrustedProxies = parseCSV(v)
	} else {
		cfg.TrustedProxies = bootstrap.DefaultTrustedProxies()
	}

	if _, err := server.NewProxyResolver(cfg.TrustedProxies, cfg.PublicURL); err != nil {
		return ServeConfig{}, err
	}

	if cfg.MetricsPublic, explicit, err = resolveBool("metrics-public", "SNOWY_SERVER_METRICS_PUBLIC", flags.metricsPublic, false); err != nil {
		return ServeConfig{}, err
	}
	recordUnimplemented("metrics-public", explicit)

	if cfg.TLSCert, _, err = resolveString("tls-cert", "SNOWY_SERVER_TLS_CERT", flags.tlsCert, "", false); err != nil {
		return ServeConfig{}, err
	}
	if cfg.TLSKey, _, err = resolveString("tls-key", "SNOWY_SERVER_TLS_KEY", flags.tlsKey, "", false); err != nil {
		return ServeConfig{}, err
	}
	if (cfg.TLSCert != "") != (cfg.TLSKey != "") {
		return ServeConfig{}, errors.New("both --tls-cert and --tls-key must be set together")
	}

	return cfg, nil
}

// RestoreConfig holds resolved split-volume directory inputs for `snowy restore`.
type RestoreConfig struct {
	SnapshotFile string
	Dirs         layout.Dirs
	Yes          bool
}

type restoreFlagValues struct {
	dataDir    string
	dbDir      string
	casDir     string
	bucketsDir string
	backupDir  string
	yes        bool
}

func (f *restoreFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.dataDir, "data-dir", layout.DefaultDataDir, "Root data directory (SNOWY_SERVER_DATA_DIR)")
	fs.StringVar(&f.dbDir, "db-dir", "", "SQLite database directory override (SNOWY_SERVER_DB_DIR)")
	fs.StringVar(&f.casDir, "cas-dir", "", "CAS blob directory override (SNOWY_SERVER_CAS_DIR)")
	fs.StringVar(&f.bucketsDir, "buckets-dir", "", "Filetree buckets directory override (SNOWY_SERVER_BUCKETS_DIR)")
	fs.StringVar(&f.backupDir, "backup-dir", "", "SQLite backup directory override (SNOWY_SERVER_BACKUP_DIR)")
	fs.BoolVarP(&f.yes, "yes", "y", false, "Confirm restore without interactive prompt")
}

// ResolveRestoreConfig resolves split-volume flags and SNOWY_SERVER_*_DIR env vars for `snowy restore`.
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
	})
	if err != nil {
		return RestoreConfig{}, err
	}

	return RestoreConfig{
		SnapshotFile: snapshotFile,
		Dirs:         dirs,
		Yes:          flags.yes,
	}, nil
}
