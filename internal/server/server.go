package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/bootstrap"
	metricshandler "github.com/bgalush/snowys3/handlers/metrics"
	"github.com/bgalush/snowys3/internal/audit"
	imetrics "github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/services"
)

const (
	defaultShutdownTimeout       = 10 * time.Second
	defaultShutdownBackupTimeout = 10 * time.Second
)

type Config struct {
	DataDir                string
	DBDir                  string
	CASDir                 string
	BucketsDir             string
	BackupDir              string
	ListenAddr             string
	PublicURL              string
	S3Domain               string
	WebsiteDomain          string
	WebsiteCustomDomains   []string
	SecretKey              string
	PreviousSecretKeys     []string
	BootstrapAdminUsername string
	BootstrapAdminPassword string
	BootstrapStderr        io.Writer
	AllowedHosts           []string
	TrustedProxies         []string
	TLSCert                string
	TLSKey                 string
	MetricsPublic          bool
	Dev                    bool
	WorkerConcurrency      int
	// HashingRounds overrides the bcrypt cost factor when > 0 (test-only; never expose via CLI flags or env vars).
	HashingRounds            int
	DisableBackgroundWorkers bool
	// DisableShutdownBackup skips graceful-shutdown SQLite VACUUM INTO snapshots (test-only; never expose via CLI flags or env vars).
	DisableShutdownBackup bool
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
	Watch                     string
	WatchDebounce             time.Duration
	ShutdownTimeout           time.Duration
	ShutdownBackupTimeout     time.Duration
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
	S3Handler                 http.Handler
}

type Server struct {
	App           *laravel.App
	Handler       http.Handler
	Dirs          layout.Dirs
	ProxyResolver *ProxyResolver
	Metrics       *imetrics.Registry
	Audit         *audit.Dispatcher
	Notifications *notifications.Dispatcher
	Logger        *slog.Logger

	cfg                  Config
	s3Domain             string
	websiteDomain        string
	websiteCustomDomains map[string]struct{}
	allowedHosts         map[string]struct{}
	primaryControlHosts  map[string]struct{}
	s3Handler            http.Handler
	websiteHandler       *s3.WebsiteHandler
	metricsHandler       http.Handler
	tlsConfig            *tls.Config
	webhookClient        *webhook.Client
	lock                 *layout.FileLock

	closeOnce sync.Once
	closeErr  error
}

func New(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.DataDir == "" && cfg.DBDir == "" {
		return nil, errors.New("DataDir is required")
	}

	tlsCfg, err := loadTLSConfig(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return nil, err
	}

	trustedProxies := cfg.TrustedProxies
	if trustedProxies == nil {
		trustedProxies = bootstrap.DefaultTrustedProxies()
	}

	proxyResolver, err := NewProxyResolver(trustedProxies, cfg.PublicURL)
	if err != nil {
		return nil, err
	}

	s3Domain := strings.ToLower(strings.Trim(strings.TrimSpace(cfg.S3Domain), "."))
	if err := ValidatePublicURLAndS3Domain(cfg.PublicURL, s3Domain); err != nil {
		return nil, err
	}
	websiteDomain, websiteCustomList, err := ValidateWebsiteRoutingConfig(cfg.PublicURL, s3Domain, cfg.WebsiteDomain, cfg.WebsiteCustomDomains)
	if err != nil {
		return nil, err
	}

	watchSpec, err := watch.ParseSpec(cfg.Watch)
	if err != nil {
		return nil, err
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

	if err := dirs.EnsureDBDir(); err != nil {
		return nil, err
	}

	lock, err := layout.AcquireLock(dirs.LockPath())
	if err != nil {
		return nil, err
	}

	seededFreshFromTemplate, err := sqlitex.SeedDBIfEmpty(dirs.DBPath(), cfg.TemplateDB)
	if err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("seed template sqlite db: %w", err)
	}

	app, err := bootstrap.New(bootstrap.Config{
		DataDir:                   dirs.DataDir,
		DBDir:                     dirs.DBDir,
		CASDir:                    dirs.CASDir,
		BucketsDir:                dirs.BucketsDir,
		BackupDir:                 dirs.BackupDir,
		ListenAddr:                cfg.ListenAddr,
		PublicURL:                 cfg.PublicURL,
		S3Domain:                  s3Domain,
		SecretKey:                 cfg.SecretKey,
		PreviousSecretKeys:        cfg.PreviousSecretKeys,
		AllowedHosts:              cfg.AllowedHosts,
		TrustedProxies:            trustedProxies,
		Dev:                       cfg.Dev,
		WorkerConcurrency:         cfg.WorkerConcurrency,
		HashingRounds:             cfg.HashingRounds,
		SQLiteSyncOff:             cfg.SQLiteSyncOff,
		TemplateDB:                cfg.TemplateDB,
		DefaultBucketType:         cfg.DefaultBucketType,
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
		WatchSpec:                 watchSpec,
		WatchDebounce:             cfg.WatchDebounce,
		MetricsPublic:             cfg.MetricsPublic,
		LogLevel:                  cfg.LogLevel,
		LogFormat:                 cfg.LogFormat,
		LogWriter:                 cfg.LogWriter,
		Logger:                    cfg.Logger,
		AuditLevel:                cfg.AuditLevel,
		AuditMode:                 cfg.AuditMode,
		AuditLogPath:              cfg.AuditLogPath,
		AuditStdout:               cfg.AuditStdout,
		AuditLogMaxSize:           cfg.AuditLogMaxSize,
		AuditLogMaxBackups:        cfg.AuditLogMaxBackups,
		AuditLogMaxAge:            cfg.AuditLogMaxAge,
		AuditLogCompress:          cfg.AuditLogCompress,
		AuditRedactPII:            cfg.AuditRedactPII,
		AuditStdoutWriter:         cfg.AuditStdoutWriter,
		AuditSinks:                cfg.AuditSinks,
		AuditDispatcher:           cfg.AuditDispatcher,
		WebhookAllowedCIDRs:       cfg.WebhookAllowedCIDRs,
		WebhookAllowHTTP:          cfg.WebhookAllowHTTP,
		WebhookTimeout:            cfg.WebhookTimeout,
		WebhookQueueSize:          cfg.WebhookQueueSize,
		WebhookConcurrency:        cfg.WebhookConcurrency,
		WebhookBackoffs:           cfg.WebhookBackoffs,
		WebhookClient:             cfg.WebhookClient,
		NotificationDispatcher:    cfg.NotificationDispatcher,
		AuditWebhookURL:           cfg.AuditWebhookURL,
		AuditWebhookSecret:        cfg.AuditWebhookSecret,
		AuditWebhookToken:         cfg.AuditWebhookToken,
		AuditWebhookBatchSize:     cfg.AuditWebhookBatchSize,
		AuditWebhookFlushInterval: cfg.AuditWebhookFlushInterval,
	})
	if err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("init control plane: %w", err)
	}

	resolvedLogger := cfg.Logger
	var metricsReg *imetrics.Registry
	var auditDisp *audit.Dispatcher
	var notifDisp *notifications.Dispatcher
	var webhookClient *webhook.Client
	if svc := services.From(app.Context(ctx)); svc != nil {
		if svc.Logger != nil {
			resolvedLogger = svc.Logger
		}
		metricsReg = svc.Metrics
		auditDisp = svc.Audit
		notifDisp = svc.Notifications
		webhookClient = svc.WebhookClient
	}
	if resolvedLogger == nil {
		resolvedLogger = slog.Default()
	}
	if metricsReg == nil {
		metricsReg = imetrics.NewRegistry()
	}
	if auditDisp == nil {
		auditDisp = audit.NewNoopDispatcher()
	}

	cleanupOnErr := func() {
		if notifDisp != nil && cfg.NotificationDispatcher == nil {
			drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = notifDisp.Close(drainCtx)
			cancel()
		}
		_ = app.Close()
		if cfg.AuditDispatcher == nil {
			_ = auditDisp.Close()
		}
		if webhookClient != nil && cfg.WebhookClient == nil {
			webhookClient.CloseIdleConnections()
		}
		_ = lock.Release()
	}

	if !seededFreshFromTemplate {
		if err := bootstrap.Migrate(ctx, app); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("run migrations: %w", err)
		}
	}

	if err := actions.EnsureStartupBootstrap(app.Context(ctx), actions.StartupBootstrapConfig{
		Dev:                    cfg.Dev,
		BootstrapAdminUsername: cfg.BootstrapAdminUsername,
		BootstrapAdminPassword: cfg.BootstrapAdminPassword,
		Stderr:                 cfg.BootstrapStderr,
		Logger:                 resolvedLogger,
	}); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("startup bootstrap: %w", err)
	}

	if err := runStartupOrphanSweep(ctx, app, resolvedLogger); err != nil {
		cleanupOnErr()
		return nil, err
	}

	if err := validateStartupWatchTargets(ctx, app, watchSpec); err != nil {
		cleanupOnErr()
		return nil, err
	}

	srv := &Server{
		App:                  app,
		Dirs:                 dirs,
		ProxyResolver:        proxyResolver,
		Metrics:              metricsReg,
		Audit:                auditDisp,
		Notifications:        notifDisp,
		Logger:               resolvedLogger,
		cfg:                  cfg,
		s3Domain:             s3Domain,
		websiteDomain:        websiteDomain,
		websiteCustomDomains: makeHostSet(websiteCustomList),
		allowedHosts:         makeHostSet(cfg.AllowedHosts),
		primaryControlHosts:  buildPrimaryControlHostSet(cfg.ListenAddr, cfg.PublicURL, s3Domain),
		metricsHandler:       metricshandler.HandlerWithClientIP(cfg.MetricsPublic, metricsReg, proxyResolver.ClientIP),
		tlsConfig:            tlsCfg,
		webhookClient:        webhookClient,
		lock:                 lock,
	}
	s3Cfg := s3.Config{
		S3Domain:      s3Domain,
		BaseURL:       proxyResolver.EffectiveBaseURL,
		RequestScheme: proxyResolver.EffectiveScheme,
		ClientIP:      proxyResolver.ClientIP,
		DevMode:       cfg.Dev,
		Audit:         auditDisp,
		Logger:        resolvedLogger,
	}
	if cfg.S3Handler != nil {
		srv.s3Handler = cfg.S3Handler
	} else {
		srv.s3Handler = s3.NewHandler(s3Cfg)
	}
	srv.websiteHandler = s3.NewWebsiteHandler(s3Cfg)
	srv.Handler = http.HandlerFunc(srv.dispatch)

	return srv, nil
}

// ValidatePublicURLAndS3Domain rejects configurations where publicURL is a subdomain
// of s3Domain, which would route the advertised /snowy Control Plane into virtual-hosted S3.
func ValidatePublicURLAndS3Domain(publicURL, s3Domain string) error {
	s3Domain = strings.ToLower(strings.Trim(strings.TrimSpace(s3Domain), "."))
	publicURL = strings.TrimSpace(publicURL)
	if s3Domain == "" || publicURL == "" {
		return nil
	}
	parsed, err := url.Parse(publicURL)
	if err != nil || parsed.Hostname() == "" {
		return nil
	}
	pubHost := strings.ToLower(parsed.Hostname())
	if strings.HasSuffix(pubHost, "."+s3Domain) {
		return fmt.Errorf("public-url host %q cannot be a subdomain of s3-domain %q (conflicts with virtual-hosted S3 bucket routing)", parsed.Hostname(), s3Domain)
	}
	return nil
}

// ValidateWebsiteRoutingConfig normalizes and validates --website-domain and --website-custom-domains
// against --public-url and --s3-domain so website host routing stays unambiguous and safe.
func ValidateWebsiteRoutingConfig(publicURL, s3Domain, websiteDomain string, customDomains []string) (string, []string, error) {
	s3Domain = strings.ToLower(strings.Trim(strings.TrimSpace(s3Domain), "."))
	normWeb := strings.ToLower(strings.Trim(strings.TrimSpace(websiteDomain), "."))
	var pubHost string
	if rawPub := strings.TrimSpace(publicURL); rawPub != "" {
		if parsed, err := url.Parse(rawPub); err == nil {
			pubHost = strings.ToLower(strings.TrimRight(strings.TrimSpace(parsed.Hostname()), "."))
		}
	}
	if normWeb != "" {
		if err := validateDomainName("website-domain", normWeb); err != nil {
			return "", nil, err
		}
		if s3Domain != "" && (normWeb == s3Domain || strings.HasSuffix(normWeb, "."+s3Domain)) {
			return "", nil, fmt.Errorf("website-domain %q conflicts with s3-domain %q (virtual-hosted S3 routing takes precedence)", normWeb, s3Domain)
		}
		if pubHost != "" && (pubHost == normWeb || strings.HasSuffix(pubHost, "."+normWeb)) {
			return "", nil, fmt.Errorf("website-domain %q conflicts with public-url host %q (primary control-plane routing takes precedence)", normWeb, pubHost)
		}
	}

	var normCustom []string
	seen := make(map[string]struct{}, len(customDomains))
	for _, raw := range customDomains {
		h := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if h == "" {
			continue
		}
		if err := validateDomainName("website-custom-domains", h); err != nil {
			return "", nil, err
		}
		if h == "localhost" || net.ParseIP(h) != nil {
			return "", nil, fmt.Errorf("website-custom-domains entry %q cannot be localhost or an IP address (primary control-plane routing takes precedence)", h)
		}
		if s3Domain != "" && (h == s3Domain || strings.HasSuffix(h, "."+s3Domain)) {
			return "", nil, fmt.Errorf("website-custom-domains entry %q conflicts with s3-domain %q (S3 routing takes precedence)", h, s3Domain)
		}
		if pubHost != "" && h == pubHost {
			return "", nil, fmt.Errorf("website-custom-domains entry %q conflicts with public-url host %q (primary control-plane routing takes precedence)", h, pubHost)
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		normCustom = append(normCustom, h)
	}
	return normWeb, normCustom, nil
}

func validateDomainName(flagName, host string) error {
	if host == "" || len(host) > 255 {
		return fmt.Errorf("invalid %s %q: must be a non-empty hostname", flagName, host)
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, " \t\r\n/:*?#[]") {
		return fmt.Errorf("invalid %s %q: must be a bare hostname without scheme, port, path, or wildcard", flagName, host)
	}
	for i := range len(host) {
		c := host[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("invalid %s %q: contains control characters", flagName, host)
		}
	}
	return nil
}

func makeHostSet(hosts []string) map[string]struct{} {
	if len(hosts) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(hosts))
	for _, raw := range hosts {
		h := normalizeRequestHost(raw)
		if h != "" {
			set[h] = struct{}{}
		}
	}
	return set
}

func buildPrimaryControlHostSet(listenAddr, publicURL, s3Domain string) map[string]struct{} {
	set := map[string]struct{}{
		"localhost": {},
		"127.0.0.1": {},
		"::1":       {},
	}
	if s3Domain != "" {
		set[strings.ToLower(strings.Trim(strings.TrimSpace(s3Domain), "."))] = struct{}{}
	}
	if strings.TrimSpace(publicURL) != "" {
		if parsed, err := url.Parse(strings.TrimSpace(publicURL)); err == nil && parsed.Hostname() != "" {
			set[normalizeRequestHost(parsed.Hostname())] = struct{}{}
		}
	}
	if strings.TrimSpace(listenAddr) != "" {
		if host, _, err := net.SplitHostPort(listenAddr); err == nil {
			h := normalizeRequestHost(host)
			if h != "" && h != "0.0.0.0" && h != "::" && h != "*" {
				set[h] = struct{}{}
			}
		} else if !strings.Contains(listenAddr, ":") {
			if h := normalizeRequestHost(listenAddr); h != "" && h != "*" {
				set[h] = struct{}{}
			}
		}
	}
	return set
}

func normalizeRequestHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(h), "]"), "[")
	return strings.ToLower(strings.TrimRight(h, "."))
}

func (s *Server) TLSEnabled() bool {
	return s.tlsConfig != nil
}

// ReopenAudit reopens all configured audit sinks (for SIGHUP / external logrotate).
func (s *Server) ReopenAudit() error {
	if s == nil || s.Audit == nil {
		return nil
	}
	err := s.Audit.Reopen()
	if err != nil {
		s.logger().Error("reopen audit sinks failed", "error", err)
		return err
	}
	s.logger().Info("reopened audit sinks")
	return nil
}

// Close drains in-memory bucket event notifications, closes the embedded Laravel
// application, flushes/closes audit sinks, closes idle outbound webhook connections,
// and releases <DBDir>/snowy.lock.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		var notifErr, appErr, auditErr, lockErr error
		if s.Notifications != nil && s.cfg.NotificationDispatcher == nil {
			timeout := s.cfg.ShutdownTimeout
			if timeout <= 0 {
				timeout = defaultShutdownTimeout
			}
			drainCtx, cancel := context.WithTimeout(context.Background(), timeout)
			notifErr = s.Notifications.Close(drainCtx)
			cancel()
		}
		if s.App != nil {
			appErr = s.App.Close()
		}
		if s.Audit != nil && s.cfg.AuditDispatcher == nil {
			auditErr = s.Audit.Close()
		}
		if s.webhookClient != nil && s.cfg.WebhookClient == nil {
			s.webhookClient.CloseIdleConnections()
		}
		if s.lock != nil {
			lockErr = s.lock.Release()
		}
		s.closeErr = errors.Join(notifErr, appErr, auditErr, lockErr)
	})
	return s.closeErr
}

// dispatch is a raw top-level http.Handler (never http.ServeMux) so S3 keys containing
// //, ., or .. are preserved without 301 redirects and SigV4 canonical URIs stay exact.
//
// Strict single-port host-routing precedence:
//  1. <bucket>.<s3-domain> -> S3 REST virtual-hosted API (never Website).
//  2. Primary --public-url host / bare --s3-domain / bare loopback IP -> Control Plane (/snowy*) + path-style S3 REST API (never Website).
//  3. <bucket>.<website-domain> -> Website Handler for <bucket> (NEVER serves /snowy* Control Plane).
//  4. Exact-FQDN host (not matching 1-3) authorized by --website-custom-domains OR --allowed-hosts
//     where bucket named <host> exists AND has ?website configured -> Website Handler for <host>
//     (NEVER serves /snowy* Control Plane).
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	// 1. Virtual-hosted S3 REST API takes highest precedence.
	if _, isVirtualHost := extractVirtualHostedBucket(r.Host, s.s3Domain); isVirtualHost {
		s.serveS3(w, r)
		return
	}

	reqHost := normalizeRequestHost(r.Host)

	// 2. Primary Control Plane / bare s3-domain / loopback hosts never route to Website.
	if !s.isPrimaryControlHost(reqHost) {
		// 3. <bucket>.<website-domain> and bare <website-domain> -> Website Handler (never exposes /snowy*).
		if webBucket, isWebsiteVH := extractVirtualHostedBucket(r.Host, s.websiteDomain); isWebsiteVH {
			s.serveWebsite(w, r, webBucket, nil)
			return
		}
		if s.websiteDomain != "" && reqHost == s.websiteDomain {
			s.serveWebsite(w, r, "", nil)
			return
		}

		// 4. Exact-FQDN custom domain authorized by --website-custom-domains or --allowed-hosts.
		_, inCustomDomains := s.websiteCustomDomains[reqHost]
		_, inAllowedHosts := s.allowedHosts[reqHost]
		if reqHost != "" && (inCustomDomains || inAllowedHosts) {
			if naming.ValidBucketName(reqHost) && s.App != nil {
				appCtx := s.App.Context(r.Context())
				if svc := services.From(appCtx); svc != nil && svc.Store != nil {
					if bkt, err := svc.Store.GetBucket(appCtx, reqHost); err == nil && bkt.WebsiteConfig != nil {
						s.serveWebsite(w, r, bkt.Name, &bkt)
						return
					}
				}
			}
			// A host explicitly listed ONLY in --website-custom-domains must never fall through to Control Plane.
			if inCustomDomains && !inAllowedHosts {
				s.serveWebsite(w, r, reqHost, nil)
				return
			}
		}
	}

	rawPath := r.URL.Path

	if rawPath == "/snowy" || strings.HasPrefix(rawPath, "/snowy/") {
		if isReservedSnowyS3Request(r, rawPath) {
			s.Metrics.RecordHTTP(imetrics.PlaneS3, w, r, func(w http.ResponseWriter, r *http.Request) {
				s3.WriteError(w, r, s3.NewError(http.StatusBadRequest, "InvalidBucketName", "The bucket name 'snowy' is reserved."), "")
			})
			return
		}

		if rawPath == "/snowy/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.Metrics.RecordHTTP(imetrics.PlaneProbe, w, r, s.handleHealthz)
			return
		}
		if rawPath == "/snowy/readyz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.Metrics.RecordHTTP(imetrics.PlaneProbe, w, r, s.handleReadyz)
			return
		}
		if rawPath == "/snowy/metrics" {
			s.serveMetrics(w, r)
			return
		}

		s.Metrics.RecordHTTP(imetrics.PlaneControl, w, r, func(w http.ResponseWriter, r *http.Request) {
			s.App.ServeHTTP(w, s.ProxyResolver.SanitizeForwardedRequest(r))
		})
		return
	}

	if rawPath == "/" && r.Method == http.MethodGet &&
		r.Header.Get("Authorization") == "" &&
		r.URL.RawQuery == "" &&
		prefersHTML(r.Header.Get("Accept")) {
		s.Metrics.RecordHTTP(imetrics.PlaneControl, w, r, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/snowy", http.StatusFound)
		})
		return
	}

	s.serveS3(w, r)
}

func (s *Server) isPrimaryControlHost(reqHost string) bool {
	if reqHost == "" {
		return true
	}
	if _, ok := s.primaryControlHosts[reqHost]; ok {
		return true
	}
	return net.ParseIP(reqHost) != nil
}

func (s *Server) serveWebsite(w http.ResponseWriter, r *http.Request, bucketName string, preloaded *storage.Bucket) {
	s.Metrics.RecordHTTP(imetrics.PlaneS3, w, r, func(w http.ResponseWriter, r *http.Request) {
		s.websiteHandler.ServeBucket(w, r.WithContext(s.App.Context(r.Context())), bucketName, preloaded)
	})
}

func (s *Server) serveMetrics(w http.ResponseWriter, r *http.Request) {
	s.Metrics.RecordHTTP(imetrics.PlaneMetrics, w, r, func(w http.ResponseWriter, r *http.Request) {
		s.metricsHandler.ServeHTTP(w, r.WithContext(s.App.Context(r.Context())))
	})
}

func (s *Server) serveS3(w http.ResponseWriter, r *http.Request) {
	s.Metrics.RecordHTTP(imetrics.PlaneS3, w, r, func(w http.ResponseWriter, r *http.Request) {
		s.s3Handler.ServeHTTP(w, r.WithContext(s.App.Context(r.Context())))
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("ok\n"))
	}
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := db.SelectOne[int](s.App.Context(r.Context()), "select 1"); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("unavailable\n"))
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("ok\n"))
	}
}

func isReservedSnowyS3Request(r *http.Request, rawPath string) bool {
	if hasSigV4Auth(r) {
		return true
	}

	if rawPath != "/snowy" && rawPath != "/snowy/" {
		return false
	}

	switch r.Method {
	case http.MethodPut, http.MethodDelete, http.MethodPost:
		return true
	case http.MethodHead:
		return !prefersHTML(r.Header.Get("Accept"))
	case http.MethodGet:
		return hasS3BucketQuery(r)
	default:
		return false
	}
}

func hasS3BucketQuery(r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	q := r.URL.Query()
	for _, key := range []string{
		"list-type", "uploads", "uploadId", "partNumber", "location", "versioning",
		"encryption", "policy", "publicAccessBlock", "policyStatus", "website", "notification", "cors", "delete", "ownershipControls", "acl", "renameObject",
		"prefix", "delimiter", "marker", "max-keys", "max-uploads", "max-parts",
		"key-marker", "upload-id-marker", "part-number-marker", "continuation-token",
		"start-after", "encoding-type", "fetch-owner", "x-id",
		"response-content-type", "response-content-language", "response-expires",
		"response-cache-control", "response-content-disposition", "response-content-encoding",
	} {
		if q.Has(key) {
			return true
		}
	}
	return false
}

func hasSigV4Auth(r *http.Request) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) >= 5 && strings.EqualFold(auth[:5], "AWS4-") {
		return true
	}
	if r.URL.RawQuery != "" {
		q := r.URL.Query()
		if q.Has("X-Amz-Algorithm") || q.Has("X-Amz-Signature") {
			return true
		}
	}
	return false
}

// prefersHTML reports whether the Accept header explicitly prefers text/html or
// application/xhtml+xml over competing non-HTML media types.
func prefersHTML(accept string) bool {
	if strings.TrimSpace(accept) == "" {
		return false
	}

	var (
		bestHTMLQ          float64
		bestHTMLIdx        = math.MaxInt
		bestOtherConcreteQ float64
		bestOtherIdx       = math.MaxInt
		bestWildcardQ      float64
	)

	idx := 0
	for part := range strings.SplitSeq(accept, ",") {
		idx++
		mediaType, params, _ := strings.Cut(part, ";")
		mediaType = strings.ToLower(strings.TrimSpace(mediaType))
		if mediaType == "" {
			continue
		}

		q, ok := parseQuality(params)
		if !ok || q <= 0 {
			continue
		}

		switch {
		case mediaType == "text/html" || mediaType == "application/xhtml+xml":
			if q > bestHTMLQ || (q == bestHTMLQ && idx < bestHTMLIdx) {
				bestHTMLQ = q
				bestHTMLIdx = idx
			}
		case strings.Contains(mediaType, "*"):
			if q > bestWildcardQ {
				bestWildcardQ = q
			}
		default:
			if q > bestOtherConcreteQ || (q == bestOtherConcreteQ && idx < bestOtherIdx) {
				bestOtherConcreteQ = q
				bestOtherIdx = idx
			}
		}
	}

	if bestHTMLQ <= 0 {
		return false
	}
	if bestWildcardQ > bestHTMLQ {
		return false
	}
	if bestOtherConcreteQ > bestHTMLQ {
		return false
	}
	if bestOtherConcreteQ == bestHTMLQ && bestOtherIdx < bestHTMLIdx {
		return false
	}
	return true
}

func parseQuality(params string) (float64, bool) {
	for param := range strings.SplitSeq(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || math.IsNaN(q) || math.IsInf(q, 0) || q < 0 || q > 1 {
			return 0, false
		}
		return q, true
	}
	return 1.0, true
}

func extractVirtualHostedBucket(host, s3Domain string) (string, bool) {
	if s3Domain == "" || host == "" {
		return "", false
	}

	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	hostname = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(hostname), "]"), "["))
	hostname = strings.TrimRight(hostname, ".")

	bucket, ok := strings.CutSuffix(hostname, "."+s3Domain)
	if !ok || bucket == "" {
		return "", false
	}
	return bucket, true
}

func loadTLSConfig(certPath, keyPath string) (*tls.Config, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if certPath == "" && keyPath == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, errors.New("both --tls-cert and --tls-key must be set together")
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load TLS key pair: %w", err)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}, nil
}

func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return s.ServeListener(ctx, ln)
}

func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	bgCtx, cancelBG := context.WithCancel(context.Background())

	var watcher *watch.Watcher
	if svc := services.From(s.App.Context(bgCtx)); svc != nil && svc.Watcher != nil {
		watcher = svc.Watcher
		stopCancel := context.AfterFunc(ctx, cancelBG)
		startErr := watcher.Start(s.App.Context(bgCtx))
		stopCancel()
		if startErr != nil || ctx.Err() != nil {
			cancelBG()
			_ = watcher.Close()
			_ = ln.Close()
			_ = s.Close()
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("start filetree watcher: %w", startErr)
		}
	}

	var bgWG sync.WaitGroup
	if !s.cfg.DisableBackgroundWorkers {
		bgWG.Go(func() {
			runBackgroundTask(bgCtx, s.logger(), "queue worker", func(runCtx context.Context) error {
				return bootstrap.RunWorker(runCtx, s.App, s.cfg.WorkerConcurrency)
			})
		})
		bgWG.Go(func() {
			runBackgroundTask(bgCtx, s.logger(), "scheduler", func(runCtx context.Context) error {
				return bootstrap.RunScheduler(runCtx, s.App)
			})
		})
	}

	reqBaseCtx, cancelReqs := context.WithCancel(context.Background())
	defer cancelReqs()

	var reqWG sync.WaitGroup
	trackedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqWG.Add(1)
		defer reqWG.Done()
		s.Handler.ServeHTTP(w, r)
	})

	httpServer := &http.Server{
		Handler:           trackedHandler,
		TLSConfig:         s.tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext: func(net.Listener) context.Context {
			return reqBaseCtx
		},
	}

	s.logStartupSummary(ctx, ln)

	serveErr := make(chan error, 1)
	go func() {
		var err error
		if s.tlsConfig != nil {
			err = httpServer.ServeTLS(ln, "", "")
		} else {
			err = httpServer.Serve(ln)
		}
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serveErr <- err
	}()

	var runErr error
	select {
	case err := <-serveErr:
		runErr = err
		cancelReqs()
	case <-ctx.Done():
		s.logger().Info("snowys3 server shutting down")
		timeout := s.cfg.ShutdownTimeout
		if timeout <= 0 {
			timeout = defaultShutdownTimeout
		}
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), timeout)
		runErr = httpServer.Shutdown(shutdownCtx)
		cancelShutdown()
		if runErr != nil {
			cancelReqs()
			_ = httpServer.Close()
		}
		if err := <-serveErr; err != nil && runErr == nil {
			runErr = err
		}
	}

	// Wait for every active HTTP handler to exit before stopping workers, closing SQLite,
	// or releasing <DBDir>/snowy.lock.
	reqWG.Wait()

	cancelBG()
	if watcher != nil {
		_ = watcher.Close()
	}
	bgWG.Wait()

	s.runShutdownBackup()

	if closeErr := s.Close(); closeErr != nil && runErr == nil {
		runErr = closeErr
	}
	s.logger().Info("snowys3 server stopped")
	return runErr
}

func runBackgroundTask(ctx context.Context, logger *slog.Logger, name string, fn func(context.Context) error) {
	if err := fn(ctx); err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
		if logger == nil {
			logger = slog.Default()
		}
		logger.ErrorContext(ctx, "background "+name+" exited with error", "component", name, "error", err)
	}
}

func (s *Server) logStartupSummary(ctx context.Context, ln net.Listener) {
	auditSnap := s.Audit.Status()
	var logLevel, logFormat string
	var defaultBucketType string
	if s.App != nil {
		if svc := services.From(s.App.Context(ctx)); svc != nil {
			logLevel = svc.LogLevel
			logFormat = svc.LogFormat
			defaultBucketType = string(svc.DefaultBucketType)
		}
	}
	s.logger().InfoContext(ctx, "snowys3 server started",
		"listen_addr", ln.Addr().String(),
		"dev", s.cfg.Dev,
		"tls_enabled", s.tlsConfig != nil,
		"default_bucket_type", defaultBucketType,
		"log_level", logLevel,
		"log_format", logFormat,
		"audit_level", string(auditSnap.Level),
		"audit_mode", string(auditSnap.Mode),
		"audit_redact_pii", string(auditSnap.RedactPII),
		"audit_sinks", auditSnap.Sinks,
		"watch_enabled", strings.TrimSpace(s.cfg.Watch) != "",
	)
}

func (s *Server) logger() *slog.Logger {
	if s != nil {
		if s.Logger != nil {
			return s.Logger
		}
		if s.cfg.Logger != nil {
			return s.cfg.Logger
		}
	}
	return slog.Default()
}

func (s *Server) runShutdownBackup() {
	if s.cfg.Dev || s.cfg.DisableShutdownBackup || s.App == nil {
		return
	}
	svc := services.From(s.App.Context(context.Background()))
	if svc == nil || svc.Backups == nil {
		return
	}

	timeout := s.cfg.ShutdownBackupTimeout
	if timeout <= 0 {
		timeout = defaultShutdownBackupTimeout
	}
	backupCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	info, err := svc.Backups.Create(s.App.Context(backupCtx))
	logger := s.logger()
	if err != nil {
		logger.WarnContext(backupCtx, "graceful shutdown sqlite backup failed", "error", err)
		return
	}
	logger.InfoContext(backupCtx, "created graceful shutdown sqlite backup", "name", info.Name, "size", info.Size)
}

func runStartupOrphanSweep(ctx context.Context, app *laravel.App, logger *slog.Logger) error {
	appCtx := app.Context(ctx)
	svc := services.From(appCtx)
	if svc == nil || svc.Sweeper == nil {
		return nil
	}
	if _, err := svc.Sweeper.Run(appCtx); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("startup orphan sweep: %w", err)
		}
		if logger == nil {
			logger = slog.Default()
		}
		logger.WarnContext(appCtx, "startup storage orphan sweep completed with errors", "error", err)
	}
	return nil
}

func validateStartupWatchTargets(ctx context.Context, app *laravel.App, spec watch.Spec) error {
	if !spec.Enabled {
		return nil
	}
	appCtx := app.Context(ctx)
	svc := services.From(appCtx)
	if svc == nil || svc.Store == nil {
		return errors.New("watch target validation requires storage store")
	}
	if _, err := watch.ValidateTargets(appCtx, svc.Store, spec); err != nil {
		return fmt.Errorf("validate watch targets: %w", err)
	}
	return nil
}
