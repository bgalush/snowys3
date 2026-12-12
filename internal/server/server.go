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
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/bootstrap"
	metricshandler "github.com/bgalush/snowys3/handlers/metrics"
	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	imetrics "github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/services"
)

const (
	defaultShutdownTimeout             = 10 * time.Second
	defaultShutdownBackupTimeout       = 10 * time.Second
	defaultHSTSMaxAge            int64 = 31536000
)

type Config struct {
	Dev             bool
	Storage         snowycfg.StorageConfig
	HTTP            snowycfg.HTTPConfig
	Security        snowycfg.SecurityConfig
	Audit           snowycfg.AuditConfig
	Maintenance     snowycfg.MaintenanceConfig
	Telemetry       snowycfg.TelemetryConfig
	BootstrapStderr io.Writer
	S3Handler       http.Handler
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
	tlsHolder            *tlsCertHolder
	tlsConfig            *tls.Config
	hstsHeader           string
	webhookClient        *webhook.Client
	vectors              *vectors.Manager
	vectorCleaner        *vectors.Cleaner
	lock                 *layout.FileLock

	notifCloseOnce sync.Once
	notifCloseErr  error
	vecDrainOnce   sync.Once
	vecDrainErr    error
	closeOnce      sync.Once
	closeErr       error
	draining       atomic.Bool
}

func New(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.Storage.DataDir == "" && cfg.Storage.DBDir == "" {
		return nil, errors.New("DataDir is required")
	}

	tlsHolder, tlsCfg, err := loadTLSConfig(cfg.HTTP.TLSCert, cfg.HTTP.TLSKey)
	if err != nil {
		return nil, err
	}
	hstsHeader, err := resolveHSTSHeader(tlsCfg != nil, cfg.HTTP.HSTSMaxAge)
	if err != nil {
		return nil, err
	}

	trustedProxies := cfg.HTTP.TrustedProxies
	if trustedProxies == nil {
		trustedProxies = bootstrap.DefaultTrustedProxies()
	}

	proxyResolver, err := NewProxyResolver(trustedProxies, cfg.HTTP.PublicURL)
	if err != nil {
		return nil, err
	}

	s3Domain := strings.ToLower(strings.Trim(strings.TrimSpace(cfg.HTTP.S3Domain), "."))
	if err := ValidatePublicURLAndS3Domain(cfg.HTTP.PublicURL, s3Domain); err != nil {
		return nil, err
	}
	websiteDomain, websiteCustomList, err := ValidateWebsiteRoutingConfig(cfg.HTTP.PublicURL, s3Domain, cfg.HTTP.WebsiteDomain, cfg.HTTP.WebsiteCustomDomains)
	if err != nil {
		return nil, err
	}
	websiteCompEncodings, websiteCompMinBytes, err := ValidateWebsiteCompressionConfig(cfg.HTTP.WebsiteCompression, cfg.HTTP.WebsiteCompressionMinBytes)
	if err != nil {
		return nil, err
	}

	watchSpec, err := watch.ParseSpec(cfg.Maintenance.Watch)
	if err != nil {
		return nil, err
	}

	dirs, err := layout.Resolve(layout.Options{
		DataDir:    cfg.Storage.DataDir,
		DBDir:      cfg.Storage.DBDir,
		CASDir:     cfg.Storage.CASDir,
		BucketsDir: cfg.Storage.BucketsDir,
		BackupDir:  cfg.Storage.BackupDir,
		VectorsDir: cfg.Storage.VectorsDir,
	})
	if err != nil {
		return nil, err
	}

	if err := dirs.ValidateVersion(); err != nil {
		return nil, err
	}

	lock, err := acquireLockAndValidateExistingSchema(ctx, dirs)
	if err != nil {
		return nil, err
	}

	seededFreshFromTemplate, err := sqlitex.SeedDBIfEmpty(dirs.DBPath(), cfg.Storage.TemplateDB)
	if err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("seed template sqlite db: %w", err)
	}

	storageCfg := cfg.Storage
	storageCfg.DataDir = dirs.DataDir
	storageCfg.DBDir = dirs.DBDir
	storageCfg.CASDir = dirs.CASDir
	storageCfg.BucketsDir = dirs.BucketsDir
	storageCfg.BackupDir = dirs.BackupDir
	storageCfg.VectorsDir = dirs.VectorsDir

	httpCfg := cfg.HTTP
	httpCfg.S3Domain = s3Domain
	httpCfg.TrustedProxies = trustedProxies

	maintCfg := cfg.Maintenance
	maintCfg.WatchSpec = watchSpec

	app, err := bootstrap.New(bootstrap.Config{
		Dev:              cfg.Dev,
		Storage:          storageCfg,
		HTTP:             httpCfg,
		Security:         cfg.Security,
		Audit:            cfg.Audit,
		Maintenance:      maintCfg,
		Telemetry:        cfg.Telemetry,
		EffectiveBaseURL: proxyResolver.EffectiveBaseURL,
	})
	if err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("init control plane: %w", err)
	}

	rt := resolveRuntimeServices(ctx, app, cfg)
	if err := runServerStartupChecks(ctx, app, cfg, watchSpec, rt.logger, rt.logFormat, seededFreshFromTemplate); err != nil {
		cleanupFailedServerInit(app, cfg, rt, lock)
		return nil, err
	}

	srv := &Server{
		App:                  app,
		Dirs:                 dirs,
		ProxyResolver:        proxyResolver,
		Metrics:              rt.metrics,
		Audit:                rt.audit,
		Notifications:        rt.notifications,
		Logger:               rt.logger,
		cfg:                  cfg,
		s3Domain:             s3Domain,
		websiteDomain:        websiteDomain,
		websiteCustomDomains: makeHostSet(websiteCustomList),
		allowedHosts:         makeHostSet(cfg.HTTP.AllowedHosts),
		primaryControlHosts:  buildPrimaryControlHostSet(cfg.HTTP.ListenAddr, cfg.HTTP.PublicURL, s3Domain),
		metricsHandler:       metricshandler.HandlerWithClientIP(cfg.Telemetry.MetricsPublic, rt.metrics, proxyResolver.ClientIP),
		tlsHolder:            tlsHolder,
		tlsConfig:            tlsCfg,
		hstsHeader:           hstsHeader,
		webhookClient:        rt.webhookClient,
		vectors:              rt.vectors,
		vectorCleaner:        rt.vectorCleaner,
		lock:                 lock,
	}
	s3Cfg := s3.Config{
		S3Domain:      s3Domain,
		BaseURL:       proxyResolver.EffectiveBaseURL,
		RequestScheme: proxyResolver.EffectiveScheme,
		ClientIP:      proxyResolver.ClientIP,
		DevMode:       cfg.Dev,
		Audit:         rt.audit,
		Logger:        rt.logger,
	}
	if cfg.S3Handler != nil {
		srv.s3Handler = cfg.S3Handler
	} else {
		srv.s3Handler = s3.NewHandler(s3Cfg)
	}
	srv.websiteHandler = s3.NewWebsiteHandler(s3.WebsiteHandlerConfig{
		IdleTimeout:   s3Cfg.IdleTimeout,
		RequestScheme: proxyResolver.EffectiveScheme,
		Audit:         rt.audit,
		Logger:        rt.logger,
		Compression: s3.WebsiteCompressionConfig{
			Encodings: websiteCompEncodings,
			MinBytes:  websiteCompMinBytes,
		},
	})
	srv.Handler = http.HandlerFunc(srv.dispatch)

	return srv, nil
}

type runtimeServices struct {
	logger        *slog.Logger
	logFormat     string
	metrics       *imetrics.Registry
	audit         *audit.Dispatcher
	notifications *notifications.Dispatcher
	webhookClient *webhook.Client
	vectors       *vectors.Manager
	vectorCleaner *vectors.Cleaner
}

// acquireLockAndValidateExistingSchema acquires <DBDir>/snowy.lock before
// validating any pre-existing SQLite schema so no concurrent writer can race
// the read-only schema check, and runs the check before EnsureDBDir stamps
// .snowy-layout-version=1 on legacy pre-v1 directories.
func acquireLockAndValidateExistingSchema(ctx context.Context, dirs layout.Dirs) (*layout.FileLock, error) {
	if info, err := os.Stat(dirs.DBDir); err == nil && info.IsDir() {
		lock, err := layout.AcquireLock(dirs.LockPath())
		if err != nil {
			return nil, err
		}
		if err := bootstrap.ValidateExistingSQLiteSchema(ctx, dirs.DBPath()); err != nil {
			_ = lock.Release()
			return nil, err
		}
		if err := dirs.EnsureDBDir(); err != nil {
			_ = lock.Release()
			return nil, err
		}
		return lock, nil
	}

	if err := dirs.EnsureDBDir(); err != nil {
		return nil, err
	}
	return layout.AcquireLock(dirs.LockPath())
}

func resolveRuntimeServices(ctx context.Context, app *laravel.App, cfg Config) runtimeServices {
	rt := runtimeServices{logger: cfg.Telemetry.Logger, logFormat: cfg.Telemetry.LogFormat}
	if svc := services.From(app.Context(ctx)); svc != nil {
		if svc.Logger != nil {
			rt.logger = svc.Logger
		}
		if svc.Telemetry.LogFormat != "" {
			rt.logFormat = svc.Telemetry.LogFormat
		}
		rt.metrics = svc.Metrics
		rt.audit = svc.Audit
		rt.notifications = svc.Notifications
		rt.webhookClient = svc.WebhookClient
		rt.vectors = svc.Vectors
		rt.vectorCleaner = svc.VectorCleaner
	}
	if rt.logger == nil {
		rt.logger = slog.Default()
	}
	if rt.metrics == nil {
		rt.metrics = imetrics.NewRegistry()
	}
	if rt.audit == nil {
		rt.audit = audit.NewNoopDispatcher()
	}
	return rt
}

func cleanupFailedServerInit(app *laravel.App, cfg Config, rt runtimeServices, lock *layout.FileLock) {
	if rt.notifications != nil && cfg.Telemetry.NotificationDispatcher == nil {
		drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = rt.notifications.Close(drainCtx)
		cancel()
	}
	if rt.vectorCleaner != nil {
		drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = rt.vectorCleaner.Close(drainCtx)
		cancel()
	}
	if rt.vectors != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = rt.vectors.Close(closeCtx)
		cancel()
	}
	_ = app.Close()
	if cfg.Audit.Dispatcher == nil {
		_ = rt.audit.Close()
	}
	if rt.webhookClient != nil && cfg.Telemetry.WebhookClient == nil {
		rt.webhookClient.CloseIdleConnections()
	}
	_ = lock.Release()
}

func runServerStartupChecks(
	ctx context.Context,
	app *laravel.App,
	cfg Config,
	watchSpec watch.Spec,
	logger *slog.Logger,
	logFormat string,
	seededFreshFromTemplate bool,
) error {
	if !seededFreshFromTemplate {
		if err := bootstrap.Migrate(ctx, app); err != nil {
			if logger != nil {
				logger.ErrorContext(ctx, "database migration failed", "error", err)
			}
			return fmt.Errorf("run migrations: %w", err)
		}
	}
	if err := actions.EnsureStartupBootstrap(app.Context(ctx), actions.StartupBootstrapConfig{
		Dev:                    cfg.Dev,
		BootstrapAdminUsername: cfg.Security.BootstrapAdminUsername,
		BootstrapAdminPassword: cfg.Security.BootstrapAdminPassword,
		LogFormat:              logFormat,
		Stderr:                 cfg.BootstrapStderr,
		Logger:                 logger,
	}); err != nil {
		return fmt.Errorf("startup bootstrap: %w", err)
	}
	if err := runStartupOrphanSweep(ctx, app, logger); err != nil {
		return err
	}
	if err := runStartupVectorReconcile(ctx, app, logger); err != nil {
		return err
	}
	return validateStartupWatchTargets(ctx, app, watchSpec)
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

// ReloadTLS reloads the configured TLS certificate and key pair atomically.
// If loading fails, the previously active certificate remains in use.
func (s *Server) ReloadTLS() error {
	if s == nil || s.tlsHolder == nil {
		return nil
	}
	if err := s.tlsHolder.reload(); err != nil {
		s.logger().Error("reload TLS certificate failed; retaining previous certificate", "error", err)
		return err
	}
	s.logger().Info("reloaded TLS certificate")
	return nil
}

// Reload reopens audit sinks and reloads the TLS certificate (if configured)
// in response to SIGHUP, running both steps independently so an error in one
// does not prevent the other from completing.
func (s *Server) Reload() error {
	if s == nil {
		return nil
	}
	return errors.Join(s.ReopenAudit(), s.ReloadTLS())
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

// SetDraining marks the server as shutting down so /snowy/readyz returns 503 Service Unavailable.
func (s *Server) SetDraining(draining bool) {
	if s != nil {
		s.draining.Store(draining)
	}
}

// Close drains in-memory bucket event notifications, closes the embedded Laravel
// application, flushes/closes audit sinks, closes idle outbound webhook connections,
// and releases <DBDir>/snowy.lock.
func (s *Server) Close() error {
	return s.closeWithDeadline(time.Now().Add(s.shutdownTimeout()))
}

func (s *Server) drainNotifications(drainDeadline time.Time) error {
	if s == nil || s.Notifications == nil || s.cfg.Telemetry.NotificationDispatcher != nil {
		return nil
	}
	s.notifCloseOnce.Do(func() {
		budget := remainingBudget(drainDeadline, 100*time.Millisecond)
		drainCtx, cancel := context.WithTimeout(context.Background(), budget)
		err := s.Notifications.Close(drainCtx)
		cancel()
		if err != nil {
			s.logger().Warn("notification dispatcher graceful drain timed out", "timeout", budget.String(), "error", err)
		}
		s.notifCloseErr = err
	})
	return s.notifCloseErr
}

func (s *Server) drainVectorCleaner(drainDeadline time.Time) error {
	if s == nil || s.vectorCleaner == nil {
		return nil
	}
	s.vecDrainOnce.Do(func() {
		budget := remainingBudget(drainDeadline, 100*time.Millisecond)
		drainCtx, cancel := context.WithTimeout(context.Background(), budget)
		err := s.vectorCleaner.Close(drainCtx)
		cancel()
		if err != nil {
			s.logger().Warn("async vector cleanup graceful drain timed out", "timeout", budget.String(), "error", err)
		}
		s.vecDrainErr = err
	})
	return s.vecDrainErr
}

func (s *Server) closeVectorsOnShutdown() error {
	if s == nil || s.vectors == nil {
		return nil
	}
	timeout := min(s.shutdownTimeout(), 5*time.Second)
	cpCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := s.vectors.Close(cpCtx); err != nil {
		s.logger().WarnContext(cpCtx, "shutdown vectors.sqlite close/wal_checkpoint(TRUNCATE) failed", "error", err)
		return err
	}
	return nil
}

func (s *Server) closeWithDeadline(drainDeadline time.Time) error {
	s.draining.Store(true)
	s.closeOnce.Do(func() {
		notifErr := s.drainNotifications(drainDeadline)
		vecDrainErr := s.drainVectorCleaner(drainDeadline)
		vecCloseErr := s.closeVectorsOnShutdown()
		var appErr, auditErr, lockErr error
		if s.App != nil {
			s.checkpointWALOnShutdown()
			appErr = s.App.Close()
		}
		if s.Audit != nil && s.cfg.Audit.Dispatcher == nil {
			auditErr = s.Audit.Close()
		}
		if s.webhookClient != nil && s.cfg.Telemetry.WebhookClient == nil {
			s.webhookClient.CloseIdleConnections()
		}
		if s.lock != nil {
			lockErr = s.lock.Release()
		}
		s.closeErr = errors.Join(notifErr, vecDrainErr, vecCloseErr, appErr, auditErr, lockErr)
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
	if s.tlsConfig != nil && r.TLS != nil && s.hstsHeader != "" {
		w.Header().Set("Strict-Transport-Security", s.hstsHeader)
	}

	// 1. Virtual-hosted S3 REST API takes highest precedence.
	if _, isVirtualHost := extractVirtualHostedBucket(r.Host, s.s3Domain); isVirtualHost {
		s.serveS3(w, r)
		return
	}

	reqHost := normalizeRequestHost(r.Host)

	// 2-4. Non-primary hosts may route to Static Website Hosting (never exposes /snowy*).
	if !s.isPrimaryControlHost(reqHost) && s.tryServeWebsiteHost(w, r, reqHost) {
		return
	}

	rawPath := r.URL.Path
	if rawPath == "/snowy" || strings.HasPrefix(rawPath, "/snowy/") {
		s.dispatchSnowyPath(w, r, rawPath)
		return
	}

	if shouldRedirectRootToSnowy(r, rawPath) {
		s.serveObserved(imetrics.PlaneControl, w, r, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/snowy", http.StatusFound)
		})
		return
	}

	s.serveS3(w, r)
}

func (s *Server) tryServeWebsiteHost(w http.ResponseWriter, r *http.Request, reqHost string) bool {
	// 3. <bucket>.<website-domain> and bare <website-domain> -> Website Handler (never exposes /snowy*).
	if webBucket, isWebsiteVH := extractVirtualHostedBucket(r.Host, s.websiteDomain); isWebsiteVH {
		s.serveWebsite(w, r, webBucket, nil)
		return true
	}
	if s.websiteDomain != "" && reqHost == s.websiteDomain {
		s.serveWebsite(w, r, "", nil)
		return true
	}

	// 4. Exact-FQDN custom domain authorized by --website-custom-domains or --allowed-hosts.
	return s.tryServeCustomDomainWebsite(w, r, reqHost)
}

func (s *Server) tryServeCustomDomainWebsite(w http.ResponseWriter, r *http.Request, reqHost string) bool {
	if reqHost == "" {
		return false
	}
	_, inCustomDomains := s.websiteCustomDomains[reqHost]
	_, inAllowedHosts := s.allowedHosts[reqHost]
	if !inCustomDomains && !inAllowedHosts {
		return false
	}

	if bkt, ok := s.lookupWebsiteBucket(r.Context(), reqHost); ok {
		s.serveWebsite(w, r, bkt.Name, &bkt)
		return true
	}
	// A host explicitly listed ONLY in --website-custom-domains must never fall through to Control Plane.
	if inCustomDomains && !inAllowedHosts {
		s.serveWebsite(w, r, reqHost, nil)
		return true
	}
	return false
}

func (s *Server) lookupWebsiteBucket(ctx context.Context, reqHost string) (storage.Bucket, bool) {
	if !naming.ValidBucketName(reqHost) || s.App == nil {
		return storage.Bucket{}, false
	}
	appCtx := s.App.Context(ctx)
	svc := services.From(appCtx)
	if svc == nil || svc.Store == nil {
		return storage.Bucket{}, false
	}
	bkt, err := svc.Store.GetBucket(appCtx, reqHost)
	if err != nil || bkt.WebsiteConfig == nil {
		return storage.Bucket{}, false
	}
	return bkt, true
}

func (s *Server) dispatchSnowyPath(w http.ResponseWriter, r *http.Request, rawPath string) {
	if isReservedSnowyS3Request(r, rawPath) {
		s.serveObserved(imetrics.PlaneS3, w, r, func(w http.ResponseWriter, r *http.Request) {
			s3.WriteError(w, r, s3.NewError(http.StatusBadRequest, "InvalidBucketName", "The bucket name 'snowy' is reserved."), "")
		})
		return
	}

	isProbeMethod := r.Method == http.MethodGet || r.Method == http.MethodHead
	if rawPath == "/snowy/healthz" && isProbeMethod {
		s.serveObserved(imetrics.PlaneProbe, w, r, s.handleHealthz)
		return
	}
	if rawPath == "/snowy/readyz" && isProbeMethod {
		s.serveObserved(imetrics.PlaneProbe, w, r, s.handleReadyz)
		return
	}
	if rawPath == "/snowy/metrics" {
		s.serveMetrics(w, r)
		return
	}

	s.serveObserved(imetrics.PlaneControl, w, r, func(w http.ResponseWriter, r *http.Request) {
		s.App.ServeHTTP(w, s.ProxyResolver.SanitizeForwardedRequest(r))
	})
}

func shouldRedirectRootToSnowy(r *http.Request, rawPath string) bool {
	return rawPath == "/" && r.Method == http.MethodGet &&
		r.Header.Get("Authorization") == "" &&
		r.URL.RawQuery == "" &&
		prefersHTML(r.Header.Get("Accept"))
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
	s.serveObserved(imetrics.PlaneS3, w, r, func(w http.ResponseWriter, r *http.Request) {
		s.websiteHandler.ServeBucket(w, r.WithContext(s.App.Context(r.Context())), bucketName, preloaded)
	})
}

func (s *Server) serveMetrics(w http.ResponseWriter, r *http.Request) {
	s.serveObserved(imetrics.PlaneMetrics, w, r, func(w http.ResponseWriter, r *http.Request) {
		s.metricsHandler.ServeHTTP(w, r.WithContext(s.App.Context(r.Context())))
	})
}

func (s *Server) serveS3(w http.ResponseWriter, r *http.Request) {
	s.serveObserved(imetrics.PlaneS3, w, r, func(w http.ResponseWriter, r *http.Request) {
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
	if s.draining.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("draining\n"))
		}
		return
	}
	if s.Audit != nil && s.Audit.IsStrict() && !s.Audit.QuorumHealthy() {
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("audit unavailable\n"))
		}
		return
	}
	appCtx := s.App.Context(r.Context())
	if _, err := db.SelectOne[int](appCtx, "select 1"); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("unavailable\n"))
		}
		return
	}
	if s.vectors != nil {
		if err := s.vectors.Ping(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte("unavailable\n"))
			}
			return
		}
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

func resolveHSTSHeader(tlsEnabled bool, maxAge *int64) (string, error) {
	effective := defaultHSTSMaxAge
	if maxAge != nil {
		if *maxAge < 0 {
			return "", fmt.Errorf("hsts-max-age must be >= 0, got %d", *maxAge)
		}
		effective = *maxAge
	}
	if !tlsEnabled || effective == 0 {
		return "", nil
	}
	return fmt.Sprintf("max-age=%d", effective), nil
}

func (s *Server) shutdownTimeout() time.Duration {
	if s != nil && s.cfg.HTTP.ShutdownTimeout > 0 {
		return s.cfg.HTTP.ShutdownTimeout
	}
	return defaultShutdownTimeout
}

func (s *Server) shutdownBackupTimeout() time.Duration {
	if s != nil && s.cfg.HTTP.ShutdownBackupTimeout > 0 {
		return s.cfg.HTTP.ShutdownBackupTimeout
	}
	return defaultShutdownBackupTimeout
}

func waitGroupWithTimeout(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	if timeout <= 0 {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func remainingBudget(deadline time.Time, minGrace time.Duration) time.Duration {
	if rem := time.Until(deadline); rem > minGrace {
		return rem
	}
	return minGrace
}

func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.HTTP.ListenAddr)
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
	if !s.cfg.Maintenance.DisableBackgroundWorkers {
		bgWG.Go(func() {
			runBackgroundTask(bgCtx, s.logger(), "queue worker", func(runCtx context.Context) error {
				return bootstrap.RunWorker(runCtx, s.App, s.cfg.Maintenance.WorkerConcurrency)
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
	var drainDeadline time.Time
	select {
	case err := <-serveErr:
		runErr = err
		drainDeadline = time.Now().Add(s.shutdownTimeout())
		cancelReqs()
	case <-ctx.Done():
		s.draining.Store(true)
		s.logger().Info("snowys3 server shutting down")
		timeout := s.shutdownTimeout()
		drainDeadline = time.Now().Add(timeout)
		shutdownCtx, cancelShutdown := context.WithDeadline(context.Background(), drainDeadline)
		runErr = httpServer.Shutdown(shutdownCtx)
		cancelShutdown()
		if runErr != nil {
			s.logger().Warn("http server graceful shutdown timed out; forcing close", "timeout", timeout.String(), "error", runErr)
			cancelReqs()
			_ = httpServer.Close()
		}
		if err := <-serveErr; err != nil && runErr == nil {
			runErr = err
		}
	}

	// Cancel background workers immediately so they drain alongside any lingering
	// HTTP handlers under the single shared shutdown deadline.
	cancelBG()
	if watcher != nil {
		_ = watcher.Close()
	}

	// Bound active HTTP handler teardown under the shared shutdown deadline (with a
	// short grace window after a forced httpServer.Close so canceled handlers exit cleanly).
	reqWaitBudget := remainingBudget(drainDeadline, 500*time.Millisecond)
	if !waitGroupWithTimeout(&reqWG, reqWaitBudget) {
		s.logger().Warn("active http handlers did not exit within shutdown timeout", "timeout", reqWaitBudget.String())
	}

	bgWaitBudget := remainingBudget(drainDeadline, 100*time.Millisecond)
	if !waitGroupWithTimeout(&bgWG, bgWaitBudget) {
		s.logger().Warn("background workers did not exit within shutdown timeout", "timeout", bgWaitBudget.String())
	}

	// Drain queued bucket event notifications and async vector cleanup under the
	// shared --shutdown-timeout deadline BEFORE running the shutdown backup so a
	// slow VACUUM INTO never exhausts the drain budget.
	_ = s.drainNotifications(drainDeadline)
	_ = s.drainVectorCleaner(drainDeadline)

	s.runShutdownBackup()

	if closeErr := s.closeWithDeadline(drainDeadline); closeErr != nil && runErr == nil {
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
			logLevel = svc.Telemetry.LogLevel
			logFormat = svc.Telemetry.LogFormat
			defaultBucketType = string(svc.Storage.DefaultBucketType)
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
		"watch_enabled", strings.TrimSpace(s.cfg.Maintenance.Watch) != "",
	)
}

func (s *Server) logger() *slog.Logger {
	if s != nil {
		if s.Logger != nil {
			return s.Logger
		}
		if s.cfg.Telemetry.Logger != nil {
			return s.cfg.Telemetry.Logger
		}
	}
	return slog.Default()
}

func (s *Server) checkpointWALOnShutdown() {
	if s.App == nil {
		return
	}
	timeout := min(s.shutdownTimeout(), 5*time.Second)
	cpCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := bootstrap.CheckpointWAL(cpCtx, s.App); err != nil && !strings.Contains(err.Error(), "database is closed") {
		s.logger().WarnContext(cpCtx, "shutdown sqlite wal_checkpoint(TRUNCATE) failed", "error", err)
	}
}

func (s *Server) runShutdownBackup() {
	if s.cfg.Dev || s.cfg.Maintenance.DisableShutdownBackup || s.App == nil {
		return
	}
	svc := services.From(s.App.Context(context.Background()))
	if svc == nil || svc.Backups == nil {
		return
	}

	timeout := s.shutdownBackupTimeout()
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

func runStartupVectorReconcile(ctx context.Context, app *laravel.App, logger *slog.Logger) error {
	appCtx := app.Context(ctx)
	svc := services.From(appCtx)
	if svc == nil || svc.Vectors == nil {
		return nil
	}
	vecDBPath := svc.Dirs.VectorsDBPath()
	if vecDBPath == "" {
		return nil
	}
	if _, err := os.Lstat(vecDBPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("startup vector reconciliation: stat %s: %w", vecDBPath, err)
	}

	type bucketRow struct {
		ID   int64  `db:"id"`
		Name string `db:"name"`
	}
	rows, err := db.Select[bucketRow](appCtx, "SELECT id, name FROM buckets WHERE storage_type != ?", string(storage.StorageMemory))
	if err != nil {
		return fmt.Errorf("startup vector reconciliation: list buckets: %w", err)
	}
	validBuckets := make(map[int64]string, len(rows))
	for _, row := range rows {
		validBuckets[row.ID] = row.Name
	}

	stats, err := svc.Vectors.ReconcileBuckets(appCtx, validBuckets)
	if err != nil {
		return fmt.Errorf("startup vector reconciliation: %w", err)
	}
	if logger == nil {
		logger = slog.Default()
	}
	if stats.DroppedIndexes > 0 {
		logger.WarnContext(appCtx, "startup vector index reconciliation dropped orphaned indexes",
			"checked_indexes", stats.CheckedIndexes,
			"dropped_indexes", stats.DroppedIndexes,
			"dropped_buckets", stats.DroppedBuckets,
			"preserved_indexes", stats.PreservedIndexes,
		)
	} else if stats.CheckedIndexes > 0 {
		logger.InfoContext(appCtx, "startup vector index reconciliation completed",
			"checked_indexes", stats.CheckedIndexes,
			"preserved_indexes", stats.PreservedIndexes,
		)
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
