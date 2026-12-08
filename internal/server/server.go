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
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/services"
)

const (
	defaultShutdownTimeout       = 10 * time.Second
	defaultShutdownBackupTimeout = 10 * time.Second
)

type Config struct {
	DataDir                   string
	DBDir                     string
	CASDir                    string
	BucketsDir                string
	BackupDir                 string
	ListenAddr                string
	PublicURL                 string
	S3Domain                  string
	SecretKey                 string
	PreviousSecretKeys        []string
	BootstrapAdminUsername    string
	BootstrapAdminPassword    string
	BootstrapStderr           io.Writer
	AllowedHosts              []string
	TrustedProxies            []string
	TLSCert                   string
	TLSKey                    string
	MetricsPublic             bool
	Dev                       bool
	WorkerConcurrency         int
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
	S3Handler                 http.Handler
}

type Server struct {
	App           *laravel.App
	Handler       http.Handler
	Dirs          layout.Dirs
	ProxyResolver *ProxyResolver
	Metrics       *imetrics.Registry
	Audit         *audit.Dispatcher
	Logger        *slog.Logger

	cfg            Config
	s3Domain       string
	s3Handler      http.Handler
	metricsHandler http.Handler
	tlsConfig      *tls.Config
	lock           *layout.FileLock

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
	})
	if err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("init control plane: %w", err)
	}

	resolvedLogger := cfg.Logger
	var metricsReg *imetrics.Registry
	var auditDisp *audit.Dispatcher
	if svc := services.From(app.Context(ctx)); svc != nil {
		if svc.Logger != nil {
			resolvedLogger = svc.Logger
		}
		metricsReg = svc.Metrics
		auditDisp = svc.Audit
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
		_ = app.Close()
		if cfg.AuditDispatcher == nil {
			_ = auditDisp.Close()
		}
		_ = lock.Release()
	}

	if err := bootstrap.Migrate(ctx, app); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("run migrations: %w", err)
	}

	if err := actions.EnsureStartupBootstrap(app.Context(ctx), actions.StartupBootstrapConfig{
		Dev:                    cfg.Dev,
		BootstrapAdminUsername: cfg.BootstrapAdminUsername,
		BootstrapAdminPassword: cfg.BootstrapAdminPassword,
		Stderr:                 cfg.BootstrapStderr,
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
		App:            app,
		Dirs:           dirs,
		ProxyResolver:  proxyResolver,
		Metrics:        metricsReg,
		Audit:          auditDisp,
		Logger:         resolvedLogger,
		cfg:            cfg,
		s3Domain:       s3Domain,
		metricsHandler: metricshandler.HandlerWithClientIP(cfg.MetricsPublic, metricsReg, proxyResolver.ClientIP),
		tlsConfig:      tlsCfg,
		lock:           lock,
	}
	if cfg.S3Handler != nil {
		srv.s3Handler = cfg.S3Handler
	} else {
		srv.s3Handler = s3.NewHandler(s3.Config{
			S3Domain: s3Domain,
			BaseURL:  proxyResolver.EffectiveBaseURL,
			ClientIP: proxyResolver.ClientIP,
			DevMode:  cfg.Dev,
			Audit:    auditDisp,
			Logger:   resolvedLogger,
		})
	}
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

// Close closes the embedded Laravel application, flushes/closes audit sinks, and releases <DBDir>/snowy.lock.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		var appErr, auditErr, lockErr error
		if s.App != nil {
			appErr = s.App.Close()
		}
		if s.Audit != nil && s.cfg.AuditDispatcher == nil {
			auditErr = s.Audit.Close()
		}
		if s.lock != nil {
			lockErr = s.lock.Release()
		}
		s.closeErr = errors.Join(appErr, auditErr, lockErr)
	})
	return s.closeErr
}

// dispatch is a raw top-level http.Handler (never http.ServeMux) so S3 keys containing
// //, ., or .. are preserved without 301 redirects and SigV4 canonical URIs stay exact.
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	if _, isVirtualHost := extractVirtualHostedBucket(r.Host, s.s3Domain); isVirtualHost {
		s.serveS3(w, r)
		return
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
		"encryption", "policy", "cors", "delete", "ownershipControls", "acl", "renameObject",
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
	bgWG.Go(func() {
		_ = bootstrap.RunWorker(bgCtx, s.App, s.cfg.WorkerConcurrency)
	})
	bgWG.Go(func() {
		_ = bootstrap.RunScheduler(bgCtx, s.App)
	})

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
	if s.cfg.Dev || s.App == nil {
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
