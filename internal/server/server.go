package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

type Config struct {
	DataDir           string
	DBDir             string
	CASDir            string
	BucketsDir        string
	BackupDir         string
	ListenAddr        string
	PublicURL         string
	S3Domain          string
	SecretKey         string
	AllowedHosts      []string
	TrustedProxies    []string
	TLSCert           string
	TLSKey            string
	MetricsPublic     bool
	Dev               bool
	WorkerConcurrency int
	Logger            *slog.Logger
	S3Handler         http.Handler
}

type Server struct {
	App           *laravel.App
	Handler       http.Handler
	Dirs          layout.Dirs
	ProxyResolver *ProxyResolver

	cfg       Config
	s3Domain  string
	s3Handler http.Handler
	tlsConfig *tls.Config
	lock      *layout.FileLock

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
		DataDir:           dirs.DataDir,
		DBDir:             dirs.DBDir,
		CASDir:            dirs.CASDir,
		BucketsDir:        dirs.BucketsDir,
		BackupDir:         dirs.BackupDir,
		ListenAddr:        cfg.ListenAddr,
		PublicURL:         cfg.PublicURL,
		S3Domain:          cfg.S3Domain,
		SecretKey:         cfg.SecretKey,
		AllowedHosts:      cfg.AllowedHosts,
		TrustedProxies:    trustedProxies,
		Dev:               cfg.Dev,
		WorkerConcurrency: cfg.WorkerConcurrency,
		Logger:            cfg.Logger,
	})
	if err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("init control plane: %w", err)
	}

	if err := bootstrap.Migrate(ctx, app); err != nil {
		_ = app.Close()
		_ = lock.Release()
		return nil, fmt.Errorf("run migrations: %w", err)
	}

	s3Domain := strings.ToLower(strings.Trim(strings.TrimSpace(cfg.S3Domain), "."))

	srv := &Server{
		App:           app,
		Dirs:          dirs,
		ProxyResolver: proxyResolver,
		cfg:           cfg,
		s3Domain:      s3Domain,
		tlsConfig:     tlsCfg,
		lock:          lock,
	}
	if cfg.S3Handler != nil {
		srv.s3Handler = cfg.S3Handler
	} else {
		srv.s3Handler = http.HandlerFunc(srv.handleS3Default)
	}
	srv.Handler = http.HandlerFunc(srv.dispatch)

	return srv, nil
}

func (s *Server) TLSEnabled() bool {
	return s.tlsConfig != nil
}

// Close closes the embedded Laravel application and releases <DBDir>/snowy.lock.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		var appErr, lockErr error
		if s.App != nil {
			appErr = s.App.Close()
		}
		if s.lock != nil {
			lockErr = s.lock.Release()
		}
		s.closeErr = errors.Join(appErr, lockErr)
	})
	return s.closeErr
}

// dispatch is a raw top-level http.Handler (never http.ServeMux) so S3 keys containing
// //, ., or .. are preserved without 301 redirects and SigV4 canonical URIs stay exact.
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	if _, isVirtualHost := extractVirtualHostedBucket(r.Host, s.s3Domain); isVirtualHost {
		s.s3Handler.ServeHTTP(w, r)
		return
	}

	rawPath := r.URL.Path

	if rawPath == "/snowy" || strings.HasPrefix(rawPath, "/snowy/") {
		if isReservedSnowyS3Request(r, rawPath) {
			writeS3Error(w, r, http.StatusBadRequest, "InvalidBucketName", "The bucket name 'snowy' is reserved.")
			return
		}

		if rawPath == "/snowy/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.handleHealthz(w, r)
			return
		}
		if rawPath == "/snowy/readyz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.handleReadyz(w, r)
			return
		}

		s.App.ServeHTTP(w, r)
		return
	}

	if rawPath == "/" && r.Method == http.MethodGet &&
		r.Header.Get("Authorization") == "" &&
		r.URL.RawQuery == "" &&
		acceptsHTML(r.Header.Get("Accept")) {
		http.Redirect(w, r, "/snowy", http.StatusFound)
		return
	}

	s.s3Handler.ServeHTTP(w, r)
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

func (s *Server) handleS3Default(w http.ResponseWriter, r *http.Request) {
	_, isVirtualHost := extractVirtualHostedBucket(r.Host, s.s3Domain)
	if !isVirtualHost && r.URL.Path == "/" && r.Method == http.MethodGet &&
		r.Header.Get("Authorization") == "" && !hasSigV4Auth(r) {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied")
		return
	}

	writeS3Error(w, r, http.StatusNotImplemented, "NotImplemented", "S3 data plane is not implemented yet.")
}

func writeS3Error(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`, code, message)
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
		return !acceptsHTML(r.Header.Get("Accept"))
	case http.MethodGet:
		return !acceptsHTML(r.Header.Get("Accept")) && hasS3BucketSubresource(r)
	default:
		return false
	}
}

func hasS3BucketSubresource(r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	q := r.URL.Query()
	for _, key := range []string{
		"list-type", "uploads", "location", "versioning",
		"policy", "cors", "delete", "ownershipControls", "acl",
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

func acceptsHTML(accept string) bool {
	if accept == "" {
		return false
	}
	for part := range strings.SplitSeq(accept, ",") {
		mediaType, params, _ := strings.Cut(part, ";")
		mediaType = strings.ToLower(strings.TrimSpace(mediaType))
		if mediaType != "text/html" && mediaType != "application/xhtml+xml" {
			continue
		}
		if qualityAllowed(params) {
			return true
		}
	}
	return false
}

func qualityAllowed(params string) bool {
	for param := range strings.SplitSeq(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return false
		}
		return q > 0
	}
	return true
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
	var bgWG sync.WaitGroup
	bgWG.Go(func() {
		_ = bootstrap.RunWorker(bgCtx, s.App, s.cfg.WorkerConcurrency)
	})
	bgWG.Go(func() {
		_ = bootstrap.RunScheduler(bgCtx, s.App)
	})

	httpServer := &http.Server{
		Handler:           s.Handler,
		TLSConfig:         s.tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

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
	case <-ctx.Done():
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
		runErr = httpServer.Shutdown(shutdownCtx)
		cancelShutdown()
		if err := <-serveErr; err != nil && runErr == nil {
			runErr = err
		}
	}

	cancelBG()
	bgWG.Wait()

	if closeErr := s.Close(); closeErr != nil && runErr == nil {
		runErr = closeErr
	}
	return runErr
}
