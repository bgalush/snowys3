package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/bootstrap"
)

type Config struct {
	DataDir           string
	ListenAddr        string
	SecretKey         string
	AllowedHosts      []string
	Dev               bool
	WorkerConcurrency int
	Logger            *slog.Logger
}

type Server struct {
	App     *laravel.App
	Handler http.Handler
	cfg     Config
}

func New(ctx context.Context, cfg Config) (*Server, error) {
	app, err := bootstrap.New(bootstrap.Config{
		DataDir:      cfg.DataDir,
		SecretKey:    cfg.SecretKey,
		AllowedHosts: cfg.AllowedHosts,
		Dev:          cfg.Dev,
		Logger:       cfg.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("init control plane: %w", err)
	}

	if err := bootstrap.Migrate(ctx, app); err != nil {
		_ = app.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/snowy/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/snowy/readyz", func(w http.ResponseWriter, r *http.Request) {
		if _, err := db.SelectOne[int](app.Context(r.Context()), "select 1"); err != nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("unavailable\n"))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("/snowy", app)
	mux.Handle("/snowy/", app)
	mux.HandleFunc("/", handleS3NotImplemented)

	return &Server{
		App:     app,
		Handler: mux,
		cfg:     cfg,
	}, nil
}

func handleS3NotImplemented(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/" && r.Header.Get("Authorization") == "" && r.URL.RawQuery == "" {
		http.Redirect(w, r, "/snowy", http.StatusFound)
		return
	}

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusNotImplemented)
	_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>NotImplemented</Code><Message>S3 data plane is not implemented yet.</Message></Error>`))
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
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	serveErr := make(chan error, 1)
	go func() {
		err := httpServer.Serve(ln)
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

	if closeErr := s.App.Close(); closeErr != nil && runErr == nil {
		runErr = closeErr
	}
	return runErr
}
