package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/backups"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

func newTestServer(t *testing.T, ctx context.Context, cfg server.Config) (*server.Server, error) {
	t.Helper()
	if cfg.Security.HashingRounds == 0 {
		cfg.Security.HashingRounds = hash.MinRounds
	}
	if len(cfg.Storage.TemplateDB) == 0 {
		cfg.Storage.TemplateDB = testutil.MustTemplateDBBytes(t)
	}
	cfg.Storage.SQLiteSyncOff = true
	cfg.Maintenance.DisableShutdownBackup = true
	return server.New(ctx, cfg)
}

func TestServerSinglePortRoutingAndEnvIsolation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://invalid:invalid@127.0.0.1:1/nonexistent")
	t.Setenv("APP_KEY", "not-a-valid-key")
	t.Setenv("QUEUE_CONNECTION", "redis")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := newTestServer(t, ctx, server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 2}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(ctx, ln)
	}()

	baseURL := "http://" + ln.Addr().String()

	resp, err := http.Get(baseURL + "/snowy/healthz")
	if err != nil {
		t.Fatalf("GET /snowy/healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /snowy/healthz status = %d, want 200", resp.StatusCode)
	}

	resp, err = http.Get(baseURL + "/snowy/readyz")
	if err != nil {
		t.Fatalf("GET /snowy/readyz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /snowy/readyz status = %d, want 200", resp.StatusCode)
	}

	resp, err = http.Get(baseURL + "/snowy/api/v1/status")
	if err != nil {
		t.Fatalf("GET /snowy/api/v1/status: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("GET /snowy/api/v1/status = %d %s", resp.StatusCode, body)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeListener shutdown: %v", err)
	}
}

func TestReadyzFailsWhenDatabaseClosed(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if err := srv.App.Close(); err != nil {
		t.Fatalf("App.Close: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/readyz", nil)
	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /snowy/readyz after Close = %d, want 503", rec.Code)
	}
}

func TestRawPathPreservationNoServeMuxRedirects(t *testing.T) {
	t.Parallel()

	var seenPaths []string
	captureS3 := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.URL.Path)
		w.WriteHeader(http.StatusOK)
	})

	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, S3Handler: captureS3})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/data/a//b.txt"},
		{http.MethodGet, "/data/a//b.txt"},
		{http.MethodGet, "/data/a/../b.txt"},
		{http.MethodGet, "/data/./b.txt"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:9000"+tc.path, nil)
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s status = %d (location=%q), want 200 without 301 redirect", tc.method, tc.path, rec.Code, rec.Header().Get("Location"))
		}
	}

	want := []string{"/data/a//b.txt", "/data/a//b.txt", "/data/a/../b.txt", "/data/./b.txt"}
	if len(seenPaths) != len(want) {
		t.Fatalf("seenPaths = %v, want %v", seenPaths, want)
	}
	for i := range want {
		if seenPaths[i] != want[i] {
			t.Fatalf("seenPaths[%d] = %q, want %q", i, seenPaths[i], want[i])
		}
	}
}

func TestReservedSnowyS3ErrorsAndControlPlanePassThrough(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	for _, tc := range []struct {
		name      string
		method    string
		target    string
		auth      string
		accept    string
		wantCode  int
		wantXML   bool
		emptyBody bool
	}{
		{"PUT /snowy", http.MethodPut, "/snowy", "", "", http.StatusBadRequest, true, false},
		{"DELETE /snowy", http.MethodDelete, "/snowy", "", "", http.StatusBadRequest, true, false},
		{"POST /snowy", http.MethodPost, "/snowy", "", "", http.StatusBadRequest, true, false},
		{"HEAD /snowy S3", http.MethodHead, "/snowy", "", "", http.StatusBadRequest, false, true},
		{"SigV4 GET /snowy", http.MethodGet, "/snowy", "AWS4-HMAC-SHA256 Credential=abc/20261206/us-east-1/s3/aws4_request", "text/html", http.StatusBadRequest, true, false},
		{"SigV4 GET /snowy/key", http.MethodGet, "/snowy/key", "AWS4-HMAC-SHA256 Credential=abc/20261206/us-east-1/s3/aws4_request", "", http.StatusBadRequest, true, false},
		{"Presigned GET /snowy", http.MethodGet, "/snowy?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef", "", "text/html", http.StatusBadRequest, true, false},
		{"Unsigned ListObjects v1 prefix /snowy", http.MethodGet, "/snowy?prefix=a", "", "", http.StatusBadRequest, true, false},
		{"Unsigned ListObjects v1 x-id /snowy", http.MethodGet, "/snowy?x-id=ListObjects", "", "", http.StatusBadRequest, true, false},
		{"Unsigned ListObjects v2 /snowy", http.MethodGet, "/snowy?list-type=2", "", "", http.StatusBadRequest, true, false},
		{"Browser GET /snowy", http.MethodGet, "/snowy", "", "text/html", http.StatusOK, false, false},
		{"API GET /snowy/api/v1/status", http.MethodGet, "/snowy/api/v1/status", "", "application/json", http.StatusOK, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, "http://127.0.0.1:9000"+tc.target, nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			srv.Handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%q)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantXML && !strings.Contains(rec.Body.String(), "<Code>InvalidBucketName</Code>") {
				t.Fatalf("expected InvalidBucketName XML, got %q", rec.Body.String())
			}
			if tc.emptyBody && rec.Body.Len() != 0 {
				t.Fatalf("expected empty body for HEAD, got %q", rec.Body.String())
			}
		})
	}
}

func TestRootRedirectOnlyForHTMLBrowsers(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// HTML browser gets 302 -> /snowy (including text/html with wildcard fallback).
	for _, accept := range []string{
		"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"text/html, */*",
		"text/html",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/", nil)
		req.Header.Set("Accept", accept)
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/snowy" {
			t.Fatalf("browser GET / (Accept=%q) = %d Location=%q, want 302 /snowy", accept, rec.Code, rec.Header().Get("Location"))
		}
	}

	// Non-browser unsigned S3 clients (or clients preferring XML/wildcard over HTML) get 403 AccessDenied XML.
	for _, accept := range []string{
		"",
		"*/*",
		"application/xml",
		"text/html;q=0",
		"application/xml;q=1, text/html;q=0.1",
		"application/xml, text/html",
		"*/*;q=1, text/html;q=0.2",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/", nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "<Code>AccessDenied</Code>") {
			t.Fatalf("unsigned GET / (Accept=%q) = %d %q, want 403 AccessDenied XML", accept, rec.Code, rec.Body.String())
		}
	}

	// Authenticated GET / does not redirect even with Accept: text/html.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=abc/20261206/us-east-1/s3/aws4_request")
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusFound {
		t.Fatalf("signed GET / unexpectedly redirected to %q", rec.Header().Get("Location"))
	}
}

func TestVirtualHostedRoutingBypassesControlPlane(t *testing.T) {
	t.Parallel()

	var seen []string
	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{S3Domain: "s3.example.test"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, S3Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Host+r.URL.Path)
		w.WriteHeader(http.StatusAccepted)
	}),
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Virtual-hosted GET / with Accept: text/html goes to S3, not /snowy redirect.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://my.dotted.bucket.s3.example.test:9000/", nil)
	req.Header.Set("Accept", "text/html")
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("virtual-hosted GET / status = %d, want 202 (S3)", rec.Code)
	}

	// Virtual-hosted /snowy/healthz goes to S3, not Control Plane probe.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://photos.s3.example.test/snowy/healthz", nil)
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("virtual-hosted /snowy/healthz status = %d, want 202 (S3)", rec.Code)
	}

	// Apex domain s3.example.test still routes /snowy to Control Plane.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://s3.example.test/snowy", nil)
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("apex GET /snowy status = %d, want 200", rec.Code)
	}

	if len(seen) != 2 {
		t.Fatalf("S3 handler saw %v, want 2 requests", seen)
	}
}

func TestProxyResolverPrecedenceAndSpoofingProtection(t *testing.T) {
	t.Parallel()

	r, err := server.NewProxyResolver([]string{"127.0.0.1/8", "::1/128"}, "")
	if err != nil {
		t.Fatalf("NewProxyResolver: %v", err)
	}

	// Untrusted peer cannot spoof X-Forwarded-Host, X-Forwarded-Proto, or X-Forwarded-For.
	req := httptest.NewRequest(http.MethodGet, "http://s3.internal:9000/", nil)
	req.RemoteAddr = "203.0.113.10:44321"
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "198.51.100.7")

	if got := r.EffectiveBaseURL(req); got != "http://s3.internal:9000" {
		t.Fatalf("untrusted EffectiveBaseURL = %q, want http://s3.internal:9000", got)
	}
	if got := r.ClientIP(req); got != "203.0.113.10" {
		t.Fatalf("untrusted ClientIP = %q, want 203.0.113.10", got)
	}

	// Trusted loopback peer honors X-Forwarded-*.
	req.RemoteAddr = "127.0.0.1:44321"
	req.Header.Set("X-Forwarded-Host", "cdn.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "198.51.100.7, 127.0.0.2")

	if got := r.EffectiveBaseURL(req); got != "https://cdn.example.com" {
		t.Fatalf("trusted EffectiveBaseURL = %q, want https://cdn.example.com", got)
	}
	if got := r.ClientIP(req); got != "198.51.100.7" {
		t.Fatalf("trusted ClientIP = %q, want 198.51.100.7", got)
	}

	// Ambiguous/repeated forwarded headers appended by a proxy are ignored rather than picking attacker value.
	req.Header.Set("X-Forwarded-Host", "evil.example, cdn.example.com")
	req.Header.Set("X-Forwarded-Proto", "http, https")
	if got := r.EffectiveBaseURL(req); got != "http://s3.internal:9000" {
		t.Fatalf("ambiguous EffectiveBaseURL = %q, want http://s3.internal:9000", got)
	}

	// Explicit --public-url always takes precedence over trusted forwarded headers.
	rPub, err := server.NewProxyResolver([]string{"127.0.0.1/8"}, "https://public.example.com/")
	if err != nil {
		t.Fatalf("NewProxyResolver publicURL: %v", err)
	}
	if got := rPub.EffectiveBaseURL(req); got != "https://public.example.com" {
		t.Fatalf("publicURL EffectiveBaseURL = %q, want https://public.example.com", got)
	}
}

func TestAmbiguousForwardedHostSanitizedForControlPlane(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{PublicURL: "https://storage.example.test"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Trusted proxy appends storage.example.test after attacker's evil.example:
	// ambiguous X-Forwarded-Host is stripped so request keeps trusted Host 127.0.0.1:9000 instead of adopting evil.example.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("X-Forwarded-Host", "evil.example, storage.example.test")
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sanitized ambiguous X-Forwarded-Host status = %d, want 200", rec.Code)
	}
}

func TestRejectsOverlappingPublicURLSubdomainOfS3Domain(t *testing.T) {
	t.Parallel()

	if _, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{PublicURL: "https://console.s3.example.test", S3Domain: "s3.example.test"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}}); err == nil {
		t.Fatal("expected error when PublicURL is a subdomain of S3Domain")
	}
}

func TestShutdownTimeoutJoinsActiveRequestsBeforeReleasingLock(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	var lockStillHeldOnExit atomic.Bool
	var handlerFinished atomic.Bool

	dataDir := t.TempDir()
	lockPath := filepath.Join(dataDir, "db", "snowy.lock")

	slowS3 := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		// Keep running briefly after cancellation to prove ServeListener waits before releasing lock.
		time.Sleep(60 * time.Millisecond)
		if _, err := layout.AcquireLock(lockPath); errors.Is(err, layout.ErrLocked) {
			lockStillHeldOnExit.Store(true)
		}
		handlerFinished.Store(true)
		w.WriteHeader(http.StatusRequestTimeout)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := newTestServer(t, ctx, server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, HTTP: snowycfg.HTTPConfig{ShutdownTimeout: 40 * time.Millisecond}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, S3Handler: slowS3})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = srv.Close()
		t.Fatalf("net.Listen: %v", err)
	}

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.ServeListener(ctx, ln)
	}()

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		resp, reqErr := http.Get("http://" + ln.Addr().String() + "/bucket/slow-stream")
		if reqErr == nil {
			_ = resp.Body.Close()
		}
	}()

	<-started
	cancel()

	// Shutdown times out (40ms), forces cancelReqs + Close, and waits for handler to finish before releasing lock.
	if err := <-serveDone; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ServeListener err = %v, want context.DeadlineExceeded", err)
	}
	<-reqDone

	if !handlerFinished.Load() {
		t.Fatal("ServeListener returned before active HTTP handler finished")
	}
	if !lockStillHeldOnExit.Load() {
		t.Fatal("snowy.lock was released while active HTTP handler was still running")
	}

	// Lock MUST now be released after ServeListener returned.
	reacquired, err := layout.AcquireLock(lockPath)
	if err != nil {
		t.Fatalf("expected lock to be released after ServeListener returned: %v", err)
	}
	_ = reacquired.Release()
}

func TestProductionHostRejectionAndProbeBypass(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{PublicURL: "https://storage.example.test"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Control plane rejects untrusted Host.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://evil.example/snowy/api/v1/status", nil)
	req.RemoteAddr = "203.0.113.2:1234"
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("untrusted Host /snowy/api/v1/status = %d, want 400", rec.Code)
	}

	// Probes bypass TrustHosts so kubelet pod-IP scrapes succeed.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://10.244.0.15:9000/snowy/healthz", nil)
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pod-IP /snowy/healthz = %d, want 200", rec.Code)
	}
}

func TestAdvisoryLockBlocksConcurrentServerOnSameDBDir(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()

	srv1, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("first server.New: %v", err)
	}

	if _, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}); !errors.Is(err, layout.ErrLocked) {
		_ = srv1.Close()
		t.Fatalf("second server.New err = %v, want layout.ErrLocked", err)
	}

	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}

	srv2, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New after Close: %v", err)
	}
	_ = srv2.Close()
}

func TestTLSValidationAndHTTPSServing(t *testing.T) {
	t.Parallel()

	// Mismatched flags fail startup before binding.
	if _, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{TLSCert: "/nonexistent/cert.pem"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}}); err == nil {
		t.Fatal("expected error when --tls-cert is set without --tls-key")
	}
	if _, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{TLSKey: "/nonexistent/key.pem"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}}); err == nil {
		t.Fatal("expected error when --tls-key is set without --tls-cert")
	}

	certPath, keyPath, pool := generateSelfSignedCert(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := newTestServer(t, ctx, server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{TLSCert: certPath, TLSKey: keyPath}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New with TLS: %v", err)
	}
	if !srv.TLSEnabled() {
		t.Fatal("expected srv.TLSEnabled() == true")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(ctx, ln)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	resp, err := client.Get("https://" + ln.Addr().String() + "/snowy/healthz")
	if err != nil {
		cancel()
		if srvErr := <-done; srvErr != nil {
			t.Errorf("ServeListener: %v", srvErr)
		}
		t.Fatalf("HTTPS GET /snowy/healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS GET /snowy/healthz status = %d, want 200", resp.StatusCode)
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("expected TLS >= 1.2, got %+v", resp.TLS)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeListener shutdown: %v", err)
	}
}

func generateSelfSignedCert(t *testing.T) (string, string, *x509.CertPool) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certPath, keyPath, pool
}

func TestServerS3HandlerReceivesAppContextAndServices(t *testing.T) {
	t.Parallel()

	var seen []string
	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{S3Domain: "s3.example.test"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, S3Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		svc := services.From(r.Context())
		if svc == nil || svc.Store == nil {
			http.Error(w, "missing services.Store in S3 request context", http.StatusInternalServerError)
			return
		}
		n, dbErr := db.SelectOne[int](r.Context(), "SELECT 1")
		if dbErr != nil || n != 1 {
			http.Error(w, "db query failed in S3 request context", http.StatusInternalServerError)
			return
		}
		seen = append(seen, r.Host+r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}),
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Path-style S3 request with uncleaned path segments.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/mybucket/a//b/../c.txt", nil)
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("path-style S3 status = %d body=%q", rec.Code, rec.Body.String())
	}

	// Virtual-hosted S3 request.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://mybucket.s3.example.test/a//b.txt", nil)
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("virtual-hosted S3 status = %d body=%q", rec.Code, rec.Body.String())
	}

	if len(seen) != 2 || seen[0] != "127.0.0.1:9000/mybucket/a//b/../c.txt" || seen[1] != "mybucket.s3.example.test/a//b.txt" {
		t.Fatalf("unexpected raw host/path seen by S3Handler: %v", seen)
	}
}

func TestServerForwardsStorageAndQuotaConfig(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir(), DefaultBucketType: storage.StorageFiletree, MemoryMaxBytes: 64 << 20, DiskMaxBytes: 512 << 20, DiskMinFreeBytes: 16 << 20, DefaultBucketMaxBytes: 10 << 20, DefaultBucketMaxObjects: 250, MultipartTTL: 48 * time.Hour}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, AllowMemberBucketCreate: true}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	ctx := srv.App.Context(context.Background())
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil || svc.Quota == nil || svc.WriterGate == nil {
		t.Fatalf("expected wired services/store/quota/gate, got %+v", svc)
	}
	if svc.Storage.DefaultBucketType != storage.StorageFiletree ||
		!svc.Security.AllowMemberBucketCreate ||
		svc.Storage.DefaultBucketMaxBytes != 10<<20 ||
		svc.Storage.DefaultBucketMaxObjects != 250 ||
		svc.Storage.MultipartTTL != 48*time.Hour {
		t.Fatalf("unexpected forwarded service config: %+v", svc)
	}

	// Smoke-check Store can create buckets across all 3 kinds through the wired server App.
	for _, tc := range []struct {
		name string
		kind storage.StorageType
	}{
		{"wired-cas", storage.StorageCAS},
		{"wired-ft", storage.StorageFiletree},
		{"wired-mem", storage.StorageMemory},
	} {
		if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        tc.name,
			StorageType: tc.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", tc.name, err)
		}
	}
}

func TestServerS3ErrorXMLAndExpandedSubresources(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	queries := []string{
		"/snowy?uploadId=abc",
		"/snowy?partNumber=1",
		"/snowy?renameObject",
		"/snowy?max-parts=10",
		"/snowy?part-number-marker=2",
		"/snowy?response-content-type=text/plain",
		"/snowy?response-content-disposition=attachment",
	}

	for _, target := range queries {
		t.Run(target, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000"+target, nil)
			srv.Handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400", target, rec.Code)
			}
			var parsed struct {
				XMLName xml.Name `xml:"Error"`
				Code    string   `xml:"Code"`
				Message string   `xml:"Message"`
			}
			if err := xml.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
				t.Fatalf("GET %s invalid XML %q: %v", target, rec.Body.String(), err)
			}
			if parsed.Code != "InvalidBucketName" {
				t.Fatalf("GET %s Code = %q, want InvalidBucketName", target, parsed.Code)
			}
		})
	}
}

func TestServerStartupBootstrapDevEphemeralAdmin(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	var stderr bytes.Buffer

	srv, err := newTestServer(t, context.Background(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &stderr,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	out := stderr.String()
	const prefix = "Dev admin credentials: username=admin password="
	idx := strings.Index(out, prefix)
	if idx < 0 {
		_ = srv.Close()
		t.Fatalf("expected dev admin credentials on BootstrapStderr, got %q", out)
	}
	rawPass := strings.TrimSpace(strings.SplitN(out[idx+len(prefix):], "\n", 2)[0])
	if rawPass == "" {
		_ = srv.Close()
		t.Fatalf("empty dev admin password in %q", out)
	}

	ctx := srv.App.Context(context.Background())
	svc := services.From(ctx)
	if svc == nil || svc.S3SecretCodec == nil {
		_ = srv.Close()
		t.Fatal("expected S3SecretCodec to be initialized")
	}
	if svc.HasPersistentSecretKey || svc.S3SecretCodec.HasPersistentKey() {
		_ = srv.Close()
		t.Fatal("expected plain:-only S3SecretCodec when no persistent SecretKey is set")
	}

	user, err := model.Query[models.User]().WhereEq("username", "admin").First(ctx)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("query admin user: %v", err)
	}
	if user.Kind != models.KindHuman || user.Role != models.RoleAdmin || user.Password == nil {
		_ = srv.Close()
		t.Fatalf("unexpected dev admin user: %+v", user)
	}
	if !hash.From(ctx).CheckLogin(rawPass, *user.Password) {
		_ = srv.Close()
		t.Fatal("printed dev admin password did not match stored bcrypt hash")
	}
	origHash := *user.Password

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	// Restarting against the same DataDir must be a clean no-op without printing or rotating credentials.
	var stderr2 bytes.Buffer
	srv2, err := newTestServer(t, context.Background(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &stderr2,
	})
	if err != nil {
		t.Fatalf("restart server.New: %v", err)
	}
	defer func() { _ = srv2.Close() }()

	if stderr2.Len() != 0 {
		t.Fatalf("expected no dev credentials printed on restart, got %q", stderr2.String())
	}
	user2, err := model.Query[models.User]().WhereEq("username", "admin").First(srv2.App.Context(context.Background()))
	if err != nil {
		t.Fatalf("query admin user after restart: %v", err)
	}
	if user2.Password == nil || *user2.Password != origHash {
		t.Fatal("expected dev admin password hash to remain unchanged across restart")
	}
}

func TestServerStartupBootstrapDeclarativeAdminAndIdempotentRestart(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	var stderr bytes.Buffer

	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: "hex:" + strings.Repeat("ab", 32), BootstrapAdminUsername: "ops-admin", BootstrapAdminPassword: "super-secret-password"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &stderr})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	if stderr.Len() != 0 {
		_ = srv.Close()
		t.Fatalf("expected empty BootstrapStderr for declarative bootstrap, got %q", stderr.String())
	}

	ctx := srv.App.Context(context.Background())
	svc := services.From(ctx)
	if svc == nil || !svc.HasPersistentSecretKey || svc.S3SecretCodec == nil || !svc.S3SecretCodec.HasPersistentKey() {
		_ = srv.Close()
		t.Fatal("expected encv1: S3SecretCodec when persistent SecretKey is configured")
	}

	user, err := model.Query[models.User]().WhereEq("username", "ops-admin").First(ctx)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("query ops-admin: %v", err)
	}
	if user.Kind != models.KindHuman || user.Role != models.RoleAdmin || user.Password == nil {
		_ = srv.Close()
		t.Fatalf("unexpected declarative admin user: %+v", user)
	}
	if !hash.From(ctx).CheckLogin("super-secret-password", *user.Password) {
		_ = srv.Close()
		t.Fatal("declarative password did not match stored hash")
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	// Restarting with different declarative bootstrap credentials must NOT overwrite or add users.
	srv2, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: "hex:" + strings.Repeat("ab", 32), BootstrapAdminUsername: "other-admin", BootstrapAdminPassword: "different-password"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &stderr})
	if err != nil {
		t.Fatalf("restart server.New: %v", err)
	}
	defer func() { _ = srv2.Close() }()

	ctx2 := srv2.App.Context(context.Background())
	count, err := db.Table("users").Count(ctx2)
	if err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 1 {
		t.Fatalf("users count = %d, want 1", count)
	}
	sameUser, err := model.Query[models.User]().WhereEq("username", "ops-admin").First(ctx2)
	if err != nil {
		t.Fatalf("query ops-admin after restart: %v", err)
	}
	if sameUser.Password == nil || !hash.From(ctx2).CheckLogin("super-secret-password", *sameUser.Password) {
		t.Fatal("existing admin password was unexpectedly modified on restart")
	}
}

func TestServerStartupBootstrapProductionSetupToken(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	var stderr bytes.Buffer

	srv, err := newTestServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &stderr,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	out := strings.TrimSpace(stderr.String())
	var notice struct {
		Level      string `json:"level"`
		Msg        string `json:"msg"`
		SetupToken string `json:"setup_token"`
	}
	if err := json.Unmarshal([]byte(out), &notice); err != nil {
		_ = srv.Close()
		t.Fatalf("expected structured JSON setup token notice in production default json mode, got %q (err=%v)", out, err)
	}
	if !strings.HasPrefix(notice.SetupToken, "snowy_setup_") {
		_ = srv.Close()
		t.Fatalf("expected snowy_setup_ token in BootstrapStderr JSON, got %q", out)
	}

	ctx := srv.App.Context(context.Background())
	userCount, err := db.Table("users").Count(ctx)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("count users: %v", err)
	}
	if userCount != 0 {
		_ = srv.Close()
		t.Fatalf("users count = %d, want 0 before bootstrap redemption", userCount)
	}

	bootCount, err := db.Table("server_bootstrap").WhereNull("consumed_at").Count(ctx)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("count server_bootstrap: %v", err)
	}
	if bootCount != 1 {
		_ = srv.Close()
		t.Fatalf("unconsumed server_bootstrap count = %d, want 1", bootCount)
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	// Partial declarative config fails startup and releases snowy.lock cleanly.
	if _, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "ops-admin"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}); err == nil {
		t.Fatal("expected error for partial declarative bootstrap config")
	}

	lock, err := layout.AcquireLock(filepath.Join(dataDir, "db", "snowy.lock"))
	if err != nil {
		t.Fatalf("expected lock to be released on startup bootstrap failure: %v", err)
	}
	_ = lock.Release()
}

func TestServerMetricsEndpointRBACTrustHostsBypassAndBucketPruning(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{PublicURL: "https://storage.example.test"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "ops-admin", BootstrapAdminPassword: "super-secret-password"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{MetricsPublic: false, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Hit probe and S3 planes so HTTP plane metrics are populated.
	probeRec := doServerReq(srv, http.MethodGet, "http://10.244.0.15:9000/snowy/healthz", "", nil)
	if probeRec.Code != http.StatusOK {
		t.Fatalf("GET /snowy/healthz = %d, want 200", probeRec.Code)
	}
	s3Rec := doServerReq(srv, http.MethodGet, "http://127.0.0.1:9000/", "", nil)
	if s3Rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned GET / = %d, want 403", s3Rec.Code)
	}

	// SigV4 GET /snowy/metrics still rejects reserved bucket name 'snowy' as 400 InvalidBucketName XML.
	sigRec := httptest.NewRecorder()
	sigReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/metrics", nil)
	sigReq.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=abc/20261206/us-east-1/s3/aws4_request")
	srv.Handler.ServeHTTP(sigRec, sigReq)
	if sigRec.Code != http.StatusBadRequest || !strings.Contains(sigRec.Body.String(), "<Code>InvalidBucketName</Code>") {
		t.Fatalf("SigV4 GET /snowy/metrics = %d %q, want 400 InvalidBucketName", sigRec.Code, sigRec.Body.String())
	}

	adminToken := loginServerAdmin(t, srv, "ops-admin", "super-secret-password")
	auditorToken := createServerUserAndToken(t, srv, adminToken, "sec-auditor", "auditor")
	memberToken := createServerUserAndToken(t, srv, adminToken, "dev-member", "member")

	// /snowy/metrics bypasses TrustHosts (pod-IP Host) and enforces 401/403/200 RBAC.
	unauthRec := doServerReq(srv, http.MethodGet, "http://10.244.0.15:9000/snowy/metrics", "", nil)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated pod-IP GET /snowy/metrics = %d, want 401", unauthRec.Code)
	}
	memberRec := doServerReq(srv, http.MethodGet, "http://10.244.0.15:9000/snowy/metrics", memberToken, nil)
	if memberRec.Code != http.StatusForbidden {
		t.Fatalf("member pod-IP GET /snowy/metrics = %d, want 403", memberRec.Code)
	}

	// Create a bucket via Control Plane, verify scrape exposes it, then delete it and verify pruning.
	createRec := doServerReq(srv, http.MethodPost, "http://127.0.0.1:9000/snowy/api/v1/buckets", adminToken, map[string]any{
		"name":         "metrics-prune-test",
		"storage_type": "memory",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /snowy/api/v1/buckets = %d %s, want 201", createRec.Code, createRec.Body.String())
	}

	auditorRec := doServerReq(srv, http.MethodGet, "http://10.244.0.15:9000/snowy/metrics", auditorToken, nil)
	if auditorRec.Code != http.StatusOK {
		t.Fatalf("auditor pod-IP GET /snowy/metrics = %d %s, want 200", auditorRec.Code, auditorRec.Body.String())
	}
	scrape1 := auditorRec.Body.String()
	for _, want := range []string{
		"go_goroutines ",
		`snowy_bucket_logical_bytes{bucket="metrics-prune-test",storage_type="memory"} 0`,
		`snowy_http_requests_total{method="GET",plane="probe",status_class="2xx"} 1`,
		`snowy_http_requests_total{method="GET",plane="s3",status_class="4xx"} `,
		`snowy_http_requests_total{method="POST",plane="control",status_class="2xx"} `,
		`snowy_http_requests_total{method="GET",plane="metrics",status_class="4xx"} 2`,
	} {
		if !strings.Contains(scrape1, want) {
			t.Errorf("metrics scrape missing %q\n%s", want, scrape1)
		}
	}

	delRec := doServerReq(srv, http.MethodDelete, "http://127.0.0.1:9000/snowy/api/v1/buckets/metrics-prune-test", adminToken, nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /snowy/api/v1/buckets/metrics-prune-test = %d %s, want 204", delRec.Code, delRec.Body.String())
	}

	// Verify immediate pruning on srv.Metrics before any new RefreshBuckets call.
	var directBuf bytes.Buffer
	if err := srv.Metrics.WritePrometheus(&directBuf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	if strings.Contains(directBuf.String(), "metrics-prune-test") {
		t.Fatalf("deleted bucket series still present in srv.Metrics immediately after DELETE:\n%s", directBuf.String())
	}

	// Verify MetricsPublic: true serves unauthenticated pod-IP scrapes with 200 OK.
	pubSrv, err := newTestServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{PublicURL: "https://storage.example.test"}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{MetricsPublic: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("newTestServer(t, MetricsPublic): %v", err)
	}
	t.Cleanup(func() { _ = pubSrv.Close() })

	pubRec := doServerReq(pubSrv, http.MethodGet, "http://10.244.0.15:9000/snowy/metrics", "", nil)
	if pubRec.Code != http.StatusOK || !strings.Contains(pubRec.Body.String(), "go_goroutines ") {
		t.Fatalf("public pod-IP GET /snowy/metrics = %d, want 200 Prometheus output", pubRec.Code)
	}
}

func TestServerForwardsMaintenanceAndBackupConfig(t *testing.T) {
	t.Parallel()

	srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1, ScrubberInterval: 12 * time.Hour, ScrubberBudgetBytesPerSec: 1024 * 1024, BackupInterval: 6 * time.Hour, BackupRetention: 5}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	svc := services.From(srv.App.Context(context.Background()))
	if svc == nil || svc.Sweeper == nil || svc.Scrubber == nil || svc.Backups == nil {
		t.Fatalf("expected wired maintenance and backup services, got %+v", svc)
	}
	if svc.Maintenance.ScrubberInterval != 12*time.Hour ||
		svc.Maintenance.ScrubberBudgetBytesPerSec != 1024*1024 ||
		svc.Maintenance.BackupInterval != 6*time.Hour ||
		svc.Maintenance.BackupRetention != 5 ||
		svc.Backups.Retention() != 5 ||
		!svc.ScheduledBackupsEnabled() {
		t.Fatalf("unexpected maintenance/backup service config: %+v", svc)
	}
}

func TestServerStartupSweepsPreBootOrphans(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()

	// Seed an initial server with a persisted filetree bucket, then close it to simulate a prior run.
	srv1, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("initial server.New: %v", err)
	}
	dirs := srv1.Dirs
	ctx1 := srv1.App.Context(context.Background())
	if _, err := services.From(ctx1).Store.CreateBucket(ctx1, storage.CreateBucketInput{
		Name:        "preboot-ft",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		_ = srv1.Close()
		t.Fatalf("CreateBucket(preboot-ft): %v", err)
	}
	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}

	preBoot := time.Now().Add(-2 * time.Hour)
	casStaleTmp := filepath.Join(dirs.CASStagingDir(), "crash-put.tmp")
	orphanSum := sha256.Sum256([]byte("pre-boot-orphan-blob"))
	orphanHex := hex.EncodeToString(orphanSum[:])
	casOrphanBlob := filepath.Join(dirs.CASBlobsDir(), orphanHex[:2], orphanHex)
	ftStaleTmp := filepath.Join(dirs.BucketsDir, "preboot-ft", ".snowy-staging", "crash.tmp")

	for _, f := range []struct {
		path string
		mode os.FileMode
	}{
		{casStaleTmp, layout.FileMode},
		{casOrphanBlob, 0o444},
		{ftStaleTmp, layout.FileMode},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), layout.DirMode); err != nil {
			t.Fatalf("MkdirAll(%s): %v", f.path, err)
		}
		if err := os.WriteFile(f.path, []byte("orphan"), layout.FileMode); err != nil {
			t.Fatalf("WriteFile(%s): %v", f.path, err)
		}
		if err := os.Chtimes(f.path, preBoot, preBoot); err != nil {
			t.Fatalf("Chtimes(%s): %v", f.path, err)
		}
		if err := os.Chmod(f.path, f.mode); err != nil {
			t.Fatalf("Chmod(%s): %v", f.path, err)
		}
	}

	srv2, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("restart server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv2.Close() })

	for _, gone := range []string{casStaleTmp, casOrphanBlob, ftStaleTmp} {
		if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected startup sweep to remove pre-boot orphan %s, stat err = %v", gone, err)
		}
	}
}

func TestServerGracefulShutdownBackupProductionVsDev(t *testing.T) {
	t.Parallel()

	t.Run("production shutdown creates verified sqlite snapshot", func(t *testing.T) {
		dataDir := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		srv, err := server.New(ctx, server.Config{

			Dev: false, Storage: snowycfg.StorageConfig{DataDir: dataDir}, HTTP: snowycfg.HTTPConfig{ShutdownBackupTimeout: 5 * time.Second}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1, BackupRetention: 3}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		})
		if err != nil {
			t.Fatalf("server.New(prod): %v", err)
		}

		// Persist a bucket so the shutdown snapshot carries real schema + data.
		svc := services.From(srv.App.Context(ctx))
		if _, err := svc.Store.CreateBucket(srv.App.Context(ctx), storage.CreateBucketInput{
			Name:        "shutdown-check",
			StorageType: storage.StorageCAS,
		}); err != nil {
			_ = srv.Close()
			t.Fatalf("CreateBucket: %v", err)
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			_ = srv.Close()
			t.Fatalf("net.Listen: %v", err)
		}

		done := make(chan error, 1)
		go func() {
			done <- srv.ServeListener(ctx, ln)
		}()

		resp, err := http.Get("http://" + ln.Addr().String() + "/snowy/healthz")
		if err != nil {
			cancel()
			if srvErr := <-done; srvErr != nil {
				t.Errorf("ServeListener: %v", srvErr)
			}
			t.Fatalf("GET /snowy/healthz: %v", err)
		}
		_ = resp.Body.Close()

		cancel()
		if err := <-done; err != nil {
			t.Fatalf("ServeListener(prod) shutdown: %v", err)
		}

		entries, err := os.ReadDir(srv.Dirs.BackupDir)
		if err != nil {
			t.Fatalf("ReadDir(BackupDir): %v", err)
		}
		var snapName string
		for _, e := range entries {
			if backups.ValidFilename(e.Name()) {
				snapName = e.Name()
			}
		}
		if snapName == "" {
			t.Fatalf("expected production shutdown to create a valid backup snapshot in %s, entries=%v", srv.Dirs.BackupDir, entries)
		}

		snapDB, err := sql.Open("sqlite", filepath.Join(srv.Dirs.BackupDir, snapName))
		if err != nil {
			t.Fatalf("sql.Open shutdown backup: %v", err)
		}
		defer func() { _ = snapDB.Close() }()

		var integrity string
		if err := snapDB.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
			t.Fatalf("shutdown backup integrity_check = (%q, %v), want ok", integrity, err)
		}
		var bktCount int
		if err := snapDB.QueryRow("SELECT COUNT(*) FROM buckets WHERE name = 'shutdown-check'").Scan(&bktCount); err != nil || bktCount != 1 {
			t.Fatalf("shutdown backup bucket count = (%d, %v), want 1", bktCount, err)
		}
	})

	t.Run("dev mode shutdown skips backup snapshot", func(t *testing.T) {
		dataDir := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		srv, err := server.New(ctx, server.Config{

			Dev: true, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1, BackupRetention: 3}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		})
		if err != nil {
			t.Fatalf("server.New(dev): %v", err)
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			_ = srv.Close()
			t.Fatalf("net.Listen: %v", err)
		}

		done := make(chan error, 1)
		go func() {
			done <- srv.ServeListener(ctx, ln)
		}()

		resp, err := http.Get("http://" + ln.Addr().String() + "/snowy/healthz")
		if err != nil {
			cancel()
			if srvErr := <-done; srvErr != nil {
				t.Errorf("ServeListener: %v", srvErr)
			}
			t.Fatalf("GET /snowy/healthz: %v", err)
		}
		_ = resp.Body.Close()

		cancel()
		if err := <-done; err != nil {
			t.Fatalf("ServeListener(dev) shutdown: %v", err)
		}

		entries, err := os.ReadDir(srv.Dirs.BackupDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadDir(BackupDir): %v", err)
		}
		for _, e := range entries {
			if backups.ValidFilename(e.Name()) {
				t.Fatalf("expected --dev shutdown to skip backup snapshot, found %s", e.Name())
			}
		}
	})
}

func TestServerWatchFailFastValidation(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()

	// Seed a CAS bucket so we can verify explicit --watch rejects non-filetree buckets.
	seedSrv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	if err != nil {
		t.Fatalf("seed server.New: %v", err)
	}
	seedCtx := seedSrv.App.Context(context.Background())
	if _, err := services.From(seedCtx).Store.CreateBucket(seedCtx, storage.CreateBucketInput{
		Name:        "cas-only",
		StorageType: storage.StorageCAS,
	}); err != nil {
		_ = seedSrv.Close()
		t.Fatalf("CreateBucket(cas-only): %v", err)
	}
	if err := seedSrv.Close(); err != nil {
		t.Fatalf("seedSrv.Close: %v", err)
	}

	cases := []struct {
		name      string
		watchSpec string
		wantErr   error
	}{
		{"invalid wildcard mix", "*,cas-only", watch.ErrInvalidWatchSpec},
		{"missing target bucket", "does-not-exist", watch.ErrWatchTargetNotFound},
		{"non-filetree target bucket", "cas-only", watch.ErrWatchTargetNotFiletree},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := newTestServer(t, context.Background(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{Watch: tc.watchSpec, WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
			if err == nil {
				_ = srv.Close()
				t.Fatalf("newTestServer(t, Watch=%q) unexpectedly succeeded", tc.watchSpec)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("newTestServer(t, Watch=%q) err = %v, want %v", tc.watchSpec, err, tc.wantErr)
			}
		})
	}

	// Verify advisory lock was released after every failed startup.
	lockPath := filepath.Join(dataDir, "db", "snowy.lock")
	lock, err := layout.AcquireLock(lockPath)
	if err != nil {
		t.Fatalf("expected lock released after failed watch validation: %v", err)
	}
	_ = lock.Release()
}

func TestServerLiveWatchIndexesDroppedAndDynamicBucketFiles(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()

	// Seed an initial server with a persisted filetree bucket and drop an out-of-band file while stopped.
	seedSrv, err := newTestServer(t, context.Background(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "watchadmin", BootstrapAdminPassword: "watch-secret-pass"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("seed server.New: %v", err)
	}
	seedCtx := seedSrv.App.Context(context.Background())
	if _, err := services.From(seedCtx).Store.CreateBucket(seedCtx, storage.CreateBucketInput{
		Name:        "photos",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		_ = seedSrv.Close()
		t.Fatalf("CreateBucket(photos): %v", err)
	}
	prebootPath := filepath.Join(seedSrv.Dirs.BucketsDir, "photos", "preboot.txt")
	if err := os.WriteFile(prebootPath, []byte("preboot-payload"), layout.FileMode); err != nil {
		_ = seedSrv.Close()
		t.Fatalf("write preboot.txt: %v", err)
	}
	if err := seedSrv.Close(); err != nil {
		t.Fatalf("seedSrv.Close: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := newTestServer(t, ctx, server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{Watch: "*", WatchDebounce: 40 * time.Millisecond, WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("watch server.New: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = srv.Close()
		t.Fatalf("net.Listen: %v", err)
	}

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.ServeListener(ctx, ln)
	}()

	appCtx := srv.App.Context(ctx)
	svc := services.From(appCtx)

	waitForCondition(t, 10*time.Second, "initial catch-up scan indexes preboot.txt", func() bool {
		obj, headErr := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "photos", Key: "preboot.txt"})
		return headErr == nil && obj.Size == int64(len("preboot-payload"))
	})

	// Drop a new nested file out-of-band while live; verify debounced watcher indexes it.
	nestedDir := filepath.Join(srv.Dirs.BucketsDir, "photos", "2026")
	if err := os.MkdirAll(nestedDir, layout.DirMode); err != nil {
		t.Fatalf("MkdirAll nested: %v", err)
	}
	tripPath := filepath.Join(nestedDir, "trip.jpg")
	tripBytes := []byte("fake-jpeg-bytes-for-watch-test")
	if err := os.WriteFile(tripPath, tripBytes, layout.FileMode); err != nil {
		t.Fatalf("WriteFile trip.jpg: %v", err)
	}

	waitForCondition(t, 10*time.Second, "live watch indexes nested 2026/trip.jpg", func() bool {
		obj, headErr := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "photos", Key: "2026/trip.jpg"})
		return headErr == nil && obj.Size == int64(len(tripBytes)) && strings.HasPrefix(obj.ContentType, "image/jpeg")
	})

	// Delete out-of-band file; verify watcher prunes it from SQLite.
	if err := os.Remove(tripPath); err != nil {
		t.Fatalf("Remove trip.jpg: %v", err)
	}
	waitForCondition(t, 10*time.Second, "live watch prunes deleted 2026/trip.jpg", func() bool {
		_, headErr := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "photos", Key: "2026/trip.jpg"})
		return errors.Is(headErr, storage.ErrNoSuchKey)
	})

	// Create a new filetree bucket at runtime via Control Plane; verify --watch * attaches dynamically.
	adminToken := loginServerAdmin(t, srv, "watchadmin", "watch-secret-pass")
	createRec := doServerReq(srv, http.MethodPost, "http://127.0.0.1:9000/snowy/api/v1/buckets", adminToken, map[string]any{
		"name":         "media",
		"storage_type": "filetree",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /snowy/api/v1/buckets(media) = %d %s, want 201", createRec.Code, createRec.Body.String())
	}

	clipPath := filepath.Join(srv.Dirs.BucketsDir, "media", "clip.txt")
	if err := os.WriteFile(clipPath, []byte("dynamic-bucket-clip"), layout.FileMode); err != nil {
		t.Fatalf("WriteFile clip.txt: %v", err)
	}
	waitForCondition(t, 10*time.Second, "dynamic watch attaches and indexes media/clip.txt", func() bool {
		obj, headErr := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "media", Key: "clip.txt"})
		return headErr == nil && obj.Size == int64(len("dynamic-bucket-clip"))
	})

	// Delete object + bucket via Control Plane and verify watcher detaches cleanly.
	if _, err := svc.Store.DeleteObject(appCtx, storage.DeleteObjectInput{Bucket: "media", Key: "clip.txt"}); err != nil {
		t.Fatalf("DeleteObject(media/clip.txt): %v", err)
	}
	delRec := doServerReq(srv, http.MethodDelete, "http://127.0.0.1:9000/snowy/api/v1/buckets/media", adminToken, nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /snowy/api/v1/buckets/media = %d %s, want 204", delRec.Code, delRec.Body.String())
	}

	cancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("ServeListener(watch) shutdown: %v", err)
	}
}

func TestServerServeListenerClosesListenerWhenWatcherStartFailsOrCanceled(t *testing.T) {
	t.Parallel()

	t.Run("watcher start error closes listener and releases lock", func(t *testing.T) {
		dataDir := t.TempDir()

		seedSrv, err := newTestServer(t, context.Background(), server.Config{

			Dev: true, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		})
		if err != nil {
			t.Fatalf("seed server.New: %v", err)
		}
		seedCtx := seedSrv.App.Context(context.Background())
		if _, err := services.From(seedCtx).Store.CreateBucket(seedCtx, storage.CreateBucketInput{
			Name:        "broken-ft",
			StorageType: storage.StorageFiletree,
		}); err != nil {
			_ = seedSrv.Close()
			t.Fatalf("CreateBucket: %v", err)
		}
		bucketPath := filepath.Join(seedSrv.Dirs.BucketsDir, "broken-ft")
		if err := seedSrv.Close(); err != nil {
			t.Fatalf("seedSrv.Close: %v", err)
		}

		// Replace bucket directory with a regular file so watcher.Start fails after server.New succeeds.
		if err := os.RemoveAll(bucketPath); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
		if err := os.WriteFile(bucketPath, []byte("not-a-dir"), layout.FileMode); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		srv, err := newTestServer(t, context.Background(), server.Config{

			Dev: true, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{Watch: "broken-ft", WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			_ = srv.Close()
			t.Fatalf("net.Listen: %v", err)
		}

		if err := srv.ServeListener(context.Background(), ln); err == nil {
			t.Fatal("expected ServeListener error when watcher.Start fails")
		}
		// Listener must already be closed.
		if _, acceptErr := ln.Accept(); !errors.Is(acceptErr, net.ErrClosed) {
			t.Fatalf("expected closed listener after watcher.Start failure, Accept err = %v", acceptErr)
		}
		// Lock must be released.
		lock, err := layout.AcquireLock(filepath.Join(dataDir, "db", "snowy.lock"))
		if err != nil {
			t.Fatalf("expected lock released after watcher.Start failure: %v", err)
		}
		_ = lock.Release()
	})

	t.Run("canceled context aborts watcher start cleanly and closes listener", func(t *testing.T) {
		dataDir := t.TempDir()
		srv, err := newTestServer(t, context.Background(), server.Config{

			Dev: true, Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{Watch: "*", WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			_ = srv.Close()
			t.Fatalf("net.Listen: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if err := srv.ServeListener(ctx, ln); err != nil {
			t.Fatalf("ServeListener with canceled ctx = %v, want nil", err)
		}
		if _, acceptErr := ln.Accept(); !errors.Is(acceptErr, net.ErrClosed) {
			t.Fatalf("expected closed listener after canceled watcher.Start, Accept err = %v", acceptErr)
		}
	})
}

func TestServerCloseClosesIdleWebhookConnections(t *testing.T) {
	t.Parallel()

	var idleConns, closedConns atomic.Int32
	receiver := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	receiver.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateIdle:
			idleConns.Add(1)
		case http.StateClosed:
			closedConns.Add(1)
		case http.StateNew, http.StateActive, http.StateHijacked:
		}
	}
	receiver.Start()
	defer receiver.Close()

	srv, err := newTestServer(t, t.Context(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	svc := services.From(srv.App.Context(t.Context()))
	if svc == nil || svc.WebhookClient == nil {
		_ = srv.Close()
		t.Fatal("expected initialized WebhookClient in services")
	}

	if _, err := svc.WebhookClient.Post(t.Context(), webhook.Request{
		URL:  receiver.URL + "/keepalive",
		Body: []byte(`{"ok":true}`),
	}); err != nil {
		_ = srv.Close()
		t.Fatalf("WebhookClient.Post: %v", err)
	}

	waitForCondition(t, 5*time.Second, "webhook keep-alive connection to become idle", func() bool {
		return idleConns.Load() >= 1
	})
	if closedConns.Load() != 0 {
		_ = srv.Close()
		t.Fatalf("expected keep-alive connection to stay open while server runs, closed=%d", closedConns.Load())
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close(): %v", err)
	}

	waitForCondition(t, 5*time.Second, "idle webhook connection to close on Server.Close", func() bool {
		return closedConns.Load() >= 1
	})
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func doServerReq(srv *server.Server, method, target, bearerToken string, body any) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

func loginServerAdmin(t *testing.T, srv *server.Server, username, password string) string {
	t.Helper()
	rec := doServerReq(srv, http.MethodPost, "http://127.0.0.1:9000/snowy/api/v1/login", "", map[string]any{
		"username": username,
		"password": password,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /snowy/api/v1/login = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("decode login token: %v (body=%s)", err, rec.Body.String())
	}
	return out.Token
}

func createServerUserAndToken(t *testing.T, srv *server.Server, adminToken, username, role string) string {
	t.Helper()
	userRec := doServerReq(srv, http.MethodPost, "http://127.0.0.1:9000/snowy/api/v1/users", adminToken, map[string]any{
		"username": username,
		"kind":     "service",
		"role":     role,
	})
	if userRec.Code != http.StatusCreated {
		t.Fatalf("POST /snowy/api/v1/users(%s) = %d %s, want 201", username, userRec.Code, userRec.Body.String())
	}
	tokRec := doServerReq(srv, http.MethodPost, "http://127.0.0.1:9000/snowy/api/v1/auth/tokens", adminToken, map[string]any{
		"name": username + "-tok",
		"user": username,
	})
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("POST /snowy/api/v1/auth/tokens(%s) = %d %s, want 201", username, tokRec.Code, tokRec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("decode api token for %s: %v (body=%s)", username, err, tokRec.Body.String())
	}
	return out.Token
}

func TestCleanShutdownCheckpointsWALForOfflineCopy(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	srv, err := newTestServer(t, context.Background(), server.Config{
		Storage: snowycfg.StorageConfig{DataDir: dataDir},
		Maintenance: snowycfg.MaintenanceConfig{
			DisableBackgroundWorkers: true,
			DisableShutdownBackup:    true,
		},
		Telemetry: snowycfg.TelemetryConfig{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	ctx := srv.App.Context(context.Background())
	// Disable auto-checkpoint so writes accumulate strictly in the WAL until clean shutdown!
	if _, err := db.Exec(ctx, "PRAGMA wal_autocheckpoint = 0"); err != nil {
		_ = srv.Close()
		t.Fatalf("disable wal_autocheckpoint: %v", err)
	}
	svc := services.From(ctx)
	if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "wal-hygiene-bucket",
		StorageType: storage.StorageCAS,
	}); err != nil {
		_ = srv.Close()
		t.Fatalf("CreateBucket: %v", err)
	}

	// Confirm uncommitted WAL frames currently exist on disk before clean stop.
	walBefore, err := os.ReadFile(srv.Dirs.DBPath() + "-wal")
	if err != nil || len(walBefore) == 0 {
		_ = srv.Close()
		t.Fatalf("expected non-empty -wal before shutdown, err=%v len=%d", err, len(walBefore))
	}

	// Run full ServeListener clean shutdown sequence (cancel context -> drain -> checkpoint -> close -> unlock).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = srv.Close()
		t.Fatalf("net.Listen: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(runCtx, ln)
	}()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeListener clean shutdown: %v", err)
	}

	// After clean shutdown, -wal must be absent or 0 bytes.
	if info, statErr := os.Stat(srv.Dirs.DBPath() + "-wal"); statErr == nil && info.Size() != 0 {
		t.Fatalf("expected -wal truncated or removed after clean shutdown, got size %d", info.Size())
	}

	// Copy ONLY snowy.sqlite (no -wal/-shm) to an isolated temp directory and verify the bucket survived!
	offlineCopy := filepath.Join(t.TempDir(), "offline-copy.sqlite")
	rawDB, err := os.ReadFile(srv.Dirs.DBPath())
	if err != nil {
		t.Fatalf("read snowy.sqlite: %v", err)
	}
	if err := os.WriteFile(offlineCopy, rawDB, 0o600); err != nil {
		t.Fatalf("write offline copy: %v", err)
	}

	checkDB, err := sql.Open("sqlite", offlineCopy)
	if err != nil {
		t.Fatalf("open offline copy: %v", err)
	}
	defer func() { _ = checkDB.Close() }()

	var count int
	if err := checkDB.QueryRow("SELECT COUNT(*) FROM buckets WHERE name = 'wal-hygiene-bucket'").Scan(&count); err != nil {
		t.Fatalf("query offline copy: %v", err)
	}
	if count != 1 {
		t.Fatalf("offline copy bucket count = %d, want 1 (WAL frames lost on shutdown)", count)
	}
}

func TestServerRejectsUnsupportedLayoutVersion(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, layout.VersionMarkerFile), []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write v2 marker: %v", err)
	}

	_, err := newTestServer(t, context.Background(), server.Config{
		Storage: snowycfg.StorageConfig{DataDir: dataDir},
		Telemetry: snowycfg.TelemetryConfig{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
	})
	if !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("server.New with v2 layout marker err = %v, want ErrUnsupportedLayoutVersion", err)
	}
}
