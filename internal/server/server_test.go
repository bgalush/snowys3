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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/internal/backups"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func writeSelfSignedCertPair(t *testing.T, dir string, serial int64, hosts ...string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1", "localhost"}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}

	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certPath, keyPath, pool
}

func serveHandlerReq(h http.Handler, method, target string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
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

func assertListenerClosed(t *testing.T, ln net.Listener) {
	t.Helper()
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected closed listener, Accept err = %v", err)
	}
}

func assertLockReleased(t *testing.T, dataDir string) {
	t.Helper()
	lock, err := layout.AcquireLock(filepath.Join(dataDir, "db", "snowy.lock"))
	if err != nil {
		t.Fatalf("expected lock released in %s: %v", dataDir, err)
	}
	_ = lock.Release()
}

func serveHealthzAndShutdown(t *testing.T, srv *server.Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = srv.Close()
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- srv.ServeListener(ctx, ln) }()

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
		t.Fatalf("ServeListener shutdown: %v", err)
	}
}

func TestServerSinglePortRoutingAndEnvIsolation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://invalid:invalid@127.0.0.1:1/nonexistent")
	t.Setenv("APP_KEY", "not-a-valid-key")
	t.Setenv("QUEUE_CONNECTION", "redis")

	srv := tests.StartServer(t, tests.WithWorkerConcurrency(2))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeListener(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("ServeListener shutdown: %v", err)
		}
	}()

	baseURL := "http://" + ln.Addr().String()
	for _, tc := range []struct {
		path, wantSubstr string
	}{
		{"/snowy/healthz", ""},
		{"/snowy/readyz", ""},
		{"/snowy/api/v1/status", `"status":"ok"`},
	} {
		resp, err := http.Get(baseURL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || (tc.wantSubstr != "" && !strings.Contains(string(body), tc.wantSubstr)) {
			t.Fatalf("GET %s = %d %s", tc.path, resp.StatusCode, body)
		}
	}
}

func TestReadyzFailsWhenDatabaseClosed(t *testing.T) {
	t.Parallel()
	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1))
	if err := srv.App.Close(); err != nil {
		t.Fatalf("App.Close: %v", err)
	}
	if rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://127.0.0.1:9000/snowy/readyz", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /snowy/readyz after Close = %d, want 503", rec.Code)
	}
}

func TestRawPathPreservationNoServeMuxRedirects(t *testing.T) {
	t.Parallel()

	var seenPaths []string
	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
		cfg.S3Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenPaths = append(seenPaths, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		})
	}))

	cases := []struct {
		method, path string
	}{
		{http.MethodPut, "/data/a//b.txt"},
		{http.MethodGet, "/data/a//b.txt"},
		{http.MethodGet, "/data/a/../b.txt"},
		{http.MethodGet, "/data/./b.txt"},
	}
	for _, tc := range cases {
		rec := serveHandlerReq(srv.Handler, tc.method, "http://127.0.0.1:9000"+tc.path, nil)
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
	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1))

	const sigV4 = "AWS4-HMAC-SHA256 Credential=abc/20261206/us-east-1/s3/aws4_request"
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
		{"SigV4 GET /snowy", http.MethodGet, "/snowy", sigV4, "text/html", http.StatusBadRequest, true, false},
		{"SigV4 GET /snowy/key", http.MethodGet, "/snowy/key", sigV4, "", http.StatusBadRequest, true, false},
		{"Presigned GET /snowy", http.MethodGet, "/snowy?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef", "", "text/html", http.StatusBadRequest, true, false},
		{"Unsigned ListObjects v1 prefix /snowy", http.MethodGet, "/snowy?prefix=a", "", "", http.StatusBadRequest, true, false},
		{"Unsigned ListObjects v1 x-id /snowy", http.MethodGet, "/snowy?x-id=ListObjects", "", "", http.StatusBadRequest, true, false},
		{"Unsigned ListObjects v2 /snowy", http.MethodGet, "/snowy?list-type=2", "", "", http.StatusBadRequest, true, false},
		{"Browser GET /snowy", http.MethodGet, "/snowy", "", "text/html", http.StatusOK, false, false},
		{"API GET /snowy/api/v1/status", http.MethodGet, "/snowy/api/v1/status", "", "application/json", http.StatusOK, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hdrs := map[string]string{}
			if tc.auth != "" {
				hdrs["Authorization"] = tc.auth
			}
			if tc.accept != "" {
				hdrs["Accept"] = tc.accept
			}
			rec := serveHandlerReq(srv.Handler, tc.method, "http://127.0.0.1:9000"+tc.target, hdrs)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%q)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantCode == http.StatusBadRequest && rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("reserved /snowy S3 error X-Content-Type-Options = %q, want nosniff", rec.Header().Get("X-Content-Type-Options"))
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
	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1))

	for _, accept := range []string{
		"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"text/html, */*",
		"text/html",
	} {
		rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://127.0.0.1:9000/", map[string]string{"Accept": accept})
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/snowy" {
			t.Fatalf("browser GET / (Accept=%q) = %d Location=%q, want 302 /snowy", accept, rec.Code, rec.Header().Get("Location"))
		}
	}

	for _, accept := range []string{
		"", "*/*", "application/xml", "text/html;q=0",
		"application/xml;q=1, text/html;q=0.1", "application/xml, text/html", "*/*;q=1, text/html;q=0.2",
	} {
		hdrs := map[string]string{}
		if accept != "" {
			hdrs["Accept"] = accept
		}
		rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://127.0.0.1:9000/", hdrs)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "<Code>AccessDenied</Code>") {
			t.Fatalf("unsigned GET / (Accept=%q) = %d %q, want 403 AccessDenied XML", accept, rec.Code, rec.Body.String())
		}
	}

	// Authenticated GET / does not redirect even with Accept: text/html.
	rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://127.0.0.1:9000/", map[string]string{
		"Accept":        "text/html",
		"Authorization": "AWS4-HMAC-SHA256 Credential=abc/20261206/us-east-1/s3/aws4_request",
	})
	if rec.Code == http.StatusFound {
		t.Fatalf("signed GET / unexpectedly redirected to %q", rec.Header().Get("Location"))
	}
}

func TestVirtualHostedRoutingBypassesControlPlane(t *testing.T) {
	t.Parallel()

	var seen []string
	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
		cfg.HTTP.S3Domain = "s3.example.test"
		cfg.S3Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = append(seen, r.Host+r.URL.Path)
			w.WriteHeader(http.StatusAccepted)
		})
	}))

	// Virtual-hosted GET / with Accept: text/html and /snowy/healthz go to S3.
	if rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://my.dotted.bucket.s3.example.test:9000/", map[string]string{"Accept": "text/html"}); rec.Code != http.StatusAccepted {
		t.Fatalf("virtual-hosted GET / status = %d, want 202 (S3)", rec.Code)
	}
	if rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://photos.s3.example.test/snowy/healthz", nil); rec.Code != http.StatusAccepted {
		t.Fatalf("virtual-hosted /snowy/healthz status = %d, want 202 (S3)", rec.Code)
	}
	// Apex domain s3.example.test still routes /snowy to Control Plane.
	if rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://s3.example.test/snowy", nil); rec.Code != http.StatusOK {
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

	// Untrusted peer cannot spoof X-Forwarded-*.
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

	// Ambiguous/repeated forwarded headers are ignored rather than adopting attacker value.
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
	srv := tests.StartServer(t, tests.WithDev(false), tests.WithPublicURL("https://storage.example.test"), tests.WithWorkerConcurrency(1))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("X-Forwarded-Host", "evil.example, storage.example.test")
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sanitized ambiguous X-Forwarded-Host status = %d, want 200", rec.Code)
	}
}

func TestShutdownTimeoutJoinsActiveRequestsBeforeReleasingLock(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	var lockStillHeldOnExit, handlerFinished atomic.Bool
	dataDir := t.TempDir()
	lockPath := filepath.Join(dataDir, "db", "snowy.lock")

	srv := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithWorkerConcurrency(1),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.HTTP.ShutdownTimeout = 40 * time.Millisecond
			cfg.S3Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(started)
				<-r.Context().Done()
				time.Sleep(60 * time.Millisecond)
				if _, err := layout.AcquireLock(lockPath); errors.Is(err, layout.ErrLocked) {
					lockStillHeldOnExit.Store(true)
				}
				handlerFinished.Store(true)
				w.WriteHeader(http.StatusRequestTimeout)
			})
		}),
	)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.ServeListener(ctx, ln) }()

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		if resp, reqErr := http.Get("http://" + ln.Addr().String() + "/bucket/slow-stream"); reqErr == nil {
			_ = resp.Body.Close()
		}
	}()

	<-started
	cancel()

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
	assertLockReleased(t, dataDir)
}

func TestProductionHostRejectionAndProbeBypass(t *testing.T) {
	t.Parallel()
	srv := tests.StartServer(t, tests.WithDev(false), tests.WithPublicURL("https://storage.example.test"), tests.WithWorkerConcurrency(1))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://evil.example/snowy/api/v1/status", nil)
	req.RemoteAddr = "203.0.113.2:1234"
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("untrusted Host /snowy/api/v1/status = %d, want 400", rec.Code)
	}

	if probeRec := serveHandlerReq(srv.Handler, http.MethodGet, "http://10.244.0.15:9000/snowy/healthz", nil); probeRec.Code != http.StatusOK {
		t.Fatalf("pod-IP /snowy/healthz = %d, want 200", probeRec.Code)
	}
}

func TestAdvisoryLockBlocksConcurrentServerOnSameDBDir(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()

	srv1 := tests.StartServer(t, tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1))
	if _, err := tests.TryNewServer(t, tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1)); !errors.Is(err, layout.ErrLocked) {
		t.Fatalf("second server.New err = %v, want layout.ErrLocked", err)
	}
	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}
	tests.StartServer(t, tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1))
}

func TestTLSValidationAndHTTPSServing(t *testing.T) {
	t.Parallel()

	// Mismatched flags fail startup before binding.
	if _, err := tests.TryNewServer(t, tests.WithConfig(func(cfg *server.Config) {
		cfg.HTTP.TLSCert = "/nonexistent/cert.pem"
	})); err == nil {
		t.Fatal("expected error when --tls-cert is set without --tls-key")
	}
	if _, err := tests.TryNewServer(t, tests.WithConfig(func(cfg *server.Config) {
		cfg.HTTP.TLSKey = "/nonexistent/key.pem"
	})); err == nil {
		t.Fatal("expected error when --tls-key is set without --tls-cert")
	}

	certPath, keyPath, pool := writeSelfSignedCertPair(t, t.TempDir(), 1, "127.0.0.1")
	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
		cfg.HTTP.TLSCert = certPath
		cfg.HTTP.TLSKey = keyPath
	}))
	if !srv.TLSEnabled() {
		t.Fatal("expected srv.TLSEnabled() == true")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeListener(ctx, ln) }()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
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
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("HTTPS GET /snowy/healthz = (status=%d, tls=%+v), want 200 and TLS >= 1.2", resp.StatusCode, resp.TLS)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeListener shutdown: %v", err)
	}
}

func TestServerS3HandlerReceivesAppContextAndServices(t *testing.T) {
	t.Parallel()

	var seen []string
	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
		cfg.HTTP.S3Domain = "s3.example.test"
		cfg.S3Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if svc := services.From(r.Context()); svc == nil || svc.Store == nil {
				http.Error(w, "missing services.Store in S3 request context", http.StatusInternalServerError)
				return
			}
			if n, dbErr := db.SelectOne[int](r.Context(), "SELECT 1"); dbErr != nil || n != 1 {
				http.Error(w, "db query failed in S3 request context", http.StatusInternalServerError)
				return
			}
			seen = append(seen, r.Host+r.URL.Path)
			w.WriteHeader(http.StatusOK)
		})
	}))

	for _, target := range []string{
		"http://127.0.0.1:9000/mybucket/a//b/../c.txt",
		"http://mybucket.s3.example.test/a//b.txt",
	} {
		if rec := serveHandlerReq(srv.Handler, http.MethodGet, target, nil); rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d body=%q", target, rec.Code, rec.Body.String())
		}
	}
	if len(seen) != 2 || seen[0] != "127.0.0.1:9000/mybucket/a//b/../c.txt" || seen[1] != "mybucket.s3.example.test/a//b.txt" {
		t.Fatalf("unexpected raw host/path seen by S3Handler: %v", seen)
	}
}

func TestServerForwardsStorageAndQuotaConfig(t *testing.T) {
	t.Parallel()

	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
		cfg.Storage.DefaultBucketType = storage.StorageFiletree
		cfg.Storage.MemoryMaxBytes = 64 << 20
		cfg.Storage.DiskMaxBytes = 512 << 20
		cfg.Storage.DiskMinFreeBytes = 16 << 20
		cfg.Storage.DefaultBucketMaxBytes = 10 << 20
		cfg.Storage.DefaultBucketMaxObjects = 250
		cfg.Storage.MultipartTTL = 48 * time.Hour
		cfg.Security.AllowMemberBucketCreate = true
	}))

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

	for _, tc := range []struct {
		name string
		kind storage.StorageType
	}{
		{"wired-cas", storage.StorageCAS},
		{"wired-ft", storage.StorageFiletree},
		{"wired-mem", storage.StorageMemory},
	} {
		if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{Name: tc.name, StorageType: tc.kind}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", tc.name, err)
		}
	}
}

func TestServerS3ErrorXMLAndExpandedSubresources(t *testing.T) {
	t.Parallel()
	srv := tests.StartServer(t, tests.WithWorkerConcurrency(1))

	for _, target := range []string{
		"/snowy?uploadId=abc",
		"/snowy?partNumber=1",
		"/snowy?renameObject",
		"/snowy?max-parts=10",
		"/snowy?part-number-marker=2",
		"/snowy?response-content-type=text/plain",
		"/snowy?response-content-disposition=attachment",
	} {
		t.Run(target, func(t *testing.T) {
			rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://127.0.0.1:9000"+target, nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s status = %d, want 400", target, rec.Code)
			}
			var parsed struct {
				XMLName xml.Name `xml:"Error"`
				Code    string   `xml:"Code"`
			}
			if err := xml.Unmarshal(rec.Body.Bytes(), &parsed); err != nil || parsed.Code != "InvalidBucketName" {
				t.Fatalf("GET %s XML = (%q, %v), want Code=InvalidBucketName", target, rec.Body.String(), err)
			}
		})
	}
}

func TestServerStartupBootstrapProductionSetupToken(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	var stderr bytes.Buffer
	srv := tests.StartServer(t,
		tests.WithDev(false),
		tests.WithDataDir(dataDir),
		tests.WithWorkerConcurrency(1),
		tests.WithBootstrapStderr(&stderr),
	)

	var notice struct {
		SetupToken string `json:"setup_token"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &notice); err != nil || !strings.HasPrefix(notice.SetupToken, "snowy_setup_") {
		t.Fatalf("expected structured JSON snowy_setup_ notice, got %q (err=%v)", stderr.String(), err)
	}

	ctx := srv.App.Context(context.Background())
	if userCount, err := db.Table("users").Count(ctx); err != nil || userCount != 0 {
		t.Fatalf("users count = (%d, %v), want (0, nil)", userCount, err)
	}
	if bootCount, err := db.Table("server_bootstrap").WhereNull("consumed_at").Count(ctx); err != nil || bootCount != 1 {
		t.Fatalf("unconsumed server_bootstrap count = (%d, %v), want (1, nil)", bootCount, err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	// Partial declarative config fails startup and releases snowy.lock cleanly.
	if _, err := tests.TryNewServer(t,
		tests.WithDataDir(dataDir),
		tests.WithBootstrapAdmin("ops-admin", ""),
		tests.WithWorkerConcurrency(1),
	); err == nil {
		t.Fatal("expected error for partial declarative bootstrap config")
	}
	assertLockReleased(t, dataDir)
}

func TestServerMetricsTrustHostsBypassSigV4AndBucketPruning(t *testing.T) {
	t.Parallel()

	srv := tests.StartServer(t,
		tests.WithDev(false),
		tests.WithPublicURL("https://storage.example.test"),
		tests.WithBootstrapAdmin("ops-admin", "super-secret-password"),
		tests.WithMetricsPublic(false),
		tests.WithWorkerConcurrency(1),
	)

	// Hit probe and S3 planes so HTTP plane metrics are populated.
	if rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://10.244.0.15:9000/snowy/healthz", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /snowy/healthz = %d, want 200", rec.Code)
	}
	if rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://127.0.0.1:9000/", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned GET / = %d, want 403", rec.Code)
	}

	// SigV4 GET /snowy/metrics still rejects reserved bucket name 'snowy' as 400 InvalidBucketName XML.
	sigRec := serveHandlerReq(srv.Handler, http.MethodGet, "http://127.0.0.1:9000/snowy/metrics", map[string]string{
		"Authorization": "AWS4-HMAC-SHA256 Credential=abc/20261206/us-east-1/s3/aws4_request",
	})
	if sigRec.Code != http.StatusBadRequest || !strings.Contains(sigRec.Body.String(), "<Code>InvalidBucketName</Code>") {
		t.Fatalf("SigV4 GET /snowy/metrics = %d %q, want 400 InvalidBucketName", sigRec.Code, sigRec.Body.String())
	}

	// /snowy/metrics bypasses TrustHosts (pod-IP Host) while still enforcing auth when MetricsPublic=false.
	if rec := serveHandlerReq(srv.Handler, http.MethodGet, "http://10.244.0.15:9000/snowy/metrics", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated pod-IP GET /snowy/metrics = %d, want 401", rec.Code)
	}

	adminToken := tests.LoginAdmin(t, srv, "ops-admin", "super-secret-password")
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name": "metrics-prune-test", "storage_type": "memory",
	}).AssertStatus(t, http.StatusCreated)

	scrapeRec := serveHandlerReq(srv.Handler, http.MethodGet, "http://10.244.0.15:9000/snowy/metrics", map[string]string{
		"Authorization": "Bearer " + adminToken,
	})
	if scrapeRec.Code != http.StatusOK {
		t.Fatalf("admin pod-IP GET /snowy/metrics = %d %s, want 200", scrapeRec.Code, scrapeRec.Body.String())
	}
	scrape := scrapeRec.Body.String()
	for _, want := range []string{
		"go_goroutines ",
		`snowy_bucket_logical_bytes{bucket="metrics-prune-test",storage_type="memory"} 0`,
		`snowy_http_requests_total{method="GET",plane="probe",status_class="2xx"} 1`,
		`snowy_http_requests_total{method="GET",plane="s3",status_class="4xx"} `,
		`snowy_http_requests_total{method="POST",plane="control",status_class="2xx"} `,
		`snowy_http_requests_total{method="GET",plane="metrics",status_class="4xx"} 1`,
	} {
		if !strings.Contains(scrape, want) {
			t.Errorf("metrics scrape missing %q\n%s", want, scrape)
		}
	}

	// Deleting the bucket prunes its series immediately on srv.Metrics before any new RefreshBuckets call.
	tests.DoServerJSON(t, srv.Handler, http.MethodDelete, "/snowy/api/v1/buckets/metrics-prune-test", adminToken, nil, nil).
		AssertStatus(t, http.StatusNoContent)

	var directBuf bytes.Buffer
	if err := srv.Metrics.WritePrometheus(&directBuf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	if strings.Contains(directBuf.String(), "metrics-prune-test") {
		t.Fatalf("deleted bucket series still present in srv.Metrics immediately after DELETE:\n%s", directBuf.String())
	}

	// MetricsPublic: true serves unauthenticated pod-IP scrapes with 200 OK.
	pubSrv := tests.StartServer(t,
		tests.WithDev(false),
		tests.WithPublicURL("https://storage.example.test"),
		tests.WithMetricsPublic(true),
		tests.WithWorkerConcurrency(1),
	)
	if pubRec := serveHandlerReq(pubSrv.Handler, http.MethodGet, "http://10.244.0.15:9000/snowy/metrics", nil); pubRec.Code != http.StatusOK || !strings.Contains(pubRec.Body.String(), "go_goroutines ") {
		t.Fatalf("public pod-IP GET /snowy/metrics = %d, want 200 Prometheus output", pubRec.Code)
	}
}

func TestServerForwardsMaintenanceAndBackupConfig(t *testing.T) {
	t.Parallel()

	srv := tests.StartServer(t,
		tests.WithWorkerConcurrency(1),
		tests.WithBackups(6*time.Hour, 5),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.Maintenance.ScrubberInterval = 12 * time.Hour
			cfg.Maintenance.ScrubberBudgetBytesPerSec = 1024 * 1024
		}),
	)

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
	srv1 := tests.StartServer(t, tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1))
	dirs := srv1.Dirs
	ctx1 := srv1.App.Context(context.Background())
	if _, err := services.From(ctx1).Store.CreateBucket(ctx1, storage.CreateBucketInput{
		Name: "preboot-ft", StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket(preboot-ft): %v", err)
	}
	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}

	preBoot := time.Now().Add(-2 * time.Hour)
	orphanSum := sha256.Sum256([]byte("pre-boot-orphan-blob"))
	orphanHex := hex.EncodeToString(orphanSum[:])
	orphans := []struct {
		path string
		mode os.FileMode
	}{
		{filepath.Join(dirs.CASStagingDir(), "crash-put.tmp"), layout.FileMode},
		{filepath.Join(dirs.CASBlobsDir(), orphanHex[:2], orphanHex), 0o444},
		{filepath.Join(dirs.BucketsDir, "preboot-ft", ".snowy-staging", "crash.tmp"), layout.FileMode},
	}
	for _, f := range orphans {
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

	tests.StartServer(t, tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1))
	for _, f := range orphans {
		if _, err := os.Stat(f.path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected startup sweep to remove pre-boot orphan %s, stat err = %v", f.path, err)
		}
	}
}

// ADR-mandated production-default boundary test: exercises raw server.New with Dev=false
// and production defaults (no DisableShutdownBackup, no TemplateDB, no SQLiteSyncOff).
func TestServerGracefulShutdownBackupProductionDefaults(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv, err := server.New(ctx, server.Config{
		Dev:         false,
		Storage:     snowycfg.StorageConfig{DataDir: t.TempDir()},
		HTTP:        snowycfg.HTTPConfig{ShutdownBackupTimeout: 5 * time.Second},
		Security:    snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1, BackupRetention: 3},
		Telemetry:   snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("server.New(prod): %v", err)
	}

	svc := services.From(srv.App.Context(ctx))
	if _, err := svc.Store.CreateBucket(srv.App.Context(ctx), storage.CreateBucketInput{
		Name: "shutdown-check", StorageType: storage.StorageCAS,
	}); err != nil {
		_ = srv.Close()
		t.Fatalf("CreateBucket: %v", err)
	}

	serveHealthzAndShutdown(t, srv)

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
}

// ADR-mandated companion boundary test: raw server.New with Dev=true skips shutdown backup.
func TestServerGracefulShutdownBackupDevModeDisabled(t *testing.T) {
	t.Parallel()

	srv, err := server.New(context.Background(), server.Config{
		Dev:         true,
		Storage:     snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security:    snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1, BackupRetention: 3},
		Telemetry:   snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("server.New(dev): %v", err)
	}

	serveHealthzAndShutdown(t, srv)

	entries, err := os.ReadDir(srv.Dirs.BackupDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadDir(BackupDir): %v", err)
	}
	for _, e := range entries {
		if backups.ValidFilename(e.Name()) {
			t.Fatalf("expected --dev shutdown to skip backup snapshot, found %s", e.Name())
		}
	}
}

func TestServerWatchFailFastValidation(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	seedSrv := tests.StartServer(t, tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1))
	seedCtx := seedSrv.App.Context(context.Background())
	if _, err := services.From(seedCtx).Store.CreateBucket(seedCtx, storage.CreateBucketInput{
		Name: "cas-only", StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket(cas-only): %v", err)
	}
	if err := seedSrv.Close(); err != nil {
		t.Fatalf("seedSrv.Close: %v", err)
	}

	cases := []struct {
		name, watchSpec string
		wantErr         error
	}{
		{"invalid wildcard mix", "*,cas-only", watch.ErrInvalidWatchSpec},
		{"missing target bucket", "does-not-exist", watch.ErrWatchTargetNotFound},
		{"non-filetree target bucket", "cas-only", watch.ErrWatchTargetNotFiletree},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := tests.TryNewServer(t, tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
				cfg.Maintenance.Watch = tc.watchSpec
			}))
			if err == nil {
				_ = srv.Close()
				t.Fatalf("TryNewServer(Watch=%q) unexpectedly succeeded", tc.watchSpec)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("TryNewServer(Watch=%q) err = %v, want %v", tc.watchSpec, err, tc.wantErr)
			}
		})
	}
	assertLockReleased(t, dataDir)
}

func seedFiletreeBucketAndClose(t *testing.T, dataDir, bucketName string, opts ...tests.ServerOption) string {
	t.Helper()
	allOpts := append([]tests.ServerOption{tests.WithDev(true), tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1)}, opts...)
	srv := tests.StartServer(t, allOpts...)
	ctx := srv.App.Context(context.Background())
	if _, err := services.From(ctx).Store.CreateBucket(ctx, storage.CreateBucketInput{
		Name: bucketName, StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket(%s): %v", bucketName, err)
	}
	bucketDir := filepath.Join(srv.Dirs.BucketsDir, bucketName)
	if err := srv.Close(); err != nil {
		t.Fatalf("seedSrv.Close: %v", err)
	}
	return bucketDir
}

func TestServerLiveWatchIndexesDroppedAndDynamicBucketFiles(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	photosDir := seedFiletreeBucketAndClose(t, dataDir, "photos", tests.WithBootstrapAdmin("watchadmin", "watch-secret-pass"))
	if err := os.WriteFile(filepath.Join(photosDir, "preboot.txt"), []byte("preboot-payload"), layout.FileMode); err != nil {
		t.Fatalf("write preboot.txt: %v", err)
	}

	srv := tests.StartServer(t, tests.WithDev(true), tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
		cfg.Maintenance.Watch = "*"
		cfg.Maintenance.WatchDebounce = 40 * time.Millisecond
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.ServeListener(ctx, ln) }()

	appCtx := srv.App.Context(ctx)
	svc := services.From(appCtx)

	waitForCondition(t, 10*time.Second, "initial catch-up scan indexes preboot.txt", func() bool {
		obj, headErr := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "photos", Key: "preboot.txt"})
		return headErr == nil && obj.Size == int64(len("preboot-payload"))
	})

	// Drop and then delete a nested file out-of-band while live.
	tripPath := filepath.Join(srv.Dirs.BucketsDir, "photos", "2026", "trip.jpg")
	if err := os.MkdirAll(filepath.Dir(tripPath), layout.DirMode); err != nil {
		t.Fatalf("MkdirAll nested: %v", err)
	}
	tripBytes := []byte("fake-jpeg-bytes-for-watch-test")
	if err := os.WriteFile(tripPath, tripBytes, layout.FileMode); err != nil {
		t.Fatalf("WriteFile trip.jpg: %v", err)
	}
	waitForCondition(t, 10*time.Second, "live watch indexes nested 2026/trip.jpg", func() bool {
		obj, headErr := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "photos", Key: "2026/trip.jpg"})
		return headErr == nil && obj.Size == int64(len(tripBytes)) && strings.HasPrefix(obj.ContentType, "image/jpeg")
	})
	if err := os.Remove(tripPath); err != nil {
		t.Fatalf("Remove trip.jpg: %v", err)
	}
	waitForCondition(t, 10*time.Second, "live watch prunes deleted 2026/trip.jpg", func() bool {
		_, headErr := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "photos", Key: "2026/trip.jpg"})
		return errors.Is(headErr, storage.ErrNoSuchKey)
	})

	// Create a new filetree bucket at runtime via Control Plane; --watch * attaches dynamically.
	adminToken := tests.LoginAdmin(t, srv, "watchadmin", "watch-secret-pass")
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name": "media", "storage_type": "filetree",
	}).AssertStatus(t, http.StatusCreated)

	if err := os.WriteFile(filepath.Join(srv.Dirs.BucketsDir, "media", "clip.txt"), []byte("dynamic-bucket-clip"), layout.FileMode); err != nil {
		t.Fatalf("WriteFile clip.txt: %v", err)
	}
	waitForCondition(t, 10*time.Second, "dynamic watch attaches and indexes media/clip.txt", func() bool {
		obj, headErr := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "media", Key: "clip.txt"})
		return headErr == nil && obj.Size == int64(len("dynamic-bucket-clip"))
	})

	if _, err := svc.Store.DeleteObject(appCtx, storage.DeleteObjectInput{Bucket: "media", Key: "clip.txt"}); err != nil {
		t.Fatalf("DeleteObject(media/clip.txt): %v", err)
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodDelete, "/snowy/api/v1/buckets/media", adminToken, nil, nil).
		AssertStatus(t, http.StatusNoContent)

	cancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("ServeListener(watch) shutdown: %v", err)
	}
}

func TestServerServeListenerClosesListenerWhenWatcherStartFailsOrCanceled(t *testing.T) {
	t.Parallel()

	t.Run("watcher start error closes listener and releases lock", func(t *testing.T) {
		dataDir := t.TempDir()
		bucketPath := seedFiletreeBucketAndClose(t, dataDir, "broken-ft")

		// Replace bucket directory with a regular file so watcher.Start fails after server.New succeeds.
		if err := os.RemoveAll(bucketPath); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
		if err := os.WriteFile(bucketPath, []byte("not-a-dir"), layout.FileMode); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		srv := tests.StartServer(t, tests.WithDev(true), tests.WithDataDir(dataDir), tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
			cfg.Maintenance.Watch = "broken-ft"
		}))
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}

		if err := srv.ServeListener(context.Background(), ln); err == nil {
			t.Fatal("expected ServeListener error when watcher.Start fails")
		}
		assertListenerClosed(t, ln)
		assertLockReleased(t, dataDir)
	})

	t.Run("canceled context aborts watcher start cleanly and closes listener", func(t *testing.T) {
		srv := tests.StartServer(t, tests.WithDev(true), tests.WithWorkerConcurrency(1), tests.WithConfig(func(cfg *server.Config) {
			cfg.Maintenance.Watch = "*"
		}))
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := srv.ServeListener(ctx, ln); err != nil {
			t.Fatalf("ServeListener with canceled ctx = %v, want nil", err)
		}
		assertListenerClosed(t, ln)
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

	srv := tests.StartServer(t, tests.WithDev(true), tests.WithConfig(func(cfg *server.Config) {
		cfg.Maintenance.DisableBackgroundWorkers = true
	}))
	svc := services.From(srv.App.Context(t.Context()))
	if svc == nil || svc.WebhookClient == nil {
		t.Fatal("expected initialized WebhookClient in services")
	}
	if _, err := svc.WebhookClient.Post(t.Context(), webhook.Request{
		URL: receiver.URL + "/keepalive", Body: []byte(`{"ok":true}`),
	}); err != nil {
		t.Fatalf("WebhookClient.Post: %v", err)
	}

	waitForCondition(t, 5*time.Second, "webhook keep-alive connection to become idle", func() bool {
		return idleConns.Load() >= 1
	})
	if closedConns.Load() != 0 {
		t.Fatalf("expected keep-alive connection to stay open while server runs, closed=%d", closedConns.Load())
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close(): %v", err)
	}
	waitForCondition(t, 5*time.Second, "idle webhook connection to close on Server.Close", func() bool {
		return closedConns.Load() >= 1
	})
}

func TestCleanShutdownCheckpointsWALForOfflineCopy(t *testing.T) {
	t.Parallel()

	srv := tests.StartServer(t, tests.WithConfig(func(cfg *server.Config) {
		cfg.Maintenance.DisableBackgroundWorkers = true
	}))

	ctx := srv.App.Context(context.Background())
	// Disable auto-checkpoint so writes accumulate strictly in the WAL until clean shutdown.
	if _, err := db.Exec(ctx, "PRAGMA wal_autocheckpoint = 0"); err != nil {
		t.Fatalf("disable wal_autocheckpoint: %v", err)
	}
	if _, err := services.From(ctx).Store.CreateBucket(ctx, storage.CreateBucketInput{
		Name: "wal-hygiene-bucket", StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if walBefore, err := os.ReadFile(srv.Dirs.DBPath() + "-wal"); err != nil || len(walBefore) == 0 {
		t.Fatalf("expected non-empty -wal before shutdown, err=%v len=%d", err, len(walBefore))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeListener(runCtx, ln) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeListener clean shutdown: %v", err)
	}

	if info, statErr := os.Stat(srv.Dirs.DBPath() + "-wal"); statErr == nil && info.Size() != 0 {
		t.Fatalf("expected -wal truncated or removed after clean shutdown, got size %d", info.Size())
	}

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
	if err := checkDB.QueryRow("SELECT COUNT(*) FROM buckets WHERE name = 'wal-hygiene-bucket'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("offline copy bucket count = (%d, %v), want (1, nil)", count, err)
	}
}

func TestServerRejectsUnsupportedLayoutVersion(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, layout.VersionMarkerFile), []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write v2 marker: %v", err)
	}
	if _, err := tests.TryNewServer(t, tests.WithDataDir(dataDir)); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("server.New with v2 layout marker err = %v, want ErrUnsupportedLayoutVersion", err)
	}
}

func TestParseWebsiteCompressionEncodings(t *testing.T) {
	t.Parallel()

	if server.DefaultWebsiteCompression != "zstd,gzip" || server.DefaultWebsiteCompressionMinBytes != 1024 {
		t.Fatalf("unexpected defaults: encodings=%q minBytes=%d", server.DefaultWebsiteCompression, server.DefaultWebsiteCompressionMinBytes)
	}
	defA := server.DefaultWebsiteCompressionEncodings()
	defB := server.DefaultWebsiteCompressionEncodings()
	if !slices.Equal(defA, []string{"zstd", "gzip"}) {
		t.Fatalf("DefaultWebsiteCompressionEncodings() = %v, want [zstd gzip]", defA)
	}
	defA[0] = "mutated"
	if !slices.Equal(defB, []string{"zstd", "gzip"}) {
		t.Fatalf("DefaultWebsiteCompressionEncodings() aliased shared slice: %v", defB)
	}

	validCases := []struct {
		raw  string
		want []string
	}{
		{"zstd,gzip", []string{"zstd", "gzip"}},
		{"gzip,zstd", []string{"gzip", "zstd"}},
		{"zstd", []string{"zstd"}},
		{"gzip", []string{"gzip"}},
		{" GZIP , Zstd ", []string{"gzip", "zstd"}},
		{"off", []string{}},
		{" OFF ", []string{}},
	}
	for _, tc := range validCases {
		got, err := server.ParseWebsiteCompressionEncodings(tc.raw)
		if err != nil {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got == nil {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) = nil, want non-nil %v", tc.raw, tc.want)
			continue
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		",",
		"zstd,",
		",gzip",
		"zstd,,gzip",
		"zstd, ",
		"br",
		"deflate",
		"zstd,br",
		"zstd,zstd",
		"ZSTD,zstd",
		"off,gzip",
		"gzip,off",
		"off,off",
		"off,",
	}
	for _, raw := range invalidCases {
		if got, err := server.ParseWebsiteCompressionEncodings(raw); err == nil {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) = %v, want error", raw, got)
		}
	}
}

func TestValidateWebsiteCompressionConfig(t *testing.T) {
	t.Parallel()

	int64Ptr := func(v int64) *int64 { return &v }

	validCases := []struct {
		name      string
		encodings []string
		minBytes  *int64
		wantEnc   []string
		wantMin   int64
	}{
		{"nil defaults", nil, nil, []string{"zstd", "gzip"}, 1024},
		{"nil encodings with zero minBytes", nil, int64Ptr(0), []string{"zstd", "gzip"}, 0},
		{"non-nil empty slice disables", []string{}, nil, []string{}, 1024},
		{"disabled with zero minBytes", []string{}, int64Ptr(0), []string{}, 0},
		{"custom order and minBytes", []string{"gzip", "zstd"}, int64Ptr(512), []string{"gzip", "zstd"}, 512},
		{"normalizes case and whitespace", []string{" ZSTD ", "Gzip"}, int64Ptr(4096), []string{"zstd", "gzip"}, 4096},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			gotEnc, gotMin, err := server.ValidateWebsiteCompressionConfig(tc.encodings, tc.minBytes)
			if err != nil {
				t.Fatalf("ValidateWebsiteCompressionConfig(%v, %v) unexpected error: %v", tc.encodings, tc.minBytes, err)
			}
			if gotEnc == nil || !slices.Equal(gotEnc, tc.wantEnc) || gotMin != tc.wantMin {
				t.Fatalf("ValidateWebsiteCompressionConfig = (%#v, %d), want (%#v, %d)", gotEnc, gotMin, tc.wantEnc, tc.wantMin)
			}
		})
	}

	input := []string{"gzip"}
	got, _, err := server.ValidateWebsiteCompressionConfig(input, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	input[0] = "mutated"
	if !slices.Equal(got, []string{"gzip"}) {
		t.Fatalf("ValidateWebsiteCompressionConfig aliased input slice: %v", got)
	}

	invalidCases := []struct {
		name      string
		encodings []string
		minBytes  *int64
	}{
		{"negative minBytes with nil encodings", nil, int64Ptr(-1)},
		{"negative minBytes with disabled encodings", []string{}, int64Ptr(-10)},
		{"negative minBytes with valid encodings", []string{"zstd"}, int64Ptr(-1)},
		{"off entry rejected", []string{"off"}, nil},
		{"OFF entry rejected", []string{"OFF"}, nil},
		{"empty string entry rejected", []string{""}, nil},
		{"whitespace entry rejected", []string{"   "}, nil},
		{"duplicate entry rejected", []string{"zstd", "zstd"}, nil},
		{"case-insensitive duplicate rejected", []string{"zstd", "ZSTD"}, nil},
		{"unknown encoding rejected", []string{"br"}, nil},
		{"unsplit csv entry rejected", []string{"zstd,gzip"}, nil},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if gotEnc, gotMin, err := server.ValidateWebsiteCompressionConfig(tc.encodings, tc.minBytes); err == nil {
				t.Fatalf("ValidateWebsiteCompressionConfig(%v, %v) = (%v, %d), want error", tc.encodings, tc.minBytes, gotEnc, gotMin)
			}
		})
	}
}

func TestServerNewRejectsInvalidWebsiteCompression(t *testing.T) {
	t.Parallel()

	neg := int64(-1)
	if _, err := tests.TryNewServer(t, tests.WithConfig(func(c *server.Config) {
		c.HTTP.WebsiteCompression = []string{"br"}
	})); err == nil {
		t.Fatal("server.New accepted unsupported WebsiteCompression encoding")
	}
	if _, err := tests.TryNewServer(t, tests.WithConfig(func(c *server.Config) {
		c.HTTP.WebsiteCompressionMinBytes = &neg
	})); err == nil {
		t.Fatal("server.New accepted negative WebsiteCompressionMinBytes")
	}
}
