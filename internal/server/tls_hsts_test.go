package server_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/tests"
)

func startTLSServerForTest(t *testing.T, certPath, keyPath string, hstsMaxAge *int64) (*server.Server, string, func()) {
	t.Helper()
	srv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.HTTP.ListenAddr = "127.0.0.1:0"
			cfg.HTTP.TLSCert = certPath
			cfg.HTTP.TLSKey = keyPath
			cfg.HTTP.HSTSMaxAge = hstsMaxAge
			cfg.Maintenance.DisableBackgroundWorkers = true
		}),
	)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeListener(runCtx, ln) }()

	stop := func() {
		cancel()
		select {
		case serveErr := <-done:
			if serveErr != nil {
				t.Errorf("ServeListener error: %v", serveErr)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("timed out waiting for TLS test server shutdown")
		}
	}
	return srv, "https://" + ln.Addr().String(), stop
}

func doFreshTLSGet(t *testing.T, url string) (int, http.Header, int64) {
	t.Helper()
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // test-only self-signed cert inspection
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("HTTPS GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatalf("expected TLS peer certificate on %s", url)
	}
	return resp.StatusCode, resp.Header.Clone(), resp.TLS.PeerCertificates[0].SerialNumber.Int64()
}

func TestTLSReloadHotSwapsCertificateAndRetainsPreviousOnError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// 1. Start TLS server with certificate serial 1001.
	certPath, keyPath, _ := writeSelfSignedCertPair(t, dir, 1001, "127.0.0.1", "localhost")
	srv, baseURL, stop := startTLSServerForTest(t, certPath, keyPath, nil)
	defer stop()

	status, headers, serial := doFreshTLSGet(t, baseURL+"/snowy/healthz")
	if status != http.StatusOK || serial != 1001 {
		t.Fatalf("initial /snowy/healthz = (status=%d, serial=%d), want (200, 1001)", status, serial)
	}
	if got := headers.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Fatalf("default native TLS HSTS header = %q, want max-age=31536000", got)
	}

	// 2. Corrupt PEM files on disk -> ReloadTLS fails and server keeps serving cert 1001.
	if err := os.WriteFile(certPath, []byte("not-a-valid-pem"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	if err := srv.ReloadTLS(); err == nil {
		t.Fatal("expected ReloadTLS to fail on corrupt PEM")
	}
	if st, _, ser := doFreshTLSGet(t, baseURL+"/snowy/healthz"); st != http.StatusOK || ser != 1001 {
		t.Fatalf("after failed reload: status=%d serial=%d, want (200, 1001)", st, ser)
	}

	// 3. Replace with valid rotated certificate serial 2002 -> Reload() hot-swaps atomically.
	writeSelfSignedCertPair(t, dir, 2002, "127.0.0.1", "localhost")
	if err := srv.Reload(); err != nil {
		t.Fatalf("srv.Reload() failed: %v", err)
	}
	if st, _, ser := doFreshTLSGet(t, baseURL+"/snowy/healthz"); st != http.StatusOK || ser != 2002 {
		t.Fatalf("after valid reload: status=%d serial=%d, want (200, 2002)", st, ser)
	}
}

func TestHSTSHeaderOnlyOnNativeTLSAndConfigurable(t *testing.T) {
	t.Parallel()
	certPath, keyPath, _ := writeSelfSignedCertPair(t, t.TempDir(), 3001, "127.0.0.1", "localhost")

	// 1. Custom and disabled HSTS max-age over native TLS.
	for _, tc := range []struct {
		maxAge int64
		want   string
	}{
		{86400, "max-age=86400"},
		{0, ""},
	} {
		age := tc.maxAge
		_, u, stop := startTLSServerForTest(t, certPath, keyPath, &age)
		_, hdrs, _ := doFreshTLSGet(t, u+"/snowy/healthz")
		stop()
		if got := hdrs.Get("Strict-Transport-Security"); got != tc.want {
			t.Fatalf("HSTS maxAge=%d header = %q, want %q", tc.maxAge, got, tc.want)
		}
	}

	// 2. Plain HTTP NEVER emits HSTS (even with trusted X-Forwarded-Proto: https).
	plainSrv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.HTTP.ListenAddr = "127.0.0.1:0"
			cfg.Maintenance.DisableBackgroundWorkers = true
		}),
	)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- plainSrv.ServeListener(ctx, ln) }()
	defer func() {
		cancel()
		if serveErr := <-done; serveErr != nil {
			t.Errorf("plain ServeListener error: %v", serveErr)
		}
	}()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+ln.Addr().String()+"/snowy/healthz", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	plainResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP GET: %v", err)
	}
	defer func() { _ = plainResp.Body.Close() }()
	if got := plainResp.Header.Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain HTTP unexpectedly emitted HSTS header %q", got)
	}

	// 3. Negative HSTS max-age rejected by server.New.
	negAge := int64(-10)
	if _, err := tests.TryNewServer(t, tests.WithDev(true), tests.WithConfig(func(cfg *server.Config) {
		cfg.HTTP.HSTSMaxAge = &negAge
	})); err == nil {
		t.Fatal("expected server.New to reject negative HSTSMaxAge")
	}
}

func TestServeListenerShutdownBoundsHangingHTTPHandler(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)

	srv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.HTTP.ListenAddr = "127.0.0.1:0"
			cfg.HTTP.ShutdownTimeout = 100 * time.Millisecond
			cfg.Maintenance.DisableBackgroundWorkers = true
			cfg.S3Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				close(started)
				<-release
				w.WriteHeader(http.StatusOK)
			})
		}),
	)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.ServeListener(runCtx, ln) }()

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		if resp, reqErr := http.Get("http://" + ln.Addr().String() + "/hanging-bucket/obj"); reqErr == nil {
			_ = resp.Body.Close()
		}
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for hanging HTTP handler to start")
	}

	shutdownStart := time.Now()
	cancel()

	select {
	case serveErr := <-serveDone:
		if !errors.Is(serveErr, context.DeadlineExceeded) {
			t.Fatalf("ServeListener err = %v, want context.DeadlineExceeded", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeListener hung waiting on uncooperative HTTP handler instead of honoring bounded shutdown")
	}
	if elapsed := time.Since(shutdownStart); elapsed > 2*time.Second {
		t.Fatalf("bounded shutdown took %v, expected well under 2s", elapsed)
	}
	<-reqDone
}
