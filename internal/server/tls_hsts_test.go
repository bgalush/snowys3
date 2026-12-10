package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	snowycfg "github.com/bgalush/snowys3/internal/config"
)

func writeSelfSignedCertPair(t *testing.T, certPath, keyPath string, serial int64) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

func startTLSServerForTest(t *testing.T, certPath, keyPath string, hstsMaxAge *int64) (*Server, string, func()) {
	t.Helper()

	cfg := Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       t.TempDir(),
			SQLiteSyncOff: true,
		},
		HTTP: snowycfg.HTTPConfig{
			ListenAddr: "127.0.0.1:0",
			TLSCert:    certPath,
			TLSKey:     keyPath,
			HSTSMaxAge: hstsMaxAge,
		},
		Security: snowycfg.SecurityConfig{
			HashingRounds: 4,
		},
		Maintenance: snowycfg.MaintenanceConfig{
			DisableBackgroundWorkers: true,
			DisableShutdownBackup:    true,
		},
	}

	srv, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("server.New(TLS): %v", err)
	}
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
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	// 1. Start TLS server with certificate serial 1001.
	writeSelfSignedCertPair(t, certPath, keyPath, 1001)
	srv, baseURL, stop := startTLSServerForTest(t, certPath, keyPath, nil)
	defer stop()

	status, headers, serial := doFreshTLSGet(t, baseURL+"/snowy/healthz")
	if status != http.StatusOK {
		t.Fatalf("initial /snowy/healthz status = %d, want 200", status)
	}
	if serial != 1001 {
		t.Fatalf("initial cert serial = %d, want 1001", serial)
	}
	if got := headers.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Fatalf("default native TLS HSTS header = %q, want %q", got, "max-age=31536000")
	}

	// 2. Corrupt PEM files on disk -> ReloadTLS fails and server keeps serving cert 1001.
	if err := os.WriteFile(certPath, []byte("not-a-valid-pem"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	if err := srv.ReloadTLS(); err == nil {
		t.Fatal("expected ReloadTLS to fail on corrupt PEM")
	}

	statusAfterFail, _, serialAfterFail := doFreshTLSGet(t, baseURL+"/snowy/healthz")
	if statusAfterFail != http.StatusOK || serialAfterFail != 1001 {
		t.Fatalf("after failed reload: status=%d serial=%d, want 200 and 1001", statusAfterFail, serialAfterFail)
	}

	// 3. Replace with valid rotated certificate serial 2002 -> Reload() hot-swaps atomically.
	writeSelfSignedCertPair(t, certPath, keyPath, 2002)
	if err := srv.Reload(); err != nil {
		t.Fatalf("srv.Reload() failed: %v", err)
	}

	statusRotated, _, serialRotated := doFreshTLSGet(t, baseURL+"/snowy/healthz")
	if statusRotated != http.StatusOK || serialRotated != 2002 {
		t.Fatalf("after valid reload: status=%d serial=%d, want 200 and 2002", statusRotated, serialRotated)
	}
}

func TestHSTSHeaderOnlyOnNativeTLSAndConfigurable(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "hsts.crt")
	keyPath := filepath.Join(dir, "hsts.key")
	writeSelfSignedCertPair(t, certPath, keyPath, 3001)

	// 1. Custom HSTS max-age over native TLS.
	customAge := int64(86400)
	_, customURL, stopCustom := startTLSServerForTest(t, certPath, keyPath, &customAge)
	defer stopCustom()

	_, customHeaders, _ := doFreshTLSGet(t, customURL+"/snowy/healthz")
	if got := customHeaders.Get("Strict-Transport-Security"); got != "max-age=86400" {
		t.Fatalf("custom HSTS header = %q, want max-age=86400", got)
	}

	// 2. HSTS disabled (--hsts-max-age=0) over native TLS.
	zeroAge := int64(0)
	_, zeroURL, stopZero := startTLSServerForTest(t, certPath, keyPath, &zeroAge)
	defer stopZero()

	_, zeroHeaders, _ := doFreshTLSGet(t, zeroURL+"/snowy/healthz")
	if got := zeroHeaders.Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("disabled HSTS header = %q, want empty", got)
	}

	// 3. Plain HTTP NEVER emits HSTS (even with trusted X-Forwarded-Proto: https).
	plainSrv, err := New(context.Background(), Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       t.TempDir(),
			SQLiteSyncOff: true,
		},
		HTTP: snowycfg.HTTPConfig{
			ListenAddr: "127.0.0.1:0",
		},
		Security: snowycfg.SecurityConfig{
			HashingRounds: 4,
		},
		Maintenance: snowycfg.MaintenanceConfig{
			DisableBackgroundWorkers: true,
			DisableShutdownBackup:    true,
		},
	})
	if err != nil {
		t.Fatalf("server.New(plain): %v", err)
	}
	defer func() { _ = plainSrv.Close() }()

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

	// 4. Negative HSTS max-age rejected by server.New.
	negAge := int64(-10)
	if _, err := New(context.Background(), Config{
		Dev:     true,
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		HTTP:    snowycfg.HTTPConfig{HSTSMaxAge: &negAge},
	}); err == nil {
		t.Fatal("expected server.New to reject negative HSTSMaxAge")
	}
}

func TestWaitGroupWithTimeoutBoundsHangingWorkers(t *testing.T) {
	t.Parallel()

	// 1. Completing worker returns true promptly.
	var fast sync.WaitGroup
	fast.Add(1)
	go func() {
		time.Sleep(10 * time.Millisecond)
		fast.Done()
	}()
	if !waitGroupWithTimeout(&fast, time.Second) {
		t.Fatal("waitGroupWithTimeout returned false for fast worker")
	}

	// 2. Hanging worker returns false after timeout instead of deadlocking shutdown.
	unblock := make(chan struct{})
	defer close(unblock)

	var stuck sync.WaitGroup
	stuck.Add(1)
	go func() {
		defer stuck.Done()
		<-unblock
	}()

	start := time.Now()
	if waitGroupWithTimeout(&stuck, 40*time.Millisecond) {
		t.Fatal("waitGroupWithTimeout returned true for stuck worker")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("waitGroupWithTimeout took %v, want ~40ms", elapsed)
	}
}

func TestServeListenerShutdownBoundsHangingHTTPHandler(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)

	srv, err := New(context.Background(), Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       t.TempDir(),
			SQLiteSyncOff: true,
		},
		HTTP: snowycfg.HTTPConfig{
			ListenAddr:      "127.0.0.1:0",
			ShutdownTimeout: 100 * time.Millisecond,
		},
		Security: snowycfg.SecurityConfig{
			HashingRounds: 4,
		},
		Maintenance: snowycfg.MaintenanceConfig{
			DisableBackgroundWorkers: true,
			DisableShutdownBackup:    true,
		},
		S3Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(started)
			<-release
			w.WriteHeader(http.StatusOK)
		}),
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = srv.Close()
		t.Fatalf("net.Listen: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.ServeListener(runCtx, ln)
	}()

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		resp, reqErr := http.Get("http://" + ln.Addr().String() + "/hanging-bucket/obj")
		if reqErr == nil {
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
