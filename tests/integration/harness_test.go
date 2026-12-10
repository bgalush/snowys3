package integration_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/crc64"
	"io"
	"log/slog"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/services"
)

const testRegion = "us-east-1"

var allStorageTypes = []storage.StorageType{
	storage.StorageCAS,
	storage.StorageFiletree,
	storage.StorageMemory,
}

type s3Cred struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

type serverOptions struct {
	s3Domain                 string
	websiteDomain            string
	websiteCustomDomains     []string
	allowedHosts             []string
	useTLS                   bool
	devMode                  bool
	disableBackgroundWorkers bool
	defaultBucketType        storage.StorageType
	allowMemberBucketCreate  bool
	defaultBlockPublicAccess bool
	persistentSecretKey      bool
	secretKey                string
	previousSecretKeys       []string
	dataDir                  string
	trustedProxies           []string
	publicURL                string
	skipBootstrap            bool
	logLevel                 string
	logFormat                string
	logWriter                io.Writer
	useDefaultLogger         bool
	auditLevel               string
	auditMode                string
	auditLogPath             string
	auditStdout              bool
	auditLogMaxSize          *int64
	auditLogMaxBackups       *int
	auditLogMaxAge           *time.Duration
	auditLogCompress         *bool
	auditRedactPII           string
	auditStdoutWriter        io.Writer
	auditSinks               []audit.Sink
	webhookAllowedCIDRs      []string
	webhookAllowHTTP         *bool
	webhookTimeout           time.Duration
	webhookQueueSize         int
	webhookConcurrency       int
	webhookBackoffs          []time.Duration
	auditWebhookURL          string
	auditWebhookSecret       string
	auditWebhookToken        string
	auditWebhookBatchSize    int
	auditWebhookFlush        time.Duration
}

type serverOpt func(*serverOptions)

func withS3Domain(domain string) serverOpt {
	return func(o *serverOptions) { o.s3Domain = domain }
}

func withWebsiteDomain(domain string) serverOpt {
	return func(o *serverOptions) { o.websiteDomain = domain }
}

func withWebsiteCustomDomains(domains ...string) serverOpt {
	return func(o *serverOptions) { o.websiteCustomDomains = domains }
}

func withAllowedHosts(hosts ...string) serverOpt {
	return func(o *serverOptions) { o.allowedHosts = hosts }
}

func withTLS() serverOpt {
	return func(o *serverOptions) { o.useTLS = true }
}

func withDevMode() serverOpt {
	return func(o *serverOptions) { o.devMode = true }
}

func withDisableBackgroundWorkers() serverOpt {
	return func(o *serverOptions) { o.disableBackgroundWorkers = true }
}

func withDefaultBucketType(st storage.StorageType) serverOpt {
	return func(o *serverOptions) { o.defaultBucketType = st }
}

func withAllowMemberBucketCreate(allow bool) serverOpt {
	return func(o *serverOptions) { o.allowMemberBucketCreate = allow }
}

func withDefaultBlockPublicAccess(enabled bool) serverOpt {
	return func(o *serverOptions) { o.defaultBlockPublicAccess = enabled }
}

func withPersistentSecretKey() serverOpt {
	return func(o *serverOptions) { o.persistentSecretKey = true }
}

func withExplicitSecretKeys(secretKey string, previous ...string) serverOpt {
	return func(o *serverOptions) {
		o.secretKey = secretKey
		o.previousSecretKeys = previous
	}
}

func withDataDir(dir string) serverOpt {
	return func(o *serverOptions) { o.dataDir = dir }
}

func withTrustedProxies(proxies []string) serverOpt {
	return func(o *serverOptions) { o.trustedProxies = proxies }
}

func withPublicURL(publicURL string) serverOpt {
	return func(o *serverOptions) { o.publicURL = publicURL }
}

func withSkipBootstrap() serverOpt {
	return func(o *serverOptions) { o.skipBootstrap = true }
}

func withAuditLevel(level string) serverOpt {
	return func(o *serverOptions) { o.auditLevel = level }
}

func withAuditMode(mode string) serverOpt {
	return func(o *serverOptions) { o.auditMode = mode }
}

func withAuditRedactPII(mode string) serverOpt {
	return func(o *serverOptions) { o.auditRedactPII = mode }
}

func withAuditStdoutWriter(w io.Writer) serverOpt {
	return func(o *serverOptions) { o.auditStdoutWriter = w }
}

func withAuditSinks(sinks ...audit.Sink) serverOpt {
	return func(o *serverOptions) { o.auditSinks = sinks }
}

func withAuditLogPath(path string) serverOpt {
	return func(o *serverOptions) { o.auditLogPath = path }
}

func withAuditWebhook(url, secret, token string, batchSize int, flushInterval time.Duration) serverOpt {
	return func(o *serverOptions) {
		o.auditWebhookURL = url
		o.auditWebhookSecret = secret
		o.auditWebhookToken = token
		o.auditWebhookBatchSize = batchSize
		o.auditWebhookFlush = flushInterval
	}
}

func withWebhookPolicy(allowHTTP bool, allowedCIDRs ...string) serverOpt {
	return func(o *serverOptions) {
		v := allowHTTP
		o.webhookAllowHTTP = &v
		o.webhookAllowedCIDRs = allowedCIDRs
	}
}

func withWebhookBackoffs(backoffs ...time.Duration) serverOpt {
	return func(o *serverOptions) {
		o.webhookBackoffs = backoffs
	}
}

func withWebhookQueueConfig(queueSize, concurrency int) serverOpt {
	return func(o *serverOptions) {
		o.webhookQueueSize = queueSize
		o.webhookConcurrency = concurrency
	}
}

func withDiagnosticLog(level, format string, w io.Writer) serverOpt {
	return func(o *serverOptions) {
		o.logLevel = level
		o.logFormat = format
		o.logWriter = w
		o.useDefaultLogger = true
	}
}

type testEnv struct {
	t          *testing.T
	srv        *server.Server
	addr       string
	port       string
	scheme     string
	baseURL    string
	s3Domain   string
	tlsConfig  *tls.Config
	httpClient *http.Client
	adminToken string
	adminKey   s3Cred
	shutdown   func()
}

// openDataVersionObserver opens an independent single-connection read-only SQLite
// handle to observe PRAGMA data_version deterministically across read-only tests.
// Querying PRAGMA data_version on the server's multi-connection pool is invalid
// because data_version is tracked per SQLite connection.
func (e *testEnv) openDataVersionObserver(t *testing.T) func(context.Context) int64 {
	t.Helper()
	roDB, err := sql.Open("sqlite", "file:"+e.srv.Dirs.DBPath()+"?mode=ro")
	if err != nil {
		t.Fatalf("sql.Open(ro): %v", err)
	}
	roDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = roDB.Close() })
	return func(ctx context.Context) int64 {
		t.Helper()
		var ver int64
		if err := roDB.QueryRowContext(ctx, "PRAGMA data_version").Scan(&ver); err != nil {
			t.Fatalf("PRAGMA data_version: %v", err)
		}
		return ver
	}
}

func startTestServer(t *testing.T, opts ...serverOpt) *testEnv {
	t.Helper()

	cfgOpts := serverOptions{
		defaultBucketType:        storage.StorageCAS,
		disableBackgroundWorkers: true,
	}
	for _, fn := range opts {
		fn(&cfgOpts)
	}

	tmpDir := t.TempDir()
	var certPath, keyPath string
	var clientTLS *tls.Config
	scheme := "http"
	if cfgOpts.useTLS {
		certPath, keyPath, clientTLS = generateSelfSignedCert(t, tmpDir, cfgOpts.s3Domain)
		scheme = "https"
	}

	secretKey := cfgOpts.secretKey
	if secretKey == "" && cfgOpts.persistentSecretKey {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			t.Fatalf("generate secret key: %v", err)
		}
		secretKey = "base64:" + base64.StdEncoding.EncodeToString(raw)
	}

	dataDir := cfgOpts.dataDir
	if dataDir == "" {
		dataDir = filepath.Join(tmpDir, "data")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}

	var bootstrapBuf bytes.Buffer
	srvCtx, cancel := context.WithCancel(context.Background())

	auditStdoutWriter := cfgOpts.auditStdoutWriter
	if auditStdoutWriter == nil {
		auditStdoutWriter = io.Discard
	}
	var logger *slog.Logger
	if !cfgOpts.useDefaultLogger {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	srv, err := server.New(srvCtx, server.Config{
		DataDir:                   dataDir,
		ListenAddr:                addr,
		PublicURL:                 cfgOpts.publicURL,
		S3Domain:                  cfgOpts.s3Domain,
		WebsiteDomain:             cfgOpts.websiteDomain,
		WebsiteCustomDomains:      cfgOpts.websiteCustomDomains,
		AllowedHosts:              cfgOpts.allowedHosts,
		SecretKey:                 secretKey,
		PreviousSecretKeys:        cfgOpts.previousSecretKeys,
		TrustedProxies:            cfgOpts.trustedProxies,
		BootstrapStderr:           &bootstrapBuf,
		TLSCert:                   certPath,
		TLSKey:                    keyPath,
		Dev:                       cfgOpts.devMode,
		WorkerConcurrency:         2,
		HashingRounds:             hash.MinRounds,
		DisableBackgroundWorkers:  cfgOpts.disableBackgroundWorkers,
		DisableShutdownBackup:     true,
		SQLiteSyncOff:             true,
		TemplateDB:                testutil.MustTemplateDBBytes(t),
		DefaultBucketType:         cfgOpts.defaultBucketType,
		AllowMemberBucketCreate:   cfgOpts.allowMemberBucketCreate,
		DefaultBlockPublicAccess:  cfgOpts.defaultBlockPublicAccess,
		ShutdownTimeout:           5 * time.Second,
		LogLevel:                  cfgOpts.logLevel,
		LogFormat:                 cfgOpts.logFormat,
		LogWriter:                 cfgOpts.logWriter,
		Logger:                    logger,
		AuditLevel:                cfgOpts.auditLevel,
		AuditMode:                 cfgOpts.auditMode,
		AuditLogPath:              cfgOpts.auditLogPath,
		AuditStdout:               cfgOpts.auditStdout,
		AuditLogMaxSize:           cfgOpts.auditLogMaxSize,
		AuditLogMaxBackups:        cfgOpts.auditLogMaxBackups,
		AuditLogMaxAge:            cfgOpts.auditLogMaxAge,
		AuditLogCompress:          cfgOpts.auditLogCompress,
		AuditRedactPII:            cfgOpts.auditRedactPII,
		AuditStdoutWriter:         auditStdoutWriter,
		AuditSinks:                cfgOpts.auditSinks,
		WebhookAllowedCIDRs:       cfgOpts.webhookAllowedCIDRs,
		WebhookAllowHTTP:          cfgOpts.webhookAllowHTTP,
		WebhookTimeout:            cfgOpts.webhookTimeout,
		WebhookQueueSize:          cfgOpts.webhookQueueSize,
		WebhookConcurrency:        cfgOpts.webhookConcurrency,
		WebhookBackoffs:           cfgOpts.webhookBackoffs,
		AuditWebhookURL:           cfgOpts.auditWebhookURL,
		AuditWebhookSecret:        cfgOpts.auditWebhookSecret,
		AuditWebhookToken:         cfgOpts.auditWebhookToken,
		AuditWebhookBatchSize:     cfgOpts.auditWebhookBatchSize,
		AuditWebhookFlushInterval: cfgOpts.auditWebhookFlush,
	})
	if err != nil {
		cancel()
		_ = ln.Close()
		t.Fatalf("server.New: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(srvCtx, ln)
	}()

	tr := &http.Transport{
		TLSClientConfig: clientTLS,
	}
	httpClient := &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var shutdownOnce sync.Once
	shutdownFn := func() {
		shutdownOnce.Do(func() {
			httpClient.CloseIdleConnections()
			cancel()
			if runErr := <-done; runErr != nil {
				t.Errorf("ServeListener shutdown error: %v", runErr)
			}
		})
	}
	t.Cleanup(shutdownFn)

	env := &testEnv{
		t:          t,
		srv:        srv,
		addr:       addr,
		port:       port,
		scheme:     scheme,
		baseURL:    scheme + "://" + addr,
		s3Domain:   cfgOpts.s3Domain,
		tlsConfig:  clientTLS,
		httpClient: httpClient,
		shutdown:   shutdownFn,
	}

	env.waitReady()

	if !cfgOpts.skipBootstrap {
		if cfgOpts.devMode {
			devPass := extractDevAdminPassword(t, bootstrapBuf.String())
			env.adminToken = env.login("admin", devPass)
		} else {
			setupToken := extractSetupToken(t, bootstrapBuf.String())
			var bootResp struct {
				Token string `json:"token"`
			}
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/bootstrap", "", map[string]any{
				"setup_token": setupToken,
				"username":    "admin",
				"password":    "admin-pass-12345",
			}, http.StatusCreated, &bootResp)
			if bootResp.Token == "" {
				t.Fatal("bootstrap returned empty admin token")
			}
			env.adminToken = bootResp.Token
		}

		env.adminKey = env.createKey(env.adminToken, map[string]any{
			"name":   "admin-root",
			"grants": "inherit",
		})
	}

	return env
}

func (e *testEnv) waitReady() {
	e.t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, e.baseURL+"/snowy/readyz", nil)
		if err != nil {
			e.t.Fatalf("build readyz request: %v", err)
		}
		resp, err := e.httpClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	e.t.Fatalf("server at %s did not become ready in time", e.baseURL)
}

func extractSetupToken(t *testing.T, stderrText string) string {
	t.Helper()
	const prefix = "First-boot setup token (single-use): "
	for line := range strings.SplitSeq(stderrText, "\n") {
		if tok, ok := strings.CutPrefix(strings.TrimSpace(line), prefix); ok && tok != "" {
			return strings.TrimSpace(tok)
		}
	}
	t.Fatalf("setup token not found in bootstrap stderr: %q", stderrText)
	return ""
}

func extractDevAdminPassword(t *testing.T, stderrText string) string {
	t.Helper()
	const marker = "password="
	for line := range strings.SplitSeq(stderrText, "\n") {
		if _, after, ok := strings.Cut(strings.TrimSpace(line), marker); ok && after != "" {
			return strings.TrimSpace(after)
		}
	}
	t.Fatalf("dev admin password not found in bootstrap stderr: %q", stderrText)
	return ""
}

func generateSelfSignedCert(t *testing.T, dir, s3Domain string) (string, string, *tls.Config) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}

	dnsNames := []string{"localhost"}
	if s3Domain != "" {
		dnsNames = append(dnsNames, s3Domain, "*."+s3Domain)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "snowy-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              dnsNames,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("AppendCertsFromPEM failed")
	}

	return certPath, keyPath, &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
}

func (e *testEnv) doControlJSON(method, path, token string, body any, wantStatus int, out any) {
	e.t.Helper()

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal request body for %s %s: %v", method, path, err)
		}
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(context.Background(), method, e.baseURL+path, reader)
	if err != nil {
		e.t.Fatalf("new request %s %s: %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read response body for %s %s: %v", method, path, err)
	}
	if resp.StatusCode != wantStatus {
		e.t.Fatalf("%s %s status = %d, want %d (body=%s)", method, path, resp.StatusCode, wantStatus, string(respBody))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			e.t.Fatalf("unmarshal response for %s %s: %v (body=%s)", method, path, err, string(respBody))
		}
	}
}

func (e *testEnv) createUser(username, kind, role, password string) {
	e.t.Helper()
	payload := map[string]any{
		"username": username,
		"kind":     kind,
		"role":     role,
	}
	if password != "" {
		payload["password"] = password
	}
	e.doControlJSON(http.MethodPost, "/snowy/api/v1/users", e.adminToken, payload, http.StatusCreated, nil)
}

func (e *testEnv) login(username, password string) string {
	e.t.Helper()
	var resp struct {
		Token string `json:"token"`
	}
	e.doControlJSON(http.MethodPost, "/snowy/api/v1/login", "", map[string]any{
		"username": username,
		"password": password,
	}, http.StatusOK, &resp)
	if resp.Token == "" {
		e.t.Fatalf("login for %q returned empty token", username)
	}
	return resp.Token
}

func (e *testEnv) createKey(token string, body map[string]any) s3Cred {
	e.t.Helper()
	var resp struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	e.doControlJSON(http.MethodPost, "/snowy/api/v1/keys", token, body, http.StatusCreated, &resp)
	if resp.Credential.AccessKeyID == "" || resp.SecretAccessKey == "" {
		e.t.Fatalf("createKey returned empty credentials: %+v", resp)
	}
	return s3Cred{
		AccessKeyID:     resp.Credential.AccessKeyID,
		SecretAccessKey: resp.SecretAccessKey,
	}
}

func (e *testEnv) createBucketCP(token, name string, st storage.StorageType) {
	e.t.Helper()
	e.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", token, map[string]any{
		"name":         name,
		"storage_type": string(st),
	}, http.StatusCreated, nil)
}

func (e *testEnv) upsertBucketGrant(token, bucket, username string, perms []string) {
	e.t.Helper()
	e.doControlJSON(
		http.MethodPut,
		fmt.Sprintf("/snowy/api/v1/buckets/%s/grants/%s", url.PathEscape(bucket), url.PathEscape(username)),
		token,
		map[string]any{"permissions": perms},
		http.StatusOK,
		nil,
	)
}

func (e *testEnv) scrapeMetrics(token string) string {
	e.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, e.baseURL+"/snowy/metrics", nil)
	if err != nil {
		e.t.Fatalf("build metrics request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.t.Fatalf("GET /snowy/metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read metrics body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("GET /snowy/metrics status = %d, want 200 (body=%s)", resp.StatusCode, string(body))
	}
	return string(body)
}

func (e *testEnv) expireCredential(accessKeyID string) {
	e.t.Helper()

	appCtx := e.srv.App.Context(context.Background())
	svc := services.From(appCtx)
	if svc == nil || svc.WriterGate == nil {
		e.t.Fatal("services WriterGate not available")
	}

	past := time.Now().UTC().Add(-2 * time.Minute)
	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, err := db.Table("s3_credentials").
			Where("access_key_id", "=", accessKeyID).
			Update(txCtx, db.Values{
				"expires_at": past,
				"updated_at": past,
			})
		return err
	}); err != nil {
		e.t.Fatalf("expireCredential(%q): %v", accessKeyID, err)
	}
}

func (e *testEnv) newHTTPClientWithTransport(rt http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: rt,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (e *testEnv) s3Client(cred s3Cred, optFns ...func(*s3.Options)) *s3.Client {
	e.t.Helper()
	return e.s3ClientWithHTTP(cred, e.httpClient, e.baseURL, true, optFns...)
}

func (e *testEnv) s3ClientWithTransport(cred s3Cred, rt http.RoundTripper, optFns ...func(*s3.Options)) *s3.Client {
	e.t.Helper()
	hc := e.newHTTPClientWithTransport(rt)
	return e.s3ClientWithHTTP(cred, hc, e.baseURL, true, optFns...)
}

func (e *testEnv) s3VirtualHostClient(cred s3Cred, optFns ...func(*s3.Options)) *s3.Client {
	e.t.Helper()
	if e.s3Domain == "" {
		e.t.Fatal("s3VirtualHostClient requires server started with withS3Domain")
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: e.tlsConfig,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			hostLower := strings.ToLower(host)
			if hostLower == e.s3Domain || strings.HasSuffix(hostLower, "."+e.s3Domain) {
				return dialer.DialContext(ctx, network, e.addr)
			}
			return dialer.DialContext(ctx, network, address)
		},
	}
	hc := e.newHTTPClientWithTransport(tr)
	e.t.Cleanup(hc.CloseIdleConnections)

	endpoint := fmt.Sprintf("%s://%s:%s", e.scheme, e.s3Domain, e.port)
	return e.s3ClientWithHTTP(cred, hc, endpoint, false, optFns...)
}

func (e *testEnv) s3ClientWithHTTP(
	cred s3Cred,
	hc *http.Client,
	endpoint string,
	usePathStyle bool,
	optFns ...func(*s3.Options),
) *s3.Client {
	e.t.Helper()

	cfg, err := config.LoadDefaultConfig(
		context.Background(),
		config.WithRegion(testRegion),
		config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(cred.AccessKeyID, cred.SecretAccessKey, cred.SessionToken),
		),
		config.WithHTTPClient(hc),
		config.WithRetryMaxAttempts(1),
		config.WithSharedConfigFiles([]string{}),
		config.WithSharedCredentialsFiles([]string{}),
	)
	if err != nil {
		e.t.Fatalf("LoadDefaultConfig: %v", err)
	}

	baseOpts := []func(*s3.Options){
		func(o *s3.Options) {
			o.BaseEndpoint = aws.String(endpoint)
			o.UsePathStyle = usePathStyle
		},
	}
	baseOpts = append(baseOpts, optFns...)
	return s3.NewFromConfig(cfg, baseOpts...)
}

func assertS3Error(t *testing.T, err error, wantStatus int, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected S3 error (status=%d, code=%q), got nil", wantStatus, wantCode)
	}

	if wantStatus != 0 {
		var respErr *awshttp.ResponseError
		if !errors.As(err, &respErr) {
			t.Fatalf("expected *awshttp.ResponseError for status %d, got %T: %v", wantStatus, err, err)
		}
		if respErr.HTTPStatusCode() != wantStatus {
			t.Fatalf("HTTP status = %d, want %d (err=%v)", respErr.HTTPStatusCode(), wantStatus, err)
		}
	}

	if wantCode != "" {
		var apiErr smithy.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected smithy.APIError for code %q, got %T: %v", wantCode, err, err)
		}
		if apiErr.ErrorCode() != wantCode {
			t.Fatalf("S3 error code = %q, want %q (err=%v)", apiErr.ErrorCode(), wantCode, err)
		}
	}
}

func readAllClose(t *testing.T, rc io.ReadCloser) []byte {
	t.Helper()
	if rc == nil {
		return nil
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return data
}

func computeMD5B64(data []byte) string {
	sum := md5.Sum(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func computeChecksumB64(alg storage.ChecksumAlgorithm, data []byte) string {
	switch alg {
	case storage.ChecksumCRC32:
		h := crc32.NewIEEE()
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	case storage.ChecksumCRC32C:
		h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	case storage.ChecksumSHA1:
		sum := sha1.Sum(data)
		return base64.StdEncoding.EncodeToString(sum[:])
	case storage.ChecksumSHA256:
		sum := sha256.Sum256(data)
		return base64.StdEncoding.EncodeToString(sum[:])
	case storage.ChecksumCRC64NVME:
		const poly uint64 = 0x9a6c9329ac4bc9b5
		h := crc64.New(crc64.MakeTable(poly))
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	case storage.ChecksumNone:
		return ""
	default:
		return ""
	}
}

func signPostPolicy(t *testing.T, policyObj map[string]any, region, dateScope, secret string) (string, string) {
	t.Helper()

	rawJSON, err := json.Marshal(policyObj)
	if err != nil {
		t.Fatalf("marshal POST policy: %v", err)
	}
	policyB64 := base64.StdEncoding.EncodeToString(rawJSON)

	hmacSHA256 := func(key, msg []byte) []byte {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(msg)
		return mac.Sum(nil)
	}

	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateScope))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(policyB64)))
	return policyB64, sig
}

type multipartField struct {
	name     string
	filename string
	body     []byte
}

func buildMultipartForm(t *testing.T, parts []multipartField) (*bytes.Buffer, string) {
	t.Helper()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		var (
			fw  io.Writer
			err error
		)
		if p.filename != "" {
			fw, err = mw.CreateFormFile(p.name, p.filename)
		} else {
			fw, err = mw.CreateFormField(p.name)
		}
		if err != nil {
			t.Fatalf("CreateForm(%q): %v", p.name, err)
		}
		if _, err := fw.Write(p.body); err != nil {
			t.Fatalf("Write form part %q: %v", p.name, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	return &buf, mw.FormDataContentType()
}

func signExpiredPresignedGetURL(t *testing.T, baseURL, bucket, key string, cred s3Cred) string {
	t.Helper()

	target := fmt.Sprintf("%s/%s/%s?X-Amz-Expires=1", baseURL, bucket, key)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new presign request: %v", err)
	}

	signer := v4.NewSigner()
	awsCreds := aws.Credentials{
		AccessKeyID:     cred.AccessKeyID,
		SecretAccessKey: cred.SecretAccessKey,
		SessionToken:    cred.SessionToken,
	}
	past := time.Now().UTC().Add(-2 * time.Minute)
	signedURL, _, err := signer.PresignHTTP(
		context.Background(),
		awsCreds,
		req,
		"UNSIGNED-PAYLOAD",
		"s3",
		testRegion,
		past,
		func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		},
	)
	if err != nil {
		t.Fatalf("PresignHTTP expired: %v", err)
	}
	return signedURL
}

func deterministicBytes(size int, seed byte) []byte {
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = byte((i*31 + int(seed)*17 + (i >> 8)) & 0xff)
	}
	return buf
}
