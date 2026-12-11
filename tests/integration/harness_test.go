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
	"maps"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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

type memberBundle struct {
	Token  string
	Cred   s3Cred
	Client *s3.Client
}

type serverOptions struct {
	cfg                 server.Config
	useTLS              bool
	persistentSecretKey bool
	skipBootstrap       bool
}

type serverOpt func(*serverOptions)

func withConfig(fn func(*server.Config)) serverOpt {
	return func(o *serverOptions) { fn(&o.cfg) }
}

func withTLS() serverOpt {
	return func(o *serverOptions) { o.useTLS = true }
}

func withDevMode() serverOpt {
	return func(o *serverOptions) { o.cfg.Dev = true }
}

func withDefaultBucketType(st storage.StorageType) serverOpt {
	return func(o *serverOptions) { o.cfg.Storage.DefaultBucketType = st }
}

func withPersistentSecretKey() serverOpt {
	return func(o *serverOptions) { o.persistentSecretKey = true }
}

func withExplicitSecretKeys(secretKey string, previous ...string) serverOpt {
	return func(o *serverOptions) {
		o.cfg.Security.SecretKey = secretKey
		o.cfg.Security.PreviousSecretKeys = previous
	}
}

func withDataDir(dir string) serverOpt {
	return func(o *serverOptions) { o.cfg.Storage.DataDir = dir }
}

func withSkipBootstrap() serverOpt {
	return func(o *serverOptions) { o.skipBootstrap = true }
}

func withAuditSinks(sinks ...audit.Sink) serverOpt {
	return func(o *serverOptions) { o.cfg.Audit.Sinks = sinks }
}

func withWebhookPolicy(allowHTTP bool, allowedCIDRs ...string) serverOpt {
	return func(o *serverOptions) {
		v := allowHTTP
		o.cfg.Telemetry.WebhookAllowHTTP = &v
		o.cfg.Telemetry.WebhookAllowedCIDRs = allowedCIDRs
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

func buildServerConfig(t *testing.T, tmpDir string, opts []serverOpt) (serverOptions, string, *tls.Config) {
	t.Helper()

	cfgOpts := serverOptions{}
	cfgOpts.cfg.Storage.DefaultBucketType = storage.StorageCAS
	cfgOpts.cfg.Storage.SQLiteSyncOff = true
	cfgOpts.cfg.Storage.TemplateDB = testutil.MustTemplateDBBytes(t)
	cfgOpts.cfg.HTTP.ShutdownTimeout = 5 * time.Second
	cfgOpts.cfg.Security.HashingRounds = hash.MinRounds
	cfgOpts.cfg.Maintenance.WorkerConcurrency = 2
	cfgOpts.cfg.Maintenance.DisableBackgroundWorkers = true
	cfgOpts.cfg.Maintenance.DisableShutdownBackup = true
	for _, fn := range opts {
		fn(&cfgOpts)
	}

	scheme := "http"
	var clientTLS *tls.Config
	if cfgOpts.useTLS {
		cfgOpts.cfg.HTTP.TLSCert, cfgOpts.cfg.HTTP.TLSKey, clientTLS = generateSelfSignedCert(t, tmpDir, cfgOpts.cfg.HTTP.S3Domain)
		scheme = "https"
	}
	if cfgOpts.cfg.Security.SecretKey == "" && cfgOpts.persistentSecretKey {
		cfgOpts.cfg.Security.SecretKey = randomMasterKey(t)
	}
	if cfgOpts.cfg.Storage.DataDir == "" {
		cfgOpts.cfg.Storage.DataDir = filepath.Join(tmpDir, "data")
	}
	if cfgOpts.cfg.Audit.StdoutWriter == nil {
		cfgOpts.cfg.Audit.StdoutWriter = io.Discard
	}
	if cfgOpts.cfg.Telemetry.Logger == nil && cfgOpts.cfg.Telemetry.LogWriter == nil {
		cfgOpts.cfg.Telemetry.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return cfgOpts, scheme, clientTLS
}

func startTestServer(t *testing.T, opts ...serverOpt) *testEnv {
	t.Helper()

	cfgOpts, scheme, clientTLS := buildServerConfig(t, t.TempDir(), opts)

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
	cfgOpts.cfg.HTTP.ListenAddr = addr

	var bootstrapBuf bytes.Buffer
	cfgOpts.cfg.BootstrapStderr = &bootstrapBuf
	srvCtx, cancel := context.WithCancel(context.Background())

	srv, err := server.New(srvCtx, cfgOpts.cfg)
	if err != nil {
		cancel()
		_ = ln.Close()
		t.Fatalf("server.New: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- srv.ServeListener(srvCtx, ln) }()

	httpClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: clientTLS},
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
		s3Domain:   cfgOpts.cfg.HTTP.S3Domain,
		tlsConfig:  clientTLS,
		httpClient: httpClient,
		shutdown:   shutdownFn,
	}

	env.waitReady()
	if !cfgOpts.skipBootstrap {
		env.bootstrapAdmin(cfgOpts.cfg.Dev, bootstrapBuf.String())
	}
	return env
}

func (e *testEnv) bootstrapAdmin(devMode bool, stderrText string) {
	e.t.Helper()
	if devMode {
		e.adminToken = e.login("admin", extractDevAdminPassword(e.t, stderrText))
	} else {
		setupToken := extractSetupToken(e.t, stderrText)
		var bootResp struct {
			Token string `json:"token"`
		}
		e.doControlJSON(http.MethodPost, "/snowy/api/v1/bootstrap", "", map[string]any{
			"setup_token": setupToken,
			"username":    "admin",
			"password":    "admin-pass-12345",
		}, http.StatusCreated, &bootResp)
		if bootResp.Token == "" {
			e.t.Fatal("bootstrap returned empty admin token")
		}
		e.adminToken = bootResp.Token
	}
	e.adminKey = e.createKey(e.adminToken, map[string]any{
		"name":   "admin-root",
		"grants": "inherit",
	})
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
		trimmed := strings.TrimSpace(line)
		if tok, ok := strings.CutPrefix(trimmed, prefix); ok && tok != "" {
			return strings.TrimSpace(tok)
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				SetupToken string `json:"setup_token"`
			}
			if err := json.Unmarshal([]byte(trimmed), &notice); err == nil && notice.SetupToken != "" {
				return notice.SetupToken
			}
		}
	}
	t.Fatalf("setup token not found in bootstrap stderr: %q", stderrText)
	return ""
}

func extractDevAdminPassword(t *testing.T, stderrText string) string {
	t.Helper()
	const marker = "password="
	for line := range strings.SplitSeq(stderrText, "\n") {
		trimmed := strings.TrimSpace(line)
		if _, after, ok := strings.Cut(trimmed, marker); ok && after != "" {
			return strings.TrimSpace(after)
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				Password string `json:"password"`
			}
			if err := json.Unmarshal([]byte(trimmed), &notice); err == nil && notice.Password != "" {
				return notice.Password
			}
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

func (e *testEnv) doControlRawJSON(method, path, token string, payload any) (int, []byte) {
	e.t.Helper()

	var body []byte
	headers := map[string]string{"Accept": "application/json"}
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			e.t.Fatalf("marshal request body for %s %s: %v", method, path, err)
		}
		body = encoded
		headers["Content-Type"] = "application/json"
	}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	resp, respBody := e.doRawHTTP(method, path, body, headers)
	return resp.StatusCode, respBody
}

func (e *testEnv) doControlJSON(method, path, token string, body any, wantStatus int, out any) {
	e.t.Helper()

	status, respBody := e.doControlRawJSON(method, path, token, body)
	if status != wantStatus {
		e.t.Fatalf("%s %s status = %d, want %d (body=%s)", method, path, status, wantStatus, string(respBody))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			e.t.Fatalf("unmarshal response for %s %s: %v (body=%s)", method, path, err, string(respBody))
		}
	}
}

type rawHTTPResp struct {
	StatusCode    int
	Header        http.Header
	ContentLength int64
}

func (e *testEnv) doRawHTTP(method, pathOrURL string, body []byte, headers map[string]string) (rawHTTPResp, []byte) {
	e.t.Helper()

	target := pathOrURL
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = e.baseURL + pathOrURL
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, target, reader)
	if err != nil {
		e.t.Fatalf("new request %s %s: %v", method, target, err)
	}
	if body != nil {
		req.ContentLength = int64(len(body))
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s failed: %v", method, target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes := readAllClose(e.t, resp.Body)
	return rawHTTPResp{
		StatusCode:    resp.StatusCode,
		Header:        resp.Header.Clone(),
		ContentLength: resp.ContentLength,
	}, respBytes
}

func (e *testEnv) doHostHTTP(method, host, path string, headers map[string]string) (rawHTTPResp, []byte) {
	e.t.Helper()
	merged := make(map[string]string, len(headers)+1)
	maps.Copy(merged, headers)
	merged["Host"] = host
	return e.doRawHTTP(method, path, nil, merged)
}

func (e *testEnv) doSignedRawS3(cred s3Cred, method, pathAndQuery string, body []byte, headers map[string]string) (rawHTTPResp, []byte) {
	e.t.Helper()

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, e.baseURL+pathAndQuery, reader)
	if err != nil {
		e.t.Fatalf("new signed request %s %s: %v", method, pathAndQuery, err)
	}
	req.ContentLength = int64(len(body))
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}

	payloadHash := req.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}
	signer := v4.NewSigner()
	if err := signer.SignHTTP(
		context.Background(),
		aws.Credentials{
			AccessKeyID:     cred.AccessKeyID,
			SecretAccessKey: cred.SecretAccessKey,
			SessionToken:    cred.SessionToken,
		},
		req,
		payloadHash,
		"s3",
		testRegion,
		time.Now().UTC(),
		func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		},
	); err != nil {
		e.t.Fatalf("SignHTTP %s %s: %v", method, pathAndQuery, err)
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.t.Fatalf("do signed S3 %s %s: %v", method, pathAndQuery, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes := readAllClose(e.t, resp.Body)
	return rawHTTPResp{
		StatusCode:    resp.StatusCode,
		Header:        resp.Header.Clone(),
		ContentLength: resp.ContentLength,
	}, respBytes
}

type browserPostOptions struct {
	Fields          map[string]string
	Conditions      []any
	Filename        string
	OmitAutoKeyCond bool
	FileFirst       bool
}

func (e *testEnv) doBrowserPost(cred s3Cred, bucket, key string, payload []byte, opts browserPostOptions) (rawHTTPResp, []byte) {
	e.t.Helper()

	now := time.Now().UTC()
	dateScope := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	credScope := fmt.Sprintf("%s/%s/%s/s3/aws4_request", cred.AccessKeyID, dateScope, testRegion)

	conditions := []any{
		map[string]string{"bucket": bucket},
		map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
		map[string]string{"x-amz-credential": credScope},
		map[string]string{"x-amz-date": amzDate},
	}
	if !opts.OmitAutoKeyCond && key != "" {
		conditions = append(conditions, map[string]string{"key": key})
	}
	fieldKeys := slices.Sorted(maps.Keys(opts.Fields))
	for _, k := range fieldKeys {
		conditions = append(conditions, map[string]string{k: opts.Fields[k]})
	}
	conditions = append(conditions, opts.Conditions...)

	policyDoc := map[string]any{
		"expiration": now.Add(15 * time.Minute).Format(time.RFC3339),
		"conditions": conditions,
	}
	policyB64, sigHex := signPostPolicy(e.t, policyDoc, testRegion, dateScope, cred.SecretAccessKey)

	filename := opts.Filename
	if filename == "" {
		filename = key
	}
	filePart := multipartField{name: "file", filename: filename, body: payload}

	parts := make([]multipartField, 0, len(fieldKeys)+7)
	if opts.FileFirst {
		parts = append(parts, filePart)
	}
	if key != "" {
		parts = append(parts, multipartField{name: "key", body: []byte(key)})
	}
	for _, k := range fieldKeys {
		parts = append(parts, multipartField{name: k, body: []byte(opts.Fields[k])})
	}
	parts = append(parts,
		multipartField{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
		multipartField{name: "X-Amz-Credential", body: []byte(credScope)},
		multipartField{name: "X-Amz-Date", body: []byte(amzDate)},
		multipartField{name: "policy", body: []byte(policyB64)},
		multipartField{name: "X-Amz-Signature", body: []byte(sigHex)},
	)
	if !opts.FileFirst {
		parts = append(parts, filePart)
	}

	formBuf, formCT := buildMultipartForm(e.t, parts)
	return e.doRawHTTP(http.MethodPost, "/"+bucket, formBuf.Bytes(), map[string]string{
		"Content-Type": formCT,
	})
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

func (e *testEnv) createMember(username, role string, grants any, opts ...func(*s3.Options)) memberBundle {
	e.t.Helper()
	if role == "" {
		role = "member"
	}
	if grants == nil {
		grants = "inherit"
	}
	password := username + "-pass-12345"
	e.createUser(username, "human", role, password)
	tok := e.login(username, password)
	cred := e.createKey(tok, map[string]any{
		"name":   username + "-key",
		"grants": grants,
	})
	return memberBundle{
		Token:  tok,
		Cred:   cred,
		Client: e.s3Client(cred, opts...),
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
	headers := map[string]string{}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	resp, body := e.doRawHTTP(http.MethodGet, "/snowy/metrics", nil, headers)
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
		e.t.Fatal("s3VirtualHostClient requires server started with S3Domain configured")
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

func generateSSECKey(t *testing.T) (keyB64, keyMD5 string) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("generate SSE-C key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw), computeMD5B64(raw)
}

func randomMasterKey(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(raw)
}

func parseAuditLines(t *testing.T, raw string) []audit.Event {
	t.Helper()
	var events []audit.Event
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal audit JSONL %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

type recordingAuditSink struct {
	name    string
	mu      sync.Mutex
	failErr error
	buf     testutil.SyncBuffer
}

func (s *recordingAuditSink) Name() string {
	if s.name != "" {
		return s.name
	}
	return "file"
}

func (s *recordingAuditSink) Write(line []byte, _ bool) error {
	s.mu.Lock()
	err := s.failErr
	s.mu.Unlock()
	if err != nil {
		return err
	}
	_, writeErr := s.buf.Write(line)
	return writeErr
}

func (s *recordingAuditSink) Reopen() error  { return nil }
func (s *recordingAuditSink) Close() error   { return nil }
func (s *recordingAuditSink) Reset()         { s.buf.Reset() }
func (s *recordingAuditSink) String() string { return s.buf.String() }

func (s *recordingAuditSink) SetError(err error) {
	s.mu.Lock()
	s.failErr = err
	s.mu.Unlock()
}

func (s *recordingAuditSink) Events(t *testing.T) []audit.Event {
	t.Helper()
	return parseAuditLines(t, s.buf.String())
}

func (s *recordingAuditSink) HasAction(t *testing.T, action string, category audit.Category) bool {
	t.Helper()
	for _, ev := range s.Events(t) {
		if ev.Action == action && ev.Category == category && ev.Stage == audit.StageOutcome {
			return true
		}
	}
	return false
}

func (s *recordingAuditSink) WaitFor(t *testing.T, timeout time.Duration, pred func(audit.Event) bool) audit.Event {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, ev := range s.Events(t) {
			if pred(ev) {
				return ev
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for matching audit event; captured:\n%s", s.buf.String())
	return audit.Event{}
}

type headerInjectRoundTripper struct {
	base    http.RoundTripper
	headers map[string]string
}

func (rt *headerInjectRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	for k, v := range rt.headers {
		cloned.Header.Set(k, v)
	}
	return rt.base.RoundTrip(cloned)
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
