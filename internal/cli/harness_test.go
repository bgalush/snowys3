package cli

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/tests"
)

type cliResult struct {
	Code   int
	Stdout string
	Stderr string
}

func isolateHome(t testing.TB) string {
	t.Helper()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	xdg := filepath.Join(tmp, "xdg")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(xdg, 0o700); err != nil {
		t.Fatalf("mkdir xdg: %v", err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	for _, k := range []string{
		"SNOWY_ADDR", "SNOWY_TOKEN", "SNOWY_PROFILE", "SNOWY_PROFILES_FILE", "SNOWY_OUTPUT", "SNOWY_QUIET",
		"SNOWY_ACCESS_KEY_ID", "SNOWY_SECRET_ACCESS_KEY", "SNOWY_SESSION_TOKEN",
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
	} {
		t.Setenv(k, "")
	}
	return home
}

func isolatedEmptyEnvCtx() context.Context {
	return WithEnvLookup(context.Background(), func(string) (string, bool) { return "", false })
}

func mapEnvLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if m == nil {
			return "", false
		}
		v, ok := m[k]
		return v, ok
	}
}

func execCLI(in io.Reader, args ...string) cliResult {
	return execCLIWithCtx(context.Background(), in, args...)
}

func execCLIWithCtx(ctx context.Context, in io.Reader, args ...string) cliResult {
	if in == nil {
		in = strings.NewReader("")
	}
	var outBuf, errBuf bytes.Buffer
	code := ExecuteContext(ctx, args, in, &outBuf, &errBuf)
	return cliResult{Code: code, Stdout: outBuf.String(), Stderr: errBuf.String()}
}

func execS3Cmd(in io.Reader, args ...string) (stdout, stderr string, err error) {
	if in == nil {
		in = strings.NewReader("")
	}
	var outBuf, errBuf bytes.Buffer
	cmd := newS3Cmd()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetIn(in)
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(args)
	err = cmd.ExecuteContext(context.Background())
	return outBuf.String(), errBuf.String(), err
}

func findSubcommand(t testing.TB, root *cobra.Command, name string) *cobra.Command {
	t.Helper()
	for _, c := range root.Commands() {
		if c.Name() == name {
			return c
		}
	}
	t.Fatalf("subcommand %q not found", name)
	return nil
}

func parseServeFlags(t testing.TB, args []string, env map[string]string) (ServeConfig, error) {
	t.Helper()
	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	serveCmd := findSubcommand(t, root, "serve")
	if err := serveCmd.Flags().Parse(args); err != nil {
		return ServeConfig{}, err
	}
	return ResolveServeConfigFromFlags(serveCmd.Flags(), mapEnvLookup(env))
}

func parseRestoreFlags(t testing.TB, args []string, env map[string]string) (RestoreConfig, error) {
	t.Helper()
	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	restoreCmd := findSubcommand(t, root, "restore")
	if err := restoreCmd.Flags().Parse(args); err != nil {
		return RestoreConfig{}, err
	}
	return ResolveRestoreConfigFromFlags(restoreCmd.Flags(), "/tmp/snap.sqlite", mapEnvLookup(env))
}

func pollUntil(t testing.TB, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cond() {
		return
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

type liveCLIEnv struct {
	t          testing.TB
	Server     *server.Server
	BaseURL    string
	AdminToken string
	AccessKey  string
	SecretKey  string
	DataDir    string
	HTTPClient *http.Client
	cancel     context.CancelFunc
	done       chan error
	stopped    bool
}

func startLiveCLIEnv(t testing.TB, opts ...tests.ServerOption) *liveCLIEnv {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()

	var bootBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())

	cfg := server.Config{
		Storage: snowycfg.StorageConfig{
			DataDir:           filepath.Join(t.TempDir(), "data"),
			DefaultBucketType: storage.StorageCAS,
		},
		HTTP: snowycfg.HTTPConfig{
			ListenAddr:      addr,
			ShutdownTimeout: 5 * time.Second,
		},
		Security: snowycfg.SecurityConfig{
			BootstrapAdminUsername: "admin",
			BootstrapAdminPassword: "admin-pass-12345",
		},
		Maintenance: snowycfg.MaintenanceConfig{
			WorkerConcurrency:        2,
			DisableBackgroundWorkers: true,
		},
		Telemetry: snowycfg.TelemetryConfig{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
		Audit: snowycfg.AuditConfig{
			Level: "off",
		},
		BootstrapStderr: &bootBuf,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	srv, err := tests.NewServer(t, ctx, cfg)
	if err != nil {
		cancel()
		_ = ln.Close()
		t.Fatalf("tests.NewServer: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(ctx, ln)
	}()

	env := &liveCLIEnv{
		t:          t,
		Server:     srv,
		BaseURL:    "http://" + addr,
		DataDir:    cfg.Storage.DataDir,
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
		cancel:     cancel,
		done:       done,
	}
	t.Cleanup(env.Stop)

	pollUntil(t, 15*time.Second, "server readyz at "+env.BaseURL, func() bool {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, env.BaseURL+"/snowy/readyz", nil)
		resp, err := env.HTTPClient.Do(req)
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	switch {
	case cfg.Security.BootstrapAdminUsername != "":
		env.AdminToken = tests.LoginAdmin(t, srv, cfg.Security.BootstrapAdminUsername, cfg.Security.BootstrapAdminPassword)
	case strings.Contains(bootBuf.String(), "setup token") || strings.Contains(bootBuf.String(), "setup_token"):
		env.AdminToken, _ = tests.BootstrapServerAdmin(t, srv, &bootBuf)
	}

	return env
}

func (e *liveCLIEnv) Stop() {
	if e.stopped {
		return
	}
	e.stopped = true
	e.HTTPClient.CloseIdleConnections()
	e.cancel()
	if err := <-e.done; err != nil {
		e.t.Errorf("ServeListener shutdown: %v", err)
	}
}

func (e *liveCLIEnv) WithS3Key(t testing.TB) *liveCLIEnv {
	t.Helper()
	var keyResp struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	tests.DoServerJSON(t, e.Server.Handler, http.MethodPost, "/snowy/api/v1/keys", e.AdminToken, nil, map[string]any{
		"name":   "cli-s3-test",
		"grants": "inherit",
	}).AssertStatus(t, http.StatusCreated).Decode(t, &keyResp)
	e.AccessKey = keyResp.Credential.AccessKeyID
	e.SecretKey = keyResp.SecretAccessKey
	return e
}

func (e *liveCLIEnv) SetEnv(t testing.TB) {
	t.Helper()
	isolateHome(t)
	t.Setenv("SNOWY_ADDR", e.BaseURL)
	t.Setenv("SNOWY_TOKEN", e.AdminToken)
	if e.AccessKey != "" {
		t.Setenv("SNOWY_ACCESS_KEY_ID", e.AccessKey)
		t.Setenv("SNOWY_SECRET_ACCESS_KEY", e.SecretKey)
	}
}

func (e *liveCLIEnv) CreateBucket(t testing.TB, name, storageType string) {
	t.Helper()
	if storageType == "" {
		storageType = "cas"
	}
	tests.DoServerJSON(t, e.Server.Handler, http.MethodPost, "/snowy/api/v1/buckets", e.AdminToken, nil, map[string]any{
		"name":         name,
		"storage_type": storageType,
	}).AssertStatus(t, http.StatusCreated)
}
