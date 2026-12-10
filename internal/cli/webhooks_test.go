package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/hash"

	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/webhook"
)

func isolateCLIEnv(t *testing.T) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	xdg := filepath.Join(t.TempDir(), "xdg")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(xdg, 0o700); err != nil {
		t.Fatalf("mkdir xdg: %v", err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", xdg)
}

func runCLICommand(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Execute(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestWebhookCLIFlagValidation(t *testing.T) {
	isolateCLIEnv(t)
	t.Setenv("SNOWY_ADDR", "http://127.0.0.1:9999")
	t.Setenv("SNOWY_TOKEN", "snowy_tok_dummy_secret")

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "create missing url",
			args:    []string{"webhook", "create", "ops"},
			wantErr: "--url is required",
		},
		{
			name:    "create secret and secret-file conflict",
			args:    []string{"webhook", "create", "ops", "--url=https://hooks.example.com/a", "--secret=abc", "--secret-file=/tmp/s"},
			wantErr: "--secret and --secret-file cannot be set together",
		},
		{
			name:    "create auth-token and auth-token-file conflict",
			args:    []string{"webhook", "create", "ops", "--url=https://hooks.example.com/a", "--auth-token=abc", "--auth-token-file=/tmp/t"},
			wantErr: "--auth-token and --auth-token-file cannot be set together",
		},
		{
			name:    "create enabled and disabled conflict",
			args:    []string{"webhook", "create", "ops", "--url=https://hooks.example.com/a", "--enabled", "--disabled"},
			wantErr: "--enabled and --disabled cannot be set together",
		},
		{
			name:    "update no fields",
			args:    []string{"webhook", "update", "ops"},
			wantErr: "at least one of",
		},
		{
			name:    "update secret and clear-secret conflict",
			args:    []string{"webhook", "update", "ops", "--secret=abc", "--clear-secret"},
			wantErr: "--clear-secret cannot be combined",
		},
		{
			name:    "update auth-token and clear-auth-token conflict",
			args:    []string{"webhook", "update", "ops", "--auth-token=abc", "--clear-auth-token"},
			wantErr: "--clear-auth-token cannot be combined",
		},
		{
			name:    "update enabled and disabled conflict",
			args:    []string{"webhook", "update", "ops", "--enabled", "--disabled"},
			wantErr: "--enabled and --disabled cannot be set together",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCLICommand(t, tc.args...)
			if code == 0 {
				t.Fatalf("expected non-zero exit for %v", tc.args)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("stderr = %q, want substring %q", stderr, tc.wantErr)
			}
		})
	}
}

func TestWebhookCLILiveCRUDTestAndRoleCatalog(t *testing.T) {
	isolateCLIEnv(t)

	signingSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("cli-live-webhook-secret-32bytes!"))
	authToken := "cli-live-bearer-token-55"

	var (
		mu       sync.Mutex
		failNext bool
		gotHdrs  http.Header
		gotBody  []byte
		hitCount int
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hitCount++
		gotHdrs = r.Header.Clone()
		gotBody = body
		shouldFail := failNext
		mu.Unlock()
		if shouldFail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	allowHTTP := true
	srv, err := server.New(ctx, server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir(), SQLiteSyncOff: true, TemplateDB: testutil.MustTemplateDBBytes(t)}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "admin", BootstrapAdminPassword: "cli-admin-password-123"}, Maintenance: snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true, DisableShutdownBackup: true}, Telemetry: snowycfg.TelemetryConfig{WebhookAllowHTTP: &allowHTTP, WebhookAllowedCIDRs: []string{"127.0.0.0/8", "::1/128"}},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = srv.Close()
		t.Fatalf("net.Listen: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.ServeListener(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-serveDone:
			if err != nil {
				t.Logf("ServeListener exit: %v", err)
			}
		case <-time.After(15 * time.Second):
		}
	})

	addr := "http://" + ln.Addr().String()
	// Wait up to 20s for /snowy/readyz (generous for gVisor CI).
	httpClient := &http.Client{Timeout: 15 * time.Second}
	readyDeadline := time.Now().Add(20 * time.Second)
	for {
		resp, reqErr := httpClient.Get(addr + "/snowy/readyz")
		if reqErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(readyDeadline) {
			t.Fatalf("server not ready at %s after 20s", addr)
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Login as admin.
	if code, _, stderr := runCLICommand(t, "login", "--addr="+addr, "--username=admin", "--password=cli-admin-password-123"); code != 0 {
		t.Fatalf("login admin failed: %s", stderr)
	}

	// Empty list outputs [] in json mode and message to stderr in table mode.
	code, stdout, stderr := runCLICommand(t, "webhook", "list", "-o", "json")
	if code != 0 || strings.TrimSpace(stdout) != "[]" {
		t.Fatalf("empty webhook list json = (%d, %q, %q)", code, stdout, stderr)
	}

	// Write secret and auth token files.
	secretFile := filepath.Join(t.TempDir(), "wh.secret")
	tokenFile := filepath.Join(t.TempDir(), "wh.token")
	if err := os.WriteFile(secretFile, []byte(signingSecret+"\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	if err := os.WriteFile(tokenFile, []byte(authToken+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	// Create target using --secret-file and --auth-token-file.
	code, stdout, stderr = runCLICommand(t,
		"webhook", "create", "ops-hook",
		"--url="+receiver.URL+"/events",
		"--secret-file="+secretFile,
		"--auth-token-file="+tokenFile,
		"-o", "json",
	)
	if code != 0 {
		t.Fatalf("webhook create failed (%d): %s", code, stderr)
	}
	if strings.Contains(stdout, signingSecret) || strings.Contains(stdout, authToken) {
		t.Fatalf("webhook create output leaked credentials: %s", stdout)
	}
	var created apiWebhook
	if err := json.Unmarshal([]byte(stdout), &created); err != nil {
		t.Fatalf("unmarshal created webhook: %v (%s)", err, stdout)
	}
	if created.Name != "ops-hook" || created.ARN != "arn:snowy:webhook::ops-hook" || !created.Enabled ||
		created.URL == nil || *created.URL != receiver.URL+"/events" ||
		created.HasSecret == nil || !*created.HasSecret ||
		created.HasAuthToken == nil || !*created.HasAuthToken {
		t.Fatalf("unexpected created webhook: %+v", created)
	}

	// Admin table list & get.
	code, stdout, stderr = runCLICommand(t, "webhook", "list")
	if code != 0 || !strings.Contains(stdout, "ops-hook") || !strings.Contains(stdout, receiver.URL+"/events") {
		t.Fatalf("admin webhook list = (%d, %q, %q)", code, stdout, stderr)
	}
	code, stdout, stderr = runCLICommand(t, "webhook", "get", "ops-hook")
	if code != 0 || !strings.Contains(stdout, "HAS_SECRET") || !strings.Contains(stdout, receiver.URL+"/events") {
		t.Fatalf("admin webhook get = (%d, %q, %q)", code, stdout, stderr)
	}

	// Live `snowy webhook test ops-hook -o json`.
	code, stdout, stderr = runCLICommand(t, "webhook", "test", "ops-hook", "-o", "json")
	if code != 0 {
		t.Fatalf("webhook test failed (%d): %s", code, stderr)
	}
	var testRes apiWebhookTestResult
	if err := json.Unmarshal([]byte(stdout), &testRes); err != nil {
		t.Fatalf("unmarshal webhook test: %v (%s)", err, stdout)
	}
	if !testRes.Delivered || testRes.StatusCode != http.StatusOK || testRes.Error != "" {
		t.Fatalf("unexpected webhook test result: %+v", testRes)
	}
	mu.Lock()
	if hitCount != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 webhook hit, got %d", hitCount)
	}
	hdrs := gotHdrs
	body := gotBody
	mu.Unlock()
	if err := webhook.VerifySignature(hdrs, []byte(signingSecret), body, time.Now(), 5*time.Minute); err != nil {
		t.Fatalf("CLI test event signature failed: %v", err)
	}
	if hdrs.Get("Authorization") != "Bearer "+authToken {
		t.Fatalf("CLI test event Authorization = %q", hdrs.Get("Authorization"))
	}

	// Failed delivery (`delivered: false`) MUST exit non-zero while still rendering structured output on stdout.
	mu.Lock()
	failNext = true
	mu.Unlock()
	code, stdout, stderr = runCLICommand(t, "webhook", "test", "ops-hook", "-o", "json")
	if code == 0 {
		t.Fatalf("expected non-zero exit on failed webhook test delivery, got stdout=%s stderr=%s", stdout, stderr)
	}
	var failRes apiWebhookTestResult
	if err := json.Unmarshal([]byte(stdout), &failRes); err != nil {
		t.Fatalf("unmarshal failed webhook test output: %v (%s)", err, stdout)
	}
	if failRes.Delivered || failRes.StatusCode != http.StatusInternalServerError || failRes.Error == "" {
		t.Fatalf("unexpected failed webhook test result: %+v", failRes)
	}
	if !strings.Contains(stderr, "webhook test delivery failed") {
		t.Fatalf("expected failure error on stderr, got %q", stderr)
	}
	mu.Lock()
	failNext = false
	mu.Unlock()

	// Create member user, login in separate profile, verify redacted catalog view!
	if code, _, stderr := runCLICommand(t, "user", "create", "alice", "--kind=human", "--role=member", "--password=alice-password-123"); code != 0 {
		t.Fatalf("create member alice failed: %s", stderr)
	}
	if code, _, stderr := runCLICommand(t, "login", "--profile=member", "--addr="+addr, "--username=alice", "--password=alice-password-123"); code != 0 {
		t.Fatalf("login member alice failed: %s", stderr)
	}
	code, stdout, stderr = runCLICommand(t, "webhook", "list", "--profile=member", "-o", "json")
	if code != 0 {
		t.Fatalf("member webhook list failed (%d): %s", code, stderr)
	}
	if strings.Contains(stdout, receiver.URL) || strings.Contains(stdout, "has_secret") || strings.Contains(stdout, "has_auth_token") {
		t.Fatalf("member webhook list leaked admin fields: %s", stdout)
	}
	if !strings.Contains(stdout, "arn:snowy:webhook::ops-hook") {
		t.Fatalf("member webhook list missing ARN: %s", stdout)
	}

	// Admin update: disable + clear secret & auth token (explicitly use default admin profile).
	code, stdout, stderr = runCLICommand(t, "webhook", "update", "ops-hook", "--profile=default", "--disabled", "--clear-secret", "--clear-auth-token", "-o", "json")
	if code != 0 {
		t.Fatalf("webhook update failed (%d): %s", code, stderr)
	}
	var updated apiWebhook
	if err := json.Unmarshal([]byte(stdout), &updated); err != nil {
		t.Fatalf("unmarshal updated webhook: %v (%s)", err, stdout)
	}
	if updated.Enabled || updated.HasSecret == nil || *updated.HasSecret || updated.HasAuthToken == nil || *updated.HasAuthToken {
		t.Fatalf("unexpected updated webhook: %+v", updated)
	}

	// Delete requires -y in non-interactive mode, then succeeds with -y.
	code, _, stderr = runCLICommand(t, "webhook", "delete", "ops-hook", "--profile=default")
	if code == 0 || !strings.Contains(stderr, "-y") {
		t.Fatalf("expected delete confirmation error, got code=%d stderr=%q", code, stderr)
	}
	code, stdout, stderr = runCLICommand(t, "webhook", "delete", "ops-hook", "--profile=default", "-y")
	if code != 0 || !strings.Contains(stdout, "Deleted webhook ops-hook.") {
		t.Fatalf("webhook delete -y = (%d, %q, %q)", code, stdout, stderr)
	}
}
