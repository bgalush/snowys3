package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/webhook"
)

func TestServeLoggingAndAuditConfigDefaultsAndPrecedence(t *testing.T) {
	t.Parallel()

	const testKey = "hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	keyFile := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(keyFile, []byte(testKey+"\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	// 1. Production defaults.
	cfg, err := parseServeFlags(t, nil, map[string]string{})
	if err != nil {
		t.Fatalf("prod defaults: %v", err)
	}
	if cfg.Telemetry.LogLevel != "info" || cfg.Telemetry.LogFormat != "json" ||
		cfg.Audit.Level != "mutations" || cfg.Audit.Mode != "best-effort" ||
		cfg.Audit.LogPath != "" || cfg.Audit.Stdout ||
		cfg.Audit.LogMaxSize == nil || *cfg.Audit.LogMaxSize != 100<<20 ||
		cfg.Audit.LogMaxBackups == nil || *cfg.Audit.LogMaxBackups != 10 ||
		cfg.Audit.LogMaxAge == nil || *cfg.Audit.LogMaxAge != 30*24*time.Hour ||
		cfg.Audit.LogCompress == nil || !*cfg.Audit.LogCompress || cfg.Audit.RedactPII != "none" {
		t.Fatalf("unexpected prod logging/audit defaults: %+v", cfg)
	}

	// 2. --dev defaults switch log-format to text and audit-level to off.
	if devCfg, err := parseServeFlags(t, []string{"--dev"}, map[string]string{}); err != nil || devCfg.Telemetry.LogFormat != "text" || devCfg.Audit.Level != "off" {
		t.Fatalf("unexpected dev defaults: (%+v, %v)", devCfg, err)
	}

	// 3. Env overrides.
	envCfg, err := parseServeFlags(t, nil, map[string]string{
		"SNOWY_SERVER_LOG_LEVEL":             "debug",
		"SNOWY_SERVER_LOG_FORMAT":            "text",
		"SNOWY_SERVER_AUDIT_LEVEL":           "all",
		"SNOWY_SERVER_AUDIT_MODE":            "strict",
		"SNOWY_SERVER_AUDIT_LOG_PATH":        "/var/log/snowy/audit.jsonl",
		"SNOWY_SERVER_AUDIT_STDOUT":          "true",
		"SNOWY_SERVER_AUDIT_LOG_MAX_SIZE":    "256MiB",
		"SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS": "25",
		"SNOWY_SERVER_AUDIT_LOG_MAX_AGE":     "90d",
		"SNOWY_SERVER_AUDIT_LOG_COMPRESS":    "false",
		"SNOWY_SERVER_AUDIT_REDACT_PII":      "hmac",
		"SNOWY_SERVER_MASTER_KEY_FILE":       keyFile,
	})
	if err != nil || envCfg.Telemetry.LogLevel != "debug" || envCfg.Telemetry.LogFormat != "text" ||
		envCfg.Audit.Level != "all" || envCfg.Audit.Mode != "strict" ||
		envCfg.Audit.LogPath != "/var/log/snowy/audit.jsonl" || !envCfg.Audit.Stdout ||
		*envCfg.Audit.LogMaxSize != 256<<20 || *envCfg.Audit.LogMaxBackups != 25 ||
		*envCfg.Audit.LogMaxAge != 90*24*time.Hour || *envCfg.Audit.LogCompress || envCfg.Audit.RedactPII != "hmac" {
		t.Fatalf("unexpected env overrides: (%+v, %v)", envCfg, err)
	}

	// 4. Explicit CLI flags override env vars, including zero/false values.
	flagCfg, err := parseServeFlags(t, []string{
		"--log-level=warn", "--log-format=json", "--audit-level=control", "--audit-mode=best-effort",
		"--audit-stdout=false", "--audit-log-max-size=0", "--audit-log-max-backups=0",
		"--audit-log-max-age=0", "--audit-log-compress=true", "--audit-redact-pii=omit",
	}, map[string]string{
		"SNOWY_SERVER_LOG_LEVEL": "debug", "SNOWY_SERVER_LOG_FORMAT": "text",
		"SNOWY_SERVER_AUDIT_LEVEL": "all", "SNOWY_SERVER_AUDIT_MODE": "strict",
		"SNOWY_SERVER_AUDIT_STDOUT": "true", "SNOWY_SERVER_AUDIT_LOG_MAX_SIZE": "256MiB",
		"SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS": "25", "SNOWY_SERVER_AUDIT_LOG_MAX_AGE": "90d",
		"SNOWY_SERVER_AUDIT_LOG_COMPRESS": "false", "SNOWY_SERVER_AUDIT_REDACT_PII": "none",
	})
	if err != nil || flagCfg.Telemetry.LogLevel != "warn" || flagCfg.Telemetry.LogFormat != "json" ||
		flagCfg.Audit.Level != "control" || flagCfg.Audit.Mode != "best-effort" || flagCfg.Audit.Stdout ||
		*flagCfg.Audit.LogMaxSize != 0 || *flagCfg.Audit.LogMaxBackups != 0 ||
		*flagCfg.Audit.LogMaxAge != 0 || !*flagCfg.Audit.LogCompress || flagCfg.Audit.RedactPII != "omit" {
		t.Fatalf("unexpected flag overrides: (%+v, %v)", flagCfg, err)
	}

	// 5. Validation failures.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"invalid log-level", []string{"--log-level=trace"}},
		{"invalid log-format", []string{"--log-format=xml"}},
		{"invalid audit-level", []string{"--audit-level=verbose"}},
		{"invalid audit-mode", []string{"--audit-mode=paranoid"}},
		{"invalid audit-redact-pii", []string{"--audit-redact-pii=sha1"}},
		{"negative audit-log-max-backups", []string{"--audit-log-max-backups=-1"}},
		{"invalid audit-log-max-size", []string{"--audit-log-max-size=-5MiB"}},
		{"invalid audit-log-max-age", []string{"--audit-log-max-age=-1d"}},
		{"hmac without secret key in prod", []string{"--audit-redact-pii=hmac"}},
		{"hmac without secret key in dev", []string{"--dev", "--audit-redact-pii=hmac"}},
		{"hmac with invalid master key", []string{"--audit-redact-pii=hmac", "--master-key=short"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseServeFlags(t, tc.args, nil); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestServeWebhookAndAuditWebhookConfigParsingAndValidation(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	secretVal := "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	tokenVal := "cli-bearer-token-123"
	secretFile := filepath.Join(tmp, "webhook.secret")
	tokenFile := filepath.Join(tmp, "webhook.token")
	emptyFile := filepath.Join(tmp, "empty.secret")
	for path, data := range map[string]string{secretFile: secretVal + "\n", tokenFile: tokenVal + "\n", emptyFile: "   \n"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	// 1. Production defaults & --dev loopback allowance.
	cfg, err := parseServeFlags(t, nil, map[string]string{})
	if err != nil || cfg.Telemetry.WebhookAllowHTTP == nil || *cfg.Telemetry.WebhookAllowHTTP ||
		len(cfg.Telemetry.WebhookAllowedCIDRs) != 0 || cfg.Telemetry.WebhookTimeout != 10*time.Second ||
		cfg.Audit.WebhookURL != "" || cfg.Audit.WebhookBatchSize != 100 || cfg.Audit.WebhookFlushInterval != 2*time.Second {
		t.Fatalf("unexpected prod webhook defaults: (%+v, %v)", cfg, err)
	}
	devCfg, err := parseServeFlags(t, []string{"--dev", "--audit-webhook-url=http://127.0.0.1:8080/ingest"}, map[string]string{})
	if err != nil || devCfg.Telemetry.WebhookAllowHTTP == nil || !*devCfg.Telemetry.WebhookAllowHTTP || devCfg.Audit.WebhookURL != "http://127.0.0.1:8080/ingest" {
		t.Fatalf("unexpected dev webhook config: (%+v, %v)", devCfg, err)
	}

	// 2. Env overrides + *_FILE loading.
	envCfg, err := parseServeFlags(t, nil, map[string]string{
		"SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS":        "10.0.0.0/8,127.0.0.0/8",
		"SNOWY_SERVER_WEBHOOK_ALLOW_HTTP":           "true",
		"SNOWY_SERVER_WEBHOOK_TIMEOUT":              "15s",
		"SNOWY_SERVER_AUDIT_WEBHOOK_URL":            "http://10.1.2.3:8080/audit",
		"SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE":    secretFile,
		"SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN_FILE":     tokenFile,
		"SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE":     "50",
		"SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL": "5s",
	})
	if err != nil || !*envCfg.Telemetry.WebhookAllowHTTP ||
		!slices.Equal(envCfg.Telemetry.WebhookAllowedCIDRs, []string{"10.0.0.0/8", "127.0.0.0/8"}) ||
		envCfg.Telemetry.WebhookTimeout != 15*time.Second || envCfg.Audit.WebhookURL != "http://10.1.2.3:8080/audit" ||
		envCfg.Audit.WebhookSecret != secretVal || envCfg.Audit.WebhookToken != tokenVal ||
		envCfg.Audit.WebhookBatchSize != 50 || envCfg.Audit.WebhookFlushInterval != 5*time.Second {
		t.Fatalf("unexpected env webhook overrides: (%+v, %v)", envCfg, err)
	}

	// 3. Explicit CLI flags win over env.
	flagCfg, err := parseServeFlags(t, []string{
		"--webhook-allowed-cidrs=192.168.0.0/16", "--webhook-allow-http=false", "--webhook-timeout=4s",
		"--audit-webhook-url=https://192.168.1.10/audit", "--audit-webhook-secret-file=" + secretFile,
		"--audit-webhook-token-file=" + tokenFile, "--audit-webhook-batch-size=25", "--audit-webhook-flush-interval=500ms",
	}, map[string]string{
		"SNOWY_SERVER_WEBHOOK_ALLOW_HTTP": "true", "SNOWY_SERVER_WEBHOOK_TIMEOUT": "30s",
		"SNOWY_SERVER_AUDIT_WEBHOOK_SECRET": "env-secret", "SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN": "env-token",
		"SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE": "200", "SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL": "9s",
	})
	if err != nil || *flagCfg.Telemetry.WebhookAllowHTTP ||
		!slices.Equal(flagCfg.Telemetry.WebhookAllowedCIDRs, []string{"192.168.0.0/16"}) ||
		flagCfg.Telemetry.WebhookTimeout != 4*time.Second || flagCfg.Audit.WebhookSecret != secretVal ||
		flagCfg.Audit.WebhookToken != tokenVal || flagCfg.Audit.WebhookBatchSize != 25 ||
		flagCfg.Audit.WebhookFlushInterval != 500*time.Millisecond {
		t.Fatalf("unexpected flag webhook overrides: (%+v, %v)", flagCfg, err)
	}

	// 4. Validation failures.
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"invalid cidr", []string{"--webhook-allowed-cidrs=not-a-cidr"}, nil},
		{"http in prod without allow-http", []string{"--audit-webhook-url=http://hooks.example.com/audit"}, nil},
		{"metadata IP in dev", []string{"--dev", "--audit-webhook-url=http://169.254.169.254/latest/meta-data"}, nil},
		{"userinfo in url", []string{"--audit-webhook-url=https://user:pass@hooks.example.com/audit"}, nil},
		{"secret and secret-file together", []string{"--audit-webhook-secret=abc", "--audit-webhook-secret-file=" + secretFile}, nil},
		{"token and token-file together", []string{"--audit-webhook-token=abc", "--audit-webhook-token-file=" + tokenFile}, nil},
		{"missing secret file", []string{"--audit-webhook-secret-file=" + filepath.Join(tmp, "nope.secret")}, nil},
		{"empty secret file", []string{"--audit-webhook-secret-file=" + emptyFile}, nil},
		{"missing token file via env", nil, map[string]string{"SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN_FILE": filepath.Join(tmp, "nope.token")}},
		{"malformed whsec secret", []string{"--audit-webhook-secret=whsec_!!!bad!!!"}, nil},
		{"zero batch size", []string{"--audit-webhook-batch-size=0"}, nil},
		{"zero flush interval", []string{"--audit-webhook-flush-interval=0s"}, nil},
		{"zero webhook timeout", []string{"--webhook-timeout=0s"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseServeFlags(t, tc.args, tc.env); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func assertNoSecretLeak(t *testing.T, label, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Fatalf("%s leaked secret %q:\n%s", label, s, text)
		}
	}
}

func TestServeAuditWebhookLiveDeliveryAndGracefulFlush(t *testing.T) {
	isolateHome(t)

	tmp := t.TempDir()
	secretVal := "whsec_" + base64.StdEncoding.EncodeToString([]byte("live-cli-webhook-signing-key-32b"))
	tokenVal := "live-cli-bearer-token"
	secretFile := filepath.Join(tmp, "audit.secret")
	tokenFile := filepath.Join(tmp, "audit.token")
	if err := os.WriteFile(secretFile, []byte(secretVal+"\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	if err := os.WriteFile(tokenFile, []byte(tokenVal+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	type gotDelivery struct {
		headers http.Header
		body    []byte
	}
	delivered := make(chan gotDelivery, 8)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		delivered <- gotDelivery{headers: r.Header.Clone(), body: body}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listenAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	ctx, cancel := context.WithCancel(isolatedEmptyEnvCtx())
	defer cancel()

	var stdoutBuf, stderrBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- ExecuteContext(ctx, []string{
			"serve",
			"--data-dir=" + filepath.Join(tmp, "data"),
			"--listen=" + listenAddr,
			"--bootstrap-admin-username=admin",
			"--bootstrap-admin-password=supersecretpass",
			"--audit-level=control",
			"--audit-mode=best-effort",
			"--webhook-allowed-cidrs=127.0.0.0/8,::1/128",
			"--webhook-allow-http=true",
			"--audit-webhook-url=" + receiver.URL + "/audit",
			"--audit-webhook-secret-file=" + secretFile,
			"--audit-webhook-token-file=" + tokenFile,
			"--audit-webhook-batch-size=10",
			"--audit-webhook-flush-interval=10s",
		}, strings.NewReader(""), &stdoutBuf, &stderrBuf)
	}()

	httpClient := &http.Client{Timeout: 15 * time.Second}
	baseURL := "http://" + listenAddr
	pollUntil(t, 20*time.Second, "audit webhook server readyz", func() bool {
		resp, reqErr := httpClient.Get(baseURL + "/snowy/readyz")
		if reqErr != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	// Verify /snowy/api/v1/status reports safe sink name ["webhook"] without leaking URL or secrets.
	stResp, err := httpClient.Get(baseURL + "/snowy/api/v1/status")
	if err != nil {
		t.Fatalf("GET status: %v", err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	_ = stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || !strings.Contains(string(stBody), `"sinks":["webhook"]`) {
		t.Fatalf("status HTTP %d: %s", stResp.StatusCode, string(stBody))
	}
	assertNoSecretLeak(t, "status", string(stBody), receiver.URL, secretVal, tokenVal)

	// Trigger a control-plane audit event (login), then shut down to force graceful flush.
	loginResp, err := httpClient.Post(baseURL+"/snowy/api/v1/login", "application/json", strings.NewReader(`{"username":"admin","password":"supersecretpass"}`))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("POST login = (%v, %v)", loginResp, err)
	}
	_ = loginResp.Body.Close()

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("snowy serve exited %d; stderr:\n%s", code, stderrBuf.String())
	}
	if strings.TrimSpace(stdoutBuf.String()) != "" {
		t.Fatalf("expected empty stdout when --audit-webhook-url replaces stdout, got:\n%s", stdoutBuf.String())
	}
	assertNoSecretLeak(t, "stderr", stderrBuf.String(), secretVal, tokenVal)

	select {
	case d := <-delivered:
		if got := d.headers.Get("Authorization"); got != "Bearer "+tokenVal {
			t.Fatalf("Authorization = %q, want Bearer %s", got, tokenVal)
		}
		if err := webhook.VerifySignature(d.headers, []byte(secretVal), d.body, time.Now(), 5*time.Minute); err != nil {
			t.Fatalf("VerifySignature failed: %v", err)
		}
		if !strings.Contains(string(d.body), `"category":"control"`) {
			t.Fatalf("expected control audit record in webhook batch, got:\n%s", string(d.body))
		}
	default:
		t.Fatal("expected graceful shutdown to flush audit webhook batch")
	}
}

func TestRestoreAuditDefaultsStructuredRejectionAndEnvOptions(t *testing.T) {
	t.Parallel()

	// 1. Default audit-level is off unless --audit-log-path, --audit-stdout, or SNOWY_SERVER_AUDIT_LEVEL is set.
	if cfg, err := parseRestoreFlags(t, nil, nil); err != nil || cfg.AuditLevel != string(audit.LevelOff) {
		t.Fatalf("default restore AuditLevel = (%q, %v), want off", cfg.AuditLevel, err)
	}
	if cfg, err := parseRestoreFlags(t, []string{"--audit-log-path=/tmp/audit.jsonl"}, nil); err != nil || cfg.AuditLevel != string(audit.LevelMutations) {
		t.Fatalf("restore with --audit-log-path AuditLevel = (%q, %v), want mutations", cfg.AuditLevel, err)
	}
	if cfg, err := parseRestoreFlags(t, []string{"--audit-stdout"}, nil); err != nil || cfg.AuditLevel != string(audit.LevelMutations) {
		t.Fatalf("restore with --audit-stdout AuditLevel = (%q, %v), want mutations", cfg.AuditLevel, err)
	}
	if cfg, err := parseRestoreFlags(t, nil, map[string]string{"SNOWY_SERVER_AUDIT_LEVEL": "all"}); err != nil || cfg.AuditLevel != string(audit.LevelAll) {
		t.Fatalf("restore with SNOWY_SERVER_AUDIT_LEVEL=all = (%q, %v)", cfg.AuditLevel, err)
	}

	// 2. Combining -o json or -o yaml with stdout audit logging exits 2 directing to --audit-log-path.
	for _, outFmt := range []string{"json", "yaml"} {
		res := execCLIWithCtx(isolatedEmptyEnvCtx(), nil, "restore", "/tmp/snap.sqlite", "-y", "--audit-level=mutations", "-o", outFmt)
		if res.Code != ExitUsage || !strings.Contains(res.Stderr, "--audit-log-path") {
			t.Fatalf("restore --audit-level=mutations -o %s = %+v, want exit 2 mentioning --audit-log-path", outFmt, res)
		}
	}

	// 3. buildOfflineAuditDispatcher honors SNOWY_SERVER_AUDIT_LOG_* / MODE / REDACT_PII.
	auditFile := filepath.Join(t.TempDir(), "offline-audit.jsonl")
	cmd := &cobra.Command{Use: "restore"}
	cmd.SetOut(io.Discard)
	cmd.SetContext(WithEnvLookup(t.Context(), mapEnvLookup(map[string]string{
		"SNOWY_SERVER_AUDIT_MODE":            "strict",
		"SNOWY_SERVER_AUDIT_REDACT_PII":      "omit",
		"SNOWY_SERVER_AUDIT_LOG_MAX_SIZE":    "1MiB",
		"SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS": "3",
		"SNOWY_SERVER_AUDIT_LOG_MAX_AGE":     "7d",
		"SNOWY_SERVER_AUDIT_LOG_COMPRESS":    "false",
	})))
	disp, toStdout, err := buildOfflineAuditDispatcher(cmd, "mutations", auditFile, false, "", nil)
	if err != nil || toStdout || disp == nil || !disp.IsStrict() {
		t.Fatalf("buildOfflineAuditDispatcher = (%v, toStdout=%v, err=%v)", disp, toStdout, err)
	}
	_ = disp.Close()

	// Rejects hmac without master key.
	cmdBad := &cobra.Command{Use: "restore"}
	cmdBad.SetOut(io.Discard)
	cmdBad.SetContext(WithEnvLookup(t.Context(), mapEnvLookup(map[string]string{
		"SNOWY_SERVER_AUDIT_REDACT_PII": "hmac",
	})))
	if _, _, err := buildOfflineAuditDispatcher(cmdBad, "mutations", auditFile, false, "", nil); err == nil {
		t.Fatal("expected error for SNOWY_SERVER_AUDIT_REDACT_PII=hmac without master key")
	}

	// 4. renderRestoreTable outputs KV table including RUN_ID.
	var tbl bytes.Buffer
	if err := renderRestoreTable(&tbl, nil, restore.Summary{RunID: "restore-abc", BackupPath: "/tmp/bak.sqlite", ReconciledBuckets: 2}); err != nil {
		t.Fatalf("renderRestoreTable: %v", err)
	}
	if !strings.Contains(tbl.String(), "RUN_ID") || !strings.Contains(tbl.String(), "restore-abc") || !strings.Contains(tbl.String(), "BACKUP_PATH") {
		t.Fatalf("renderRestoreTable output = %q", tbl.String())
	}
}
