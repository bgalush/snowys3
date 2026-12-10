package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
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

	_ "modernc.org/sqlite"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/cli"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/webhook"
)

func isolateCLIHome(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg"))
}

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
	if cfg.Telemetry.LogLevel != "info" ||
		cfg.Telemetry.LogFormat != "json" ||
		cfg.Audit.Level != "mutations" ||
		cfg.Audit.Mode != "best-effort" ||
		cfg.Audit.LogPath != "" ||
		cfg.Audit.Stdout ||
		cfg.Audit.LogMaxSize == nil || *cfg.Audit.LogMaxSize != 100<<20 ||
		cfg.Audit.LogMaxBackups == nil || *cfg.Audit.LogMaxBackups != 10 ||
		cfg.Audit.LogMaxAge == nil || *cfg.Audit.LogMaxAge != 30*24*time.Hour ||
		cfg.Audit.LogCompress == nil || !*cfg.Audit.LogCompress ||
		cfg.Audit.RedactPII != "none" {
		t.Fatalf("unexpected prod logging/audit defaults: %+v", cfg)
	}

	// 2. --dev defaults switch log-format to text and audit-level to off.
	cfg, err = parseServeFlags(t, []string{"--dev"}, map[string]string{})
	if err != nil {
		t.Fatalf("dev defaults: %v", err)
	}
	if cfg.Telemetry.LogFormat != "text" || cfg.Audit.Level != "off" {
		t.Fatalf("unexpected dev defaults: log_format=%q audit_level=%q", cfg.Telemetry.LogFormat, cfg.Audit.Level)
	}

	// 3. SNOWY_SERVER_* env vars override defaults.
	cfg, err = parseServeFlags(t, nil, map[string]string{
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
		"SNOWY_SERVER_SECRET_KEY_FILE":       keyFile,
	})
	if err != nil {
		t.Fatalf("env overrides: %v", err)
	}
	if cfg.Telemetry.LogLevel != "debug" ||
		cfg.Telemetry.LogFormat != "text" ||
		cfg.Audit.Level != "all" ||
		cfg.Audit.Mode != "strict" ||
		cfg.Audit.LogPath != "/var/log/snowy/audit.jsonl" ||
		!cfg.Audit.Stdout ||
		cfg.Audit.LogMaxSize == nil || *cfg.Audit.LogMaxSize != 256<<20 ||
		cfg.Audit.LogMaxBackups == nil || *cfg.Audit.LogMaxBackups != 25 ||
		cfg.Audit.LogMaxAge == nil || *cfg.Audit.LogMaxAge != 90*24*time.Hour ||
		cfg.Audit.LogCompress == nil || *cfg.Audit.LogCompress ||
		cfg.Audit.RedactPII != "hmac" {
		t.Fatalf("unexpected env overrides: %+v", cfg)
	}

	// 4. Explicit CLI flags override env vars, including zero/false values.
	cfg, err = parseServeFlags(t, []string{
		"--log-level=warn",
		"--log-format=json",
		"--audit-level=control",
		"--audit-mode=best-effort",
		"--audit-stdout=false",
		"--audit-log-max-size=0",
		"--audit-log-max-backups=0",
		"--audit-log-max-age=0",
		"--audit-log-compress=true",
		"--audit-redact-pii=omit",
	}, map[string]string{
		"SNOWY_SERVER_LOG_LEVEL":             "debug",
		"SNOWY_SERVER_LOG_FORMAT":            "text",
		"SNOWY_SERVER_AUDIT_LEVEL":           "all",
		"SNOWY_SERVER_AUDIT_MODE":            "strict",
		"SNOWY_SERVER_AUDIT_STDOUT":          "true",
		"SNOWY_SERVER_AUDIT_LOG_MAX_SIZE":    "256MiB",
		"SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS": "25",
		"SNOWY_SERVER_AUDIT_LOG_MAX_AGE":     "90d",
		"SNOWY_SERVER_AUDIT_LOG_COMPRESS":    "false",
		"SNOWY_SERVER_AUDIT_REDACT_PII":      "none",
	})
	if err != nil {
		t.Fatalf("flag overrides: %v", err)
	}
	if cfg.Telemetry.LogLevel != "warn" ||
		cfg.Telemetry.LogFormat != "json" ||
		cfg.Audit.Level != "control" ||
		cfg.Audit.Mode != "best-effort" ||
		cfg.Audit.Stdout ||
		cfg.Audit.LogMaxSize == nil || *cfg.Audit.LogMaxSize != 0 ||
		cfg.Audit.LogMaxBackups == nil || *cfg.Audit.LogMaxBackups != 0 ||
		cfg.Audit.LogMaxAge == nil || *cfg.Audit.LogMaxAge != 0 ||
		cfg.Audit.LogCompress == nil || !*cfg.Audit.LogCompress ||
		cfg.Audit.RedactPII != "omit" {
		t.Fatalf("unexpected flag overrides: %+v", cfg)
	}

	// 5. Validation failures.
	badCases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"invalid log-level", []string{"--log-level=trace"}, nil},
		{"invalid log-format", []string{"--log-format=xml"}, nil},
		{"invalid audit-level", []string{"--audit-level=verbose"}, nil},
		{"invalid audit-mode", []string{"--audit-mode=paranoid"}, nil},
		{"invalid audit-redact-pii", []string{"--audit-redact-pii=sha1"}, nil},
		{"negative audit-log-max-backups", []string{"--audit-log-max-backups=-1"}, nil},
		{"invalid audit-log-max-size", []string{"--audit-log-max-size=-5MiB"}, nil},
		{"invalid audit-log-max-age", []string{"--audit-log-max-age=-1d"}, nil},
		{"hmac without secret key in prod", []string{"--audit-redact-pii=hmac"}, nil},
		{"hmac without secret key in dev", []string{"--dev", "--audit-redact-pii=hmac"}, nil},
		{"hmac with invalid secret key", []string{"--audit-redact-pii=hmac", "--secret-key=short"}, nil},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseServeFlags(t, tc.args, tc.env); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestAuditHashCommand(t *testing.T) {
	isolateCLIHome(t)

	const rawSecret = "hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	masterKey, err := sse.ParseSecretKey(rawSecret)
	if err != nil {
		t.Fatalf("ParseSecretKey: %v", err)
	}
	defer clear(masterKey)
	hmacKey, err := audit.DeriveHMACKey(masterKey)
	if err != nil {
		t.Fatalf("DeriveHMACKey: %v", err)
	}
	defer clear(hmacKey)

	wantKeyHash := audit.HashPII(hmacKey, "hr/alice-passport.pdf")
	wantIPHash := audit.HashPII(hmacKey, "198.51.100.42")

	// Strict boundary: audit hash must not advertise --data-dir or client flags.
	root := cli.NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	auditHashCmd, _, err := root.Find([]string{"audit", "hash"})
	if err != nil {
		t.Fatalf("find audit hash: %v", err)
	}
	for _, forbidden := range []string{"data-dir", "addr", "token", "profile"} {
		if auditHashCmd.Flags().Lookup(forbidden) != nil {
			t.Errorf("snowy audit hash unexpectedly exposes --%s", forbidden)
		}
	}

	// 1. Positional argument + --secret-key-file.
	keyFile := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(keyFile, []byte("  "+rawSecret+" \n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	var out, errOut bytes.Buffer
	code := cli.Execute([]string{"audit", "hash", "hr/alice-passport.pdf", "--secret-key-file", keyFile}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("audit hash --secret-key-file failed (%d): %s", code, errOut.String())
	}
	if got := strings.TrimSpace(out.String()); got != wantKeyHash {
		t.Fatalf("digest mismatch: got %q, want %q", got, wantKeyHash)
	}
	if strings.Contains(out.String()+errOut.String(), rawSecret) {
		t.Fatalf("secret key leaked into output")
	}

	// 2. --stdin + SNOWY_SERVER_SECRET_KEY + blank/CRLF lines.
	t.Setenv("SNOWY_SERVER_SECRET_KEY", rawSecret)
	out.Reset()
	errOut.Reset()
	stdin := strings.NewReader("hr/alice-passport.pdf\r\n\n198.51.100.42\n")
	code = cli.Execute([]string{"audit", "hash", "--stdin"}, stdin, &out, &errOut)
	if code != 0 {
		t.Fatalf("audit hash --stdin failed (%d): %s", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || lines[0] != wantKeyHash || lines[1] != wantIPHash {
		t.Fatalf("unexpected stdin hashes: %v (want [%s, %s])", lines, wantKeyHash, wantIPHash)
	}

	// 3. --json output for positional arg.
	out.Reset()
	errOut.Reset()
	code = cli.Execute([]string{"audit", "hash", "hr/alice-passport.pdf", "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("audit hash --json failed (%d): %s", code, errOut.String())
	}
	var jsonResp struct {
		Value string `json:"value"`
		Hash  string `json:"hash"`
	}
	if err := json.Unmarshal(out.Bytes(), &jsonResp); err != nil {
		t.Fatalf("unmarshal json: %v (%s)", err, out.String())
	}
	if jsonResp.Value != "hr/alice-passport.pdf" || jsonResp.Hash != wantKeyHash {
		t.Fatalf("unexpected json output: %+v", jsonResp)
	}

	// 4. Missing key fails non-zero without leaking secrets.
	t.Setenv("SNOWY_SERVER_SECRET_KEY", "")
	t.Setenv("SNOWY_SERVER_SECRET_KEY_FILE", "")
	out.Reset()
	errOut.Reset()
	code = cli.Execute([]string{"audit", "hash", "hr/alice-passport.pdf"}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when key is missing")
	}
	if !strings.Contains(errOut.String(), "SNOWY_SERVER_SECRET_KEY") {
		t.Fatalf("expected helpful error, got: %s", errOut.String())
	}
}

func TestStatusAuditRendering(t *testing.T) {
	isolateCLIHome(t)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/snowy/api/v1/status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "ok",
			"version": "v0.6.0-test",
			"laravel_version": "0.2.0",
			"buckets_count": 3,
			"corrupted_objects": 0,
			"corrupted_blobs": 0,
			"scrubber": {"state": "idle", "last_run_at": null, "last_verified_at": null},
			"audit": {
				"enabled": true,
				"level": "mutations",
				"mode": "strict",
				"redact_pii": "hmac",
				"sinks": ["file", "stdout"],
				"healthy": true,
				"dropped_total": 2,
				"sink_errors_total": 5
			}
		}`))
	}))
	defer ts.Close()

	// Table output.
	var out, errOut bytes.Buffer
	code := cli.Execute([]string{"status", "--addr", ts.URL}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("snowy status table failed (%d): %s", code, errOut.String())
	}
	tableOut := out.String()
	for _, want := range []string{
		"AUDIT_LEVEL", "mutations",
		"AUDIT_MODE", "strict",
		"AUDIT_REDACT_PII", "hmac",
		"AUDIT_SINKS", "file,stdout",
		"AUDIT_HEALTHY", "true",
		"AUDIT_DROPPED", "2",
		"AUDIT_SINK_ERRORS", "5",
	} {
		if !strings.Contains(tableOut, want) {
			t.Errorf("status table output missing %q:\n%s", want, tableOut)
		}
	}

	// JSON output passes through audit summary cleanly.
	out.Reset()
	errOut.Reset()
	code = cli.Execute([]string{"status", "--addr", ts.URL, "-o", "json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("snowy status json failed (%d): %s", code, errOut.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal status json: %v", err)
	}
	auditObj, ok := parsed["audit"].(map[string]any)
	if !ok {
		t.Fatalf("missing audit object in json: %v", parsed)
	}
	if auditObj["level"] != "mutations" || auditObj["mode"] != "strict" || auditObj["redact_pii"] != "hmac" || auditObj["healthy"] != true {
		t.Fatalf("unexpected audit json: %+v", auditObj)
	}
}

func TestRestoreStructuredLoggingAndAudit(t *testing.T) {
	isolateCLIHome(t)

	tmp := t.TempDir()
	snapPath := filepath.Join(tmp, "snap.sqlite")
	createMinimalRestoreSnapshot(t, snapPath)

	dataDir := filepath.Join(tmp, "data")
	auditPath := filepath.Join(tmp, "audit", "restore.jsonl")

	var out, errOut bytes.Buffer
	code := cli.Execute([]string{
		"restore", snapPath,
		"--data-dir", dataDir,
		"--log-level", "info",
		"--log-format", "json",
		"--audit-log-path", auditPath,
		"-y",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("snowy restore failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Restore completed successfully.") {
		t.Fatalf("unexpected stdout: %s", out.String())
	}

	// Extract run_id from JSON diagnostic logs on stderr.
	var logRunID string
	for line := range strings.SplitSeq(strings.TrimSpace(errOut.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("stderr line is not valid JSON slog: %q (%v)", line, err)
		}
		if rec["msg"] == "offline restore completed" {
			logRunID, _ = rec["run_id"].(string)
		}
	}
	if logRunID == "" {
		t.Fatalf("expected offline restore completed JSON log with run_id on stderr, got:\n%s", errOut.String())
	}

	// Verify audit JSONL file carries matching run_id and system_mutation category.
	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var ev audit.Event
	if err := json.Unmarshal(bytes.TrimSpace(rawAudit), &ev); err != nil {
		t.Fatalf("unmarshal audit event: %v (%s)", err, string(rawAudit))
	}
	if ev.SchemaVersion != audit.SchemaVersion ||
		ev.Stream != audit.StreamAudit ||
		ev.Category != audit.CategorySystemMutation ||
		ev.Action != "Restore.Run" ||
		ev.RunID != logRunID {
		t.Fatalf("unexpected restore audit event: %+v (want run_id=%q)", ev, logRunID)
	}
}

func TestRestoreDefaultAuditStdout(t *testing.T) {
	t.Setenv("SNOWY_SERVER_LOG_LEVEL", "")
	t.Setenv("SNOWY_SERVER_LOG_FORMAT", "")
	t.Setenv("SNOWY_SERVER_AUDIT_LEVEL", "")
	t.Setenv("SNOWY_SERVER_AUDIT_LOG_PATH", "")
	t.Setenv("SNOWY_SERVER_AUDIT_STDOUT", "")

	tmp := t.TempDir()
	snapPath := filepath.Join(tmp, "snap.sqlite")
	createMinimalRestoreSnapshot(t, snapPath)

	dataDir := filepath.Join(tmp, "data")
	var out, errOut bytes.Buffer
	code := cli.Execute([]string{
		"restore", snapPath,
		"--data-dir", dataDir,
		"-y",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("snowy restore failed (%d): %s", code, errOut.String())
	}

	var logRunID string
	for line := range strings.SplitSeq(strings.TrimSpace(errOut.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("stderr line is not valid JSON slog: %q (%v)", line, err)
		}
		if rec["msg"] == "offline restore completed" {
			logRunID, _ = rec["run_id"].(string)
		}
	}
	if logRunID == "" {
		t.Fatalf("expected offline restore completed JSON log with run_id on stderr, got:\n%s", errOut.String())
	}

	var foundAudit bool
	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "{") {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Stream == audit.StreamAudit {
			if ev.Category == audit.CategorySystemMutation && ev.Action == "Restore.Run" && ev.RunID == logRunID {
				foundAudit = true
			}
		}
	}
	if !foundAudit {
		t.Fatalf("expected default stdout Restore.Run audit event with run_id=%q, got stdout:\n%s", logRunID, out.String())
	}
}

func createMinimalRestoreSnapshot(t *testing.T, path string) {
	t.Helper()
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = conn.Close() }()

	ddl := `
		CREATE TABLE users (id INTEGER PRIMARY KEY);
		CREATE TABLE buckets (
			id INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			storage_type TEXT NOT NULL,
			size_bytes INTEGER NOT NULL DEFAULT 0,
			object_count INTEGER NOT NULL DEFAULT 0,
			version_count INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE blobs (
			id INTEGER PRIMARY KEY,
			storage_key TEXT NOT NULL,
			ref_count INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE objects (
			id INTEGER PRIMARY KEY,
			bucket_id INTEGER NOT NULL,
			key TEXT NOT NULL,
			size INTEGER NOT NULL DEFAULT 0,
			blob_id INTEGER,
			is_latest INTEGER NOT NULL DEFAULT 1,
			is_delete_marker INTEGER NOT NULL DEFAULT 0,
			file_mtime_ns INTEGER
		);
		CREATE TABLE multipart_uploads (
			id INTEGER PRIMARY KEY,
			bucket_id INTEGER NOT NULL,
			upload_id TEXT NOT NULL,
			staged_bytes INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE multipart_parts (
			id INTEGER PRIMARY KEY,
			multipart_upload_id INTEGER NOT NULL,
			part_number INTEGER NOT NULL,
			size INTEGER NOT NULL DEFAULT 0,
			blob_id INTEGER
		);
	`
	if _, err := conn.Exec(ddl); err != nil {
		t.Fatalf("create minimal snapshot schema: %v", err)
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
	if err := os.WriteFile(secretFile, []byte(secretVal+"\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	if err := os.WriteFile(tokenFile, []byte(tokenVal+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	if err := os.WriteFile(emptyFile, []byte("   \n"), 0o600); err != nil {
		t.Fatalf("write empty file: %v", err)
	}

	// 1. Production defaults.
	cfg, err := parseServeFlags(t, nil, map[string]string{})
	if err != nil {
		t.Fatalf("prod defaults: %v", err)
	}
	if cfg.Telemetry.WebhookAllowHTTP == nil || *cfg.Telemetry.WebhookAllowHTTP ||
		len(cfg.Telemetry.WebhookAllowedCIDRs) != 0 ||
		cfg.Telemetry.WebhookTimeout != 10*time.Second ||
		cfg.Audit.WebhookURL != "" ||
		cfg.Audit.WebhookSecret != "" ||
		cfg.Audit.WebhookToken != "" ||
		cfg.Audit.WebhookBatchSize != 100 ||
		cfg.Audit.WebhookFlushInterval != 2*time.Second {
		t.Fatalf("unexpected prod webhook defaults: %+v", cfg)
	}

	// 2. --dev defaults auto-enable http:// and loopback CIDRs.
	cfg, err = parseServeFlags(t, []string{"--dev", "--audit-webhook-url=http://127.0.0.1:8080/ingest"}, map[string]string{})
	if err != nil {
		t.Fatalf("dev http loopback webhook should succeed: %v", err)
	}
	if cfg.Telemetry.WebhookAllowHTTP == nil || !*cfg.Telemetry.WebhookAllowHTTP || cfg.Audit.WebhookURL != "http://127.0.0.1:8080/ingest" {
		t.Fatalf("unexpected dev webhook config: %+v", cfg)
	}

	// 3. Env vars including *_FILE loading.
	cfg, err = parseServeFlags(t, nil, map[string]string{
		"SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS":        "10.0.0.0/8,127.0.0.0/8",
		"SNOWY_SERVER_WEBHOOK_ALLOW_HTTP":           "true",
		"SNOWY_SERVER_WEBHOOK_TIMEOUT":              "15s",
		"SNOWY_SERVER_AUDIT_WEBHOOK_URL":            "http://10.1.2.3:8080/audit",
		"SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE":    secretFile,
		"SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN_FILE":     tokenFile,
		"SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE":     "50",
		"SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL": "5s",
	})
	if err != nil {
		t.Fatalf("env overrides: %v", err)
	}
	if cfg.Telemetry.WebhookAllowHTTP == nil || !*cfg.Telemetry.WebhookAllowHTTP ||
		!slices.Equal(cfg.Telemetry.WebhookAllowedCIDRs, []string{"10.0.0.0/8", "127.0.0.0/8"}) ||
		cfg.Telemetry.WebhookTimeout != 15*time.Second ||
		cfg.Audit.WebhookURL != "http://10.1.2.3:8080/audit" ||
		cfg.Audit.WebhookSecret != secretVal ||
		cfg.Audit.WebhookToken != tokenVal ||
		cfg.Audit.WebhookBatchSize != 50 ||
		cfg.Audit.WebhookFlushInterval != 5*time.Second {
		t.Fatalf("unexpected env webhook overrides: %+v", cfg)
	}

	// 4. Explicit CLI flags override env vars (including --*-file flags).
	cfg, err = parseServeFlags(t, []string{
		"--webhook-allowed-cidrs=192.168.0.0/16",
		"--webhook-allow-http=false",
		"--webhook-timeout=4s",
		"--audit-webhook-url=https://192.168.1.10/audit",
		"--audit-webhook-secret-file=" + secretFile,
		"--audit-webhook-token-file=" + tokenFile,
		"--audit-webhook-batch-size=25",
		"--audit-webhook-flush-interval=500ms",
	}, map[string]string{
		"SNOWY_SERVER_WEBHOOK_ALLOW_HTTP":           "true",
		"SNOWY_SERVER_WEBHOOK_TIMEOUT":              "30s",
		"SNOWY_SERVER_AUDIT_WEBHOOK_SECRET":         "env-secret",
		"SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN":          "env-token",
		"SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE":     "200",
		"SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL": "9s",
	})
	if err != nil {
		t.Fatalf("flag overrides: %v", err)
	}
	if cfg.Telemetry.WebhookAllowHTTP == nil || *cfg.Telemetry.WebhookAllowHTTP ||
		!slices.Equal(cfg.Telemetry.WebhookAllowedCIDRs, []string{"192.168.0.0/16"}) ||
		cfg.Telemetry.WebhookTimeout != 4*time.Second ||
		cfg.Audit.WebhookURL != "https://192.168.1.10/audit" ||
		cfg.Audit.WebhookSecret != secretVal ||
		cfg.Audit.WebhookToken != tokenVal ||
		cfg.Audit.WebhookBatchSize != 25 ||
		cfg.Audit.WebhookFlushInterval != 500*time.Millisecond {
		t.Fatalf("unexpected flag webhook overrides: %+v", cfg)
	}

	// 5. Validation failures.
	badCases := []struct {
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
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseServeFlags(t, tc.args, tc.env); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestServeAuditWebhookLiveDeliveryAndGracefulFlush(t *testing.T) {
	isolateCLIHome(t)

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

	// Pick an unused local TCP port for snowy serve.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listenAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdoutBuf, stderrBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- cli.ExecuteContext(ctx, []string{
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
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, reqErr := httpClient.Get(baseURL + "/snowy/readyz")
		if reqErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("server did not become ready in time; stderr:\n%s", stderrBuf.String())
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Verify /snowy/api/v1/status reports safe sink name ["webhook"] and never leaks URL/secrets.
	stResp, err := httpClient.Get(baseURL + "/snowy/api/v1/status")
	if err != nil {
		t.Fatalf("GET status: %v", err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	_ = stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", stResp.StatusCode, string(stBody))
	}
	for _, secretStr := range []string{receiver.URL, secretVal, tokenVal} {
		if strings.Contains(string(stBody), secretStr) {
			t.Fatalf("status leaked %q: %s", secretStr, string(stBody))
		}
	}
	if !strings.Contains(string(stBody), `"sinks":["webhook"]`) {
		t.Fatalf("expected sinks=[\"webhook\"] in status: %s", string(stBody))
	}

	// Trigger a control-plane audit event (login).
	loginResp, err := httpClient.Post(
		baseURL+"/snowy/api/v1/login",
		"application/json",
		strings.NewReader(`{"username":"admin","password":"supersecretpass"}`),
	)
	if err != nil {
		t.Fatalf("POST login: %v", err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want 200", loginResp.StatusCode)
	}

	// Shut down cleanly -> must flush buffered audit batch to webhook receiver!
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("snowy serve exited with %d; stderr:\n%s", code, stderrBuf.String())
	}
	// Verify stdout stayed empty (webhook replaced default stdout) and secrets never logged to stderr.
	if strings.TrimSpace(stdoutBuf.String()) != "" {
		t.Fatalf("expected empty stdout when --audit-webhook-url replaces default stdout, got:\n%s", stdoutBuf.String())
	}
	for _, secretStr := range []string{secretVal, tokenVal} {
		if strings.Contains(stderrBuf.String(), secretStr) {
			t.Fatalf("stderr leaked secret %q:\n%s", secretStr, stderrBuf.String())
		}
	}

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
