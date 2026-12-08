package cli_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/cli"
	"github.com/bgalush/snowys3/internal/sse"
)

func isolateCLIHome(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg"))
}

func TestServeLoggingAndAuditConfigDefaultsAndPrecedence(t *testing.T) {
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
	if cfg.LogLevel != "info" ||
		cfg.LogFormat != "json" ||
		cfg.AuditLevel != "mutations" ||
		cfg.AuditMode != "best-effort" ||
		cfg.AuditLogPath != "" ||
		cfg.AuditStdout ||
		cfg.AuditLogMaxSize != 100<<20 ||
		cfg.AuditLogMaxBackups != 10 ||
		cfg.AuditLogMaxAge != 30*24*time.Hour ||
		!cfg.AuditLogCompress ||
		cfg.AuditRedactPII != "none" {
		t.Fatalf("unexpected prod logging/audit defaults: %+v", cfg)
	}

	// 2. --dev defaults switch log-format to text and audit-level to off.
	cfg, err = parseServeFlags(t, []string{"--dev"}, map[string]string{})
	if err != nil {
		t.Fatalf("dev defaults: %v", err)
	}
	if cfg.LogFormat != "text" || cfg.AuditLevel != "off" {
		t.Fatalf("unexpected dev defaults: log_format=%q audit_level=%q", cfg.LogFormat, cfg.AuditLevel)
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
	if cfg.LogLevel != "debug" ||
		cfg.LogFormat != "text" ||
		cfg.AuditLevel != "all" ||
		cfg.AuditMode != "strict" ||
		cfg.AuditLogPath != "/var/log/snowy/audit.jsonl" ||
		!cfg.AuditStdout ||
		cfg.AuditLogMaxSize != 256<<20 ||
		cfg.AuditLogMaxBackups != 25 ||
		cfg.AuditLogMaxAge != 90*24*time.Hour ||
		cfg.AuditLogCompress ||
		cfg.AuditRedactPII != "hmac" {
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
	if cfg.LogLevel != "warn" ||
		cfg.LogFormat != "json" ||
		cfg.AuditLevel != "control" ||
		cfg.AuditMode != "best-effort" ||
		cfg.AuditStdout ||
		cfg.AuditLogMaxSize != 0 ||
		cfg.AuditLogMaxBackups != 0 ||
		cfg.AuditLogMaxAge != 0 ||
		!cfg.AuditLogCompress ||
		cfg.AuditRedactPII != "omit" {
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
