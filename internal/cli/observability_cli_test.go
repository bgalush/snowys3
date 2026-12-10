package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/cli"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/services"
)

func TestResolveServeConfigOTelAndAccessLogFlags(t *testing.T) {
	t.Parallel()

	t.Run("flag and env resolution with _FILE headers", func(t *testing.T) {
		t.Parallel()
		hdrFile := filepath.Join(t.TempDir(), "otel-headers.txt")
		if err := os.WriteFile(hdrFile, []byte("Authorization=Bearer%20tok-xyz,x-env=prod\n"), 0o600); err != nil {
			t.Fatalf("write headers file: %v", err)
		}

		root := cli.NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
		cmd, _, err := root.Find([]string{"serve"})
		if err != nil {
			t.Fatalf("find serve: %v", err)
		}
		fs := cmd.Flags()
		if err := fs.Parse([]string{
			"--access-log",
			"--otel-endpoint=http://127.0.0.1:4318",
			"--otel-service-name=snowy-edge",
			"--otel-sample-ratio=0.25",
		}); err != nil {
			t.Fatalf("parse flags: %v", err)
		}

		env := map[string]string{
			"SNOWY_SERVER_OTEL_HEADERS_FILE": hdrFile,
		}
		cfg, err := cli.ResolveServeConfigFromFlags(fs, func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		})
		if err != nil {
			t.Fatalf("ResolveServeConfigFromFlags: %v", err)
		}
		if !cfg.Telemetry.AccessLog {
			t.Fatal("expected AccessLog=true")
		}
		if cfg.Telemetry.OTELEndpoint != "http://127.0.0.1:4318/v1/traces" {
			t.Fatalf("OTELEndpoint = %q, want http://127.0.0.1:4318/v1/traces", cfg.Telemetry.OTELEndpoint)
		}
		if cfg.Telemetry.OTELServiceName != "snowy-edge" {
			t.Fatalf("OTELServiceName = %q, want snowy-edge", cfg.Telemetry.OTELServiceName)
		}
		if cfg.Telemetry.OTELSampleRatio == nil || *cfg.Telemetry.OTELSampleRatio != 0.25 {
			t.Fatalf("OTELSampleRatio = %v, want 0.25", cfg.Telemetry.OTELSampleRatio)
		}
		if cfg.Telemetry.OTELHeaders["Authorization"] != "Bearer tok-xyz" || cfg.Telemetry.OTELHeaders["x-env"] != "prod" {
			t.Fatalf("OTELHeaders = %#v", cfg.Telemetry.OTELHeaders)
		}
	})

	t.Run("invalid otel flags rejected eagerly", func(t *testing.T) {
		t.Parallel()
		for _, args := range [][]string{
			{"--otel-endpoint=not-a-url"},
			{"--otel-sample-ratio=1.5"},
			{"--otel-headers=missing-equals"},
		} {
			root := cli.NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
			cmd, _, err := root.Find([]string{"serve"})
			if err != nil {
				t.Fatalf("find serve: %v", err)
			}
			fs := cmd.Flags()
			if err := fs.Parse(args); err != nil {
				t.Fatalf("parse %v: %v", args, err)
			}
			if _, err := cli.ResolveServeConfigFromFlags(fs, func(string) (string, bool) { return "", false }); err == nil {
				t.Fatalf("expected validation error for %v", args)
			}
		}
	})
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func isolatedEmptyEnvCtx() context.Context {
	return cli.WithEnvLookup(context.Background(), func(string) (string, bool) { return "", false })
}

func TestServeSuppressesBannerInJSONModeAndEmitsPureJSONStderr(t *testing.T) {
	// Not parallel because it starts a real listener via cli.NewRootCmd and isolates env via t.Setenv.
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(homeDir, ".config"))

	ctx, cancel := context.WithCancel(isolatedEmptyEnvCtx())
	defer cancel()

	var stdout, stderr safeBuffer
	cmd := cli.NewRootCmd(strings.NewReader(""), &stdout, &stderr)
	cmd.SetContext(ctx)
	cmd.SetArgs([]string{
		"serve",
		"--dev",
		"--listen=127.0.0.1:0",
		"--data-dir=" + t.TempDir(),
		"--log-format=json",
		"--log-level=info",
	})

	done := make(chan error, 1)
	go func() {
		done <- cmd.ExecuteContext(ctx)
	}()

	// Wait until server startup (including startup orphan sweep and listener bind) has completed before cancelling.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stderr.String(), `"snowys3 server started"`) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(stderr.String(), `"snowys3 server started"`) {
		cancel()
		err := <-done
		t.Fatalf("timed out waiting for snowys3 server started log on stderr (err=%v):\n%s", err, stderr.String())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("snowy serve exited with error: %v (stderr=%s)", err, stderr.String())
	}

	errText := strings.TrimSpace(stderr.String())
	if errText == "" {
		t.Fatal("expected JSON log output on stderr")
	}
	if strings.Contains(errText, "SnowyS3 listening on ") {
		t.Fatalf("unstructured listening banner leaked into JSON stderr:\n%s", errText)
	}
	for line := range strings.SplitSeq(errText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("non-JSON line emitted on stderr in --log-format=json mode: %q (%v)", line, err)
		}
	}
}

func TestRestoreStdoutPurityWithAuditStdoutAndJSONLogs(t *testing.T) {
	t.Parallel()

	srcDir := t.TempDir()
	srv, err := server.New(context.Background(), server.Config{
		Dev:             true,
		Storage:         snowycfg.StorageConfig{DataDir: srcDir},
		Security:        snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Maintenance:     snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true, DisableShutdownBackup: true},
		Telemetry:       snowycfg.TelemetryConfig{LogWriter: io.Discard},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	appCtx := srv.App.Context(context.Background())
	backupInfo, err := services.From(appCtx).Backups.Create(appCtx)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("Backups.Create: %v", err)
	}
	backupPath := filepath.Join(services.From(appCtx).Dirs.BackupDir, backupInfo.Name)
	_ = srv.Close()

	dstDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(isolatedEmptyEnvCtx(), []string{
		"restore",
		backupPath,
		"--yes",
		"--data-dir=" + dstDir,
		"--audit-level=mutations",
		"--log-format=json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("snowy restore exit=%d, want 0 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}

	// Stdout MUST be 100% pure audit JSONL — never mixed with human-readable summary lines!
	if strings.Contains(stdout.String(), "Restored SQLite database") {
		t.Fatalf("human summary leaked into stdout audit JSONL stream:\n%s", stdout.String())
	}
	var sawRestoreAudit bool
	for line := range strings.SplitSeq(strings.TrimSpace(stdout.String()), "\n") {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("non-JSONL line on stdout: %q (%v)", line, err)
		}
		if ev.Action == "Restore.Run" && ev.Category == audit.CategorySystemMutation && audit.ClassifyOutcome(ev) == audit.OutcomeSuccess {
			sawRestoreAudit = true
		}
	}
	if !sawRestoreAudit {
		t.Fatalf("expected Restore.Apply audit event on stdout, got:\n%s", stdout.String())
	}

	// Stderr MUST be 100% pure JSON diagnostic logs in --log-format=json mode.
	for line := range strings.SplitSeq(strings.TrimSpace(stderr.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("non-JSON line on stderr in --log-format=json mode: %q (%v)", line, err)
		}
	}
}

func TestOfflineRotateKeyAuditAndStructuredLogging(t *testing.T) {
	t.Parallel()

	genKey := func() string {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		return hex.EncodeToString(raw)
	}
	oldKey := genKey()
	newKey := genKey()

	dataDir := t.TempDir()
	srv, err := server.New(context.Background(), server.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir: dataDir,
		},
		Security: snowycfg.SecurityConfig{
			HashingRounds: hash.MinRounds,
			SecretKey:     oldKey,
		},
		Maintenance:     snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true, DisableShutdownBackup: true},
		Telemetry:       snowycfg.TelemetryConfig{LogWriter: io.Discard},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	// Close server before running offline rotate-key.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	auditFile := filepath.Join(t.TempDir(), "rotate-audit.jsonl")
	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(isolatedEmptyEnvCtx(), []string{
		"encryption", "rotate", "--offline",
		"--data-dir=" + dataDir,
		"--master-key=" + newKey,
		"--previous-master-keys=" + oldKey,
		"--audit-log-path=" + auditFile,
		"--log-format=json",
		"--log-level=info",
		"-o", "json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("rotate-key exit=%d, want 0 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}

	// Stdout remains valid JSON command result when audit targets file.
	var res map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		t.Fatalf("rotate-key -o json stdout invalid JSON %q: %v", stdout.String(), err)
	}

	// Stderr contains valid JSON diagnostic log with NO secret leakage.
	errText := stderr.String()
	for _, secret := range []string{oldKey, newKey} {
		if strings.Contains(errText, secret) || strings.Contains(stdout.String(), secret) {
			t.Fatalf("master key leaked into rotate-key output!")
		}
	}
	for line := range strings.SplitSeq(strings.TrimSpace(errText), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("non-JSON line on rotate-key stderr: %q (%v)", line, err)
		}
	}

	// Audit file contains Encryption.RotateKey system_mutation event with run_id and resource_type.
	rawAudit, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	if strings.Contains(string(rawAudit), oldKey) || strings.Contains(string(rawAudit), newKey) {
		t.Fatal("master key leaked into rotate-key audit log!")
	}
	var sawRotateAudit bool
	for line := range strings.SplitSeq(strings.TrimSpace(string(rawAudit)), "\n") {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid audit JSONL line: %q (%v)", line, err)
		}
		if ev.Category == audit.CategorySystemMutation &&
			ev.Action == "Encryption.RotateKey" &&
			ev.Stage == audit.StageOutcome &&
			audit.ClassifyOutcome(ev) == audit.OutcomeSuccess &&
			ev.ResourceType == "encryption" &&
			ev.ResourceID == "master-key" &&
			ev.RunID != "" {
			sawRotateAudit = true
		}
	}
	if !sawRotateAudit {
		t.Fatalf("missing Encryption.RotateKey audit event in:\n%s", string(rawAudit))
	}

	// Verify flag parser default audit-level=off when neither audit-log-path nor audit-stdout is set.
	root := cli.NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	rotCmd, _, err := root.Find([]string{"encryption", "rotate"})
	if err != nil {
		t.Fatalf("find encryption rotate: %v", err)
	}
	if err := rotCmd.Flags().Parse([]string{"--offline", "--master-key=" + newKey, "--previous-master-keys=" + oldKey}); err != nil {
		t.Fatalf("parse encryption rotate --offline flags: %v", err)
	}
	rcfg, err := cli.ResolveRotateKeyConfigFromFlags(rotCmd.Flags(), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("ResolveRotateKeyConfigFromFlags: %v", err)
	}
	if rcfg.AuditLevel != string(audit.LevelOff) {
		t.Fatalf("default rotate-key AuditLevel = %q, want off", rcfg.AuditLevel)
	}
}
