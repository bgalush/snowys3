package cli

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
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/tests"
)

func assertJSONLines(t *testing.T, label, raw string) {
	t.Helper()
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("non-JSON line on %s: %q (%v)", label, line, err)
		}
	}
}

func TestResolveServeConfigOTelAndAccessLogFlags(t *testing.T) {
	t.Parallel()

	t.Run("flag and env resolution with _FILE headers", func(t *testing.T) {
		t.Parallel()
		hdrFile := filepath.Join(t.TempDir(), "otel-headers.txt")
		if err := os.WriteFile(hdrFile, []byte("Authorization=Bearer%20tok-xyz,x-env=prod\n"), 0o600); err != nil {
			t.Fatalf("write headers file: %v", err)
		}
		cfg, err := parseServeFlags(t, []string{
			"--access-log",
			"--otel-endpoint=http://127.0.0.1:4318",
			"--otel-service-name=snowy-edge",
			"--otel-sample-ratio=0.25",
		}, map[string]string{"SNOWY_SERVER_OTEL_HEADERS_FILE": hdrFile})
		if err != nil {
			t.Fatalf("parseServeFlags: %v", err)
		}
		if !cfg.Telemetry.AccessLog ||
			cfg.Telemetry.OTELEndpoint != "http://127.0.0.1:4318/v1/traces" ||
			cfg.Telemetry.OTELServiceName != "snowy-edge" ||
			cfg.Telemetry.OTELSampleRatio == nil || *cfg.Telemetry.OTELSampleRatio != 0.25 ||
			cfg.Telemetry.OTELHeaders["Authorization"] != "Bearer tok-xyz" ||
			cfg.Telemetry.OTELHeaders["x-env"] != "prod" {
			t.Fatalf("unexpected OTel telemetry config: %+v", cfg.Telemetry)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"invalid endpoint", []string{"--otel-endpoint=not-a-url"}},
		{"out-of-range sample ratio", []string{"--otel-sample-ratio=1.5"}},
		{"malformed headers", []string{"--otel-headers=missing-equals"}},
	} {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseServeFlags(t, tc.args, nil); err == nil {
				t.Fatalf("expected validation error for %v", tc.args)
			}
		})
	}
}

func TestServeSuppressesBannerInJSONModeAndEmitsPureJSONStderr(t *testing.T) {
	isolateHome(t)

	ctx, cancel := context.WithCancel(isolatedEmptyEnvCtx())
	defer cancel()

	var stdout, stderr testutil.SyncBuffer
	cmd := NewRootCmd(strings.NewReader(""), &stdout, &stderr)
	cmd.SetContext(ctx)
	cmd.SetArgs([]string{
		"serve", "--dev", "--listen=127.0.0.1:0",
		"--data-dir=" + t.TempDir(),
		"--log-format=json", "--log-level=info",
	})

	done := make(chan error, 1)
	go func() { done <- cmd.ExecuteContext(ctx) }()

	pollUntil(t, 10*time.Second, "snowys3 server started JSON log", func() bool {
		return strings.Contains(stderr.String(), `"snowys3 server started"`)
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("snowy serve exited with error: %v (stderr=%s)", err, stderr.String())
	}

	errText := strings.TrimSpace(stderr.String())
	if errText == "" || strings.Contains(errText, "SnowyS3 listening on ") {
		t.Fatalf("unexpected JSON stderr:\n%s", errText)
	}
	assertJSONLines(t, "stderr", errText)
}

func randomHexKey(t testing.TB) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(raw)
}

func TestOfflineRotateKeyAuditAndStructuredLogging(t *testing.T) {
	t.Parallel()

	oldKey := randomHexKey(t)
	newKey := randomHexKey(t)
	dataDir := t.TempDir()

	srv := tests.StartServer(t, tests.WithDataDir(dataDir), tests.WithDev(true), tests.WithMasterKey(oldKey))
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	auditFile := filepath.Join(t.TempDir(), "rotate-audit.jsonl")
	res := execCLIWithCtx(isolatedEmptyEnvCtx(), nil,
		"encryption", "rotate", "--offline",
		"--data-dir="+dataDir,
		"--master-key="+newKey,
		"--previous-master-keys="+oldKey,
		"--audit-log-path="+auditFile,
		"--log-format=json",
		"--log-level=info",
		"-o", "json",
	)
	if res.Code != 0 {
		t.Fatalf("rotate-key exit=%d, want 0 (stdout=%s stderr=%s)", res.Code, res.Stdout, res.Stderr)
	}

	var parsed map[string]any
	if err := json.Unmarshal(bytes.TrimSpace([]byte(res.Stdout)), &parsed); err != nil {
		t.Fatalf("rotate-key -o json stdout invalid JSON %q: %v", res.Stdout, err)
	}
	assertNoSecretLeak(t, "rotate-key stdout/stderr", res.Stdout+res.Stderr, oldKey, newKey)
	assertJSONLines(t, "rotate-key stderr", res.Stderr)

	rawAudit, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	assertNoSecretLeak(t, "rotate-key audit file", string(rawAudit), oldKey, newKey)

	var sawRotateAudit bool
	for line := range strings.SplitSeq(strings.TrimSpace(string(rawAudit)), "\n") {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid audit JSONL line: %q (%v)", line, err)
		}
		if ev.Category == audit.CategorySystemMutation && ev.Action == "Encryption.RotateKey" &&
			ev.Stage == audit.StageOutcome && audit.ClassifyOutcome(ev) == audit.OutcomeSuccess &&
			ev.ResourceType == "encryption" && ev.ResourceID == "master-key" && ev.RunID != "" {
			sawRotateAudit = true
		}
	}
	if !sawRotateAudit {
		t.Fatalf("missing Encryption.RotateKey audit event in:\n%s", string(rawAudit))
	}

	// Default audit-level is off when neither audit-log-path nor audit-stdout is set.
	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	rotCmd, _, err := root.Find([]string{"encryption", "rotate"})
	if err != nil {
		t.Fatalf("find encryption rotate: %v", err)
	}
	if err := rotCmd.Flags().Parse([]string{"--offline", "--master-key=" + newKey, "--previous-master-keys=" + oldKey}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	rcfg, err := ResolveRotateKeyConfigFromFlags(rotCmd.Flags(), mapEnvLookup(nil))
	if err != nil || rcfg.AuditLevel != string(audit.LevelOff) {
		t.Fatalf("default rotate-key AuditLevel = (%q, %v), want off", rcfg.AuditLevel, err)
	}
}
