package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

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

	t.Run("otel-headers-file flag, mutual exclusion, and empty file", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		hdrFile := filepath.Join(tmp, "otel.hdr")
		emptyFile := filepath.Join(tmp, "empty.hdr")
		_ = os.WriteFile(hdrFile, []byte("x-token=abc123\n"), 0o600)
		_ = os.WriteFile(emptyFile, []byte("   \n"), 0o600)

		cfg, err := parseServeFlags(t, []string{"--otel-headers-file=" + hdrFile}, nil)
		if err != nil || cfg.Telemetry.OTELHeaders["x-token"] != "abc123" {
			t.Fatalf("--otel-headers-file = (%+v, %v)", cfg.Telemetry.OTELHeaders, err)
		}
		if _, err := parseServeFlags(t, []string{"--otel-headers=a=b", "--otel-headers-file=" + hdrFile}, nil); err == nil {
			t.Fatal("expected error combining --otel-headers and --otel-headers-file")
		}
		if _, err := parseServeFlags(t, []string{"--otel-headers-file=" + emptyFile}, nil); err == nil {
			t.Fatal("expected error for empty --otel-headers-file")
		}
		if _, err := parseServeFlags(t, nil, map[string]string{"SNOWY_SERVER_OTEL_HEADERS_FILE": emptyFile}); err == nil {
			t.Fatal("expected error for empty SNOWY_SERVER_OTEL_HEADERS_FILE")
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

	// Reject combining -o json|yaml with stdout audit logs (exit 2).
	for _, outFmt := range []string{"json", "yaml"} {
		badRes := execCLIWithCtx(isolatedEmptyEnvCtx(), nil,
			"encryption", "rotate", "--offline",
			"--data-dir="+dataDir,
			"--master-key="+newKey,
			"--previous-master-keys="+oldKey,
			"--audit-stdout",
			"-o", outFmt,
		)
		if badRes.Code != ExitUsage || !strings.Contains(badRes.Stderr, "--audit-log-path") {
			t.Fatalf("offline rotate --audit-stdout -o %s = %+v, want exit 2", outFmt, badRes)
		}
	}
}

func TestEncryptionRotatePartialFailuresYAMLEnvelopeAndOfflineExitCode(t *testing.T) {
	t.Parallel()

	// 1. Online partial 422 rotation with -o yaml emits one valid YAML error envelope on stderr.
	partialSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"1 blob failed","rewrapped_blobs":1,"failed_blobs":1,"failed_blob_ids":[7]}`))
	}))
	defer partialSrv.Close()

	_, lookup := isolatedEnv(t)
	res := execCLIWithCtx(WithEnvLookup(t.Context(), lookup), nil, "encryption", "rotate", "--addr", partialSrv.URL, "--token", "tok", "-o", "yaml")
	var yamlErr struct {
		Error struct {
			Code    string                 `yaml:"code"`
			Status  int                    `yaml:"status"`
			Details encryptionRotateResult `yaml:"details"`
		} `yaml:"error"`
	}
	if res.Code != ExitUsage || res.Stdout != "" || yaml.Unmarshal([]byte(res.Stderr), &yamlErr) != nil ||
		yamlErr.Error.Status != http.StatusUnprocessableEntity || yamlErr.Error.Details.FailedBlobs != 1 {
		t.Fatalf("online partial rotate -o yaml = (%+v, parsed=%+v)", res, yamlErr)
	}

	// 2. Offline partial undecryptable rotation classifies as ExitUsage (2) and emits
	// a clean YAML error envelope (pure single YAML doc on --dry-run, and structured
	// YAML error block without plain-text corruption on live offline runs).
	keyA := randomHexKey(t)
	keyB := randomHexKey(t)
	keyC := randomHexKey(t)
	dataDir := t.TempDir()
	env := startLiveCLIEnv(t, tests.WithDataDir(dataDir), tests.WithMasterKey(keyA)).WithS3Key(t)
	env.Stop()

	offDryRes := execCLIWithCtx(isolatedEmptyEnvCtx(), nil,
		"encryption", "rotate", "--offline", "--dry-run",
		"--data-dir="+dataDir,
		"--master-key="+keyB,
		"--previous-master-keys="+keyC,
		"-o", "yaml",
	)
	var offErr struct {
		Error struct {
			Code    string                 `yaml:"code"`
			Details encryptionRotateResult `yaml:"details"`
		} `yaml:"error"`
	}
	if offDryRes.Code != ExitUsage || offDryRes.Stdout != "" || yaml.Unmarshal([]byte(offDryRes.Stderr), &offErr) != nil ||
		offErr.Error.Code != "validation_error" || offErr.Error.Details.FailedCredentials < 1 {
		t.Fatalf("offline partial rotate --dry-run -o yaml = (%+v, parsed=%+v)", offDryRes, offErr)
	}

	offLiveRes := execCLIWithCtx(isolatedEmptyEnvCtx(), nil,
		"encryption", "rotate", "--offline",
		"--data-dir="+dataDir,
		"--master-key="+keyB,
		"--previous-master-keys="+keyC,
		"-o", "yaml",
	)
	if offLiveRes.Code != ExitUsage || offLiveRes.Stdout != "" ||
		!strings.Contains(offLiveRes.Stderr, "code: validation_error") ||
		!strings.Contains(offLiveRes.Stderr, "failed_credentials: 1") {
		t.Fatalf("offline partial rotate -o yaml = %+v", offLiveRes)
	}
}
