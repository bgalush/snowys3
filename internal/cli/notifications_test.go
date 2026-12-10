package cli

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"go.laravel.com/hash"

	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/testutil"
)

func lookupFromMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if m == nil {
			return "", false
		}
		v, ok := m[k]
		return v, ok
	}
}

func TestServeWebhookQueueAndConcurrencyConfigResolution(t *testing.T) {
	t.Parallel()

	// Defaults.
	fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	var flags serveFlagValues
	flags.bind(fs)
	if err := fs.Parse([]string{}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg, err := ResolveServeConfigFromFlags(fs, lookupFromMap(nil))
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags defaults: %v", err)
	}
	if cfg.Telemetry.WebhookQueueSize != DefaultWebhookQueueSize || cfg.Telemetry.WebhookConcurrency != DefaultWebhookConcurrency {
		t.Fatalf("defaults = (%d, %d), want (%d, %d)", cfg.Telemetry.WebhookQueueSize, cfg.Telemetry.WebhookConcurrency, DefaultWebhookQueueSize, DefaultWebhookConcurrency)
	}

	// Env var overrides.
	fsEnv := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	var envFlags serveFlagValues
	envFlags.bind(fsEnv)
	if err := fsEnv.Parse([]string{}); err != nil {
		t.Fatalf("parse env: %v", err)
	}
	cfgEnv, err := ResolveServeConfigFromFlags(fsEnv, lookupFromMap(map[string]string{
		"SNOWY_SERVER_WEBHOOK_QUEUE_SIZE":  "512",
		"SNOWY_SERVER_WEBHOOK_CONCURRENCY": "4",
	}))
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags env: %v", err)
	}
	if cfgEnv.Telemetry.WebhookQueueSize != 512 || cfgEnv.Telemetry.WebhookConcurrency != 4 {
		t.Fatalf("env = (%d, %d), want (512, 4)", cfgEnv.Telemetry.WebhookQueueSize, cfgEnv.Telemetry.WebhookConcurrency)
	}

	// CLI flags win over env.
	fsFlag := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	var flagVals serveFlagValues
	flagVals.bind(fsFlag)
	if err := fsFlag.Parse([]string{"--webhook-queue-size=1024", "--webhook-concurrency=16"}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	cfgFlag, err := ResolveServeConfigFromFlags(fsFlag, lookupFromMap(map[string]string{
		"SNOWY_SERVER_WEBHOOK_QUEUE_SIZE":  "512",
		"SNOWY_SERVER_WEBHOOK_CONCURRENCY": "4",
	}))
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags flags: %v", err)
	}
	if cfgFlag.Telemetry.WebhookQueueSize != 1024 || cfgFlag.Telemetry.WebhookConcurrency != 16 {
		t.Fatalf("flags = (%d, %d), want (1024, 16)", cfgFlag.Telemetry.WebhookQueueSize, cfgFlag.Telemetry.WebhookConcurrency)
	}

	// Validation rejects < 1.
	for _, badArgs := range [][]string{
		{"--webhook-queue-size=0"},
		{"--webhook-concurrency=0"},
	} {
		fsBad := pflag.NewFlagSet("serve", pflag.ContinueOnError)
		var badFlags serveFlagValues
		badFlags.bind(fsBad)
		if err := fsBad.Parse(badArgs); err != nil {
			t.Fatalf("parse bad %v: %v", badArgs, err)
		}
		if _, err := ResolveServeConfigFromFlags(fsBad, lookupFromMap(nil)); err == nil {
			t.Fatalf("expected validation error for %v", badArgs)
		}
	}
}

func TestBucketNotificationAndWebhookDeliveriesCLILive(t *testing.T) {
	isolateCLIEnv(t)

	var hits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	allowHTTP := true
	srv, err := server.New(ctx, server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir(), SQLiteSyncOff: true, TemplateDB: testutil.MustTemplateDBBytes(t)}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "admin", BootstrapAdminPassword: "cli-notif-password-123"}, Maintenance: snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true, DisableShutdownBackup: true}, Telemetry: snowycfg.TelemetryConfig{WebhookAllowHTTP: &allowHTTP, WebhookAllowedCIDRs: []string{"127.0.0.0/8", "::1/128"}, WebhookBackoffs: []time.Duration{0, 10 * time.Millisecond}},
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
			t.Logf("server shutdown timed out")
		}
	})

	serverURL := "http://" + ln.Addr().String()
	httpClient := &http.Client{Timeout: 15 * time.Second}
	readyDeadline := time.Now().Add(20 * time.Second)
	for {
		resp, reqErr := httpClient.Get(serverURL + "/snowy/readyz")
		if reqErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(readyDeadline) {
			t.Fatalf("server not ready at %s/snowy/readyz", serverURL)
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Login to isolated profile.
	if code, _, stderr := runCLICommand(t, "login", "--addr="+serverURL, "--username=admin", "--password=cli-notif-password-123"); code != 0 {
		t.Fatalf("snowy login failed (%d): %s", code, stderr)
	}

	// Create bucket and webhook target.
	if code, _, stderr := runCLICommand(t, "bucket", "create", "cli-notif-bkt"); code != 0 {
		t.Fatalf("bucket create failed (%d): %s", code, stderr)
	}
	if code, _, stderr := runCLICommand(t, "webhook", "create", "cli-hook", "--url="+receiver.URL+"/events"); code != 0 {
		t.Fatalf("webhook create failed (%d): %s", code, stderr)
	}

	// Empty notification get.
	code, out, stderr := runCLICommand(t, "bucket", "notification", "get", "cli-notif-bkt", "-o", "json")
	if code != 0 {
		t.Fatalf("bucket notification get (empty) failed (%d): %s", code, stderr)
	}
	var got apiBucketNotifications
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Bucket != "cli-notif-bkt" || len(got.Rules) != 0 {
		t.Fatalf("empty notification get = %q (err=%v)", out, err)
	}

	// Set inline rule.
	code, out, stderr = runCLICommand(t, "bucket", "notification", "set", "cli-notif-bkt",
		"--id=uploads-cli",
		"--target=cli-hook",
		"--event=s3:ObjectCreated:*",
		"--prefix=in/",
		"--suffix=.txt",
		"-o", "json",
	)
	if code != 0 {
		t.Fatalf("bucket notification set failed (%d): %s", code, stderr)
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got.Rules) != 1 || got.Rules[0].ID != "uploads-cli" {
		t.Fatalf("set output = %q (err=%v)", out, err)
	}

	// Deleting referenced webhook target fails with 409 Conflict.
	if code, _, _ := runCLICommand(t, "webhook", "delete", "cli-hook", "-y"); code == 0 {
		t.Fatal("expected webhook delete to fail while referenced by bucket notification rule")
	}

	// Set via JSON --file.
	cfgFile := filepath.Join(t.TempDir(), "notif.json")
	if err := os.WriteFile(cfgFile, []byte(`{"rules":[{"id":"from-file","target_name":"cli-hook","events":["s3:ObjectCreated:Put"],"prefix":"in/"}]}`), 0o600); err != nil {
		t.Fatalf("write notif.json: %v", err)
	}
	if code, _, stderr := runCLICommand(t, "bucket", "notification", "set", "cli-notif-bkt", "--file="+cfgFile); code != 0 {
		t.Fatalf("bucket notification set --file failed (%d): %s", code, stderr)
	}

	// Mint S3 key (saving to isolated profile) and upload a matching object via `snowy s3 cp`.
	if code, _, stderr := runCLICommand(t, "key", "create", "notif-s3-key", "--grants=inherit", "--save"); code != 0 {
		t.Fatalf("key create failed (%d): %s", code, stderr)
	}

	srcFile := filepath.Join(t.TempDir(), "sample.txt")
	if err := os.WriteFile(srcFile, []byte("hello-cli-notification"), 0o600); err != nil {
		t.Fatalf("write sample.txt: %v", err)
	}
	if code, _, stderr := runCLICommand(t, "s3", "cp", srcFile, "s3://cli-notif-bkt/in/sample.txt"); code != 0 {
		t.Fatalf("snowy s3 cp failed (%d): %s", code, stderr)
	}

	// Poll `snowy webhook deliveries cli-hook -o json` until the succeeded delivery appears.
	deadline := time.Now().Add(15 * time.Second)
	var deliveries []apiWebhookDelivery
	for time.Now().Before(deadline) {
		dCode, dOut, _ := runCLICommand(t, "webhook", "deliveries", "cli-hook", "-o", "json")
		if dCode == 0 && json.Unmarshal([]byte(dOut), &deliveries) == nil && len(deliveries) > 0 && deliveries[0].Status == "succeeded" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(deliveries) == 0 || deliveries[0].Status != "succeeded" || deliveries[0].ObjectKey != "in/sample.txt" {
		t.Fatalf("unexpected deliveries output: %+v (hits=%d)", deliveries, hits.Load())
	}

	// Table output renders cleanly.
	code, tblOut, stderr := runCLICommand(t, "webhook", "deliveries", "cli-hook")
	if code != 0 || !strings.Contains(tblOut, "in/sample.txt") || !strings.Contains(tblOut, "succeeded") {
		t.Fatalf("deliveries table = (%d, %q, %q)", code, tblOut, stderr)
	}

	// Delete notification rules, then delete webhook target cleanly.
	if code, _, stderr := runCLICommand(t, "bucket", "notification", "delete", "cli-notif-bkt", "-y"); code != 0 {
		t.Fatalf("bucket notification delete failed (%d): %s", code, stderr)
	}
	if code, _, stderr := runCLICommand(t, "webhook", "delete", "cli-hook", "-y"); code != 0 {
		t.Fatalf("webhook delete after clear failed (%d): %s", code, stderr)
	}
}
