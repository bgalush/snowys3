package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/tests"
)

func TestServeWebhookQueueAndConcurrencyConfigResolution(t *testing.T) {
	t.Parallel()

	if cfg, err := parseServeFlags(t, nil, nil); err != nil || cfg.Telemetry.WebhookQueueSize != DefaultWebhookQueueSize || cfg.Telemetry.WebhookConcurrency != DefaultWebhookConcurrency {
		t.Fatalf("defaults = (%d, %d, %v)", cfg.Telemetry.WebhookQueueSize, cfg.Telemetry.WebhookConcurrency, err)
	}
	if cfg, err := parseServeFlags(t, nil, map[string]string{"SNOWY_SERVER_WEBHOOK_QUEUE_SIZE": "512", "SNOWY_SERVER_WEBHOOK_CONCURRENCY": "4"}); err != nil || cfg.Telemetry.WebhookQueueSize != 512 || cfg.Telemetry.WebhookConcurrency != 4 {
		t.Fatalf("env = (%d, %d, %v)", cfg.Telemetry.WebhookQueueSize, cfg.Telemetry.WebhookConcurrency, err)
	}
	if cfg, err := parseServeFlags(t, []string{"--webhook-queue-size=1024", "--webhook-concurrency=16"}, map[string]string{"SNOWY_SERVER_WEBHOOK_QUEUE_SIZE": "512", "SNOWY_SERVER_WEBHOOK_CONCURRENCY": "4"}); err != nil || cfg.Telemetry.WebhookQueueSize != 1024 || cfg.Telemetry.WebhookConcurrency != 16 {
		t.Fatalf("flags = (%d, %d, %v)", cfg.Telemetry.WebhookQueueSize, cfg.Telemetry.WebhookConcurrency, err)
	}
	for _, badArgs := range [][]string{{"--webhook-queue-size=0"}, {"--webhook-concurrency=0"}} {
		if _, err := parseServeFlags(t, badArgs, nil); err == nil {
			t.Fatalf("expected validation error for %v", badArgs)
		}
	}
}

func TestBucketNotificationAndWebhookDeliveriesCLILive(t *testing.T) {
	var hits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	env := startLiveCLIEnv(t,
		tests.WithDev(true),
		tests.WithWebhooks([]string{"127.0.0.0/8", "::1/128"}, true),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.Telemetry.WebhookBackoffs = []time.Duration{0, 10 * time.Millisecond}
		}),
	).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "cli-notif-bkt", "cas")

	if res := execCLI(nil, "webhook", "create", "cli-hook", "--url="+receiver.URL+"/events"); res.Code != 0 {
		t.Fatalf("webhook create: %s", res.Stderr)
	}
	cfgFile := filepath.Join(t.TempDir(), "notif.json")
	_ = os.WriteFile(cfgFile, []byte(`{"rules":[{"id":"from-file","target_name":"cli-hook","events":["s3:ObjectCreated:Put"],"prefix":"in/"}]}`), 0o600)
	if res := execCLI(nil, "bucket", "notification", "set", "cli-notif-bkt", "--file="+cfgFile); res.Code != 0 {
		t.Fatalf("bucket notification set --file: %s", res.Stderr)
	}
	if res := execCLI(strings.NewReader("hello-cli-notification"), "s3", "cp", "-", "s3://cli-notif-bkt/in/sample.txt"); res.Code != 0 {
		t.Fatalf("s3 cp: %s", res.Stderr)
	}

	var deliveries []apiWebhookDelivery
	pollUntil(t, 15*time.Second, "webhook delivery succeeded", func() bool {
		res := execCLI(nil, "webhook", "deliveries", "cli-hook", "-o", "json")
		return res.Code == 0 && json.Unmarshal([]byte(res.Stdout), &deliveries) == nil && len(deliveries) > 0 && deliveries[0].Status == "succeeded"
	})
	if deliveries[0].ObjectKey != "in/sample.txt" || hits.Load() == 0 {
		t.Fatalf("unexpected deliveries: %+v (hits=%d)", deliveries, hits.Load())
	}
	if res := execCLI(nil, "webhook", "deliveries", "cli-hook"); res.Code != 0 || !strings.Contains(res.Stdout, "in/sample.txt") || !strings.Contains(res.Stdout, "succeeded") {
		t.Fatalf("deliveries table = %+v", res)
	}
}
