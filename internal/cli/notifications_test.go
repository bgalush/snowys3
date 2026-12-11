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

func TestBucketPublicAccessBlockReadModifyWriteAndQuiet(t *testing.T) {
	isolateHome(t)

	var getCalls int
	var hasPAB bool
	state := apiBucketPublicAccessBlock{Bucket: "assets"}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/snowy/api/v1/buckets/assets/public-access-block" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			getCalls++
			if !hasPAB {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"Public access block configuration not found."}`))
				return
			}
			_ = json.NewEncoder(w).Encode(state)
		case http.MethodPut:
			var in map[string]bool
			_ = json.NewDecoder(r.Body).Decode(&in)
			hasPAB = true
			state.BlockPublicAcls = in["block_public_acls"]
			state.IgnorePublicAcls = in["ignore_public_acls"]
			state.BlockPublicPolicy = in["block_public_policy"]
			state.RestrictPublicBuckets = in["restrict_public_buckets"]
			_ = json.NewEncoder(w).Encode(state)
		case http.MethodDelete:
			hasPAB = false
			state = apiBucketPublicAccessBlock{Bucket: "assets"}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	// 1. Partial set when GET returns 404 treats unset PAB as all-false and sets only changed flag.
	res := execCLI(nil, "bucket", "public-access-block", "set", "assets", "--block-public-acls=true")
	if res.Code != ExitOK || getCalls != 1 || !state.BlockPublicAcls || state.IgnorePublicAcls || state.BlockPublicPolicy || state.RestrictPublicBuckets {
		t.Fatalf("partial set from 404 = (%+v, getCalls=%d, state=%+v)", res, getCalls, state)
	}

	// 2. --all does a single PUT without an extra GET.
	getCalls = 0
	if res := execCLI(nil, "bucket", "public-access-block", "set", "assets", "--all", "-q"); res.Code != ExitOK || res.Stdout != "" || getCalls != 0 {
		t.Fatalf("set --all -q = (%+v, getCalls=%d)", res, getCalls)
	}
	if res := execCLI(nil, "bucket", "public-access-block", "get", "assets", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "true" {
		t.Fatalf("get -q all true = %+v", res)
	}

	// 3. Partial set without --all preserves the other 3 true flags via read-modify-write.
	getCalls = 0
	res = execCLI(nil, "bucket", "public-access-block", "set", "assets", "--block-public-policy=false")
	if res.Code != ExitOK || getCalls != 1 || !state.BlockPublicAcls || !state.IgnorePublicAcls || state.BlockPublicPolicy || !state.RestrictPublicBuckets {
		t.Fatalf("partial RMW set = (%+v, getCalls=%d, state=%+v)", res, getCalls, state)
	}
	if res := execCLI(nil, "bucket", "public-access-block", "get", "assets", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "false" {
		t.Fatalf("get -q partial = %+v", res)
	}

	// 4. Delete emits uniform {"deleted": true, "bucket": "assets"} and is silent with -q.
	var delRes map[string]any
	if res := execCLI(nil, "bucket", "public-access-block", "delete", "assets", "-y", "-o", "json"); res.Code != ExitOK ||
		json.Unmarshal([]byte(res.Stdout), &delRes) != nil || delRes["deleted"] != true || delRes["bucket"] != "assets" {
		t.Fatalf("pab delete json = (%+v, %+v)", res, delRes)
	}
	if res := execCLI(nil, "bucket", "public-access-block", "delete", "assets", "-y", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("pab delete -y -q = %+v", res)
	}
}

func TestBucketScanRunStatusBucketNamedStatusAndFailureDetails(t *testing.T) {
	isolateHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/status/scan":
			var body struct {
				DryRun bool `json:"dry_run"`
				Prune  bool `json:"prune"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.DryRun {
				_ = json.NewEncoder(w).Encode(apiScanDryRunResponse{
					Bucket: "status", DryRun: true, Prune: body.Prune, Status: "completed",
					Result: apiDryRunResult{Bucket: "status", Added: 2, Prune: body.Prune, TotalDiskFiles: 5, TotalDiskBytes: 1024},
				})
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(apiScanRunResponse{
				RunID: "run-status-1", Bucket: "status", Prune: body.Prune, Status: "completed",
				Progress:  &apiScanProgress{KeysTotal: 10, BatchesTotal: 2, BatchesCompleted: 2},
				Result:    &apiScanResult{Bucket: "status", Added: 2, TotalDiskFiles: 10, ObjectCount: 10, LogicalBytes: 2048},
				CreatedAt: "2026-12-10T10:00:00Z", UpdatedAt: "2026-12-10T10:01:00Z",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/status/scan/run-fail":
			_ = json.NewEncoder(w).Encode(apiScanRunResponse{
				RunID: "run-fail", Bucket: "status", Status: "failed", Phase: "reconciling",
				Progress:  &apiScanProgress{KeysTotal: 100, BatchesTotal: 4, BatchesCompleted: 2},
				Error:     "permission denied",
				CreatedAt: "2026-12-10T10:00:00Z", UpdatedAt: "2026-12-10T10:02:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	// 1. Bucket literally named "status" works with `bucket scan run status --dry-run` and renders PRUNE.
	res := execCLI(nil, "bucket", "scan", "run", "status", "--dry-run", "--prune")
	if res.Code != ExitOK || !strings.Contains(res.Stdout, "BUCKET") || !strings.Contains(res.Stdout, "status") ||
		!strings.Contains(res.Stdout, "PRUNE") || !strings.Contains(res.Stdout, "true") {
		t.Fatalf("scan run status --dry-run = %+v", res)
	}

	// 2. Completed scan run renders PROGRESS, DISK_FILES, and UPDATED.
	res = execCLI(nil, "bucket", "scan", "run", "status", "--no-wait")
	for _, want := range []string{"PROGRESS", "2/2 (10 keys)", "DISK_FILES", "UPDATED"} {
		if res.Code != ExitOK || !strings.Contains(res.Stdout, want) {
			t.Fatalf("scan run completed missing %q: %+v", want, res)
		}
	}

	// 3. Failed scan status renders PROGRESS, ERROR, UPDATED in table mode.
	res = execCLI(nil, "bucket", "scan", "status", "status", "run-fail")
	for _, want := range []string{"PROGRESS", "2/4 (100 keys)", "ERROR", "permission denied", "UPDATED"} {
		if res.Code != ExitGeneral || !strings.Contains(res.Stdout, want) {
			t.Fatalf("scan status failed table missing %q: %+v", want, res)
		}
	}

	// 4. Failed scan status under -o json emits NO stdout and attaches run payload under stderr error.details.
	res = execCLI(nil, "bucket", "scan", "status", "status", "run-fail", "-o", "json")
	var env struct {
		Error struct {
			Code    string             `json:"code"`
			Details apiScanRunResponse `json:"details"`
		} `json:"error"`
	}
	if res.Code != ExitGeneral || res.Stdout != "" || json.Unmarshal([]byte(res.Stderr), &env) != nil ||
		env.Error.Details.RunID != "run-fail" || env.Error.Details.Status != "failed" {
		t.Fatalf("scan status failed json = (%+v, parsed=%+v)", res, env)
	}
}

func TestBucketUpdateClearFlagsAndDeleteJSON(t *testing.T) {
	isolateHome(t)

	var lastPatch map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/docs":
			_, _ = w.Write([]byte(`{"name":"docs","storage_type":"cas","anonymous_access":"private","cors_rules":[{"allowed_methods":["GET"],"allowed_origins":["*"]}],"created_at":"2026-12-10T10:00:00Z","updated_at":"2026-12-10T10:00:00Z"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/snowy/api/v1/buckets/docs":
			lastPatch = nil
			_ = json.NewDecoder(r.Body).Decode(&lastPatch)
			_, _ = w.Write([]byte(`{"name":"docs","storage_type":"cas","anonymous_access":"private","cors_rules":[],"created_at":"2026-12-10T10:00:00Z","updated_at":"2026-12-10T10:05:00Z"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/buckets/docs":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	if res := execCLI(nil, "bucket", "get", "docs"); res.Code != ExitOK || !strings.Contains(res.Stdout, "CORS_RULES") {
		t.Fatalf("bucket get = %+v", res)
	}
	if res := execCLI(nil, "bucket", "get", "docs", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "docs" {
		t.Fatalf("bucket get -q = %+v", res)
	}

	for _, bad := range [][]string{
		{"bucket", "update", "docs", "--owner", "alice", "--clear-owner"},
		{"bucket", "update", "docs", "--cors", "[]", "--clear-cors"},
		{"bucket", "update", "docs", "--owner", ""},
		{"bucket", "update", "docs", "--cors", ""},
	} {
		if res := execCLI(nil, bad...); res.Code != ExitUsage {
			t.Fatalf("execCLI(%v) = %+v, want ExitUsage", bad, res)
		}
	}
	res := execCLI(nil, "bucket", "update", "docs", "--clear-owner", "--clear-cors", "-q")
	if res.Code != ExitOK || res.Stdout != "" || lastPatch["owner"] != nil {
		t.Fatalf("bucket update --clear-* -q = (%+v, patch=%+v)", res, lastPatch)
	}
	if _, hasOwner := lastPatch["owner"]; !hasOwner {
		t.Fatalf("expected explicit owner:null in patch, got %+v", lastPatch)
	}
	if rules, ok := lastPatch["cors_rules"].([]any); !ok || len(rules) != 0 {
		t.Fatalf("expected empty cors_rules slice in patch, got %+v", lastPatch)
	}

	var delBkt map[string]any
	if res := execCLI(nil, "bucket", "delete", "docs", "-y", "-o", "json"); res.Code != ExitOK ||
		json.Unmarshal([]byte(res.Stdout), &delBkt) != nil || delBkt["deleted"] != true || delBkt["bucket"] != "docs" {
		t.Fatalf("bucket delete json = (%+v, %+v)", res, delBkt)
	}
}

func TestBucketGrantTableAndDeleteJSON(t *testing.T) {
	isolateHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/docs/grants":
			_, _ = w.Write([]byte(`{"items":[{"bucket":"docs","username":"alice","permissions":["read"],"created_at":"2026-12-10T10:00:00Z","updated_at":"2026-12-10T10:01:00Z"}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/snowy/api/v1/buckets/docs/grants/alice":
			_, _ = w.Write([]byte(`{"bucket":"docs","username":"alice","permissions":["read","list"],"created_at":"2026-12-10T10:00:00Z","updated_at":"2026-12-10T10:02:00Z"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/buckets/docs/grants/alice":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	if res := execCLI(nil, "bucket", "grant", "list", "docs"); res.Code != ExitOK || !strings.Contains(res.Stdout, "USER") || strings.Contains(res.Stdout, "NAME") {
		t.Fatalf("bucket grant list = %+v", res)
	}
	if res := execCLI(nil, "bucket", "grant", "set", "docs", "alice", "--permissions", "read,list"); res.Code != ExitOK ||
		!strings.Contains(res.Stdout, "USER") || !strings.Contains(res.Stdout, "UPDATED") {
		t.Fatalf("bucket grant set = %+v", res)
	}
	if res := execCLI(nil, "bucket", "grant", "set", "docs", "alice", "--permissions", "read,list", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("bucket grant set -q = %+v", res)
	}
	var delGrant map[string]any
	if res := execCLI(nil, "bucket", "grant", "delete", "docs", "alice", "-y", "-o", "json"); res.Code != ExitOK ||
		json.Unmarshal([]byte(res.Stdout), &delGrant) != nil || delGrant["deleted"] != true || delGrant["bucket"] != "docs" || delGrant["user"] != "alice" {
		t.Fatalf("bucket grant delete json = (%+v, %+v)", res, delGrant)
	}
}

func TestBucketWebsiteAndNotificationQuietAndJSON(t *testing.T) {
	isolateHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/site/website":
			_, _ = w.Write([]byte(`{"bucket":"site","index_document":{"suffix":"index.html"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/redir/website":
			_, _ = w.Write([]byte(`{"bucket":"redir","redirect_all_requests_to":{"host_name":"docs.example","protocol":"https"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/buckets/site/website":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/site/notifications":
			_, _ = w.Write([]byte(`{"bucket":"site","rules":[{"id":"r1","target_name":"hook","events":["s3:ObjectCreated:*"]}]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/buckets/site/notifications":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	if res := execCLI(nil, "bucket", "website", "get", "site", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "index.html" {
		t.Fatalf("website get index -q = %+v", res)
	}
	if res := execCLI(nil, "bucket", "website", "get", "redir", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "https://docs.example" {
		t.Fatalf("website get redirect -q = %+v", res)
	}
	var webDel map[string]any
	if res := execCLI(nil, "bucket", "website", "delete", "site", "-y", "-o", "json"); res.Code != ExitOK ||
		json.Unmarshal([]byte(res.Stdout), &webDel) != nil || webDel["deleted"] != true || webDel["bucket"] != "site" {
		t.Fatalf("website delete json = (%+v, %+v)", res, webDel)
	}
	if res := execCLI(nil, "bucket", "notification", "get", "site", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "r1" {
		t.Fatalf("notification get -q = %+v", res)
	}
	var notifDel map[string]any
	if res := execCLI(nil, "bucket", "notification", "delete", "site", "-y", "-o", "json"); res.Code != ExitOK ||
		json.Unmarshal([]byte(res.Stdout), &notifDel) != nil || notifDel["deleted"] != true || notifDel["bucket"] != "site" {
		t.Fatalf("notification delete json = (%+v, %+v)", res, notifDel)
	}
}
