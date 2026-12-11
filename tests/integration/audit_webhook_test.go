package integration_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/webhook"
)

type capturedWebhookBatch struct {
	ContentType string
	Headers     http.Header
	Body        []byte
}

type auditStatusResponse struct {
	Status string               `json:"status"`
	Audit  audit.StatusSnapshot `json:"audit"`
}

func newWebhookCaptureServer(t *testing.T, statusCode *atomic.Int32) (*httptest.Server, chan capturedWebhookBatch) {
	t.Helper()
	batches := make(chan capturedWebhookBatch, 16)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		select {
		case batches <- capturedWebhookBatch{
			ContentType: r.Header.Get("Content-Type"),
			Headers:     r.Header.Clone(),
			Body:        body,
		}:
		default:
		}
		code := http.StatusOK
		if statusCode != nil {
			code = int(statusCode.Load())
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(ts.Close)
	return ts, batches
}

func TestAuditWebhookBestEffortBatchHMACBearerAndShutdownFlush(t *testing.T) {
	t.Parallel()

	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("audit-webhook-integration-secret!"))
	token := "siem-bearer-token-42"
	ts, batches := newWebhookCaptureServer(t, nil)

	env := startTestServer(t,
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withConfig(func(c *server.Config) {
			c.Audit.Level = "mutations"
			c.Audit.Mode = "best-effort"
			c.Audit.WebhookURL = ts.URL + "/audit-ingest?api_key=never-leak-me"
			c.Audit.WebhookSecret = secret
			c.Audit.WebhookToken = token
			c.Audit.WebhookBatchSize = 2
			c.Audit.WebhookFlushInterval = 10 * time.Second
		}),
	)

	// Verify GET /snowy/api/v1/status reports safe sink name "webhook" and never leaks URL/secret/token.
	status, statusBody := env.doControlRawJSON(http.MethodGet, "/snowy/api/v1/status", env.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", status, string(statusBody))
	}
	for _, forbidden := range []string{ts.URL, "audit-ingest", "never-leak-me", secret, token} {
		if strings.Contains(string(statusBody), forbidden) {
			t.Fatalf("status response leaked sensitive value %q: %s", forbidden, string(statusBody))
		}
	}
	var parsedStatus auditStatusResponse
	if err := json.Unmarshal(statusBody, &parsedStatus); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !slices.Equal(parsedStatus.Audit.Sinks, []string{audit.SinkNameWebhook}) || !parsedStatus.Audit.Healthy {
		t.Fatalf("unexpected initial audit status: %+v", parsedStatus.Audit)
	}

	// Trigger S3 mutations: CreateBucket + PutObject + PutObject, then flush on graceful shutdown.
	h := env.s3(env.s3Client(env.adminKey))
	h.mustCreateBucket("wh-audit-bkt")
	h.mustPut("wh-audit-bkt", "one.txt", []byte("hello"))
	h.mustPut("wh-audit-bkt", "two.txt", []byte("world"))
	env.shutdown()

	close(batches)
	verifyCapturedAuditBatches(t, batches, secret, token)
}

func verifyCapturedAuditBatches(t *testing.T, batches <-chan capturedWebhookBatch, secret, token string) {
	t.Helper()
	var allEvents []audit.Event
	batchCount := 0
	for b := range batches {
		batchCount++
		if b.ContentType != "application/x-ndjson" {
			t.Fatalf("batch %d Content-Type = %q, want application/x-ndjson", batchCount, b.ContentType)
		}
		if gotAuth := b.Headers.Get("Authorization"); gotAuth != "Bearer "+token {
			t.Fatalf("batch %d Authorization = %q, want Bearer %s", batchCount, gotAuth, token)
		}
		if err := webhook.VerifySignature(b.Headers, []byte(secret), b.Body, time.Now(), 5*time.Minute); err != nil {
			t.Fatalf("batch %d VerifySignature failed: %v", batchCount, err)
		}
		allEvents = append(allEvents, parseAuditLines(t, string(b.Body))...)
	}
	if batchCount < 2 {
		t.Fatalf("expected at least 2 batches (batch-size trigger + shutdown flush), got %d", batchCount)
	}

	var sawCreate, sawPutOne, sawPutTwo bool
	for _, ev := range allEvents {
		if ev.SchemaVersion != audit.SchemaVersion || ev.Stream != audit.StreamAudit {
			t.Fatalf("unexpected event envelope: %+v", ev)
		}
		switch {
		case ev.Action == "CreateBucket" && ev.Bucket == "wh-audit-bkt":
			sawCreate = true
		case ev.Action == "PutObject" && ev.Bucket == "wh-audit-bkt" && ev.Key == "one.txt":
			sawPutOne = true
		case ev.Action == "PutObject" && ev.Bucket == "wh-audit-bkt" && ev.Key == "two.txt":
			sawPutTwo = true
		}
	}
	if !sawCreate || !sawPutOne || !sawPutTwo {
		t.Fatalf("missing expected webhook audit events: create=%v putOne=%v putTwo=%v (total=%d)",
			sawCreate, sawPutOne, sawPutTwo, len(allEvents))
	}
}

func TestAuditWebhookBestEffortFailOpenMetricsAndDegradedStatus(t *testing.T) {
	t.Parallel()

	var code atomic.Int32
	code.Store(http.StatusInternalServerError)
	ts, batches := newWebhookCaptureServer(t, &code)

	env := startTestServer(t,
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withConfig(func(c *server.Config) {
			c.Audit.Level = "mutations"
			c.Audit.Mode = "best-effort"
			c.Audit.WebhookURL = ts.URL + "/fail"
			c.Audit.WebhookBatchSize = 1
			c.Audit.WebhookFlushInterval = 5 * time.Second
		}),
	)

	h := env.s3(env.s3Client(env.adminKey))
	h.mustCreateBucket("wh-failopen")
	h.mustPut("wh-failopen", "ok.txt", []byte("payload"))

	// Wait deterministically for the failing batch deliveries to complete on the server side.
	for range 2 {
		select {
		case <-batches:
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for failing webhook POST")
		}
	}

	statusSnap := waitDegradedAuditStatus(t, env)
	if statusSnap.Status != "degraded" {
		t.Fatalf("overall status = %q, want degraded", statusSnap.Status)
	}

	// Verify bounded Prometheus metrics report sink="webhook" and dropped_total.
	mText := env.scrapeMetrics(env.adminToken)
	if !strings.Contains(mText, `snowy_audit_sink_errors_total{sink="webhook"}`) {
		t.Fatalf("missing snowy_audit_sink_errors_total{sink=\"webhook\"} in:\n%s", mText)
	}
	if !strings.Contains(mText, `snowy_audit_dropped_total `) || strings.Contains(mText, `snowy_audit_dropped_total 0`) {
		t.Fatalf("expected non-zero snowy_audit_dropped_total in:\n%s", mText)
	}
	if strings.Contains(mText, ts.URL) {
		t.Fatalf("raw webhook URL leaked into /snowy/metrics")
	}
}

func waitDegradedAuditStatus(t *testing.T, env *testEnv) auditStatusResponse {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var statusSnap auditStatusResponse
	for time.Now().Before(deadline) {
		env.doControlJSON(http.MethodGet, "/snowy/api/v1/status", env.adminToken, nil, http.StatusOK, &statusSnap)
		if !statusSnap.Audit.Healthy && statusSnap.Audit.DroppedTotal >= 2 && statusSnap.Audit.SinkErrorsTotal >= 2 {
			return statusSnap
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("status did not reflect webhook failure in time: %+v", statusSnap)
	return statusSnap
}

func TestAuditWebhookStrictFailClosedAndMultiSinkQuorum(t *testing.T) {
	t.Parallel()

	t.Run("strict webhook-only rejects PutObject with 503 before mutating when receiver fails", verifyStrictAuditFailClosed)
	t.Run("strict multi-sink quorum (file + failing webhook) succeeds and records file intent+outcome", verifyStrictMultiSinkQuorum)
}

func verifyStrictAuditFailClosed(t *testing.T) {
	var returnCode atomic.Int32
	returnCode.Store(http.StatusOK)
	ts, _ := newWebhookCaptureServer(t, &returnCode)

	env := startTestServer(t,
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withConfig(func(c *server.Config) {
			c.Audit.Level = "mutations"
			c.Audit.Mode = "strict"
			c.Audit.WebhookURL = ts.URL + "/strict"
			c.Audit.WebhookBatchSize = 10
			c.Audit.WebhookFlushInterval = 2 * time.Second
		}),
	)

	h := env.s3(env.s3Client(env.adminKey))
	h.mustCreateBucket("wh-strict-bkt")

	// Flip webhook receiver to 500 -> PutObject MUST fail with 503 ServiceUnavailable before mutating.
	returnCode.Store(http.StatusInternalServerError)
	_, err := h.client.PutObject(t.Context(), &s3.PutObjectInput{
		Bucket: aws.String("wh-strict-bkt"),
		Key:    aws.String("blocked.txt"),
		Body:   strings.NewReader("must-not-exist"),
	})
	assertS3Error(t, err, http.StatusServiceUnavailable, "ServiceUnavailable")

	// Verify object was NOT written to storage.
	h.assertNotFound("wh-strict-bkt", "blocked.txt")
}

func verifyStrictMultiSinkQuorum(t *testing.T) {
	var returnCode atomic.Int32
	returnCode.Store(http.StatusInternalServerError)
	ts, _ := newWebhookCaptureServer(t, &returnCode)

	auditFile := filepath.Join(t.TempDir(), "audit.jsonl")
	env := startTestServer(t,
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withConfig(func(c *server.Config) {
			c.Audit.Level = "mutations"
			c.Audit.Mode = "strict"
			c.Audit.LogPath = auditFile
			c.Audit.WebhookURL = ts.URL + "/failing-quorum"
			c.Audit.WebhookBatchSize = 10
			c.Audit.WebhookFlushInterval = 2 * time.Second
		}),
	)

	h := env.s3(env.s3Client(env.adminKey))
	h.mustCreateBucket("wh-quorum-bkt")
	h.mustPut("wh-quorum-bkt", "quorum.txt", []byte("persisted"))

	if got := string(h.mustGetBytes("wh-quorum-bkt", "quorum.txt")); got != "persisted" {
		t.Fatalf("object content = %q, want persisted", got)
	}

	// Verify file sink recorded both intent and outcome for PutObject.
	rawFile, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	var sawIntent, sawOutcome bool
	for _, ev := range parseAuditLines(t, string(rawFile)) {
		if ev.Action == "PutObject" && ev.Key == "quorum.txt" {
			sawIntent = sawIntent || ev.Stage == audit.StageIntent
			sawOutcome = sawOutcome || ev.Stage == audit.StageOutcome
		}
	}
	if !sawIntent || !sawOutcome {
		t.Fatalf("expected file sink intent+outcome for quorum.txt: intent=%v outcome=%v", sawIntent, sawOutcome)
	}

	// Verify status reports sinks=["file","webhook"], dropped_total=0, sink_errors_total>0.
	snap := env.srv.Audit.Status()
	if !slices.Equal(snap.Sinks, []string{audit.SinkNameFile, audit.SinkNameWebhook}) {
		t.Fatalf("sinks = %v, want [file webhook]", snap.Sinks)
	}
	if snap.DroppedTotal != 0 {
		t.Fatalf("dropped_total = %d, want 0 (file sink satisfied quorum)", snap.DroppedTotal)
	}
	if snap.SinkErrorsTotal == 0 {
		t.Fatalf("expected sink_errors_total > 0 for failing webhook sink")
	}
}
