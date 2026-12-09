package integration_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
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
	"github.com/aws/smithy-go"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/webhook"
)

type capturedWebhookBatch struct {
	ContentType string
	Headers     http.Header
	Body        []byte
}

func TestAuditWebhookBestEffortBatchHMACBearerAndShutdownFlush(t *testing.T) {
	t.Parallel()

	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("audit-webhook-integration-secret!"))
	token := "siem-bearer-token-42"
	batches := make(chan capturedWebhookBatch, 16)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		batches <- capturedWebhookBatch{
			ContentType: r.Header.Get("Content-Type"),
			Headers:     r.Header.Clone(),
			Body:        body,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	env := startTestServer(t,
		withAuditLevel("mutations"),
		withAuditMode("best-effort"),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withAuditWebhook(ts.URL+"/audit-ingest?api_key=never-leak-me", secret, token, 2, 10*time.Second),
	)

	// Verify GET /snowy/api/v1/status reports safe sink name "webhook" and never leaks URL/secret/token.
	statusReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, env.baseURL+"/snowy/api/v1/status", nil)
	if err != nil {
		t.Fatalf("new status request: %v", err)
	}
	statusReq.Header.Set("Authorization", "Bearer "+env.adminToken)
	statusResp, err := env.httpClient.Do(statusReq)
	if err != nil {
		t.Fatalf("GET /snowy/api/v1/status: %v", err)
	}
	statusBody, _ := io.ReadAll(statusResp.Body)
	_ = statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", statusResp.StatusCode, string(statusBody))
	}
	for _, forbidden := range []string{ts.URL, "audit-ingest", "never-leak-me", secret, token} {
		if strings.Contains(string(statusBody), forbidden) {
			t.Fatalf("status response leaked sensitive value %q: %s", forbidden, string(statusBody))
		}
	}
	var parsedStatus struct {
		Status string               `json:"status"`
		Audit  audit.StatusSnapshot `json:"audit"`
	}
	if err := json.Unmarshal(statusBody, &parsedStatus); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !slices.Equal(parsedStatus.Audit.Sinks, []string{audit.SinkNameWebhook}) {
		t.Fatalf("audit.sinks = %v, want [%q]", parsedStatus.Audit.Sinks, audit.SinkNameWebhook)
	}
	if !parsedStatus.Audit.Healthy {
		t.Fatalf("expected audit.healthy == true initially")
	}

	// Trigger S3 mutations: CreateBucket + PutObject + PutObject.
	client := env.s3Client(env.adminKey)
	if _, err := client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("wh-audit-bkt")}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := client.PutObject(t.Context(), &s3.PutObjectInput{
		Bucket: aws.String("wh-audit-bkt"),
		Key:    aws.String("one.txt"),
		Body:   strings.NewReader("hello"),
	}); err != nil {
		t.Fatalf("PutObject 1: %v", err)
	}
	if _, err := client.PutObject(t.Context(), &s3.PutObjectInput{
		Bucket: aws.String("wh-audit-bkt"),
		Key:    aws.String("two.txt"),
		Body:   strings.NewReader("world"),
	}); err != nil {
		t.Fatalf("PutObject 2: %v", err)
	}

	// Graceful shutdown must flush any remaining partial batch buffered in RAM.
	env.shutdown()

	// Collect all delivered batches and verify HMAC, Bearer auth, NDJSON schema, and actions.
	close(batches)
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

	failedDelivery := make(chan struct{}, 16)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusInternalServerError)
		select {
		case failedDelivery <- struct{}{}:
		default:
		}
	}))
	defer ts.Close()

	env := startTestServer(t,
		withAuditLevel("mutations"),
		withAuditMode("best-effort"),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withAuditWebhook(ts.URL+"/fail", "", "", 1, 5*time.Second),
	)

	client := env.s3Client(env.adminKey)
	if _, err := client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("wh-failopen")}); err != nil {
		t.Fatalf("CreateBucket should fail-open under best-effort, got: %v", err)
	}
	if _, err := client.PutObject(t.Context(), &s3.PutObjectInput{
		Bucket: aws.String("wh-failopen"),
		Key:    aws.String("ok.txt"),
		Body:   strings.NewReader("payload"),
	}); err != nil {
		t.Fatalf("PutObject should fail-open under best-effort, got: %v", err)
	}

	// Wait deterministically for the failing batch delivery to complete on the server side.
	for range 2 {
		select {
		case <-failedDelivery:
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for failing webhook POST")
		}
	}

	// Poll status until the client finishes processing the 500 response (typically <1ms).
	deadline := time.Now().Add(15 * time.Second)
	var statusSnap struct {
		Status string               `json:"status"`
		Audit  audit.StatusSnapshot `json:"audit"`
	}
	for {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, env.baseURL+"/snowy/api/v1/status", nil)
		req.Header.Set("Authorization", "Bearer "+env.adminToken)
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET status: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err := json.Unmarshal(body, &statusSnap); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		if !statusSnap.Audit.Healthy && statusSnap.Audit.DroppedTotal >= 2 && statusSnap.Audit.SinkErrorsTotal >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status did not reflect webhook failure in time: %+v", statusSnap)
		}
	}
	if statusSnap.Status != "degraded" {
		t.Fatalf("overall status = %q, want degraded", statusSnap.Status)
	}

	// Verify bounded Prometheus metrics report sink="webhook" and dropped_total.
	metricsReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, env.baseURL+"/snowy/metrics", nil)
	metricsReq.Header.Set("Authorization", "Bearer "+env.adminToken)
	metricsResp, err := env.httpClient.Do(metricsReq)
	if err != nil {
		t.Fatalf("GET metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(metricsResp.Body)
	_ = metricsResp.Body.Close()
	mText := string(metricsBody)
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

func TestAuditWebhookStrictFailClosedAndMultiSinkQuorum(t *testing.T) {
	t.Parallel()

	t.Run("strict webhook-only rejects PutObject with 503 before mutating when receiver fails", func(t *testing.T) {
		var returnCode atomic.Int32
		returnCode.Store(http.StatusOK)

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(int(returnCode.Load()))
		}))
		defer ts.Close()

		env := startTestServer(t,
			withAuditLevel("mutations"),
			withAuditMode("strict"),
			withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
			withAuditWebhook(ts.URL+"/strict", "", "", 10, 2*time.Second),
		)

		client := env.s3Client(env.adminKey)
		if _, err := client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("wh-strict-bkt")}); err != nil {
			t.Fatalf("CreateBucket while webhook healthy: %v", err)
		}

		// Flip webhook receiver to 500 -> PutObject MUST fail with 503 ServiceUnavailable before mutating!
		returnCode.Store(http.StatusInternalServerError)
		_, err := client.PutObject(t.Context(), &s3.PutObjectInput{
			Bucket: aws.String("wh-strict-bkt"),
			Key:    aws.String("blocked.txt"),
			Body:   strings.NewReader("must-not-exist"),
		})
		if err == nil {
			t.Fatal("expected PutObject to fail with 503 under strict mode when webhook returns 500")
		}
		var apiErr smithy.APIError
		if !errors.As(err, &apiErr) || apiErr.ErrorCode() != "ServiceUnavailable" {
			t.Fatalf("PutObject error = %v, want ServiceUnavailable", err)
		}

		// Verify object was NOT written to storage.
		_, headErr := client.HeadObject(t.Context(), &s3.HeadObjectInput{
			Bucket: aws.String("wh-strict-bkt"),
			Key:    aws.String("blocked.txt"),
		})
		if headErr == nil {
			t.Fatal("expected blocked.txt not to exist after strict intent failure")
		}
	})

	t.Run("strict multi-sink quorum (file + failing webhook) succeeds and records file intent+outcome", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer ts.Close()

		auditFile := filepath.Join(t.TempDir(), "audit.jsonl")
		env := startTestServer(t,
			withAuditLevel("mutations"),
			withAuditMode("strict"),
			withAuditLogPath(auditFile),
			withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
			withAuditWebhook(ts.URL+"/failing-quorum", "", "", 10, 2*time.Second),
		)

		client := env.s3Client(env.adminKey)
		if _, err := client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("wh-quorum-bkt")}); err != nil {
			t.Fatalf("CreateBucket under strict quorum failed: %v", err)
		}
		if _, err := client.PutObject(t.Context(), &s3.PutObjectInput{
			Bucket: aws.String("wh-quorum-bkt"),
			Key:    aws.String("quorum.txt"),
			Body:   strings.NewReader("persisted"),
		}); err != nil {
			t.Fatalf("PutObject under strict quorum failed: %v", err)
		}

		// Verify object exists in S3.
		got, err := client.GetObject(t.Context(), &s3.GetObjectInput{
			Bucket: aws.String("wh-quorum-bkt"),
			Key:    aws.String("quorum.txt"),
		})
		if err != nil {
			t.Fatalf("GetObject after strict quorum write: %v", err)
		}
		if data := readAllClose(t, got.Body); string(data) != "persisted" {
			t.Fatalf("object content = %q, want persisted", string(data))
		}

		// Verify file sink recorded both intent and outcome for PutObject.
		rawFile, err := os.ReadFile(auditFile)
		if err != nil {
			t.Fatalf("read audit file: %v", err)
		}
		var sawIntent, sawOutcome bool
		for _, ev := range parseAuditLines(t, string(rawFile)) {
			if ev.Action == "PutObject" && ev.Key == "quorum.txt" {
				if ev.Stage == audit.StageIntent {
					sawIntent = true
				}
				if ev.Stage == audit.StageOutcome {
					sawOutcome = true
				}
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
	})
}
