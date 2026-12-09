package audit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/webhook"
)

type receivedBatch struct {
	ContentType string
	Headers     http.Header
	Body        []byte
}

func newTestWebhookClient() *webhook.Client {
	return webhook.NewClient(webhook.ClientConfig{
		AllowHTTP:    true,
		AllowedCIDRs: webhook.DevLoopbackCIDRs(),
		Timeout:      3 * time.Second,
	})
}

func TestWebhookSinkBatchDeliveryHMACBearerAndShutdownFlush(t *testing.T) {
	t.Parallel()

	secret := []byte("whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))
	token := []byte("audit-bearer-tok-99")
	receivedCh := make(chan receivedBatch, 16)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedCh <- receivedBatch{
			ContentType: r.Header.Get("Content-Type"),
			Headers:     r.Header.Clone(),
			Body:        body,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	client := newTestWebhookClient()
	defer client.CloseIdleConnections()

	sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:           ts.URL + "/ingest",
		Client:        client,
		Secret:        secret,
		AuthToken:     token,
		QueueSize:     64,
		BatchSize:     3,
		FlushInterval: 10 * time.Second, // long interval to prove batch-size & Close() triggers!
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}
	if sink.Name() != audit.SinkNameWebhook {
		t.Fatalf("Name() = %q, want %q", sink.Name(), audit.SinkNameWebhook)
	}
	if err := sink.Reopen(); err != nil {
		t.Fatalf("Reopen(): %v", err)
	}

	// Write 5 events: first 3 trigger immediate batch flush; remaining 2 flush on Close().
	for i := range 5 {
		line := []byte(`{"schema_version":1,"seq":` + string(rune('1'+i)) + "}\n")
		if err := sink.Write(line, false); err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
	}

	// Wait for batch 1 (3 lines).
	select {
	case b := <-receivedCh:
		if b.ContentType != "application/x-ndjson" {
			t.Fatalf("Content-Type = %q, want application/x-ndjson", b.ContentType)
		}
		if gotAuth := b.Headers.Get("Authorization"); gotAuth != "Bearer audit-bearer-tok-99" {
			t.Fatalf("Authorization = %q", gotAuth)
		}
		if err := webhook.VerifySignature(b.Headers, secret, b.Body, time.Now(), 5*time.Minute); err != nil {
			t.Fatalf("VerifySignature batch 1: %v", err)
		}
		lines := strings.Split(string(b.Body), "\n")
		if len(lines) != 3 {
			t.Fatalf("batch 1 line count = %d, want 3; body=%q", len(lines), string(b.Body))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for batch 1")
	}

	// Close must flush remaining 2 events synchronously before returning.
	if err := sink.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	// Close is idempotent; Write/Reopen after Close return ErrSinkClosed.
	if err := sink.Close(); err != nil {
		t.Fatalf("second Close(): %v", err)
	}
	if err := sink.Write([]byte(`{}`), false); !errors.Is(err, audit.ErrSinkClosed) {
		t.Fatalf("Write after Close = %v, want ErrSinkClosed", err)
	}
	if err := sink.Reopen(); !errors.Is(err, audit.ErrSinkClosed) {
		t.Fatalf("Reopen after Close = %v, want ErrSinkClosed", err)
	}

	select {
	case b := <-receivedCh:
		if err := webhook.VerifySignature(b.Headers, secret, b.Body, time.Now(), 5*time.Minute); err != nil {
			t.Fatalf("VerifySignature shutdown batch: %v", err)
		}
		lines := strings.Split(string(b.Body), "\n")
		if len(lines) != 2 {
			t.Fatalf("shutdown batch line count = %d, want 2; body=%q", len(lines), string(b.Body))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for shutdown flush batch")
	}
}

func TestWebhookSinkFlushIntervalTrigger(t *testing.T) {
	t.Parallel()

	receivedCh := make(chan []byte, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedCh <- body
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	client := newTestWebhookClient()
	defer client.CloseIdleConnections()

	sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:           ts.URL,
		Client:        client,
		BatchSize:     100,
		FlushInterval: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	if err := sink.Write([]byte(`{"event":"timer-flush"}`+"\n"), false); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case body := <-receivedCh:
		if string(body) != `{"event":"timer-flush"}` {
			t.Fatalf("body = %q", string(body))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for FlushInterval batch")
	}
}

func TestWebhookSinkDispatcherAsyncFailureRecoveryAndOverflow(t *testing.T) {
	t.Parallel()

	var failMode atomic.Bool
	failMode.Store(true)
	reqDone := make(chan struct{}, 16)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if failMode.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		reqDone <- struct{}{}
	}))
	defer ts.Close()

	client := newTestWebhookClient()
	defer client.CloseIdleConnections()

	var (
		mu             sync.Mutex
		logBuf         bytes.Buffer
		droppedMetric  atomic.Int64
		sinkErrMetric  atomic.Int64
		lastFailedSink atomic.Value
	)
	errDone := make(chan struct{}, 16)
	okDone := make(chan struct{}, 16)

	sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:           ts.URL,
		Client:        client,
		BatchSize:     2,
		FlushInterval: 5 * time.Second,
		OnError: func(_ error, _ int) {
			errDone <- struct{}{}
		},
		OnSuccess: func(_ int) {
			okDone <- struct{}{}
		},
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}

	logger := slog.New(slog.NewJSONHandler(&syncLogWriter{mu: &mu, buf: &logBuf}, nil))
	disp, err := audit.NewDispatcher(audit.Config{
		Level:  audit.LevelMutations,
		Mode:   audit.ModeBestEffort,
		Sinks:  []audit.Sink{sink},
		Logger: logger,
		Metrics: audit.MetricsHook{
			OnDropped: func() { droppedMetric.Add(1) },
			OnSinkError: func(name string) {
				sinkErrMetric.Add(1)
				lastFailedSink.Store(name)
			},
		},
		ErrorLogInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	defer func() { _ = disp.Close() }()

	// Emit 2 events -> triggers batch POST -> receiver returns 500.
	for range 2 {
		if err := disp.EmitOutcome(context.Background(), audit.Event{
			Category: audit.CategoryDataMutation,
			Action:   "PutObject",
		}); err != nil {
			t.Fatalf("best-effort EmitOutcome must not fail: %v", err)
		}
	}

	select {
	case <-errDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async failure callback")
	}

	// Wait briefly for observer invocation after OnError (both run synchronously in reportAsyncFailure).
	// Send one more event while still unhealthy and verify healthy stays false on enqueue!
	if err := disp.EmitOutcome(context.Background(), audit.Event{
		Category: audit.CategoryDataMutation,
		Action:   "PutObject",
	}); err != nil {
		t.Fatalf("EmitOutcome during outage: %v", err)
	}

	snap := disp.Status()
	if snap.Healthy {
		t.Fatalf("expected audit.Healthy == false after 500 failure, got true")
	}
	if snap.DroppedTotal != 2 || droppedMetric.Load() != 2 {
		t.Fatalf("dropped = %d (metric %d), want 2", snap.DroppedTotal, droppedMetric.Load())
	}
	if snap.SinkErrorsTotal < 1 || sinkErrMetric.Load() < 1 {
		t.Fatalf("sink errors = %d (metric %d), want >=1", snap.SinkErrorsTotal, sinkErrMetric.Load())
	}
	if got, _ := lastFailedSink.Load().(string); got != audit.SinkNameWebhook {
		t.Fatalf("lastFailedSink = %q, want %q", got, audit.SinkNameWebhook)
	}

	mu.Lock()
	logged := logBuf.String()
	mu.Unlock()
	if !strings.Contains(logged, `"sink":"webhook"`) {
		t.Fatalf("expected slog.Error mentioning sink=webhook, got: %s", logged)
	}

	// Now recover receiver and emit 1 more event (completes batch of 2) -> healthy flips back to true!
	failMode.Store(false)
	if err := disp.EmitOutcome(context.Background(), audit.Event{
		Category: audit.CategoryDataMutation,
		Action:   "PutObject",
	}); err != nil {
		t.Fatalf("EmitOutcome recovery: %v", err)
	}

	select {
	case <-okDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async recovery")
	}

	// Close drains cleanly and ensures observer callback has completed.
	if err := disp.Close(); err != nil {
		t.Fatalf("disp.Close(): %v", err)
	}
	if !disp.Status().Healthy {
		t.Fatalf("expected audit.Healthy == true after recovery delivery")
	}
}

func TestWebhookSinkStrictSynchronousAndMultiSinkQuorum(t *testing.T) {
	t.Parallel()

	var status atomic.Int32
	status.Store(http.StatusOK)
	var received [][]byte
	var mu sync.Mutex

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, body)
		mu.Unlock()
		w.WriteHeader(int(status.Load()))
	}))
	defer ts.Close()

	client := newTestWebhookClient()
	defer client.CloseIdleConnections()

	t.Run("strict single webhook sink succeeds on 200 and fails closed on 500", func(t *testing.T) {
		sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
			URL:    ts.URL,
			Client: client,
		})
		if err != nil {
			t.Fatalf("NewWebhookSink: %v", err)
		}
		disp, err := audit.NewDispatcher(audit.Config{
			Level: audit.LevelMutations,
			Mode:  audit.ModeStrict,
			Sinks: []audit.Sink{sink},
		})
		if err != nil {
			t.Fatalf("NewDispatcher: %v", err)
		}
		defer func() { _ = disp.Close() }()

		status.Store(http.StatusOK)
		if err := disp.EmitIntent(context.Background(), audit.Event{
			Category: audit.CategoryDataMutation,
			Action:   "PutObject",
		}); err != nil {
			t.Fatalf("strict EmitIntent on 200 failed: %v", err)
		}

		mu.Lock()
		if len(received) == 0 {
			mu.Unlock()
			t.Fatal("expected synchronous POST to complete before EmitIntent returned")
		}
		var ev audit.Event
		if err := json.Unmarshal(received[len(received)-1], &ev); err != nil {
			mu.Unlock()
			t.Fatalf("unmarshal sync event: %v", err)
		}
		mu.Unlock()
		if ev.Stage != audit.StageIntent {
			t.Fatalf("stage = %q, want intent", ev.Stage)
		}

		status.Store(http.StatusInternalServerError)
		err = disp.EmitIntent(context.Background(), audit.Event{
			Category: audit.CategoryDataMutation,
			Action:   "PutObject",
		})
		if !errors.Is(err, audit.ErrAllSinksFailed) {
			t.Fatalf("strict EmitIntent on 500 err = %v, want ErrAllSinksFailed", err)
		}
	})

	t.Run("strict multi-sink quorum succeeds when stdout succeeds and webhook fails", func(t *testing.T) {
		status.Store(http.StatusInternalServerError)
		sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
			URL:    ts.URL,
			Client: client,
		})
		if err != nil {
			t.Fatalf("NewWebhookSink: %v", err)
		}
		var outBuf bytes.Buffer
		disp, err := audit.NewDispatcher(audit.Config{
			Level: audit.LevelMutations,
			Mode:  audit.ModeStrict,
			Sinks: []audit.Sink{audit.NewStdoutSink(&outBuf), sink},
		})
		if err != nil {
			t.Fatalf("NewDispatcher: %v", err)
		}
		defer func() { _ = disp.Close() }()

		if err := disp.EmitIntent(context.Background(), audit.Event{
			Category: audit.CategoryDataMutation,
			Action:   "PutObject",
		}); err != nil {
			t.Fatalf("strict quorum with 1 healthy sink should succeed, got %v", err)
		}
		if strings.TrimSpace(outBuf.String()) == "" {
			t.Fatal("expected stdout sink to receive strict intent record")
		}
		snap := disp.Status()
		if snap.SinkErrorsTotal != 1 || snap.DroppedTotal != 0 || snap.Healthy {
			t.Fatalf("unexpected quorum status: %+v", snap)
		}
	})
}

func TestWebhookSinkQueueOverflowReturnsErrWithoutBlocking(t *testing.T) {
	t.Parallel()

	gate := make(chan struct{})
	inFlight := make(chan struct{}, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case inFlight <- struct{}{}:
		default:
		}
		select {
		case <-gate:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		select {
		case <-gate:
		default:
			close(gate)
		}
		ts.Close()
	}()

	client := newTestWebhookClient()
	defer client.CloseIdleConnections()

	var dropped atomic.Int64
	sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:             ts.URL,
		Client:          client,
		QueueSize:       2,
		BatchSize:       1,
		FlushInterval:   time.Second,
		ShutdownTimeout: 100 * time.Millisecond,
		OnDrop:          func(n int) { dropped.Add(int64(n)) },
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	// First event starts an HTTP request and blocks the flusher on gate.
	if err := sink.Write([]byte(`{"seq":1}`), false); err != nil {
		t.Fatalf("Write 1: %v", err)
	}
	<-inFlight

	// Fill the 2-slot channel buffer.
	if err := sink.Write([]byte(`{"seq":2}`), false); err != nil {
		t.Fatalf("Write 2: %v", err)
	}
	if err := sink.Write([]byte(`{"seq":3}`), false); err != nil {
		t.Fatalf("Write 3: %v", err)
	}

	// 4th write must return ErrWebhookQueueFull immediately without blocking.
	if err := sink.Write([]byte(`{"seq":4}`), false); !errors.Is(err, audit.ErrWebhookQueueFull) {
		t.Fatalf("Write 4 err = %v, want ErrWebhookQueueFull", err)
	}
	if dropped.Load() < 1 {
		t.Fatalf("expected OnDrop >= 1, got %d", dropped.Load())
	}

	// Release the in-flight HTTP request so Close() drains promptly.
	close(gate)
	if err := sink.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
}

func TestWebhookSinkValidationRejectsInvalidURLAndMalformedSecret(t *testing.T) {
	t.Parallel()

	prodClient := webhook.NewClient(webhook.ClientConfig{})
	defer prodClient.CloseIdleConnections()

	if _, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:    "http://hooks.example.com/audit",
		Client: prodClient,
	}); !errors.Is(err, audit.ErrInvalidWebhookConfig) {
		t.Fatalf("http URL in prod err = %v, want ErrInvalidWebhookConfig", err)
	}

	if _, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:    "https://hooks.example.com/audit",
		Client: prodClient,
		Secret: []byte("whsec_!!!bad!!!"),
	}); !errors.Is(err, audit.ErrInvalidWebhookConfig) {
		t.Fatalf("bad whsec_ secret err = %v, want ErrInvalidWebhookConfig", err)
	}
}

type syncLogWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
