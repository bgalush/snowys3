package audit_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/webhook"
)

func newTestWebhookClient(t *testing.T) *webhook.Client {
	t.Helper()
	c := webhook.NewClient(webhook.ClientConfig{
		AllowHTTP:    true,
		AllowedCIDRs: webhook.DevLoopbackCIDRs(),
		Timeout:      3 * time.Second,
	})
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestWebhookSinkFlushIntervalTriggerAndCloseIdempotency(t *testing.T) {
	t.Parallel()

	receivedCh := make(chan []byte, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedCh <- body
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:           ts.URL,
		Client:        newTestWebhookClient(t),
		BatchSize:     100,
		FlushInterval: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}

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

	// Close is idempotent; Write and Reopen after Close return ErrSinkClosed.
	if err := sink.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("second Close(): %v", err)
	}
	if err := sink.Write([]byte(`{}`), false); !errors.Is(err, audit.ErrSinkClosed) {
		t.Fatalf("Write after Close = %v, want ErrSinkClosed", err)
	}
	if err := sink.Reopen(); !errors.Is(err, audit.ErrSinkClosed) {
		t.Fatalf("Reopen after Close = %v, want ErrSinkClosed", err)
	}
}

func TestWebhookSinkAsyncFailureRecovery(t *testing.T) {
	t.Parallel()

	var failMode atomic.Bool
	failMode.Store(true)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if failMode.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	var logBuf testutil.SyncBuffer
	errDone := make(chan struct{}, 8)
	okDone := make(chan struct{}, 8)

	sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:           ts.URL,
		Client:        newTestWebhookClient(t),
		BatchSize:     2,
		FlushInterval: 5 * time.Second,
		OnError:       func(error, int) { errDone <- struct{}{} },
		OnSuccess:     func(int) { okDone <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}
	disp, err := audit.NewDispatcher(audit.Config{
		Level:            audit.LevelMutations,
		Mode:             audit.ModeBestEffort,
		Sinks:            []audit.Sink{sink},
		Logger:           slog.New(slog.NewJSONHandler(&logBuf, nil)),
		ErrorLogInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	defer func() { _ = disp.Close() }()

	emit := func() {
		if err := disp.EmitOutcome(context.Background(), audit.Event{Category: audit.CategoryDataMutation, Action: "PutObject"}); err != nil {
			t.Fatalf("EmitOutcome: %v", err)
		}
	}

	// Emit 2 events -> batch POST fails 500 -> Healthy=false & slog mentions sink=webhook.
	emit()
	emit()
	select {
	case <-errDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async failure callback")
	}
	emit() // Enqueue during outage must keep Healthy=false.
	if disp.Status().Healthy {
		t.Fatal("expected Healthy=false after 500 failure")
	}
	if !strings.Contains(logBuf.String(), `"sink":"webhook"`) {
		t.Fatalf("expected slog.Error mentioning sink=webhook, got: %s", logBuf.String())
	}

	// Recover receiver and complete batch of 2 -> Healthy flips back to true.
	failMode.Store(false)
	emit()
	select {
	case <-okDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async recovery")
	}
	if err := disp.Close(); err != nil {
		t.Fatalf("disp.Close(): %v", err)
	}
	if !disp.Status().Healthy {
		t.Fatal("expected Healthy=true after recovery delivery")
	}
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
	var gateClosed atomic.Bool
	closeGate := func() {
		if gateClosed.CompareAndSwap(false, true) {
			close(gate)
		}
	}
	defer func() {
		closeGate()
		ts.Close()
	}()

	var dropped atomic.Int64
	sink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:             ts.URL,
		Client:          newTestWebhookClient(t),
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

	if err := sink.Write([]byte(`{"seq":1}`), false); err != nil {
		t.Fatalf("Write 1: %v", err)
	}
	<-inFlight
	for _, seq := range []string{"2", "3"} {
		if err := sink.Write([]byte(`{"seq":`+seq+`}`), false); err != nil {
			t.Fatalf("Write %s: %v", seq, err)
		}
	}
	if err := sink.Write([]byte(`{"seq":4}`), false); !errors.Is(err, audit.ErrWebhookQueueFull) {
		t.Fatalf("Write 4 err = %v, want ErrWebhookQueueFull", err)
	}
	if dropped.Load() < 1 {
		t.Fatalf("expected OnDrop >= 1, got %d", dropped.Load())
	}

	closeGate()
	if err := sink.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
}

func TestWebhookSinkValidationRejectsMalformedSecret(t *testing.T) {
	t.Parallel()
	prodClient := webhook.NewClient(webhook.ClientConfig{})
	defer prodClient.CloseIdleConnections()

	if _, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
		URL:    "https://hooks.example.com/audit",
		Client: prodClient,
		Secret: []byte("whsec_!!!bad!!!"),
	}); !errors.Is(err, audit.ErrInvalidWebhookConfig) {
		t.Fatalf("bad whsec_ secret err = %v, want ErrInvalidWebhookConfig", err)
	}
}
