package notifications_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/webhook"
)

func newTestWebhookClient(timeout time.Duration) *webhook.Client {
	return webhook.NewClient(webhook.ClientConfig{
		AllowHTTP:    true,
		AllowedCIDRs: webhook.DevLoopbackCIDRs(),
		Timeout:      timeout,
	})
}

func newTestDispatcher(t *testing.T, handler http.HandlerFunc, opts ...func(*notifications.Config)) (*notifications.Dispatcher, *metrics.Registry) {
	t.Helper()
	var targetURL string
	if handler != nil {
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		targetURL = srv.URL
	}

	reg := metrics.NewRegistry()
	client := newTestWebhookClient(15 * time.Second)
	t.Cleanup(client.CloseIdleConnections)

	cfg := notifications.Config{
		Client: client,
		Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
			return notifications.ResolvedTarget{Name: name, URL: targetURL, Enabled: true}, true, nil
		}),
		Backoffs: []time.Duration{0, 5 * time.Millisecond, 5 * time.Millisecond},
		Metrics:  reg,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	return notifications.NewDispatcher(cfg), reg
}

func emitPut(t *testing.T, disp *notifications.Dispatcher, targetName, key string) {
	t.Helper()
	raw, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{{
			ID:         "rule-1",
			TargetName: targetName,
			Events:     []string{storage.EventObjectCreatedPut},
		}},
	})
	if err != nil {
		t.Fatalf("EncodeNotificationConfigJSON: %v", err)
	}
	disp.Emit(storage.Bucket{
		Name:               "b1",
		NotificationConfig: raw,
	}, notifications.Event{
		EventName: storage.EmittedObjectCreatedPut,
		Bucket:    "b1",
		ObjectKey: key,
	})
}

func mustDrainDispatcher(t *testing.T, disp *notifications.Dispatcher) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := disp.Close(ctx); err != nil {
		t.Fatalf("disp.Close: %v", err)
	}
}

func renderMetrics(t *testing.T, reg *metrics.Registry) string {
	t.Helper()
	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	return buf.String()
}

func TestDispatcherRetryPolicyAndSkippedTargets(t *testing.T) {
	t.Parallel()

	codec, err := webhook.NewEphemeralSecretCodec()
	if err != nil {
		t.Fatalf("NewEphemeralSecretCodec: %v", err)
	}

	type tcSpec struct {
		name           string
		handler        func(*atomic.Int32, chan struct{}) http.HandlerFunc
		opts           func() []func(*notifications.Config)
		wantStatus     notifications.DeliveryStatus
		wantAttempts   int
		wantHTTPStatus int
		wantHits       int32
		wantMetric     string
		wantMinElapsed time.Duration
	}

	cases := []tcSpec{
		{
			name: "408 retries then succeeds",
			handler: func(hits *atomic.Int32, _ chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					if hits.Add(1) == 1 {
						w.WriteHeader(http.StatusRequestTimeout)
						return
					}
					w.WriteHeader(http.StatusOK)
				}
			},
			wantStatus:     notifications.StatusSucceeded,
			wantAttempts:   2,
			wantHTTPStatus: http.StatusOK,
			wantHits:       2,
		},
		{
			name: "429 numeric Retry-After capped",
			handler: func(hits *atomic.Int32, _ chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					if hits.Add(1) == 1 {
						w.Header().Set("Retry-After", "600")
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					w.WriteHeader(http.StatusOK)
				}
			},
			opts: func() []func(*notifications.Config) {
				return []func(*notifications.Config){func(c *notifications.Config) { c.MaxRetryAfter = 25 * time.Millisecond }}
			},
			wantStatus:     notifications.StatusSucceeded,
			wantAttempts:   2,
			wantHTTPStatus: http.StatusOK,
			wantHits:       2,
			wantMinElapsed: 20 * time.Millisecond,
		},
		{
			name: "429 HTTP-date Retry-After capped",
			handler: func(hits *atomic.Int32, _ chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					if hits.Add(1) == 1 {
						w.Header().Set("Retry-After", time.Now().UTC().Add(10*time.Minute).Format(http.TimeFormat))
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					w.WriteHeader(http.StatusOK)
				}
			},
			opts: func() []func(*notifications.Config) {
				return []func(*notifications.Config){func(c *notifications.Config) { c.MaxRetryAfter = 25 * time.Millisecond }}
			},
			wantStatus:     notifications.StatusSucceeded,
			wantAttempts:   2,
			wantHTTPStatus: http.StatusOK,
			wantHits:       2,
			wantMinElapsed: 20 * time.Millisecond,
		},
		{
			name: "timeout exhausts 3 attempts",
			handler: func(hits *atomic.Int32, unblock chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					hits.Add(1)
					select {
					case <-unblock:
					case <-time.After(2 * time.Second):
					}
					w.WriteHeader(http.StatusOK)
				}
			},
			opts: func() []func(*notifications.Config) {
				return []func(*notifications.Config){func(c *notifications.Config) { c.Client = newTestWebhookClient(60 * time.Millisecond) }}
			},
			wantStatus:   notifications.StatusFailed,
			wantAttempts: 3,
			wantHits:     3,
		},
		{
			name: "SSRF blocked IP fast-fails in 1 attempt",
			handler: func(hits *atomic.Int32, _ chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					hits.Add(1)
					w.WriteHeader(http.StatusOK)
				}
			},
			opts: func() []func(*notifications.Config) {
				return []func(*notifications.Config){func(c *notifications.Config) {
					c.Client = webhook.NewClient(webhook.ClientConfig{AllowHTTP: true, Timeout: 2 * time.Second})
				}}
			},
			wantStatus:   notifications.StatusFailed,
			wantAttempts: 1,
			wantHits:     0,
		},
		{
			name: "secret decrypt error fast-fails in 1 attempt",
			handler: func(hits *atomic.Int32, _ chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					hits.Add(1)
					w.WriteHeader(http.StatusOK)
				}
			},
			opts: func() []func(*notifications.Config) {
				return []func(*notifications.Config){func(c *notifications.Config) {
					c.SecretCodec = codec
					c.Resolver = notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
						return notifications.ResolvedTarget{Name: name, URL: "http://127.0.0.1/hook", EncryptedSecret: "v1:not-valid-ciphertext", Enabled: true}, true, nil
					})
				}}
			},
			wantStatus:   notifications.StatusFailed,
			wantAttempts: 1,
			wantHits:     0,
		},
		{
			name: "disabled target skipped",
			opts: func() []func(*notifications.Config) {
				return []func(*notifications.Config){func(c *notifications.Config) {
					c.Resolver = notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
						return notifications.ResolvedTarget{Name: name, URL: "http://127.0.0.1/hook", Enabled: false}, true, nil
					})
				}}
			},
			wantMetric: `snowy_webhook_deliveries_total{status="skipped"} 1`,
		},
		{
			name: "missing target skipped",
			opts: func() []func(*notifications.Config) {
				return []func(*notifications.Config){func(c *notifications.Config) {
					c.Resolver = notifications.TargetResolverFunc(func(_ context.Context, _ string) (notifications.ResolvedTarget, bool, error) {
						return notifications.ResolvedTarget{}, false, nil
					})
				}}
			},
			wantMetric: `snowy_webhook_deliveries_total{status="skipped"} 1`,
		},
		{
			name: "nil client misconfigured fails",
			opts: func() []func(*notifications.Config) {
				return []func(*notifications.Config){func(c *notifications.Config) { c.Client = nil }}
			},
			wantStatus: notifications.StatusFailed,
			wantMetric: `snowy_webhook_deliveries_total{status="failed"} 1`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			unblock := make(chan struct{})
			t.Cleanup(func() { close(unblock) })

			var h http.HandlerFunc
			if tc.handler != nil {
				h = tc.handler(&hits, unblock)
			}
			var opts []func(*notifications.Config)
			if tc.opts != nil {
				opts = tc.opts()
			}
			disp, reg := newTestDispatcher(t, h, opts...)

			start := time.Now()
			emitPut(t, disp, "target-1", "k1")
			if depth := disp.QueueDepth(); depth < 0 {
				t.Fatalf("QueueDepth() = %d, want >= 0", depth)
			}
			mustDrainDispatcher(t, disp)
			elapsed := time.Since(start)

			assertRetryOutcome(t, disp, reg, hits.Load(), elapsed, tc.wantStatus, tc.wantAttempts, tc.wantHTTPStatus, tc.wantHits, tc.wantMetric, tc.wantMinElapsed)
		})
	}
}

func assertRetryOutcome(
	t *testing.T,
	disp *notifications.Dispatcher,
	reg *metrics.Registry,
	hits int32,
	elapsed time.Duration,
	wantStatus notifications.DeliveryStatus,
	wantAttempts, wantHTTPStatus int,
	wantHits int32,
	wantMetric string,
	wantMinElapsed time.Duration,
) {
	t.Helper()
	if hits != wantHits {
		t.Fatalf("HTTP hits = %d, want %d", hits, wantHits)
	}
	if elapsed < wantMinElapsed {
		t.Fatalf("elapsed = %s, want >= %s", elapsed, wantMinElapsed)
	}
	if wantStatus != "" {
		recs := disp.RecentDeliveries("target-1")
		if len(recs) != 1 || recs[0].Status != wantStatus {
			t.Fatalf("RecentDeliveries = %+v, want 1 record with status=%q", recs, wantStatus)
		}
		if wantAttempts > 0 && recs[0].Attempts != wantAttempts {
			t.Fatalf("Attempts = %d, want %d (rec=%+v)", recs[0].Attempts, wantAttempts, recs[0])
		}
		if wantHTTPStatus > 0 && recs[0].LastHTTPStatus != wantHTTPStatus {
			t.Fatalf("LastHTTPStatus = %d, want %d", recs[0].LastHTTPStatus, wantHTTPStatus)
		}
	}
	if wantMetric != "" {
		if prom := renderMetrics(t, reg); !strings.Contains(prom, wantMetric) {
			t.Fatalf("expected metric %q in:\n%s", wantMetric, prom)
		}
	}
}

func TestDispatcherRingBoundAndPruneTarget(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	disp, _ := newTestDispatcher(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}, func(c *notifications.Config) {
		c.QueueSize = 256
		c.Concurrency = 4
		c.RecentSize = 100
	})

	const total = 115
	for i := range total {
		emitPut(t, disp, "ring-t", fmt.Sprintf("item-%03d", i))
	}
	mustDrainDispatcher(t, disp)

	if got := hits.Load(); got != total {
		t.Fatalf("delivered %d/%d events", got, total)
	}
	if got := len(disp.RecentDeliveries("ring-t")); got != 100 {
		t.Fatalf("ring length = %d, want 100", got)
	}
	disp.PruneTarget("ring-t")
	if got := len(disp.RecentDeliveries("ring-t")); got != 0 {
		t.Fatalf("ring length after PruneTarget = %d, want 0", got)
	}
}

func TestDispatcherQueueOverflowDropsWithoutBlocking(t *testing.T) {
	t.Parallel()
	started := make(chan struct{}, 1)
	block := make(chan struct{})
	disp, reg := newTestDispatcher(t, func(w http.ResponseWriter, _ *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-block
		w.WriteHeader(http.StatusOK)
	}, func(c *notifications.Config) {
		c.QueueSize = 1
		c.Concurrency = 1
	})
	defer close(block)

	// Block the single worker deterministically before overflowing the 1-slot queue.
	emitPut(t, disp, "full-t", "k-blocker")
	<-started
	for i := range 20 {
		emitPut(t, disp, "full-t", fmt.Sprintf("k-%d", i))
	}

	if prom := renderMetrics(t, reg); strings.Contains(prom, "snowy_webhook_dropped_total 0\n") {
		t.Fatalf("expected snowy_webhook_dropped_total > 0, got:\n%s", prom)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_ = disp.Close(ctx)
}

func TestDispatcherPropagatesRequestIDAndLogsTargetExhaustion(t *testing.T) {
	t.Parallel()
	var logBuf testutil.SyncBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	disp, _ := newTestDispatcher(t, nil, func(c *notifications.Config) {
		c.Logger = logger
		c.Backoffs = []time.Duration{time.Millisecond, time.Millisecond}
		c.Resolver = notifications.TargetResolverFunc(func(_ context.Context, _ string) (notifications.ResolvedTarget, bool, error) {
			return notifications.ResolvedTarget{}, false, errors.New("simulated sqlite busy")
		})
	})

	raw, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{{
			ID:         "rule-1",
			TargetName: "hook-target",
			Events:     []string{"s3:ObjectCreated:*"},
		}},
	})
	if err != nil {
		t.Fatalf("EncodeNotificationConfigJSON: %v", err)
	}

	disp.Emit(storage.Bucket{
		Name:               "notif-bkt",
		NotificationConfig: raw,
	}, notifications.Event{
		EventName: "s3:ObjectCreated:Put",
		Bucket:    "notif-bkt",
		ObjectKey: "doc.txt",
		RequestID: "s3-notif-req-77",
	})

	mustDrainDispatcher(t, disp)

	out := logBuf.String()
	if !strings.Contains(out, "bucket event notification target resolution exhausted") {
		t.Fatalf("expected target exhaustion warning log, got:\n%s", out)
	}
	if !strings.Contains(out, `"request_id":"s3-notif-req-77"`) {
		t.Fatalf("expected request_id propagated to notification logs, got:\n%s", out)
	}
}
