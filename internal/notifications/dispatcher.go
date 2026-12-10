package notifications

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/webhook"
)

const (
	// DefaultQueueSize is the default bounded in-memory event queue capacity.
	DefaultQueueSize = 4096
	// DefaultConcurrency is the default number of concurrent delivery worker goroutines.
	DefaultConcurrency = 8
	// DefaultMaxRetryAfter caps honor of remote HTTP Retry-After headers.
	DefaultMaxRetryAfter = 2 * time.Minute

	dropLogInterval = 5 * time.Second
)

// DefaultBackoffs returns a fresh copy of the default 5-attempt exponential retry schedule.
func DefaultBackoffs() []time.Duration {
	return []time.Duration{
		0,
		2 * time.Second,
		10 * time.Second,
		30 * time.Second,
		2 * time.Minute,
	}
}

// ResolvedTarget holds read-only webhook target metadata loaded before outbound delivery.
type ResolvedTarget struct {
	Name               string
	URL                string
	EncryptedSecret    string
	EncryptedAuthToken string
	Enabled            bool
}

// TargetResolver resolves webhook target configuration read-only (zero SQLite writes).
type TargetResolver interface {
	ResolveTarget(ctx context.Context, name string) (ResolvedTarget, bool, error)
}

// TargetResolverFunc adapts a function to TargetResolver.
type TargetResolverFunc func(ctx context.Context, name string) (ResolvedTarget, bool, error)

func (f TargetResolverFunc) ResolveTarget(ctx context.Context, name string) (ResolvedTarget, bool, error) {
	return f(ctx, name)
}

// Config configures a pure in-memory bucket event notification Dispatcher.
type Config struct {
	Client        *webhook.Client
	SecretCodec   *webhook.SecretCodec
	Resolver      TargetResolver
	QueueSize     int
	Concurrency   int
	Backoffs      []time.Duration
	MaxRetryAfter time.Duration
	RecentSize    int
	Metrics       *metrics.Registry
	Logger        *slog.Logger
	Now           func() time.Time
}

type deliveryJob struct {
	deliveryID      string
	targetName      string
	configurationID string
	sequencer       string
	event           Event
	createdAt       time.Time
}

// Dispatcher delivers S3 bucket event notifications asynchronously using a bounded
// in-memory queue and worker pool with zero SQLite writes on hot-path dispatch.
type Dispatcher struct {
	client        *webhook.Client
	secretCodec   *webhook.SecretCodec
	resolver      TargetResolver
	backoffs      []time.Duration
	maxRetryAfter time.Duration
	metrics       *metrics.Registry
	logger        *slog.Logger
	nowFn         func() time.Time

	history *deliveryHistory

	enqMu      sync.RWMutex
	closed     bool
	queue      chan deliveryJob
	queueDepth atomic.Int64
	seq        atomic.Uint64

	workCtx    context.Context
	workCancel context.CancelFunc
	wg         sync.WaitGroup
	closeOnce  sync.Once

	lastDropLog atomic.Int64
}

// NewDispatcher constructs and starts a pure in-memory notification Dispatcher.
func NewDispatcher(cfg Config) *Dispatcher {
	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = DefaultQueueSize
	}
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	backoffs := cfg.Backoffs
	if len(backoffs) == 0 {
		backoffs = DefaultBackoffs()
	} else {
		backoffs = slices.Clone(backoffs)
	}
	maxRetryAfter := cfg.MaxRetryAfter
	if maxRetryAfter <= 0 {
		maxRetryAfter = DefaultMaxRetryAfter
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	workCtx, workCancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		client:        cfg.Client,
		secretCodec:   cfg.SecretCodec,
		resolver:      cfg.Resolver,
		backoffs:      backoffs,
		maxRetryAfter: maxRetryAfter,
		metrics:       cfg.Metrics,
		logger:        logger,
		nowFn:         nowFn,
		history:       newDeliveryHistory(cfg.RecentSize),
		queue:         make(chan deliveryJob, queueSize),
		workCtx:       workCtx,
		workCancel:    workCancel,
	}

	for range concurrency {
		d.wg.Go(d.worker)
	}
	return d
}

// Emit evaluates bkt.NotificationConfig against ev and enqueues matched deliveries
// into the bounded in-memory channel. When bkt.NotificationConfig is empty, Emit
// returns immediately with zero allocations and zero SQLite activity.
func (d *Dispatcher) Emit(bkt storage.Bucket, ev Event) {
	if d == nil || bkt.NotificationConfig == "" {
		return
	}

	cfg, err := storage.DecodeNotificationConfigJSON(bkt.NotificationConfig)
	if err != nil {
		d.logger.Warn("failed to decode bucket notification configuration",
			"bucket", bkt.Name,
			"error", err,
		)
		return
	}
	if len(cfg.Rules) == 0 {
		return
	}

	now := d.nowFn().UTC()
	if ev.EventTime.IsZero() {
		ev.EventTime = now
	} else {
		ev.EventTime = ev.EventTime.UTC()
	}
	ev.EventName = NormalizeEventName(ev.EventName)
	if ev.Bucket == "" {
		ev.Bucket = bkt.Name
	}
	if ev.BucketOwnerID == "" && bkt.OwnerID != nil {
		ev.BucketOwnerID = strconv.FormatInt(*bkt.OwnerID, 10)
	}

	for _, rule := range cfg.Rules {
		if !rule.Matches(ev.EventName, ev.ObjectKey) {
			continue
		}
		job := deliveryJob{
			deliveryID:      webhook.GenerateDeliveryID(),
			targetName:      rule.TargetName,
			configurationID: rule.ID,
			sequencer:       d.nextSequencer(ev.EventTime),
			event:           cloneEvent(ev),
			createdAt:       now,
		}
		d.enqueue(job)
	}
}

// RecentDeliveries returns the bounded in-memory recent delivery ring for webhookName
// ordered newest-first.
func (d *Dispatcher) RecentDeliveries(webhookName string) []DeliveryRecord {
	if d == nil {
		return []DeliveryRecord{}
	}
	return d.history.list(webhookName)
}

// PruneTarget removes the in-memory recent-deliveries ring for a deleted webhook target.
func (d *Dispatcher) PruneTarget(webhookName string) {
	if d == nil {
		return
	}
	d.history.prune(webhookName)
}

// QueueDepth returns the current number of events queued in RAM awaiting delivery.
func (d *Dispatcher) QueueDepth() int64 {
	if d == nil {
		return 0
	}
	if depth := d.queueDepth.Load(); depth > 0 {
		return depth
	}
	return 0
}

// Close stops accepting new events, drains queued deliveries up to ctx's deadline,
// and shuts down all worker goroutines cleanly.
func (d *Dispatcher) Close(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var closeErr error
	d.closeOnce.Do(func() {
		d.enqMu.Lock()
		d.closed = true
		close(d.queue)
		d.enqMu.Unlock()

		done := make(chan struct{})
		go func() {
			d.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-ctx.Done():
			closeErr = ctx.Err()
			d.workCancel()
			<-done
		}

		d.workCancel()
		d.queueDepth.Store(0)
		d.metrics.SetWebhookQueueDepth(0)
	})
	return closeErr
}

func (d *Dispatcher) enqueue(job deliveryJob) {
	d.enqMu.RLock()
	if d.closed {
		d.enqMu.RUnlock()
		d.recordDrop(job.targetName, job.event.Bucket, job.event.RequestID, "dispatcher_closed")
		return
	}
	select {
	case d.queue <- job:
		depth := d.queueDepth.Add(1)
		d.enqMu.RUnlock()
		d.metrics.SetWebhookQueueDepth(depth)
	default:
		d.enqMu.RUnlock()
		d.recordDrop(job.targetName, job.event.Bucket, job.event.RequestID, "queue_full")
	}
}

func (d *Dispatcher) recordDrop(targetName, bucket, requestID, reason string) {
	d.metrics.RecordWebhookDropped()
	nowNs := time.Now().UnixNano()
	lastNs := d.lastDropLog.Load()
	if nowNs-lastNs >= int64(dropLogInterval) && d.lastDropLog.CompareAndSwap(lastNs, nowNs) {
		d.logger.Warn("dropped bucket event notification",
			"webhook", targetName,
			"bucket", bucket,
			"request_id", requestID,
			"reason", reason,
		)
	}
}

func (d *Dispatcher) worker() {
	for job := range d.queue {
		depth := d.queueDepth.Add(-1)
		d.metrics.SetWebhookQueueDepth(depth)
		d.processJob(job)
	}
}

func (d *Dispatcher) processJob(job deliveryJob) {
	rec := DeliveryRecord{
		DeliveryID:  job.deliveryID,
		WebhookName: job.targetName,
		Bucket:      job.event.Bucket,
		EventName:   job.event.EventName,
		ObjectKey:   job.event.ObjectKey,
		CreatedAt:   job.createdAt,
	}

	if d.client == nil || d.resolver == nil {
		rec.Status = StatusFailed
		rec.LastError = "dispatcher misconfigured: missing webhook client or target resolver"
		rec.LastAttemptAt = d.nowFn().UTC()
		d.history.upsert(rec)
		d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryFailed)
		d.logger.Error("bucket event notification delivery failed: missing webhook client or target resolver",
			"delivery_id", job.deliveryID,
			"request_id", job.event.RequestID,
			"webhook", job.targetName,
			"bucket", job.event.Bucket,
		)
		return
	}

	body, err := EncodePayload(job.event, job.configurationID, job.sequencer)
	if err != nil {
		rec.Status = StatusFailed
		rec.LastError = fmt.Sprintf("marshal payload: %v", err)
		rec.LastAttemptAt = d.nowFn().UTC()
		d.history.upsert(rec)
		d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryFailed)
		d.logger.Error("failed to marshal S3 event notification payload",
			"delivery_id", job.deliveryID,
			"request_id", job.event.RequestID,
			"webhook", job.targetName,
			"bucket", job.event.Bucket,
			"error", err,
		)
		return
	}

	maxAttempts := len(d.backoffs)

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if d.workCtx.Err() != nil {
			rec.Status = StatusFailed
			rec.LastError = "dispatcher shutting down"
			rec.LastAttemptAt = d.nowFn().UTC()
			d.history.upsert(rec)
			d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryFailed)
			return
		}

		target, found, resolveErr := d.resolver.ResolveTarget(d.workCtx, job.targetName)
		if resolveErr != nil {
			rec.Attempts = attempt
			rec.LastAttemptAt = d.nowFn().UTC()
			rec.LastError = fmt.Sprintf("resolve target: %v", resolveErr)
			if attempt < maxAttempts {
				rec.Status = StatusRetrying
				d.history.upsert(rec)
				d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryRetrying)
				if !d.sleepRetry(d.backoffs[attempt]) {
					rec.Status = StatusFailed
					rec.LastError = "dispatcher shutting down"
					d.history.upsert(rec)
					d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryFailed)
					return
				}
				continue
			}
			rec.Status = StatusFailed
			d.history.upsert(rec)
			d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryFailed)
			d.logger.Warn("bucket event notification target resolution exhausted",
				"delivery_id", job.deliveryID,
				"request_id", job.event.RequestID,
				"webhook", job.targetName,
				"bucket", job.event.Bucket,
				"attempts", attempt,
				"error", resolveErr,
			)
			return
		}
		if !found || !target.Enabled {
			d.metrics.RecordWebhookDelivery(metrics.WebhookDeliverySkipped)
			d.logger.Debug("skipping bucket event notification for missing or disabled webhook target",
				"delivery_id", job.deliveryID,
				"request_id", job.event.RequestID,
				"webhook", job.targetName,
				"bucket", job.event.Bucket,
				"found", found,
			)
			return
		}

		statusCode, retryAfter, postErr := d.deliverOnce(target, job, body)
		rec.Attempts = attempt
		rec.LastHTTPStatus = statusCode
		rec.LastAttemptAt = d.nowFn().UTC()

		if postErr == nil {
			rec.Status = StatusSucceeded
			rec.LastError = ""
			d.history.upsert(rec)
			d.metrics.RecordWebhookDelivery(metrics.WebhookDeliverySucceeded)
			return
		}

		rec.LastError = postErr.Error()
		retryable := isRetryableDeliveryError(postErr)
		if !retryable || attempt >= maxAttempts {
			rec.Status = StatusFailed
			d.history.upsert(rec)
			d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryFailed)
			d.logger.Warn("bucket event notification delivery failed",
				"delivery_id", job.deliveryID,
				"request_id", job.event.RequestID,
				"webhook", job.targetName,
				"bucket", job.event.Bucket,
				"event", job.event.EventName,
				"attempts", attempt,
				"http_status", statusCode,
				"retryable", retryable,
				"error", postErr,
			)
			return
		}

		rec.Status = StatusRetrying
		d.history.upsert(rec)
		d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryRetrying)

		delay := d.computeRetryDelay(attempt, retryAfter)
		if !d.sleepRetry(delay) {
			rec.Status = StatusFailed
			rec.LastError = "dispatcher shutting down"
			rec.LastAttemptAt = d.nowFn().UTC()
			d.history.upsert(rec)
			d.metrics.RecordWebhookDelivery(metrics.WebhookDeliveryFailed)
			return
		}
	}
}

func (d *Dispatcher) deliverOnce(target ResolvedTarget, job deliveryJob, body []byte) (int, string, error) {
	var secretBytes []byte
	if target.EncryptedSecret != "" {
		if d.secretCodec == nil || !d.secretCodec.Enabled() {
			return 0, "", webhook.ErrMissingSecretKey
		}
		var err error
		secretBytes, err = d.secretCodec.DecodeSecret(target.Name, webhook.SecretFieldSigning, target.EncryptedSecret)
		if err != nil {
			return 0, "", err
		}
		defer clear(secretBytes)
	}

	var tokenBytes []byte
	if target.EncryptedAuthToken != "" {
		if d.secretCodec == nil || !d.secretCodec.Enabled() {
			return 0, "", webhook.ErrMissingSecretKey
		}
		var err error
		tokenBytes, err = d.secretCodec.DecodeSecret(target.Name, webhook.SecretFieldAuthToken, target.EncryptedAuthToken)
		if err != nil {
			return 0, "", err
		}
		defer clear(tokenBytes)
	}

	now := d.nowFn().UTC()
	resp, err := d.client.Post(d.workCtx, webhook.Request{
		URL:         target.URL,
		ContentType: "application/json",
		Body:        body,
		Secret:      secretBytes,
		AuthToken:   tokenBytes,
		DeliveryID:  job.deliveryID,
		Timestamp:   now,
		CloudEvents: &webhook.CloudEventsMeta{
			ID:      job.deliveryID,
			Source:  BucketARN(job.event.Bucket),
			Type:    "s3." + job.event.EventName,
			Time:    job.event.EventTime,
			Subject: job.event.ObjectKey,
		},
	})
	return resp.StatusCode, resp.RetryAfter, err
}

func (d *Dispatcher) computeRetryDelay(attemptIdx int, rawRetryAfter string) time.Duration {
	delay := time.Duration(0)
	if attemptIdx < len(d.backoffs) {
		delay = d.backoffs[attemptIdx]
	}
	if ra, ok := parseRetryAfter(rawRetryAfter, d.nowFn().UTC()); ok {
		if ra > d.maxRetryAfter {
			ra = d.maxRetryAfter
		}
		return ra
	}
	return delay
}

func (d *Dispatcher) sleepRetry(delay time.Duration) bool {
	if delay <= 0 {
		return d.workCtx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return d.workCtx.Err() == nil
	case <-d.workCtx.Done():
		return false
	}
}

func (d *Dispatcher) nextSequencer(ts time.Time) string {
	n := d.seq.Add(1)
	return fmt.Sprintf("%016X%08X", ts.UTC().UnixNano(), n&0xffffffff)
}

func isRetryableDeliveryError(err error) bool {
	if err == nil {
		return false
	}
	// SSRF/URL policy and secret decryption errors will not succeed on retry.
	if errors.Is(err, webhook.ErrBlockedIP) ||
		errors.Is(err, webhook.ErrInvalidURL) ||
		errors.Is(err, webhook.ErrHTTPNotAllowed) ||
		errors.Is(err, webhook.ErrMissingSecretKey) ||
		errors.Is(err, webhook.ErrInvalidSecretFormat) ||
		errors.Is(err, webhook.ErrSecretDecrypt) ||
		errors.Is(err, webhook.ErrInvalidSecret) {
		return false
	}

	var delErr *webhook.DeliveryError
	if errors.As(err, &delErr) && delErr != nil {
		code := delErr.StatusCode
		if code == http.StatusRequestTimeout || code == http.StatusTooManyRequests {
			return true
		}
		if code >= 500 && code <= 599 {
			return true
		}
		// 3xx (including blocked redirects) and non-retryable 4xx fast-fail immediately.
		return false
	}

	// Network errors, DNS errors, timeouts, connection resets are retryable.
	return true
}

func parseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs <= 0 {
			return 0, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		d := t.UTC().Sub(now.UTC())
		if d <= 0 {
			return 0, true
		}
		return d, true
	}
	return 0, false
}

func cloneEvent(ev Event) Event {
	if ev.ObjectSize != nil {
		sz := *ev.ObjectSize
		ev.ObjectSize = &sz
	}
	return ev
}
