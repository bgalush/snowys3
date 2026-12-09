package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/bgalush/snowys3/internal/webhook"
)

const (
	// DefaultWebhookQueueSize is the default bounded in-memory buffer capacity for async audit webhook delivery.
	DefaultWebhookQueueSize = 4096
	// DefaultWebhookBatchSize is the default maximum number of NDJSON lines per async audit webhook POST.
	DefaultWebhookBatchSize = 100
	// DefaultWebhookFlushInterval is the default maximum delay before flushing a partial async audit batch.
	DefaultWebhookFlushInterval = 2 * time.Second
	// DefaultWebhookShutdownTimeout bounds graceful drain of buffered audit events on Close().
	DefaultWebhookShutdownTimeout = 5 * time.Second

	ndjsonContentType = "application/x-ndjson"
)

var (
	// ErrWebhookQueueFull indicates an async best-effort audit event could not be buffered because the queue is full.
	ErrWebhookQueueFull = errors.New("audit: webhook queue is full")
	// ErrInvalidWebhookConfig indicates invalid WebhookSinkOptions configuration.
	ErrInvalidWebhookConfig = errors.New("audit: invalid webhook sink configuration")
)

// WebhookSinkOptions configures an HTTP WebhookSink delivering canonical schema_version: 1 NDJSON records.
type WebhookSinkOptions struct {
	// URL is the target HTTP(S) webhook endpoint. Required and validated against Client's SSRF policy.
	URL string
	// Client is the hardened SSRF-safe outbound webhook HTTP client. Defaults to webhook.NewClient(webhook.ClientConfig{}).
	Client *webhook.Client
	// Secret is an optional Standard Webhooks HMAC-SHA256 signing secret (raw bytes or "whsec_<base64>").
	// Copied on construction and zeroed on Close().
	Secret []byte
	// AuthToken is an optional Bearer token sent in "Authorization: Bearer <token>".
	// Copied on construction and zeroed on Close().
	AuthToken []byte
	// QueueSize bounds the in-memory async buffer in best-effort mode (default 4096).
	QueueSize int
	// BatchSize is the maximum events per NDJSON batch in best-effort mode (default 100).
	BatchSize int
	// FlushInterval is the maximum wait before flushing a partial batch in best-effort mode (default 2s).
	FlushInterval time.Duration
	// ShutdownTimeout bounds graceful drain of queued events during Close() (default 5s).
	ShutdownTimeout time.Duration
	// Now overrides the clock for Standard Webhooks timestamps (defaults to time.Now).
	Now func() time.Time
	// OnError is optionally invoked when an async batch delivery fails.
	OnError func(err error, count int)
	// OnDrop is optionally invoked when events are dropped due to queue overflow or async delivery failure.
	OnDrop func(count int)
	// OnSuccess is optionally invoked when an async batch delivery succeeds.
	OnSuccess func(count int)
}

// WebhookSink implements audit.Sink ("webhook") delivering NDJSON audit payloads over the shared
// hardened outbound webhook engine.
//
// In best-effort mode (sync == false), Write enqueues lines non-blockingly into a bounded channel
// flushed in NDJSON batches by a background goroutine. In strict mode (sync == true), Write executes
// a synchronous 1-event NDJSON POST and returns any delivery error directly for multi-sink quorum.
type WebhookSink struct {
	mu              sync.RWMutex
	closed          bool
	url             string
	client          *webhook.Client
	secret          []byte
	authToken       []byte
	batchSize       int
	flushInterval   time.Duration
	shutdownTimeout time.Duration
	now             func() time.Time

	onError   func(err error, count int)
	onDrop    func(count int)
	onSuccess func(count int)

	obsMu      sync.RWMutex
	obsFailure func(droppedEvents int, err error)
	obsSuccess func()

	ch     chan []byte
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewWebhookSink validates opts and starts the background NDJSON batch flusher.
func NewWebhookSink(opts WebhookSinkOptions) (*WebhookSink, error) {
	rawURL := strings.TrimSpace(opts.URL)
	if rawURL == "" {
		return nil, fmt.Errorf("%w: URL must not be empty", ErrInvalidWebhookConfig)
	}

	client := opts.Client
	if client == nil {
		client = webhook.NewClient(webhook.ClientConfig{})
	}
	parsedURL, err := client.ValidateURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidWebhookConfig, err)
	}

	var secretCopy []byte
	if len(opts.Secret) > 0 {
		decoded, decErr := webhook.DecodeSecret(opts.Secret)
		clear(decoded)
		if decErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidWebhookConfig, decErr)
		}
		secretCopy = make([]byte, len(opts.Secret))
		copy(secretCopy, opts.Secret)
	}

	var tokenCopy []byte
	if trimmedToken := bytes.TrimSpace(opts.AuthToken); len(trimmedToken) > 0 {
		tokenCopy = make([]byte, len(trimmedToken))
		copy(tokenCopy, trimmedToken)
	}

	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = DefaultWebhookQueueSize
	}
	batchSize := opts.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultWebhookBatchSize
	}
	flushInterval := opts.FlushInterval
	if flushInterval <= 0 {
		flushInterval = DefaultWebhookFlushInterval
	}
	shutdownTimeout := opts.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = DefaultWebhookShutdownTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	s := &WebhookSink{
		url:             parsedURL.String(),
		client:          client,
		secret:          secretCopy,
		authToken:       tokenCopy,
		batchSize:       batchSize,
		flushInterval:   flushInterval,
		shutdownTimeout: shutdownTimeout,
		now:             nowFn,
		onError:         opts.OnError,
		onDrop:          opts.OnDrop,
		onSuccess:       opts.OnSuccess,
		ch:              make(chan []byte, queueSize),
		stopCh:          make(chan struct{}),
	}

	s.wg.Go(s.run)
	return s, nil
}

// Name returns the safe, bounded sink identifier "webhook" (never the raw destination URL).
func (s *WebhookSink) Name() string {
	return SinkNameWebhook
}

// SetAsyncObserver wires Dispatcher health, counter, and diagnostic logging callbacks for async failures.
func (s *WebhookSink) SetAsyncObserver(onFailure func(droppedEvents int, err error), onSuccess func()) {
	s.obsMu.Lock()
	s.obsFailure = onFailure
	s.obsSuccess = onSuccess
	s.obsMu.Unlock()
}

// Write delivers a single JSONL audit record.
// When sync is true (strict mode), Write performs a synchronous immediate 1-event NDJSON POST and
// returns any error directly. When sync is false (best-effort mode), Write enqueues the record
// non-blockingly for batched delivery without blocking the caller.
func (s *WebhookSink) Write(line []byte, syncWrite bool) error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrSinkClosed
	}

	trimmed := bytes.TrimRight(line, "\r\n")
	cp := make([]byte, len(trimmed))
	copy(cp, trimmed)

	if syncWrite {
		return s.postBatch(context.Background(), [][]byte{cp})
	}

	select {
	case s.ch <- cp:
		return nil
	default:
		if s.onDrop != nil {
			s.onDrop(1)
		}
		if s.onError != nil {
			s.onError(ErrWebhookQueueFull, 1)
		}
		return ErrWebhookQueueFull
	}
}

// Reopen is a no-op for WebhookSink (returns ErrSinkClosed once closed).
func (s *WebhookSink) Reopen() error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrSinkClosed
	}
	return nil
}

// Close stops accepting new events, drains buffered async events within ShutdownTimeout,
// and zeroes secret and auth token byte slices in memory. Close acquires the write lock
// before starting the ShutdownTimeout drain window, so any in-flight synchronous strict-mode
// POST (bounded by the webhook client timeout, default 10s) completes before draining begins.
// Close is idempotent.
func (s *WebhookSink) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.ch)
	close(s.stopCh)
	s.mu.Unlock()

	s.wg.Wait()

	clear(s.secret)
	s.secret = nil
	clear(s.authToken)
	s.authToken = nil
	return nil
}

func (s *WebhookSink) run() {
	batch := make([][]byte, 0, s.batchSize)
	var (
		timer   *time.Timer
		timerCh <-chan time.Time
	)

	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timerCh = nil
		}
	}

	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		n := len(batch)
		err := s.postBatch(ctx, batch)
		batch = batch[:0]
		if err != nil {
			s.reportAsyncFailure(n, err)
			return
		}
		s.reportAsyncSuccess(n)
	}

	for {
		select {
		case <-s.stopCh:
			stopTimer()
			s.drainOnShutdown(batch)
			return
		case line, ok := <-s.ch:
			if !ok {
				stopTimer()
				s.drainOnShutdown(batch)
				return
			}
			batch = append(batch, line)
			if len(batch) >= s.batchSize {
				stopTimer()
				flush(context.Background())
			} else if len(batch) == 1 {
				if timer == nil {
					timer = time.NewTimer(s.flushInterval)
				} else {
					timer.Reset(s.flushInterval)
				}
				timerCh = timer.C
			}
		case <-timerCh:
			timerCh = nil
			flush(context.Background())
		}
	}
}

func (s *WebhookSink) drainOnShutdown(pending [][]byte) {
	ctx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
	defer cancel()

	batch := pending
	flushChunk := func() bool {
		if len(batch) == 0 {
			return true
		}
		n := len(batch)
		if ctx.Err() != nil {
			s.reportAsyncFailure(n, ctx.Err())
			batch = batch[:0]
			return false
		}
		err := s.postBatch(ctx, batch)
		batch = batch[:0]
		if err != nil {
			s.reportAsyncFailure(n, err)
			return ctx.Err() == nil
		}
		s.reportAsyncSuccess(n)
		return true
	}

	for line := range s.ch {
		batch = append(batch, line)
		if len(batch) >= s.batchSize {
			if !flushChunk() {
				// Count any remaining buffered lines as dropped on shutdown deadline.
				remaining := 0
				for range s.ch {
					remaining++
				}
				if remaining > 0 {
					s.reportAsyncFailure(remaining, ctx.Err())
				}
				return
			}
		}
	}
	flushChunk()
}

func (s *WebhookSink) postBatch(ctx context.Context, lines [][]byte) error {
	payload := bytes.Join(lines, []byte("\n"))
	_, err := s.client.Post(ctx, webhook.Request{
		URL:         s.url,
		ContentType: ndjsonContentType,
		Body:        payload,
		Secret:      s.secret,
		AuthToken:   string(s.authToken),
		DeliveryID:  webhook.GenerateDeliveryID(),
		Timestamp:   s.now().UTC(),
	})
	return err
}

func (s *WebhookSink) reportAsyncFailure(count int, err error) {
	s.obsMu.RLock()
	fn := s.obsFailure
	s.obsMu.RUnlock()
	if fn != nil {
		fn(count, err)
	}
	if s.onDrop != nil && count > 0 {
		s.onDrop(count)
	}
	if s.onError != nil {
		s.onError(err, count)
	}
}

func (s *WebhookSink) reportAsyncSuccess(count int) {
	s.obsMu.RLock()
	fn := s.obsSuccess
	s.obsMu.RUnlock()
	if fn != nil {
		fn()
	}
	if s.onSuccess != nil {
		s.onSuccess(count)
	}
}
