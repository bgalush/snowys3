package vectors

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const cleanupDropLogInterval = 5 * time.Second

// CleanerConfig configures the bounded asynchronous object-deletion vector cleaner.
type CleanerConfig struct {
	Manager   *Manager
	QueueSize int // defaults to DefaultCleanupQueueSize (4096)
	Metrics   MetricsObserver
	Logger    *slog.Logger
}

type cleanupEvent struct {
	bucket    BucketRef
	objectKey string
	versionID string
}

// Cleaner asynchronously deletes vectors linked to permanently removed S3
// objects/versions without blocking S3 hot paths. Unindexed buckets are skipped
// in O(1) via Manager.HasIndexedBucket.
type Cleaner struct {
	manager *Manager
	metrics MetricsObserver
	logger  *slog.Logger

	enqMu  sync.RWMutex
	closed bool
	queue  chan cleanupEvent

	workCtx    context.Context
	workCancel context.CancelFunc
	wg         sync.WaitGroup
	closeOnce  sync.Once

	lastDropLog atomic.Int64
}

// NewCleaner constructs and starts a single-worker asynchronous vector cleanup queue.
func NewCleaner(cfg CleanerConfig) *Cleaner {
	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = DefaultCleanupQueueSize
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	workCtx, workCancel := context.WithCancel(context.Background())
	c := &Cleaner{
		manager:    cfg.Manager,
		metrics:    cfg.Metrics,
		logger:     logger,
		queue:      make(chan cleanupEvent, queueSize),
		workCtx:    workCtx,
		workCancel: workCancel,
	}
	c.wg.Go(c.worker)
	return c
}

// EnqueueObjectDeleted non-blockingly schedules cleanup for vectors linked to
// a permanently removed object/version. Buckets without vector indexes return
// immediately in O(1) without allocating or touching the channel.
func (c *Cleaner) EnqueueObjectDeleted(bucketRef BucketRef, objectKey, versionID string) {
	if c == nil || c.manager == nil || objectKey == "" {
		return
	}
	if !c.manager.HasIndexedBucket(bucketRef) {
		return
	}

	ev := cleanupEvent{
		bucket:    bucketRef,
		objectKey: objectKey,
		versionID: versionID,
	}

	c.enqMu.RLock()
	if c.closed {
		c.enqMu.RUnlock()
		c.recordDrop(bucketRef, "cleaner_closed")
		return
	}
	select {
	case c.queue <- ev:
		c.enqMu.RUnlock()
	default:
		c.enqMu.RUnlock()
		c.recordDrop(bucketRef, "queue_full")
	}
}

// Close stops accepting new cleanup events and drains queued items until empty
// or ctx expires, ensuring the background worker exits cleanly.
func (c *Cleaner) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	ctx = normalizeCtx(ctx)

	var closeErr error
	c.closeOnce.Do(func() {
		c.enqMu.Lock()
		c.closed = true
		close(c.queue)
		c.enqMu.Unlock()

		done := make(chan struct{})
		go func() {
			c.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-ctx.Done():
			closeErr = ctx.Err()
			c.logger.WarnContext(ctx, "async vector cleanup drain timed out; cancelling remaining work",
				"error", closeErr,
			)
			c.workCancel()
		}

		c.workCancel()
	})
	return closeErr
}

func (c *Cleaner) worker() {
	for ev := range c.queue {
		if c.workCtx.Err() != nil {
			c.recordDrop(ev.bucket, "shutdown_timeout")
			continue
		}
		if _, err := c.manager.DeleteByObject(c.workCtx, ev.bucket, ev.objectKey, ev.versionID); err != nil {
			if errors.Is(err, context.Canceled) || c.workCtx.Err() != nil {
				c.recordDrop(ev.bucket, "shutdown_timeout")
				continue
			}
			c.logger.Warn("async vector object cleanup failed",
				"bucket_id", ev.bucket.ID,
				"storage_type", string(ev.bucket.StorageType),
				"error", err,
			)
		}
	}
}

func (c *Cleaner) recordDrop(bucketRef BucketRef, reason string) {
	if c.metrics != nil {
		c.metrics.IncVectorCleanupDropped()
	}
	nowNs := time.Now().UnixNano()
	lastNs := c.lastDropLog.Load()
	if (lastNs == 0 || nowNs-lastNs >= int64(cleanupDropLogInterval)) && c.lastDropLog.CompareAndSwap(lastNs, nowNs) {
		c.logger.Warn("dropped async vector object cleanup event",
			"bucket_id", bucketRef.ID,
			"storage_type", string(bucketRef.StorageType),
			"reason", reason,
		)
	}
}
