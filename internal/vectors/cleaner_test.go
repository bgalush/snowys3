package vectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
)

func cleanupDroppedCount(t *testing.T, reg *metrics.Registry) int64 {
	t.Helper()
	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	const prefix = "snowy_vector_cleanup_dropped_total "
	for line := range strings.SplitSeq(buf.String(), "\n") {
		if valStr, ok := strings.CutPrefix(line, prefix); ok {
			v, err := strconv.ParseInt(strings.TrimSpace(valStr), 10, 64)
			if err != nil {
				t.Fatalf("parse %q: %v", line, err)
			}
			return v
		}
	}
	t.Fatalf("missing snowy_vector_cleanup_dropped_total in:\n%s", buf.String())
	return 0
}

func newBlockedCleaner(t *testing.T, queueSize int, logger *slog.Logger) (*Cleaner, BucketRef, *metrics.Registry, func()) {
	t.Helper()
	m := newTestManager(t, Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "busy", StorageType: storage.StorageCAS}
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	releaseWrite, err := m.persistent.acquireWriteSem(ctx)
	if err != nil {
		t.Fatalf("acquireWriteSem: %v", err)
	}
	var once sync.Once
	release := func() { once.Do(releaseWrite) }
	t.Cleanup(release)

	reg := metrics.NewRegistry()
	c := NewCleaner(CleanerConfig{
		Manager:   m,
		QueueSize: queueSize,
		Metrics:   reg,
		Logger:    logger,
	})
	return c, bkt, reg, release
}

func TestCleanerO1UnindexedSkipAndEmptyKeyNoOp(t *testing.T) {
	t.Parallel()

	vectorsDir := filepath.Join(t.TempDir(), "vectors")
	m := newTestManager(t, Config{VectorsDBPath: filepath.Join(vectorsDir, "vectors.sqlite")})
	reg := metrics.NewRegistry()
	c := NewCleaner(CleanerConfig{Manager: m, Metrics: reg})

	// Unindexed bucket skips in O(1) without touching vectorsDir; empty key is ignored.
	unindexed := BucketRef{ID: 99, Name: "plain-s3", StorageType: storage.StorageCAS}
	c.EnqueueObjectDeleted(unindexed, "a.txt", "")
	c.EnqueueObjectDeleted(unindexed, "b.txt", "v1")
	c.EnqueueObjectDeleted(unindexed, "", "")

	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Close(closeCtx); err != nil {
		t.Fatalf("Cleaner.Close: %v", err)
	}
	if _, err := os.Stat(vectorsDir); !os.IsNotExist(err) {
		t.Fatalf("unindexed bucket cleanup touched vectorsDir: err=%v", err)
	}
	if got := cleanupDroppedCount(t, reg); got != 0 {
		t.Fatalf("unexpected dropped count = %d", got)
	}
}

func TestCleanerOverflowDropsAndWarns(t *testing.T) {
	t.Parallel()

	var logBuf testutil.SyncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	c, bkt, reg, releaseWrite := newBlockedCleaner(t, 1, logger)

	for i := range 20 {
		c.EnqueueObjectDeleted(bkt, fmt.Sprintf("obj-%d", i), "")
	}
	if cleanupDroppedCount(t, reg) == 0 {
		t.Fatal("expected cleanupDropped > 0 on queue overflow")
	}
	if !strings.Contains(logBuf.String(), "dropped async vector object cleanup event") {
		t.Fatalf("expected slog.Warn on drop, got logs: %s", logBuf.String())
	}

	// Close honors ctx deadline BEFORE releaseWrite is called.
	shortCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	closeDone := make(chan error, 1)
	go func() { closeDone <- c.Close(shortCtx) }()

	select {
	case closeErr := <-closeDone:
		if !errors.Is(closeErr, context.DeadlineExceeded) {
			t.Fatalf("Close err = %v, want context.DeadlineExceeded", closeErr)
		}
	case <-time.After(time.Second):
		t.Fatal("Close blocked indefinitely instead of honoring ctx deadline")
	}

	releaseWrite()
	c.wg.Wait()

	// Enqueue after Close increments drop counter safely without panicking.
	before := cleanupDroppedCount(t, reg)
	c.EnqueueObjectDeleted(bkt, "after-close", "")
	if got := cleanupDroppedCount(t, reg); got != before+1 {
		t.Fatalf("drop count after Close = %d, want %d", got, before+1)
	}
}

func TestCleanerCloseCountsAbandonedQueuedItemsOnTimeout(t *testing.T) {
	t.Parallel()

	c, bkt, reg, releaseWrite := newBlockedCleaner(t, 16, nil)

	const totalEvents = 5
	for i := range totalEvents {
		c.EnqueueObjectDeleted(bkt, fmt.Sprintf("obj-%d", i), "")
	}
	if got := cleanupDroppedCount(t, reg); got != 0 {
		t.Fatalf("unexpected overflow drops = %d, want 0", got)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	closeErr := c.Close(shortCtx)
	elapsed := time.Since(start)
	releaseWrite()
	c.wg.Wait()

	if !errors.Is(closeErr, context.DeadlineExceeded) {
		t.Fatalf("Close err = %v, want context.DeadlineExceeded", closeErr)
	}
	if elapsed > time.Second {
		t.Fatalf("Close exceeded ctx deadline: %v", elapsed)
	}
	if got := cleanupDroppedCount(t, reg); got != totalEvents {
		t.Fatalf("abandoned drop count = %d, want %d", got, totalEvents)
	}
}

func TestCleanerNilSafeAndConcurrentClose(t *testing.T) {
	t.Parallel()

	var nilCleaner *Cleaner
	nilCleaner.EnqueueObjectDeleted(BucketRef{ID: 1, StorageType: storage.StorageCAS}, "k", "")
	if err := nilCleaner.Close(context.Background()); err != nil {
		t.Fatalf("nil Close: %v", err)
	}

	m := newTestManager(t, Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
	bkt := BucketRef{ID: 1, Name: "race", StorageType: storage.StorageMemory}
	if _, err := m.CreateIndex(context.Background(), bkt, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}

	c := NewCleaner(CleanerConfig{Manager: m})
	started := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 50 {
				c.EnqueueObjectDeleted(bkt, fmt.Sprintf("k-%d-%d", g, i), "")
				if i == 0 {
					started <- struct{}{}
				}
			}
		})
	}
	for range 4 {
		<-started
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	wg.Wait()
}
