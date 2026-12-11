package vectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestCleanerAsyncDrainAndO1UnindexedSkip(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	vectorsDir := filepath.Join(dir, "vectors")
	dbPath := filepath.Join(vectorsDir, "vectors.sqlite")

	m := newTestManager(t, Config{VectorsDBPath: dbPath})
	met := newFakeMetrics()
	c := NewCleaner(CleanerConfig{
		Manager: m,
		Metrics: met,
	})

	ctx := context.Background()
	unindexed := BucketRef{ID: 99, Name: "plain-s3", StorageType: storage.StorageCAS}

	// Enqueueing deletes for an unindexed bucket skips in O(1) without creating vectors.sqlite.
	c.EnqueueObjectDeleted(unindexed, "a.txt", "")
	c.EnqueueObjectDeleted(unindexed, "b.txt", "v1")
	if _, err := os.Stat(vectorsDir); !os.IsNotExist(err) {
		t.Fatalf("unindexed bucket cleanup must not create vectorsDir, err=%v", err)
	}

	// Create indexed buckets (persistent + memory) and enqueue permanent object deletions.
	casBkt := BucketRef{ID: 1, Name: "docs", StorageType: storage.StorageCAS}
	memBkt := BucketRef{ID: 2, Name: "dev-mem", StorageType: storage.StorageMemory}

	if _, err := m.CreateIndex(ctx, casBkt, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex cas: %v", err)
	}
	if _, err := m.CreateIndex(ctx, memBkt, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex mem: %v", err)
	}

	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{
		{Key: "c1", Vector: []float32{1, 0}, ObjectKey: "report.pdf", VersionID: "v1"},
		{Key: "c2", Vector: []float32{0, 1}, ObjectKey: "report.pdf", VersionID: "v2"},
		{Key: "c3", Vector: []float32{1, 1}, ObjectKey: "keep.pdf"},
	}); err != nil {
		t.Fatalf("PutVectors cas: %v", err)
	}
	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "m1", Vector: []float32{1, 0}, ObjectKey: "temp.txt"},
		{Key: "m2", Vector: []float32{0, 1}, ObjectKey: "keep.txt"},
	}); err != nil {
		t.Fatalf("PutVectors mem: %v", err)
	}

	c.EnqueueObjectDeleted(casBkt, "report.pdf", "v1")
	c.EnqueueObjectDeleted(memBkt, "temp.txt", "")
	c.EnqueueObjectDeleted(casBkt, "", "") // empty object key ignored

	// Close drains all queued events cleanly before returning.
	closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.Close(closeCtx); err != nil {
		t.Fatalf("Cleaner.Close: %v", err)
	}

	casItems, err := m.ListItems(ctx, casBkt, "default", ListItemsInput{})
	if err != nil || len(casItems.Items) != 2 {
		t.Fatalf("cas items after drain = %+v, err=%v; want [c2 c3]", casItems, err)
	}
	if casItems.Items[0].Key != "c2" || casItems.Items[1].Key != "c3" {
		t.Fatalf("unexpected cas items: %+v", casItems.Items)
	}

	memItems, err := m.ListItems(ctx, memBkt, "default", ListItemsInput{})
	if err != nil || len(memItems.Items) != 1 || memItems.Items[0].Key != "m2" {
		t.Fatalf("mem items after drain = %+v, err=%v; want [m2]", memItems, err)
	}
	if met.cleanupDropped.Load() != 0 {
		t.Fatalf("unexpected dropped count = %d", met.cleanupDropped.Load())
	}
}

func TestCleanerOverflowDropsAndWarns(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "busy", StorageType: storage.StorageCAS}
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	met := newFakeMetrics()

	// Hold the persistent write semaphore so the cleaner worker blocks on the first
	// DeleteByObject, deterministically filling a tiny capacity-1 queue.
	releaseWrite, err := m.persistent.acquireWriteSem(ctx)
	if err != nil {
		t.Fatalf("acquireWriteSem: %v", err)
	}

	c := NewCleaner(CleanerConfig{
		Manager:   m,
		QueueSize: 1,
		Metrics:   met,
		Logger:    logger,
	})

	// Enqueue enough items so at least several overflow while worker is blocked.
	for i := range 20 {
		c.EnqueueObjectDeleted(bkt, fmt.Sprintf("obj-%d", i), "")
	}

	if met.cleanupDropped.Load() == 0 {
		releaseWrite()
		t.Fatal("expected cleanupDropped > 0 on queue overflow")
	}
	if !strings.Contains(logBuf.String(), "dropped async vector object cleanup event") {
		releaseWrite()
		t.Fatalf("expected slog.Warn on drop, got logs: %s", logBuf.String())
	}

	// Test Close deadline timeout while worker is still blocked.
	shortCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- c.Close(shortCtx)
	}()

	// Close must return deadline error promptly BEFORE releaseWrite is called.
	select {
	case closeErr := <-closeDone:
		if !errors.Is(closeErr, context.DeadlineExceeded) {
			releaseWrite()
			t.Fatalf("Close err = %v, want context.DeadlineExceeded", closeErr)
		}
	case <-time.After(time.Second):
		releaseWrite()
		t.Fatal("Close blocked indefinitely instead of honoring ctx deadline")
	}

	// Release write sem and wait for background worker to finish draining abandoned items.
	releaseWrite()
	c.wg.Wait()

	// Enqueue after Close increments drop counter safely without panicking.
	before := met.cleanupDropped.Load()
	c.EnqueueObjectDeleted(bkt, "after-close", "")
	if met.cleanupDropped.Load() != before+1 {
		t.Fatalf("drop count after Close = %d, want %d", met.cleanupDropped.Load(), before+1)
	}
}

func TestCleanerCloseCountsAbandonedQueuedItemsOnTimeout(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "timeout-drop", StorageType: storage.StorageCAS}
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}

	releaseWrite, err := m.persistent.acquireWriteSem(ctx)
	if err != nil {
		t.Fatalf("acquireWriteSem: %v", err)
	}

	met := newFakeMetrics()
	c := NewCleaner(CleanerConfig{
		Manager:   m,
		QueueSize: 16,
		Metrics:   met,
	})

	// Enqueue 5 events with ample queue capacity (zero overflow drops).
	const totalEvents = 5
	for i := range totalEvents {
		c.EnqueueObjectDeleted(bkt, fmt.Sprintf("obj-%d", i), "")
	}
	if met.cleanupDropped.Load() != 0 {
		releaseWrite()
		t.Fatalf("unexpected overflow drops = %d, want 0", met.cleanupDropped.Load())
	}

	shortCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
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
	if got := met.cleanupDropped.Load(); got != totalEvents {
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

	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	bkt := BucketRef{ID: 1, Name: "race", StorageType: storage.StorageMemory}
	if _, err := m.CreateIndex(context.Background(), bkt, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}

	c := NewCleaner(CleanerConfig{Manager: m})
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 50 {
				c.EnqueueObjectDeleted(bkt, fmt.Sprintf("k-%d-%d", g, i), "")
			}
		})
	}
	time.Sleep(time.Millisecond)
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close.
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	wg.Wait()
}
