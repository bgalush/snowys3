package metrics

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

type blockingBucketLister struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int64
	mu      sync.Mutex
	buckets []storage.Bucket
}

func (b *blockingBucketLister) ListBuckets(_ context.Context) ([]storage.Bucket, error) {
	if b.calls.Add(1) == 1 && b.started != nil {
		close(b.started)
		<-b.release
	}
	b.mu.Lock()
	out := append([]storage.Bucket(nil), b.buckets...)
	b.mu.Unlock()
	return out, nil
}

func mustRenderProm(t *testing.T, reg *Registry) string {
	t.Helper()
	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	return buf.String()
}

func updateMaxAtomic(dst *atomic.Int64, cur int64) {
	for {
		prev := dst.Load()
		if cur <= prev || dst.CompareAndSwap(prev, cur) {
			return
		}
	}
}

func TestPruneBucketInvalidatesInFlightRefresh(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })
	reg.SetRefreshTTL(30 * time.Second)
	reg.SetBucketStats("keep-me", storage.StorageCAS, 100, 1)
	reg.SetBucketStats("drop-me", storage.StorageCAS, 200, 2)

	lister := &blockingBucketLister{
		started: make(chan struct{}),
		release: make(chan struct{}),
		buckets: []storage.Bucket{
			{Name: "keep-me", StorageType: storage.StorageCAS, LogicalBytes: 100, ObjectCount: 1},
			{Name: "drop-me", StorageType: storage.StorageCAS, LogicalBytes: 200, ObjectCount: 2},
		},
	}

	errCh := make(chan error, 1)
	go func() { errCh <- reg.RefreshBucketsCached(context.Background(), lister) }()
	<-lister.started

	// Delete happens while refresh is in flight; subsequent listings omit drop-me.
	lister.mu.Lock()
	lister.buckets = []storage.Bucket{{Name: "keep-me", StorageType: storage.StorageCAS, LogicalBytes: 150, ObjectCount: 3}}
	lister.mu.Unlock()
	reg.PruneBucket("drop-me")

	// Stale in-flight refresh must neither resurrect drop-me nor mark cache fresh.
	close(lister.release)
	if err := <-errCh; err != nil {
		t.Fatalf("stale RefreshBucketsCached: %v", err)
	}
	if out := mustRenderProm(t, reg); strings.Contains(out, "drop-me") {
		t.Fatalf("stale in-flight refresh resurrected pruned bucket:\n%s", out)
	}

	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("follow-up RefreshBucketsCached: %v", err)
	}
	if got := lister.calls.Load(); got != 2 {
		t.Fatalf("ListBuckets calls = %d, want 2", got)
	}
	out := mustRenderProm(t, reg)
	if strings.Contains(out, "drop-me") || !strings.Contains(out, `snowy_bucket_logical_bytes{bucket="keep-me",storage_type="cas"} 150`) {
		t.Fatalf("unexpected Prometheus output after follow-up refresh:\n%s", out)
	}
}

func TestScrubberInvalidatesInFlightIntegrityRefresh(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })
	reg.SetRefreshTTL(30 * time.Second)

	started, release := make(chan struct{}), make(chan struct{})
	var calls, inFlight, maxConcurrent atomic.Int64

	reg.cache.mu.Lock()
	reg.cache.integrityQueryFn = func(_ context.Context) (IntegritySummary, error) {
		updateMaxAtomic(&maxConcurrent, inFlight.Add(1))
		defer inFlight.Add(-1)
		if calls.Add(1) == 1 {
			close(started)
			<-release
			return IntegritySummary{BucketsCount: 1, CorruptedObjects: 9, CorruptedBlobs: 9}, nil
		}
		return IntegritySummary{BucketsCount: 1, CorruptedObjects: 0, CorruptedBlobs: 0}, nil
	}
	reg.cache.mu.Unlock()

	cachedDone := make(chan error, 1)
	go func() {
		_, err := reg.RefreshIntegrityCached(context.Background())
		cachedDone <- err
	}()
	<-started

	// Scrubber invalidates cache and runs uncached RefreshIntegrity, serialized by integrityRefreshMu.
	reg.SetScrubberLastRun(now)
	scrubberDone := make(chan IntegritySummary, 1)
	scrubberErr := make(chan error, 1)
	go func() {
		snap, err := reg.RefreshIntegrity(context.Background())
		scrubberDone <- snap
		scrubberErr <- err
	}()

	close(release)
	if err := <-cachedDone; err != nil {
		t.Fatalf("RefreshIntegrityCached: %v", err)
	}
	if err := <-scrubberErr; err != nil {
		t.Fatalf("RefreshIntegrity: %v", err)
	}
	if got := <-scrubberDone; got.CorruptedObjects != 0 || got.CorruptedBlobs != 0 {
		t.Fatalf("post-scrub RefreshIntegrity = %+v, want 0/0", got)
	}
	if got := maxConcurrent.Load(); got != 1 {
		t.Fatalf("max concurrent integrity queries = %d, want 1", got)
	}

	cachedSnap, err := reg.RefreshIntegrityCached(context.Background())
	if err != nil {
		t.Fatalf("cached RefreshIntegrityCached: %v", err)
	}
	if cachedSnap.CorruptedObjects != 0 || cachedSnap.CorruptedBlobs != 0 || calls.Load() != 2 {
		t.Fatalf("cachedSnap=%+v calls=%d, want 0/0 and 2 calls", cachedSnap, calls.Load())
	}
	out := mustRenderProm(t, reg)
	if !strings.Contains(out, "snowy_integrity_corrupted_objects 0\n") || !strings.Contains(out, "snowy_integrity_corrupted_blobs 0\n") {
		t.Fatalf("expected 0 corrupted counts in Prometheus output, got:\n%s", out)
	}
}

func runCacheRefreshWorker(reg *Registry, lister *blockingBucketLister) {
	for i := range 30 {
		if i%2 == 0 {
			_ = reg.RefreshBucketsCached(context.Background(), lister)
			_, _ = reg.RefreshIntegrityCached(context.Background())
			continue
		}
		_ = reg.RefreshBuckets(context.Background(), lister)
		_, _ = reg.RefreshIntegrity(context.Background())
	}
}

func runCacheMutateWorker(t *testing.T, reg *Registry) {
	for i := range 30 {
		reg.PruneBucket("beta")
		reg.SetScrubberLastRun(time.Unix(1796570000+int64(i), 0).UTC())
		if i%5 == 0 {
			reg.InvalidateCache()
		}
		var buf bytes.Buffer
		if err := reg.WritePrometheus(&buf); err != nil {
			t.Errorf("WritePrometheus: %v", err)
		}
	}
}

func TestRefreshCacheConcurrencyRace(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.SetRefreshTTL(5 * time.Millisecond)

	var integrityCounter atomic.Int64
	reg.cache.mu.Lock()
	reg.cache.integrityQueryFn = func(_ context.Context) (IntegritySummary, error) {
		n := integrityCounter.Add(1)
		return IntegritySummary{BucketsCount: 2, CorruptedObjects: n % 3, CorruptedBlobs: n % 2}, nil
	}
	reg.cache.mu.Unlock()

	lister := &blockingBucketLister{
		buckets: []storage.Bucket{
			{Name: "alpha", StorageType: storage.StorageCAS, LogicalBytes: 1024, ObjectCount: 4},
			{Name: "beta", StorageType: storage.StorageMemory, LogicalBytes: 256, ObjectCount: 1},
		},
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { runCacheRefreshWorker(reg, lister) })
	}
	for range 2 {
		wg.Go(func() { runCacheMutateWorker(t, reg) })
	}
	wg.Wait()
}
