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
	n := b.calls.Add(1)
	if n == 1 && b.started != nil {
		close(b.started)
		<-b.release
	}
	b.mu.Lock()
	out := append([]storage.Bucket(nil), b.buckets...)
	b.mu.Unlock()
	return out, nil
}

func TestRefreshCacheGenerationPreventsStaleOverwrite(t *testing.T) {
	t.Parallel()

	t.Run("PruneBucket invalidates in-flight RefreshBucketsCached", func(t *testing.T) {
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
		go func() {
			errCh <- reg.RefreshBucketsCached(context.Background(), lister)
		}()

		// Wait until ListBuckets is in flight with stale pre-delete snapshot.
		<-lister.started

		// Delete happens while the refresh is in flight; future listings omit drop-me.
		lister.mu.Lock()
		lister.buckets = []storage.Bucket{
			{Name: "keep-me", StorageType: storage.StorageCAS, LogicalBytes: 150, ObjectCount: 3},
		}
		lister.mu.Unlock()
		reg.PruneBucket("drop-me")

		// Release the stale in-flight refresh; it must NOT resurrect drop-me or mark cache fresh.
		close(lister.release)
		if err := <-errCh; err != nil {
			t.Fatalf("stale RefreshBucketsCached: %v", err)
		}

		var buf bytes.Buffer
		if err := reg.WritePrometheus(&buf); err != nil {
			t.Fatalf("WritePrometheus after stale refresh: %v", err)
		}
		if strings.Contains(buf.String(), "drop-me") {
			t.Fatalf("stale in-flight refresh resurrected pruned bucket:\n%s", buf.String())
		}

		// Next RefreshBucketsCached must NOT hit cache (stale refresh did not mark bucketsUpdatedAt).
		if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
			t.Fatalf("follow-up RefreshBucketsCached: %v", err)
		}
		if got := lister.calls.Load(); got != 2 {
			t.Fatalf("ListBuckets calls = %d, want 2 (stale refresh must not mark cache fresh)", got)
		}

		buf.Reset()
		if err := reg.WritePrometheus(&buf); err != nil {
			t.Fatalf("WritePrometheus after follow-up refresh: %v", err)
		}
		if strings.Contains(buf.String(), "drop-me") {
			t.Fatalf("drop-me unexpectedly present after follow-up refresh:\n%s", buf.String())
		}
		if !strings.Contains(buf.String(), `snowy_bucket_logical_bytes{bucket="keep-me",storage_type="cas"} 150`) {
			t.Fatalf("expected refreshed keep-me bytes 150, got:\n%s", buf.String())
		}
	})

	t.Run("SetScrubberLastRun invalidates in-flight RefreshIntegrityCached and serializes uncached RefreshIntegrity", func(t *testing.T) {
		t.Parallel()

		reg := NewRegistry()
		now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		reg.SetClock(func() time.Time { return now })
		reg.SetRefreshTTL(30 * time.Second)

		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int64
		var inFlight atomic.Int64
		var maxConcurrent atomic.Int64

		reg.cache.mu.Lock()
		reg.cache.integrityQueryFn = func(_ context.Context) (IntegritySummary, error) {
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}

			n := calls.Add(1)
			if n == 1 {
				close(started)
				<-release
				// Stale pre-scrub snapshot
				return IntegritySummary{BucketsCount: 1, CorruptedObjects: 9, CorruptedBlobs: 9}, nil
			}
			// Fresh post-scrub snapshot
			return IntegritySummary{BucketsCount: 1, CorruptedObjects: 0, CorruptedBlobs: 0}, nil
		}
		reg.cache.mu.Unlock()

		cachedDone := make(chan error, 1)
		go func() {
			_, err := reg.RefreshIntegrityCached(context.Background())
			cachedDone <- err
		}()
		<-started

		// Scrubber completes and invalidates integrity cache, then runs uncached RefreshIntegrity.
		reg.SetScrubberLastRun(now)
		scrubberDone := make(chan IntegritySummary, 1)
		scrubberErr := make(chan error, 1)
		go func() {
			snap, err := reg.RefreshIntegrity(context.Background())
			scrubberDone <- snap
			scrubberErr <- err
		}()

		// Release the earlier scrape query; uncached RefreshIntegrity must wait on integrityRefreshMu
		// and then commit the post-scrub 0/0 counts.
		close(release)
		if err := <-cachedDone; err != nil {
			t.Fatalf("RefreshIntegrityCached: %v", err)
		}
		if err := <-scrubberErr; err != nil {
			t.Fatalf("RefreshIntegrity: %v", err)
		}
		gotSnap := <-scrubberDone
		if gotSnap.CorruptedObjects != 0 || gotSnap.CorruptedBlobs != 0 {
			t.Fatalf("post-scrub RefreshIntegrity = %+v, want 0/0", gotSnap)
		}
		if got := maxConcurrent.Load(); got != 1 {
			t.Fatalf("max concurrent integrity queries = %d, want 1 (must serialize via integrityRefreshMu)", got)
		}

		// Subsequent cached scrape within TTL must serve the fresh 0/0 snapshot, never stale 9/9.
		cachedSnap, err := reg.RefreshIntegrityCached(context.Background())
		if err != nil {
			t.Fatalf("cached RefreshIntegrityCached: %v", err)
		}
		if cachedSnap.CorruptedObjects != 0 || cachedSnap.CorruptedBlobs != 0 {
			t.Fatalf("cached integrity snapshot = %+v, want 0/0", cachedSnap)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("integrity query calls = %d, want 2", got)
		}

		var buf bytes.Buffer
		if err := reg.WritePrometheus(&buf); err != nil {
			t.Fatalf("WritePrometheus: %v", err)
		}
		out := buf.String()
		if !strings.Contains(out, "snowy_integrity_corrupted_objects 0\n") || !strings.Contains(out, "snowy_integrity_corrupted_blobs 0\n") {
			t.Fatalf("expected 0 corrupted counts in Prometheus output, got:\n%s", out)
		}
	})
}

func TestRefreshCacheConcurrencyRace(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.SetRefreshTTL(5 * time.Millisecond)

	var integrityCounter atomic.Int64
	reg.cache.mu.Lock()
	reg.cache.integrityQueryFn = func(_ context.Context) (IntegritySummary, error) {
		n := integrityCounter.Add(1)
		return IntegritySummary{
			BucketsCount:     2,
			CorruptedObjects: n % 3,
			CorruptedBlobs:   n % 2,
		}, nil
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
		wg.Go(func() {
			for i := range 30 {
				if i%2 == 0 {
					_ = reg.RefreshBucketsCached(context.Background(), lister)
					_, _ = reg.RefreshIntegrityCached(context.Background())
				} else {
					_ = reg.RefreshBuckets(context.Background(), lister)
					_, _ = reg.RefreshIntegrity(context.Background())
				}
			}
		})
	}
	for range 2 {
		wg.Go(func() {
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
		})
	}
	wg.Wait()
}
