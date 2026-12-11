package metrics

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.laravel.com/db"
)

// DefaultRefreshTTL is the default cache TTL for SQLite bucket and integrity scrape collectors.
const DefaultRefreshTTL = 5 * time.Second

// IntegritySummary holds aggregate bucket and corruption counts read from SQLite.
type IntegritySummary struct {
	BucketsCount     int64
	CorruptedObjects int64
	CorruptedBlobs   int64
	LastVerifiedAt   *time.Time
}

// VectorStatsFunc returns aggregate vector index and item counts across opened stores.
type VectorStatsFunc func(ctx context.Context) (indexes, items int64, err error)

type refreshCache struct {
	mu                sync.RWMutex
	ttl               time.Duration
	nowFn             func() time.Time
	integrityQueryFn  func(context.Context) (IntegritySummary, error)
	bucketsUpdatedAt  time.Time
	bucketsGen        uint64
	integrityUpdated  time.Time
	integrityGen      uint64
	lastIntegritySnap IntegritySummary
	vectorsUpdatedAt  time.Time
	vectorsGen        uint64

	bucketsRefreshMu   sync.Mutex
	integrityRefreshMu sync.Mutex
	vectorsRefreshMu   sync.Mutex
}

func newRefreshCache(ttl time.Duration) refreshCache {
	return refreshCache{
		ttl:              ttl,
		nowFn:            time.Now,
		integrityQueryFn: QueryIntegritySummary,
	}
}

func (c *refreshCache) queryIntegrity(ctx context.Context) (IntegritySummary, error) {
	c.mu.RLock()
	fn := c.integrityQueryFn
	c.mu.RUnlock()
	if fn == nil {
		return QueryIntegritySummary(ctx)
	}
	return fn(ctx)
}

func (c *refreshCache) currentBucketsGen() uint64 {
	c.mu.RLock()
	gen := c.bucketsGen
	c.mu.RUnlock()
	return gen
}

func (c *refreshCache) currentIntegrityGen() uint64 {
	c.mu.RLock()
	gen := c.integrityGen
	c.mu.RUnlock()
	return gen
}

func (c *refreshCache) currentVectorsGen() uint64 {
	c.mu.RLock()
	gen := c.vectorsGen
	c.mu.RUnlock()
	return gen
}

func (c *refreshCache) now() time.Time {
	c.mu.RLock()
	fn := c.nowFn
	c.mu.RUnlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

func (c *refreshCache) isBucketsFresh(now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ttl > 0 && !c.bucketsUpdatedAt.IsZero() && now.Sub(c.bucketsUpdatedAt) < c.ttl
}

func (c *refreshCache) isIntegrityFresh(now time.Time) (IntegritySummary, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ttl > 0 && !c.integrityUpdated.IsZero() && now.Sub(c.integrityUpdated) < c.ttl {
		return cloneIntegritySummary(c.lastIntegritySnap), true
	}
	return IntegritySummary{}, false
}

func (c *refreshCache) isVectorsFresh(now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ttl > 0 && !c.vectorsUpdatedAt.IsZero() && now.Sub(c.vectorsUpdatedAt) < c.ttl
}

func (c *refreshCache) invalidateBuckets() {
	c.mu.Lock()
	c.bucketsGen++
	c.bucketsUpdatedAt = time.Time{}
	c.mu.Unlock()
}

func (c *refreshCache) invalidateIntegrity() {
	c.mu.Lock()
	c.integrityGen++
	c.integrityUpdated = time.Time{}
	c.mu.Unlock()
}

func (c *refreshCache) invalidateVectors() {
	c.mu.Lock()
	c.vectorsGen++
	c.vectorsUpdatedAt = time.Time{}
	c.mu.Unlock()
}

func (c *refreshCache) invalidateAll() {
	c.mu.Lock()
	c.bucketsGen++
	c.bucketsUpdatedAt = time.Time{}
	c.integrityGen++
	c.integrityUpdated = time.Time{}
	c.vectorsGen++
	c.vectorsUpdatedAt = time.Time{}
	c.mu.Unlock()
}

func cloneIntegritySummary(s IntegritySummary) IntegritySummary {
	if s.LastVerifiedAt != nil {
		cp := s.LastVerifiedAt.UTC()
		s.LastVerifiedAt = &cp
	}
	return s
}

// SetRefreshTTL configures the cache TTL used by RefreshBucketsCached and RefreshIntegrityCached.
// A non-positive TTL disables caching (every scrape queries SQLite directly).
func (r *Registry) SetRefreshTTL(ttl time.Duration) {
	if r == nil {
		return
	}
	r.cache.mu.Lock()
	r.cache.ttl = ttl
	r.cache.mu.Unlock()
}

// SetClock overrides the clock used for TTL freshness checks (intended for deterministic tests).
func (r *Registry) SetClock(nowFn func() time.Time) {
	if r == nil {
		return
	}
	r.cache.mu.Lock()
	if nowFn == nil {
		r.cache.nowFn = time.Now
	} else {
		r.cache.nowFn = nowFn
	}
	r.cache.mu.Unlock()
}

// InvalidateCache forces the next cached scrape refresh to re-query SQLite buckets and integrity state.
func (r *Registry) InvalidateCache() {
	if r == nil {
		return
	}
	r.cache.invalidateAll()
}

// RefreshBuckets lists all buckets from lister and synchronizes bucket gauges,
// pruning any deleted bucket series and updating the cache timestamp unless an
// invalidation occurred while the listing was in flight.
func (r *Registry) RefreshBuckets(ctx context.Context, lister BucketLister) error {
	if r == nil || lister == nil {
		return nil
	}

	r.cache.bucketsRefreshMu.Lock()
	defer r.cache.bucketsRefreshMu.Unlock()
	return r.refreshBucketsLocked(ctx, lister)
}

func (r *Registry) refreshBucketsLocked(ctx context.Context, lister BucketLister) error {
	gen := r.cache.currentBucketsGen()

	buckets, err := lister.ListBuckets(ctx)
	if err != nil {
		return fmt.Errorf("refresh bucket metrics: %w", err)
	}
	at := r.cache.now()

	r.stateMu.Lock()
	r.cache.mu.Lock()
	if r.cache.bucketsGen == gen {
		r.syncBucketsLocked(buckets)
		r.cache.bucketsUpdatedAt = at
	}
	r.cache.mu.Unlock()
	r.stateMu.Unlock()
	return nil
}

// RefreshBucketsCached synchronizes bucket gauges from lister at most once per cache TTL,
// coalescing concurrent scrape refreshes under a singleflight mutex.
func (r *Registry) RefreshBucketsCached(ctx context.Context, lister BucketLister) error {
	if r == nil || lister == nil {
		return nil
	}
	if r.cache.isBucketsFresh(r.cache.now()) {
		return nil
	}

	r.cache.bucketsRefreshMu.Lock()
	defer r.cache.bucketsRefreshMu.Unlock()

	if r.cache.isBucketsFresh(r.cache.now()) {
		return nil
	}
	return r.refreshBucketsLocked(ctx, lister)
}

// RefreshIntegrity queries SQLite integrity counts and updates the registry's integrity gauges
// and cached summary snapshot unless an invalidation occurred while the query was in flight.
func (r *Registry) RefreshIntegrity(ctx context.Context) (IntegritySummary, error) {
	if r == nil {
		return QueryIntegritySummary(ctx)
	}

	r.cache.integrityRefreshMu.Lock()
	defer r.cache.integrityRefreshMu.Unlock()
	return r.refreshIntegrityLocked(ctx)
}

func (r *Registry) refreshIntegrityLocked(ctx context.Context) (IntegritySummary, error) {
	gen := r.cache.currentIntegrityGen()

	summary, err := r.cache.queryIntegrity(ctx)
	if err != nil {
		return IntegritySummary{}, err
	}
	at := r.cache.now()

	r.cache.mu.Lock()
	if r.cache.integrityGen == gen {
		r.SetIntegrityCounts(summary.CorruptedObjects, summary.CorruptedBlobs)
		r.cache.integrityUpdated = at
		r.cache.lastIntegritySnap = cloneIntegritySummary(summary)
	}
	r.cache.mu.Unlock()
	return summary, nil
}

// RefreshIntegrityCached queries SQLite integrity counts at most once per cache TTL,
// coalescing concurrent scrape refreshes under a singleflight mutex.
func (r *Registry) RefreshIntegrityCached(ctx context.Context) (IntegritySummary, error) {
	if r == nil {
		return QueryIntegritySummary(ctx)
	}
	if cached, ok := r.cache.isIntegrityFresh(r.cache.now()); ok {
		return cached, nil
	}

	r.cache.integrityRefreshMu.Lock()
	defer r.cache.integrityRefreshMu.Unlock()

	if cached, ok := r.cache.isIntegrityFresh(r.cache.now()); ok {
		return cached, nil
	}
	return r.refreshIntegrityLocked(ctx)
}

// RefreshVectors queries aggregate vector index and item counts via statsFn and
// updates the registry's vector gauges unless an invalidation occurred while the
// query was in flight.
func (r *Registry) RefreshVectors(ctx context.Context, statsFn VectorStatsFunc) error {
	if r == nil || statsFn == nil {
		return nil
	}

	r.cache.vectorsRefreshMu.Lock()
	defer r.cache.vectorsRefreshMu.Unlock()
	return r.refreshVectorsLocked(ctx, statsFn)
}

func (r *Registry) refreshVectorsLocked(ctx context.Context, statsFn VectorStatsFunc) error {
	gen := r.cache.currentVectorsGen()

	indexes, items, err := statsFn(ctx)
	if err != nil {
		return fmt.Errorf("refresh vector metrics: %w", err)
	}
	at := r.cache.now()

	r.cache.mu.Lock()
	if r.cache.vectorsGen == gen {
		r.SetVectorStats(indexes, items)
		r.cache.vectorsUpdatedAt = at
	}
	r.cache.mu.Unlock()
	return nil
}

// RefreshVectorsCached refreshes aggregate vector index and item gauges at most
// once per cache TTL, coalescing concurrent scrapes under a singleflight mutex.
func (r *Registry) RefreshVectorsCached(ctx context.Context, statsFn VectorStatsFunc) error {
	if r == nil || statsFn == nil {
		return nil
	}
	if r.cache.isVectorsFresh(r.cache.now()) {
		return nil
	}

	r.cache.vectorsRefreshMu.Lock()
	defer r.cache.vectorsRefreshMu.Unlock()

	if r.cache.isVectorsFresh(r.cache.now()) {
		return nil
	}
	return r.refreshVectorsLocked(ctx, statsFn)
}

// QueryIntegritySummary reads aggregate bucket, corruption, and latest verification state from SQLite.
func QueryIntegritySummary(ctx context.Context) (IntegritySummary, error) {
	bucketsCount, err := db.SelectOne[int64](ctx, "SELECT COUNT(*) FROM buckets")
	if err != nil {
		return IntegritySummary{}, fmt.Errorf("query buckets count: %w", err)
	}

	corruptedBlobs, err := db.SelectOne[int64](ctx, "SELECT COUNT(*) FROM blobs WHERE corrupted_at IS NOT NULL")
	if err != nil {
		return IntegritySummary{}, fmt.Errorf("query corrupted blobs count: %w", err)
	}

	corruptedObjects, err := db.SelectOne[int64](ctx, `
		SELECT COUNT(*)
		FROM objects o
		WHERE o.is_delete_marker = 0 AND (
			o.corrupted_at IS NOT NULL
			OR EXISTS (
				SELECT 1
				FROM object_segments os
				JOIN blobs b ON b.id = os.blob_id
				WHERE os.object_id = o.id AND b.corrupted_at IS NOT NULL
			)
		)
	`)
	if err != nil {
		return IntegritySummary{}, fmt.Errorf("query corrupted objects count: %w", err)
	}

	lastVerifiedAt, err := queryLatestVerifiedAt(ctx)
	if err != nil {
		return IntegritySummary{}, err
	}

	return IntegritySummary{
		BucketsCount:     bucketsCount,
		CorruptedObjects: corruptedObjects,
		CorruptedBlobs:   corruptedBlobs,
		LastVerifiedAt:   lastVerifiedAt,
	}, nil
}

func queryLatestVerifiedAt(ctx context.Context) (*time.Time, error) {
	blobVerified, err := selectOptionalTimestamp(ctx, `
		SELECT last_verified_at
		FROM blobs
		WHERE last_verified_at IS NOT NULL
		ORDER BY last_verified_at DESC
		LIMIT 1
	`)
	if err != nil {
		return nil, fmt.Errorf("query latest blob verification: %w", err)
	}

	objVerified, err := selectOptionalTimestamp(ctx, `
		SELECT last_verified_at
		FROM objects
		WHERE is_delete_marker = 0 AND last_verified_at IS NOT NULL
		ORDER BY last_verified_at DESC
		LIMIT 1
	`)
	if err != nil {
		return nil, fmt.Errorf("query latest object verification: %w", err)
	}

	return latestTimestamp(blobVerified, objVerified), nil
}

func selectOptionalTimestamp(ctx context.Context, query string) (*time.Time, error) {
	ts, err := db.SelectOne[time.Time](ctx, query)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	utc := ts.UTC()
	return &utc, nil
}

func latestTimestamp(a, b *time.Time) *time.Time {
	if a == nil {
		return b
	}
	if b == nil || !b.After(*a) {
		return a
	}
	return b
}
