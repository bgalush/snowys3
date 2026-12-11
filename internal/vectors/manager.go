package vectors

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

type bucketKey struct {
	id       int64
	isMemory bool
}

// Manager coordinates per-bucket vector indexes across a lazy persistent
// vectors.sqlite database (for cas and filetree buckets) and a private in-RAM
// :memory: SQLite database (for memory buckets).
type Manager struct {
	cfg    Config
	logger *slog.Logger
	nowFn  func() time.Time

	storeMu    sync.RWMutex
	closed     bool
	persistent *sqliteStore
	ephemeral  *sqliteStore

	idxMu          sync.RWMutex
	indexedBuckets map[bucketKey]int

	memMu       sync.Mutex
	memReserved int64
}

// NewManager constructs a vector Manager. If cfg.VectorsDBPath already exists
// on disk, it opens the persistent database immediately and populates the
// in-memory indexed-bucket set. If cfg.VectorsDBPath does not exist, zero
// files or directories are created until the first persistent CreateIndex call.
func NewManager(cfg Config) (*Manager, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	m := &Manager{
		cfg:            cfg,
		logger:         logger,
		nowFn:          nowFn,
		indexedBuckets: make(map[bucketKey]int),
	}

	if cfg.VectorsDBPath != "" {
		cleanPath := filepath.Clean(cfg.VectorsDBPath)
		info, err := os.Lstat(cleanPath)
		switch {
		case err == nil:
			if info.IsDir() {
				return nil, fmt.Errorf("vectors database path %s is a directory", cleanPath)
			}
			ctx := context.Background()
			store, openErr := openPersistentStore(ctx, cleanPath, logger, nowFn)
			if openErr != nil {
				return nil, openErr
			}
			counts, loadErr := store.loadIndexedBucketCounts(ctx)
			if loadErr != nil {
				_ = store.close(ctx)
				return nil, fmt.Errorf("load indexed buckets from %s: %w", cleanPath, loadErr)
			}
			m.persistent = store
			for bktID, cnt := range counts {
				m.indexedBuckets[bucketKey{id: bktID, isMemory: false}] = cnt
			}
		case errors.Is(err, os.ErrNotExist):
			// Lazy initialization: do not create vectors/ or vectors.sqlite yet.
		default:
			return nil, fmt.Errorf("stat vectors database %s: %w", cleanPath, err)
		}
	}

	return m, nil
}

func normalizeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// HasIndexedBucket reports in O(1) whether bucketRef currently has at least one
// vector index, allowing hot-path S3 deletes to skip unindexed buckets with zero
// SQLite activity.
func (m *Manager) HasIndexedBucket(bucketRef BucketRef) bool {
	if m == nil || bucketRef.ID <= 0 {
		return false
	}
	key := bucketKey{id: bucketRef.ID, isMemory: bucketRef.StorageType == storage.StorageMemory}
	m.idxMu.RLock()
	cnt := m.indexedBuckets[key]
	m.idxMu.RUnlock()
	return cnt > 0
}

func (m *Manager) adjustIndexedBucket(bucketRef BucketRef, delta int) {
	key := bucketKey{id: bucketRef.ID, isMemory: bucketRef.StorageType == storage.StorageMemory}
	m.idxMu.Lock()
	next := m.indexedBuckets[key] + delta
	if next <= 0 {
		delete(m.indexedBuckets, key)
	} else {
		m.indexedBuckets[key] = next
	}
	m.idxMu.Unlock()
}

func (m *Manager) clearIndexedBucket(bucketRef BucketRef) {
	key := bucketKey{id: bucketRef.ID, isMemory: bucketRef.StorageType == storage.StorageMemory}
	m.idxMu.Lock()
	delete(m.indexedBuckets, key)
	m.idxMu.Unlock()
}

func (m *Manager) getStore(storageType storage.StorageType) (*sqliteStore, error) {
	m.storeMu.RLock()
	defer m.storeMu.RUnlock()
	if m.closed {
		return nil, errors.New("vector manager is closed")
	}
	if storageType == storage.StorageMemory {
		return m.ephemeral, nil
	}
	return m.persistent, nil
}

func (m *Manager) ensureStore(ctx context.Context, storageType storage.StorageType) (*sqliteStore, error) {
	if s, err := m.getStore(storageType); err != nil || s != nil {
		return s, err
	}

	m.storeMu.Lock()
	defer m.storeMu.Unlock()

	if m.closed {
		return nil, errors.New("vector manager is closed")
	}
	if storageType == storage.StorageMemory {
		if m.ephemeral == nil {
			store, err := openEphemeralStore(ctx, m.logger, m.nowFn)
			if err != nil {
				return nil, err
			}
			m.ephemeral = store
		}
		return m.ephemeral, nil
	}

	if m.persistent == nil {
		if m.cfg.VectorsDBPath == "" {
			return nil, errors.New("persistent vectors database path is not configured")
		}
		if m.cfg.EnsureVectorsDir != nil {
			if err := m.cfg.EnsureVectorsDir(); err != nil {
				return nil, fmt.Errorf("ensure vectors directory: %w", err)
			}
		}
		store, err := openPersistentStore(ctx, m.cfg.VectorsDBPath, m.logger, m.nowFn)
		if err != nil {
			return nil, err
		}
		m.persistent = store
	}
	return m.persistent, nil
}

func (m *Manager) reserveMemory(delta int64) error {
	if delta <= 0 || m.cfg.MemoryQuota == nil {
		return nil
	}
	m.memMu.Lock()
	defer m.memMu.Unlock()
	if err := m.cfg.MemoryQuota.ReserveVectorMemory(delta); err != nil {
		return err
	}
	m.memReserved += delta
	return nil
}

func (m *Manager) releaseMemory(bytes int64) {
	if bytes <= 0 || m.cfg.MemoryQuota == nil {
		return
	}
	m.memMu.Lock()
	release := min(bytes, m.memReserved)
	m.memReserved -= release
	m.memMu.Unlock()
	if release > 0 {
		m.cfg.MemoryQuota.ReleaseVectorMemory(release)
	}
}

func (m *Manager) recordMutation(op string) {
	if m.cfg.Metrics != nil {
		m.cfg.Metrics.RecordVectorMutation(op)
	}
}

func (m *Manager) recordQuery(metric string) {
	if m.cfg.Metrics != nil {
		m.cfg.Metrics.RecordVectorQuery(metric)
	}
}

// CreateIndex creates a new named vector index on bucketRef, lazily opening the
// persistent vectors.sqlite (or ephemeral :memory: DB for memory buckets) only
// after input validation succeeds.
func (m *Manager) CreateIndex(ctx context.Context, bucketRef BucketRef, in CreateIndexInput) (Index, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, true); err != nil {
		return Index{}, err
	}
	validated, err := validateCreateIndexInput(in)
	if err != nil {
		return Index{}, err
	}

	store, err := m.ensureStore(ctx, bucketRef.StorageType)
	if err != nil {
		return Index{}, err
	}

	idx, err := store.createIndex(ctx, bucketRef, validated, func() {
		m.adjustIndexedBucket(bucketRef, 1)
	})
	if err != nil {
		return Index{}, err
	}
	m.recordMutation(MutationCreateIndex)
	return idx, nil
}

// GetIndex returns index metadata including its current VectorCount.
func (m *Manager) GetIndex(ctx context.Context, bucketRef BucketRef, indexName string) (Index, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return Index{}, err
	}
	if !ValidateIndexName(indexName) {
		return Index{}, ErrIndexNotFound
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return Index{}, err
	}
	if store == nil {
		return Index{}, ErrIndexNotFound
	}
	return store.getIndex(ctx, bucketRef.ID, indexName)
}

// ListIndexes returns a deterministic, cursor-paginated list of vector indexes
// on bucketRef ordered by name ASC.
func (m *Manager) ListIndexes(ctx context.Context, bucketRef BucketRef, in ListIndexesInput) (ListIndexesResult, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return ListIndexesResult{}, err
	}
	limit, err := validatePageLimit(in.Limit)
	if err != nil {
		return ListIndexesResult{}, err
	}
	var afterName string
	if in.Cursor != "" {
		afterName, err = decodeListCursor(in.Cursor, indexListCursorResource, "")
		if err != nil {
			return ListIndexesResult{}, err
		}
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return ListIndexesResult{}, err
	}
	if store == nil {
		return ListIndexesResult{Items: []Index{}}, nil
	}
	return store.listIndexes(ctx, bucketRef.ID, limit, afterName)
}

// DeleteIndex drops a vector index and its tables atomically, releasing any
// reserved memory quota for memory buckets.
func (m *Manager) DeleteIndex(ctx context.Context, bucketRef BucketRef, indexName string) error {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return err
	}
	if !ValidateIndexName(indexName) {
		return ErrIndexNotFound
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return err
	}
	if store == nil {
		return ErrIndexNotFound
	}

	if err := store.deleteIndex(ctx, bucketRef.ID, indexName, func(freedBytes int64) {
		m.adjustIndexedBucket(bucketRef, -1)
		if bucketRef.StorageType == storage.StorageMemory && freedBytes > 0 {
			m.releaseMemory(freedBytes)
		}
	}); err != nil {
		return err
	}
	m.recordMutation(MutationDeleteIndex)
	return nil
}

// PutVectors atomically validates and upserts up to MaxBatchPut vector items
// into the specified index, enforcing disk_min_free_bytes on persistent buckets
// and memory_max_bytes reservations on memory buckets.
func (m *Manager) PutVectors(ctx context.Context, bucketRef BucketRef, indexName string, items []VectorInput) (int, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return 0, err
	}
	if !ValidateIndexName(indexName) {
		return 0, ErrIndexNotFound
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return 0, err
	}
	if store == nil {
		return 0, ErrIndexNotFound
	}

	upserted, err := store.putVectors(
		ctx,
		bucketRef.ID,
		indexName,
		items,
		m.cfg.DiskFloorChecker,
		m.reserveMemory,
		m.releaseMemory,
	)
	if err != nil {
		return 0, err
	}
	m.recordMutation(MutationPut)
	return upserted, nil
}

// GetVectors fetches up to MaxBatchGet vector items by key. Missing keys are
// omitted and results are returned in deterministic key ASC order.
func (m *Manager) GetVectors(ctx context.Context, bucketRef BucketRef, indexName string, in GetVectorsInput) ([]VectorItem, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return nil, err
	}
	if !ValidateIndexName(indexName) {
		return nil, ErrIndexNotFound
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, ErrIndexNotFound
	}

	uniqueKeys, err := validateKeyBatch(in.Keys, MaxBatchGet)
	if err != nil {
		return nil, err
	}
	returnMetadata := boolOrDefault(in.ReturnMetadata, true)
	return store.getVectors(ctx, bucketRef.ID, indexName, uniqueKeys, in.ReturnVector, returnMetadata)
}

// ListItems returns a deterministic, cursor-paginated page of items in indexName
// ordered by key ASC, with optional literal prefix filtering.
func (m *Manager) ListItems(ctx context.Context, bucketRef BucketRef, indexName string, in ListItemsInput) (ListItemsResult, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return ListItemsResult{}, err
	}
	if !ValidateIndexName(indexName) {
		return ListItemsResult{}, ErrIndexNotFound
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return ListItemsResult{}, err
	}
	if store == nil {
		return ListItemsResult{}, ErrIndexNotFound
	}

	limit, err := validatePageLimit(in.Limit)
	if err != nil {
		return ListItemsResult{}, err
	}
	if in.Prefix != "" {
		if errMsg := validateOptionalString("prefix", in.Prefix, MaxKeyBytes); errMsg != "" {
			return ListItemsResult{}, newValidationError("prefix", errMsg)
		}
	}

	var afterKey string
	if in.Cursor != "" {
		afterKey, err = decodeListCursor(in.Cursor, itemListCursorResource, prefixCursorScope(in.Prefix))
		if err != nil {
			return ListItemsResult{}, err
		}
	}

	returnMetadata := boolOrDefault(in.ReturnMetadata, true)
	return store.listItems(ctx, bucketRef.ID, indexName, limit, afterKey, in.Prefix, returnMetadata)
}

// DeleteVectors deletes up to MaxBatchDelete keys from indexName idempotently,
// returning the number of deleted items and releasing memory quota for memory buckets.
func (m *Manager) DeleteVectors(ctx context.Context, bucketRef BucketRef, indexName string, keys []string) (int, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return 0, err
	}
	if !ValidateIndexName(indexName) {
		return 0, ErrIndexNotFound
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return 0, err
	}
	if store == nil {
		return 0, ErrIndexNotFound
	}

	uniqueKeys, err := validateKeyBatch(keys, MaxBatchDelete)
	if err != nil {
		return 0, err
	}

	deleted, err := store.deleteVectors(ctx, bucketRef.ID, indexName, uniqueKeys, func(freedBytes int64) {
		if bucketRef.StorageType == storage.StorageMemory && freedBytes > 0 {
			m.releaseMemory(freedBytes)
		}
	})
	if err != nil {
		return 0, err
	}
	m.recordMutation(MutationDelete)
	return deleted, nil
}

// QueryVectors executes a top-K similarity query with optional AWS-aligned
// metadata pre-filtering and max_distance cutoff.
func (m *Manager) QueryVectors(ctx context.Context, bucketRef BucketRef, indexName string, in QueryInput) ([]QueryHit, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return nil, err
	}
	if !ValidateIndexName(indexName) {
		return nil, ErrIndexNotFound
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, ErrIndexNotFound
	}

	hits, metric, err := store.queryVectors(ctx, bucketRef.ID, indexName, in)
	if err != nil {
		return nil, err
	}
	m.recordQuery(metric)
	return hits, nil
}

// BucketHasVectors reports whether any vector index on bucketRef currently holds
// at least one vector item.
func (m *Manager) BucketHasVectors(ctx context.Context, bucketRef BucketRef) (bool, error) {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return false, err
	}
	if !m.HasIndexedBucket(bucketRef) {
		return false, nil
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return false, err
	}
	if store == nil {
		return false, nil
	}
	return store.bucketHasVectors(ctx, bucketRef.ID)
}

// DropBucketIndexes removes all vector indexes owned by bucketRef and releases
// any reserved memory quota for memory buckets.
func (m *Manager) DropBucketIndexes(ctx context.Context, bucketRef BucketRef) error {
	ctx = normalizeCtx(ctx)
	if err := validateBucketRef(bucketRef, false); err != nil {
		return err
	}
	if !m.HasIndexedBucket(bucketRef) {
		return nil
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return err
	}
	if store == nil {
		return nil
	}

	return store.dropBucketIndexes(ctx, bucketRef.ID, func(freedBytes int64) {
		m.clearIndexedBucket(bucketRef)
		if bucketRef.StorageType == storage.StorageMemory && freedBytes > 0 {
			m.releaseMemory(freedBytes)
		}
	})
}

// DeleteByObject removes vectors linked to objectKey across all vector indexes
// on bucketRef. When versionID is non-empty, rows matching
// object_key = ? AND (version_id = ” OR version_id = ?) are deleted; when
// versionID is empty, all rows matching object_key = ? are deleted.
func (m *Manager) DeleteByObject(ctx context.Context, bucketRef BucketRef, objectKey, versionID string) (int, error) {
	ctx = normalizeCtx(ctx)
	if objectKey == "" {
		return 0, nil
	}
	if err := validateBucketRef(bucketRef, false); err != nil {
		return 0, err
	}
	if !m.HasIndexedBucket(bucketRef) {
		return 0, nil
	}

	store, err := m.getStore(bucketRef.StorageType)
	if err != nil {
		return 0, err
	}
	if store == nil {
		return 0, nil
	}

	return store.deleteByObject(ctx, bucketRef.ID, objectKey, versionID, func(freedBytes int64) {
		if bucketRef.StorageType == storage.StorageMemory && freedBytes > 0 {
			m.releaseMemory(freedBytes)
		}
	})
}

// ReconcileBuckets prunes any index in the persistent vectors.sqlite whose
// (bucket_id, bucket_name) pair is absent from or mismatched with validBuckets.
// If persistent vectors.sqlite has not been created/opened, it is a no-op.
func (m *Manager) ReconcileBuckets(ctx context.Context, validBuckets map[int64]string) (ReconcileStats, error) {
	ctx = normalizeCtx(ctx)
	store, err := m.getStore(storage.StorageCAS)
	if err != nil {
		return ReconcileStats{}, err
	}
	if store == nil {
		return ReconcileStats{}, nil
	}

	return store.reconcileBuckets(ctx, validBuckets, func(droppedCounts map[int64]int) {
		m.idxMu.Lock()
		for bktID, dropped := range droppedCounts {
			key := bucketKey{id: bktID, isMemory: false}
			next := m.indexedBuckets[key] - dropped
			if next <= 0 {
				delete(m.indexedBuckets, key)
			} else {
				m.indexedBuckets[key] = next
			}
		}
		m.idxMu.Unlock()
	})
}

// Ping verifies persistent vectors.sqlite responsiveness when opened. If the
// persistent database has not been lazily created, Ping returns nil.
func (m *Manager) Ping(ctx context.Context) error {
	ctx = normalizeCtx(ctx)
	m.storeMu.RLock()
	closed := m.closed
	p := m.persistent
	m.storeMu.RUnlock()

	if p == nil {
		return nil
	}
	if closed {
		return errors.New("vector manager is closed")
	}
	return p.ping(ctx)
}

// Stats returns aggregate index and item counts across opened persistent and
// ephemeral vector stores without lazily creating unopened databases.
func (m *Manager) Stats(ctx context.Context) (GlobalStats, error) {
	ctx = normalizeCtx(ctx)
	m.storeMu.RLock()
	if m.closed {
		m.storeMu.RUnlock()
		return GlobalStats{}, errors.New("vector manager is closed")
	}
	p := m.persistent
	e := m.ephemeral
	m.storeMu.RUnlock()

	var total GlobalStats
	if p != nil {
		ps, err := p.stats(ctx)
		if err != nil {
			return GlobalStats{}, err
		}
		total.Indexes += ps.Indexes
		total.Items += ps.Items
	}
	if e != nil {
		es, err := e.stats(ctx)
		if err != nil {
			return GlobalStats{}, err
		}
		total.Indexes += es.Indexes
		total.Items += es.Items
	}
	return total, nil
}

// Close runs PRAGMA wal_checkpoint(TRUNCATE) on persistent vectors.sqlite (if
// opened), closes both persistent and ephemeral handles, and releases any
// remaining memory quota reservations.
func (m *Manager) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	ctx = normalizeCtx(ctx)

	m.storeMu.Lock()
	if m.closed {
		m.storeMu.Unlock()
		return nil
	}
	m.closed = true
	p := m.persistent
	e := m.ephemeral
	m.storeMu.Unlock()

	var errs []error
	if p != nil {
		if err := p.close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if e != nil {
		if err := e.close(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	m.memMu.Lock()
	rem := m.memReserved
	m.memReserved = 0
	m.memMu.Unlock()
	if rem > 0 && m.cfg.MemoryQuota != nil {
		m.cfg.MemoryQuota.ReleaseVectorMemory(rem)
	}

	return errors.Join(errs...)
}
