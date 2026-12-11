package vectors

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

type fakeMemoryQuota struct {
	mu       sync.Mutex
	limit    int64
	used     int64
	reserves int
	releases int
}

func (q *fakeMemoryQuota) ReserveVectorMemory(deltaBytes int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.limit > 0 && q.used+deltaBytes > q.limit {
		return storage.ErrQuotaExceeded
	}
	q.used += deltaBytes
	q.reserves++
	return nil
}

func (q *fakeMemoryQuota) ReleaseVectorMemory(bytes int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.used -= bytes
	q.releases++
}

func (q *fakeMemoryQuota) Used() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.used
}

type fakeMetrics struct {
	mu             sync.Mutex
	queries        map[string]int
	mutations      map[string]int
	cleanupDropped atomic.Int64
}

func newFakeMetrics() *fakeMetrics {
	return &fakeMetrics{
		queries:   make(map[string]int),
		mutations: make(map[string]int),
	}
}

func (f *fakeMetrics) RecordVectorQuery(metric string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries[metric]++
}

func (f *fakeMetrics) RecordVectorMutation(op string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mutations[op]++
}

func (f *fakeMetrics) IncVectorCleanupDropped() {
	f.cleanupDropped.Add(1)
}

func boolPtr(b bool) *bool          { return &b }
func float64Ptr(f float64) *float64 { return &f }

func newTestManager(t *testing.T, cfg Config) *Manager {
	t.Helper()
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(context.Background()); err != nil {
			t.Errorf("Manager.Close: %v", err)
		}
	})
	return m
}

func TestManagerLazyPersistentCreationAndPragmas(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	vectorsDir := filepath.Join(dir, "vectors")
	dbPath := filepath.Join(vectorsDir, "vectors.sqlite")

	var ensureCalls atomic.Int32
	m := newTestManager(t, Config{
		VectorsDBPath: dbPath,
		EnsureVectorsDir: func() error {
			ensureCalls.Add(1)
			return os.MkdirAll(vectorsDir, 0o700)
		},
	})

	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "media", StorageType: storage.StorageCAS}

	// Read-only and cleanup operations before any persistent index must not create vectors/.
	if err := m.Ping(ctx); err != nil {
		t.Fatalf("Ping on unopened persistent DB: %v", err)
	}
	if stats, err := m.Stats(ctx); err != nil || stats.Indexes != 0 || stats.Items != 0 {
		t.Fatalf("Stats = %+v, err = %v; want zero", stats, err)
	}
	if _, err := m.GetIndex(ctx, bkt, "default"); !errors.Is(err, ErrIndexNotFound) {
		t.Fatalf("GetIndex err = %v, want ErrIndexNotFound", err)
	}
	if list, err := m.ListIndexes(ctx, bkt, ListIndexesInput{}); err != nil || len(list.Items) != 0 {
		t.Fatalf("ListIndexes = %+v, err = %v", list, err)
	}
	if has, err := m.BucketHasVectors(ctx, bkt); err != nil || has {
		t.Fatalf("BucketHasVectors = %v, %v", has, err)
	}
	if err := m.DropBucketIndexes(ctx, bkt); err != nil {
		t.Fatalf("DropBucketIndexes: %v", err)
	}
	if deleted, err := m.DeleteByObject(ctx, bkt, "k", ""); err != nil || deleted != 0 {
		t.Fatalf("DeleteByObject = %d, %v", deleted, err)
	}
	if rs, err := m.ReconcileBuckets(ctx, map[int64]string{}); err != nil || rs.CheckedIndexes != 0 {
		t.Fatalf("ReconcileBuckets = %+v, %v", rs, err)
	}

	// Invalid CreateIndex must fail validation WITHOUT lazily creating vectors/.
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{
		Name:           "default",
		Dimension:      0,
		DistanceMetric: MetricCosine,
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid CreateIndex err = %v, want ErrValidation", err)
	}
	if _, err := os.Stat(vectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("vectors dir should not exist before valid CreateIndex, stat err = %v", err)
	}
	if ensureCalls.Load() != 0 {
		t.Fatalf("EnsureVectorsDir called %d times, want 0", ensureCalls.Load())
	}

	// Valid CreateIndex lazily creates vectors/ and vectors.sqlite with 16 KiB pages + WAL.
	idx, err := m.CreateIndex(ctx, bkt, CreateIndexInput{
		Name:           "default",
		Dimension:      4,
		DistanceMetric: MetricCosine,
	})
	if err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	if idx.DataType != DataTypeFloat32 || idx.IndexMode != IndexModeStandard {
		t.Fatalf("unexpected defaults: %+v", idx)
	}
	if ensureCalls.Load() != 1 {
		t.Fatalf("EnsureVectorsDir called %d times, want 1", ensureCalls.Load())
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("expected vectors.sqlite to exist: %v", err)
	}
	if err := m.Ping(ctx); err != nil {
		t.Fatalf("Ping after open: %v", err)
	}

	// Verify PRAGMA page_size = 16384 and PRAGMA journal_mode = wal.
	var pageSize int
	if err := m.persistent.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		t.Fatalf("PRAGMA page_size: %v", err)
	}
	if pageSize != persistentPageSize {
		t.Fatalf("PRAGMA page_size = %d, want %d", pageSize, persistentPageSize)
	}
	var journalMode string
	if err := m.persistent.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("PRAGMA journal_mode = %q, want wal", journalMode)
	}

	// Close and reopen: existing vectors.sqlite opens on boot and restores HasIndexedBucket.
	if err := m.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := m.Ping(ctx); err == nil {
		t.Fatal("expected Ping to fail after Close on opened persistent DB")
	}

	m2 := newTestManager(t, Config{VectorsDBPath: dbPath})
	if !m2.HasIndexedBucket(bkt) {
		t.Fatal("reopened Manager did not restore HasIndexedBucket")
	}
	got, err := m2.GetIndex(ctx, bkt, "default")
	if err != nil || got.Dimension != 4 {
		t.Fatalf("GetIndex after reopen = %+v, err = %v", got, err)
	}
}

func TestManagerMemoryBucketZeroDiskAndQuota(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	vectorsDir := filepath.Join(dir, "vectors")
	dbPath := filepath.Join(vectorsDir, "vectors.sqlite")

	// Compute exact size of one item so we can set a tight limit allowing 2 items but rejecting 3rd.
	oneItemBytes := estimateItemMemoryBytes(4, "k1", "", "", "", `{"a":1}`)
	quota := &fakeMemoryQuota{limit: oneItemBytes*2 + 64}

	m, err := NewManager(Config{
		VectorsDBPath: dbPath,
		MemoryQuota:   quota,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	memBkt := BucketRef{ID: 10, Name: "dev-mem", StorageType: storage.StorageMemory}

	if _, err := m.CreateIndex(ctx, memBkt, CreateIndexInput{
		Name:           "default",
		Dimension:      4,
		DistanceMetric: MetricCosine,
	}); err != nil {
		t.Fatalf("CreateIndex memory: %v", err)
	}

	// Zero files created on disk for memory bucket.
	if _, err := os.Stat(vectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("memory bucket unexpectedly touched vectorsDir: err=%v", err)
	}

	// Put 2 items within quota.
	n, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: json.RawMessage(`{"a":1}`)},
		{Key: "k2", Vector: []float32{0, 1, 0, 0}, Metadata: json.RawMessage(`{"a":2}`)},
	})
	if err != nil || n != 2 {
		t.Fatalf("PutVectors = %d, %v", n, err)
	}
	usedAfterTwo := quota.Used()
	if usedAfterTwo != oneItemBytes*2 {
		t.Fatalf("quota used = %d, want %d", usedAfterTwo, oneItemBytes*2)
	}

	// 3rd item exceeds memory_max_bytes -> ErrQuotaExceeded, zero mutation, zero leak.
	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "k3", Vector: []float32{0, 0, 1, 0}, Metadata: json.RawMessage(`{"a":3}`)},
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("over-cap PutVectors err = %v, want ErrQuotaExceeded", err)
	}
	if quota.Used() != usedAfterTwo {
		t.Fatalf("quota leaked after ErrQuotaExceeded: got %d, want %d", quota.Used(), usedAfterTwo)
	}
	idx, err := m.GetIndex(ctx, memBkt, "default")
	if err != nil || idx.VectorCount != 2 {
		t.Fatalf("VectorCount after rejected put = %d, err = %v; want 2", idx.VectorCount, err)
	}

	// Re-upsert k1 with larger metadata (+30 bytes) within headroom, then shrink back.
	growMeta := json.RawMessage(`{"a":1,"pad":"01234567890123456789"}`)
	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: growMeta},
	}); err != nil {
		t.Fatalf("grow re-upsert: %v", err)
	}
	grownBytes := estimateItemMemoryBytes(4, "k1", "", "", "", string(growMeta)) + oneItemBytes
	if quota.Used() != grownBytes {
		t.Fatalf("quota after grow = %d, want %d", quota.Used(), grownBytes)
	}
	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: json.RawMessage(`{}`)},
	}); err != nil {
		t.Fatalf("shrink re-upsert: %v", err)
	}
	shrunkBytes := estimateItemMemoryBytes(4, "k1", "", "", "", "{}") + oneItemBytes
	if quota.Used() != shrunkBytes {
		t.Fatalf("quota after shrink = %d, want %d", quota.Used(), shrunkBytes)
	}

	// DeleteVectors releases deleted item memory.
	del, err := m.DeleteVectors(ctx, memBkt, "default", []string{"k1"})
	if err != nil || del != 1 {
		t.Fatalf("DeleteVectors = %d, %v", del, err)
	}
	if quota.Used() != oneItemBytes {
		t.Fatalf("quota after DeleteVectors = %d, want %d", quota.Used(), oneItemBytes)
	}

	// DeleteIndex releases remaining item memory.
	if err := m.DeleteIndex(ctx, memBkt, "default"); err != nil {
		t.Fatalf("DeleteIndex: %v", err)
	}
	if quota.Used() != 0 {
		t.Fatalf("quota after DeleteIndex = %d, want 0", quota.Used())
	}

	// Re-create, put with object_key, test DeleteByObject and Close release.
	if _, err := m.CreateIndex(ctx, memBkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("re-create: %v", err)
	}
	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "obj-a", Vector: []float32{1, 0, 0, 0}, ObjectKey: "a.txt"},
		{Key: "obj-b", Vector: []float32{0, 1, 0, 0}, ObjectKey: "b.txt"},
	}); err != nil {
		t.Fatalf("PutVectors: %v", err)
	}
	if del, err := m.DeleteByObject(ctx, memBkt, "a.txt", ""); err != nil || del != 1 {
		t.Fatalf("DeleteByObject = %d, %v", del, err)
	}
	if quota.Used() <= 0 {
		t.Fatalf("expected remaining quota for obj-b, got %d", quota.Used())
	}
	if err := m.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if quota.Used() != 0 {
		t.Fatalf("quota after Close = %d, want 0", quota.Used())
	}
	if _, err := os.Stat(vectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("memory bucket still must have created zero files, stat err=%v", err)
	}

	// Fresh Manager after restart has zero memory indexes.
	m2 := newTestManager(t, Config{VectorsDBPath: dbPath})
	if _, err := m2.GetIndex(ctx, memBkt, "default"); !errors.Is(err, ErrIndexNotFound) {
		t.Fatalf("after restart memory index should be gone, got %v", err)
	}
}

func TestManagerCosineAndEuclideanExactDistancesAndMaxDistance(t *testing.T) {
	t.Parallel()

	met := newFakeMetrics()
	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
		Metrics:       met,
	})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "docs", StorageType: storage.StorageCAS}

	// Create two distinct indexes on the same bucket + verify duplicate conflict.
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 3, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex cosine: %v", err)
	}
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "euclid", Dimension: 3, DistanceMetric: MetricEuclidean}); err != nil {
		t.Fatalf("CreateIndex euclidean: %v", err)
	}
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 3, DistanceMetric: MetricCosine}); !errors.Is(err, ErrIndexAlreadyExists) {
		t.Fatalf("duplicate CreateIndex err = %v, want ErrIndexAlreadyExists", err)
	}

	// Cosine vectors: angle 0° (d=0), 45° (d=1-sqrt(2)/2 ≈ 0.29289), 90° (d=1), 180° (d=2).
	if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
		{Key: "same", Vector: []float32{2, 0, 0}, Metadata: json.RawMessage(`{"tag":"a"}`)},
		{Key: "deg45", Vector: []float32{1, 1, 0}, Metadata: json.RawMessage(`{"tag":"b"}`)},
		{Key: "ortho", Vector: []float32{0, 1, 0}, Metadata: json.RawMessage(`{"tag":"c"}`)},
		{Key: "opp", Vector: []float32{-1, 0, 0}, Metadata: json.RawMessage(`{"tag":"d"}`)},
	}); err != nil {
		t.Fatalf("PutVectors cosine: %v", err)
	}

	hits, err := m.QueryVectors(ctx, bkt, "default", QueryInput{
		Vector:       []float32{1, 0, 0},
		TopK:         10,
		ReturnVector: true,
	})
	if err != nil {
		t.Fatalf("QueryVectors cosine: %v", err)
	}
	if len(hits) != 4 {
		t.Fatalf("len(hits) = %d, want 4", len(hits))
	}
	wantCos := []struct {
		key  string
		dist float64
	}{
		{"same", 0.0},
		{"deg45", 1.0 - math.Sqrt2/2.0},
		{"ortho", 1.0},
		{"opp", 2.0},
	}
	for i, w := range wantCos {
		if hits[i].Key != w.key {
			t.Fatalf("hit[%d].Key = %q, want %q", i, hits[i].Key, w.key)
		}
		if hits[i].Distance == nil || math.Abs(*hits[i].Distance-w.dist) > 1e-5 {
			t.Fatalf("hit[%d] (%s) dist = %v, want %v", i, w.key, hits[i].Distance, w.dist)
		}
		if len(hits[i].Vector) != 3 {
			t.Fatalf("hit[%d].Vector not hydrated: %v", i, hits[i].Vector)
		}
	}

	// Ensure 0.0 distance marshals explicitly as "distance":0 in JSON.
	rawHit, err := json.Marshal(hits[0])
	if err != nil {
		t.Fatalf("marshal hit: %v", err)
	}
	if !json.Valid(rawHit) || !containsSubstr(string(rawHit), `"distance":0`) {
		t.Fatalf("expected explicit distance:0 in %s", string(rawHit))
	}

	// Test max_distance cutoff on cosine (0.5 keeps same + deg45 only).
	cutoffHits, err := m.QueryVectors(ctx, bkt, "default", QueryInput{
		Vector:         []float32{1, 0, 0},
		TopK:           10,
		MaxDistance:    float64Ptr(0.5),
		ReturnDistance: boolPtr(false),
		ReturnMetadata: boolPtr(false),
	})
	if err != nil {
		t.Fatalf("QueryVectors cutoff: %v", err)
	}
	if len(cutoffHits) != 2 || cutoffHits[0].Key != "same" || cutoffHits[1].Key != "deg45" {
		t.Fatalf("cutoff hits = %+v, want [same deg45]", cutoffHits)
	}
	if cutoffHits[0].Distance != nil || len(cutoffHits[0].Metadata) != 0 {
		t.Fatalf("expected distance and metadata omitted: %+v", cutoffHits[0])
	}

	// Cosine rejects max_distance > 2.
	if _, err := m.QueryVectors(ctx, bkt, "default", QueryInput{
		Vector:      []float32{1, 0, 0},
		MaxDistance: float64Ptr(2.1),
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("cosine max_distance=2.1 err = %v, want ErrValidation", err)
	}

	// Euclidean distances (including zero vector and max_distance > 2).
	if _, err := m.PutVectors(ctx, bkt, "euclid", []VectorInput{
		{Key: "origin", Vector: []float32{0, 0, 0}},
		{Key: "tri345", Vector: []float32{3, 4, 0}},
		{Key: "far", Vector: []float32{10, 0, 0}},
	}); err != nil {
		t.Fatalf("PutVectors euclidean: %v", err)
	}

	eHits, err := m.QueryVectors(ctx, bkt, "euclid", QueryInput{
		Vector:      []float32{0, 0, 0},
		TopK:        10,
		MaxDistance: float64Ptr(6.0),
	})
	if err != nil {
		t.Fatalf("QueryVectors euclidean: %v", err)
	}
	if len(eHits) != 2 || eHits[0].Key != "origin" || eHits[1].Key != "tri345" {
		t.Fatalf("euclidean hits = %+v, want [origin tri345]", eHits)
	}
	if math.Abs(*eHits[0].Distance-0.0) > 1e-5 || math.Abs(*eHits[1].Distance-5.0) > 1e-5 {
		t.Fatalf("euclidean distances = (%v, %v), want (0, 5)", *eHits[0].Distance, *eHits[1].Distance)
	}

	// Verify bounded metrics recorded.
	met.mu.Lock()
	defer met.mu.Unlock()
	if met.queries[MetricCosine] != 2 || met.queries[MetricEuclidean] != 1 {
		t.Fatalf("query metrics = %v", met.queries)
	}
	if met.mutations[MutationCreateIndex] != 2 || met.mutations[MutationPut] != 2 {
		t.Fatalf("mutation metrics = %v", met.mutations)
	}
}

func TestManagerAtomicPutRollbackAndUpsertReplace(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "atomic", StorageType: storage.StorageCAS}

	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 3, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}

	// Item 0 valid, item 1 invalid (zero-norm cosine) -> whole batch rejected, 0 rows inserted.
	if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
		{Key: "valid-1", Vector: []float32{1, 0, 0}},
		{Key: "bad-zero", Vector: []float32{0, 0, 0}},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("atomic rollback err = %v, want ErrValidation", err)
	}
	idx, err := m.GetIndex(ctx, bkt, "default")
	if err != nil || idx.VectorCount != 0 {
		t.Fatalf("VectorCount after rolled-back batch = %d, err = %v; want 0", idx.VectorCount, err)
	}

	// Upsert doc-1#0 with vector A, then replace atomically with vector B.
	if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
		{Key: "doc-1#0", Vector: []float32{1, 0, 0}, Metadata: json.RawMessage(`{"rev":1}`), ObjectKey: "doc.pdf", VersionID: "v1"},
	}); err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
		{Key: "doc-1#0", Vector: []float32{0, 1, 0}, Metadata: json.RawMessage(`{"rev":2}`), ObjectKey: "doc.pdf", VersionID: "v2"},
	}); err != nil {
		t.Fatalf("replace upsert: %v", err)
	}

	idx, err = m.GetIndex(ctx, bkt, "default")
	if err != nil || idx.VectorCount != 1 {
		t.Fatalf("VectorCount after replace = %d, err = %v; want 1", idx.VectorCount, err)
	}

	got, err := m.GetVectors(ctx, bkt, "default", GetVectorsInput{
		Keys:         []string{"doc-1#0", "missing-key"},
		ReturnVector: true,
	})
	if err != nil || len(got) != 1 {
		t.Fatalf("GetVectors = %+v, err = %v", got, err)
	}
	if string(got[0].Metadata) != `{"rev":2}` || got[0].VersionID != "v2" || got[0].Vector[1] != 1 {
		t.Fatalf("replaced item mismatch: %+v", got[0])
	}

	// Query near vector B returns distance 0.
	hits, err := m.QueryVectors(ctx, bkt, "default", QueryInput{Vector: []float32{0, 1, 0}, TopK: 5})
	if err != nil || len(hits) != 1 || math.Abs(*hits[0].Distance) > 1e-5 || string(hits[0].Metadata) != `{"rev":2}` {
		t.Fatalf("query after replace = %+v, err = %v", hits, err)
	}
}

func TestManagerAdaptivePreFilterSelectiveAndBroad(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "search", StorageType: storage.StorageCAS}

	t.Run("selective filter with non_filterable_metadata_keys", func(t *testing.T) {
		if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{
			Name:                      "selective",
			Dimension:                 3,
			DistanceMetric:            MetricCosine,
			NonFilterableMetadataKeys: []string{"raw_text"},
		}); err != nil {
			t.Fatalf("CreateIndex: %v", err)
		}

		// 200 vectors: only 5 match {"category":"tax","approved":true,"path":{$startsWith:"2026/"}}.
		batch := make([]VectorInput, 0, 200)
		for i := range 200 {
			var meta string
			var vec []float32
			switch {
			case i < 5:
				// Further from [1,0,0] than the distractors so post-filtering would fail!
				angle := float64(i+1) * 0.2
				vec = []float32{float32(math.Cos(angle)), float32(math.Sin(angle)), 0}
				meta = fmt.Sprintf(`{"category":"tax","approved":true,"path":"2026/doc-%d.pdf","raw_text":"secret-%d"}`, i, i)
			case i == 5:
				// Int 1 instead of bool true (must be excluded!).
				vec = []float32{1, 0, 0}
				meta = `{"category":"tax","approved":1,"path":"2026/int-approved.pdf"}`
			case i == 6:
				// Underscore instead of slash (must be excluded!).
				vec = []float32{1, 0, 0}
				meta = `{"category":"tax","approved":true,"path":"2026_other.pdf"}`
			default:
				// Very close to [1,0,0] but wrong category.
				vec = []float32{1, 0.001 * float32(i), 0}
				meta = `{"category":"other","approved":true,"path":"2026/other.pdf"}`
			}
			batch = append(batch, VectorInput{
				Key:      fmt.Sprintf("item-%03d", i),
				Vector:   vec,
				Metadata: json.RawMessage(meta),
			})
		}
		if _, err := m.PutVectors(ctx, bkt, "selective", batch); err != nil {
			t.Fatalf("PutVectors: %v", err)
		}

		// Filtering on non-filterable key must return 422 ErrValidation.
		if _, err := m.QueryVectors(ctx, bkt, "selective", QueryInput{
			Vector: []float32{1, 0, 0},
			Filter: json.RawMessage(`{"raw_text": "secret-0"}`),
		}); !errors.Is(err, ErrValidation) {
			t.Fatalf("non-filterable query err = %v, want ErrValidation", err)
		}

		// Selective pre-filter must return all 5 matching items in ascending distance order,
		// still returning raw_text in metadata!
		hits, err := m.QueryVectors(ctx, bkt, "selective", QueryInput{
			Vector:       []float32{1, 0, 0},
			TopK:         10,
			Filter:       json.RawMessage(`{"$and":[{"category":"tax"},{"approved":true},{"path":{"$startsWith":"2026/"}}]}`),
			ReturnVector: true,
		})
		if err != nil {
			t.Fatalf("selective QueryVectors: %v", err)
		}
		if len(hits) != 5 {
			t.Fatalf("len(hits) = %d, want 5", len(hits))
		}
		for i, h := range hits {
			wantKey := fmt.Sprintf("item-%03d", i)
			if h.Key != wantKey {
				t.Fatalf("hit[%d].Key = %q, want %q", i, h.Key, wantKey)
			}
			if !containsSubstr(string(h.Metadata), fmt.Sprintf(`"raw_text":"secret-%d"`, i)) {
				t.Fatalf("hit[%d] missing raw_text in metadata: %s", i, string(h.Metadata))
			}
			if len(h.Vector) != 3 {
				t.Fatalf("hit[%d] missing vector", i)
			}
		}
	})

	t.Run("broad filter (>2000 candidates and >20%) strictly pre-filters on vec0", func(t *testing.T) {
		if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{
			Name:           "broad-cos",
			Dimension:      4,
			DistanceMetric: MetricCosine,
		}); err != nil {
			t.Fatalf("CreateIndex broad-cos: %v", err)
		}

		// 2,500 vectors:
		// - 100 ineligible vectors at angle ~0 (distance ~0 from [1,0,0,0])
		// - 2,400 eligible vectors (96% > 20% and > 2000 -> forces runBroadFilteredKNN!)
		//   at angles from 0.2 to 1.5 rad.
		// If vec0 ever post-filtered after top-10, 0 eligible items would be returned!
		const total = 2500
		const ineligible = 100
		for start := 0; start < total; start += MaxBatchPut {
			end := min(start+MaxBatchPut, total)
			batch := make([]VectorInput, 0, end-start)
			for i := start; i < end; i++ {
				if i < ineligible {
					angle := float64(i) * 0.0001
					batch = append(batch, VectorInput{
						Key:      fmt.Sprintf("ineligible-%04d", i),
						Vector:   []float32{float32(math.Cos(angle)), float32(math.Sin(angle)), 0, 0},
						Metadata: json.RawMessage(`{"eligible":false}`),
					})
				} else {
					rank := i - ineligible
					angle := 0.2 + float64(rank)*0.0005
					batch = append(batch, VectorInput{
						Key:      fmt.Sprintf("eligible-%04d", rank),
						Vector:   []float32{float32(math.Cos(angle)), float32(math.Sin(angle)), 0, 0},
						Metadata: json.RawMessage(`{"eligible":true}`),
					})
				}
			}
			if _, err := m.PutVectors(ctx, bkt, "broad-cos", batch); err != nil {
				t.Fatalf("PutVectors batch %d: %v", start, err)
			}
		}

		hits, err := m.QueryVectors(ctx, bkt, "broad-cos", QueryInput{
			Vector:       []float32{1, 0, 0, 0},
			TopK:         10,
			Filter:       json.RawMessage(`{"eligible":true}`),
			ReturnVector: true,
		})
		if err != nil {
			t.Fatalf("broad QueryVectors: %v", err)
		}
		if len(hits) != 10 {
			t.Fatalf("broad pre-filter returned %d hits, want 10 (must not post-filter!)", len(hits))
		}
		for i, h := range hits {
			wantKey := fmt.Sprintf("eligible-%04d", i)
			if h.Key != wantKey {
				t.Fatalf("broad hit[%d].Key = %q, want %q", i, h.Key, wantKey)
			}
			wantDist := 1.0 - math.Cos(0.2+float64(i)*0.0005)
			if h.Distance == nil || math.Abs(*h.Distance-wantDist) > 1e-4 {
				t.Fatalf("broad hit[%d] dist = %v, want ~%v", i, h.Distance, wantDist)
			}
			if len(h.Vector) != 4 {
				t.Fatalf("broad hit[%d] vector not hydrated", i)
			}
		}
	})
}

func TestManagerPaginationIndexesAndItems(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "page-bkt", StorageType: storage.StorageCAS}

	// Create 5 indexes out of order, verify ListIndexes returns alphabetical pages.
	names := []string{"zeta", "alpha", "delta", "beta", "gamma"}
	for _, name := range names {
		if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: name, Dimension: 2, DistanceMetric: MetricEuclidean}); err != nil {
			t.Fatalf("CreateIndex %s: %v", name, err)
		}
	}

	var gotNames []string
	cursor := ""
	pages := 0
	for {
		res, err := m.ListIndexes(ctx, bkt, ListIndexesInput{Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatalf("ListIndexes page %d: %v", pages, err)
		}
		pages++
		for _, idx := range res.Items {
			gotNames = append(gotNames, idx.Name)
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	if pages != 3 || !slices.Equal(gotNames, []string{"alpha", "beta", "delta", "gamma", "zeta"}) {
		t.Fatalf("ListIndexes pages=%d names=%v", pages, gotNames)
	}

	// Reject malformed cursor and bad limit.
	if _, err := m.ListIndexes(ctx, bkt, ListIndexesInput{Cursor: "not-valid-cursor"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("bad cursor err = %v, want ErrValidation", err)
	}
	if _, err := m.ListIndexes(ctx, bkt, ListIndexesInput{Limit: MaxPageLimit + 1}); !errors.Is(err, ErrValidation) {
		t.Fatalf("bad limit err = %v, want ErrValidation", err)
	}

	// Paginate ListItems with literal prefix matching (% and _ treated literally).
	if _, err := m.PutVectors(ctx, bkt, "alpha", []VectorInput{
		{Key: "2026/a", Vector: []float32{1, 0}, Metadata: json.RawMessage(`{"n":1}`)},
		{Key: "2026/b", Vector: []float32{1, 1}, Metadata: json.RawMessage(`{"n":2}`)},
		{Key: "2026/c", Vector: []float32{1, 2}, Metadata: json.RawMessage(`{"n":3}`)},
		{Key: "2026%lit", Vector: []float32{2, 0}},
		{Key: "2026_lit", Vector: []float32{3, 0}},
		{Key: "other/1", Vector: []float32{4, 0}},
	}); err != nil {
		t.Fatalf("PutVectors: %v", err)
	}

	var prefKeys []string
	var savedCursor string
	cursor = ""
	for {
		res, err := m.ListItems(ctx, bkt, "alpha", ListItemsInput{
			Limit:          2,
			Cursor:         cursor,
			Prefix:         "2026/",
			ReturnMetadata: boolPtr(false),
		})
		if err != nil {
			t.Fatalf("ListItems: %v", err)
		}
		for _, item := range res.Items {
			if len(item.Metadata) != 0 {
				t.Fatalf("expected metadata omitted when return_metadata=false, got %s", item.Metadata)
			}
			prefKeys = append(prefKeys, item.Key)
		}
		if res.NextCursor == "" {
			break
		}
		savedCursor = res.NextCursor
		cursor = res.NextCursor
	}
	if !slices.Equal(prefKeys, []string{"2026/a", "2026/b", "2026/c"}) {
		t.Fatalf("ListItems prefix 2026/ => %v", prefKeys)
	}

	// Reusing cursor from prefix "2026/" with different prefix "2026%" must fail with ErrValidation.
	if _, err := m.ListItems(ctx, bkt, "alpha", ListItemsInput{
		Limit:  2,
		Cursor: savedCursor,
		Prefix: "2026%",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("mismatched prefix cursor err = %v, want ErrValidation", err)
	}

	// Literal % and _ prefixes match strictly.
	pctRes, err := m.ListItems(ctx, bkt, "alpha", ListItemsInput{Prefix: "2026%"})
	if err != nil || len(pctRes.Items) != 1 || pctRes.Items[0].Key != "2026%lit" {
		t.Fatalf("prefix 2026%% => %+v, err=%v", pctRes, err)
	}
	usRes, err := m.ListItems(ctx, bkt, "alpha", ListItemsInput{Prefix: "2026_"})
	if err != nil || len(usRes.Items) != 1 || usRes.Items[0].Key != "2026_lit" {
		t.Fatalf("prefix 2026_ => %+v, err=%v", usRes, err)
	}
}

func TestManagerDiskFloorGuardAllowsQueriesAndDeletes(t *testing.T) {
	t.Parallel()

	var blockDisk atomic.Bool
	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
		DiskFloorChecker: func(int64) error {
			if blockDisk.Load() {
				return storage.ErrInsufficientStorage
			}
			return nil
		},
	})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "floor-bkt", StorageType: storage.StorageFiletree}

	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
		{Key: "k1", Vector: []float32{1, 0}},
	}); err != nil {
		t.Fatalf("initial PutVectors: %v", err)
	}

	blockDisk.Store(true)
	if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
		{Key: "k2", Vector: []float32{0, 1}},
	}); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("disk floor PutVectors err = %v, want ErrInsufficientStorage", err)
	}

	// Queries and deletes continue working below disk floor.
	if hits, err := m.QueryVectors(ctx, bkt, "default", QueryInput{Vector: []float32{1, 0}}); err != nil || len(hits) != 1 {
		t.Fatalf("QueryVectors below floor = %+v, %v", hits, err)
	}
	if del, err := m.DeleteVectors(ctx, bkt, "default", []string{"k1"}); err != nil || del != 1 {
		t.Fatalf("DeleteVectors below floor = %d, %v", del, err)
	}
}

func TestManagerBucketLifecycleDeleteByObjectAndReconcile(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	ctx := context.Background()
	b1 := BucketRef{ID: 1, Name: "surviving", StorageType: storage.StorageCAS}
	b2 := BucketRef{ID: 2, Name: "orphan", StorageType: storage.StorageCAS}
	b3 := BucketRef{ID: 3, Name: "renamed-old", StorageType: storage.StorageCAS}

	for _, b := range []BucketRef{b1, b2, b3} {
		if _, err := m.CreateIndex(ctx, b, CreateIndexInput{Name: "default", Dimension: 2, DistanceMetric: MetricCosine}); err != nil {
			t.Fatalf("CreateIndex %s: %v", b.Name, err)
		}
	}
	if _, err := m.CreateIndex(ctx, b1, CreateIndexInput{Name: "second", Dimension: 2, DistanceMetric: MetricEuclidean}); err != nil {
		t.Fatalf("CreateIndex second: %v", err)
	}

	// Empty indexes -> BucketHasVectors is false.
	if has, err := m.BucketHasVectors(ctx, b1); err != nil || has {
		t.Fatalf("empty BucketHasVectors = %v, %v; want false", has, err)
	}

	// Populate b1 across both indexes with versioned, unversioned, and unlinked vectors.
	if _, err := m.PutVectors(ctx, b1, "default", []VectorInput{
		{Key: "rep-unver", Vector: []float32{1, 0}, ObjectKey: "report.pdf"},
		{Key: "rep-v1", Vector: []float32{1, 0.1}, ObjectKey: "report.pdf", VersionID: "v1"},
		{Key: "rep-v2", Vector: []float32{1, 0.2}, ObjectKey: "report.pdf", VersionID: "v2"},
		{Key: "other-obj", Vector: []float32{0, 1}, ObjectKey: "other.pdf", VersionID: "v1"},
		{Key: "unlinked", Vector: []float32{0.5, 0.5}},
	}); err != nil {
		t.Fatalf("PutVectors b1 default: %v", err)
	}
	if _, err := m.PutVectors(ctx, b1, "second", []VectorInput{
		{Key: "s-rep-v1", Vector: []float32{1, 0}, ObjectKey: "report.pdf", VersionID: "v1"},
	}); err != nil {
		t.Fatalf("PutVectors b1 second: %v", err)
	}

	if has, err := m.BucketHasVectors(ctx, b1); err != nil || !has {
		t.Fatalf("populated BucketHasVectors = %v, %v; want true", has, err)
	}

	// Versioned delete for (report.pdf, v1): removes rep-unver, rep-v1, and s-rep-v1 (3 total);
	// preserves rep-v2, other-obj, and unlinked!
	deleted, err := m.DeleteByObject(ctx, b1, "report.pdf", "v1")
	if err != nil || deleted != 3 {
		t.Fatalf("versioned DeleteByObject = %d, %v; want 3", deleted, err)
	}
	rem, err := m.ListItems(ctx, b1, "default", ListItemsInput{})
	if err != nil || len(rem.Items) != 3 {
		t.Fatalf("remaining after versioned delete = %+v, %v", rem, err)
	}
	if rem.Items[0].Key != "other-obj" || rem.Items[1].Key != "rep-v2" || rem.Items[2].Key != "unlinked" {
		t.Fatalf("unexpected remaining keys: %+v", rem.Items)
	}

	// Unversioned delete for (report.pdf, ""): removes rep-v2; preserves other-obj and unlinked!
	deleted, err = m.DeleteByObject(ctx, b1, "report.pdf", "")
	if err != nil || deleted != 1 {
		t.Fatalf("unversioned DeleteByObject = %d, %v; want 1", deleted, err)
	}

	// ReconcileBuckets: b1 survives, b2 absent, b3 name mismatched ("renamed-new").
	rs, err := m.ReconcileBuckets(ctx, map[int64]string{
		1: "surviving",
		3: "renamed-new",
	})
	if err != nil {
		t.Fatalf("ReconcileBuckets: %v", err)
	}
	if rs.CheckedIndexes != 4 || rs.PreservedIndexes != 2 || rs.DroppedIndexes != 2 || rs.DroppedBuckets != 2 {
		t.Fatalf("ReconcileStats = %+v, want {4 2 2 2}", rs)
	}
	if m.HasIndexedBucket(b2) || m.HasIndexedBucket(b3) || !m.HasIndexedBucket(b1) {
		t.Fatalf("indexed buckets not updated after reconcile: b1=%v b2=%v b3=%v",
			m.HasIndexedBucket(b1), m.HasIndexedBucket(b2), m.HasIndexedBucket(b3))
	}

	// GlobalStats reflects surviving 2 indexes and 2 remaining items.
	gs, err := m.Stats(ctx)
	if err != nil || gs.Indexes != 2 || gs.Items != 2 {
		t.Fatalf("Stats = %+v, err=%v; want {2 2}", gs, err)
	}

	// DropBucketIndexes drops all b1 indexes.
	if err := m.DropBucketIndexes(ctx, b1); err != nil {
		t.Fatalf("DropBucketIndexes: %v", err)
	}
	if m.HasIndexedBucket(b1) {
		t.Fatal("HasIndexedBucket(b1) still true after DropBucketIndexes")
	}
	if gs, err := m.Stats(ctx); err != nil || gs.Indexes != 0 || gs.Items != 0 {
		t.Fatalf("Stats after DropBucketIndexes = %+v, err=%v; want {0 0}", gs, err)
	}
}

func TestManagerCloseWALCheckpointTruncate(t *testing.T) {
	t.Parallel()

	srcDir := t.TempDir()
	dbPath := filepath.Join(srcDir, "vectors", "vectors.sqlite")
	m, err := NewManager(Config{VectorsDBPath: dbPath})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	bkt := BucketRef{ID: 7, Name: "durable", StorageType: storage.StorageCAS}
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 3, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
		{Key: "v1", Vector: []float32{1, 0, 0}, Metadata: json.RawMessage(`{"durable":true}`)},
		{Key: "v2", Vector: []float32{0, 1, 0}, Metadata: json.RawMessage(`{"durable":true}`)},
	}); err != nil {
		t.Fatalf("PutVectors: %v", err)
	}

	if err := m.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Copy ONLY vectors.sqlite (no -wal/-shm sidecars) to an isolated directory.
	dstDir := t.TempDir()
	copiedPath := filepath.Join(dstDir, "vectors.sqlite")
	copyFile(t, dbPath, copiedPath)

	// Open with a fresh Manager and verify all committed data survived without WAL sidecars.
	m2 := newTestManager(t, Config{VectorsDBPath: copiedPath})
	idx, err := m2.GetIndex(ctx, bkt, "default")
	if err != nil || idx.VectorCount != 2 {
		t.Fatalf("reopened GetIndex = %+v, err=%v; want count=2", idx, err)
	}
	hits, err := m2.QueryVectors(ctx, bkt, "default", QueryInput{Vector: []float32{1, 0, 0}, TopK: 2})
	if err != nil || len(hits) != 2 || hits[0].Key != "v1" {
		t.Fatalf("reopened QueryVectors = %+v, err=%v", hits, err)
	}

	// Verify standalone SQLite integrity_check passes.
	rawDB, err := sql.Open("sqlite", copiedPath)
	if err != nil {
		t.Fatalf("sql.Open copy: %v", err)
	}
	defer func() { _ = rawDB.Close() }()
	var check string
	if err := rawDB.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
		t.Fatalf("PRAGMA integrity_check = %q, err=%v", check, err)
	}
}

func TestManagerConcurrentReadsAndWrites(t *testing.T) {
	t.Parallel()

	for _, st := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(st), func(t *testing.T) {
			m := newTestManager(t, Config{
				VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
			})
			ctx := context.Background()
			bkt := BucketRef{ID: 1, Name: "conc", StorageType: st}
			if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
				t.Fatalf("CreateIndex: %v", err)
			}

			var wg sync.WaitGroup
			errCh := make(chan error, 16)

			for w := range 6 {
				wg.Go(func() {
					for i := range 10 {
						_, err := m.PutVectors(ctx, bkt, "default", []VectorInput{{
							Key:      fmt.Sprintf("w%d-k%d", w, i),
							Vector:   []float32{1, float32(w + 1), float32(i + 1), 0},
							Metadata: json.RawMessage(fmt.Sprintf(`{"worker":%d}`, w)),
						}})
						if err != nil {
							errCh <- err
							return
						}
					}
				})
			}
			for range 4 {
				wg.Go(func() {
					for range 15 {
						if _, err := m.QueryVectors(ctx, bkt, "default", QueryInput{
							Vector: []float32{1, 1, 1, 0},
							TopK:   5,
						}); err != nil {
							errCh <- err
							return
						}
					}
				})
			}

			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatalf("concurrent error: %v", err)
			}

			idx, err := m.GetIndex(ctx, bkt, "default")
			if err != nil || idx.VectorCount != 60 {
				t.Fatalf("VectorCount = %d, err=%v; want 60", idx.VectorCount, err)
			}
		})
	}
}

func TestManagerEdgeCasesEmptyQueriesBoundsStatsAndDeleteIndex(t *testing.T) {
	t.Parallel()

	// NewManager rejects a directory passed as VectorsDBPath.
	if _, err := NewManager(Config{VectorsDBPath: t.TempDir()}); err == nil {
		t.Fatal("expected error when VectorsDBPath is a directory")
	}

	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	ctx := context.Background()
	casBkt := BucketRef{ID: 1, Name: "cas-bkt", StorageType: storage.StorageCAS}
	memBkt := BucketRef{ID: 2, Name: "mem-bkt", StorageType: storage.StorageMemory}

	if _, err := m.CreateIndex(ctx, casBkt, CreateIndexInput{Name: "default", Dimension: 3, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex cas: %v", err)
	}
	if _, err := m.CreateIndex(ctx, memBkt, CreateIndexInput{Name: "default", Dimension: 3, DistanceMetric: MetricEuclidean}); err != nil {
		t.Fatalf("CreateIndex mem: %v", err)
	}

	// Empty index queries (unfiltered + filtered) return non-nil empty slice cleanly.
	hits, err := m.QueryVectors(ctx, casBkt, "default", QueryInput{Vector: []float32{1, 0, 0}})
	if err != nil || hits == nil || len(hits) != 0 {
		t.Fatalf("empty unfiltered query = %#v, err=%v", hits, err)
	}
	hits, err = m.QueryVectors(ctx, casBkt, "default", QueryInput{
		Vector: []float32{1, 0, 0},
		Filter: json.RawMessage(`{"tag":"missing"}`),
	})
	if err != nil || hits == nil || len(hits) != 0 {
		t.Fatalf("empty filtered query = %#v, err=%v", hits, err)
	}

	// Put items in both persistent and memory stores and check combined Stats.
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{
		{Key: "a", Vector: []float32{1, 0, 0}, Metadata: json.RawMessage(`{"k":1}`)},
		{Key: "b", Vector: []float32{0, 1, 0}, Metadata: json.RawMessage(`{"k":2}`)},
	}); err != nil {
		t.Fatalf("PutVectors cas: %v", err)
	}
	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "m1", Vector: []float32{1, 2, 3}},
	}); err != nil {
		t.Fatalf("PutVectors mem: %v", err)
	}
	gs, err := m.Stats(ctx)
	if err != nil || gs.Indexes != 2 || gs.Items != 3 {
		t.Fatalf("combined Stats = %+v, err=%v; want {2 3}", gs, err)
	}

	// GetVectors deduplicates keys, omits missing, respects ReturnMetadata=false, and enforces bounds.
	got, err := m.GetVectors(ctx, casBkt, "default", GetVectorsInput{
		Keys:           []string{"b", "a", "a", "nope"},
		ReturnMetadata: boolPtr(false),
	})
	if err != nil || len(got) != 2 || got[0].Key != "a" || got[1].Key != "b" || len(got[0].Metadata) != 0 {
		t.Fatalf("GetVectors = %+v, err=%v", got, err)
	}
	tooManyKeys := make([]string, MaxBatchGet+1)
	for i := range tooManyKeys {
		tooManyKeys[i] = fmt.Sprintf("k-%d", i)
	}
	if _, err := m.GetVectors(ctx, casBkt, "default", GetVectorsInput{Keys: tooManyKeys}); !errors.Is(err, ErrValidation) {
		t.Fatalf("GetVectors >100 err = %v, want ErrValidation", err)
	}
	if _, err := m.GetVectors(ctx, casBkt, "default", GetVectorsInput{Keys: nil}); !errors.Is(err, ErrValidation) {
		t.Fatalf("GetVectors 0 err = %v, want ErrValidation", err)
	}

	// DeleteVectors enforces bounds and handles missing keys idempotently.
	if _, err := m.DeleteVectors(ctx, casBkt, "default", tooManyKeys); !errors.Is(err, ErrValidation) {
		t.Fatalf("DeleteVectors >100 err = %v, want ErrValidation", err)
	}
	if del, err := m.DeleteVectors(ctx, casBkt, "default", []string{"nonexistent"}); err != nil || del != 0 {
		t.Fatalf("DeleteVectors missing = %d, err=%v", del, err)
	}

	// DeleteIndex removes tables and subsequent ops return ErrIndexNotFound.
	if err := m.DeleteIndex(ctx, casBkt, "default"); err != nil {
		t.Fatalf("DeleteIndex: %v", err)
	}
	if _, err := m.GetIndex(ctx, casBkt, "default"); !errors.Is(err, ErrIndexNotFound) {
		t.Fatalf("GetIndex after delete = %v, want ErrIndexNotFound", err)
	}
	if _, err := m.QueryVectors(ctx, casBkt, "default", QueryInput{Vector: []float32{1, 0, 0}}); !errors.Is(err, ErrIndexNotFound) {
		t.Fatalf("QueryVectors after delete = %v, want ErrIndexNotFound", err)
	}
	if err := m.DeleteIndex(ctx, casBkt, "default"); !errors.Is(err, ErrIndexNotFound) {
		t.Fatalf("second DeleteIndex = %v, want ErrIndexNotFound", err)
	}
}

func TestManagerDiskFloorNetDeltaAndCreateIndex(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	vectorsDir := filepath.Join(dir, "vectors")
	dbPath := filepath.Join(vectorsDir, "vectors.sqlite")

	var mu sync.Mutex
	floor := int64(1000)
	free := int64(1000 + minIndexCreationDiskBytes - 1) // 1 byte short for CreateIndex
	var requested []int64

	diskFloor := func(additionalBytes int64) error {
		mu.Lock()
		defer mu.Unlock()
		requested = append(requested, additionalBytes)
		if free <= floor || (additionalBytes > 0 && additionalBytes > free-floor) {
			return storage.ErrInsufficientStorage
		}
		return nil
	}

	m := newTestManager(t, Config{
		VectorsDBPath: dbPath,
		EnsureVectorsDir: func() error {
			return os.MkdirAll(vectorsDir, 0o700)
		},
		DiskFloorChecker: diskFloor,
	})

	ctx := context.Background()
	casBkt := BucketRef{ID: 1, Name: "docs", StorageType: storage.StorageCAS}
	memBkt := BucketRef{ID: 2, Name: "mem", StorageType: storage.StorageMemory}

	// Persistent CreateIndex fails with 507 when headroom < minIndexCreationDiskBytes
	// AND must not lazily create vectors/ or vectors.sqlite.
	if _, err := m.CreateIndex(ctx, casBkt, CreateIndexInput{
		Name:           "default",
		Dimension:      4,
		DistanceMetric: MetricCosine,
	}); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("CreateIndex below floor err = %v, want ErrInsufficientStorage", err)
	}
	if _, err := os.Stat(vectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CreateIndex below floor must not create vectorsDir, stat err = %v", err)
	}

	// Memory CreateIndex ignores DiskFloorChecker.
	if _, err := m.CreateIndex(ctx, memBkt, CreateIndexInput{
		Name:           "default",
		Dimension:      4,
		DistanceMetric: MetricCosine,
	}); err != nil {
		t.Fatalf("memory CreateIndex should not check disk floor: %v", err)
	}

	// Raise free space so CreateIndex and initial PutVectors succeed.
	mu.Lock()
	free = floor + minIndexCreationDiskBytes + 10000
	requested = nil
	mu.Unlock()

	if _, err := m.CreateIndex(ctx, casBkt, CreateIndexInput{
		Name:           "default",
		Dimension:      4,
		DistanceMetric: MetricCosine,
	}); err != nil {
		t.Fatalf("CreateIndex above floor: %v", err)
	}

	initialMeta := json.RawMessage(`{"pad":"0123456789012345678901234567890123456789"}`)
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{
		Key:      "k1",
		Vector:   []float32{1, 0, 0, 0},
		Metadata: initialMeta,
	}}); err != nil {
		t.Fatalf("initial PutVectors: %v", err)
	}

	// Tighten headroom to just 16 bytes above floor (far smaller than item's total size).
	mu.Lock()
	free = floor + 16
	requested = nil
	mu.Unlock()

	// Same-size overwrite has net delta 0 -> succeeds!
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{
		Key:      "k1",
		Vector:   []float32{0, 1, 0, 0},
		Metadata: initialMeta,
	}}); err != nil {
		t.Fatalf("same-size overwrite near floor should succeed: %v", err)
	}
	// Shrinking overwrite has net delta < 0 (clamped to 0) -> succeeds!
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{
		Key:      "k1",
		Vector:   []float32{0, 0, 1, 0},
		Metadata: json.RawMessage(`{}`),
	}}); err != nil {
		t.Fatalf("shrinking overwrite near floor should succeed: %v", err)
	}

	mu.Lock()
	if len(requested) != 2 || requested[0] != 0 || requested[1] != 0 {
		t.Fatalf("expected diskFloor(0) for non-growing overwrites, got %v", requested)
	}
	requested = nil
	mu.Unlock()

	// Growing overwrite by > 16 bytes -> rejected with 507!
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{
		Key:      "k1",
		Vector:   []float32{1, 0, 0, 0},
		Metadata: json.RawMessage(`{"big":"0123456789012345678901234567890123456789"}`),
	}}); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("growing overwrite beyond headroom err = %v, want ErrInsufficientStorage", err)
	}
	mu.Lock()
	if len(requested) != 1 || requested[0] <= 16 {
		t.Fatalf("expected net positive delta > 16, got %v", requested)
	}
	// Once free <= floor, even a 0-delta overwrite is rejected with 507.
	free = floor
	mu.Unlock()

	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{
		Key:      "k1",
		Vector:   []float32{0, 0, 1, 0},
		Metadata: json.RawMessage(`{}`),
	}}); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("overwrite at/below floor err = %v, want ErrInsufficientStorage", err)
	}
}

func TestManagerCloseWaitsForInFlightOperations(t *testing.T) {
	t.Parallel()

	m, err := NewManager(Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	casBkt := BucketRef{ID: 1, Name: "cas", StorageType: storage.StorageCAS}
	memBkt := BucketRef{ID: 2, Name: "mem", StorageType: storage.StorageMemory}
	for _, bkt := range []BucketRef{casBkt, memBkt} {
		if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{
			Name:           "default",
			Dimension:      4,
			DistanceMetric: MetricCosine,
		}); err != nil {
			t.Fatalf("CreateIndex(%s): %v", bkt.Name, err)
		}
		if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
			{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: json.RawMessage(`{"tag":"a"}`)},
			{Key: "k2", Vector: []float32{0, 1, 0, 0}, Metadata: json.RawMessage(`{"tag":"b"}`)},
		}); err != nil {
			t.Fatalf("PutVectors(%s): %v", bkt.Name, err)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	stop := make(chan struct{})

	checkOpErr := func(op string, err error) bool {
		if err == nil || errors.Is(err, errManagerClosed) {
			return err == nil
		}
		errCh <- fmt.Errorf("%s unexpected error during Close: %w", op, err)
		return false
	}

	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if !checkOpErr("QueryVectors", func() error {
					_, err := m.QueryVectors(ctx, casBkt, "default", QueryInput{Vector: []float32{1, 0, 0, 0}, TopK: 2})
					return err
				}()) {
					return
				}
				if !checkOpErr("GetIndex", func() error {
					_, err := m.GetIndex(ctx, memBkt, "default")
					return err
				}()) {
					return
				}
				if !checkOpErr("Ping", m.Ping(ctx)) {
					return
				}
				if !checkOpErr("Stats", func() error {
					_, err := m.Stats(ctx)
					return err
				}()) {
					return
				}
			}
		})
	}

	for w := range 2 {
		wg.Go(func() {
			for i := range 200 {
				if !checkOpErr("PutVectors", func() error {
					_, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{
						{Key: fmt.Sprintf("w%d-%d", w, i%5), Vector: []float32{1, 0, 0, 0}},
					})
					return err
				}()) {
					return
				}
			}
		})
	}

	time.Sleep(15 * time.Millisecond)
	closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	closeErr := m.Close(closeCtx)
	close(stop)
	wg.Wait()
	close(errCh)

	if closeErr != nil {
		t.Fatalf("Manager.Close with concurrent ops failed: %v", closeErr)
	}
	for opErr := range errCh {
		t.Fatalf("%v", opErr)
	}
}

func TestManagerCloseRespectsContextTimeoutOnStuckOp(t *testing.T) {
	t.Parallel()

	m, err := NewManager(Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Simulate an in-flight operation that refuses to finish before Close deadline.
	m.opWG.Add(1)
	defer m.opWG.Done()

	shortCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	start := time.Now()
	closeErr := m.Close(shortCtx)
	elapsed := time.Since(start)
	if !errors.Is(closeErr, context.DeadlineExceeded) {
		t.Fatalf("Close err = %v, want context.DeadlineExceeded", closeErr)
	}
	if elapsed > time.Second {
		t.Fatalf("Close blocked too long on stuck op: %v", elapsed)
	}
}

func TestManagerCleanupDeletedBucketRetryAndMemoryQuotaSafety(t *testing.T) {
	t.Parallel()

	quota := &fakeMemoryQuota{limit: 1 << 20}
	m, err := NewManager(Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
		MemoryQuota:   quota,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close(context.Background()) })

	ctx := context.Background()
	casBkt := BucketRef{ID: 1, Name: "cas-del", StorageType: storage.StorageCAS}
	memA := BucketRef{ID: 10, Name: "mem-a", StorageType: storage.StorageMemory}
	memB := BucketRef{ID: 11, Name: "mem-b", StorageType: storage.StorageMemory}

	for _, bkt := range []BucketRef{casBkt, memA, memB} {
		if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
			t.Fatalf("CreateIndex(%s): %v", bkt.Name, err)
		}
		if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
			{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: json.RawMessage(`{"b":1}`)},
		}); err != nil {
			t.Fatalf("PutVectors(%s): %v", bkt.Name, err)
		}
	}

	// CleanupDeletedBucket uses a detached context so already-canceled caller ctx still drops persistent indexes.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.CleanupDeletedBucket(canceledCtx, casBkt); err != nil {
		t.Fatalf("CleanupDeletedBucket(cas, canceledCtx): %v", err)
	}
	if m.HasIndexedBucket(casBkt) {
		t.Fatal("casBkt still marked indexed after CleanupDeletedBucket")
	}

	// Dropping memA releases only memA's tracked memory, leaving memB's exact reservation intact.
	expectedOne := estimateItemMemoryBytes(4, "k1", "", "", "", `{"b":1}`)
	if quota.Used() != expectedOne*2 {
		t.Fatalf("quota used before drop = %d, want %d", quota.Used(), expectedOne*2)
	}
	if err := m.CleanupDeletedBucket(ctx, memA); err != nil {
		t.Fatalf("CleanupDeletedBucket(memA): %v", err)
	}
	if m.HasIndexedBucket(memA) || !m.HasIndexedBucket(memB) {
		t.Fatalf("unexpected indexed state after dropping memA: memA=%v memB=%v",
			m.HasIndexedBucket(memA), m.HasIndexedBucket(memB))
	}
	if quota.Used() != expectedOne {
		t.Fatalf("quota used after dropping memA = %d, want %d", quota.Used(), expectedOne)
	}

	// Even if ephemeral SQLite errors during drop, CleanupDeletedBucket clears indexed state
	// and releases memB's tracked memory quota so quota never leaks.
	if err := m.ephemeral.db.Close(); err != nil {
		t.Fatalf("force-close ephemeral db: %v", err)
	}
	if err := m.CleanupDeletedBucket(ctx, memB); err == nil {
		t.Fatal("expected CleanupDeletedBucket(memB) to surface DB error after force-close")
	}
	if m.HasIndexedBucket(memB) {
		t.Fatal("memB should be cleared from indexedBuckets even when DB drop fails")
	}
	if quota.Used() != 0 {
		t.Fatalf("quota leaked after failed drop of memB: got %d, want 0", quota.Used())
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer func() { _ = in.Close() }()

	out, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close dst: %v", err)
	}
}

func containsSubstr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexString(s, sub) >= 0)
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
