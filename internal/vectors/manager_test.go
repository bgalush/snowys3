package vectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type realQuotaAdapter struct{ *quota.Manager }

func (a realQuotaAdapter) ReserveVectorMemory(delta int64) error {
	return a.Manager.ReserveVectorMemory(delta, nil)
}

func newRealMemoryQuota(limit int64) realQuotaAdapter {
	return realQuotaAdapter{Manager: quota.NewManager(quota.Config{MemoryMaxBytes: limit})}
}

func assertQuotaUsed(t *testing.T, q realQuotaAdapter, want int64, label string) {
	t.Helper()
	if got := q.VectorMemoryBytes(); got != want {
		t.Fatalf("%s: VectorMemoryBytes = %d, want %d", label, got, want)
	}
}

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

	vectorsDir := filepath.Join(t.TempDir(), "vectors")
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

	// Read-only, cleanup, and invalid CreateIndex ops must not invoke EnsureVectorsDir.
	if err := m.Ping(ctx); err != nil {
		t.Fatalf("Ping on unopened DB: %v", err)
	}
	if _, err := m.GetIndex(ctx, bkt, "default"); !errors.Is(err, ErrIndexNotFound) {
		t.Fatalf("GetIndex err = %v, want ErrIndexNotFound", err)
	}
	if _, err := m.ListIndexes(ctx, bkt, ListIndexesInput{}); err != nil {
		t.Fatalf("ListIndexes: %v", err)
	}
	if err := m.DropBucketIndexes(ctx, bkt); err != nil {
		t.Fatalf("DropBucketIndexes: %v", err)
	}
	if _, err := m.DeleteByObject(ctx, bkt, "k", ""); err != nil {
		t.Fatalf("DeleteByObject: %v", err)
	}
	if _, err := m.ReconcileBuckets(ctx, map[int64]string{}); err != nil {
		t.Fatalf("ReconcileBuckets: %v", err)
	}
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 0, DistanceMetric: MetricCosine}); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid CreateIndex err = %v, want ErrValidation", err)
	}
	if ensureCalls.Load() != 0 {
		t.Fatalf("EnsureVectorsDir called %d times before valid CreateIndex, want 0", ensureCalls.Load())
	}

	// Valid CreateIndex lazily creates vectors.sqlite with 16 KiB pages + WAL.
	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	if ensureCalls.Load() != 1 {
		t.Fatalf("EnsureVectorsDir called %d times, want 1", ensureCalls.Load())
	}

	var pageSize int
	var journalMode string
	if err := m.persistent.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil || pageSize != persistentPageSize {
		t.Fatalf("PRAGMA page_size = %d (err=%v), want %d", pageSize, err, persistentPageSize)
	}
	if err := m.persistent.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil || journalMode != "wal" {
		t.Fatalf("PRAGMA journal_mode = %q (err=%v), want wal", journalMode, err)
	}
}

func TestManagerMemoryBucketQuotaDeltaAccountingAndRelease(t *testing.T) {
	t.Parallel()

	vectorsDir := filepath.Join(t.TempDir(), "vectors")
	oneItemBytes := estimateItemMemoryBytes(4, "k1", "", "", "", `{"a":1}`)
	q := newRealMemoryQuota(oneItemBytes*2 + 64)

	m, err := NewManager(Config{
		VectorsDBPath: filepath.Join(vectorsDir, "vectors.sqlite"),
		MemoryQuota:   q,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	memBkt := BucketRef{ID: 10, Name: "dev-mem", StorageType: storage.StorageMemory}
	if _, err := m.CreateIndex(ctx, memBkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex memory: %v", err)
	}

	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: json.RawMessage(`{"a":1}`)},
		{Key: "k2", Vector: []float32{0, 1, 0, 0}, Metadata: json.RawMessage(`{"a":2}`)},
	}); err != nil {
		t.Fatalf("PutVectors: %v", err)
	}
	assertQuotaUsed(t, q, oneItemBytes*2, "after 2 puts")

	// Grow and shrink re-upsert delta accounting.
	growMeta := json.RawMessage(`{"a":1,"pad":"01234567890123456789"}`)
	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: growMeta}}); err != nil {
		t.Fatalf("grow re-upsert: %v", err)
	}
	assertQuotaUsed(t, q, estimateItemMemoryBytes(4, "k1", "", "", "", string(growMeta))+oneItemBytes, "after grow")

	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: json.RawMessage(`{}`)}}); err != nil {
		t.Fatalf("shrink re-upsert: %v", err)
	}
	assertQuotaUsed(t, q, estimateItemMemoryBytes(4, "k1", "", "", "", "{}")+oneItemBytes, "after shrink")

	// DeleteVectors & DeleteIndex release tracked memory cleanly.
	if _, err := m.DeleteVectors(ctx, memBkt, "default", []string{"k1"}); err != nil {
		t.Fatalf("DeleteVectors: %v", err)
	}
	assertQuotaUsed(t, q, oneItemBytes, "after DeleteVectors")
	if err := m.DeleteIndex(ctx, memBkt, "default"); err != nil {
		t.Fatalf("DeleteIndex: %v", err)
	}
	assertQuotaUsed(t, q, 0, "after DeleteIndex")

	// DeleteByObject and Close release remaining memory cleanly without touching disk.
	if _, err := m.CreateIndex(ctx, memBkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("re-create: %v", err)
	}
	if _, err := m.PutVectors(ctx, memBkt, "default", []VectorInput{
		{Key: "obj-a", Vector: []float32{1, 0, 0, 0}, ObjectKey: "a.txt"},
		{Key: "obj-b", Vector: []float32{0, 1, 0, 0}, ObjectKey: "b.txt"},
	}); err != nil {
		t.Fatalf("PutVectors object-linked: %v", err)
	}
	if del, err := m.DeleteByObject(ctx, memBkt, "a.txt", ""); err != nil || del != 1 {
		t.Fatalf("DeleteByObject = %d, %v", del, err)
	}
	if q.VectorMemoryBytes() <= 0 {
		t.Fatalf("expected remaining quota for obj-b, got %d", q.VectorMemoryBytes())
	}
	if err := m.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	assertQuotaUsed(t, q, 0, "after Close")
	if _, err := os.Stat(vectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("memory bucket touched vectorsDir: err=%v", err)
	}
}

func TestManagerCosineExactAnglesAndZeroDistanceJSON(t *testing.T) {
	t.Parallel()
	m := newTestManager(t, Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "docs", StorageType: storage.StorageCAS}

	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 3, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	if _, err := m.PutVectors(ctx, bkt, "default", []VectorInput{
		{Key: "same", Vector: []float32{2, 0, 0}},
		{Key: "deg45", Vector: []float32{1, 1, 0}},
		{Key: "opp", Vector: []float32{-1, 0, 0}},
	}); err != nil {
		t.Fatalf("PutVectors: %v", err)
	}

	hits, err := m.QueryVectors(ctx, bkt, "default", QueryInput{Vector: []float32{1, 0, 0}, TopK: 10})
	if err != nil || len(hits) != 3 {
		t.Fatalf("QueryVectors = %+v, err=%v", hits, err)
	}
	want := []float64{0.0, 1.0 - math.Sqrt2/2.0, 2.0}
	for i, d := range want {
		if hits[i].Distance == nil || math.Abs(*hits[i].Distance-d) > 1e-5 {
			t.Fatalf("hit[%d] dist = %v, want %v", i, hits[i].Distance, d)
		}
	}
	rawHit, err := json.Marshal(hits[0])
	if err != nil || !strings.Contains(string(rawHit), `"distance":0`) {
		t.Fatalf("expected explicit distance:0 in %s (err=%v)", rawHit, err)
	}
}

func seedAngleVectors(t *testing.T, m *Manager, bkt BucketRef, indexName string, ineligible, total int) {
	t.Helper()
	ctx := context.Background()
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
				continue
			}
			rank := i - ineligible
			angle := 0.2 + float64(rank)*0.0005
			batch = append(batch, VectorInput{
				Key:      fmt.Sprintf("eligible-%04d", rank),
				Vector:   []float32{float32(math.Cos(angle)), float32(math.Sin(angle)), 0, 0},
				Metadata: json.RawMessage(`{"eligible":true}`),
			})
		}
		if _, err := m.PutVectors(ctx, bkt, indexName, batch); err != nil {
			t.Fatalf("PutVectors batch %d: %v", start, err)
		}
	}
}

func TestManagerBroadPreFilterOnVec0(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "search", StorageType: storage.StorageCAS}

	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "broad-cos", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	// 2,500 vectors: 100 closer ineligible + 2,400 eligible (96% > 20% and > 2000 -> forces runBroadFilteredKNN).
	seedAngleVectors(t, m, bkt, "broad-cos", 100, 2500)

	hits, err := m.QueryVectors(ctx, bkt, "broad-cos", QueryInput{
		Vector:       []float32{1, 0, 0, 0},
		TopK:         10,
		Filter:       json.RawMessage(`{"eligible":true}`),
		ReturnVector: true,
	})
	if err != nil || len(hits) != 10 {
		t.Fatalf("broad pre-filter returned %d hits (err=%v), want 10", len(hits), err)
	}
	for i, h := range hits {
		wantKey := fmt.Sprintf("eligible-%04d", i)
		wantDist := 1.0 - math.Cos(0.2+float64(i)*0.0005)
		if h.Key != wantKey || h.Distance == nil || math.Abs(*h.Distance-wantDist) > 1e-4 || len(h.Vector) != 4 {
			t.Fatalf("broad hit[%d] = %+v, want key=%q dist~%v dim=4", i, h, wantKey, wantDist)
		}
	}
}

func TestManagerPrefixCursorMismatchAndWildcardEscaping(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
	ctx := context.Background()
	bkt := BucketRef{ID: 1, Name: "page-bkt", StorageType: storage.StorageCAS}

	if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "alpha", Dimension: 2, DistanceMetric: MetricEuclidean}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	if _, err := m.PutVectors(ctx, bkt, "alpha", []VectorInput{
		{Key: "2026/a", Vector: []float32{1, 0}},
		{Key: "2026/b", Vector: []float32{1, 1}},
		{Key: "2026/c", Vector: []float32{1, 2}},
		{Key: "2026%lit", Vector: []float32{2, 0}},
		{Key: "2026_lit", Vector: []float32{3, 0}},
	}); err != nil {
		t.Fatalf("PutVectors: %v", err)
	}

	page1, err := m.ListItems(ctx, bkt, "alpha", ListItemsInput{Limit: 2, Prefix: "2026/"})
	if err != nil || page1.NextCursor == "" {
		t.Fatalf("page1 = %+v, err=%v", page1, err)
	}
	// Reusing cursor from prefix "2026/" with different prefix "2026%" must fail with ErrValidation.
	if _, err := m.ListItems(ctx, bkt, "alpha", ListItemsInput{Limit: 2, Cursor: page1.NextCursor, Prefix: "2026%"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("mismatched prefix cursor err = %v, want ErrValidation", err)
	}

	// Literal % and _ prefixes match strictly.
	if res, err := m.ListItems(ctx, bkt, "alpha", ListItemsInput{Prefix: "2026%"}); err != nil || len(res.Items) != 1 || res.Items[0].Key != "2026%lit" {
		t.Fatalf("prefix 2026%% => %+v, err=%v", res, err)
	}
	if res, err := m.ListItems(ctx, bkt, "alpha", ListItemsInput{Prefix: "2026_"}); err != nil || len(res.Items) != 1 || res.Items[0].Key != "2026_lit" {
		t.Fatalf("prefix 2026_ => %+v, err=%v", res, err)
	}
}

func TestManagerCrossIndexDeleteByObjectAndRenamedIDReconcile(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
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

	// Versioned delete removes version-matched AND unversioned rows across all indexes, preserving other versions.
	if del, err := m.DeleteByObject(ctx, b1, "report.pdf", "v1"); err != nil || del != 3 {
		t.Fatalf("versioned DeleteByObject = %d, %v; want 3", del, err)
	}
	rem, err := m.ListItems(ctx, b1, "default", ListItemsInput{})
	if err != nil || len(rem.Items) != 3 || rem.Items[0].Key != "other-obj" || rem.Items[1].Key != "rep-v2" || rem.Items[2].Key != "unlinked" {
		t.Fatalf("remaining after versioned delete = %+v, err=%v", rem, err)
	}

	// ReconcileBuckets drops absent b2 and ID-reused b3 whose bucket_name changed.
	rs, err := m.ReconcileBuckets(ctx, map[int64]string{1: "surviving", 3: "renamed-new"})
	if err != nil || rs.CheckedIndexes != 4 || rs.PreservedIndexes != 2 || rs.DroppedIndexes != 2 || rs.DroppedBuckets != 2 {
		t.Fatalf("ReconcileStats = %+v, err=%v; want {4 2 2 2}", rs, err)
	}
	if m.HasIndexedBucket(b2) || m.HasIndexedBucket(b3) || !m.HasIndexedBucket(b1) {
		t.Fatalf("unexpected indexed state after reconcile: b1=%v b2=%v b3=%v", m.HasIndexedBucket(b1), m.HasIndexedBucket(b2), m.HasIndexedBucket(b3))
	}
}

func runConcurrentRW(t *testing.T, m *Manager, bkt BucketRef) {
	t.Helper()
	ctx := context.Background()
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
				if _, err := m.QueryVectors(ctx, bkt, "default", QueryInput{Vector: []float32{1, 1, 1, 0}, TopK: 5}); err != nil {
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
	if idx, err := m.GetIndex(ctx, bkt, "default"); err != nil || idx.VectorCount != 60 {
		t.Fatalf("VectorCount = %d, err=%v; want 60", idx.VectorCount, err)
	}
}

func TestManagerConcurrentReadsAndWrites(t *testing.T) {
	t.Parallel()
	for _, st := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(st), func(t *testing.T) {
			m := newTestManager(t, Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
			runConcurrentRW(t, m, BucketRef{ID: 1, Name: "conc", StorageType: st})
		})
	}
}

func TestManagerEdgeCasesDirPathEmptyFilterAndKeyCap(t *testing.T) {
	t.Parallel()

	if _, err := NewManager(Config{VectorsDBPath: t.TempDir()}); err == nil {
		t.Fatal("expected error when VectorsDBPath is a directory")
	}

	m := newTestManager(t, Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
	ctx := context.Background()
	casBkt := BucketRef{ID: 1, Name: "cas-bkt", StorageType: storage.StorageCAS}
	if _, err := m.CreateIndex(ctx, casBkt, CreateIndexInput{Name: "default", Dimension: 3, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}

	hits, err := m.QueryVectors(ctx, casBkt, "default", QueryInput{
		Vector: []float32{1, 0, 0},
		Filter: json.RawMessage(`{"tag":"missing"}`),
	})
	if err != nil || hits == nil || len(hits) != 0 {
		t.Fatalf("empty filtered query = %#v, err=%v", hits, err)
	}

	tooMany := make([]string, MaxBatchGet+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("k-%d", i)
	}
	if _, err := m.GetVectors(ctx, casBkt, "default", GetVectorsInput{Keys: tooMany}); !errors.Is(err, ErrValidation) {
		t.Fatalf("GetVectors >100 err = %v, want ErrValidation", err)
	}
	if _, err := m.DeleteVectors(ctx, casBkt, "default", tooMany); !errors.Is(err, ErrValidation) {
		t.Fatalf("DeleteVectors >100 err = %v, want ErrValidation", err)
	}
}

func TestManagerDiskFloorNetDeltaAndCreateIndex(t *testing.T) {
	t.Parallel()

	vectorsDir := filepath.Join(t.TempDir(), "vectors")
	var mu sync.Mutex
	floor := int64(1000)
	free := int64(1000 + minIndexCreationDiskBytes - 1)
	var requested []int64

	m := newTestManager(t, Config{
		VectorsDBPath:    filepath.Join(vectorsDir, "vectors.sqlite"),
		EnsureVectorsDir: func() error { return os.MkdirAll(vectorsDir, 0o700) },
		DiskFloorChecker: func(additionalBytes int64) error {
			mu.Lock()
			defer mu.Unlock()
			requested = append(requested, additionalBytes)
			if free <= floor || (additionalBytes > 0 && additionalBytes > free-floor) {
				return storage.ErrInsufficientStorage
			}
			return nil
		},
	})

	ctx := context.Background()
	casBkt := BucketRef{ID: 1, Name: "docs", StorageType: storage.StorageCAS}
	memBkt := BucketRef{ID: 2, Name: "mem", StorageType: storage.StorageMemory}

	// Persistent CreateIndex rejects below headroom without touching disk; memory ignores disk floor.
	if _, err := m.CreateIndex(ctx, casBkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("CreateIndex below floor err = %v, want ErrInsufficientStorage", err)
	}
	if _, err := os.Stat(vectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CreateIndex below floor created vectorsDir: %v", err)
	}
	if _, err := m.CreateIndex(ctx, memBkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("memory CreateIndex should ignore disk floor: %v", err)
	}

	setFree := func(v int64) {
		mu.Lock()
		free = v
		requested = nil
		mu.Unlock()
	}

	setFree(floor + minIndexCreationDiskBytes + 10000)
	if _, err := m.CreateIndex(ctx, casBkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
		t.Fatalf("CreateIndex above floor: %v", err)
	}
	initialMeta := json.RawMessage(`{"pad":"0123456789012345678901234567890123456789"}`)
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: initialMeta}}); err != nil {
		t.Fatalf("initial PutVectors: %v", err)
	}

	// With only 16 bytes headroom, same-size and shrinking overwrites have net delta 0 and succeed.
	setFree(floor + 16)
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{Key: "k1", Vector: []float32{0, 1, 0, 0}, Metadata: initialMeta}}); err != nil {
		t.Fatalf("same-size overwrite near floor: %v", err)
	}
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{Key: "k1", Vector: []float32{0, 0, 1, 0}, Metadata: json.RawMessage(`{}`)}}); err != nil {
		t.Fatalf("shrinking overwrite near floor: %v", err)
	}
	mu.Lock()
	if len(requested) != 2 || requested[0] != 0 || requested[1] != 0 {
		t.Fatalf("expected diskFloor(0) for non-growing overwrites, got %v", requested)
	}
	mu.Unlock()

	// Growing overwrite exceeding 16-byte headroom fails 507; at/below floor even 0-delta fails 507.
	setFree(floor + 16)
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{Key: "k1", Vector: []float32{1, 0, 0, 0}, Metadata: initialMeta}}); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("growing overwrite err = %v, want ErrInsufficientStorage", err)
	}
	setFree(floor)
	if _, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{Key: "k1", Vector: []float32{0, 0, 1, 0}, Metadata: json.RawMessage(`{}`)}}); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("overwrite at floor err = %v, want ErrInsufficientStorage", err)
	}
}

func checkCloseRaceErr(op string, err error, errCh chan<- error) bool {
	if err == nil || errors.Is(err, errManagerClosed) {
		return err == nil
	}
	errCh <- fmt.Errorf("%s unexpected error during Close: %w", op, err)
	return false
}

func runCloseRaceReader(ctx context.Context, m *Manager, casBkt, memBkt BucketRef, stop <-chan struct{}, started chan<- struct{}, errCh chan<- error) {
	signaled := false
	for {
		select {
		case <-stop:
			return
		default:
		}
		_, err := m.QueryVectors(ctx, casBkt, "default", QueryInput{Vector: []float32{1, 0, 0, 0}, TopK: 2})
		if !checkCloseRaceErr("QueryVectors", err, errCh) {
			return
		}
		if !signaled {
			signaled = true
			started <- struct{}{}
		}
		_, err = m.GetIndex(ctx, memBkt, "default")
		if !checkCloseRaceErr("GetIndex", err, errCh) || !checkCloseRaceErr("Ping", m.Ping(ctx), errCh) {
			return
		}
		if _, err = m.Stats(ctx); !checkCloseRaceErr("Stats", err, errCh) {
			return
		}
	}
}

func runCloseRaceWriter(ctx context.Context, m *Manager, casBkt BucketRef, worker int, started chan<- struct{}, errCh chan<- error) {
	for i := range 200 {
		_, err := m.PutVectors(ctx, casBkt, "default", []VectorInput{{
			Key:    fmt.Sprintf("w%d-%d", worker, i%5),
			Vector: []float32{1, 0, 0, 0},
		}})
		if i == 0 {
			started <- struct{}{}
		}
		if !checkCloseRaceErr("PutVectors", err, errCh) {
			return
		}
	}
}

func TestManagerCloseWaitsForInFlightOperations(t *testing.T) {
	t.Parallel()

	m, err := NewManager(Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	casBkt := BucketRef{ID: 1, Name: "cas", StorageType: storage.StorageCAS}
	memBkt := BucketRef{ID: 2, Name: "mem", StorageType: storage.StorageMemory}
	for _, bkt := range []BucketRef{casBkt, memBkt} {
		if _, err := m.CreateIndex(ctx, bkt, CreateIndexInput{Name: "default", Dimension: 4, DistanceMetric: MetricCosine}); err != nil {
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
	started := make(chan struct{}, 6)

	for range 4 {
		wg.Go(func() { runCloseRaceReader(ctx, m, casBkt, memBkt, stop, started, errCh) })
	}
	for w := range 2 {
		wg.Go(func() { runCloseRaceWriter(ctx, m, casBkt, w, started, errCh) })
	}

	// Wait deterministically until all 6 workers have executed at least one live op.
	for range 6 {
		<-started
	}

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

	m, err := NewManager(Config{VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite")})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.opWG.Add(1)
	defer m.opWG.Done()

	shortCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	start := time.Now()
	if err := m.Close(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Close blocked too long on stuck op: %v", elapsed)
	}
}

func TestManagerCleanupDeletedBucketRetryAndMemoryQuotaSafety(t *testing.T) {
	t.Parallel()

	q := newRealMemoryQuota(1 << 20)
	m := newTestManager(t, Config{
		VectorsDBPath: filepath.Join(t.TempDir(), "vectors", "vectors.sqlite"),
		MemoryQuota:   q,
	})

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

	// Detached context drops persistent indexes even when caller ctx is already canceled.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.CleanupDeletedBucket(canceledCtx, casBkt); err != nil || m.HasIndexedBucket(casBkt) {
		t.Fatalf("CleanupDeletedBucket(cas, canceledCtx) err=%v indexed=%v", err, m.HasIndexedBucket(casBkt))
	}

	expectedOne := estimateItemMemoryBytes(4, "k1", "", "", "", `{"b":1}`)
	assertQuotaUsed(t, q, expectedOne*2, "before dropping memA")
	if err := m.CleanupDeletedBucket(ctx, memA); err != nil {
		t.Fatalf("CleanupDeletedBucket(memA): %v", err)
	}
	assertQuotaUsed(t, q, expectedOne, "after dropping memA")

	// Even when ephemeral SQLite errors during drop, indexed state & quota are released cleanly.
	if err := m.ephemeral.db.Close(); err != nil {
		t.Fatalf("force-close ephemeral db: %v", err)
	}
	if err := m.CleanupDeletedBucket(ctx, memB); err == nil {
		t.Fatal("expected CleanupDeletedBucket(memB) to surface DB error")
	}
	if m.HasIndexedBucket(memB) {
		t.Fatal("memB still indexed after failed drop")
	}
	assertQuotaUsed(t, q, 0, "after failed drop of memB")
}
