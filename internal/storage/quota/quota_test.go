package quota_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

func setupQuotaDB(t *testing.T, maxBytes, maxObjects int64) (context.Context, *sqlitex.WriterGate, int64) {
	t.Helper()

	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	_, ctx := testutil.OpenMigratedApp(t, dirs.DataDir, dirs.DBPath())
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":         "quota-bucket",
		"storage_type": "cas",
		"max_bytes":    maxBytes,
		"max_objects":  maxObjects,
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert bucket: %v", err)
	}
	bucketID, err := db.SelectOne[int64](ctx, "SELECT id FROM buckets WHERE name = ?", "quota-bucket")
	if err != nil {
		t.Fatalf("select bucket id: %v", err)
	}
	return ctx, sqlitex.NewWriterGate(), bucketID
}

func sqlSnapshotFn(bucketID int64) func(context.Context) (quota.Snapshot, error) {
	return func(ctx context.Context) (quota.Snapshot, error) {
		type bucketRow struct {
			MaxBytes     int64 `db:"max_bytes"`
			MaxObjects   int64 `db:"max_objects"`
			LogicalBytes int64 `db:"logical_bytes"`
			ObjectCount  int64 `db:"object_count"`
		}
		row, err := db.SelectOne[bucketRow](ctx, "SELECT max_bytes, max_objects, logical_bytes, object_count FROM buckets WHERE id = ?", bucketID)
		if err != nil {
			return quota.Snapshot{}, err
		}
		return quota.Snapshot{
			BucketMaxBytes:   row.MaxBytes,
			BucketMaxObjects: row.MaxObjects,
			CommittedBytes:   row.LogicalBytes,
			CommittedObjects: row.ObjectCount,
			GlobalDiskUsed:   row.LogicalBytes,
		}, nil
	}
}

func staticSnap(s quota.Snapshot) func(context.Context) (quota.Snapshot, error) {
	return func(context.Context) (quota.Snapshot, error) { return s, nil }
}

func mustReserve(t *testing.T, mgr *quota.Manager, req quota.ReserveRequest, snap func(context.Context) (quota.Snapshot, error)) *quota.Reservation {
	t.Helper()
	res, err := mgr.Reserve(context.Background(), req, snap)
	if err != nil {
		t.Fatalf("Reserve(%+v): %v", req, err)
	}
	return res
}

func assertReserveErr(t *testing.T, mgr *quota.Manager, req quota.ReserveRequest, snap func(context.Context) (quota.Snapshot, error), want error) {
	t.Helper()
	if _, err := mgr.Reserve(context.Background(), req, snap); !errors.Is(err, want) {
		t.Fatalf("Reserve(%+v) err = %v, want %v", req, err, want)
	}
}

func assertInFlight(t *testing.T, mgr *quota.Manager, wantCAS, wantBuckets, wantMem int64) {
	t.Helper()
	c, b, m := mgr.InFlightBytes()
	if c != wantCAS || b != wantBuckets || m != wantMem {
		t.Fatalf("InFlightBytes = (%d, %d, %d), want (%d, %d, %d)", c, b, m, wantCAS, wantBuckets, wantMem)
	}
}

func TestConcurrentMaxBytesRaceAndAtomicWriteGateCommit(t *testing.T) {
	t.Parallel()
	t.Run("in_flight_overlap_barrier", testQuotaInFlightOverlapBarrier)
	t.Run("ceiling_hammer", testQuotaCeilingHammer)
}

func testQuotaInFlightOverlapBarrier(t *testing.T) {
	t.Parallel()
	const (
		limit = 100 << 20 // 100 MiB
		reqSz = 60 << 20  // 60 MiB
	)
	ctx, gate, bucketID := setupQuotaDB(t, limit, 0)
	mgr := quota.NewManager(quota.Config{})
	snapFn := sqlSnapshotFn(bucketID)
	req := quota.ReserveRequest{
		BucketID:      bucketID,
		StorageType:   storage.StorageCAS,
		ContentLength: reqSz,
		IsNewObject:   true,
	}

	reserved := make(chan struct{})
	release := make(chan struct{})
	commitErr := make(chan error, 1)

	var wg sync.WaitGroup
	wg.Go(func() {
		res, err := mgr.Reserve(ctx, req, snapFn)
		if err != nil {
			close(reserved)
			commitErr <- err
			return
		}
		defer res.Release()
		close(reserved)
		<-release
		commitErr <- mgr.WriteGateCommit(ctx, gate, res, func(txCtx context.Context) error {
			_, execErr := db.Exec(txCtx, "UPDATE buckets SET logical_bytes = logical_bytes + ?, object_count = object_count + 1 WHERE id = ?", reqSz, bucketID)
			return execErr
		})
	})

	<-reserved
	_, secondErr := mgr.Reserve(ctx, req, snapFn)
	close(release)
	wg.Wait()

	if err := <-commitErr; err != nil {
		t.Fatalf("first writer commit err = %v", err)
	}
	if !errors.Is(secondErr, storage.ErrQuotaExceeded) {
		t.Fatalf("overlapping Reserve err = %v, want ErrQuotaExceeded", secondErr)
	}
	assertInFlight(t, mgr, 0, 0, 0)
}

func testQuotaCeilingHammer(t *testing.T) {
	t.Parallel()
	ctx, gate, bucketID := setupQuotaDB(t, 100, 0)
	mgr := quota.NewManager(quota.Config{})
	snapFn := sqlSnapshotFn(bucketID)

	const workers = 20
	const chunk = int64(25)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins, rejects atomic.Int32

	for range workers {
		wg.Go(func() {
			<-start
			res, err := mgr.Reserve(ctx, quota.ReserveRequest{
				BucketID:      bucketID,
				StorageType:   storage.StorageCAS,
				ContentLength: chunk,
				IsNewObject:   true,
			}, snapFn)
			if err != nil {
				if !errors.Is(err, storage.ErrQuotaExceeded) {
					t.Errorf("unexpected Reserve err: %v", err)
				}
				rejects.Add(1)
				return
			}
			defer res.Release()

			if err := mgr.WriteGateCommit(ctx, gate, res, func(txCtx context.Context) error {
				_, execErr := db.Exec(txCtx, "UPDATE buckets SET logical_bytes = logical_bytes + ?, object_count = object_count + 1 WHERE id = ?", chunk, bucketID)
				return execErr
			}); err != nil {
				t.Errorf("WriteGateCommit err: %v", err)
				return
			}
			wins.Add(1)
		})
	}
	close(start)
	wg.Wait()

	if wins.Load() != 4 || rejects.Load() != 16 {
		t.Fatalf("wins=%d rejects=%d, want 4 and 16", wins.Load(), rejects.Load())
	}
	committed, err := db.SelectOne[int64](ctx, "SELECT logical_bytes FROM buckets WHERE id = ?", bucketID)
	if err != nil || committed != 100 {
		t.Fatalf("committed logical_bytes = %d (err=%v), want 100", committed, err)
	}
	assertInFlight(t, mgr, 0, 0, 0)
}

func TestUnknownLengthBoundedReaderCapsAndFloor(t *testing.T) {
	t.Parallel()

	t.Run("per_bucket_max_bytes", func(t *testing.T) {
		t.Parallel()
		mgr := quota.NewManager(quota.Config{})
		res := mustReserve(t, mgr, quota.ReserveRequest{
			BucketID: 1, StorageType: storage.StorageFiletree, ContentLength: -1, IsNewObject: true,
		}, staticSnap(quota.Snapshot{BucketMaxBytes: 100, CommittedBytes: 30}))

		r := res.BoundedReader(bytes.NewReader(make([]byte, 128)))
		buf := make([]byte, 32)
		var totalRead int
		var readErr error
		for {
			n, err := r.Read(buf)
			totalRead += n
			if err != nil {
				readErr = err
				break
			}
		}
		if !errors.Is(readErr, storage.ErrQuotaExceeded) {
			t.Fatalf("BoundedReader err = %v, want ErrQuotaExceeded", readErr)
		}
		if res.ReservedBytes() != 64 || res.ConsumedBytes() != 64 || totalRead < 64 {
			t.Fatalf("reserved=%d consumed=%d totalRead=%d, want 64/64/>=64", res.ReservedBytes(), res.ConsumedBytes(), totalRead)
		}
		res.Release()
		assertInFlight(t, mgr, 0, 0, 0)
	})

	t.Run("disk_min_free_bytes_floor", func(t *testing.T) {
		t.Parallel()
		floorMgr := quota.NewManager(quota.Config{
			DiskMinFreeBytes: 1000,
			DBDir:            "/db",
			BucketsDir:       "/buckets",
			FreeSpaceFunc: func(dir string) (int64, error) {
				if dir == "/db" {
					return 5000, nil
				}
				return 1100, nil
			},
		})
		floorRes := mustReserve(t, floorMgr, quota.ReserveRequest{
			BucketID: 2, StorageType: storage.StorageFiletree, ContentLength: -1, IsNewObject: true,
		}, staticSnap(quota.Snapshot{}))

		floorReader := floorRes.BoundedReader(bytes.NewReader(make([]byte, 256)))
		chunk := make([]byte, 64)
		if n, err := floorReader.Read(chunk); err != nil || n != 64 {
			t.Fatalf("first 64B read: n=%d err=%v, want 64/nil", n, err)
		}
		if _, err := floorReader.Read(chunk); !errors.Is(err, storage.ErrInsufficientStorage) {
			t.Fatalf("second 64B read err = %v, want ErrInsufficientStorage", err)
		}
		floorRes.Release()
		assertInFlight(t, floorMgr, 0, 0, 0)
	})

	t.Run("declared_content_length_overrun", func(t *testing.T) {
		t.Parallel()
		mgr := quota.NewManager(quota.Config{})
		declRes := mustReserve(t, mgr, quota.ReserveRequest{
			BucketID: 3, StorageType: storage.StorageCAS, ContentLength: 10,
		}, staticSnap(quota.Snapshot{}))
		defer declRes.Release()

		if _, err := io.ReadAll(declRes.BoundedReader(bytes.NewReader(make([]byte, 15)))); !errors.Is(err, storage.ErrQuotaExceeded) {
			t.Fatalf("overrun BoundedReader err = %v, want ErrQuotaExceeded", err)
		}
	})
}

func TestMaxObjectsCeilingAndOverwrite(t *testing.T) {
	t.Parallel()
	mgr := quota.NewManager(quota.Config{})
	atCeiling := staticSnap(quota.Snapshot{BucketMaxObjects: 2, CommittedObjects: 2})

	assertReserveErr(t, mgr, quota.ReserveRequest{
		BucketID: 10, StorageType: storage.StorageCAS, ContentLength: 5, IsNewObject: true,
	}, atCeiling, storage.ErrQuotaExceeded)

	// Overwrites (IsNewObject: false) must still succeed at max_objects ceiling.
	mustReserve(t, mgr, quota.ReserveRequest{
		BucketID: 10, StorageType: storage.StorageCAS, ContentLength: 5, IsNewObject: false,
	}, atCeiling).Release()

	// Concurrent race at max_objects - 1: exactly 1 succeeds, 1 rejected.
	nearCeiling := staticSnap(quota.Snapshot{BucketMaxObjects: 2, CommittedObjects: 1})
	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins, errs atomic.Int32
	var held []*quota.Reservation
	var heldMu sync.Mutex

	for range 2 {
		wg.Go(func() {
			<-start
			res, err := mgr.Reserve(context.Background(), quota.ReserveRequest{
				BucketID: 11, StorageType: storage.StorageMemory, ContentLength: 1, IsNewObject: true,
			}, nearCeiling)
			if err != nil {
				if !errors.Is(err, storage.ErrQuotaExceeded) {
					t.Errorf("unexpected err: %v", err)
				}
				errs.Add(1)
				return
			}
			wins.Add(1)
			heldMu.Lock()
			held = append(held, res)
			heldMu.Unlock()
		})
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || errs.Load() != 1 {
		t.Fatalf("concurrent max_objects race wins=%d errs=%d, want 1 and 1", wins.Load(), errs.Load())
	}
	for _, r := range held {
		r.Release()
	}

	mustReserve(t, mgr, quota.ReserveRequest{
		BucketID: 11, StorageType: storage.StorageMemory, ContentLength: 1, IsNewObject: true,
	}, nearCeiling).Release()
}

func TestSplitVolumeDiskMinFreeBytes(t *testing.T) {
	t.Parallel()
	freeSpace := map[string]int64{
		"/db":      1000,
		"/cas":     5000,
		"/buckets": 5000,
	}
	var fsMu sync.Mutex
	mgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		DBDir:            "/db",
		CASDir:           "/cas",
		BucketsDir:       "/buckets",
		FreeSpaceFunc: func(dir string) (int64, error) {
			fsMu.Lock()
			defer fsMu.Unlock()
			return freeSpace[dir], nil
		},
	})
	emptySnap := staticSnap(quota.Snapshot{})

	// DBDir <= floor rejects CAS and Filetree, but allows Memory.
	assertReserveErr(t, mgr, quota.ReserveRequest{BucketID: 1, StorageType: storage.StorageCAS, ContentLength: 10}, emptySnap, storage.ErrInsufficientStorage)
	assertReserveErr(t, mgr, quota.ReserveRequest{BucketID: 2, StorageType: storage.StorageFiletree, ContentLength: -1}, emptySnap, storage.ErrInsufficientStorage)
	mustReserve(t, mgr, quota.ReserveRequest{BucketID: 3, StorageType: storage.StorageMemory, ContentLength: 10}, emptySnap).Release()

	// Raise DBDir above floor and verify independent CAS vs Filetree volume accounting.
	fsMu.Lock()
	freeSpace["/db"] = 5000
	freeSpace["/cas"] = 1600
	freeSpace["/buckets"] = 1600
	fsMu.Unlock()

	casRes := mustReserve(t, mgr, quota.ReserveRequest{BucketID: 1, StorageType: storage.StorageCAS, ContentLength: 600}, emptySnap)
	defer casRes.Release()
	ftRes := mustReserve(t, mgr, quota.ReserveRequest{BucketID: 2, StorageType: storage.StorageFiletree, ContentLength: 500}, emptySnap)
	defer ftRes.Release()
	assertInFlight(t, mgr, 600, 500, 0)

	// CAS now has freeTarget - inFlightCASBytes = 1000 <= floor, so unknown-length fails with 507.
	assertReserveErr(t, mgr, quota.ReserveRequest{BucketID: 1, StorageType: storage.StorageCAS, ContentLength: -1}, emptySnap, storage.ErrInsufficientStorage)
}

func TestDiskMaxBytesMemoryMaxBytesAndReleaseIdempotency(t *testing.T) {
	t.Parallel()
	mgr := quota.NewManager(quota.Config{MemoryMaxBytes: 100, DiskMaxBytes: 200})

	// MemoryMaxBytes enforcement + failed Commit retention + idempotent Release.
	memSnap := staticSnap(quota.Snapshot{GlobalMemUsed: 40})
	rMem := mustReserve(t, mgr, quota.ReserveRequest{BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 50}, memSnap)
	assertReserveErr(t, mgr, quota.ReserveRequest{BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 11}, memSnap, storage.ErrQuotaExceeded)

	sentinel := errors.New("abort commit")
	if err := mgr.Commit(context.Background(), rMem, func(context.Context) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("Commit error = %v, want sentinel", err)
	}
	assertInFlight(t, mgr, 0, 0, 50)
	rMem.Release()
	rMem.Release()
	assertInFlight(t, mgr, 0, 0, 0)

	// DiskMaxBytes shared across CAS + Filetree.
	diskSnap := staticSnap(quota.Snapshot{GlobalDiskUsed: 50})
	rCAS := mustReserve(t, mgr, quota.ReserveRequest{BucketID: 2, StorageType: storage.StorageCAS, ContentLength: 100}, diskSnap)
	defer rCAS.Release()
	assertReserveErr(t, mgr, quota.ReserveRequest{BucketID: 3, StorageType: storage.StorageFiletree, ContentLength: 51}, diskSnap, storage.ErrQuotaExceeded)

	rFT := mustReserve(t, mgr, quota.ReserveRequest{BucketID: 3, StorageType: storage.StorageFiletree, ContentLength: 50}, diskSnap)
	rFT.Release()
	rFT.Release()
	assertInFlight(t, mgr, 100, 0, 0)
}

func TestOverwriteAtBucketByteCeiling(t *testing.T) {
	t.Parallel()
	mgr := quota.NewManager(quota.Config{MemoryMaxBytes: 300})
	snapAtCeiling := staticSnap(quota.Snapshot{BucketMaxBytes: 100, CommittedBytes: 100, GlobalMemUsed: 100})

	resSame := mustReserve(t, mgr, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 100, ExistingBytes: 100,
	}, snapAtCeiling)
	assertInFlight(t, mgr, 0, 0, 100)
	resSame.Release()

	mustReserve(t, mgr, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 50, ExistingBytes: 100,
	}, snapAtCeiling).Release()

	assertReserveErr(t, mgr, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 101, ExistingBytes: 100,
	}, snapAtCeiling, storage.ErrQuotaExceeded)

	resChunked := mustReserve(t, mgr, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageMemory, ContentLength: -1, ExistingBytes: 100,
	}, snapAtCeiling)
	defer resChunked.Release()
	if err := resChunked.Consume(100); err != nil {
		t.Fatalf("Consume 100 err = %v", err)
	}
	if err := resChunked.Consume(1); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("Consume 101st byte err = %v, want ErrQuotaExceeded", err)
	}
}

func TestCheckVectorsDiskFloor(t *testing.T) {
	t.Parallel()
	t.Run("noop_and_disabled", testVectorsFloorNoopAndDisabled)
	t.Run("existing_dir_thresholds", testVectorsFloorExistingDir)
	t.Run("lazy_ancestor_real_statfs_and_error", testVectorsFloorLazyAndErrors)
}

func testVectorsFloorNoopAndDisabled(t *testing.T) {
	t.Parallel()
	var nilMgr *quota.Manager
	if err := nilMgr.CheckVectorsDiskFloor(1024); err != nil {
		t.Fatalf("nil CheckVectorsDiskFloor err = %v", err)
	}
	for _, cfg := range []quota.Config{
		{DiskMinFreeBytes: 0, VectorsDir: t.TempDir()},
		{DiskMinFreeBytes: 1000, VectorsDir: "   "},
	} {
		called := false
		cfg.FreeSpaceFunc = func(string) (int64, error) { called = true; return 0, nil }
		if err := quota.NewManager(cfg).CheckVectorsDiskFloor(1024); err != nil {
			t.Fatalf("CheckVectorsDiskFloor(%+v) err = %v", cfg, err)
		}
		if called {
			t.Fatalf("FreeSpaceFunc unexpectedly called for %+v", cfg)
		}
	}
}

func testVectorsFloorExistingDir(t *testing.T) {
	t.Parallel()
	existingDir := filepath.Join(t.TempDir(), "vectors")
	if err := os.MkdirAll(existingDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	var gotDir string
	freeAvail := int64(1600)
	mgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		VectorsDir:       existingDir,
		FreeSpaceFunc:    func(dir string) (int64, error) { gotDir = dir; return freeAvail, nil },
	})
	if err := mgr.CheckVectorsDiskFloor(600); err != nil || gotDir != existingDir {
		t.Fatalf("CheckVectorsDiskFloor(600): err=%v dir=%q", err, gotDir)
	}
	if err := mgr.CheckVectorsDiskFloor(601); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("CheckVectorsDiskFloor(601) err = %v, want ErrInsufficientStorage", err)
	}
	for _, tc := range []struct{ free, write int64 }{{1000, 0}, {500, 10}} {
		freeAvail = tc.free
		if err := mgr.CheckVectorsDiskFloor(tc.write); !errors.Is(err, storage.ErrInsufficientStorage) {
			t.Fatalf("free=%d write=%d err = %v, want ErrInsufficientStorage", tc.free, tc.write, err)
		}
	}
}

func testVectorsFloorLazyAndErrors(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	var lazyCheckedDir string
	lazyFree := int64(2000)
	lazyMgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		VectorsDir:       filepath.Join(base, "sub", "vectors"),
		FreeSpaceFunc:    func(dir string) (int64, error) { lazyCheckedDir = dir; return lazyFree, nil },
	})
	if err := lazyMgr.CheckVectorsDiskFloor(1000); err != nil || lazyCheckedDir != base {
		t.Fatalf("lazy CheckVectorsDiskFloor(1000): err=%v checkedDir=%q want=%q", err, lazyCheckedDir, base)
	}
	if _, err := os.Stat(filepath.Join(base, "sub")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CheckVectorsDiskFloor must not create lazy dir, stat err = %v", err)
	}
	lazyFree = 999
	if err := lazyMgr.CheckVectorsDiskFloor(0); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("lazy under floor err = %v, want ErrInsufficientStorage", err)
	}

	realMgr := quota.NewManager(quota.Config{DiskMinFreeBytes: 1, VectorsDir: filepath.Join(t.TempDir(), "vectors")})
	if err := realMgr.CheckVectorsDiskFloor(1); err != nil {
		t.Fatalf("real lazy CheckVectorsDiskFloor(1): %v", err)
	}
	if err := realMgr.CheckVectorsDiskFloor(math.MaxInt64); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("real lazy CheckVectorsDiskFloor(MaxInt64) err = %v", err)
	}

	fsErr := errors.New("statfs failed")
	errMgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		VectorsDir:       base,
		FreeSpaceFunc:    func(string) (int64, error) { return 0, fsErr },
	})
	if err := errMgr.CheckVectorsDiskFloor(10); !errors.Is(err, fsErr) {
		t.Fatalf("error propagation = %v, want %v", err, fsErr)
	}
}

func TestVectorMemoryQuotaAndSharedPoolInteraction(t *testing.T) {
	t.Parallel()
	t.Run("nil_and_unlimited_clamping", testVectorMemoryNilAndUnlimited)
	t.Run("shared_pool_s3_and_vectors", testVectorMemorySharedPool)
	t.Run("concurrent_shared_cap_race", testVectorMemoryConcurrentSharedCapRace)
}

func testVectorMemoryNilAndUnlimited(t *testing.T) {
	t.Parallel()
	var nilMgr *quota.Manager
	if err := nilMgr.ReserveVectorMemory(100, nil); err != nil {
		t.Fatalf("nil ReserveVectorMemory err = %v", err)
	}
	nilMgr.ReleaseVectorMemory(100)
	if nilMgr.VectorMemoryBytes() != 0 {
		t.Fatalf("nil VectorMemoryBytes = %d, want 0", nilMgr.VectorMemoryBytes())
	}

	unlimited := quota.NewManager(quota.Config{})
	for _, n := range []int64{250, 0, -10} {
		if err := unlimited.ReserveVectorMemory(n, nil); err != nil {
			t.Fatalf("ReserveVectorMemory(%d): %v", n, err)
		}
	}
	unlimited.ReleaseVectorMemory(-5)
	if unlimited.VectorMemoryBytes() != 250 {
		t.Fatalf("VectorMemoryBytes = %d, want 250", unlimited.VectorMemoryBytes())
	}
	unlimited.ReleaseVectorMemory(400)
	if unlimited.VectorMemoryBytes() != 0 {
		t.Fatalf("VectorMemoryBytes after over-release = %d, want 0", unlimited.VectorMemoryBytes())
	}
}

func testVectorMemorySharedPool(t *testing.T) {
	t.Parallel()
	var committedObjMem atomic.Int64
	committedObjMem.Store(300)
	objMemFn := func() int64 { return committedObjMem.Load() }
	mgr := quota.NewManager(quota.Config{MemoryMaxBytes: 1000})
	memSnap := func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{GlobalMemUsed: committedObjMem.Load()}, nil
	}

	if err := mgr.ReserveVectorMemory(400, objMemFn); err != nil || mgr.VectorMemoryBytes() != 400 {
		t.Fatalf("ReserveVectorMemory(400): err=%v bytes=%d", err, mgr.VectorMemoryBytes())
	}
	assertReserveErr(t, mgr, quota.ReserveRequest{BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 301}, memSnap, storage.ErrQuotaExceeded)
	inFlightRes := mustReserve(t, mgr, quota.ReserveRequest{BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 250}, memSnap)
	defer inFlightRes.Release()

	if err := mgr.ReserveVectorMemory(51, objMemFn); !errors.Is(err, storage.ErrQuotaExceeded) || mgr.VectorMemoryBytes() != 400 {
		t.Fatalf("ReserveVectorMemory(51): err=%v bytes=%d", err, mgr.VectorMemoryBytes())
	}
	if err := mgr.ReserveVectorMemory(50, objMemFn); err != nil || mgr.VectorMemoryBytes() != 450 {
		t.Fatalf("ReserveVectorMemory(50): err=%v bytes=%d", err, mgr.VectorMemoryBytes())
	}

	chunkedRes := mustReserve(t, mgr, quota.ReserveRequest{BucketID: 1, StorageType: storage.StorageMemory, ContentLength: -1}, memSnap)
	defer chunkedRes.Release()
	if err := chunkedRes.Consume(1); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("Consume(1) at ceiling err = %v", err)
	}
	if err := chunkedRes.ConsumePhysical(1); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("ConsumePhysical(1) at ceiling err = %v", err)
	}

	mgr.ReleaseVectorMemory(200)
	if mgr.VectorMemoryBytes() != 250 {
		t.Fatalf("VectorMemoryBytes = %d, want 250", mgr.VectorMemoryBytes())
	}
	if err := chunkedRes.Consume(150); err != nil {
		t.Fatalf("Consume(150): %v", err)
	}
	if err := chunkedRes.ConsumePhysical(50); err != nil {
		t.Fatalf("ConsumePhysical(50): %v", err)
	}
	if err := chunkedRes.Consume(1); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("Consume(1) back at ceiling err = %v", err)
	}
}

func testVectorMemoryConcurrentSharedCapRace(t *testing.T) {
	t.Parallel()
	raceMgr := quota.NewManager(quota.Config{MemoryMaxBytes: 100})
	emptyMemSnap := staticSnap(quota.Snapshot{})
	start := make(chan struct{})
	var wg sync.WaitGroup
	var vecWins, objWins atomic.Int32
	var objHeld []*quota.Reservation
	var objMu sync.Mutex

	for range 10 {
		wg.Go(func() {
			<-start
			if err := raceMgr.ReserveVectorMemory(25, func() int64 { return 0 }); err == nil {
				vecWins.Add(1)
			}
		})
		wg.Go(func() {
			<-start
			res, err := raceMgr.Reserve(context.Background(), quota.ReserveRequest{
				BucketID: 2, StorageType: storage.StorageMemory, ContentLength: 25,
			}, emptyMemSnap)
			if err == nil {
				objWins.Add(1)
				objMu.Lock()
				objHeld = append(objHeld, res)
				objMu.Unlock()
			}
		})
	}
	close(start)
	wg.Wait()

	if total := vecWins.Load() + objWins.Load(); total != 4 {
		t.Fatalf("concurrent shared-cap wins = %d (vec=%d obj=%d), want 4", total, vecWins.Load(), objWins.Load())
	}
	_, _, memInFlight := raceMgr.InFlightBytes()
	if raceMgr.VectorMemoryBytes()+memInFlight != 100 {
		t.Fatalf("VectorMemoryBytes(%d) + inFlightMem(%d) != 100", raceMgr.VectorMemoryBytes(), memInFlight)
	}
	for _, r := range objHeld {
		r.Release()
	}
	raceMgr.ReleaseVectorMemory(raceMgr.VectorMemoryBytes())
	if raceMgr.VectorMemoryBytes() != 0 {
		t.Fatalf("VectorMemoryBytes after cleanup = %d, want 0", raceMgr.VectorMemoryBytes())
	}
}
