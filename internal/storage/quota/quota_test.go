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

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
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

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())
	if err := app.Call(ctx, console.New(nil, io.Discard, io.Discard), "migrate", "--force"); err != nil {
		t.Fatalf("migrate: %v", err)
	}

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

func TestConcurrentMaxBytesRaceAndAtomicWriteGateCommit(t *testing.T) {
	t.Parallel()
	const (
		limit = 100 << 20 // 100 MiB
		reqSz = 60 << 20  // 60 MiB
	)
	ctx, gate, bucketID := setupQuotaDB(t, limit, 0)
	mgr := quota.NewManager(quota.Config{})
	snapFn := sqlSnapshotFn(bucketID)

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, 2)
	var succeeded atomic.Int32

	for range 2 {
		wg.Go(func() {
			<-start
			res, err := mgr.Reserve(ctx, quota.ReserveRequest{
				BucketID:      bucketID,
				StorageType:   storage.StorageCAS,
				ContentLength: reqSz,
				IsNewObject:   true,
			}, snapFn)
			if err != nil {
				results <- err
				return
			}
			defer res.Release()

			time.Sleep(15 * time.Millisecond)
			if err := mgr.WriteGateCommit(ctx, gate, res, func(txCtx context.Context) error {
				_, execErr := db.Exec(txCtx, "UPDATE buckets SET logical_bytes = logical_bytes + ?, object_count = object_count + 1 WHERE id = ?", reqSz, bucketID)
				return execErr
			}); err != nil {
				results <- err
				return
			}
			succeeded.Add(1)
			results <- nil
		})
	}
	close(start)
	wg.Wait()
	close(results)

	var quotaErrs int
	for err := range results {
		if err != nil {
			if !errors.Is(err, storage.ErrQuotaExceeded) {
				t.Fatalf("unexpected error: %v", err)
			}
			quotaErrs++
		}
	}
	if succeeded.Load() != 1 || quotaErrs != 1 {
		t.Fatalf("succeeded=%d quotaErrs=%d, want 1 and 1", succeeded.Load(), quotaErrs)
	}

	casInFlight, bucketsInFlight, memInFlight := mgr.InFlightBytes()
	if casInFlight != 0 || bucketsInFlight != 0 || memInFlight != 0 {
		t.Fatalf("non-zero in-flight bytes after completion: (%d, %d, %d)", casInFlight, bucketsInFlight, memInFlight)
	}

	// Hammer atomic WriteGateCommit at ceiling: 20 workers racing for 25-byte slots under 100-byte cap.
	ctx2, gate2, bucketID2 := setupQuotaDB(t, 100, 0)
	mgr2 := quota.NewManager(quota.Config{})
	snapFn2 := sqlSnapshotFn(bucketID2)

	const workers = 20
	const chunk = int64(25)
	start2 := make(chan struct{})
	var wg2 sync.WaitGroup
	var wins atomic.Int32
	var rejects atomic.Int32

	for range workers {
		wg2.Go(func() {
			<-start2
			res, err := mgr2.Reserve(ctx2, quota.ReserveRequest{
				BucketID:      bucketID2,
				StorageType:   storage.StorageCAS,
				ContentLength: chunk,
				IsNewObject:   true,
			}, snapFn2)
			if err != nil {
				if !errors.Is(err, storage.ErrQuotaExceeded) {
					t.Errorf("unexpected Reserve err: %v", err)
				}
				rejects.Add(1)
				return
			}
			defer res.Release()

			if err := mgr2.WriteGateCommit(ctx2, gate2, res, func(txCtx context.Context) error {
				_, execErr := db.Exec(txCtx, "UPDATE buckets SET logical_bytes = logical_bytes + ?, object_count = object_count + 1 WHERE id = ?", chunk, bucketID2)
				return execErr
			}); err != nil {
				t.Errorf("WriteGateCommit err: %v", err)
				return
			}
			wins.Add(1)
		})
	}
	close(start2)
	wg2.Wait()

	if wins.Load() != 4 || rejects.Load() != 16 {
		t.Fatalf("wins=%d rejects=%d, want 4 and 16", wins.Load(), rejects.Load())
	}
	committed, err := db.SelectOne[int64](ctx2, "SELECT logical_bytes FROM buckets WHERE id = ?", bucketID2)
	if err != nil {
		t.Fatalf("select committed logical_bytes: %v", err)
	}
	if committed != 100 {
		t.Fatalf("committed logical_bytes = %d, want 100", committed)
	}
	c, b, m := mgr2.InFlightBytes()
	if c != 0 || b != 0 || m != 0 {
		t.Fatalf("leaked in-flight bytes: (%d, %d, %d)", c, b, m)
	}
}

func TestUnknownLengthBoundedReaderCapsAndFloor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Unknown-length stream hitting per-bucket max_bytes -> ErrQuotaExceeded.
	mgr := quota.NewManager(quota.Config{})
	res, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      1,
		StorageType:   storage.StorageFiletree,
		ContentLength: -1,
		IsNewObject:   true,
	}, func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{BucketMaxBytes: 100, CommittedBytes: 30}, nil
	})
	if err != nil {
		t.Fatalf("Reserve unknown-length: %v", err)
	}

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
	if res.ReservedBytes() != 64 || res.ConsumedBytes() != 64 {
		t.Fatalf("reserved=%d consumed=%d after 2x32B reads under 70B remaining, want 64", res.ReservedBytes(), res.ConsumedBytes())
	}
	if totalRead < 64 {
		t.Fatalf("totalRead = %d, expected at least 64 before abort", totalRead)
	}
	res.Release()
	if _, b, _ := mgr.InFlightBytes(); b != 0 {
		t.Fatalf("inFlightBucketsBytes = %d after Release, want 0", b)
	}

	// 2. Unknown-length stream hitting disk_min_free_bytes floor -> ErrInsufficientStorage (507).
	floorMgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		DBDir:            "/db",
		BucketsDir:       "/buckets",
		FreeSpaceFunc: func(dir string) (int64, error) {
			if dir == "/db" {
				return 5000, nil
			}
			return 1100, nil // 100 bytes headroom above floor (need strictly > 1000 remaining)
		},
	})
	floorRes, err := floorMgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      2,
		StorageType:   storage.StorageFiletree,
		ContentLength: -1,
		IsNewObject:   true,
	}, func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{}, nil
	})
	if err != nil {
		t.Fatalf("Reserve floor unknown-length: %v", err)
	}

	floorReader := floorRes.BoundedReader(bytes.NewReader(make([]byte, 256)))
	chunk := make([]byte, 64)
	n1, err1 := floorReader.Read(chunk)
	if err1 != nil || n1 != 64 {
		t.Fatalf("first 64B read: n=%d err=%v, want 64 and nil", n1, err1)
	}
	_, err2 := floorReader.Read(chunk)
	if !errors.Is(err2, storage.ErrInsufficientStorage) {
		t.Fatalf("second 64B read err = %v, want ErrInsufficientStorage", err2)
	}
	floorRes.Release()
	if _, b, _ := floorMgr.InFlightBytes(); b != 0 {
		t.Fatalf("inFlightBucketsBytes = %d after floor Release, want 0", b)
	}

	// 3. Declared ContentLength overrun fails with ErrQuotaExceeded.
	declRes, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      3,
		StorageType:   storage.StorageCAS,
		ContentLength: 10,
	}, func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{}, nil
	})
	if err != nil {
		t.Fatalf("Reserve declared length: %v", err)
	}
	defer declRes.Release()

	if _, err := io.ReadAll(declRes.BoundedReader(bytes.NewReader(make([]byte, 15)))); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("overrun BoundedReader err = %v, want ErrQuotaExceeded", err)
	}
}

func TestMaxObjectsCeilingAndOverwrite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr := quota.NewManager(quota.Config{})

	atCeilingSnap := func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{
			BucketMaxObjects: 2,
			CommittedObjects: 2,
		}, nil
	}

	if _, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      10,
		StorageType:   storage.StorageCAS,
		ContentLength: 5,
		IsNewObject:   true,
	}, atCeilingSnap); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("new object at max_objects err = %v, want ErrQuotaExceeded", err)
	}

	// Overwrites (IsNewObject: false) must still succeed at max_objects ceiling.
	owRes, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      10,
		StorageType:   storage.StorageCAS,
		ContentLength: 5,
		IsNewObject:   false,
	}, atCeilingSnap)
	if err != nil {
		t.Fatalf("overwrite at max_objects err = %v, want nil", err)
	}
	owRes.Release()

	// Concurrent race at max_objects - 1: exactly 1 succeeds, 1 rejected.
	nearCeilingSnap := func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{
			BucketMaxObjects: 2,
			CommittedObjects: 1,
		}, nil
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins atomic.Int32
	var errs atomic.Int32
	var held []*quota.Reservation
	var heldMu sync.Mutex

	for range 2 {
		wg.Go(func() {
			<-start
			res, err := mgr.Reserve(ctx, quota.ReserveRequest{
				BucketID:      11,
				StorageType:   storage.StorageMemory,
				ContentLength: 1,
				IsNewObject:   true,
			}, nearCeilingSnap)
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

	// After releasing the winning reservation, a new reservation succeeds again.
	afterRes, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      11,
		StorageType:   storage.StorageMemory,
		ContentLength: 1,
		IsNewObject:   true,
	}, nearCeilingSnap)
	if err != nil {
		t.Fatalf("Reserve after release err = %v", err)
	}
	afterRes.Release()
}

func TestSplitVolumeDiskMinFreeBytes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	freeSpace := map[string]int64{
		"/db":      1000, // <= floor 1000 triggers 507 for persistent kinds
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
	emptySnap := func(context.Context) (quota.Snapshot, error) { return quota.Snapshot{}, nil }

	// DBDir <= floor rejects CAS and Filetree, but allows Memory.
	if _, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageCAS, ContentLength: 10,
	}, emptySnap); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("CAS with DBDir <= floor err = %v, want ErrInsufficientStorage", err)
	}
	if _, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 2, StorageType: storage.StorageFiletree, ContentLength: -1,
	}, emptySnap); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("Filetree unknown-len with DBDir <= floor err = %v, want ErrInsufficientStorage", err)
	}
	memRes, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 3, StorageType: storage.StorageMemory, ContentLength: 10,
	}, emptySnap)
	if err != nil {
		t.Fatalf("Memory with DBDir <= floor err = %v, want nil", err)
	}
	memRes.Release()

	// Raise DBDir above floor and verify independent CAS vs Filetree volume accounting.
	fsMu.Lock()
	freeSpace["/db"] = 5000
	freeSpace["/cas"] = 1600     // 600 headroom above 1000 floor
	freeSpace["/buckets"] = 1600 // independent 600 headroom
	fsMu.Unlock()

	casRes, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageCAS, ContentLength: 600,
	}, emptySnap)
	if err != nil {
		t.Fatalf("CAS reserve 600 err = %v", err)
	}
	defer casRes.Release()

	// Filetree volume has independent inFlightBucketsBytes=0, so 500 succeeds.
	ftRes, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 2, StorageType: storage.StorageFiletree, ContentLength: 500,
	}, emptySnap)
	if err != nil {
		t.Fatalf("Filetree reserve 500 err = %v", err)
	}
	defer ftRes.Release()

	casInFlight, bucketsInFlight, memInFlight := mgr.InFlightBytes()
	if casInFlight != 600 || bucketsInFlight != 500 || memInFlight != 0 {
		t.Fatalf("InFlightBytes = (%d, %d, %d), want (600, 500, 0)", casInFlight, bucketsInFlight, memInFlight)
	}

	// CAS now has freeTarget - inFlightCASBytes = 1600 - 600 = 1000 <= floor (1000),
	// so even an unknown-length (ContentLength: -1) CAS reservation must fail with 507!
	if _, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageCAS, ContentLength: -1,
	}, emptySnap); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("CAS unknown-len at floor err = %v, want ErrInsufficientStorage", err)
	}
}

func TestDiskMaxBytesMemoryMaxBytesAndReleaseIdempotency(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr := quota.NewManager(quota.Config{
		MemoryMaxBytes: 100,
		DiskMaxBytes:   200,
	})

	// MemoryMaxBytes enforcement.
	memSnap := func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{GlobalMemUsed: 40}, nil
	}
	rMem, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 50,
	}, memSnap)
	if err != nil {
		t.Fatalf("Reserve memory 50 err = %v", err)
	}
	if _, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 1, StorageType: storage.StorageMemory, ContentLength: 11,
	}, memSnap); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("Reserve memory over MemoryMaxBytes err = %v, want ErrQuotaExceeded", err)
	}

	// Failed Commit must not release reservation prematurely; explicit Release is idempotent.
	sentinel := errors.New("abort commit")
	if err := mgr.Commit(ctx, rMem, func(context.Context) error {
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("Commit error = %v, want sentinel", err)
	}
	if _, _, m := mgr.InFlightBytes(); m != 50 {
		t.Fatalf("inFlightMemBytes after failed Commit = %d, want 50", m)
	}
	rMem.Release()
	rMem.Release()
	if _, _, m := mgr.InFlightBytes(); m != 0 {
		t.Fatalf("inFlightMemBytes after idempotent Release = %d, want 0", m)
	}

	// DiskMaxBytes shared across CAS + Filetree.
	diskSnap := func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{GlobalDiskUsed: 50}, nil
	}
	rCAS, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 2, StorageType: storage.StorageCAS, ContentLength: 100,
	}, diskSnap)
	if err != nil {
		t.Fatalf("Reserve CAS 100 err = %v", err)
	}
	defer rCAS.Release()

	if _, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 3, StorageType: storage.StorageFiletree, ContentLength: 51,
	}, diskSnap); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("Reserve Filetree exceeding DiskMaxBytes err = %v, want ErrQuotaExceeded", err)
	}
	rFT, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID: 3, StorageType: storage.StorageFiletree, ContentLength: 50,
	}, diskSnap)
	if err != nil {
		t.Fatalf("Reserve Filetree 50 err = %v", err)
	}
	rFT.Release()
	rFT.Release()
	c, b, m := mgr.InFlightBytes()
	if c != 100 || b != 0 || m != 0 {
		t.Fatalf("InFlightBytes = (%d, %d, %d), want (100, 0, 0)", c, b, m)
	}
}

func TestOverwriteAtBucketByteCeiling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr := quota.NewManager(quota.Config{
		MemoryMaxBytes: 300,
	})

	snapAtCeiling := func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{
			BucketMaxBytes: 100,
			CommittedBytes: 100,
			GlobalMemUsed:  100,
		}, nil
	}

	// Known-length same-size overwrite (100 -> 100) in a full 100-byte bucket must be allowed.
	resSame, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      1,
		StorageType:   storage.StorageMemory,
		ContentLength: 100,
		ExistingBytes: 100,
		IsNewObject:   false,
	}, snapAtCeiling)
	if err != nil {
		t.Fatalf("Reserve same-size overwrite at ceiling err = %v, want nil", err)
	}
	// Physical memory still tracks the incoming 100 bytes while staging.
	if _, _, mem := mgr.InFlightBytes(); mem != 100 {
		t.Fatalf("inFlightMemBytes = %d, want 100", mem)
	}
	resSame.Release()

	// Known-length smaller overwrite (100 -> 50) in a full 100-byte bucket must be allowed.
	resSmaller, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      1,
		StorageType:   storage.StorageMemory,
		ContentLength: 50,
		ExistingBytes: 100,
		IsNewObject:   false,
	}, snapAtCeiling)
	if err != nil {
		t.Fatalf("Reserve smaller overwrite at ceiling err = %v, want nil", err)
	}
	resSmaller.Release()

	// Known-length larger overwrite (100 -> 101) in a full 100-byte bucket must fail immediately.
	if _, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      1,
		StorageType:   storage.StorageMemory,
		ContentLength: 101,
		ExistingBytes: 100,
		IsNewObject:   false,
	}, snapAtCeiling); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("Reserve larger overwrite at ceiling err = %v, want ErrQuotaExceeded", err)
	}

	// Unknown-length overwrite (100 -> 100) succeeds, but streaming 101 bytes aborts with ErrQuotaExceeded.
	resChunked, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      1,
		StorageType:   storage.StorageMemory,
		ContentLength: -1,
		ExistingBytes: 100,
		IsNewObject:   false,
	}, snapAtCeiling)
	if err != nil {
		t.Fatalf("Reserve chunked overwrite err = %v", err)
	}
	defer resChunked.Release()
	if err := resChunked.Consume(100); err != nil {
		t.Fatalf("Consume 100 on chunked overwrite err = %v, want nil", err)
	}
	if err := resChunked.Consume(1); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("Consume 101st byte on chunked overwrite err = %v, want ErrQuotaExceeded", err)
	}
}

func TestCheckVectorsDiskFloor(t *testing.T) {
	t.Parallel()

	// Nil manager and disabled floor (DiskMinFreeBytes <= 0) are safe no-ops.
	var nilMgr *quota.Manager
	if err := nilMgr.CheckVectorsDiskFloor(1024); err != nil {
		t.Fatalf("nil CheckVectorsDiskFloor err = %v, want nil", err)
	}

	called := false
	disabledMgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 0,
		VectorsDir:       t.TempDir(),
		FreeSpaceFunc: func(string) (int64, error) {
			called = true
			return 0, nil
		},
	})
	if err := disabledMgr.CheckVectorsDiskFloor(1024); err != nil {
		t.Fatalf("disabled floor err = %v, want nil", err)
	}
	if called {
		t.Fatal("FreeSpaceFunc should not be called when DiskMinFreeBytes <= 0")
	}

	emptyDirMgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		VectorsDir:       "   ",
		FreeSpaceFunc: func(string) (int64, error) {
			called = true
			return 0, nil
		},
	})
	if err := emptyDirMgr.CheckVectorsDiskFloor(1024); err != nil {
		t.Fatalf("empty VectorsDir err = %v, want nil", err)
	}
	if called {
		t.Fatal("FreeSpaceFunc should not be called when VectorsDir is empty")
	}

	// Existing VectorsDir checks directly against VectorsDir.
	existingDir := filepath.Join(t.TempDir(), "vectors")
	if err := os.MkdirAll(existingDir, 0o700); err != nil {
		t.Fatalf("mkdir existingDir: %v", err)
	}
	var gotDir string
	freeAvail := int64(1600)
	mgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		VectorsDir:       existingDir,
		FreeSpaceFunc: func(dir string) (int64, error) {
			gotDir = dir
			return freeAvail, nil
		},
	})

	if err := mgr.CheckVectorsDiskFloor(600); err != nil {
		t.Fatalf("CheckVectorsDiskFloor(600) with 600 headroom err = %v, want nil", err)
	}
	if gotDir != existingDir {
		t.Fatalf("checked dir = %q, want %q", gotDir, existingDir)
	}
	if err := mgr.CheckVectorsDiskFloor(601); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("CheckVectorsDiskFloor(601) err = %v, want ErrInsufficientStorage", err)
	}

	freeAvail = 1000 // at floor -> rejects even 0-byte write
	if err := mgr.CheckVectorsDiskFloor(0); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("CheckVectorsDiskFloor(0) at floor err = %v, want ErrInsufficientStorage", err)
	}
	freeAvail = 500 // below floor
	if err := mgr.CheckVectorsDiskFloor(10); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("CheckVectorsDiskFloor(10) below floor err = %v, want ErrInsufficientStorage", err)
	}

	// Non-existent lazy VectorsDir walks up to nearest existing ancestor directory.
	base := t.TempDir()
	lazyNested := filepath.Join(base, "sub", "vectors")
	var lazyCheckedDir string
	lazyFree := int64(2000)
	lazyMgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		VectorsDir:       lazyNested,
		FreeSpaceFunc: func(dir string) (int64, error) {
			lazyCheckedDir = dir
			return lazyFree, nil
		},
	})
	if err := lazyMgr.CheckVectorsDiskFloor(1000); err != nil {
		t.Fatalf("lazy CheckVectorsDiskFloor(1000) err = %v, want nil", err)
	}
	if lazyCheckedDir != base {
		t.Fatalf("lazy checked dir = %q, want ancestor %q", lazyCheckedDir, base)
	}
	if _, err := os.Stat(filepath.Join(base, "sub")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CheckVectorsDiskFloor must not create lazy VectorsDir, stat err = %v", err)
	}

	lazyFree = 999
	if err := lazyMgr.CheckVectorsDiskFloor(0); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("lazy CheckVectorsDiskFloor under floor err = %v, want ErrInsufficientStorage", err)
	}

	// Real layout.FreeSpace works on a non-existent lazy VectorsDir by falling back to existing parent.
	realMgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1,
		VectorsDir:       filepath.Join(t.TempDir(), "vectors"),
	})
	if err := realMgr.CheckVectorsDiskFloor(1); err != nil {
		t.Fatalf("real lazy CheckVectorsDiskFloor(1) err = %v, want nil", err)
	}
	if err := realMgr.CheckVectorsDiskFloor(math.MaxInt64); !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("real lazy CheckVectorsDiskFloor(MaxInt64) err = %v, want ErrInsufficientStorage", err)
	}

	// FreeSpaceFunc errors are wrapped and propagated.
	fsErr := errors.New("statfs failed")
	errMgr := quota.NewManager(quota.Config{
		DiskMinFreeBytes: 1000,
		VectorsDir:       base,
		FreeSpaceFunc: func(string) (int64, error) {
			return 0, fsErr
		},
	})
	if err := errMgr.CheckVectorsDiskFloor(10); !errors.Is(err, fsErr) {
		t.Fatalf("CheckVectorsDiskFloor error propagation = %v, want %v", err, fsErr)
	}
}

func TestVectorMemoryQuotaAndSharedPoolInteraction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Nil manager safety.
	var nilMgr *quota.Manager
	if err := nilMgr.ReserveVectorMemory(100, nil); err != nil {
		t.Fatalf("nil ReserveVectorMemory err = %v, want nil", err)
	}
	nilMgr.ReleaseVectorMemory(100)
	if got := nilMgr.VectorMemoryBytes(); got != 0 {
		t.Fatalf("nil VectorMemoryBytes = %d, want 0", got)
	}

	// Unlimited MemoryMaxBytes still tracks vector memory accurately and clamps releases at 0.
	unlimited := quota.NewManager(quota.Config{})
	if err := unlimited.ReserveVectorMemory(250, nil); err != nil {
		t.Fatalf("unlimited ReserveVectorMemory err = %v", err)
	}
	if err := unlimited.ReserveVectorMemory(0, nil); err != nil {
		t.Fatalf("unlimited ReserveVectorMemory(0) err = %v", err)
	}
	if err := unlimited.ReserveVectorMemory(-10, nil); err != nil {
		t.Fatalf("unlimited ReserveVectorMemory(-10) err = %v", err)
	}
	if got := unlimited.VectorMemoryBytes(); got != 250 {
		t.Fatalf("unlimited VectorMemoryBytes = %d, want 250", got)
	}
	unlimited.ReleaseVectorMemory(-5) // no-op
	if got := unlimited.VectorMemoryBytes(); got != 250 {
		t.Fatalf("VectorMemoryBytes after negative release = %d, want 250", got)
	}
	unlimited.ReleaseVectorMemory(400) // clamps to 0
	if got := unlimited.VectorMemoryBytes(); got != 0 {
		t.Fatalf("VectorMemoryBytes after over-release = %d, want 0", got)
	}

	// Shared MemoryMaxBytes pool between S3 memory uploads and ephemeral vector indexes.
	const capBytes = int64(1000)
	var committedObjMem atomic.Int64
	committedObjMem.Store(300)
	objMemFn := func() int64 { return committedObjMem.Load() }

	mgr := quota.NewManager(quota.Config{
		MemoryMaxBytes: capBytes,
	})
	memSnap := func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{GlobalMemUsed: committedObjMem.Load()}, nil
	}

	// Reserve 400B for vectors -> total committed = 300 obj + 400 vec = 700 / 1000.
	if err := mgr.ReserveVectorMemory(400, objMemFn); err != nil {
		t.Fatalf("ReserveVectorMemory(400) err = %v", err)
	}
	if got := mgr.VectorMemoryBytes(); got != 400 {
		t.Fatalf("VectorMemoryBytes = %d, want 400", got)
	}

	// S3 memory Reserve sees committed vector memory: 301B fails, 250B succeeds.
	if _, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      1,
		StorageType:   storage.StorageMemory,
		ContentLength: 301,
	}, memSnap); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("S3 memory Reserve(301) with 300 obj + 400 vec err = %v, want ErrQuotaExceeded", err)
	}
	inFlightRes, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      1,
		StorageType:   storage.StorageMemory,
		ContentLength: 250,
	}, memSnap)
	if err != nil {
		t.Fatalf("S3 memory Reserve(250) err = %v", err)
	}
	defer inFlightRes.Release()

	// While 250B S3 upload is in-flight (300 + 400 + 250 = 950 / 1000):
	// 51B vector reservation fails without mutating VectorMemoryBytes (no eviction).
	if err := mgr.ReserveVectorMemory(51, objMemFn); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("ReserveVectorMemory(51) over cap err = %v, want ErrQuotaExceeded", err)
	}
	if got := mgr.VectorMemoryBytes(); got != 400 {
		t.Fatalf("VectorMemoryBytes mutated on rejection = %d, want 400", got)
	}

	// Exact ceiling (50B) succeeds -> 300 + 450 + 250 = 1000 / 1000.
	if err := mgr.ReserveVectorMemory(50, objMemFn); err != nil {
		t.Fatalf("ReserveVectorMemory(50) at exact ceiling err = %v", err)
	}
	if got := mgr.VectorMemoryBytes(); got != 450 {
		t.Fatalf("VectorMemoryBytes = %d, want 450", got)
	}

	// Unknown-length S3 memory Consume and ConsumePhysical must also see vectorMemBytes.
	chunkedRes, err := mgr.Reserve(ctx, quota.ReserveRequest{
		BucketID:      1,
		StorageType:   storage.StorageMemory,
		ContentLength: -1,
	}, memSnap)
	if err != nil {
		t.Fatalf("Reserve unknown-length memory err = %v", err)
	}
	defer chunkedRes.Release()
	if err := chunkedRes.Consume(1); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("chunked Consume(1) at ceiling err = %v, want ErrQuotaExceeded", err)
	}
	if err := chunkedRes.ConsumePhysical(1); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("chunked ConsumePhysical(1) at ceiling err = %v, want ErrQuotaExceeded", err)
	}

	// Releasing 200B of vector memory frees headroom for both S3 uploads and new vectors.
	mgr.ReleaseVectorMemory(200)
	if got := mgr.VectorMemoryBytes(); got != 250 {
		t.Fatalf("VectorMemoryBytes after Release(200) = %d, want 250", got)
	}
	if err := chunkedRes.Consume(150); err != nil {
		t.Fatalf("chunked Consume(150) after vector release err = %v", err)
	}
	if err := chunkedRes.ConsumePhysical(50); err != nil {
		t.Fatalf("chunked ConsumePhysical(50) after vector release err = %v", err)
	}
	if err := chunkedRes.Consume(1); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("chunked Consume(1) back at ceiling err = %v, want ErrQuotaExceeded", err)
	}

	// Concurrent race between vector memory reservations and S3 memory reservations under a shared cap.
	raceMgr := quota.NewManager(quota.Config{MemoryMaxBytes: 100})
	emptyMemSnap := func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{}, nil
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var vecWins atomic.Int32
	var objWins atomic.Int32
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
			res, err := raceMgr.Reserve(ctx, quota.ReserveRequest{
				BucketID:      2,
				StorageType:   storage.StorageMemory,
				ContentLength: 25,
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

	totalWins := vecWins.Load() + objWins.Load()
	if totalWins != 4 {
		t.Fatalf("concurrent shared-cap total wins = %d (vec=%d obj=%d), want 4", totalWins, vecWins.Load(), objWins.Load())
	}
	_, _, memInFlight := raceMgr.InFlightBytes()
	if raceMgr.VectorMemoryBytes()+memInFlight != 100 {
		t.Fatalf("VectorMemoryBytes(%d) + inFlightMem(%d) = %d, want 100",
			raceMgr.VectorMemoryBytes(), memInFlight, raceMgr.VectorMemoryBytes()+memInFlight)
	}
	for _, r := range objHeld {
		r.Release()
	}
	raceMgr.ReleaseVectorMemory(raceMgr.VectorMemoryBytes())
	if raceMgr.VectorMemoryBytes() != 0 {
		t.Fatalf("VectorMemoryBytes after cleanup = %d, want 0", raceMgr.VectorMemoryBytes())
	}
}
