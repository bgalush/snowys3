package server_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func seedVectorIndexWithTwoItems(t *testing.T, ctx context.Context, mgr *vectors.Manager, ref vectors.BucketRef) {
	t.Helper()
	if _, err := mgr.CreateIndex(ctx, ref, vectors.CreateIndexInput{
		Name:           "default",
		Dimension:      3,
		DistanceMetric: vectors.MetricCosine,
	}); err != nil {
		t.Fatalf("CreateIndex(%s): %v", ref.Name, err)
	}
	if _, err := mgr.PutVectors(ctx, ref, "default", []vectors.VectorInput{
		{Key: "keep-item", Vector: []float32{1, 0, 0}, ObjectKey: "stay.txt"},
		{Key: "drop-item", Vector: []float32{0, 1, 0}, ObjectKey: "gone.txt"},
	}); err != nil {
		t.Fatalf("PutVectors(%s): %v", ref.Name, err)
	}
}

func TestServerStartupVectorReconciliationAndPreCloseDrain(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	vectorsDir := filepath.Join(base, "nvme-vectors")
	opts := []tests.ServerOption{
		tests.WithDev(true),
		tests.WithDataDir(dataDir),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.Storage.VectorsDir = vectorsDir
			cfg.HTTP.ShutdownTimeout = 5 * time.Second
			cfg.Maintenance.DisableBackgroundWorkers = true
		}),
	}

	// 1. First boot: create a persisted bucket + vector index AND an orphaned ghost-bucket index.
	srv1 := tests.StartServer(t, opts...)
	appCtx := srv1.App.Context(context.Background())
	svc1 := services.From(appCtx)

	keepBkt, err := svc1.Store.CreateBucket(appCtx, storage.CreateBucketInput{
		Name:        "keep-docs",
		StorageType: storage.StorageCAS,
	})
	if err != nil {
		t.Fatalf("CreateBucket(keep-docs): %v", err)
	}
	keepRef := vectors.BucketRef{ID: keepBkt.ID, Name: keepBkt.Name, StorageType: storage.StorageCAS}
	orphanRef := vectors.BucketRef{ID: 99999, Name: "ghost-bucket", StorageType: storage.StorageCAS}

	seedVectorIndexWithTwoItems(t, appCtx, svc1.Vectors, keepRef)
	seedVectorIndexWithTwoItems(t, appCtx, svc1.Vectors, orphanRef)

	// Enqueue async cleanup right before Close to verify VectorCleaner drains BEFORE vectors.sqlite closes.
	svc1.VectorCleaner.EnqueueObjectDeleted(keepRef, "gone.txt", "")
	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}

	// 2. Restart against the same dirs: startup reconciliation must drop ghost-bucket's orphan index
	// while preserving keep-docs's index with only keep-item remaining from pre-close drain.
	srv2 := tests.StartServer(t, opts...)
	appCtx2 := srv2.App.Context(context.Background())
	svc2 := services.From(appCtx2)

	items, err := svc2.Vectors.ListItems(appCtx2, keepRef, "default", vectors.ListItemsInput{})
	if err != nil {
		t.Fatalf("ListItems(keep-docs) after restart: %v", err)
	}
	if len(items.Items) != 1 || items.Items[0].Key != "keep-item" {
		t.Fatalf("keep-docs items after pre-close drain + restart = %+v, want only keep-item", items.Items)
	}
	if _, err := svc2.Vectors.GetIndex(appCtx2, orphanRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
		t.Fatalf("ghost-bucket index err = %v, want ErrIndexNotFound after boot reconciliation", err)
	}
}

func TestServerStartupRejectsUnsupportedVectorsLayoutVersion(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	vectorsDir := filepath.Join(base, "vectors")
	if err := os.MkdirAll(vectorsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(vectors): %v", err)
	}
	if err := os.WriteFile(filepath.Join(vectorsDir, layout.VersionMarkerFile), []byte(`{"version":2}`+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(marker): %v", err)
	}

	_, err := tests.TryNewServer(t,
		tests.WithDev(true),
		tests.WithDataDir(filepath.Join(base, "data")),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.Storage.VectorsDir = vectorsDir
			cfg.Maintenance.DisableBackgroundWorkers = true
		}),
	)
	if !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("server.New with vectors layout v2 err = %v, want layout.ErrUnsupportedLayoutVersion", err)
	}
}

func pinExternalSQLiteReadLock(t *testing.T, dbPath, query string) func() {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open external reader %s: %v", dbPath, err)
	}
	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		_ = db.Close()
		t.Fatalf("begin read tx %s: %v", dbPath, err)
	}
	var n int
	if err := tx.QueryRowContext(context.Background(), query).Scan(&n); err != nil {
		_ = tx.Rollback()
		_ = db.Close()
		t.Fatalf("pin read mark %s: %v", dbPath, err)
	}
	return func() {
		_ = tx.Rollback()
		_ = db.Close()
	}
}

func TestServerCleanShutdownSucceedsWithExternalWALReaders(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	srv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithDataDir(filepath.Join(base, "data")),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.Storage.VectorsDir = filepath.Join(base, "vectors")
			cfg.HTTP.ShutdownTimeout = 5 * time.Second
			cfg.Maintenance.DisableBackgroundWorkers = true
		}),
	)

	appCtx := srv.App.Context(context.Background())
	svc := services.From(appCtx)
	bkt, err := svc.Store.CreateBucket(appCtx, storage.CreateBucketInput{
		Name:        "litestream-docs",
		StorageType: storage.StorageCAS,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	bktRef := vectors.BucketRef{ID: bkt.ID, Name: bkt.Name, StorageType: storage.StorageCAS}
	seedVectorIndexWithTwoItems(t, appCtx, svc.Vectors, bktRef)

	// Hold external read-only SQLite transactions on both databases to simulate
	// a WAL-tailing sidecar like Litestream holding read marks during shutdown.
	releaseMain := pinExternalSQLiteReadLock(t, srv.Dirs.DBPath(), "SELECT COUNT(*) FROM buckets")
	defer releaseMain()
	releaseVec := pinExternalSQLiteReadLock(t, srv.Dirs.VectorsDBPath(), "SELECT COUNT(*) FROM vector_indexes")
	defer releaseVec()

	// Commit additional writes while external readers hold older WAL snapshots.
	if _, err := svc.Store.CreateBucket(appCtx, storage.CreateBucketInput{
		Name:        "litestream-docs-2",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket(2): %v", err)
	}
	if _, err := svc.Vectors.PutVectors(appCtx, bktRef, "default", []vectors.VectorInput{
		{Key: "extra-item", Vector: []float32{0, 0, 1}},
	}); err != nil {
		t.Fatalf("PutVectors(extra): %v", err)
	}

	start := time.Now()
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close with active external WAL readers failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("srv.Close stalled for %v behind external WAL readers", elapsed)
	}

	// Release external readers and confirm reopening sees all committed main-DB and vector writes intact.
	releaseMain()
	releaseVec()

	mainCheckDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(srv.Dirs.DBPath())+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("reopen snowy.sqlite: %v", err)
	}
	var bucketCount int
	err = mainCheckDB.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM buckets WHERE name IN ('litestream-docs', 'litestream-docs-2')").Scan(&bucketCount)
	_ = mainCheckDB.Close()
	if err != nil {
		t.Fatalf("query recovered buckets: %v", err)
	}
	if bucketCount != 2 {
		t.Fatalf("recovered buckets count = %d, want 2 (litestream-docs, litestream-docs-2)", bucketCount)
	}

	checkMgr, err := vectors.NewManager(vectors.Config{VectorsDBPath: srv.Dirs.VectorsDBPath()})
	if err != nil {
		t.Fatalf("reopen vectors.sqlite: %v", err)
	}
	items, err := checkMgr.ListItems(context.Background(), bktRef, "default", vectors.ListItemsInput{})
	_ = checkMgr.Close(context.Background())
	if err != nil {
		t.Fatalf("ListItems after shutdown: %v", err)
	}
	if len(items.Items) != 3 {
		t.Fatalf("recovered vectors count = %d, want 3", len(items.Items))
	}
}
