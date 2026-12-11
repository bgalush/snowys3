package server_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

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
