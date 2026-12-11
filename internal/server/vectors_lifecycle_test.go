package server_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.laravel.com/hash"

	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/services"
)

func TestServerStartupVectorReconciliationReadyzAndCleanShutdown(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	vectorsDir := filepath.Join(base, "nvme-vectors")

	newCfg := func() server.Config {
		return server.Config{
			Dev: true,
			Storage: snowycfg.StorageConfig{
				DataDir:       dataDir,
				VectorsDir:    vectorsDir,
				SQLiteSyncOff: true,
				TemplateDB:    testutil.MustTemplateDBBytes(t),
			},
			HTTP: snowycfg.HTTPConfig{
				ShutdownTimeout: 5 * time.Second,
			},
			Security: snowycfg.SecurityConfig{
				HashingRounds: hash.MinRounds,
			},
			Maintenance: snowycfg.MaintenanceConfig{
				DisableBackgroundWorkers: true,
				DisableShutdownBackup:    true,
			},
			Telemetry: snowycfg.TelemetryConfig{
				LogWriter: io.Discard,
			},
			BootstrapStderr: io.Discard,
		}
	}

	// 1. Fresh boot: vectors/ must stay lazy (not created), /snowy/readyz must return 200 OK.
	srv1, err := server.New(context.Background(), newCfg())
	if err != nil {
		t.Fatalf("server.New (first boot): %v", err)
	}
	if srv1.Dirs.VectorsDir != vectorsDir {
		t.Fatalf("srv1.Dirs.VectorsDir = %q, want %q", srv1.Dirs.VectorsDir, vectorsDir)
	}
	if _, err := os.Stat(vectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected lazy VectorsDir %s not to exist on fresh boot, err=%v", vectorsDir, err)
	}

	rec := httptest.NewRecorder()
	srv1.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("readyz before vectors init status = %d, want 200", rec.Code)
	}

	appCtx := srv1.App.Context(context.Background())
	svc1 := services.From(appCtx)
	if svc1 == nil || svc1.Vectors == nil || svc1.VectorCleaner == nil {
		t.Fatal("expected initialized Vectors and VectorCleaner on Services")
	}

	// Create two persistent CAS buckets and vector indexes on both, plus an orphaned index for a non-existent bucket.
	keepBkt, err := svc1.Store.CreateBucket(appCtx, storage.CreateBucketInput{
		Name:        "keep-docs",
		StorageType: storage.StorageCAS,
	})
	if err != nil {
		t.Fatalf("CreateBucket(keep-docs): %v", err)
	}
	keepRef := vectors.BucketRef{ID: keepBkt.ID, Name: keepBkt.Name, StorageType: storage.StorageCAS}
	orphanRef := vectors.BucketRef{ID: 99999, Name: "ghost-bucket", StorageType: storage.StorageCAS}

	for _, ref := range []vectors.BucketRef{keepRef, orphanRef} {
		if _, err := svc1.Vectors.CreateIndex(appCtx, ref, vectors.CreateIndexInput{
			Name:           "default",
			Dimension:      3,
			DistanceMetric: vectors.MetricCosine,
		}); err != nil {
			t.Fatalf("CreateIndex(%s): %v", ref.Name, err)
		}
		if _, err := svc1.Vectors.PutVectors(appCtx, ref, "default", []vectors.VectorInput{
			{Key: "keep-item", Vector: []float32{1, 0, 0}, ObjectKey: "stay.txt"},
			{Key: "drop-item", Vector: []float32{0, 1, 0}, ObjectKey: "gone.txt"},
		}); err != nil {
			t.Fatalf("PutVectors(%s): %v", ref.Name, err)
		}
	}

	// Verify /snowy/readyz is 200 while vectors.sqlite is opened and healthy.
	rec = httptest.NewRecorder()
	srv1.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("readyz with opened vectors.sqlite status = %d, want 200", rec.Code)
	}

	// Enqueue an async vector cleanup right before clean shutdown so shutdown must drain it
	// BEFORE checkpointing and closing vectors.sqlite.
	svc1.VectorCleaner.EnqueueObjectDeleted(keepRef, "gone.txt", "")

	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}

	// Verify vectors.sqlite WAL was truncated on clean shutdown: copying vectors.sqlite alone
	// (without -wal/-shm) must preserve keep-item and reflect the drained deletion of drop-item.
	rawVecDB, err := os.ReadFile(srv1.Dirs.VectorsDBPath())
	if err != nil {
		t.Fatalf("ReadFile(vectors.sqlite): %v", err)
	}
	copiedVecDB := filepath.Join(t.TempDir(), "copied-vectors.sqlite")
	if err := os.WriteFile(copiedVecDB, rawVecDB, 0o600); err != nil {
		t.Fatalf("WriteFile(copiedVecDB): %v", err)
	}
	checkMgr, err := vectors.NewManager(vectors.Config{VectorsDBPath: copiedVecDB})
	if err != nil {
		t.Fatalf("open copied vectors.sqlite: %v", err)
	}
	items, err := checkMgr.ListItems(context.Background(), keepRef, "default", vectors.ListItemsInput{})
	_ = checkMgr.Close(context.Background())
	if err != nil {
		t.Fatalf("ListItems on copied vectors.sqlite: %v", err)
	}
	if len(items.Items) != 1 || items.Items[0].Key != "keep-item" {
		t.Fatalf("copied vectors.sqlite items = %+v, want only keep-item after drain + WAL truncate", items.Items)
	}

	// 2. Restart server against the same dirs: startup reconciliation must drop ghost-bucket's
	// orphaned vector index while preserving keep-docs's index and item.
	srv2, err := server.New(context.Background(), newCfg())
	if err != nil {
		t.Fatalf("server.New (second boot): %v", err)
	}
	defer func() { _ = srv2.Close() }()

	appCtx2 := srv2.App.Context(context.Background())
	svc2 := services.From(appCtx2)

	keepIdx, err := svc2.Vectors.GetIndex(appCtx2, keepRef, "default")
	if err != nil {
		t.Fatalf("keep-docs index missing after boot reconciliation: %v", err)
	}
	if keepIdx.VectorCount != 1 {
		t.Fatalf("keep-docs vector_count = %d, want 1", keepIdx.VectorCount)
	}
	if _, err := svc2.Vectors.GetIndex(appCtx2, orphanRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
		t.Fatalf("ghost-bucket index err = %v, want ErrIndexNotFound after boot reconciliation", err)
	}

	// 3. Closing svc2.Vectors directly makes Ping fail -> /snowy/readyz MUST return 503 Service Unavailable.
	if err := svc2.Vectors.Close(context.Background()); err != nil {
		t.Fatalf("svc2.Vectors.Close: %v", err)
	}
	rec = httptest.NewRecorder()
	srv2.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz after vectors manager closed status = %d, want 503", rec.Code)
	}
}

func TestServerStartupRejectsUnsupportedVectorsLayoutVersion(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	vectorsDir := filepath.Join(base, "vectors")
	if err := os.MkdirAll(vectorsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(vectors): %v", err)
	}
	if err := os.WriteFile(filepath.Join(vectorsDir, layout.VersionMarkerFile), []byte(`{"version":2}`+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(marker): %v", err)
	}

	_, err := server.New(context.Background(), server.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       dataDir,
			VectorsDir:    vectorsDir,
			SQLiteSyncOff: true,
			TemplateDB:    testutil.MustTemplateDBBytes(t),
		},
		Security:        snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Maintenance:     snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true, DisableShutdownBackup: true},
		Telemetry:       snowycfg.TelemetryConfig{LogWriter: io.Discard},
		BootstrapStderr: io.Discard,
	})
	if !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("server.New with vectors layout v2 err = %v, want layout.ErrUnsupportedLayoutVersion", err)
	}
}
