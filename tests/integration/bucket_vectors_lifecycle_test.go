package integration_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/services"
)

func waitForVectorCount(t *testing.T, ctx context.Context, mgr *vectors.Manager, ref vectors.BucketRef, indexName string, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastCount int64 = -1
	var lastErr error
	for time.Now().Before(deadline) {
		idx, err := mgr.GetIndex(ctx, ref, indexName)
		if err == nil && idx.VectorCount == want {
			return
		}
		lastErr = err
		if err == nil {
			lastCount = idx.VectorCount
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("bucket %q index %q vector_count did not reach %d within %s (last count=%d, err=%v)", ref.Name, indexName, want, timeout, lastCount, lastErr)
}

func bucketRefFromStore(t *testing.T, env *testEnv, bucketName string) vectors.BucketRef {
	t.Helper()
	appCtx := env.srv.App.Context(t.Context())
	bkt, err := services.From(appCtx).Store.GetBucket(appCtx, bucketName)
	if err != nil {
		t.Fatalf("GetBucket(%s): %v", bucketName, err)
	}
	return vectors.BucketRef{ID: bkt.ID, Name: bkt.Name, StorageType: bkt.StorageType}
}

func seedVectorIndexWithItems(t *testing.T, env *testEnv, bucketName, indexName, metric string, items ...vectors.VectorInput) vectors.BucketRef {
	t.Helper()
	appCtx := env.srv.App.Context(t.Context())
	mgr := services.From(appCtx).Vectors
	ref := bucketRefFromStore(t, env, bucketName)

	if _, err := mgr.CreateIndex(appCtx, ref, vectors.CreateIndexInput{
		Name:           indexName,
		Dimension:      2,
		DistanceMetric: metric,
	}); err != nil {
		t.Fatalf("CreateIndex(%s/%s): %v", bucketName, indexName, err)
	}
	if len(items) > 0 {
		if _, err := mgr.PutVectors(appCtx, ref, indexName, items); err != nil {
			t.Fatalf("PutVectors(%s/%s): %v", bucketName, indexName, err)
		}
	}
	return ref
}

func assertVectorIndexPresence(t *testing.T, env *testEnv, ref vectors.BucketRef, indexName string, wantExists bool, wantCount int64) {
	t.Helper()
	appCtx := env.srv.App.Context(t.Context())
	idx, err := services.From(appCtx).Vectors.GetIndex(appCtx, ref, indexName)
	if !wantExists {
		if !errors.Is(err, vectors.ErrIndexNotFound) {
			t.Fatalf("expected index %s/%s dropped, got (%+v, %v)", ref.Name, indexName, idx, err)
		}
		return
	}
	if err != nil || (wantCount >= 0 && idx.VectorCount != wantCount) {
		t.Fatalf("expected index %s/%s present with count=%d, got (%+v, %v)", ref.Name, indexName, wantCount, idx, err)
	}
}

func assertReadyzStatus(t *testing.T, env *testEnv, wantStatus int) {
	t.Helper()
	resp, body := env.doRawHTTP(http.MethodGet, "/snowy/readyz", nil, nil)
	if resp.StatusCode != wantStatus {
		t.Fatalf("/snowy/readyz = (%d, %q), want %d", resp.StatusCode, string(body), wantStatus)
	}
}

func TestBucketVectorDeleteBucketGuardsAndForceDelete(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	adminH := env.s3(env.s3Client(env.adminKey))

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyDeleteBucketVectorGuard(t, env, adminH.withT(t), kind)
	})

	t.Run("force delete blocked by object lock preserves vectors", func(t *testing.T) {
		verifyLockedBucketForceDeletePreservesVectors(t, env, adminH.withT(t))
	})
}

func verifyDeleteBucketVectorGuard(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType) {
	t.Helper()
	ctx := t.Context()
	svc := services.From(env.srv.App.Context(ctx))

	// 1. Non-empty vector index blocks both S3 and Control-Plane non-force DeleteBucket with 409.
	nonEmptyBkt := fmt.Sprintf("vec-del-guard-%s", kind)
	env.createBucketCP(env.adminToken, nonEmptyBkt, kind)
	nonEmptyRef := seedVectorIndexWithItems(t, env, nonEmptyBkt, "default", vectors.MetricCosine,
		vectors.VectorInput{Key: "vec-1", Vector: []float32{1, 0}},
	)

	_, err := h.client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(nonEmptyBkt)})
	assertS3Error(t, err, http.StatusConflict, "BucketNotEmpty")
	env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+nonEmptyBkt, env.adminToken, nil, http.StatusConflict, nil)
	assertVectorIndexPresence(t, env, nonEmptyRef, "default", true, 1)

	// Control-Plane DELETE ?force=true drops objects AND non-empty vector indexes and frees memory quota.
	h.mustPut(nonEmptyBkt, "obj.txt", []byte("payload"))
	env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+nonEmptyBkt+"?force=true", env.adminToken, nil, http.StatusNoContent, nil)
	assertVectorIndexPresence(t, env, nonEmptyRef, "default", false, -1)
	if kind == storage.StorageMemory && svc.Quota.VectorMemoryBytes() != 0 {
		t.Fatalf("memory bucket VectorMemoryBytes after force delete = %d, want 0", svc.Quota.VectorMemoryBytes())
	}

	// 2. Bucket with an S3 object AND an empty (0-vector) index:
	// non-force S3 DeleteBucket must fail 409 AND NOT drop the empty vector index.
	emptyIdxBkt := fmt.Sprintf("vec-del-empty-%s", kind)
	env.createBucketCP(env.adminToken, emptyIdxBkt, kind)
	emptyIdxRef := seedVectorIndexWithItems(t, env, emptyIdxBkt, "default", vectors.MetricEuclidean)
	h.mustPut(emptyIdxBkt, "blocker.txt", []byte("block"))

	_, err = h.client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(emptyIdxBkt)})
	assertS3Error(t, err, http.StatusConflict, "BucketNotEmpty")
	assertVectorIndexPresence(t, env, emptyIdxRef, "default", true, 0)

	// Remove blocker object -> non-force S3 DeleteBucket succeeds and auto-drops the empty vector index.
	h.mustDelete(emptyIdxBkt, "blocker.txt")
	h.mustDeleteBucket(emptyIdxBkt)
	assertVectorIndexPresence(t, env, emptyIdxRef, "default", false, -1)

	// 3. Non-force Control-Plane DELETE also auto-drops empty vector indexes cleanly.
	cpEmptyBkt := fmt.Sprintf("vec-cp-empty-%s", kind)
	env.createBucketCP(env.adminToken, cpEmptyBkt, kind)
	cpEmptyRef := seedVectorIndexWithItems(t, env, cpEmptyBkt, "default", vectors.MetricCosine)
	env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+cpEmptyBkt, env.adminToken, nil, http.StatusNoContent, nil)
	assertVectorIndexPresence(t, env, cpEmptyRef, "default", false, -1)
}

func verifyLockedBucketForceDeletePreservesVectors(t *testing.T, env *testEnv, h *s3Helper) {
	t.Helper()
	const lockedBkt = "vec-locked-force"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":                lockedBkt,
		"storage_type":        "cas",
		"object_lock_enabled": true,
	}, http.StatusCreated, nil)

	retainUntil := time.Now().UTC().Add(24 * time.Hour)
	h.mustPut(lockedBkt, "worm.txt", []byte("immutable"), func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
		in.ObjectLockMode = types.ObjectLockModeCompliance
		in.ObjectLockRetainUntilDate = aws.Time(retainUntil)
	})
	lockedRef := seedVectorIndexWithItems(t, env, lockedBkt, "default", vectors.MetricCosine,
		vectors.VectorInput{Key: "worm-vec", Vector: []float32{1, 0}, ObjectKey: "worm.txt"},
	)

	env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+lockedBkt+"?force=true&bypass_governance=true", env.adminToken, nil, http.StatusConflict, nil)
	assertVectorIndexPresence(t, env, lockedRef, "default", true, 1)
}

func TestBucketVectorAsyncPermanentDeleteCleanupVsPreservation(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	adminH := env.s3(env.s3Client(env.adminKey))

	t.Run("unversioned", func(t *testing.T) {
		forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
			verifyUnversionedVectorCleanup(t, env, adminH.withT(t), kind)
		})
	})

	t.Run("versioned", func(t *testing.T) {
		forEachBackend(t, []storage.StorageType{storage.StorageCAS, storage.StorageMemory}, func(t *testing.T, kind storage.StorageType) {
			verifyVersionedVectorCleanup(t, env, adminH.withT(t), kind)
		})
	})
}

func verifyUnversionedVectorCleanup(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType) {
	t.Helper()
	ctx := t.Context()
	appCtx := env.srv.App.Context(ctx)
	mgr := services.From(appCtx).Vectors

	bucket := fmt.Sprintf("vec-clean-unv-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)

	keys := []string{"keep.txt", "overwrite.txt", "rename-src.txt", "del-single.txt", "del-batch-1.txt", "del-batch-2.txt", "expire/old.txt"}
	inputs := make([]vectors.VectorInput, 0, len(keys))
	for i, k := range keys {
		h.mustPut(bucket, k, []byte("v1:"+k))
		inputs = append(inputs, vectors.VectorInput{Key: fmt.Sprintf("v#%d", i), Vector: []float32{1, float32(i + 1)}, ObjectKey: k})
	}
	ref := seedVectorIndexWithItems(t, env, bucket, "default", vectors.MetricCosine, inputs...)

	// PutObject overwrite and RenameObject MUST NOT remove linked vectors.
	h.mustPut(bucket, "overwrite.txt", []byte("v2:overwrite"))
	if _, err := h.client.RenameObject(ctx, &s3.RenameObjectInput{
		Bucket:       aws.String(bucket),
		Key:          aws.String("rename-dst.txt"),
		RenameSource: aws.String("rename-src.txt"),
	}); err != nil {
		t.Fatalf("RenameObject: %v", err)
	}

	// Single and batch permanent S3 deletes asynchronously remove linked vectors.
	h.mustDelete(bucket, "del-single.txt")
	waitForVectorCount(t, appCtx, mgr, ref, "default", 6, 5*time.Second)

	if _, err := h.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("del-batch-1.txt")},
			{Key: aws.String("del-batch-2.txt")},
		}},
	}); err != nil {
		t.Fatalf("DeleteObjects: %v", err)
	}
	waitForVectorCount(t, appCtx, mgr, ref, "default", 4, 5*time.Second)

	// Lifecycle dry-run preserves vectors; live lifecycle run removes expire/old.txt's linked vector.
	env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+bucket+"/lifecycle", env.adminToken, map[string]any{
		"rules": []map[string]any{{
			"id":         "expire-prefix",
			"status":     "Enabled",
			"filter":     map[string]any{"prefix": "expire/"},
			"expiration": map[string]any{"date": "2020-01-01T00:00:00Z"},
		}},
	}, http.StatusOK, nil)
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, map[string]any{"dry_run": true}, http.StatusOK, nil)
	assertVectorIndexPresence(t, env, ref, "default", true, 4)

	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, map[string]any{"dry_run": false}, http.StatusOK, nil)
	waitForVectorCount(t, appCtx, mgr, ref, "default", 3, 5*time.Second)

	assertPreservedVectorObjectKeys(t, env, ref, "default", "keep.txt", "overwrite.txt", "rename-src.txt")
}

func assertPreservedVectorObjectKeys(t *testing.T, env *testEnv, ref vectors.BucketRef, indexName string, wantKeys ...string) {
	t.Helper()
	appCtx := env.srv.App.Context(t.Context())
	listed, err := services.From(appCtx).Vectors.ListItems(appCtx, ref, indexName, vectors.ListItemsInput{})
	if err != nil {
		t.Fatalf("ListItems: %v", err)
	}
	gotObjKeys := make(map[string]bool, len(listed.Items))
	for _, it := range listed.Items {
		gotObjKeys[it.ObjectKey] = true
	}
	for _, want := range wantKeys {
		if !gotObjKeys[want] {
			t.Fatalf("expected vector for %q to be preserved, got keys=%v", want, gotObjKeys)
		}
	}
}

func verifyVersionedVectorCleanup(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType) {
	t.Helper()
	ctx := t.Context()
	appCtx := env.srv.App.Context(ctx)
	mgr := services.From(appCtx).Vectors

	bucket := fmt.Sprintf("vec-clean-ver-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)
	h.mustEnableVersioning(bucket)

	v1 := aws.ToString(h.mustPut(bucket, "report.pdf", []byte("v1")).VersionId)
	v2 := aws.ToString(h.mustPut(bucket, "report.pdf", []byte("v2")).VersionId)
	ref := seedVectorIndexWithItems(t, env, bucket, "default", vectors.MetricCosine,
		vectors.VectorInput{Key: "report#v1", Vector: []float32{1, 0}, ObjectKey: "report.pdf", VersionID: v1},
		vectors.VectorInput{Key: "report#v2", Vector: []float32{0, 1}, ObjectKey: "report.pdf", VersionID: v2},
	)

	// Inserting and deleting a delete marker MUST NOT remove v1 or v2 vectors.
	dmOut := h.mustDelete(bucket, "report.pdf")
	if !aws.ToBool(dmOut.DeleteMarker) {
		t.Fatalf("expected delete marker, got %+v", dmOut)
	}
	h.mustDelete(bucket, "report.pdf", func(in *s3.DeleteObjectInput) { in.VersionId = dmOut.VersionId })

	// Permanently deleting v1 asynchronously removes ONLY report#v1, leaving report#v2 intact.
	h.mustDelete(bucket, "report.pdf", func(in *s3.DeleteObjectInput) { in.VersionId = aws.String(v1) })
	waitForVectorCount(t, appCtx, mgr, ref, "default", 1, 5*time.Second)
	assertOnlyVectorKey(t, env, ref, "default", "report#v2")

	// Also test CAS lifecycle NoncurrentVersionExpiration permanently deleting a noncurrent version.
	if kind == storage.StorageCAS {
		verifyCASNoncurrentVectorCleanup(t, env, h, bucket, ref, v2)
	}
}

func verifyCASNoncurrentVectorCleanup(t *testing.T, env *testEnv, h *s3Helper, bucket string, ref vectors.BucketRef, v2 string) {
	t.Helper()
	appCtx := env.srv.App.Context(t.Context())
	mgr := services.From(appCtx).Vectors

	v3 := aws.ToString(h.mustPut(bucket, "report.pdf", []byte("v3")).VersionId)
	if _, err := mgr.PutVectors(appCtx, ref, "default", []vectors.VectorInput{
		{Key: "report#v3", Vector: []float32{1, 1}, ObjectKey: "report.pdf", VersionID: v3},
	}); err != nil {
		t.Fatalf("PutVectors v3: %v", err)
	}

	past := time.Now().UTC().Add(-48 * time.Hour)
	if _, err := db.Exec(appCtx, `UPDATE objects SET noncurrent_since = ? WHERE bucket_id = ? AND version_id = ?`, past, ref.ID, v2); err != nil {
		t.Fatalf("backdate noncurrent_since: %v", err)
	}
	env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+bucket+"/lifecycle", env.adminToken, map[string]any{
		"rules": []map[string]any{{
			"id":                            "expire-noncurrent",
			"status":                        "Enabled",
			"noncurrent_version_expiration": map[string]any{"noncurrent_days": 1},
		}},
	}, http.StatusOK, nil)
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, map[string]any{"dry_run": false}, http.StatusOK, nil)
	waitForVectorCount(t, appCtx, mgr, ref, "default", 1, 5*time.Second)
	assertOnlyVectorKey(t, env, ref, "default", "report#v3")
}

func assertOnlyVectorKey(t *testing.T, env *testEnv, ref vectors.BucketRef, indexName, wantKey string) {
	t.Helper()
	appCtx := env.srv.App.Context(t.Context())
	listed, err := services.From(appCtx).Vectors.ListItems(appCtx, ref, indexName, vectors.ListItemsInput{})
	if err != nil {
		t.Fatalf("ListItems: %v", err)
	}
	if len(listed.Items) != 1 || listed.Items[0].Key != wantKey {
		t.Fatalf("remaining vectors = %+v, want only %s", listed.Items, wantKey)
	}
}

func TestBucketVectorObservabilityReadyzMetricsAndCleanShutdown(t *testing.T) {
	t.Parallel()

	customVectorsDir := filepath.Join(t.TempDir(), "split-vectors")
	env := startTestServer(t, withConfig(func(c *server.Config) {
		c.Storage.VectorsDir = customVectorsDir
	}))
	appCtx := env.srv.App.Context(t.Context())
	mgr := services.From(appCtx).Vectors

	// 1. Before any persistent vector index exists: vectors/ is lazy, readyz=200, metrics valid with zero vector gauges.
	if _, err := os.Stat(customVectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected lazy VectorsDir %s not to exist initially, err=%v", customVectorsDir, err)
	}
	assertReadyzStatus(t, env, http.StatusOK)

	forbiddenPromLabels := []string{
		"key", "object", "object_key", "upload_id", "version_id", "index_id",
		"user", "user_id", "username", "token", "token_id", "ip", "client_ip", "remote_addr", "path", "uri",
	}
	metricsBefore := env.scrapeMetrics(env.adminToken)
	testutil.AssertValidPrometheus(t, metricsBefore, forbiddenPromLabels...)
	assertMetricsContainAll(t, metricsBefore,
		"snowy_vector_indexes_total 0\n",
		"snowy_vector_items_total 0\n",
		"snowy_vector_cleanup_dropped_total 0\n",
	)

	// 2. Create persistent bucket + cosine & euclidean indexes, put, query, and delete vectors.
	const bktName = "secret-bkt-name"
	env.createBucketCP(env.adminToken, bktName, storage.StorageCAS)
	ref := seedVectorIndexWithItems(t, env, bktName, "secret-cosine-idx", vectors.MetricCosine,
		vectors.VectorInput{Key: "secret-vec-key-1", Vector: []float32{1, 0}},
		vectors.VectorInput{Key: "secret-vec-key-2", Vector: []float32{0, 1}},
	)
	_ = seedVectorIndexWithItems(t, env, bktName, "secret-l2-idx", vectors.MetricEuclidean,
		vectors.VectorInput{Key: "secret-vec-key-3", Vector: []float32{3, 4}},
	)
	if _, err := mgr.QueryVectors(appCtx, ref, "secret-cosine-idx", vectors.QueryInput{Vector: []float32{1, 0}, TopK: 2}); err != nil {
		t.Fatalf("QueryVectors cosine: %v", err)
	}
	if _, err := mgr.QueryVectors(appCtx, ref, "secret-l2-idx", vectors.QueryInput{Vector: []float32{3, 4}, TopK: 1}); err != nil {
		t.Fatalf("QueryVectors euclidean: %v", err)
	}
	if _, err := mgr.DeleteVectors(appCtx, ref, "secret-cosine-idx", []string{"secret-vec-key-2"}); err != nil {
		t.Fatalf("DeleteVectors: %v", err)
	}

	assertReadyzStatus(t, env, http.StatusOK)
	verifyVectorMetricsAfterOps(t, env, bktName, forbiddenPromLabels)

	// 3. Clean shutdown must run PRAGMA wal_checkpoint(TRUNCATE) on vectors.sqlite.
	vecDBPath := env.srv.Dirs.VectorsDBPath()
	env.shutdown()
	verifyStandaloneVectorDBCopy(t, vecDBPath, 2, 2)

	// 4. Verify /snowy/readyz returns 503 when an opened vectors.sqlite fails Ping.
	verifyReadyz503OnClosedVectors(t)
}

func verifyVectorMetricsAfterOps(t *testing.T, env *testEnv, bktName string, forbiddenPromLabels []string) {
	t.Helper()
	metricsAfter := env.scrapeMetrics(env.adminToken)
	testutil.AssertValidPrometheus(t, metricsAfter, forbiddenPromLabels...)
	assertMetricsContainAll(t, metricsAfter,
		"snowy_vector_indexes_total 2\n",
		"snowy_vector_items_total 2\n",
		`snowy_vector_queries_total{metric="cosine"} 1`,
		`snowy_vector_queries_total{metric="euclidean"} 1`,
		`snowy_vector_mutations_total{operation="create_index"} 2`,
		`snowy_vector_mutations_total{operation="put"} 2`,
		`snowy_vector_mutations_total{operation="delete"} 1`,
		"snowy_vector_cleanup_dropped_total 0\n",
	)
	for line := range strings.SplitSeq(metricsAfter, "\n") {
		if !strings.HasPrefix(line, "snowy_vector_") {
			continue
		}
		for _, forbidden := range []string{bktName, "secret-cosine-idx", "secret-l2-idx", "secret-vec-key"} {
			if strings.Contains(line, forbidden) {
				t.Fatalf("vector metric line leaked high-cardinality identifier %q: %s", forbidden, line)
			}
		}
	}
}

func assertMetricsContainAll(t *testing.T, metricsText string, substrings ...string) {
	t.Helper()
	for _, want := range substrings {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("/snowy/metrics missing %q:\n%s", want, metricsText)
		}
	}
}

func verifyStandaloneVectorDBCopy(t *testing.T, vecDBPath string, wantIndexes, wantItems int64) {
	t.Helper()
	rawVecDB, err := os.ReadFile(vecDBPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", vecDBPath, err)
	}
	standaloneCopy := filepath.Join(t.TempDir(), "vectors-only.sqlite")
	if err := os.WriteFile(standaloneCopy, rawVecDB, 0o600); err != nil {
		t.Fatalf("WriteFile(standaloneCopy): %v", err)
	}

	reopened, err := vectors.NewManager(vectors.Config{VectorsDBPath: standaloneCopy})
	if err != nil {
		t.Fatalf("reopen standalone vectors.sqlite copy: %v", err)
	}
	defer func() { _ = reopened.Close(context.Background()) }()

	stats, err := reopened.Stats(t.Context())
	if err != nil {
		t.Fatalf("reopened.Stats: %v", err)
	}
	if stats.Indexes != wantIndexes || stats.Items != wantItems {
		t.Fatalf("reopened standalone vectors.sqlite stats = %+v, want {Indexes:%d Items:%d}", stats, wantIndexes, wantItems)
	}
}

func verifyReadyz503OnClosedVectors(t *testing.T) {
	t.Helper()
	env2 := startTestServer(t)
	ctx := t.Context()
	env2.createBucketCP(env2.adminToken, "readyz-bkt", storage.StorageCAS)
	_ = seedVectorIndexWithItems(t, env2, "readyz-bkt", "default", vectors.MetricCosine)
	if err := services.From(env2.srv.App.Context(ctx)).Vectors.Close(ctx); err != nil {
		t.Fatalf("svc2.Vectors.Close: %v", err)
	}
	assertReadyzStatus(t, env2, http.StatusServiceUnavailable)
}
