package integration_test

import (
	"context"
	"errors"
	"fmt"
	"io"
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

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/services"
)

func withVectorsDir(dir string) serverOpt {
	return func(o *serverOptions) { o.cfg.Storage.VectorsDir = dir }
}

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
	appCtx := env.srv.App.Context(context.Background())
	svc := services.From(appCtx)
	bkt, err := svc.Store.GetBucket(appCtx, bucketName)
	if err != nil {
		t.Fatalf("GetBucket(%s): %v", bucketName, err)
	}
	return vectors.BucketRef{
		ID:          bkt.ID,
		Name:        bkt.Name,
		StorageType: bkt.StorageType,
	}
}

func TestBucketVectorDeleteBucketGuardsAndForceDelete(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := context.Background()
	appCtx := env.srv.App.Context(ctx)
	svc := services.From(appCtx)
	adminS3 := env.s3Client(env.adminKey)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			// 1. Non-empty vector index blocks both S3 and Control-Plane non-force DeleteBucket with 409.
			nonEmptyBkt := fmt.Sprintf("vec-del-guard-%s", kind)
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
				"name":         nonEmptyBkt,
				"storage_type": string(kind),
			}, http.StatusCreated, nil)
			nonEmptyRef := bucketRefFromStore(t, env, nonEmptyBkt)

			if _, err := svc.Vectors.CreateIndex(appCtx, nonEmptyRef, vectors.CreateIndexInput{
				Name:           "default",
				Dimension:      2,
				DistanceMetric: vectors.MetricCosine,
			}); err != nil {
				t.Fatalf("CreateIndex: %v", err)
			}
			if _, err := svc.Vectors.PutVectors(appCtx, nonEmptyRef, "default", []vectors.VectorInput{
				{Key: "vec-1", Vector: []float32{1, 0}},
			}); err != nil {
				t.Fatalf("PutVectors: %v", err)
			}

			// S3 non-force DeleteBucket -> 409 BucketNotEmpty.
			_, err := adminS3.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(nonEmptyBkt)})
			assertS3Error(t, err, http.StatusConflict, "BucketNotEmpty")

			// Control-Plane non-force DELETE -> 409 Conflict.
			env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+nonEmptyBkt, env.adminToken, nil, http.StatusConflict, nil)

			// Index and vector must remain intact after rejected non-force deletes.
			idx, err := svc.Vectors.GetIndex(appCtx, nonEmptyRef, "default")
			if err != nil || idx.VectorCount != 1 {
				t.Fatalf("expected index preserved with 1 vector, got (%+v, %v)", idx, err)
			}

			// Control-Plane DELETE ?force=true drops objects AND non-empty vector indexes and frees memory quota.
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(nonEmptyBkt),
				Key:    aws.String("obj.txt"),
				Body:   strings.NewReader("payload"),
			}); err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+nonEmptyBkt+"?force=true", env.adminToken, nil, http.StatusNoContent, nil)

			if _, err := svc.Vectors.GetIndex(appCtx, nonEmptyRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
				t.Fatalf("expected vector index dropped on force delete, got err=%v", err)
			}
			if kind == storage.StorageMemory {
				if got := svc.Quota.VectorMemoryBytes(); got != 0 {
					t.Fatalf("memory bucket VectorMemoryBytes after force delete = %d, want 0", got)
				}
			}

			// 2. Bucket with an S3 object AND an empty (0-vector) index:
			// non-force S3 DeleteBucket must fail 409 AND NOT drop the empty vector index!
			emptyIdxBkt := fmt.Sprintf("vec-del-empty-%s", kind)
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
				"name":         emptyIdxBkt,
				"storage_type": string(kind),
			}, http.StatusCreated, nil)
			emptyIdxRef := bucketRefFromStore(t, env, emptyIdxBkt)

			if _, err := svc.Vectors.CreateIndex(appCtx, emptyIdxRef, vectors.CreateIndexInput{
				Name:           "default",
				Dimension:      2,
				DistanceMetric: vectors.MetricEuclidean,
			}); err != nil {
				t.Fatalf("CreateIndex(empty): %v", err)
			}
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(emptyIdxBkt),
				Key:    aws.String("blocker.txt"),
				Body:   strings.NewReader("block"),
			}); err != nil {
				t.Fatalf("PutObject(blocker): %v", err)
			}

			_, err = adminS3.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(emptyIdxBkt)})
			assertS3Error(t, err, http.StatusConflict, "BucketNotEmpty")
			if _, err := svc.Vectors.GetIndex(appCtx, emptyIdxRef, "default"); err != nil {
				t.Fatalf("empty vector index must remain intact when DeleteBucket fails due to S3 objects: %v", err)
			}

			// Remove blocker object -> non-force S3 DeleteBucket succeeds and auto-drops the empty vector index.
			if _, err := adminS3.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(emptyIdxBkt),
				Key:    aws.String("blocker.txt"),
			}); err != nil {
				t.Fatalf("DeleteObject(blocker): %v", err)
			}
			if _, err := adminS3.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(emptyIdxBkt)}); err != nil {
				t.Fatalf("S3 DeleteBucket with empty vector index: %v", err)
			}
			if _, err := svc.Vectors.GetIndex(appCtx, emptyIdxRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
				t.Fatalf("expected empty vector index auto-dropped on S3 DeleteBucket, got err=%v", err)
			}

			// 3. Non-force Control-Plane DELETE also auto-drops empty vector indexes cleanly.
			cpEmptyBkt := fmt.Sprintf("vec-cp-empty-%s", kind)
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
				"name":         cpEmptyBkt,
				"storage_type": string(kind),
			}, http.StatusCreated, nil)
			cpEmptyRef := bucketRefFromStore(t, env, cpEmptyBkt)
			if _, err := svc.Vectors.CreateIndex(appCtx, cpEmptyRef, vectors.CreateIndexInput{
				Name:           "default",
				Dimension:      2,
				DistanceMetric: vectors.MetricCosine,
			}); err != nil {
				t.Fatalf("CreateIndex(cp-empty): %v", err)
			}
			env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+cpEmptyBkt, env.adminToken, nil, http.StatusNoContent, nil)
			if _, err := svc.Vectors.GetIndex(appCtx, cpEmptyRef, "default"); !errors.Is(err, vectors.ErrIndexNotFound) {
				t.Fatalf("expected empty vector index auto-dropped on Control-Plane DeleteBucket, got err=%v", err)
			}
		})
	}

	// 4. Force delete on a COMPLIANCE-locked bucket returns 409 Conflict and preserves vector indexes intact.
	t.Run("force delete blocked by object lock preserves vectors", func(t *testing.T) {
		lockedBkt := "vec-locked-force"
		env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
			"name":                lockedBkt,
			"storage_type":        "cas",
			"object_lock_enabled": true,
		}, http.StatusCreated, nil)
		lockedRef := bucketRefFromStore(t, env, lockedBkt)

		retainUntil := time.Now().UTC().Add(24 * time.Hour)
		if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
			Bucket:                    aws.String(lockedBkt),
			Key:                       aws.String("worm.txt"),
			Body:                      strings.NewReader("immutable"),
			ChecksumAlgorithm:         types.ChecksumAlgorithmSha256,
			ObjectLockMode:            types.ObjectLockModeCompliance,
			ObjectLockRetainUntilDate: aws.Time(retainUntil),
		}); err != nil {
			t.Fatalf("PutObject(locked): %v", err)
		}
		if _, err := svc.Vectors.CreateIndex(appCtx, lockedRef, vectors.CreateIndexInput{
			Name:           "default",
			Dimension:      2,
			DistanceMetric: vectors.MetricCosine,
		}); err != nil {
			t.Fatalf("CreateIndex(locked): %v", err)
		}
		if _, err := svc.Vectors.PutVectors(appCtx, lockedRef, "default", []vectors.VectorInput{
			{Key: "worm-vec", Vector: []float32{1, 0}, ObjectKey: "worm.txt"},
		}); err != nil {
			t.Fatalf("PutVectors(locked): %v", err)
		}

		env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+lockedBkt+"?force=true&bypass_governance=true", env.adminToken, nil, http.StatusConflict, nil)

		idx, err := svc.Vectors.GetIndex(appCtx, lockedRef, "default")
		if err != nil || idx.VectorCount != 1 {
			t.Fatalf("vector index must remain intact when force-delete fails due to COMPLIANCE lock, got (%+v, %v)", idx, err)
		}
	})
}

func TestBucketVectorAsyncPermanentDeleteCleanupVsPreservation(t *testing.T) {
	t.Parallel()

	env := startTestServer(t)
	ctx := context.Background()
	appCtx := env.srv.App.Context(ctx)
	svc := services.From(appCtx)
	adminS3 := env.s3Client(env.adminKey)

	// 1. Unversioned buckets across cas, filetree, and memory.
	for _, kind := range allStorageTypes {
		t.Run("unversioned/"+string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("vec-clean-unv-%s", kind)
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
				"name":         bucket,
				"storage_type": string(kind),
			}, http.StatusCreated, nil)
			ref := bucketRefFromStore(t, env, bucket)

			keys := []string{
				"keep.txt",
				"overwrite.txt",
				"rename-src.txt",
				"del-single.txt",
				"del-batch-1.txt",
				"del-batch-2.txt",
				"expire/old.txt",
			}
			for _, k := range keys {
				if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(k),
					Body:   strings.NewReader("v1:" + k),
				}); err != nil {
					t.Fatalf("PutObject(%s): %v", k, err)
				}
			}

			if _, err := svc.Vectors.CreateIndex(appCtx, ref, vectors.CreateIndexInput{
				Name:           "default",
				Dimension:      2,
				DistanceMetric: vectors.MetricCosine,
			}); err != nil {
				t.Fatalf("CreateIndex: %v", err)
			}
			inputs := make([]vectors.VectorInput, 0, len(keys))
			for i, k := range keys {
				inputs = append(inputs, vectors.VectorInput{
					Key:       fmt.Sprintf("v#%d", i),
					Vector:    []float32{1, float32(i + 1)},
					ObjectKey: k,
				})
			}
			if _, err := svc.Vectors.PutVectors(appCtx, ref, "default", inputs); err != nil {
				t.Fatalf("PutVectors: %v", err)
			}

			// PutObject overwrite MUST NOT remove linked vector.
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("overwrite.txt"),
				Body:   strings.NewReader("v2:overwrite"),
			}); err != nil {
				t.Fatalf("PutObject overwrite: %v", err)
			}

			// RenameObject MUST NOT remove linked vector.
			if _, err := adminS3.RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("rename-dst.txt"),
				RenameSource: aws.String("rename-src.txt"),
			}); err != nil {
				t.Fatalf("RenameObject: %v", err)
			}

			// Single permanent S3 DeleteObject -> async cleanup removes del-single.txt vector.
			if _, err := adminS3.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("del-single.txt"),
			}); err != nil {
				t.Fatalf("DeleteObject: %v", err)
			}
			waitForVectorCount(t, appCtx, svc.Vectors, ref, "default", 6, 5*time.Second)

			// Batch permanent S3 DeleteObjects -> async cleanup removes del-batch-1.txt and del-batch-2.txt vectors.
			if _, err := adminS3.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: aws.String(bucket),
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{
						{Key: aws.String("del-batch-1.txt")},
						{Key: aws.String("del-batch-2.txt")},
					},
				},
			}); err != nil {
				t.Fatalf("DeleteObjects: %v", err)
			}
			waitForVectorCount(t, appCtx, svc.Vectors, ref, "default", 4, 5*time.Second)

			// Lifecycle rule expiring expire/ immediately (past UTC date).
			env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+bucket+"/lifecycle", env.adminToken, map[string]any{
				"rules": []map[string]any{
					{
						"id":     "expire-prefix",
						"status": "Enabled",
						"filter": map[string]any{"prefix": "expire/"},
						"expiration": map[string]any{
							"date": "2020-01-01T00:00:00Z",
						},
					},
				},
			}, http.StatusOK, nil)

			// Dry-run lifecycle must NOT delete vectors.
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, map[string]any{
				"dry_run": true,
			}, http.StatusOK, nil)
			idxAfterDry, err := svc.Vectors.GetIndex(appCtx, ref, "default")
			if err != nil || idxAfterDry.VectorCount != 4 {
				t.Fatalf("vector count after dry-run lifecycle = (%+v, %v), want 4", idxAfterDry, err)
			}

			// Live lifecycle run permanently deletes expire/old.txt -> removes its linked vector.
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, map[string]any{
				"dry_run": false,
			}, http.StatusOK, nil)
			waitForVectorCount(t, appCtx, svc.Vectors, ref, "default", 3, 5*time.Second)

			// Verify keep.txt, overwrite.txt, and rename-src.txt vectors are the exact 3 preserved.
			listed, err := svc.Vectors.ListItems(appCtx, ref, "default", vectors.ListItemsInput{})
			if err != nil {
				t.Fatalf("ListItems: %v", err)
			}
			gotObjKeys := make(map[string]bool, len(listed.Items))
			for _, it := range listed.Items {
				gotObjKeys[it.ObjectKey] = true
			}
			for _, want := range []string{"keep.txt", "overwrite.txt", "rename-src.txt"} {
				if !gotObjKeys[want] {
					t.Fatalf("expected vector for %q to be preserved, got keys=%v", want, gotObjKeys)
				}
			}
		})
	}

	// 2. Versioned buckets (cas & memory): delete marker preserves vectors; permanent version delete removes only that version's vector.
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("versioned/"+string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("vec-clean-ver-%s", kind)
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
				"name":         bucket,
				"storage_type": string(kind),
			}, http.StatusCreated, nil)
			if _, err := adminS3.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
				Bucket: aws.String(bucket),
				VersioningConfiguration: &types.VersioningConfiguration{
					Status: types.BucketVersioningStatusEnabled,
				},
			}); err != nil {
				t.Fatalf("PutBucketVersioning: %v", err)
			}
			ref := bucketRefFromStore(t, env, bucket)

			p1, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("report.pdf"),
				Body:   strings.NewReader("v1"),
			})
			if err != nil {
				t.Fatalf("PutObject v1: %v", err)
			}
			p2, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("report.pdf"),
				Body:   strings.NewReader("v2"),
			})
			if err != nil {
				t.Fatalf("PutObject v2: %v", err)
			}
			v1 := aws.ToString(p1.VersionId)
			v2 := aws.ToString(p2.VersionId)

			if _, err := svc.Vectors.CreateIndex(appCtx, ref, vectors.CreateIndexInput{
				Name:           "default",
				Dimension:      2,
				DistanceMetric: vectors.MetricCosine,
			}); err != nil {
				t.Fatalf("CreateIndex: %v", err)
			}
			if _, err := svc.Vectors.PutVectors(appCtx, ref, "default", []vectors.VectorInput{
				{Key: "report#v1", Vector: []float32{1, 0}, ObjectKey: "report.pdf", VersionID: v1},
				{Key: "report#v2", Vector: []float32{0, 1}, ObjectKey: "report.pdf", VersionID: v2},
			}); err != nil {
				t.Fatalf("PutVectors: %v", err)
			}

			// Inserting a delete marker MUST NOT remove v1 or v2 vectors.
			dmOut, err := adminS3.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("report.pdf"),
			})
			if err != nil || !aws.ToBool(dmOut.DeleteMarker) {
				t.Fatalf("insert delete marker = (%+v, %v)", dmOut, err)
			}

			// Permanently deleting the delete marker itself MUST NOT remove v1 or v2 vectors.
			if _, err := adminS3.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("report.pdf"),
				VersionId: dmOut.VersionId,
			}); err != nil {
				t.Fatalf("delete delete marker: %v", err)
			}

			// Permanently deleting v1 MUST asynchronously remove ONLY report#v1, leaving report#v2 intact.
			if _, err := adminS3.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("report.pdf"),
				VersionId: aws.String(v1),
			}); err != nil {
				t.Fatalf("permanent delete v1: %v", err)
			}
			waitForVectorCount(t, appCtx, svc.Vectors, ref, "default", 1, 5*time.Second)

			listed, err := svc.Vectors.ListItems(appCtx, ref, "default", vectors.ListItemsInput{})
			if err != nil {
				t.Fatalf("ListItems: %v", err)
			}
			if len(listed.Items) != 1 || listed.Items[0].Key != "report#v2" {
				t.Fatalf("remaining versioned vectors = %+v, want only report#v2", listed.Items)
			}

			// Also test CAS lifecycle NoncurrentVersionExpiration permanently deleting a noncurrent version.
			if kind == storage.StorageCAS {
				p3, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String("report.pdf"),
					Body:   strings.NewReader("v3"),
				})
				if err != nil {
					t.Fatalf("PutObject v3: %v", err)
				}
				v3 := aws.ToString(p3.VersionId)
				if _, err := svc.Vectors.PutVectors(appCtx, ref, "default", []vectors.VectorInput{
					{Key: "report#v3", Vector: []float32{1, 1}, ObjectKey: "report.pdf", VersionID: v3},
				}); err != nil {
					t.Fatalf("PutVectors v3: %v", err)
				}
				// Backdate v2's noncurrent_since so NoncurrentDays=1 expires it immediately.
				past := time.Now().UTC().Add(-48 * time.Hour)
				if _, err := db.Exec(appCtx, `UPDATE objects SET noncurrent_since = ? WHERE bucket_id = ? AND version_id = ?`, past, ref.ID, v2); err != nil {
					t.Fatalf("backdate noncurrent_since: %v", err)
				}
				env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+bucket+"/lifecycle", env.adminToken, map[string]any{
					"rules": []map[string]any{
						{
							"id":     "expire-noncurrent",
							"status": "Enabled",
							"noncurrent_version_expiration": map[string]any{
								"noncurrent_days": 1,
							},
						},
					},
				}, http.StatusOK, nil)
				env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, map[string]any{
					"dry_run": false,
				}, http.StatusOK, nil)
				waitForVectorCount(t, appCtx, svc.Vectors, ref, "default", 1, 5*time.Second)

				listedAfterLC, err := svc.Vectors.ListItems(appCtx, ref, "default", vectors.ListItemsInput{})
				if err != nil {
					t.Fatalf("ListItems after lifecycle: %v", err)
				}
				if len(listedAfterLC.Items) != 1 || listedAfterLC.Items[0].Key != "report#v3" {
					t.Fatalf("vectors after noncurrent lifecycle = %+v, want only report#v3", listedAfterLC.Items)
				}
			}
		})
	}
}

func TestBucketVectorObservabilityReadyzMetricsAndCleanShutdown(t *testing.T) {
	t.Parallel()

	customVectorsDir := filepath.Join(t.TempDir(), "split-vectors")
	env := startTestServer(t, withVectorsDir(customVectorsDir))
	ctx := context.Background()
	appCtx := env.srv.App.Context(ctx)
	svc := services.From(appCtx)

	getStatus := func(path, bearer string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.baseURL+path, nil)
		if err != nil {
			t.Fatalf("NewRequest(%s): %v", path, err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// 1. Before any persistent vector index exists: vectors/ is lazy, readyz=200, metrics has zero vector gauges.
	if _, err := os.Stat(customVectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected lazy VectorsDir %s not to exist initially, err=%v", customVectorsDir, err)
	}
	if code, body := getStatus("/snowy/readyz", ""); code != http.StatusOK {
		t.Fatalf("initial /snowy/readyz = (%d, %q), want 200", code, body)
	}
	code, metricsBefore := getStatus("/snowy/metrics", env.adminToken)
	if code != http.StatusOK {
		t.Fatalf("initial /snowy/metrics status = %d, want 200", code)
	}
	for _, want := range []string{
		"snowy_vector_indexes_total 0\n",
		"snowy_vector_items_total 0\n",
		"snowy_vector_cleanup_dropped_total 0\n",
	} {
		if !strings.Contains(metricsBefore, want) {
			t.Fatalf("initial /snowy/metrics missing %q:\n%s", want, metricsBefore)
		}
	}

	// 2. Create persistent bucket + cosine & euclidean indexes, put, query, and delete vectors.
	const bktName = "secret-bkt-name"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":         bktName,
		"storage_type": "cas",
	}, http.StatusCreated, nil)
	ref := bucketRefFromStore(t, env, bktName)

	if _, err := svc.Vectors.CreateIndex(appCtx, ref, vectors.CreateIndexInput{
		Name:           "secret-cosine-idx",
		Dimension:      2,
		DistanceMetric: vectors.MetricCosine,
	}); err != nil {
		t.Fatalf("CreateIndex cosine: %v", err)
	}
	if _, err := svc.Vectors.CreateIndex(appCtx, ref, vectors.CreateIndexInput{
		Name:           "secret-l2-idx",
		Dimension:      2,
		DistanceMetric: vectors.MetricEuclidean,
	}); err != nil {
		t.Fatalf("CreateIndex euclidean: %v", err)
	}
	if _, err := svc.Vectors.PutVectors(appCtx, ref, "secret-cosine-idx", []vectors.VectorInput{
		{Key: "secret-vec-key-1", Vector: []float32{1, 0}},
		{Key: "secret-vec-key-2", Vector: []float32{0, 1}},
	}); err != nil {
		t.Fatalf("PutVectors cosine: %v", err)
	}
	if _, err := svc.Vectors.PutVectors(appCtx, ref, "secret-l2-idx", []vectors.VectorInput{
		{Key: "secret-vec-key-3", Vector: []float32{3, 4}},
	}); err != nil {
		t.Fatalf("PutVectors euclidean: %v", err)
	}
	if _, err := svc.Vectors.QueryVectors(appCtx, ref, "secret-cosine-idx", vectors.QueryInput{
		Vector: []float32{1, 0},
		TopK:   2,
	}); err != nil {
		t.Fatalf("QueryVectors cosine: %v", err)
	}
	if _, err := svc.Vectors.QueryVectors(appCtx, ref, "secret-l2-idx", vectors.QueryInput{
		Vector: []float32{3, 4},
		TopK:   1,
	}); err != nil {
		t.Fatalf("QueryVectors euclidean: %v", err)
	}
	if _, err := svc.Vectors.DeleteVectors(appCtx, ref, "secret-cosine-idx", []string{"secret-vec-key-2"}); err != nil {
		t.Fatalf("DeleteVectors: %v", err)
	}

	// Verify /snowy/readyz remains 200 OK with vectors.sqlite open.
	if code, body := getStatus("/snowy/readyz", ""); code != http.StatusOK {
		t.Fatalf("/snowy/readyz with open vectors.sqlite = (%d, %q), want 200", code, body)
	}

	// Verify /snowy/metrics exposes strictly bounded vector series with exact totals and NO bucket/index/key labels!
	code, metricsAfter := getStatus("/snowy/metrics", env.adminToken)
	if code != http.StatusOK {
		t.Fatalf("/snowy/metrics after vector ops status = %d, want 200", code)
	}
	for _, want := range []string{
		"snowy_vector_indexes_total 2\n",
		"snowy_vector_items_total 2\n",
		`snowy_vector_queries_total{metric="cosine"} 1`,
		`snowy_vector_queries_total{metric="euclidean"} 1`,
		`snowy_vector_mutations_total{operation="create_index"} 2`,
		`snowy_vector_mutations_total{operation="put"} 2`,
		`snowy_vector_mutations_total{operation="delete"} 1`,
		"snowy_vector_cleanup_dropped_total 0\n",
	} {
		if !strings.Contains(metricsAfter, want) {
			t.Fatalf("/snowy/metrics missing %q:\n%s", want, metricsAfter)
		}
	}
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

	// 3. Clean shutdown must run PRAGMA wal_checkpoint(TRUNCATE) on vectors.sqlite so copying ONLY
	// vectors.sqlite (without -wal/-shm) preserves all committed indexes and items.
	vecDBPath := env.srv.Dirs.VectorsDBPath()
	env.shutdown()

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

	stats, err := reopened.Stats(context.Background())
	if err != nil {
		t.Fatalf("reopened.Stats: %v", err)
	}
	if stats.Indexes != 2 || stats.Items != 2 {
		t.Fatalf("reopened standalone vectors.sqlite stats = %+v, want {Indexes:2 Items:2}", stats)
	}

	// 4. Verify /snowy/readyz returns 503 when an opened vectors.sqlite fails Ping.
	env2 := startTestServer(t)
	appCtx2 := env2.srv.App.Context(ctx)
	svc2 := services.From(appCtx2)
	env2.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env2.adminToken, map[string]any{
		"name":         "readyz-bkt",
		"storage_type": "cas",
	}, http.StatusCreated, nil)
	ref2 := bucketRefFromStore(t, env2, "readyz-bkt")
	if _, err := svc2.Vectors.CreateIndex(appCtx2, ref2, vectors.CreateIndexInput{
		Name:           "default",
		Dimension:      2,
		DistanceMetric: vectors.MetricCosine,
	}); err != nil {
		t.Fatalf("CreateIndex(readyz-bkt): %v", err)
	}
	if err := svc2.Vectors.Close(ctx); err != nil {
		t.Fatalf("svc2.Vectors.Close: %v", err)
	}
	req503, err := http.NewRequestWithContext(ctx, http.MethodGet, env2.baseURL+"/snowy/readyz", nil)
	if err != nil {
		t.Fatalf("NewRequest(readyz): %v", err)
	}
	resp503, err := env2.httpClient.Do(req503)
	if err != nil {
		t.Fatalf("GET /snowy/readyz (closed vectors): %v", err)
	}
	_ = resp503.Body.Close()
	if resp503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/snowy/readyz after vectors.Close status = %d, want 503", resp503.StatusCode)
	}
}
