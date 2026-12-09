package storage_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

func TestStoreBucketLifecycleCRUDAllBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	// Non-existent bucket returns ErrNoSuchBucket across all lifecycle storage methods.
	if _, err := h.store.GetBucketLifecycle(h.ctx, "missing-lc-bucket"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("GetBucketLifecycle(missing) err = %v, want ErrNoSuchBucket", err)
	}
	if err := h.store.PutBucketLifecycle(h.ctx, "missing-lc-bucket", `{"rules":[]}`); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("PutBucketLifecycle(missing) err = %v, want ErrNoSuchBucket", err)
	}
	if err := h.store.DeleteBucketLifecycle(h.ctx, "missing-lc-bucket"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("DeleteBucketLifecycle(missing) err = %v, want ErrNoSuchBucket", err)
	}
	if _, err := h.store.ListLifecycleObjectPage(h.ctx, storage.ListLifecycleObjectPageInput{
		Bucket: "missing-lc-bucket",
	}); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("ListLifecycleObjectPage(missing) err = %v, want ErrNoSuchBucket", err)
	}

	raw1 := `{"rules":[{"id":"r1","status":"Enabled","filter":{"prefix":"logs/"},"expiration":{"days":30}}]}`
	raw2 := `{"rules":[{"id":"r2","status":"Disabled","filter":{},"expiration":{"days":7}}]}`

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucketName := "lc-crud-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucketName,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket(%s): %v", bucketName, err)
			}

			// Initially unset -> 404 NoSuchLifecycleConfiguration.
			_, err := h.store.GetBucketLifecycle(h.ctx, bucketName)
			if !errors.Is(err, storage.ErrNoSuchLifecycleConfiguration) {
				t.Fatalf("GetBucketLifecycle(unset) err = %v, want ErrNoSuchLifecycleConfiguration", err)
			}
			if storage.StatusCode(err) != http.StatusNotFound || storage.ErrorCode(err) != "NoSuchLifecycleConfiguration" {
				t.Fatalf("GetBucketLifecycle(unset) status=%d code=%q, want 404 NoSuchLifecycleConfiguration",
					storage.StatusCode(err), storage.ErrorCode(err))
			}

			// DeleteBucketLifecycle is idempotent when already unset.
			if err := h.store.DeleteBucketLifecycle(h.ctx, bucketName); err != nil {
				t.Fatalf("DeleteBucketLifecycle(unset): %v", err)
			}

			// Invalid / empty JSON rejected with ErrInvalidArgument.
			for _, bad := range []string{"", "   ", "{not-json", string([]byte{0xff, 0xfe})} {
				if err := h.store.PutBucketLifecycle(h.ctx, bucketName, bad); !errors.Is(err, storage.ErrInvalidArgument) {
					t.Fatalf("PutBucketLifecycle(%q) err = %v, want ErrInvalidArgument", bad, err)
				}
			}

			// Put -> Get -> Bucket metadata -> ListBuckets.
			if err := h.store.PutBucketLifecycle(h.ctx, bucketName, raw1); err != nil {
				t.Fatalf("PutBucketLifecycle(raw1): %v", err)
			}
			got, err := h.store.GetBucketLifecycle(h.ctx, bucketName)
			if err != nil {
				t.Fatalf("GetBucketLifecycle: %v", err)
			}
			if got != raw1 {
				t.Fatalf("GetBucketLifecycle = %q, want %q", got, raw1)
			}
			bkt, err := h.store.GetBucket(h.ctx, bucketName)
			if err != nil {
				t.Fatalf("GetBucket: %v", err)
			}
			if bkt.LifecycleJSON != raw1 {
				t.Fatalf("GetBucket.LifecycleJSON = %q, want %q", bkt.LifecycleJSON, raw1)
			}

			buckets, err := h.store.ListBuckets(h.ctx)
			if err != nil {
				t.Fatalf("ListBuckets: %v", err)
			}
			foundInList := false
			for _, listed := range buckets {
				if listed.Name == bucketName {
					foundInList = true
					if listed.LifecycleJSON != raw1 {
						t.Fatalf("ListBuckets[%s].LifecycleJSON = %q, want %q", bucketName, listed.LifecycleJSON, raw1)
					}
				}
			}
			if !foundInList {
				t.Fatalf("bucket %q not found in ListBuckets", bucketName)
			}

			// Overwrite.
			if err := h.store.PutBucketLifecycle(h.ctx, bucketName, raw2); err != nil {
				t.Fatalf("PutBucketLifecycle(raw2): %v", err)
			}
			got, err = h.store.GetBucketLifecycle(h.ctx, bucketName)
			if err != nil {
				t.Fatalf("GetBucketLifecycle(raw2): %v", err)
			}
			if got != raw2 {
				t.Fatalf("GetBucketLifecycle(raw2) = %q, want %q", got, raw2)
			}

			// Delete -> Get returns ErrNoSuchLifecycleConfiguration; idempotent re-delete succeeds.
			if err := h.store.DeleteBucketLifecycle(h.ctx, bucketName); err != nil {
				t.Fatalf("DeleteBucketLifecycle: %v", err)
			}
			if _, err := h.store.GetBucketLifecycle(h.ctx, bucketName); !errors.Is(err, storage.ErrNoSuchLifecycleConfiguration) {
				t.Fatalf("GetBucketLifecycle(after delete) err = %v, want ErrNoSuchLifecycleConfiguration", err)
			}
			bktAfterDel, err := h.store.GetBucket(h.ctx, bucketName)
			if err != nil {
				t.Fatalf("GetBucket(after delete): %v", err)
			}
			if bktAfterDel.LifecycleJSON != "" {
				t.Fatalf("GetBucket(after delete).LifecycleJSON = %q, want empty", bktAfterDel.LifecycleJSON)
			}
			if err := h.store.DeleteBucketLifecycle(h.ctx, bucketName); err != nil {
				t.Fatalf("DeleteBucketLifecycle(idempotent): %v", err)
			}
		})
	}

	// Verify memory bucket lifecycle persists to SQLite across fresh backend hydration.
	if err := h.store.PutBucketLifecycle(h.ctx, "lc-crud-memory", raw1); err != nil {
		t.Fatalf("PutBucketLifecycle(memory persist): %v", err)
	}
	restartedMem := memory.New(sqlitex.NewWriterGate(), nil)
	gotHydrated, err := restartedMem.GetBucketLifecycle(h.ctx, "lc-crud-memory")
	if err != nil {
		t.Fatalf("restartedMem.GetBucketLifecycle: %v", err)
	}
	if gotHydrated != raw1 {
		t.Fatalf("restartedMem.GetBucketLifecycle = %q, want %q", gotHydrated, raw1)
	}
	if err := restartedMem.DeleteBucketLifecycle(h.ctx, "lc-crud-memory"); err != nil {
		t.Fatalf("restartedMem.DeleteBucketLifecycle: %v", err)
	}
	restartedMem2 := memory.New(sqlitex.NewWriterGate(), nil)
	if _, err := restartedMem2.GetBucketLifecycle(h.ctx, "lc-crud-memory"); !errors.Is(err, storage.ErrNoSuchLifecycleConfiguration) {
		t.Fatalf("restartedMem2.GetBucketLifecycle err = %v, want ErrNoSuchLifecycleConfiguration", err)
	}

	// Verify standalone RAM-only memory backend (gate == nil).
	ramOnly := memory.New(nil, nil)
	ctx := context.Background()
	if _, err := ramOnly.CreateBucket(ctx, storage.CreateBucketInput{Name: "ram-lc", StorageType: storage.StorageMemory}); err != nil {
		t.Fatalf("ramOnly.CreateBucket: %v", err)
	}
	if _, err := ramOnly.GetBucketLifecycle(ctx, "ram-lc"); !errors.Is(err, storage.ErrNoSuchLifecycleConfiguration) {
		t.Fatalf("ramOnly.GetBucketLifecycle(empty) err = %v, want ErrNoSuchLifecycleConfiguration", err)
	}
	if err := ramOnly.PutBucketLifecycle(ctx, "ram-lc", raw1); err != nil {
		t.Fatalf("ramOnly.PutBucketLifecycle: %v", err)
	}
	gotRAM, err := ramOnly.GetBucketLifecycle(ctx, "ram-lc")
	if err != nil || gotRAM != raw1 {
		t.Fatalf("ramOnly.GetBucketLifecycle = (%q, %v), want (%q, nil)", gotRAM, err, raw1)
	}
	if err := ramOnly.DeleteBucketLifecycle(ctx, "ram-lc"); err != nil {
		t.Fatalf("ramOnly.DeleteBucketLifecycle: %v", err)
	}
	if _, err := ramOnly.GetBucketLifecycle(ctx, "ram-lc"); !errors.Is(err, storage.ErrNoSuchLifecycleConfiguration) {
		t.Fatalf("ramOnly.GetBucketLifecycle(after delete) err = %v, want ErrNoSuchLifecycleConfiguration", err)
	}
}

func TestStoreListLifecycleObjectPageBoundedPagination(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "lc-page-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// Empty bucket returns empty page.
			emptyPage, err := h.store.ListLifecycleObjectPage(h.ctx, storage.ListLifecycleObjectPageInput{
				Bucket: bucket,
				Limit:  2,
			})
			if err != nil {
				t.Fatalf("ListLifecycleObjectPage(empty): %v", err)
			}
			if len(emptyPage.Keys) != 0 || emptyPage.HasMore || emptyPage.NextAfterKey != "" {
				t.Fatalf("emptyPage = %+v, want empty", emptyPage)
			}

			wantKeys := []string{"a/1", "a/2", "b/1", "c/1", "d/1", "e/1", "f/1"}
			for i, k := range wantKeys {
				body := fmt.Sprintf("payload-%d", i)
				if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
					Bucket:        bucket,
					Key:           k,
					ContentLength: int64(len(body)),
					Body:          bytes.NewReader([]byte(body)),
					Tags:          map[string]string{"idx": fmt.Sprintf("%d", i), "kind": string(kind)},
				}); err != nil {
					t.Fatalf("PutObject(%s): %v", k, err)
				}
			}

			var gotKeys []string
			afterKey := ""
			pages := 0
			for {
				page, err := h.store.ListLifecycleObjectPage(h.ctx, storage.ListLifecycleObjectPageInput{
					Bucket:   bucket,
					AfterKey: afterKey,
					Limit:    2,
				})
				if err != nil {
					t.Fatalf("ListLifecycleObjectPage(after=%q): %v", afterKey, err)
				}
				pages++
				if len(page.Keys) > 2 {
					t.Fatalf("page returned %d keys, exceeds Limit 2", len(page.Keys))
				}
				for _, grp := range page.Keys {
					gotKeys = append(gotKeys, grp.Key)
					if len(grp.Versions) != 1 {
						t.Fatalf("key %q version count = %d, want 1", grp.Key, len(grp.Versions))
					}
					v := grp.Versions[0]
					if !v.IsLatest || v.IsDeleteMarker || v.CreatedAt.IsZero() {
						t.Fatalf("unexpected version metadata for %q: %+v", grp.Key, v)
					}
					if v.Tags["kind"] != string(kind) {
						t.Fatalf("key %q tags = %v, want kind=%s", grp.Key, v.Tags, kind)
					}
				}
				if !page.HasMore {
					break
				}
				if page.NextAfterKey <= afterKey {
					t.Fatalf("NextAfterKey %q did not advance past %q", page.NextAfterKey, afterKey)
				}
				afterKey = page.NextAfterKey
			}
			if !slices.Equal(gotKeys, wantKeys) {
				t.Fatalf("paginated keys = %v, want %v", gotKeys, wantKeys)
			}
			if pages != 4 {
				t.Fatalf("page count = %d, want 4 for 7 keys with limit 2", pages)
			}
		})
	}

	// Versioned CAS & Memory: returns all versions & delete markers newest-first with tags and NoncurrentSince.
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("versioned-"+string(kind), func(t *testing.T) {
			bucket := "lc-vpage-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx, bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			v1, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 2,
				Body:          bytes.NewReader([]byte("v1")),
				Tags:          map[string]string{"rev": "1"},
			})
			if err != nil {
				t.Fatalf("PutObject v1: %v", err)
			}
			v2, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 4,
				Body:          bytes.NewReader([]byte("ver2")),
				Tags:          map[string]string{"rev": "2"},
			})
			if err != nil {
				t.Fatalf("PutObject v2: %v", err)
			}
			dm, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "doc.txt",
			})
			if err != nil {
				t.Fatalf("DeleteObject(marker): %v", err)
			}

			page, err := h.store.ListLifecycleObjectPage(h.ctx, storage.ListLifecycleObjectPageInput{
				Bucket: bucket,
				Limit:  10,
			})
			if err != nil {
				t.Fatalf("ListLifecycleObjectPage: %v", err)
			}
			if len(page.Keys) != 1 || page.Keys[0].Key != "doc.txt" {
				t.Fatalf("page.Keys = %+v, want single key doc.txt", page.Keys)
			}
			vers := page.Keys[0].Versions
			if len(vers) != 3 {
				t.Fatalf("len(Versions) = %d, want 3", len(vers))
			}

			// Index 0: latest delete marker.
			if vers[0].VersionID != dm.VersionID || !vers[0].IsLatest || !vers[0].IsDeleteMarker || vers[0].NoncurrentSince != nil {
				t.Fatalf("vers[0] = %+v, want latest delete marker %q", vers[0], dm.VersionID)
			}
			// Index 1: v2 (noncurrent).
			if vers[1].VersionID != v2.VersionID || vers[1].IsLatest || vers[1].IsDeleteMarker || vers[1].Size != 4 || vers[1].NoncurrentSince == nil || !maps.Equal(vers[1].Tags, map[string]string{"rev": "2"}) {
				t.Fatalf("vers[1] = %+v, want noncurrent v2 (%q)", vers[1], v2.VersionID)
			}
			// Index 2: v1 (noncurrent).
			if vers[2].VersionID != v1.VersionID || vers[2].IsLatest || vers[2].IsDeleteMarker || vers[2].Size != 2 || vers[2].NoncurrentSince == nil || !maps.Equal(vers[2].Tags, map[string]string{"rev": "1"}) {
				t.Fatalf("vers[2] = %+v, want noncurrent v1 (%q)", vers[2], v1.VersionID)
			}
		})
	}
}

func newLifecycleTimeStore(t *testing.T, t0 time.Time) (*laraveltest.Client, *storage.Store) {
	t.Helper()
	base := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: base})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	testutil.SeedSQLiteDB(t, dirs.DBPath())

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = testutil.SQLiteURL(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	client := laraveltest.New(t, laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})

	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{DBDir: dirs.DBDir, CASDir: dirs.CASDir, BucketsDir: dirs.BucketsDir})
	casB, err := cas.New(cas.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftB, err := filetree.New(filetree.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	memB := memory.New(gate, qm)
	store := storage.NewStore(casB, ftB, memB)
	client.TravelTo(t0)
	return client, store
}

func TestStoreListMultipartUploadsIncludeExpired(t *testing.T) {
	t.Parallel()
	client, store := newLifecycleTimeStore(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		bucket := "mpu-exp-" + string(kind)
		if _, err := store.CreateBucket(client.Context(), storage.CreateBucketInput{
			Name:        bucket,
			StorageType: kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bucket, err)
		}
		if _, err := store.CreateMultipartUpload(client.Context(), storage.CreateMultipartUploadInput{
			Bucket: bucket,
			Key:    "stale.bin",
		}); err != nil {
			t.Fatalf("CreateMultipartUpload(%s): %v", bucket, err)
		}
	}

	// Travel past the 7-day default multipart TTL.
	client.Travel(10 * 24 * time.Hour)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "mpu-exp-" + string(kind)

			// Default S3 ListMultipartUploads hides TTL-expired uploads.
			defOut, err := store.ListMultipartUploads(client.Context(), storage.ListMultipartUploadsInput{
				Bucket: bucket,
			})
			if err != nil {
				t.Fatalf("ListMultipartUploads(default): %v", err)
			}
			if len(defOut.Uploads) != 0 {
				t.Fatalf("ListMultipartUploads(default) = %d uploads, want 0", len(defOut.Uploads))
			}

			// IncludeExpired returns un-aborted uploads so lifecycle rules with DaysAfterInitiation >= 7 still see them.
			incOut, err := store.ListMultipartUploads(client.Context(), storage.ListMultipartUploadsInput{
				Bucket:         bucket,
				IncludeExpired: true,
			})
			if err != nil {
				t.Fatalf("ListMultipartUploads(IncludeExpired): %v", err)
			}
			if len(incOut.Uploads) != 1 || incOut.Uploads[0].Key != "stale.bin" {
				t.Fatalf("ListMultipartUploads(IncludeExpired) = %+v, want [stale.bin]", incOut.Uploads)
			}
		})
	}
}

func TestDeleteObjectIfCurrentMatchAllBackends(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	// Unversioned buckets across cas, filetree, and memory: verify ETag and UpdatedAt mismatch guard.
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run("unversioned-"+string(kind), func(t *testing.T) {
			client, store := newLifecycleTimeStore(t, t0)
			bucket := "match-unv-" + string(kind)
			if _, err := store.CreateBucket(client.Context(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			orig, err := store.PutObject(client.Context(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 3,
				Body:          bytes.NewReader([]byte("old")),
			})
			if err != nil {
				t.Fatalf("PutObject orig: %v", err)
			}
			origMatch := &storage.CurrentObjectMatch{
				VersionID: orig.VersionID,
				CreatedAt: orig.CreatedAt,
				UpdatedAt: orig.UpdatedAt,
				ETag:      orig.ETag,
			}

			// Overwrite with identical content at a later timestamp -> UpdatedAt changes.
			client.Travel(time.Hour)
			reput, err := store.PutObject(client.Context(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 3,
				Body:          bytes.NewReader([]byte("old")),
			})
			if err != nil {
				t.Fatalf("PutObject reput: %v", err)
			}

			// Stale match from before overwrite must be a no-op.
			delOut, err := store.DeleteObject(client.Context(), storage.DeleteObjectInput{
				Bucket:         bucket,
				Key:            "doc.txt",
				IfCurrentMatch: origMatch,
			})
			if err != nil {
				t.Fatalf("DeleteObject stale UpdatedAt: %v", err)
			}
			if delOut.Deleted || delOut.DeleteMarker {
				t.Fatalf("stale DeleteObject = %+v, want no-op", delOut)
			}

			// Mismatched ETag must also be a no-op.
			delOut, err = store.DeleteObject(client.Context(), storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "doc.txt",
				IfCurrentMatch: &storage.CurrentObjectMatch{
					VersionID: reput.VersionID,
					CreatedAt: reput.CreatedAt,
					UpdatedAt: reput.UpdatedAt,
					ETag:      "00000000000000000000000000000000",
				},
			})
			if err != nil {
				t.Fatalf("DeleteObject stale ETag: %v", err)
			}
			if delOut.Deleted || delOut.DeleteMarker {
				t.Fatalf("mismatched ETag DeleteObject = %+v, want no-op", delOut)
			}

			// Object must still exist intact.
			if _, err := store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt"}); err != nil {
				t.Fatalf("HeadObject after guarded no-ops: %v", err)
			}

			// Exact match deletes the object.
			delOut, err = store.DeleteObject(client.Context(), storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "doc.txt",
				IfCurrentMatch: &storage.CurrentObjectMatch{
					VersionID: reput.VersionID,
					CreatedAt: reput.CreatedAt,
					UpdatedAt: reput.UpdatedAt,
					ETag:      reput.ETag,
				},
			})
			if err != nil {
				t.Fatalf("DeleteObject matching: %v", err)
			}
			if !delOut.Deleted {
				t.Fatalf("matching DeleteObject = %+v, want Deleted=true", delOut)
			}
			if _, err := store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
				t.Fatalf("HeadObject after delete = %v, want ErrNoSuchKey", err)
			}
		})
	}

	// Versioned buckets across cas and memory: verify stale VersionID does not insert a delete marker over a newer version.
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("versioned-"+string(kind), func(t *testing.T) {
			client, store := newLifecycleTimeStore(t, t0)
			bucket := "match-ver-" + string(kind)
			if _, err := store.CreateBucket(client.Context(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := store.SetBucketVersioning(client.Context(), bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			v1, err := store.PutObject(client.Context(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 2,
				Body:          bytes.NewReader([]byte("v1")),
			})
			if err != nil {
				t.Fatalf("PutObject v1: %v", err)
			}
			client.Travel(time.Minute)
			v2, err := store.PutObject(client.Context(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 2,
				Body:          bytes.NewReader([]byte("v2")),
			})
			if err != nil {
				t.Fatalf("PutObject v2: %v", err)
			}

			// Attempt conditional current delete matching stale v1 -> must not insert delete marker.
			delOut, err := store.DeleteObject(client.Context(), storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "doc.txt",
				IfCurrentMatch: &storage.CurrentObjectMatch{
					VersionID: v1.VersionID,
					CreatedAt: v1.CreatedAt,
					UpdatedAt: v1.UpdatedAt,
					ETag:      v1.ETag,
				},
			})
			if err != nil {
				t.Fatalf("DeleteObject stale v1: %v", err)
			}
			if delOut.Deleted || delOut.DeleteMarker {
				t.Fatalf("stale versioned DeleteObject = %+v, want no-op", delOut)
			}

			head, err := store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("HeadObject after stale delete: %v", err)
			}
			if head.VersionID != v2.VersionID {
				t.Fatalf("current VersionID = %q, want %q", head.VersionID, v2.VersionID)
			}

			// Exact match on v2 inserts a delete marker.
			delOut, err = store.DeleteObject(client.Context(), storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "doc.txt",
				IfCurrentMatch: &storage.CurrentObjectMatch{
					VersionID: v2.VersionID,
					CreatedAt: v2.CreatedAt,
					UpdatedAt: v2.UpdatedAt,
					ETag:      v2.ETag,
				},
			})
			if err != nil {
				t.Fatalf("DeleteObject matching v2: %v", err)
			}
			if !delOut.DeleteMarker || !delOut.Deleted {
				t.Fatalf("matching versioned DeleteObject = %+v, want DeleteMarker=true Deleted=true", delOut)
			}

			// Repeating with v2 match when current row is now a delete marker must be a no-op.
			delOut, err = store.DeleteObject(client.Context(), storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "doc.txt",
				IfCurrentMatch: &storage.CurrentObjectMatch{
					VersionID: v2.VersionID,
					CreatedAt: v2.CreatedAt,
					UpdatedAt: v2.UpdatedAt,
					ETag:      v2.ETag,
				},
			})
			if err != nil {
				t.Fatalf("DeleteObject on delete marker: %v", err)
			}
			if delOut.Deleted || delOut.DeleteMarker {
				t.Fatalf("delete on delete marker = %+v, want no-op", delOut)
			}
		})
	}
}
