package storage_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestStoreListLifecycleObjectPageBoundedPagination(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			verifyUnversionedLifecyclePagination(t, h, kind)
		})
	}
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("versioned-"+string(kind), func(t *testing.T) {
			verifyVersionedLifecyclePage(t, h, kind)
		})
	}
}

func verifyUnversionedLifecyclePagination(t *testing.T, h *storeHarness, kind storage.StorageType) {
	t.Helper()
	bucket := "lc-page-" + string(kind)
	h.act.MustCreateBucket(bucket, kind)

	empty, err := h.store.ListLifecycleObjectPage(h.env.Ctx, storage.ListLifecycleObjectPageInput{Bucket: bucket, Limit: 2})
	if err != nil || len(empty.Keys) != 0 || empty.HasMore || empty.NextAfterKey != "" {
		t.Fatalf("emptyPage = (%+v, %v), want empty", empty, err)
	}

	wantKeys := []string{"a/1", "a/2", "b/1", "c/1", "d/1", "e/1", "f/1"}
	for i, k := range wantKeys {
		h.act.MustPut(bucket, k, fmt.Appendf(nil, "payload-%d", i), func(in *storage.PutObjectInput) {
			in.Tags = map[string]string{"idx": fmt.Sprintf("%d", i), "kind": string(kind)}
		})
	}

	gotKeys, pages := collectLifecyclePages(t, h, bucket, kind, 2)
	if !slices.Equal(gotKeys, wantKeys) || pages != 4 {
		t.Fatalf("gotKeys=%v pages=%d, want %v in 4 pages", gotKeys, pages, wantKeys)
	}
}

func collectLifecyclePages(t *testing.T, h *storeHarness, bucket string, kind storage.StorageType, limit int) ([]string, int) {
	t.Helper()
	var gotKeys []string
	afterKey, pages := "", 0
	for {
		page, err := h.store.ListLifecycleObjectPage(h.env.Ctx, storage.ListLifecycleObjectPageInput{
			Bucket: bucket, AfterKey: afterKey, Limit: limit,
		})
		if err != nil {
			t.Fatalf("ListLifecycleObjectPage(after=%q): %v", afterKey, err)
		}
		pages++
		if len(page.Keys) > limit {
			t.Fatalf("page returned %d keys, exceeds limit %d", len(page.Keys), limit)
		}
		for _, grp := range page.Keys {
			gotKeys = append(gotKeys, grp.Key)
			if len(grp.Versions) != 1 || !grp.Versions[0].IsLatest || grp.Versions[0].IsDeleteMarker ||
				grp.Versions[0].CreatedAt.IsZero() || grp.Versions[0].Tags["kind"] != string(kind) {
				t.Fatalf("unexpected version metadata for %q: %+v", grp.Key, grp.Versions)
			}
		}
		if !page.HasMore {
			return gotKeys, pages
		}
		if page.NextAfterKey <= afterKey {
			t.Fatalf("NextAfterKey %q did not advance past %q", page.NextAfterKey, afterKey)
		}
		afterKey = page.NextAfterKey
	}
}

func verifyVersionedLifecyclePage(t *testing.T, h *storeHarness, kind storage.StorageType) {
	t.Helper()
	bucket := "lc-vpage-" + string(kind)
	h.act.MustCreateBucket(bucket, kind)
	if err := h.store.SetBucketVersioning(h.env.Ctx, bucket, storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	v1 := h.act.MustPut(bucket, "doc.txt", []byte("v1"), func(in *storage.PutObjectInput) { in.Tags = map[string]string{"rev": "1"} })
	v2 := h.act.MustPut(bucket, "doc.txt", []byte("ver2"), func(in *storage.PutObjectInput) { in.Tags = map[string]string{"rev": "2"} })
	dm := h.act.MustDelete(bucket, "doc.txt")

	page, err := h.store.ListLifecycleObjectPage(h.env.Ctx, storage.ListLifecycleObjectPageInput{Bucket: bucket, Limit: 10})
	if err != nil || len(page.Keys) != 1 || page.Keys[0].Key != "doc.txt" || len(page.Keys[0].Versions) != 3 {
		t.Fatalf("ListLifecycleObjectPage = (%+v, %v), want 1 key with 3 versions", page, err)
	}
	vers := page.Keys[0].Versions
	if vers[0].VersionID != dm.VersionID || !vers[0].IsLatest || !vers[0].IsDeleteMarker || vers[0].NoncurrentSince != nil {
		t.Fatalf("vers[0] = %+v, want latest delete marker %q", vers[0], dm.VersionID)
	}
	if vers[1].VersionID != v2.VersionID || vers[1].IsLatest || vers[1].Size != 4 || vers[1].NoncurrentSince == nil || !maps.Equal(vers[1].Tags, map[string]string{"rev": "2"}) {
		t.Fatalf("vers[1] = %+v, want noncurrent v2 (%q)", vers[1], v2.VersionID)
	}
	if vers[2].VersionID != v1.VersionID || vers[2].IsLatest || vers[2].Size != 2 || vers[2].NoncurrentSince == nil || !maps.Equal(vers[2].Tags, map[string]string{"rev": "1"}) {
		t.Fatalf("vers[2] = %+v, want noncurrent v1 (%q)", vers[2], v1.VersionID)
	}
}

func TestStoreListMultipartUploadsIncludeExpired(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t, storagetest.WithVirtualClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)))
	kinds := []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory}

	for _, kind := range kinds {
		bucket := "mpu-exp-" + string(kind)
		h.actions().MustCreateBucket(bucket, kind)
		if _, err := h.store.CreateMultipartUpload(h.env.Context(), storage.CreateMultipartUploadInput{
			Bucket: bucket, Key: "stale.bin",
		}); err != nil {
			t.Fatalf("CreateMultipartUpload(%s): %v", bucket, err)
		}
	}

	h.env.Travel(10 * 24 * time.Hour)

	for _, kind := range kinds {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "mpu-exp-" + string(kind)
			defOut, err := h.store.ListMultipartUploads(h.env.Context(), storage.ListMultipartUploadsInput{Bucket: bucket})
			if err != nil || len(defOut.Uploads) != 0 {
				t.Fatalf("ListMultipartUploads(default) = (%d, %v), want (0, nil)", len(defOut.Uploads), err)
			}
			incOut, err := h.store.ListMultipartUploads(h.env.Context(), storage.ListMultipartUploadsInput{Bucket: bucket, IncludeExpired: true})
			if err != nil || len(incOut.Uploads) != 1 || incOut.Uploads[0].Key != "stale.bin" {
				t.Fatalf("ListMultipartUploads(IncludeExpired) = (%+v, %v), want [stale.bin]", incOut.Uploads, err)
			}
		})
	}
}

func TestDeleteObjectIfCurrentMatchAllBackends(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run("unversioned-"+string(kind), func(t *testing.T) {
			verifyIfCurrentMatchUnversioned(t, kind, t0)
		})
	}
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("versioned-"+string(kind), func(t *testing.T) {
			verifyIfCurrentMatchVersioned(t, kind, t0)
		})
	}
}

func currentMatchOf(obj storage.Object) *storage.CurrentObjectMatch {
	return &storage.CurrentObjectMatch{
		VersionID: obj.VersionID,
		CreatedAt: obj.CreatedAt,
		UpdatedAt: obj.UpdatedAt,
		ETag:      obj.ETag,
	}
}

func verifyIfCurrentMatchUnversioned(t *testing.T, kind storage.StorageType, t0 time.Time) {
	t.Helper()
	h := newStoreHarness(t, storagetest.WithVirtualClock(t0))
	bucket := "match-unv-" + string(kind)
	h.actions().MustCreateBucket(bucket, kind)

	orig := h.actions().MustPut(bucket, "doc.txt", []byte("old"))
	h.env.Travel(time.Hour)
	reput := h.actions().MustPut(bucket, "doc.txt", []byte("old"))

	// Stale UpdatedAt and mismatched ETag must both be no-ops.
	for _, m := range []*storage.CurrentObjectMatch{
		currentMatchOf(orig),
		{VersionID: reput.VersionID, CreatedAt: reput.CreatedAt, UpdatedAt: reput.UpdatedAt, ETag: "00000000000000000000000000000000"},
	} {
		del := h.actions().MustDelete(bucket, "doc.txt", func(in *storage.DeleteObjectInput) { in.IfCurrentMatch = m })
		if del.Deleted || del.DeleteMarker {
			t.Fatalf("stale guarded delete = %+v, want no-op", del)
		}
	}
	h.actions().MustHead(bucket, "doc.txt")

	// Exact match deletes the object.
	del := h.actions().MustDelete(bucket, "doc.txt", func(in *storage.DeleteObjectInput) { in.IfCurrentMatch = currentMatchOf(reput) })
	if !del.Deleted {
		t.Fatalf("matching delete = %+v, want Deleted=true", del)
	}
	_, err := h.store.HeadObject(h.env.Context(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchKey, "HeadObject after guarded delete")
}

func verifyIfCurrentMatchVersioned(t *testing.T, kind storage.StorageType, t0 time.Time) {
	t.Helper()
	h := newStoreHarness(t, storagetest.WithVirtualClock(t0))
	bucket := "match-ver-" + string(kind)
	h.actions().MustCreateBucket(bucket, kind)
	if err := h.store.SetBucketVersioning(h.env.Context(), bucket, storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	v1 := h.actions().MustPut(bucket, "doc.txt", []byte("v1"))
	h.env.Travel(time.Minute)
	v2 := h.actions().MustPut(bucket, "doc.txt", []byte("v2"))

	// Stale v1 match must not insert a delete marker over v2.
	stale := h.actions().MustDelete(bucket, "doc.txt", func(in *storage.DeleteObjectInput) { in.IfCurrentMatch = currentMatchOf(v1) })
	if stale.Deleted || stale.DeleteMarker || h.actions().MustHead(bucket, "doc.txt").VersionID != v2.VersionID {
		t.Fatalf("stale versioned delete = %+v", stale)
	}

	// Exact match on v2 inserts a delete marker; repeating on the delete marker is a no-op.
	matched := h.actions().MustDelete(bucket, "doc.txt", func(in *storage.DeleteObjectInput) { in.IfCurrentMatch = currentMatchOf(v2) })
	if !matched.DeleteMarker || !matched.Deleted {
		t.Fatalf("matching versioned delete = %+v, want DeleteMarker=true Deleted=true", matched)
	}
	again := h.actions().MustDelete(bucket, "doc.txt", func(in *storage.DeleteObjectInput) { in.IfCurrentMatch = currentMatchOf(v2) })
	if again.Deleted || again.DeleteMarker {
		t.Fatalf("delete on delete marker = %+v, want no-op", again)
	}
}
