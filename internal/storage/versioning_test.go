package storage_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/memory"
)

func TestStoreVersioningTransitionsAndFiletreeRejection(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	// Filetree rejects SetBucketVersioning with 400 InvalidBucketState.
	if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "ft-ver",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket(filetree): %v", err)
	}
	for _, st := range []storage.VersioningStatus{storage.VersioningEnabled, storage.VersioningSuspended} {
		err := h.store.SetBucketVersioning(h.ctx, "ft-ver", st)
		if !errors.Is(err, storage.ErrInvalidBucketState) {
			t.Fatalf("filetree SetBucketVersioning(%s) err = %v, want ErrInvalidBucketState", st, err)
		}
		if storage.StatusCode(err) != http.StatusBadRequest || storage.ErrorCode(err) != "InvalidBucketState" {
			t.Fatalf("filetree SetBucketVersioning(%s) status=%d code=%q, want 400 InvalidBucketState", st, storage.StatusCode(err), storage.ErrorCode(err))
		}
		if !strings.Contains(err.Error(), "filetree") {
			t.Fatalf("filetree SetBucketVersioning(%s) error %q should mention filetree", st, err.Error())
		}
	}
	ftBkt, err := h.store.GetBucket(h.ctx, "ft-ver")
	if err != nil {
		t.Fatalf("GetBucket(ft-ver): %v", err)
	}
	if ftBkt.VersioningStatus != storage.VersioningUnversioned {
		t.Fatalf("ft-ver VersioningStatus = %q, want %q", ftBkt.VersioningStatus, storage.VersioningUnversioned)
	}

	// CAS & memory support unversioned -> enabled <-> suspended and unversioned -> suspended.
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			b1 := "ver-a-" + string(kind)
			b2 := "ver-b-" + string(kind)
			for _, name := range []string{b1, b2} {
				if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
					Name:        name,
					StorageType: kind,
				}); err != nil {
					t.Fatalf("CreateBucket(%s): %v", name, err)
				}
			}

			// Invalid target statuses rejected (including reverting to unversioned).
			for _, bad := range []storage.VersioningStatus{"", storage.VersioningUnversioned, "Enabled", "bogus"} {
				if err := h.store.SetBucketVersioning(h.ctx, b1, bad); !errors.Is(err, storage.ErrInvalidArgument) {
					t.Fatalf("SetBucketVersioning(%s, %q) err = %v, want ErrInvalidArgument", b1, bad, err)
				}
			}

			// unversioned -> enabled -> suspended -> enabled
			for _, want := range []storage.VersioningStatus{
				storage.VersioningEnabled,
				storage.VersioningEnabled, // idempotent
				storage.VersioningSuspended,
				storage.VersioningSuspended, // idempotent
				storage.VersioningEnabled,
			} {
				if err := h.store.SetBucketVersioning(h.ctx, b1, want); err != nil {
					t.Fatalf("SetBucketVersioning(%s, %s): %v", b1, want, err)
				}
				got, err := h.store.GetBucket(h.ctx, b1)
				if err != nil {
					t.Fatalf("GetBucket(%s): %v", b1, err)
				}
				if got.VersioningStatus != want {
					t.Fatalf("GetBucket(%s).VersioningStatus = %q, want %q", b1, got.VersioningStatus, want)
				}
			}

			// Direct unversioned -> suspended transition (AWS S3 behavior).
			if err := h.store.SetBucketVersioning(h.ctx, b2, storage.VersioningSuspended); err != nil {
				t.Fatalf("SetBucketVersioning(%s, suspended): %v", b2, err)
			}
			got2, err := h.store.GetBucket(h.ctx, b2)
			if err != nil {
				t.Fatalf("GetBucket(%s): %v", b2, err)
			}
			if got2.VersioningStatus != storage.VersioningSuspended {
				t.Fatalf("GetBucket(%s).VersioningStatus = %q, want suspended", b2, got2.VersioningStatus)
			}
		})
	}

	// Verify memory bucket versioning_status persists across a fresh Backend restart (SQLite hydration).
	freshMem := memory.New(sqlitex.NewWriterGate(), nil)
	hydrated, err := freshMem.GetBucket(h.ctx, "ver-a-memory")
	if err != nil {
		t.Fatalf("freshMem.GetBucket: %v", err)
	}
	if hydrated.VersioningStatus != storage.VersioningEnabled {
		t.Fatalf("hydrated memory bucket VersioningStatus = %q, want enabled", hydrated.VersioningStatus)
	}
}

func TestStoreVersioningCoreSemanticsAcrossCASAndMemory(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "vcore-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// 1. Pre-versioning object gets version_id = "null".
			v0, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 2,
				Body:          bytes.NewReader([]byte("v0")),
				Tags:          map[string]string{"rev": "0"},
			})
			if err != nil {
				t.Fatalf("PutObject v0: %v", err)
			}
			if v0.VersionID != storage.NullVersionID || !v0.IsLatest {
				t.Fatalf("v0 = (ver=%q latest=%v), want (null, true)", v0.VersionID, v0.IsLatest)
			}

			// Enable versioning.
			if err := h.store.SetBucketVersioning(h.ctx, bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning(enabled): %v", err)
			}

			// RenameObject rejected on Enabled bucket.
			if _, err := h.store.RenameObject(h.ctx, storage.RenameObjectInput{
				Bucket:    bucket,
				SourceKey: "doc.txt",
				DestKey:   "moved.txt",
			}); !errors.Is(err, storage.ErrInvalidBucketState) {
				t.Fatalf("RenameObject(enabled) err = %v, want ErrInvalidBucketState", err)
			}

			// 2. Put v1 and v2 while Enabled -> unique URL-safe opaque version IDs.
			v1, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 5,
				Body:          bytes.NewReader([]byte("ver-1")),
				Tags:          map[string]string{"rev": "1"},
			})
			if err != nil {
				t.Fatalf("PutObject v1: %v", err)
			}
			v2, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 9,
				Body:          bytes.NewReader([]byte("version-2")),
				Tags:          map[string]string{"rev": "2"},
			})
			if err != nil {
				t.Fatalf("PutObject v2: %v", err)
			}
			for _, vid := range []string{v1.VersionID, v2.VersionID} {
				if vid == "" || vid == storage.NullVersionID || len(vid) > 64 || strings.Contains(vid, "=") {
					t.Fatalf("invalid generated version ID %q", vid)
				}
			}
			if v1.VersionID == v2.VersionID {
				t.Fatalf("expected distinct version IDs, both were %q", v1.VersionID)
			}

			// Verify quota counts ALL versions (2 + 5 + 9 = 16 bytes, 3 objects).
			bkt, err := h.store.GetBucket(h.ctx, bucket)
			if err != nil {
				t.Fatalf("GetBucket: %v", err)
			}
			if bkt.LogicalBytes != 16 || bkt.ObjectCount != 3 {
				t.Fatalf("bucket quota = (%d bytes, %d objs), want (16, 3)", bkt.LogicalBytes, bkt.ObjectCount)
			}

			// Verify v0 and v1 are noncurrent with NoncurrentSince stamped, and readable by VersionID.
			h1, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: v1.VersionID})
			if err != nil {
				t.Fatalf("HeadObject v1: %v", err)
			}
			if h1.IsLatest || h1.NoncurrentSince == nil {
				t.Fatalf("v1 should be noncurrent with NoncurrentSince stamped: latest=%v noncurrent=%v", h1.IsLatest, h1.NoncurrentSince)
			}
			g1, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: v1.VersionID})
			if err != nil {
				t.Fatalf("GetObject v1: %v", err)
			}
			if got := string(readAllAndClose(t, g1.Body)); got != "ver-1" {
				t.Fatalf("GetObject v1 body = %q, want ver-1", got)
			}
			// Latest GetObject returns v2.
			gLatest, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bucket, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("GetObject latest: %v", err)
			}
			if got := string(readAllAndClose(t, gLatest.Body)); got != "version-2" || gLatest.Object.VersionID != v2.VersionID {
				t.Fatalf("GetObject latest = (%q, ver=%q), want (version-2, %q)", got, gLatest.Object.VersionID, v2.VersionID)
			}
			// Nonexistent version returns ErrNoSuchVersion.
			if _, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: "does-not-exist"}); !errors.Is(err, storage.ErrNoSuchVersion) {
				t.Fatalf("GetObject(bad version) err = %v, want ErrNoSuchVersion", err)
			}

			// Version-aware tagging: update v1 tags without touching v2 tags.
			if _, err := h.store.PutObjectTagging(h.ctx, storage.PutObjectTaggingInput{
				Bucket:    bucket,
				Key:       "doc.txt",
				VersionID: v1.VersionID,
				Tags:      map[string]string{"rev": "1-updated"},
			}); err != nil {
				t.Fatalf("PutObjectTagging v1: %v", err)
			}
			t1, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucket, Key: "doc.txt", VersionID: v1.VersionID})
			if err != nil || !maps.Equal(t1.Tags, map[string]string{"rev": "1-updated"}) || t1.VersionID != v1.VersionID {
				t.Fatalf("GetObjectTagging v1 = %+v, err=%v", t1, err)
			}
			t2, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucket, Key: "doc.txt"})
			if err != nil || !maps.Equal(t2.Tags, map[string]string{"rev": "2"}) || t2.VersionID != v2.VersionID {
				t.Fatalf("GetObjectTagging latest = %+v, err=%v", t2, err)
			}

			// 3. Unversioned DeleteObject inserts a delete marker.
			delOut, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("DeleteObject (insert marker): %v", err)
			}
			if !delOut.DeleteMarker || !delOut.Deleted || delOut.VersionID == "" || delOut.VersionID == storage.NullVersionID {
				t.Fatalf("DeleteObject output = %+v, want DeleteMarker=true with unique VersionID", delOut)
			}
			markerID := delOut.VersionID

			// Quota: delete marker adds 0 bytes, +1 object_count -> (16 bytes, 4 objects).
			bkt, _ = h.store.GetBucket(h.ctx, bucket)
			if bkt.LogicalBytes != 16 || bkt.ObjectCount != 4 {
				t.Fatalf("bucket quota after delete marker = (%d bytes, %d objs), want (16, 4)", bkt.LogicalBytes, bkt.ObjectCount)
			}

			// ListObjectsV2 hides the soft-deleted key completely!
			lv2, err := h.store.ListObjectsV2(h.ctx, storage.ListObjectsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectsV2: %v", err)
			}
			if len(lv2.Contents) != 0 {
				t.Fatalf("ListObjectsV2 should hide key with latest delete marker, got %d items", len(lv2.Contents))
			}

			// Unversioned GetObject & HeadObject on delete marker -> 404 NoSuchKey + DeleteMarkerError.
			for _, op := range []string{"get", "head"} {
				var opErr error
				if op == "get" {
					_, opErr = h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bucket, Key: "doc.txt"})
				} else {
					_, opErr = h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt"})
				}
				var dmErr *storage.DeleteMarkerError
				if !errors.As(opErr, &dmErr) || !errors.Is(opErr, storage.ErrDeleteMarker) || !errors.Is(opErr, storage.ErrNoSuchKey) {
					t.Fatalf("unversioned %s on delete marker err = %v, want *DeleteMarkerError + ErrNoSuchKey", op, opErr)
				}
				if dmErr.VersionID != markerID || !dmErr.IsLatest || dmErr.MethodNotAllowed {
					t.Fatalf("unversioned %s dmErr = %+v", op, dmErr)
				}
				if storage.StatusCode(opErr) != http.StatusNotFound || storage.ErrorCode(opErr) != "NoSuchKey" {
					t.Fatalf("unversioned %s status=%d code=%q, want 404 NoSuchKey", op, storage.StatusCode(opErr), storage.ErrorCode(opErr))
				}
			}

			// Explicit ?versionId= GetObject & HeadObject on delete marker -> 405 MethodNotAllowed + DeleteMarkerError.
			for _, op := range []string{"get", "head"} {
				var opErr error
				if op == "get" {
					_, opErr = h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: markerID})
				} else {
					_, opErr = h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: markerID})
				}
				var dmErr *storage.DeleteMarkerError
				if !errors.As(opErr, &dmErr) || !errors.Is(opErr, storage.ErrDeleteMarker) || !errors.Is(opErr, storage.ErrMethodNotAllowed) {
					t.Fatalf("versioned %s on delete marker err = %v, want *DeleteMarkerError + ErrMethodNotAllowed", op, opErr)
				}
				if dmErr.VersionID != markerID || !dmErr.MethodNotAllowed {
					t.Fatalf("versioned %s dmErr = %+v", op, dmErr)
				}
				if storage.StatusCode(opErr) != http.StatusMethodNotAllowed || storage.ErrorCode(opErr) != "MethodNotAllowed" {
					t.Fatalf("versioned %s status=%d code=%q, want 405 MethodNotAllowed", op, storage.StatusCode(opErr), storage.ErrorCode(opErr))
				}
			}

			// Tagging on delete marker (both unversioned and explicit ?versionId=) -> 405 MethodNotAllowed + DeleteMarkerError.
			for _, vid := range []string{"", markerID} {
				_, getTagErr := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucket, Key: "doc.txt", VersionID: vid})
				_, putTagErr := h.store.PutObjectTagging(h.ctx, storage.PutObjectTaggingInput{Bucket: bucket, Key: "doc.txt", VersionID: vid, Tags: map[string]string{"a": "b"}})
				_, delTagErr := h.store.DeleteObjectTagging(h.ctx, storage.DeleteObjectTaggingInput{Bucket: bucket, Key: "doc.txt", VersionID: vid})
				for _, tagErr := range []error{getTagErr, putTagErr, delTagErr} {
					var dmErr *storage.DeleteMarkerError
					if !errors.As(tagErr, &dmErr) || !errors.Is(tagErr, storage.ErrMethodNotAllowed) || dmErr.VersionID != markerID {
						t.Fatalf("tagging(vid=%q) on delete marker err = %v, want *DeleteMarkerError(405, %q)", vid, tagErr, markerID)
					}
				}
			}

			// Conditional PutObject while latest is a delete marker:
			// If-Match must fail with ErrNoSuchKey, while If-None-Match: * must succeed!
			if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 1,
				Body:          bytes.NewReader([]byte("x")),
				Preconditions: storage.Preconditions{IfMatch: v2.ETag},
			}); !errors.Is(err, storage.ErrNoSuchKey) {
				t.Fatalf("PutObject(IfMatch on delete marker) err = %v, want ErrNoSuchKey", err)
			}

			// 4. Permanently delete the delete marker -> promotes v2 back to latest with noncurrent_since = NULL!
			permDelMarker, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{
				Bucket:    bucket,
				Key:       "doc.txt",
				VersionID: markerID,
			})
			if err != nil {
				t.Fatalf("DeleteObject(markerID): %v", err)
			}
			if !permDelMarker.DeleteMarker || !permDelMarker.Deleted || permDelMarker.VersionID != markerID {
				t.Fatalf("permDelMarker = %+v", permDelMarker)
			}
			h2Restored, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("HeadObject after deleting marker: %v", err)
			}
			if h2Restored.VersionID != v2.VersionID || !h2Restored.IsLatest || h2Restored.NoncurrentSince != nil {
				t.Fatalf("restored v2 = (ver=%q latest=%v noncurrent=%v), want (%q, true, nil)",
					h2Restored.VersionID, h2Restored.IsLatest, h2Restored.NoncurrentSince, v2.VersionID)
			}

			// 5. Permanently delete latest version v2 -> promotes v1 to latest!
			permDelV2, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{
				Bucket:    bucket,
				Key:       "doc.txt",
				VersionID: v2.VersionID,
			})
			if err != nil || permDelV2.DeleteMarker || !permDelV2.Deleted || permDelV2.VersionID != v2.VersionID {
				t.Fatalf("permDelV2 = %+v, err=%v", permDelV2, err)
			}
			h1Promoted, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("HeadObject after deleting v2: %v", err)
			}
			if h1Promoted.VersionID != v1.VersionID || !h1Promoted.IsLatest || h1Promoted.NoncurrentSince != nil {
				t.Fatalf("promoted v1 = (ver=%q latest=%v noncurrent=%v), want (%q, true, nil)",
					h1Promoted.VersionID, h1Promoted.IsLatest, h1Promoted.NoncurrentSince, v1.VersionID)
			}

			// Deleting nonexistent VersionID is idempotent (Deleted: false, err == nil).
			noopDel, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{
				Bucket:    bucket,
				Key:       "doc.txt",
				VersionID: "nonexistent-ver",
			})
			if err != nil || noopDel.Deleted || noopDel.DeleteMarker {
				t.Fatalf("DeleteObject(nonexistent version) = %+v, err=%v", noopDel, err)
			}

			// 6. Suspend versioning -> PutObject replaces existing "null" (v0) cleanly while keeping v1 noncurrent!
			if err := h.store.SetBucketVersioning(h.ctx, bucket, storage.VersioningSuspended); err != nil {
				t.Fatalf("SetBucketVersioning(suspended): %v", err)
			}
			// RenameObject STILL rejected on Suspended bucket.
			if _, err := h.store.RenameObject(h.ctx, storage.RenameObjectInput{
				Bucket:    bucket,
				SourceKey: "doc.txt",
				DestKey:   "moved.txt",
			}); !errors.Is(err, storage.ErrInvalidBucketState) {
				t.Fatalf("RenameObject(suspended) err = %v, want ErrInvalidBucketState", err)
			}

			// Before suspended put: v1 (5B) + v0 ("null", 2B) = 7B, 2 objects.
			vNullNew, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 10,
				Body:          bytes.NewReader([]byte("null-fresh")),
			})
			if err != nil {
				t.Fatalf("PutObject(suspended): %v", err)
			}
			if vNullNew.VersionID != storage.NullVersionID || !vNullNew.IsLatest {
				t.Fatalf("vNullNew = (ver=%q latest=%v), want (null, true)", vNullNew.VersionID, vNullNew.IsLatest)
			}
			// Quota: replaced v0 (2B) with 10B -> 5 + 10 = 15B, count stays 2!
			bkt, _ = h.store.GetBucket(h.ctx, bucket)
			if bkt.LogicalBytes != 15 || bkt.ObjectCount != 2 {
				t.Fatalf("bucket quota after suspended null replace = (%d bytes, %d objs), want (15, 2)", bkt.LogicalBytes, bkt.ObjectCount)
			}

			// Verify ListObjectVersions places new "null" BEFORE v1 (newest-first)!
			vers, err := h.store.ListObjectVersions(h.ctx, storage.ListObjectVersionsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectVersions: %v", err)
			}
			if len(vers.Versions) != 2 || vers.Versions[0].VersionID != storage.NullVersionID || !vers.Versions[0].IsLatest || vers.Versions[1].VersionID != v1.VersionID || vers.Versions[1].IsLatest {
				t.Fatalf("unexpected ListObjectVersions order after suspended replace: %+v", vers.Versions)
			}

			// Unversioned DeleteObject on Suspended bucket overwrites existing "null" object with a "null" delete marker!
			suspDel, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("DeleteObject(suspended): %v", err)
			}
			if !suspDel.DeleteMarker || !suspDel.Deleted || suspDel.VersionID != storage.NullVersionID {
				t.Fatalf("suspDel = %+v, want (VersionID=null, DeleteMarker=true, Deleted=true)", suspDel)
			}
			// Quota: replaced 10B "null" object with 0B "null" delete marker -> 5B, 2 objects!
			bkt, _ = h.store.GetBucket(h.ctx, bucket)
			if bkt.LogicalBytes != 5 || bkt.ObjectCount != 2 {
				t.Fatalf("bucket quota after suspended delete marker = (%d bytes, %d objs), want (5, 2)", bkt.LogicalBytes, bkt.ObjectCount)
			}

			// DeleteBucket must reject while versions or delete markers remain.
			if err := h.store.DeleteBucket(h.ctx, bucket); !errors.Is(err, storage.ErrBucketNotEmpty) {
				t.Fatalf("DeleteBucket(with versions+marker) err = %v, want ErrBucketNotEmpty", err)
			}

			// Purge ALL versions & delete markers via ListObjectVersions -> DeleteBucket succeeds!
			allVers, err := h.store.ListObjectVersions(h.ctx, storage.ListObjectVersionsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectVersions(purge): %v", err)
			}
			for _, v := range allVers.Versions {
				if _, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: v.Key, VersionID: v.VersionID}); err != nil {
					t.Fatalf("purge version %s: %v", v.VersionID, err)
				}
			}
			for _, dm := range allVers.DeleteMarkers {
				if _, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: dm.Key, VersionID: dm.VersionID}); err != nil {
					t.Fatalf("purge marker %s: %v", dm.VersionID, err)
				}
			}
			bkt, _ = h.store.GetBucket(h.ctx, bucket)
			if bkt.LogicalBytes != 0 || bkt.ObjectCount != 0 {
				t.Fatalf("bucket quota after full purge = (%d bytes, %d objs), want (0, 0)", bkt.LogicalBytes, bkt.ObjectCount)
			}
			if err := h.store.DeleteBucket(h.ctx, bucket); err != nil {
				t.Fatalf("DeleteBucket after full purge: %v", err)
			}
		})
	}
}

func TestStoreVersionedCopyAndMultipartAcrossBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, nameKind := range []struct {
		name string
		kind storage.StorageType
	}{
		{"vc-cas", storage.StorageCAS},
		{"vc-mem", storage.StorageMemory},
		{"vc-ft", storage.StorageFiletree},
	} {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        nameKind.name,
			StorageType: nameKind.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", nameKind.name, err)
		}
		if nameKind.kind != storage.StorageFiletree {
			if err := h.store.SetBucketVersioning(h.ctx, nameKind.name, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning(%s): %v", nameKind.name, err)
			}
		}
	}

	// Put two versions in vc-cas and vc-mem.
	casV1, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "vc-cas",
		Key:           "src.txt",
		ContentLength: 10,
		Body:          bytes.NewReader([]byte("0123456789")),
		Tags:          map[string]string{"ver": "1"},
		CacheControl:  "max-age=10",
	})
	if err != nil {
		t.Fatalf("PutObject casV1: %v", err)
	}
	casV2, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "vc-cas",
		Key:           "src.txt",
		ContentLength: 10,
		Body:          bytes.NewReader([]byte("abcdefghij")),
		Tags:          map[string]string{"ver": "2"},
		CacheControl:  "max-age=20",
	})
	if err != nil {
		t.Fatalf("PutObject casV2: %v", err)
	}

	// 1. Intra-CAS CopyObject of noncurrent casV1 onto same key (creates new version v3 with casV1 bytes & tags!).
	casV3, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket:    "vc-cas",
		SourceKey:       "src.txt",
		SourceVersionID: casV1.VersionID,
		DestBucket:      "vc-cas",
		DestKey:         "src.txt",
	})
	if err != nil {
		t.Fatalf("CopyObject intra-CAS self noncurrent: %v", err)
	}
	if casV3.CopySourceVersionID != casV1.VersionID {
		t.Fatalf("casV3.CopySourceVersionID = %q, want %q", casV3.CopySourceVersionID, casV1.VersionID)
	}
	if casV3.VersionID == casV1.VersionID || casV3.VersionID == casV2.VersionID || casV3.VersionID == storage.NullVersionID {
		t.Fatalf("expected fresh VersionID on copy, got %q", casV3.VersionID)
	}
	gotV3, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: "vc-cas", Key: "src.txt"})
	if err != nil {
		t.Fatalf("GetObject casV3: %v", err)
	}
	if body := string(readAllAndClose(t, gotV3.Body)); body != "0123456789" {
		t.Fatalf("casV3 body = %q, want 0123456789", body)
	}
	if gotV3.Object.CacheControl != "max-age=10" {
		t.Fatalf("casV3 CacheControl = %q, want max-age=10", gotV3.Object.CacheControl)
	}
	v3Tags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: "vc-cas", Key: "src.txt"})
	if err != nil || !maps.Equal(v3Tags.Tags, map[string]string{"ver": "1"}) {
		t.Fatalf("casV3 tags = %+v, err=%v", v3Tags, err)
	}

	// 2. Cross-kind CopyObject from vc-cas (noncurrent casV2) -> vc-mem and vc-ft.
	memCopy, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket:    "vc-cas",
		SourceKey:       "src.txt",
		SourceVersionID: casV2.VersionID,
		DestBucket:      "vc-mem",
		DestKey:         "from-cas.txt",
	})
	if err != nil {
		t.Fatalf("CopyObject cas->mem: %v", err)
	}
	if memCopy.CopySourceVersionID != casV2.VersionID || memCopy.VersionID == storage.NullVersionID {
		t.Fatalf("memCopy versions = (src=%q dst=%q)", memCopy.CopySourceVersionID, memCopy.VersionID)
	}
	ftCopy, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket:    "vc-cas",
		SourceKey:       "src.txt",
		SourceVersionID: casV2.VersionID,
		DestBucket:      "vc-ft",
		DestKey:         "from-cas.txt",
	})
	if err != nil {
		t.Fatalf("CopyObject cas->ft: %v", err)
	}
	if ftCopy.CopySourceVersionID != casV2.VersionID || ftCopy.VersionID != storage.NullVersionID {
		t.Fatalf("ftCopy versions = (src=%q dst=%q)", ftCopy.CopySourceVersionID, ftCopy.VersionID)
	}

	// 3. CopyObject from unversioned vc-ft -> vc-mem leaves CopySourceVersionID empty!
	fromFT, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "vc-ft",
		SourceKey:    "from-cas.txt",
		DestBucket:   "vc-mem",
		DestKey:      "from-cas.txt",
	})
	if err != nil {
		t.Fatalf("CopyObject ft->mem: %v", err)
	}
	if fromFT.CopySourceVersionID != "" {
		t.Fatalf("fromFT.CopySourceVersionID = %q, want empty for unversioned source", fromFT.CopySourceVersionID)
	}
	if fromFT.VersionID == memCopy.VersionID || fromFT.VersionID == storage.NullVersionID {
		t.Fatalf("expected fresh VersionID in vc-mem, got %q", fromFT.VersionID)
	}

	// 4. UploadPartCopy (with SourceVersionID) + CompleteMultipartUpload on versioned CAS and memory.
	for _, dstBkt := range []string{"vc-cas", "vc-mem"} {
		up, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
			Bucket: dstBkt,
			Key:    "mp.txt",
			Tags:   map[string]string{"mp": "yes"},
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload(%s): %v", dstBkt, err)
		}
		p1, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
			SourceBucket:    "vc-cas",
			SourceKey:       "src.txt",
			SourceVersionID: casV2.VersionID,
			DestBucket:      dstBkt,
			DestKey:         "mp.txt",
			UploadID:        up.UploadID,
			PartNumber:      1,
			CopySourceRange: &storage.ByteRange{Start: 2, End: 6}, // "cdefg"
		})
		if err != nil {
			t.Fatalf("UploadPartCopy(%s): %v", dstBkt, err)
		}
		if p1.CopySourceVersionID != casV2.VersionID {
			t.Fatalf("UploadPartCopy(%s) CopySourceVersionID = %q, want %q", dstBkt, p1.CopySourceVersionID, casV2.VersionID)
		}
		mpObj1, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
			Bucket:   dstBkt,
			Key:      "mp.txt",
			UploadID: up.UploadID,
			Parts:    []storage.CompletePart{{PartNumber: 1, ETag: p1.ETag}},
		})
		if err != nil {
			t.Fatalf("CompleteMultipartUpload(%s) 1: %v", dstBkt, err)
		}
		if mpObj1.VersionID == "" || mpObj1.VersionID == storage.NullVersionID {
			t.Fatalf("mpObj1(%s) VersionID = %q, want opaque version", dstBkt, mpObj1.VersionID)
		}
		gMP, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: dstBkt, Key: "mp.txt", VersionID: mpObj1.VersionID})
		if err != nil {
			t.Fatalf("GetObject(%s/mp.txt): %v", dstBkt, err)
		}
		if got := string(readAllAndClose(t, gMP.Body)); got != "cdefg" {
			t.Fatalf("mpObj1(%s) body = %q, want cdefg", dstBkt, got)
		}

		// Second multipart completion on the same key creates a second distinct version.
		up2, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
			Bucket: dstBkt,
			Key:    "mp.txt",
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload(%s) 2: %v", dstBkt, err)
		}
		p2, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
			Bucket:        dstBkt,
			Key:           "mp.txt",
			UploadID:      up2.UploadID,
			PartNumber:    1,
			ContentLength: 3,
			Body:          bytes.NewReader([]byte("xyz")),
		})
		if err != nil {
			t.Fatalf("UploadPart(%s) 2: %v", dstBkt, err)
		}
		mpObj2, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
			Bucket:   dstBkt,
			Key:      "mp.txt",
			UploadID: up2.UploadID,
			Parts:    []storage.CompletePart{{PartNumber: 1, ETag: p2.ETag}},
		})
		if err != nil {
			t.Fatalf("CompleteMultipartUpload(%s) 2: %v", dstBkt, err)
		}
		if mpObj2.VersionID == mpObj1.VersionID {
			t.Fatalf("expected distinct multipart version IDs in %s", dstBkt)
		}
		// Original mpObj1 still readable!
		gOld, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: dstBkt, Key: "mp.txt", VersionID: mpObj1.VersionID})
		if err != nil || string(readAllAndClose(t, gOld.Body)) != "cdefg" {
			t.Fatalf("old multipart version unreadable in %s: err=%v", dstBkt, err)
		}
	}
}

func TestStoreListObjectVersionsPaginationDelimiterAndFiletree(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	frozen := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "lv-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx, bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			// VersionIDMarker without KeyMarker rejected.
			if _, err := h.store.ListObjectVersions(h.ctx, storage.ListObjectVersionsInput{
				Bucket:          bucket,
				VersionIDMarker: "v1",
			}); !errors.Is(err, storage.ErrInvalidArgument) {
				t.Fatalf("VersionIDMarker without KeyMarker err = %v, want ErrInvalidArgument", err)
			}

			// Populate keys:
			// "a" -> v1, dm1, v2 (newest-first: v2, dm1, v1)
			// "dir/1" -> d1v1, d1v2
			// "dir/2" -> d2v1
			// "z" -> zv1, zdm1 (newest-first: zdm1, zv1)
			put := func(k, body string) string {
				o, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
					Bucket:        bucket,
					Key:           k,
					ContentLength: int64(len(body)),
					Body:          bytes.NewReader([]byte(body)),
				})
				if err != nil {
					t.Fatalf("Put(%s): %v", k, err)
				}
				return o.VersionID
			}
			del := func(k string) string {
				o, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: k})
				if err != nil {
					t.Fatalf("Delete(%s): %v", k, err)
				}
				return o.VersionID
			}

			a1 := put("a", "1")
			adm := del("a")
			a2 := put("a", "2")
			d1v1 := put("dir/1", "d11")
			d1v2 := put("dir/1", "d12")
			d2v1 := put("dir/2", "d21")
			zv1 := put("z", "z1")
			zdm := del("z")

			// Force identical created_at timestamps in SQLite to exercise exact (created_at DESC, id DESC) tie-breaking.
			if kind == storage.StorageCAS {
				if _, err := db.Exec(h.ctx, "UPDATE objects SET created_at = ?", frozen); err != nil {
					t.Fatalf("normalize created_at: %v", err)
				}
			}

			// Full listing without delimiter, paginated with MaxKeys=1!
			var gotOrder []string
			keyMarker, verMarker := "", ""
			one := 1
			for pages := 0; ; pages++ {
				if pages > 20 {
					t.Fatal("pagination did not terminate")
				}
				out, err := h.store.ListObjectVersions(h.ctx, storage.ListObjectVersionsInput{
					Bucket:          bucket,
					KeyMarker:       keyMarker,
					VersionIDMarker: verMarker,
					MaxKeys:         &one,
				})
				if err != nil {
					t.Fatalf("ListObjectVersions page %d: %v", pages, err)
				}
				if len(out.Versions)+len(out.DeleteMarkers) > 1 {
					t.Fatalf("page %d exceeded MaxKeys=1: %+v", pages, out)
				}
				for _, v := range out.Versions {
					gotOrder = append(gotOrder, fmt.Sprintf("V:%s:%s:%v", v.Key, v.VersionID, v.IsLatest))
				}
				for _, dm := range out.DeleteMarkers {
					gotOrder = append(gotOrder, fmt.Sprintf("D:%s:%s:%v", dm.Key, dm.VersionID, dm.IsLatest))
				}
				if !out.IsTruncated {
					break
				}
				keyMarker = out.NextKeyMarker
				verMarker = out.NextVersionIDMarker
			}

			wantOrder := []string{
				fmt.Sprintf("V:a:%s:true", a2),
				fmt.Sprintf("D:a:%s:false", adm),
				fmt.Sprintf("V:a:%s:false", a1),
				fmt.Sprintf("V:dir/1:%s:true", d1v2),
				fmt.Sprintf("V:dir/1:%s:false", d1v1),
				fmt.Sprintf("V:dir/2:%s:true", d2v1),
				fmt.Sprintf("D:z:%s:true", zdm),
				fmt.Sprintf("V:z:%s:false", zv1),
			}
			if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
				t.Fatalf("paginated ListObjectVersions order:\n got: %v\nwant: %v", gotOrder, wantOrder)
			}

			// Delimiter="/" paginated with MaxKeys=1:
			// Should yield: V:a:a2, D:a:adm, V:a:a1, CP:dir/, D:z:zdm, V:z:zv1
			var gotDelim []string
			keyMarker, verMarker = "", ""
			for pages := 0; ; pages++ {
				if pages > 20 {
					t.Fatal("delimiter pagination did not terminate")
				}
				out, err := h.store.ListObjectVersions(h.ctx, storage.ListObjectVersionsInput{
					Bucket:          bucket,
					Delimiter:       "/",
					KeyMarker:       keyMarker,
					VersionIDMarker: verMarker,
					MaxKeys:         &one,
				})
				if err != nil {
					t.Fatalf("ListObjectVersions(delim) page %d: %v", pages, err)
				}
				for _, v := range out.Versions {
					gotDelim = append(gotDelim, fmt.Sprintf("V:%s:%s", v.Key, v.VersionID))
				}
				for _, dm := range out.DeleteMarkers {
					gotDelim = append(gotDelim, fmt.Sprintf("D:%s:%s", dm.Key, dm.VersionID))
				}
				for _, cp := range out.CommonPrefixes {
					gotDelim = append(gotDelim, "CP:"+cp.Prefix)
				}
				if !out.IsTruncated {
					break
				}
				keyMarker = out.NextKeyMarker
				verMarker = out.NextVersionIDMarker
			}
			wantDelim := []string{
				"V:a:" + a2,
				"D:a:" + adm,
				"V:a:" + a1,
				"CP:dir/",
				"D:z:" + zdm,
				"V:z:" + zv1,
			}
			if strings.Join(gotDelim, ",") != strings.Join(wantDelim, ",") {
				t.Fatalf("delimiter paginated ListObjectVersions:\n got: %v\nwant: %v", gotDelim, wantDelim)
			}
		})
	}

	// Filetree ListObjectVersions: returns all current objects as VersionID="null", IsLatest=true, 0 delete markers.
	if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "lv-ft",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket(lv-ft): %v", err)
	}
	for _, k := range []string{"a.txt", "dir/1.txt", "dir/2.txt", "z.txt"} {
		if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        "lv-ft",
			Key:           k,
			ContentLength: 2,
			Body:          bytes.NewReader([]byte("ok")),
		}); err != nil {
			t.Fatalf("Put(lv-ft/%s): %v", k, err)
		}
	}
	ftVers, err := h.store.ListObjectVersions(h.ctx, storage.ListObjectVersionsInput{
		Bucket:    "lv-ft",
		Delimiter: "/",
	})
	if err != nil {
		t.Fatalf("filetree ListObjectVersions: %v", err)
	}
	if len(ftVers.DeleteMarkers) != 0 {
		t.Fatalf("filetree DeleteMarkers = %d, want 0", len(ftVers.DeleteMarkers))
	}
	if len(ftVers.Versions) != 2 || ftVers.Versions[0].Key != "a.txt" || ftVers.Versions[1].Key != "z.txt" {
		t.Fatalf("filetree Versions = %+v", ftVers.Versions)
	}
	for _, v := range ftVers.Versions {
		if v.VersionID != storage.NullVersionID || !v.IsLatest {
			t.Fatalf("filetree version = %+v, want VersionID=null IsLatest=true", v)
		}
	}
	if len(ftVers.CommonPrefixes) != 1 || ftVers.CommonPrefixes[0].Prefix != "dir/" {
		t.Fatalf("filetree CommonPrefixes = %+v, want [dir/]", ftVers.CommonPrefixes)
	}
	// Filetree explicit ?versionId= reads: "null" succeeds, non-"null" returns ErrNoSuchVersion.
	if _, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: "lv-ft", Key: "a.txt", VersionID: storage.NullVersionID}); err != nil {
		t.Fatalf("filetree HeadObject(null): %v", err)
	}
	if _, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: "lv-ft", Key: "a.txt", VersionID: "bad-ver"}); !errors.Is(err, storage.ErrNoSuchVersion) {
		t.Fatalf("filetree HeadObject(bad-ver) err = %v, want ErrNoSuchVersion", err)
	}
	// Filetree DeleteObject with non-"null" versionId is idempotent no-op and preserves object!
	ftNoop, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: "lv-ft", Key: "a.txt", VersionID: "bad-ver"})
	if err != nil || ftNoop.Deleted {
		t.Fatalf("filetree DeleteObject(bad-ver) = %+v, err=%v", ftNoop, err)
	}
	if _, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: "lv-ft", Key: "a.txt"}); err != nil {
		t.Fatalf("filetree a.txt should still exist after bad-ver delete: %v", err)
	}
}

func TestStoreVersioningQuotasAllowDeleteMarkerAtCeiling(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "vq-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
				MaxBytes:    15,
				MaxObjects:  2,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx, bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			// Put 2 versions of the SAME key -> hits MaxObjects=2 (noncurrent counts!).
			if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket: bucket, Key: "k", ContentLength: 6, Body: bytes.NewReader([]byte("123456")),
			}); err != nil {
				t.Fatalf("Put v1: %v", err)
			}
			if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket: bucket, Key: "k", ContentLength: 6, Body: bytes.NewReader([]byte("abcdef")),
			}); err != nil {
				t.Fatalf("Put v2: %v", err)
			}
			// 3rd PutObject on SAME key MUST fail with ErrQuotaExceeded (MaxObjects=2)!
			if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket: bucket, Key: "k", ContentLength: 1, Body: bytes.NewReader([]byte("x")),
			}); !errors.Is(err, storage.ErrQuotaExceeded) {
				t.Fatalf("Put v3 over MaxObjects err = %v, want ErrQuotaExceeded", err)
			}

			// Unversioned DeleteObject MUST STILL SUCCEED at MaxObjects ceiling (never block user deletes!),
			// accurately incrementing ObjectCount to 3 while LogicalBytes stays 12.
			dm, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: "k"})
			if err != nil || !dm.DeleteMarker {
				t.Fatalf("DeleteObject at MaxObjects ceiling = %+v, err=%v", dm, err)
			}
			bkt, _ := h.store.GetBucket(h.ctx, bucket)
			if bkt.LogicalBytes != 12 || bkt.ObjectCount != 3 {
				t.Fatalf("bucket counters = (%dB, %d objs), want (12, 3)", bkt.LogicalBytes, bkt.ObjectCount)
			}

			// Verify MaxBytes also includes noncurrent versions!
			if _, err := h.store.UpdateBucket(h.ctx, storage.UpdateBucketInput{
				Name:       bucket,
				MaxObjects: int64Ptr(10),
			}); err != nil {
				t.Fatalf("UpdateBucket: %v", err)
			}
			// LogicalBytes=12, MaxBytes=15 -> 4-byte PutObject exceeds MaxBytes!
			if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket: bucket, Key: "k", ContentLength: 4, Body: bytes.NewReader([]byte("1234")),
			}); !errors.Is(err, storage.ErrQuotaExceeded) {
				t.Fatalf("Put 4B over MaxBytes=15 err = %v, want ErrQuotaExceeded", err)
			}
		})
	}
}

func TestStoreVersioningConcurrentRace(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "vrace-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx, bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			var wg sync.WaitGroup
			for g := range 6 {
				wg.Add(1)
				go func(worker int) {
					defer wg.Done()
					for step := range 12 {
						key := fmt.Sprintf("k-%d", step%3)
						switch (worker + step) % 5 {
						case 0, 1:
							payload := fmt.Sprintf("w%d-s%d", worker, step)
							obj, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
								Bucket:        bucket,
								Key:           key,
								ContentLength: int64(len(payload)),
								Body:          bytes.NewReader([]byte(payload)),
							})
							if err != nil {
								t.Errorf("PutObject: %v", err)
								return
							}
							_, _ = h.store.PutObjectTagging(h.ctx, storage.PutObjectTaggingInput{
								Bucket:    bucket,
								Key:       key,
								VersionID: obj.VersionID,
								Tags:      map[string]string{"w": fmt.Sprintf("%d", worker)},
							})
						case 2:
							_, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: key})
							if err != nil {
								t.Errorf("DeleteObject: %v", err)
								return
							}
						case 3:
							out, err := h.store.ListObjectVersions(h.ctx, storage.ListObjectVersionsInput{Bucket: bucket})
							if err != nil {
								t.Errorf("ListObjectVersions: %v", err)
								return
							}
							if len(out.Versions) > 0 {
								v := out.Versions[0]
								if getOut, gErr := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bucket, Key: v.Key, VersionID: v.VersionID}); gErr == nil {
									_ = readAllAndClose(t, getOut.Body)
								}
							}
						case 4:
							status := storage.VersioningEnabled
							if step%2 == 0 {
								status = storage.VersioningSuspended
							}
							if err := h.store.SetBucketVersioning(h.ctx, bucket, status); err != nil {
								t.Errorf("SetBucketVersioning: %v", err)
								return
							}
						}
					}
				}(g)
			}
			wg.Wait()

			// Reconcile counters against ListObjectVersions and verify clean full purge!
			all, err := h.store.ListObjectVersions(h.ctx, storage.ListObjectVersionsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectVersions final: %v", err)
			}
			var wantBytes int64
			for _, v := range all.Versions {
				wantBytes += v.Size
			}
			wantCount := int64(len(all.Versions) + len(all.DeleteMarkers))
			bkt, err := h.store.GetBucket(h.ctx, bucket)
			if err != nil {
				t.Fatalf("GetBucket final: %v", err)
			}
			if bkt.LogicalBytes != wantBytes || bkt.ObjectCount != wantCount {
				t.Fatalf("counter drift after race: got (%dB, %d objs), want (%dB, %d objs)",
					bkt.LogicalBytes, bkt.ObjectCount, wantBytes, wantCount)
			}

			// Verify CAS invariant: at most 1 is_latest=1 per key in SQLite!
			if kind == storage.StorageCAS {
				dups, err := db.SelectOne[int](h.ctx, `
					SELECT COUNT(*) FROM (
						SELECT key FROM objects WHERE bucket_id = ? AND is_latest = 1 GROUP BY key HAVING COUNT(*) > 1
					)
				`, bkt.ID)
				if err != nil || dups != 0 {
					t.Fatalf("duplicate is_latest=1 rows in SQLite: %d (err=%v)", dups, err)
				}
			}

			// Purge everything and confirm DeleteBucket succeeds.
			for _, v := range all.Versions {
				if _, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: v.Key, VersionID: v.VersionID}); err != nil {
					t.Fatalf("purge v %s: %v", v.VersionID, err)
				}
			}
			for _, dm := range all.DeleteMarkers {
				if _, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: dm.Key, VersionID: dm.VersionID}); err != nil {
					t.Fatalf("purge dm %s: %v", dm.VersionID, err)
				}
			}
			if err := h.store.DeleteBucket(h.ctx, bucket); err != nil {
				t.Fatalf("DeleteBucket after race purge: %v", err)
			}
		})
	}
}

func int64Ptr(v int64) *int64 { return &v }
