package storage_test

import (
	"bytes"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestStoreVersioningSQLiteTieBreakDelimiterAndCrossBackendCopy(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("delimiter_tiebreak_"+string(kind), func(t *testing.T) {
			verifyVersionListingTieBreakAndDelimiter(t, h, kind)
		})
	}
	t.Run("filetree_versions_and_explicit_ver", func(t *testing.T) {
		verifyFiletreeListVersionsAndExplicitVer(t, h)
	})
	t.Run("cross_backend_explicit_version_copy", func(t *testing.T) {
		verifyCrossBackendExplicitVersionCopy(t, h)
	})
}

func collectVersionsMaxOne(t *testing.T, h *storeHarness, bucket, delimiter string) []string {
	t.Helper()
	var entries []string
	keyMarker, verMarker, one := "", "", 1
	for pages := 0; ; pages++ {
		if pages > 25 {
			t.Fatal("ListObjectVersions pagination did not terminate")
		}
		out, err := h.store.ListObjectVersions(h.env.Ctx, storage.ListObjectVersionsInput{
			Bucket: bucket, Delimiter: delimiter, KeyMarker: keyMarker, VersionIDMarker: verMarker, MaxKeys: &one,
		})
		if err != nil {
			t.Fatalf("ListObjectVersions page %d: %v", pages, err)
		}
		for _, v := range out.Versions {
			entries = append(entries, fmt.Sprintf("V:%s:%s:%v", v.Key, v.VersionID, v.IsLatest))
		}
		for _, dm := range out.DeleteMarkers {
			entries = append(entries, fmt.Sprintf("D:%s:%s:%v", dm.Key, dm.VersionID, dm.IsLatest))
		}
		for _, cp := range out.CommonPrefixes {
			entries = append(entries, "CP:"+cp.Prefix)
		}
		if !out.IsTruncated {
			return entries
		}
		keyMarker, verMarker = out.NextKeyMarker, out.NextVersionIDMarker
	}
}

func verifyVersionListingTieBreakAndDelimiter(t *testing.T, h *storeHarness, kind storage.StorageType) {
	t.Helper()
	bucket := "lv-" + string(kind)
	h.act.MustCreateBucket(bucket, kind)
	if err := h.store.SetBucketVersioning(h.env.Ctx, bucket, storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	// VersionIDMarker without KeyMarker rejected.
	_, err := h.store.ListObjectVersions(h.env.Ctx, storage.ListObjectVersionsInput{Bucket: bucket, VersionIDMarker: "v1"})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidArgument, "VersionIDMarker without KeyMarker")

	a1 := h.act.MustPut(bucket, "a", []byte("1")).VersionID
	adm := h.act.MustDelete(bucket, "a").VersionID
	a2 := h.act.MustPut(bucket, "a", []byte("2")).VersionID
	d1v1 := h.act.MustPut(bucket, "dir/1", []byte("d11")).VersionID
	d1v2 := h.act.MustPut(bucket, "dir/1", []byte("d12")).VersionID
	d2v1 := h.act.MustPut(bucket, "dir/2", []byte("d21")).VersionID
	zv1 := h.act.MustPut(bucket, "z", []byte("z1")).VersionID
	zdm := h.act.MustDelete(bucket, "z").VersionID

	// Force identical created_at in SQLite to exercise deterministic (created_at DESC, id DESC) tie-breaking.
	if kind == storage.StorageCAS {
		frozen := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		if _, err := db.Exec(h.env.Ctx, "UPDATE objects SET created_at = ?", frozen); err != nil {
			t.Fatalf("normalize created_at: %v", err)
		}
	}

	gotAll := collectVersionsMaxOne(t, h, bucket, "")
	wantAll := []string{
		fmt.Sprintf("V:a:%s:true", a2), fmt.Sprintf("D:a:%s:false", adm), fmt.Sprintf("V:a:%s:false", a1),
		fmt.Sprintf("V:dir/1:%s:true", d1v2), fmt.Sprintf("V:dir/1:%s:false", d1v1),
		fmt.Sprintf("V:dir/2:%s:true", d2v1),
		fmt.Sprintf("D:z:%s:true", zdm), fmt.Sprintf("V:z:%s:false", zv1),
	}
	if !slices.Equal(gotAll, wantAll) {
		t.Fatalf("ListObjectVersions order:\n got: %v\nwant: %v", gotAll, wantAll)
	}

	gotDelim := collectVersionsMaxOne(t, h, bucket, "/")
	wantDelim := []string{
		fmt.Sprintf("V:a:%s:true", a2), fmt.Sprintf("D:a:%s:false", adm), fmt.Sprintf("V:a:%s:false", a1),
		"CP:dir/",
		fmt.Sprintf("D:z:%s:true", zdm), fmt.Sprintf("V:z:%s:false", zv1),
	}
	if !slices.Equal(gotDelim, wantDelim) {
		t.Fatalf("ListObjectVersions(delim) order:\n got: %v\nwant: %v", gotDelim, wantDelim)
	}
}

func verifyFiletreeListVersionsAndExplicitVer(t *testing.T, h *storeHarness) {
	t.Helper()
	h.act.MustCreateBucket("lv-ft", storage.StorageFiletree)
	for _, k := range []string{"a.txt", "dir/1.txt", "dir/2.txt", "z.txt"} {
		h.act.MustPut("lv-ft", k, []byte("ok"))
	}
	ftVers, err := h.store.ListObjectVersions(h.env.Ctx, storage.ListObjectVersionsInput{Bucket: "lv-ft", Delimiter: "/"})
	if err != nil || len(ftVers.DeleteMarkers) != 0 || len(ftVers.Versions) != 2 || len(ftVers.CommonPrefixes) != 1 || ftVers.CommonPrefixes[0].Prefix != "dir/" {
		t.Fatalf("filetree ListObjectVersions = (%+v, %v)", ftVers, err)
	}
	for _, v := range ftVers.Versions {
		if v.VersionID != storage.NullVersionID || !v.IsLatest {
			t.Fatalf("filetree version = %+v, want null/latest", v)
		}
	}
	h.act.MustHead("lv-ft", "a.txt", storage.NullVersionID)
	_, err = h.store.HeadObject(h.env.Ctx, storage.HeadObjectInput{Bucket: "lv-ft", Key: "a.txt", VersionID: "bad-ver"})
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchVersion, "filetree HeadObject bad-ver")

	noop := h.act.MustDelete("lv-ft", "a.txt", func(in *storage.DeleteObjectInput) { in.VersionID = "bad-ver" })
	if noop.Deleted {
		t.Fatalf("filetree DeleteObject(bad-ver) deleted unexpectedly: %+v", noop)
	}
	h.act.MustHead("lv-ft", "a.txt")
}

func verifyCrossBackendExplicitVersionCopy(t *testing.T, h *storeHarness) {
	t.Helper()
	h.act.MustCreateBucket("xver-cas", storage.StorageCAS)
	h.act.MustCreateBucket("xver-ft", storage.StorageFiletree)
	h.act.MustCreateBucket("xver-mem", storage.StorageMemory)
	if err := h.store.SetBucketVersioning(h.env.Ctx, "xver-cas", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning(cas): %v", err)
	}
	if err := h.store.SetBucketVersioning(h.env.Ctx, "xver-mem", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning(mem): %v", err)
	}

	v1 := h.act.MustPut("xver-cas", "doc.txt", []byte("version-one"))
	v2 := h.act.MustPut("xver-cas", "doc.txt", []byte("0123456789"))

	// Copy explicit noncurrent cas v1 -> filetree and memory.
	for _, dst := range []string{"xver-ft", "xver-mem"} {
		cp := h.act.MustCopy("xver-cas", "doc.txt", dst, "from-v1.txt", func(in *storage.CopyObjectInput) {
			in.SourceVersionID = v1.VersionID
		})
		if cp.CopySourceVersionID != v1.VersionID {
			t.Fatalf("CopyObject(%s) CopySourceVersionID = %q, want %q", dst, cp.CopySourceVersionID, v1.VersionID)
		}
		got, _ := h.act.MustGet(dst, "from-v1.txt")
		if string(got) != "version-one" {
			t.Fatalf("copied body(%s) = %q, want version-one", dst, got)
		}
	}

	// Cross-backend UploadPartCopy from explicit cas v2 range -> memory versioned bucket.
	up, err := h.store.CreateMultipartUpload(h.env.Ctx, storage.CreateMultipartUploadInput{Bucket: "xver-mem", Key: "mp.txt"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	p1, err := h.store.UploadPartCopy(h.env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: "xver-cas", SourceKey: "doc.txt", SourceVersionID: v2.VersionID,
		DestBucket: "xver-mem", DestKey: "mp.txt", UploadID: up.UploadID, PartNumber: 1,
		CopySourceRange: &storage.ByteRange{Start: 2, End: 6},
	})
	if err != nil || p1.CopySourceVersionID != v2.VersionID {
		t.Fatalf("UploadPartCopy = (%+v, %v), want sourceVer=%q", p1, err, v2.VersionID)
	}
	mpObj, err := h.store.CompleteMultipartUpload(h.env.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "xver-mem", Key: "mp.txt", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: p1.ETag}},
	})
	if err != nil || mpObj.VersionID == "" || mpObj.VersionID == storage.NullVersionID {
		t.Fatalf("CompleteMultipartUpload = (%+v, %v)", mpObj, err)
	}
	got, _ := h.act.MustGet("xver-mem", "mp.txt", func(in *storage.GetObjectInput) { in.VersionID = mpObj.VersionID })
	if string(got) != "23456" {
		t.Fatalf("mp body = %q, want 23456", got)
	}
}

func TestStoreVersioningQuotasAllowDeleteMarkerAtCeiling(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			verifyVersioningQuotaCeiling(t, h, kind)
		})
	}
}

func verifyVersioningQuotaCeiling(t *testing.T, h *storeHarness, kind storage.StorageType) {
	t.Helper()
	bucket := "vq-" + string(kind)
	h.act.MustCreateBucket(bucket, kind, func(in *storage.CreateBucketInput) {
		in.MaxBytes = 15
		in.MaxObjects = 2
	})
	if err := h.store.SetBucketVersioning(h.env.Ctx, bucket, storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	h.act.MustPut(bucket, "k", []byte("123456"))
	h.act.MustPut(bucket, "k", []byte("abcdef"))

	// 3rd PutObject on same key hits MaxObjects=2 (noncurrent counts).
	_, err := h.store.PutObject(h.env.Ctx, storage.PutObjectInput{
		Bucket: bucket, Key: "k", ContentLength: 1, Body: bytes.NewReader([]byte("x")),
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "Put v3 over MaxObjects")

	// Unversioned DeleteObject MUST STILL SUCCEED at MaxObjects ceiling.
	dm := h.act.MustDelete(bucket, "k")
	if !dm.DeleteMarker {
		t.Fatalf("DeleteObject at ceiling = %+v, want DeleteMarker=true", dm)
	}
	bkt, err := h.store.GetBucket(h.env.Ctx, bucket)
	if err != nil || bkt.LogicalBytes != 12 || bkt.ObjectCount != 3 {
		t.Fatalf("bucket counters = (%dB, %d objs, err=%v), want (12, 3)", bkt.LogicalBytes, bkt.ObjectCount, err)
	}

	// Raise MaxObjects to 10; 4-byte PutObject still hits MaxBytes=15 (12+4 > 15).
	ten := int64(10)
	if _, err := h.store.UpdateBucket(h.env.Ctx, storage.UpdateBucketInput{Name: bucket, MaxObjects: &ten}); err != nil {
		t.Fatalf("UpdateBucket: %v", err)
	}
	_, err = h.store.PutObject(h.env.Ctx, storage.PutObjectInput{
		Bucket: bucket, Key: "k", ContentLength: 4, Body: bytes.NewReader([]byte("1234")),
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "Put 4B over MaxBytes=15")
}

func TestStoreVersioningConcurrentRace(t *testing.T) {
	t.Parallel()
	h := newStoreHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := "vrace-" + string(kind)
			h.act.MustCreateBucket(bucket, kind)
			if err := h.store.SetBucketVersioning(h.env.Ctx, bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}
			runVersioningRaceWorkers(t, h, bucket)
			assertVersionedBucketConsistentAndPurge(t, h, kind, bucket)
		})
	}
}

func runVersioningRaceWorkers(t *testing.T, h *storeHarness, bucket string) {
	t.Helper()
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Go(func() {
			for step := range 12 {
				runVersioningRaceStep(t, h, bucket, g, step)
			}
		})
	}
	wg.Wait()
}

func runVersioningRaceStep(t *testing.T, h *storeHarness, bucket string, worker, step int) {
	key := fmt.Sprintf("k-%d", step%3)
	switch (worker + step) % 5 {
	case 0, 1:
		payload := fmt.Appendf(nil, "w%d-s%d", worker, step)
		obj, err := h.store.PutObject(h.env.Ctx, storage.PutObjectInput{
			Bucket: bucket, Key: key, ContentLength: int64(len(payload)), Body: bytes.NewReader(payload),
		})
		if err != nil {
			t.Errorf("PutObject: %v", err)
			return
		}
		_, _ = h.store.PutObjectTagging(h.env.Ctx, storage.PutObjectTaggingInput{
			Bucket: bucket, Key: key, VersionID: obj.VersionID, Tags: map[string]string{"w": fmt.Sprintf("%d", worker)},
		})
	case 2:
		if _, err := h.store.DeleteObject(h.env.Ctx, storage.DeleteObjectInput{Bucket: bucket, Key: key}); err != nil {
			t.Errorf("DeleteObject: %v", err)
		}
	case 3:
		out, err := h.store.ListObjectVersions(h.env.Ctx, storage.ListObjectVersionsInput{Bucket: bucket})
		if err != nil {
			t.Errorf("ListObjectVersions: %v", err)
			return
		}
		if len(out.Versions) > 0 {
			v := out.Versions[0]
			if getOut, gErr := h.store.GetObject(h.env.Ctx, storage.GetObjectInput{Bucket: bucket, Key: v.Key, VersionID: v.VersionID}); gErr == nil {
				_ = storagetest.ReadAllAndClose(t, getOut.Body)
			}
		}
	case 4:
		status := storage.VersioningEnabled
		if step%2 == 0 {
			status = storage.VersioningSuspended
		}
		if err := h.store.SetBucketVersioning(h.env.Ctx, bucket, status); err != nil {
			t.Errorf("SetBucketVersioning: %v", err)
		}
	}
}

func assertVersionedBucketConsistentAndPurge(t *testing.T, h *storeHarness, kind storage.StorageType, bucket string) {
	t.Helper()
	all, err := h.store.ListObjectVersions(h.env.Ctx, storage.ListObjectVersionsInput{Bucket: bucket})
	if err != nil {
		t.Fatalf("ListObjectVersions final: %v", err)
	}
	var wantBytes int64
	for _, v := range all.Versions {
		wantBytes += v.Size
	}
	wantCount := int64(len(all.Versions) + len(all.DeleteMarkers))
	bkt, err := h.store.GetBucket(h.env.Ctx, bucket)
	if err != nil || bkt.LogicalBytes != wantBytes || bkt.ObjectCount != wantCount {
		t.Fatalf("counter drift after race: got (%dB, %d objs, err=%v), want (%dB, %d objs)", bkt.LogicalBytes, bkt.ObjectCount, err, wantBytes, wantCount)
	}

	if kind == storage.StorageCAS {
		dups, err := db.SelectOne[int](h.env.Ctx, `
			SELECT COUNT(*) FROM (
				SELECT key FROM objects WHERE bucket_id = ? AND is_latest = 1 GROUP BY key HAVING COUNT(*) > 1
			)
		`, bkt.ID)
		if err != nil || dups != 0 {
			t.Fatalf("duplicate is_latest=1 rows in SQLite: %d (err=%v)", dups, err)
		}
	}

	for _, v := range all.Versions {
		h.act.MustDelete(bucket, v.Key, func(in *storage.DeleteObjectInput) { in.VersionID = v.VersionID })
	}
	for _, dm := range all.DeleteMarkers {
		h.act.MustDelete(bucket, dm.Key, func(in *storage.DeleteObjectInput) { in.VersionID = dm.VersionID })
	}
	if err := h.store.DeleteBucket(h.env.Ctx, bucket); err != nil {
		t.Fatalf("DeleteBucket after race purge: %v", err)
	}
}
