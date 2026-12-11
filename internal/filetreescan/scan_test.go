package filetreescan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

type scanHarness struct {
	ctx  context.Context
	dirs layout.Dirs
	gate *sqlitex.WriterGate
	fb   *filetree.FiletreeBackend
	act  storagetest.Actions
}

func newScanHarness(t *testing.T) *scanHarness {
	t.Helper()
	env := storagetest.NewDBEnv(t)
	fb, err := filetree.New(filetree.Config{
		Dirs:                 env.Dirs,
		Gate:                 env.Gate,
		Quota:                env.Quota,
		DevMode:              true,
		MinMultipartPartSize: storagetest.RapidMinMultipartPartSize,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	return &scanHarness{
		ctx:  env.Ctx,
		dirs: env.Dirs,
		gate: env.Gate,
		fb:   fb,
		act:  storagetest.NewActions(t, env.Ctx, fb),
	}
}

func writeDiskFile(t *testing.T, dirs layout.Dirs, bucket, relKey string, data []byte) string {
	t.Helper()
	full := filepath.Join(dirs.BucketsDir, bucket, filepath.FromSlash(relKey))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestIncrementalBatchSkipAndDirtyClear(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)

	bkt := h.act.MustCreateBucket("media", storage.StorageFiletree, func(in *storage.CreateBucketInput) {
		in.MaxBytes = 20
		in.MaxObjects = 2
	})
	h.act.MustPut(bkt.Name, "docs/readme.txt", []byte("v1"))
	h.act.MustPut(bkt.Name, "stale.bin", []byte("old"))

	// Active multipart staged part must be included in ReconcileBucketCounters.
	mp, err := h.fb.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{Bucket: bkt.Name, Key: "upload.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if _, err := h.fb.UploadPart(h.ctx, storage.UploadPartInput{
		Bucket: bkt.Name, Key: "upload.bin", UploadID: mp.UploadID, PartNumber: 1,
		Body: strings.NewReader("part-1"), ContentLength: 6,
	}); err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	// Out-of-band delete + over-quota files + excluded entries.
	if err := os.Remove(filepath.Join(h.dirs.BucketsDir, bkt.Name, "stale.bin")); err != nil {
		t.Fatalf("remove stale.bin: %v", err)
	}
	payloadA := bytes.Repeat([]byte("A"), 32)
	payloadB := []byte(`{"hello":"world"}`)
	writeDiskFile(t, h.dirs, bkt.Name, "oob/bigfile", payloadA)
	writeDiskFile(t, h.dirs, bkt.Name, "oob/meta.json", payloadB)
	writeDiskFile(t, h.dirs, bkt.Name, ".snowy-tmp/hidden.txt", []byte("nope"))
	if err := os.Symlink("/etc/hosts", filepath.Join(h.dirs.BucketsDir, bkt.Name, "hosts-link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := MarkBucketDirty(h.ctx, h.gate, bkt.ID); err != nil {
		t.Fatalf("MarkBucketDirty: %v", err)
	}

	keys, err := ListCandidateKeys(h.ctx, h.dirs, bkt.Name)
	if err != nil || !slices.Equal(keys, []string{"docs/readme.txt", "oob/bigfile", "oob/meta.json"}) {
		t.Fatalf("ListCandidateKeys = (%v, %v)", keys, err)
	}

	// First batch hashes only new OOB files, skipping unchanged docs/readme.txt.
	batchRes, err := ProcessBatch(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, keys)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	wantRead := int64(len(payloadA) + len(payloadB))
	if batchRes.Added != 2 || batchRes.Modified != 0 || batchRes.Unchanged != 1 || batchRes.BytesRead != wantRead {
		t.Fatalf("first ProcessBatch = %+v, want added=2 unchanged=1 bytesRead=%d", batchRes, wantRead)
	}

	bigObj := h.act.MustHead(bkt.Name, "oob/bigfile")
	if bigObj.ETag != storagetest.MD5Hex(payloadA) || bigObj.SHA256 == nil || *bigObj.SHA256 != sha256Hex(payloadA) {
		t.Fatalf("digest mismatch: etag=%s sha256=%v", bigObj.ETag, bigObj.SHA256)
	}
	if bigObj.ContentType != storage.DefaultContentType {
		t.Fatalf("extensionless ContentType = %q", bigObj.ContentType)
	}
	if ct := h.act.MustHead(bkt.Name, "oob/meta.json").ContentType; !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("json ContentType = %q", ct)
	}

	// Second ProcessBatch on unchanged keys hashes zero bytes.
	secondBatch, err := ProcessBatch(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, keys)
	if err != nil || secondBatch.Unchanged != 3 || secondBatch.BytesRead != 0 {
		t.Fatalf("second ProcessBatch = (%+v, %v), want unchanged=3 bytesRead=0", secondBatch, err)
	}

	// PruneMissing + ReconcileBucketCounters clears dirty_scan and includes staged bytes.
	if pruned, err := PruneMissing(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name); err != nil || pruned != 1 {
		t.Fatalf("PruneMissing = (%d, %v), want (1, nil)", pruned, err)
	}
	wantLogical := int64(2 + len(payloadA) + len(payloadB) + 6)
	counters, err := ReconcileBucketCounters(h.ctx, h.gate, bkt.ID)
	if err != nil || counters.ObjectCount != 3 || counters.LogicalBytes != wantLogical {
		t.Fatalf("ReconcileBucketCounters = (%+v, %v), want count=3 logical=%d", counters, err, wantLogical)
	}
	reconciledBkt, err := h.fb.GetBucket(h.ctx, bkt.Name)
	if err != nil || reconciledBkt.DirtyScan || reconciledBkt.LogicalBytes != wantLogical {
		t.Fatalf("bucket after reconcile = (%+v, %v)", reconciledBkt, err)
	}

	// Over-quota OOB file stays readable and deletable while new PutObject is rejected.
	gotData, _ := h.act.MustGet(bkt.Name, "oob/bigfile")
	if !bytes.Equal(gotData, payloadA) {
		t.Fatal("over-quota GetObject content mismatch")
	}
	_, putErr := h.fb.PutObject(h.ctx, storage.PutObjectInput{
		Bucket: bkt.Name, Key: "blocked.txt", Body: strings.NewReader("x"), ContentLength: 1,
	})
	storagetest.AssertErrIs(t, putErr, storage.ErrQuotaExceeded, "PutObject over-quota")
	h.act.MustDelete(bkt.Name, "oob/bigfile")
}

func TestScanHealsCorruptedPreservingMetadata(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)

	bkt := h.act.MustCreateBucket("heal-meta", storage.StorageFiletree)
	h.act.MustPut(bkt.Name, "docs/readme.txt", []byte("v1"), func(in *storage.PutObjectInput) {
		in.ContentType = "text/x-custom"
		in.UserMetadata = map[string]string{"author": "alice"}
	})

	// Mark corrupted_at without changing size/mtime -> ProcessBatch must re-hash and heal.
	if _, err := db.Exec(h.ctx, "UPDATE objects SET corrupted_at = ? WHERE bucket_id = ? AND key = ?", time.Now().UTC(), bkt.ID, "docs/readme.txt"); err != nil {
		t.Fatalf("set corrupted_at: %v", err)
	}
	healBatch, err := ProcessBatch(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, []string{"docs/readme.txt"})
	if err != nil || healBatch.Modified != 1 || healBatch.BytesRead != 2 {
		t.Fatalf("heal ProcessBatch = (%+v, %v), want modified=1 bytesRead=2", healBatch, err)
	}
	healed := h.act.MustHead(bkt.Name, "docs/readme.txt")
	if healed.CorruptedAt != nil || healed.ContentType != "text/x-custom" || healed.UserMetadata["author"] != "alice" {
		t.Fatalf("healed metadata lost or still corrupted: %+v", healed)
	}
}

func TestSingleFileHelpersAndDeletePathWildcards(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)
	bkt := h.act.MustCreateBucket("watch-bkt", storage.StorageFiletree)
	t.Run("index_and_delete_single_file", func(t *testing.T) { testIndexAndDeleteSingleFile(t, h, bkt) })
	t.Run("scan_bucket_and_delete_path_like_escaping", func(t *testing.T) { testScanBucketAndDeletePathWildcards(t, h, bkt) })
}

func testIndexAndDeleteSingleFile(t *testing.T, h *scanHarness, bkt storage.Bucket) {
	writeDiskFile(t, h.dirs, bkt.Name, "sub/hello.txt", []byte("hello"))
	res, err := IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "sub/hello.txt")
	if err != nil || res.Action != FileActionAdded || res.Size != 5 || res.BytesRead != 5 {
		t.Fatalf("IndexSingleFile add = (%+v, %v)", res, err)
	}
	res, err = IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "sub/hello.txt")
	if err != nil || res.Action != FileActionUnchanged || res.BytesRead != 0 {
		t.Fatalf("IndexSingleFile unchanged = (%+v, %v)", res, err)
	}

	modPath := writeDiskFile(t, h.dirs, bkt.Name, "sub/hello.txt", []byte("hello-world"))
	future := time.Now().UTC().Add(2 * time.Second)
	if err := os.Chtimes(modPath, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	res, err = IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "sub/hello.txt")
	if err != nil || res.Action != FileActionModified || res.Size != 11 || res.BytesRead != 11 {
		t.Fatalf("IndexSingleFile modify = (%+v, %v)", res, err)
	}

	for _, tc := range []struct {
		key  string
		want FileAction
	}{
		{"does/not/exist.txt", FileActionMissing},
		{".snowy-staging/tmp.part", FileActionSkipped},
		{"sub", FileActionSkipped},
	} {
		got, err := IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, tc.key)
		if err != nil || got.Action != tc.want {
			t.Fatalf("IndexSingleFile(%q) = (%+v, %v), want %q", tc.key, got, err, tc.want)
		}
	}

	if del, err := DeleteSingleFile(h.ctx, h.gate, bkt.ID, "sub/hello.txt"); err != nil || !del {
		t.Fatalf("first DeleteSingleFile = (%v, %v), want (true, nil)", del, err)
	}
	if del, err := DeleteSingleFile(h.ctx, h.gate, bkt.ID, "sub/hello.txt"); err != nil || del {
		t.Fatalf("second DeleteSingleFile = (%v, %v), want (false, nil)", del, err)
	}
	if after, err := h.fb.GetBucket(h.ctx, bkt.Name); err != nil || after.ObjectCount != 0 || after.LogicalBytes != 0 {
		t.Fatalf("counters after DeleteSingleFile = (%+v, %v), want zero", after, err)
	}
}

func testScanBucketAndDeletePathWildcards(t *testing.T, h *scanHarness, bkt storage.Bucket) {
	writeDiskFile(t, h.dirs, bkt.Name, "a.txt", []byte("alpha"))
	scanRes, err := ScanBucket(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, true)
	if err != nil || scanRes.Added != 2 || scanRes.ObjectCount != 2 || scanRes.LogicalBytes != 16 {
		t.Fatalf("ScanBucket = (%+v, %v), want added=2 count=2 bytes=16", scanRes, err)
	}

	// DeletePath must escape SQLite LIKE wildcards (% and _).
	writeDiskFile(t, h.dirs, bkt.Name, "dir_100%/a.txt", []byte("one"))
	writeDiskFile(t, h.dirs, bkt.Name, "dir_100%/nested/b.txt", []byte("two2"))
	writeDiskFile(t, h.dirs, bkt.Name, "dirX1000/keep.txt", []byte("keep!"))
	if _, err := ScanBucket(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, false); err != nil {
		t.Fatalf("ScanBucket before DeletePath: %v", err)
	}

	if removed, err := DeletePath(h.ctx, h.gate, bkt.ID, "dir_100%"); err != nil || removed != 2 {
		t.Fatalf("DeletePath dir_100%% = (%d, %v), want (2, nil)", removed, err)
	}
	h.act.MustHead(bkt.Name, "dirX1000/keep.txt")
	if after, err := h.fb.GetBucket(h.ctx, bkt.Name); err != nil || after.ObjectCount != 3 || after.LogicalBytes != 21 {
		t.Fatalf("counters after DeletePath = (%+v, %v), want count=3 bytes=21", after, err)
	}
}

func TestEdgeCasesMissingBucketDirSymlinkRootEmptyFileAndDedup(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)
	bkt := h.act.MustCreateBucket("edge-bkt", storage.StorageFiletree)

	writeDiskFile(t, h.dirs, bkt.Name, "empty.bin", nil)
	batchRes, err := ProcessBatch(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, []string{
		"empty.bin", "empty.bin", "../escape.txt", ".snowy-staging/tmp",
	})
	if err != nil || batchRes.Added != 1 || batchRes.Skipped != 2 || batchRes.BytesRead != 0 {
		t.Fatalf("ProcessBatch edge = (%+v, %v)", batchRes, err)
	}

	if err := os.RemoveAll(filepath.Join(h.dirs.BucketsDir, bkt.Name)); err != nil {
		t.Fatalf("remove bucket dir: %v", err)
	}
	if dryRes, err := DryRun(h.ctx, h.dirs, bkt.Name, true); err != nil || dryRes.TotalDiskFiles != 0 || dryRes.Missing != 1 {
		t.Fatalf("DryRun missing dir = (%+v, %v)", dryRes, err)
	}
	if keys, err := ListCandidateKeys(h.ctx, h.dirs, bkt.Name); err != nil || len(keys) != 0 {
		t.Fatalf("ListCandidateKeys missing dir = (%v, %v)", keys, err)
	}
	if pruned, err := PruneMissing(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name); err != nil || pruned != 1 {
		t.Fatalf("PruneMissing missing dir = (%d, %v)", pruned, err)
	}

	if err := os.Symlink(t.TempDir(), filepath.Join(h.dirs.BucketsDir, bkt.Name)); err != nil {
		t.Fatalf("symlink bucket root: %v", err)
	}
	_, dryErr := DryRun(h.ctx, h.dirs, bkt.Name, false)
	storagetest.AssertErrIs(t, dryErr, storage.ErrConflict, "DryRun symlink bucket root")
	_, listErr := ListCandidateKeys(h.ctx, h.dirs, bkt.Name)
	storagetest.AssertErrIs(t, listErr, storage.ErrConflict, "ListCandidateKeys symlink bucket root")
}

func TestCommitHashedCandidatesOptimisticGuardPreventsClobberAndResurrection(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)
	bkt := h.act.MustCreateBucket("race-guard-ft", storage.StorageFiletree)

	// 1. Concurrent S3 overwrite during hashing.
	v1 := []byte("version-one-bytes")
	v2 := []byte("version-two-newer-payload!")
	h.act.MustPut(bkt.Name, "overwritten.txt", v1)
	preOverwritten, err := selectTrackedObjectOptional(h.ctx, bkt.ID, "overwritten.txt")
	if err != nil || preOverwritten == nil {
		t.Fatalf("select preOverwritten: (%v, %v)", preOverwritten, err)
	}
	h.act.MustPut(bkt.Name, "overwritten.txt", v2)

	// 2. Concurrent S3 delete during hashing.
	delBody := []byte("deleted-mid-hash")
	h.act.MustPut(bkt.Name, "deleted.txt", delBody)
	preDeleted, err := selectTrackedObjectOptional(h.ctx, bkt.ID, "deleted.txt")
	if err != nil || preDeleted == nil {
		t.Fatalf("select preDeleted: (%v, %v)", preDeleted, err)
	}
	h.act.MustDelete(bkt.Name, "deleted.txt")

	// 3. Concurrent S3 create on previously untracked key.
	createdBody := []byte("created-by-s3-mid-hash")
	h.act.MustPut(bkt.Name, "raced-new.txt", createdBody)

	staleMtime := time.Now().UTC().Add(-time.Hour).UnixNano()
	commitRes, err := commitHashedCandidates(h.ctx, h.gate, bkt.ID, []hashedCandidate{
		{Key: "overwritten.txt", Size: int64(len(v1)), MtimeNs: staleMtime, MD5Hex: storagetest.MD5Hex(v1), SHA256Hex: sha256Hex(v1), ContentType: "text/plain", PreExisting: preOverwritten},
		{Key: "deleted.txt", Size: int64(len(delBody)), MtimeNs: staleMtime, MD5Hex: storagetest.MD5Hex(delBody), SHA256Hex: sha256Hex(delBody), ContentType: "text/plain", PreExisting: preDeleted},
		{Key: "raced-new.txt", Size: 4, MtimeNs: staleMtime, MD5Hex: storagetest.MD5Hex([]byte("old!")), SHA256Hex: sha256Hex([]byte("old!")), ContentType: "text/plain"},
	})
	if err != nil || commitRes.Skipped != 3 || commitRes.Added != 0 || commitRes.Modified != 0 {
		t.Fatalf("commitHashedCandidates = (%+v, %v), want skipped=3", commitRes, err)
	}

	if got := h.act.MustHead(bkt.Name, "overwritten.txt"); got.Size != int64(len(v2)) || got.ETag != storagetest.MD5Hex(v2) {
		t.Fatalf("overwritten.txt clobbered: %+v", got)
	}
	_, delHeadErr := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "deleted.txt"})
	storagetest.AssertErrIs(t, delHeadErr, storage.ErrNoSuchKey, "deleted.txt must not resurrect")
	if got := h.act.MustHead(bkt.Name, "raced-new.txt"); got.Size != int64(len(createdBody)) || got.ETag != storagetest.MD5Hex(createdBody) {
		t.Fatalf("raced-new.txt clobbered: %+v", got)
	}
}

func TestHashCandidateOnceRetriesAtomicRenameWithIdenticalSizeAndMtime(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)
	bkt := h.act.MustCreateBucket("inode-swap-ft", storage.StorageFiletree)

	fixedTime := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	v1, v2 := []byte("alpha-1111"), []byte("bravo-2222")
	target := writeDiskFile(t, h.dirs, bkt.Name, "swap.txt", v1)
	if err := os.Chtimes(target, fixedTime, fixedTime); err != nil {
		t.Fatalf("chtimes v1: %v", err)
	}

	root, err := openBucketRoot(h.dirs.BucketsDir, bkt.Name)
	if err != nil {
		t.Fatalf("openBucketRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	staging := filepath.Join(h.dirs.BucketsDir, bkt.Name, ".snowy-swap.tmp")
	_, status, written, retry, err := hashCandidateOnceHooked(h.ctx, root, "swap.txt", func() {
		if wErr := os.WriteFile(staging, v2, 0o600); wErr != nil {
			t.Errorf("write staging: %v", wErr)
			return
		}
		if cErr := os.Chtimes(staging, fixedTime, fixedTime); cErr != nil {
			t.Errorf("chtimes staging: %v", cErr)
			return
		}
		if rErr := os.Rename(staging, target); rErr != nil {
			t.Errorf("rename staging -> target: %v", rErr)
		}
	})
	if err != nil || !retry || status != FileActionSkipped || written != int64(len(v1)) {
		t.Fatalf("first hashCandidateOnceHooked = (status=%q written=%d retry=%v err=%v), want retry", status, written, retry, err)
	}

	cand, status, written, retry, err := hashCandidateOnce(h.ctx, root, "swap.txt")
	if err != nil || retry || status != FileActionAdded || written != int64(len(v2)) || cand.MD5Hex != storagetest.MD5Hex(v2) {
		t.Fatalf("second hashCandidateOnce = (cand=%+v status=%q written=%d retry=%v err=%v)", cand, status, written, retry, err)
	}
}

func TestIntermediateSymlinkPrunedAndSkipped(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)
	bkt := h.act.MustCreateBucket("mid-symlink-ft", storage.StorageFiletree)
	h.act.MustPut(bkt.Name, "nested/dir/file.txt", []byte("tracked-data"))

	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "file.txt"), []byte("escaped-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	dirPath := filepath.Join(h.dirs.BucketsDir, bkt.Name, "nested", "dir")
	if err := os.RemoveAll(dirPath); err != nil {
		t.Fatalf("remove nested/dir: %v", err)
	}
	if err := os.Symlink(outsideDir, dirPath); err != nil {
		t.Fatalf("symlink nested/dir: %v", err)
	}

	idxRes, err := IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "nested/dir/file.txt")
	if err != nil || idxRes.Action != FileActionSkipped || idxRes.BytesRead != 0 {
		t.Fatalf("IndexSingleFile through symlink dir = (%+v, %v), want skipped", idxRes, err)
	}
	if pruned, err := PruneMissing(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name); err != nil || pruned != 1 {
		t.Fatalf("PruneMissing = (%d, %v), want 1", pruned, err)
	}
	_, headErr := h.fb.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "nested/dir/file.txt"})
	storagetest.AssertErrIs(t, headErr, storage.ErrNoSuchKey, "pruned symlink object")
}

func collectAllCandidatePages(t *testing.T, h *scanHarness, bucket string, pageSize int) ([]string, int) {
	t.Helper()
	var collected []string
	cursor := ""
	pages := 0
	for {
		page, hasMore, err := ListCandidateKeysPage(h.ctx, h.dirs, bucket, cursor, pageSize)
		if err != nil {
			t.Fatalf("pageSize=%d page %d: %v", pageSize, pages, err)
		}
		pages++
		if len(page) > pageSize || (len(page) == 0 && hasMore) {
			t.Fatalf("pageSize=%d invalid page len=%d hasMore=%v", pageSize, len(page), hasMore)
		}
		collected = append(collected, page...)
		if len(page) > 0 {
			cursor = page[len(page)-1]
		}
		if !hasMore {
			return collected, pages
		}
	}
}

func TestListCandidateKeysPageExactASCIIOrderAndBoundaries(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)
	bkt := h.act.MustCreateBucket("paged-order-ft", storage.StorageFiletree)

	files := []string{
		"a-1", "a.txt", "a/1.txt", "a/b-1", "a/b.txt", "a/b/c.txt", "a/b0", "a0", "z/deep/leaf.bin",
	}
	for _, k := range files {
		writeDiskFile(t, h.dirs, bkt.Name, k, []byte("x"))
	}
	writeDiskFile(t, h.dirs, bkt.Name, ".snowy-staging/tmp", []byte("skip"))
	writeDiskFile(t, h.dirs, bkt.Name, "a/.snowy-hidden/tmp", []byte("skip"))
	if err := os.Symlink(t.TempDir(), filepath.Join(h.dirs.BucketsDir, bkt.Name, "a", "symdir")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	want, err := ListCandidateKeys(h.ctx, h.dirs, bkt.Name)
	if err != nil || !slices.Equal(want, files) {
		t.Fatalf("ListCandidateKeys = (%v, %v), want %v", want, err, files)
	}
	for _, pageSize := range []int{1, 2, 3, 4, 9, 20} {
		collected, pages := collectAllCandidatePages(t, h, bkt.Name, pageSize)
		wantPages := (len(want) + pageSize - 1) / pageSize
		if !slices.Equal(collected, want) || pages != wantPages {
			t.Fatalf("pageSize=%d got (%v, %d pages), want (%v, %d pages)", pageSize, collected, pages, want, wantPages)
		}
	}
}

func TestOutOfBandModificationClearsStaleChecksumsAndObjectParts(t *testing.T) {
	t.Parallel()
	h := newScanHarness(t)
	bkt := h.act.MustCreateBucket("oob-inval-watch", storage.StorageFiletree)

	p1Data := bytes.Repeat([]byte("P"), storagetest.RapidMinMultipartPartSize)
	completed := h.act.MustCompleteMultipart(bkt.Name, "mp-edited.bin", [][]byte{p1Data, []byte("tail-data")}, func(in *storage.CreateMultipartUploadInput) {
		in.ContentType = "application/octet-stream"
		in.CacheControl = "max-age=600"
		in.Tags = map[string]string{"env": "prod"}
		in.ChecksumAlgorithm = storage.ChecksumCRC64NVME
	})
	if completed.PartsCount != 2 || !completed.Checksum.Algorithm.Valid() {
		t.Fatalf("completed multipart = parts:%d checksum:%+v", completed.PartsCount, completed.Checksum)
	}

	// Out-of-band disk rewrite + IndexSingleFile (watch-single path).
	newContent := []byte("edited-out-of-band-content")
	fullPath := filepath.Join(h.dirs.BucketsDir, bkt.Name, "mp-edited.bin")
	if err := os.WriteFile(fullPath, newContent, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	future := time.Now().UTC().Add(2 * time.Minute)
	if err := os.Chtimes(fullPath, future, future); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	res, err := IndexSingleFile(h.ctx, h.dirs, h.gate, bkt.ID, bkt.Name, "mp-edited.bin")
	if err != nil || res.Action != FileActionModified {
		t.Fatalf("IndexSingleFile = (%+v, %v), want modified", res, err)
	}

	headAfter := h.act.MustHead(bkt.Name, "mp-edited.bin")
	if headAfter.Checksum != (storage.ChecksumValues{}) || headAfter.PartsCount != 0 {
		t.Fatalf("stale checksum/parts retained: checksum=%+v parts=%d", headAfter.Checksum, headAfter.PartsCount)
	}
	if headAfter.Size != int64(len(newContent)) || headAfter.ETag != storagetest.MD5Hex(newContent) {
		t.Fatalf("size/etag = (%d, %q), want (%d, %q)", headAfter.Size, headAfter.ETag, len(newContent), storagetest.MD5Hex(newContent))
	}
	if headAfter.CacheControl != "max-age=600" || headAfter.TagCount != 1 {
		t.Fatalf("headers/tags lost: cacheControl=%q tagCount=%d", headAfter.CacheControl, headAfter.TagCount)
	}

	partsAfter, err := h.fb.ListObjectParts(h.ctx, storage.ListObjectPartsInput{Bucket: bkt.Name, Key: "mp-edited.bin"})
	if err != nil || partsAfter.TotalPartsCount != 0 || len(partsAfter.Parts) != 0 {
		t.Fatalf("ListObjectParts = (%+v, %v), want empty", partsAfter, err)
	}
	_, part2Err := h.fb.GetObject(h.ctx, storage.GetObjectInput{Bucket: bkt.Name, Key: "mp-edited.bin", PartNumber: 2})
	storagetest.AssertErrIs(t, part2Err, storage.ErrInvalidRange, "GetObject partNumber=2 after OOB edit")

	partRows, err := db.SelectOne[int](h.ctx, "SELECT COUNT(*) FROM object_parts WHERE object_id = ?", headAfter.ID)
	if err != nil || partRows != 0 {
		t.Fatalf("SQLite object_parts count = %d (err=%v), want 0", partRows, err)
	}
}
