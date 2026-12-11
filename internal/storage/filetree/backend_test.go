package filetree

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

type ftTestEnv struct {
	*storagetest.DBEnv
	fb  *FiletreeBackend
	act storagetest.Actions
}

func newFiletreeEnv(t *testing.T, devMode bool, minPartSize int64, opts ...storagetest.EnvOption) *ftTestEnv {
	t.Helper()
	dbEnv := storagetest.NewDBEnv(t, opts...)
	fb, err := New(Config{
		Dirs:                 dbEnv.Dirs,
		Gate:                 dbEnv.Gate,
		Quota:                dbEnv.Quota,
		DevMode:              devMode,
		MinMultipartPartSize: minPartSize,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	return &ftTestEnv{
		DBEnv: dbEnv,
		fb:    fb,
		act:   storagetest.NewActions(t, dbEnv.Ctx, fb),
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func assertStagingClean(t *testing.T, bucketDir string) {
	t.Helper()
	staging := filepath.Join(bucketDir, stagingDirName)
	entries, err := os.ReadDir(staging)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", staging, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected clean .snowy-staging, found %d entries", len(entries))
	}
}

func TestBucketLifecycleAndStagingExclusion(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, false, 0)

	h.act.MustCreateBucket("photos", storage.StorageFiletree)

	// Non-filetree bucket in SQLite is rejected by FiletreeBackend with ErrConflict.
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(h.Ctx, db.Values{
		"name": "cas-bucket", "storage_type": "cas", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatalf("insert cas bucket: %v", err)
	}
	_, err := h.fb.GetBucket(h.Ctx, "cas-bucket")
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "GetBucket(cas-bucket)")

	// .snowy-staging exists on disk and is hidden from ListObjectsV2.
	if info, err := os.Stat(filepath.Join(h.Dirs.BucketsDir, "photos", stagingDirName)); err != nil || !info.IsDir() {
		t.Fatalf("expected .snowy-staging dir, err=%v", err)
	}

	payload := []byte("hello posix filetree")
	obj := h.act.MustPut("photos", "2026/trip.txt", payload, func(in *storage.PutObjectInput) {
		in.ContentType = "text/plain"
		in.UserMetadata = map[string]string{"X-Amz-Meta-Camera": "fujifilm"}
	})
	if obj.ETag != storagetest.MD5Hex(payload) || obj.SHA256 == nil || *obj.SHA256 != sha256Hex(payload) {
		t.Fatalf("unexpected digests: %+v", obj)
	}
	if diskBytes, err := os.ReadFile(filepath.Join(h.Dirs.BucketsDir, "photos", "2026", "trip.txt")); err != nil || !bytes.Equal(diskBytes, payload) {
		t.Fatalf("on-disk payload mismatch: err=%v", err)
	}
	listOut, err := h.fb.ListObjectsV2(h.Ctx, storage.ListObjectsInput{Bucket: "photos"})
	if err != nil || len(listOut.Contents) != 1 || listOut.Contents[0].Key != "2026/trip.txt" {
		t.Fatalf("ListObjectsV2 = (%+v, %v)", listOut.Contents, err)
	}

	// DeleteObject prunes empty parent directory "2026"; DeleteBucket removes bucket directory.
	h.act.MustDelete("photos", "2026/trip.txt")
	if _, err := os.Stat(filepath.Join(h.Dirs.BucketsDir, "photos", "2026")); !os.IsNotExist(err) {
		t.Fatalf("expected parent dir 2026 pruned, stat err=%v", err)
	}
	if err := h.fb.DeleteBucket(h.Ctx, "photos"); err != nil {
		t.Fatalf("DeleteBucket: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.Dirs.BucketsDir, "photos")); !os.IsNotExist(err) {
		t.Fatalf("expected bucket dir removed, stat err=%v", err)
	}
}

func TestSymlinkEscapeAndNameTooLong(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, true, 0)
	h.act.MustCreateBucket("sec", storage.StorageFiletree)

	outsideDir := t.TempDir()
	secretPath := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	bucketDir := filepath.Join(h.Dirs.BucketsDir, "sec")
	if err := os.Symlink(secretPath, filepath.Join(bucketDir, "escape.txt")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(bucketDir, "dirlink")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	// PutObject through symlink escape rejects with ErrInvalidKey and leaves external file untouched.
	for _, key := range []string{"escape.txt", "dirlink/secret.txt", strings.Repeat("x", 5000)} {
		_, err := h.fb.PutObject(h.Ctx, storage.PutObjectInput{
			Bucket: "sec", Key: key, ContentLength: 5, Body: bytes.NewReader([]byte("pwned")),
		})
		storagetest.AssertErrIs(t, err, storage.ErrInvalidKey, "PutObject("+key[:min(len(key), 20)]+")")
	}
	if got, err := os.ReadFile(secretPath); err != nil || string(got) != "top-secret" {
		t.Fatalf("external secret modified! got=%q err=%v", got, err)
	}

	// Pre-seeded SQLite row pointing to escaped symlink must also be rejected on GetObject & HeadObject.
	now := time.Now().UTC()
	if err := db.Table("objects").Insert(h.Ctx, db.Values{
		"bucket_id": 1, "key": "escape.txt", "size": 10, "etag": "abc", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatalf("insert escape row: %v", err)
	}
	_, err := h.fb.GetObject(h.Ctx, storage.GetObjectInput{Bucket: "sec", Key: "escape.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidKey, "GetObject(escape.txt)")
	_, err = h.fb.HeadObject(h.Ctx, storage.HeadObjectInput{Bucket: "sec", Key: "escape.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidKey, "HeadObject(escape.txt)")
}

func TestFileVsDirectoryConflicts(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, true, 0)
	h.act.MustCreateBucket("conf", storage.StorageFiletree)

	h.act.MustPut("conf", "a", []byte("file-a"))
	_, err := h.fb.PutObject(h.Ctx, storage.PutObjectInput{Bucket: "conf", Key: "a/b", ContentLength: 5, Body: bytes.NewReader([]byte("child"))})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "PutObject(a/b)")
	_, err = h.fb.CreateMultipartUpload(h.Ctx, storage.CreateMultipartUploadInput{Bucket: "conf", Key: "a/b"})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "CreateMultipartUpload(a/b)")
	if got, _ := h.act.MustGet("conf", "a"); string(got) != "file-a" {
		t.Fatalf("file a corrupted: %q", got)
	}

	h.act.MustPut("conf", "dir/child", []byte("child-data"))
	_, err = h.fb.PutObject(h.Ctx, storage.PutObjectInput{Bucket: "conf", Key: "dir", ContentLength: 3, Body: bytes.NewReader([]byte("dir"))})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "PutObject(dir)")
	_, err = h.fb.DeleteObject(h.Ctx, storage.DeleteObjectInput{Bucket: "conf", Key: "dir"})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "DeleteObject(dir)")

	_, err = h.fb.RenameObject(h.Ctx, storage.RenameObjectInput{Bucket: "conf", SourceKey: "a", DestKey: "dir"})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "RenameObject(a -> dir)")
	_, err = h.fb.RenameObject(h.Ctx, storage.RenameObjectInput{Bucket: "conf", SourceKey: "dir/child", DestKey: "a/sub"})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "RenameObject(dir/child -> a/sub)")

	assertStagingClean(t, filepath.Join(h.Dirs.BucketsDir, "conf"))
}

func TestCorruptedAndMissingFileOnDisk(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, true, 0)
	h.act.MustCreateBucket("corrupt", storage.StorageFiletree)

	h.act.MustPut("corrupt", "gone.txt", []byte("bye"))
	if err := os.Remove(filepath.Join(h.Dirs.BucketsDir, "corrupt", "gone.txt")); err != nil {
		t.Fatalf("os.Remove: %v", err)
	}
	_, err := h.fb.GetObject(h.Ctx, storage.GetObjectInput{Bucket: "corrupt", Key: "gone.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "GetObject missing file")
	_, err = h.fb.HeadObject(h.Ctx, storage.HeadObjectInput{Bucket: "corrupt", Key: "gone.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "HeadObject missing file")

	h.act.MustPut("corrupt", "bitrot.txt", []byte("good"))
	if _, err := db.Exec(h.Ctx, "UPDATE objects SET corrupted_at = ? WHERE key = ?", time.Now().UTC(), "bitrot.txt"); err != nil {
		t.Fatalf("set corrupted_at: %v", err)
	}
	_, err = h.fb.GetObject(h.Ctx, storage.GetObjectInput{Bucket: "corrupt", Key: "bitrot.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "GetObject corrupted row")
}

func TestConcurrentPerKeyLockingAndPreconditions(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, true, 0)
	h.act.MustCreateBucket("race", storage.StorageFiletree)

	t.Run("if_none_match_contention", func(t *testing.T) { verifyFiletreeIfNoneMatchRace(t, h) })
	t.Run("concurrent_put_rename_delete", func(t *testing.T) { verifyFiletreeConcurrentOps(t, h) })
}

func verifyFiletreeIfNoneMatchRace(t *testing.T, h *ftTestEnv) {
	t.Helper()
	const workers = 12
	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins, precondFails atomic.Int32
	var winnerPayload []byte
	var winMu sync.Mutex

	for i := range workers {
		wg.Go(func() {
			<-start
			payload := fmt.Appendf(nil, "worker-%02d-payload", i)
			_, err := h.fb.PutObject(h.Ctx, storage.PutObjectInput{
				Bucket: "race", Key: "contested.txt", ContentLength: int64(len(payload)),
				Body: bytes.NewReader(payload), Preconditions: storage.Preconditions{IfNoneMatch: "*"},
			})
			switch {
			case err == nil:
				wins.Add(1)
				winMu.Lock()
				winnerPayload = payload
				winMu.Unlock()
			case errors.Is(err, storage.ErrPreconditionFailed):
				precondFails.Add(1)
			default:
				t.Errorf("worker %d unexpected err: %v", i, err)
			}
		})
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || precondFails.Load() != workers-1 {
		t.Fatalf("wins=%d precondFails=%d, want 1 and %d", wins.Load(), precondFails.Load(), workers-1)
	}
	got, out := h.act.MustGet("race", "contested.txt")
	if !bytes.Equal(got, winnerPayload) || out.Object.ETag != storagetest.MD5Hex(winnerPayload) {
		t.Fatalf("winner mismatch: got=%q etag=%q", got, out.Object.ETag)
	}
	h.act.MustPut("race", "contested.txt", []byte("right-etag"), func(in *storage.PutObjectInput) {
		in.Preconditions = storage.Preconditions{IfMatch: out.Object.ETag}
	})
}

func verifyFiletreeConcurrentOps(t *testing.T, h *ftTestEnv) {
	t.Helper()
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Go(func() {
			for step := range 10 {
				key := fmt.Sprintf("dir/k-%d", step%3)
				data := fmt.Appendf(nil, "w%d-s%d", w, step)
				_, _ = h.fb.PutObject(h.Ctx, storage.PutObjectInput{
					Bucket: "race", Key: key, ContentLength: int64(len(data)), Body: bytes.NewReader(data),
				})
				if step%2 == 0 {
					_, _ = h.fb.RenameObject(h.Ctx, storage.RenameObjectInput{
						Bucket: "race", SourceKey: key, DestKey: fmt.Sprintf("dir/moved-%d", step%2),
					})
				} else {
					_, _ = h.fb.DeleteObject(h.Ctx, storage.DeleteObjectInput{Bucket: "race", Key: key})
				}
			}
		})
	}
	wg.Wait()
	assertStagingClean(t, filepath.Join(h.Dirs.BucketsDir, "race"))
}

func TestMultipartAssemblyValidationAndCleanup(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, false, 0) // production 5 MiB floor + Sync durability
	h.act.MustCreateBucket("mp-bucket", storage.StorageFiletree)

	up, err := h.fb.CreateMultipartUpload(h.Ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", ContentType: "application/x-tar",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	part1 := bytes.Repeat([]byte("A"), storage.MinMultipartPartSize)
	part2Unused := bytes.Repeat([]byte("U"), 1024)
	part3 := []byte("tail-bytes-12345")

	p1 := mustUploadFTPart(t, h, "mp-bucket", "big/archive.bin", up.UploadID, 1, part1)
	mustUploadFTPart(t, h, "mp-bucket", "big/archive.bin", up.UploadID, 2, []byte("0123456789"))
	p2 := mustUploadFTPart(t, h, "mp-bucket", "big/archive.bin", up.UploadID, 2, part2Unused)
	p3 := mustUploadFTPart(t, h, "mp-bucket", "big/archive.bin", up.UploadID, 3, part3)

	// Production 5 MiB floor rejects small non-final part 2.
	_, err = h.fb.CompleteMultipartUpload(h.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 2, ETag: p2.ETag}, {PartNumber: 3, ETag: p3.ETag}},
	})
	storagetest.AssertErrIs(t, err, storage.ErrEntityTooSmall, "non-final part < 5 MiB")

	// Complete using [1, 3] (omitting part 2 -> POSIX concatenation + unused part cleanup).
	obj, err := h.fb.CompleteMultipartUpload(h.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-bucket", Key: "big/archive.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: p1.ETag}, {PartNumber: 3, ETag: p3.ETag}},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	wantBytes := append(append([]byte(nil), part1...), part3...)
	wantETag, _ := storage.ComputeMultipartETag([]string{p1.ETag, p3.ETag})
	if obj.ETag != wantETag || obj.Size != int64(len(wantBytes)) || obj.SHA256 == nil || *obj.SHA256 != sha256Hex(wantBytes) {
		t.Fatalf("completed obj mismatch: %+v", obj)
	}
	if got, _ := h.act.MustGet("mp-bucket", "big/archive.bin"); !bytes.Equal(got, wantBytes) {
		t.Fatalf("concatenated data mismatch: len=%d want=%d", len(got), len(wantBytes))
	}
	b, err := h.fb.GetBucket(h.Ctx, "mp-bucket")
	if err != nil || b.LogicalBytes != int64(len(wantBytes)) || b.ObjectCount != 1 {
		t.Fatalf("bucket counters = (%d, %d, err=%v)", b.LogicalBytes, b.ObjectCount, err)
	}
	assertStagingClean(t, filepath.Join(h.Dirs.BucketsDir, "mp-bucket"))
}

func mustUploadFTPart(t *testing.T, h *ftTestEnv, bucket, key, uploadID string, partNum int, data []byte) storage.MultipartPart {
	t.Helper()
	p, err := h.fb.UploadPart(h.Ctx, storage.UploadPartInput{
		Bucket: bucket, Key: key, UploadID: uploadID, PartNumber: partNum,
		ContentLength: int64(len(data)), Body: bytes.NewReader(data),
	})
	if err != nil {
		t.Fatalf("UploadPart(%s/%s #%d): %v", bucket, key, partNum, err)
	}
	return p
}

func TestRenameObjectRollbackAndDirtyScanFallback(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, true, 0)
	h.act.MustCreateBucket("ren", storage.StorageFiletree)

	srcData := []byte("source-payload")
	dstData := []byte("destination-original-payload")
	h.act.MustPut("ren", "nested/src.txt", srcData)
	h.act.MustPut("ren", "dst.txt", dstData)

	t.Run("sqlite_trigger_rolls_back_posix_rename", func(t *testing.T) {
		verifyRenameSQLiteRollback(t, h, srcData, dstData)
	})
	t.Run("failed_reverse_rename_sets_dirty_scan", func(t *testing.T) {
		verifyRenameFailedRollbackSetsDirtyScan(t, h)
	})
}

func verifyRenameSQLiteRollback(t *testing.T, h *ftTestEnv, srcData, dstData []byte) {
	t.Helper()
	if _, err := db.Exec(h.Ctx, `
		CREATE TRIGGER fail_object_rename_update BEFORE UPDATE ON objects
		BEGIN SELECT RAISE(ABORT, 'injected sqlite commit failure'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	defer func() { _, _ = db.Exec(h.Ctx, "DROP TRIGGER IF EXISTS fail_object_rename_update") }()

	// Rollback onto new target and onto existing target.
	if _, err := h.fb.RenameObject(h.Ctx, storage.RenameObjectInput{Bucket: "ren", SourceKey: "nested/src.txt", DestKey: "fresh/moved.txt"}); err == nil {
		t.Fatal("expected RenameObject to fail due to SQLite trigger")
	}
	if _, err := os.Stat(filepath.Join(h.Dirs.BucketsDir, "ren", "fresh", "moved.txt")); !os.IsNotExist(err) {
		t.Fatalf("new dst should not exist after rollback, err=%v", err)
	}

	if _, err := h.fb.RenameObject(h.Ctx, storage.RenameObjectInput{Bucket: "ren", SourceKey: "nested/src.txt", DestKey: "dst.txt"}); err == nil {
		t.Fatal("expected RenameObject overwrite to fail due to SQLite trigger")
	}
	if got, err := os.ReadFile(filepath.Join(h.Dirs.BucketsDir, "ren", "nested", "src.txt")); err != nil || !bytes.Equal(got, srcData) {
		t.Fatalf("src not rolled back: err=%v data=%q", err, got)
	}
	if got, err := os.ReadFile(filepath.Join(h.Dirs.BucketsDir, "ren", "dst.txt")); err != nil || !bytes.Equal(got, dstData) {
		t.Fatalf("dst backup not restored: err=%v data=%q", err, got)
	}
	assertStagingClean(t, filepath.Join(h.Dirs.BucketsDir, "ren"))
	if b, err := h.fb.GetBucket(h.Ctx, "ren"); err != nil || b.DirtyScan {
		t.Fatalf("expected dirty_scan=false after clean rollback, got (%v, %v)", b.DirtyScan, err)
	}
}

func verifyRenameFailedRollbackSetsDirtyScan(t *testing.T, h *ftTestEnv) {
	t.Helper()
	cctx, ccancel := context.WithCancel(h.Ctx)
	h.fb.testBeforeRenameCommit = func(context.Context) error {
		ccancel()
		return errors.New("injected hook failure with canceled ctx")
	}
	h.fb.testFailReverseRename = true
	defer func() {
		h.fb.testBeforeRenameCommit = nil
		h.fb.testFailReverseRename = false
	}()

	if _, err := h.fb.RenameObject(cctx, storage.RenameObjectInput{Bucket: "ren", SourceKey: "nested/src.txt", DestKey: "dst.txt"}); err == nil {
		t.Fatal("expected RenameObject to fail")
	}
	if b, err := h.fb.GetBucket(h.Ctx, "ren"); err != nil || !b.DirtyScan {
		t.Fatalf("expected dirty_scan=true after failed rollback, got (%v, %v)", b.DirtyScan, err)
	}
}

func TestFiletreeSymlinkBucketRootRejected(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, true, 0)
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "sentinel.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFile sentinel: %v", err)
	}
	if err := os.MkdirAll(h.Dirs.BucketsDir, layout.DirMode); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	// Pre-existing symlink at buckets/<name> rejected by CreateBucket.
	if err := os.Symlink(outsideDir, filepath.Join(h.Dirs.BucketsDir, "sym-create")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := h.fb.CreateBucket(h.Ctx, storage.CreateBucketInput{Name: "sym-create", StorageType: storage.StorageFiletree})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "CreateBucket on symlink")
	_, err = h.fb.GetBucket(h.Ctx, "sym-create")
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchBucket, "rolled-back bucket")

	// Replacing existing bucket root with a symlink rejected across Get/Head/Put.
	h.act.MustCreateBucket("sym-swap", storage.StorageFiletree)
	h.act.MustPut("sym-swap", "sentinel.txt", []byte("orig"))
	swapPath := filepath.Join(h.Dirs.BucketsDir, "sym-swap")
	if err := os.RemoveAll(swapPath); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if err := os.Symlink(outsideDir, swapPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	_, err = h.fb.GetObject(h.Ctx, storage.GetObjectInput{Bucket: "sym-swap", Key: "sentinel.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "GetObject via symlink root")
	_, err = h.fb.HeadObject(h.Ctx, storage.HeadObjectInput{Bucket: "sym-swap", Key: "sentinel.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "HeadObject via symlink root")
	_, err = h.fb.PutObject(h.Ctx, storage.PutObjectInput{Bucket: "sym-swap", Key: "escape.txt", ContentLength: 3, Body: bytes.NewReader([]byte("bad"))})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "PutObject via symlink root")
	if _, err := os.Stat(filepath.Join(outsideDir, "escape.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("symlinked bucket root wrote outside target dir")
	}
}

func TestFiletreeMultipartCompletionQuotaAndFailedPartPreservation(t *testing.T) {
	t.Parallel()
	const partFloor = storagetest.RapidMinMultipartPartSize
	part1 := bytes.Repeat([]byte("1"), partFloor)
	part2 := bytes.Repeat([]byte("2"), 64)

	// DiskMaxBytes fits staged parts (64 KiB + 64B), but NOT peak concatenation temp file.
	h := newFiletreeEnv(t, true, partFloor, storagetest.WithQuotaConfig(quota.Config{DiskMaxBytes: partFloor + 1024}))
	h.act.MustCreateBucket("mp-cap", storage.StorageFiletree)
	up, err := h.fb.CreateMultipartUpload(h.Ctx, storage.CreateMultipartUploadInput{Bucket: "mp-cap", Key: "big.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	p1 := mustUploadFTPart(t, h, "mp-cap", "big.bin", up.UploadID, 1, part1)

	// Short-body part 2 error must preserve previously committed part 1.
	_, err = h.fb.UploadPart(h.Ctx, storage.UploadPartInput{
		Bucket: "mp-cap", Key: "big.bin", UploadID: up.UploadID, PartNumber: 2,
		ContentLength: 64, Body: bytes.NewReader([]byte("too-short")),
	})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidArgument, "short part 2")
	p2 := mustUploadFTPart(t, h, "mp-cap", "big.bin", up.UploadID, 2, part2)

	_, err = h.fb.CompleteMultipartUpload(h.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-cap", Key: "big.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: p1.ETag}, {PartNumber: 2, ETag: p2.ETag}},
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "CompleteMultipartUpload peak DiskMaxBytes")
	if err := h.fb.AbortMultipartUpload(h.Ctx, storage.AbortMultipartUploadInput{Bucket: "mp-cap", Key: "big.bin", UploadID: up.UploadID}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	assertStagingClean(t, filepath.Join(h.Dirs.BucketsDir, "mp-cap"))

	// With enough DiskMaxBytes for peak temp concatenation, retry after failed part 2 succeeds.
	h2 := newFiletreeEnv(t, true, partFloor, storagetest.WithQuotaConfig(quota.Config{DiskMaxBytes: 3 * partFloor}))
	h2.act.MustCreateBucket("mp-ok", storage.StorageFiletree)
	up2, _ := h2.fb.CreateMultipartUpload(h2.Ctx, storage.CreateMultipartUploadInput{Bucket: "mp-ok", Key: "ok.bin"})
	p1Ok := mustUploadFTPart(t, h2, "mp-ok", "ok.bin", up2.UploadID, 1, part1)
	_, err = h2.fb.UploadPart(h2.Ctx, storage.UploadPartInput{
		Bucket: "mp-ok", Key: "ok.bin", UploadID: up2.UploadID, PartNumber: 2,
		ContentLength: 64, Body: bytes.NewReader([]byte("short")),
	})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidArgument, "short part 2 retry test")
	p2Ok := mustUploadFTPart(t, h2, "mp-ok", "ok.bin", up2.UploadID, 2, part2)
	if _, err := h2.fb.CompleteMultipartUpload(h2.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-ok", Key: "ok.bin", UploadID: up2.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: p1Ok.ETag}, {PartNumber: 2, ETag: p2Ok.ETag}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload after failed part retry: %v", err)
	}
}

type blockingReader struct {
	first    []byte
	rest     []byte
	sentInit bool
	started  chan struct{}
	release  <-chan struct{}
	offset   int
}

func (r *blockingReader) Read(p []byte) (int, error) {
	if !r.sentInit {
		r.sentInit = true
		n := copy(p, r.first)
		r.first = r.first[n:]
		if len(r.first) == 0 {
			close(r.started)
			<-r.release
		}
		return n, nil
	}
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	if r.offset >= len(r.rest) {
		return 0, io.EOF
	}
	n := copy(p, r.rest[r.offset:])
	r.offset += n
	return n, nil
}

func waitSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func TestFiletreeConcurrentOverlappingUploadPartNoDeadlock(t *testing.T) {
	t.Parallel()
	const partFloor = storagetest.RapidMinMultipartPartSize
	h := newFiletreeEnv(t, true, partFloor)
	h.act.MustCreateBucket("mp-race", storage.StorageFiletree)
	up, err := h.fb.CreateMultipartUpload(h.Ctx, storage.CreateMultipartUploadInput{Bucket: "mp-race", Key: "overlap.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	started, release := make(chan struct{}), make(chan struct{})
	partAFirst := []byte("AAAA")
	partARest := bytes.Repeat([]byte("A"), partFloor-len(partAFirst))
	partB := bytes.Repeat([]byte("B"), partFloor)
	part2Data := []byte("tail-part-2")

	type uploadRes struct {
		part storage.MultipartPart
		err  error
	}
	aDone := make(chan uploadRes, 1)
	go func() {
		p, uErr := h.fb.UploadPart(h.Ctx, storage.UploadPartInput{
			Bucket: "mp-race", Key: "overlap.bin", UploadID: up.UploadID, PartNumber: 1,
			ContentLength: partFloor,
			Body:          &blockingReader{first: partAFirst, rest: partARest, started: started, release: release},
		})
		aDone <- uploadRes{part: p, err: uErr}
	}()
	waitSignal(t, started, "first UploadPart stream start")

	// Overlapping retry on part 1 AND parallel upload on part 2 MUST complete without deadlocking.
	bDone := make(chan uploadRes, 1)
	go func() {
		p, uErr := h.fb.UploadPart(h.Ctx, storage.UploadPartInput{
			Bucket: "mp-race", Key: "overlap.bin", UploadID: up.UploadID, PartNumber: 1,
			ContentLength: int64(len(partB)), Body: bytes.NewReader(partB),
		})
		bDone <- uploadRes{part: p, err: uErr}
	}()
	select {
	case resB := <-bDone:
		if resB.err != nil {
			close(release)
			t.Fatalf("overlapping UploadPart 1 (B): %v", resB.err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("deadlock: overlapping UploadPart 1 blocked while first UploadPart was streaming")
	}

	part2 := mustUploadFTPart(t, h, "mp-race", "overlap.bin", up.UploadID, 2, part2Data)
	close(release)
	resA := <-aDone
	if resA.err != nil {
		t.Fatalf("first UploadPart 1 (A): %v", resA.err)
	}
	if _, err := h.fb.CompleteMultipartUpload(h.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-race", Key: "overlap.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: resA.part.ETag}, {PartNumber: 2, ETag: part2.ETag}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	got, _ := h.act.MustGet("mp-race", "overlap.bin")
	if want := append(bytes.Repeat([]byte("A"), partFloor), part2Data...); !bytes.Equal(got, want) {
		t.Fatalf("assembled object length=%d mismatch want=%d", len(got), len(want))
	}
}

func TestFiletreeConcurrentOverlappingPutObjectNoDeadlock(t *testing.T) {
	t.Parallel()
	h := newFiletreeEnv(t, true, 0)
	h.act.MustCreateBucket("put-race", storage.StorageFiletree)
	h.act.MustPut("put-race", "dual.bin", []byte("init"))

	started, release := make(chan struct{}), make(chan struct{})
	bDone := make(chan error, 1)
	go func() {
		_, err := h.fb.PutObject(h.Ctx, storage.PutObjectInput{
			Bucket: "put-race", Key: "dual.bin", ContentLength: 1024,
			Body: &blockingReader{
				first: []byte("BBBB"), rest: bytes.Repeat([]byte("B"), 1020),
				started: started, release: release,
			},
		})
		bDone <- err
	}()
	waitSignal(t, started, "first PutObject stream start")

	aDone := make(chan error, 1)
	go func() {
		_, err := h.fb.PutObject(h.Ctx, storage.PutObjectInput{
			Bucket: "put-race", Key: "dual.bin", ContentLength: 1024, Body: bytes.NewReader(bytes.Repeat([]byte("A"), 1024)),
		})
		aDone <- err
	}()
	select {
	case err := <-aDone:
		if err != nil {
			close(release)
			t.Fatalf("overlapping PutObject (A): %v", err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("deadlock: overlapping PutObject blocked while first PutObject was streaming")
	}

	close(release)
	if err := <-bDone; err != nil {
		t.Fatalf("first PutObject (B): %v", err)
	}
	if got, _ := h.act.MustGet("put-race", "dual.bin"); !bytes.Equal(got, bytes.Repeat([]byte("B"), 1024)) {
		t.Fatalf("final object bytes corrupted: len=%d", len(got))
	}
}
