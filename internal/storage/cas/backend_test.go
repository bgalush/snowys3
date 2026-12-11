package cas_test

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- S3 ETag verification requires MD5
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

type casTestEnv struct {
	*storagetest.DBEnv
	backend *cas.Backend
	act     storagetest.Actions
}

func newCASEnv(t *testing.T, devMode bool, minPartSize int64, opts ...storagetest.EnvOption) *casTestEnv {
	t.Helper()
	dbEnv := storagetest.NewDBEnv(t, opts...)
	be, err := cas.New(cas.Config{
		Dirs:                 dbEnv.Dirs,
		Gate:                 dbEnv.Gate,
		Quota:                dbEnv.Quota,
		DevMode:              devMode,
		KeyRing:              dbEnv.Keys,
		MinMultipartPartSize: minPartSize,
	})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	return &casTestEnv{
		DBEnv:   dbEnv,
		backend: be,
		act:     storagetest.NewActions(t, dbEnv.Ctx, be),
	}
}

func mustCreateCASBucket(t *testing.T, env *casTestEnv, name string, maxBytes, maxObjects int64) storage.Bucket {
	t.Helper()
	return env.act.MustCreateBucket(name, storage.StorageCAS, func(in *storage.CreateBucketInput) {
		in.MaxBytes = maxBytes
		in.MaxObjects = maxObjects
	})
}

func countDiskBlobs(t *testing.T, blobsDir string) map[string]os.FileInfo {
	t.Helper()
	found := make(map[string]os.FileInfo)
	err := filepath.WalkDir(blobsDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		rel, err := filepath.Rel(blobsDir, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		found[filepath.ToSlash(rel)] = info
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", blobsDir, err)
	}
	return found
}

func assertStagingEmpty(t *testing.T, stagingDir string) {
	t.Helper()
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", stagingDir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("staging dir %s has %d leftover entries", stagingDir, len(entries))
	}
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestCASStagingRegistryAndStorageTypeValidation(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0)

	if env.backend.Kind() != storage.StorageCAS || env.backend.BootWatermark().IsZero() {
		t.Fatalf("Kind=%q BootWatermark=%v", env.backend.Kind(), env.backend.BootWatermark())
	}

	tmpPath := filepath.Join(env.Dirs.CASStagingDir(), "put-test.tmp")
	untrack := env.backend.TrackStaging(tmpPath)
	if !env.backend.IsStagingActive(tmpPath) {
		t.Fatal("expected TrackStaging path to be active")
	}
	untrack()
	untrack() // idempotent
	if env.backend.IsStagingActive(tmpPath) {
		t.Fatal("expected untrack to clear staging active status")
	}

	_, err := env.backend.CreateBucket(env.Ctx, storage.CreateBucketInput{Name: "bad-type", StorageType: storage.StorageType("tape")})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidStorageType, "invalid storage type")
	_, err = env.backend.CreateBucket(env.Ctx, storage.CreateBucketInput{Name: "mem-bucket", StorageType: storage.StorageMemory})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "non-cas storage type")
}

func TestPutGetDedup0400AndEagerUnlink(t *testing.T) {
	t.Parallel()

	// DevMode: false exercises Sync + SyncDir durability paths.
	env := newCASEnv(t, false, 0)
	mustCreateCASBucket(t, env, "bucket-a", 0, 0)
	mustCreateCASBucket(t, env, "bucket-b", 0, 0)

	payload := []byte("hello content-addressable storage world!")
	wantSHA := sha256HexBytes(payload)
	wantKey := wantSHA[:2] + "/" + wantSHA

	objA := env.act.MustPut("bucket-a", "dir/hello.txt", payload, func(in *storage.PutObjectInput) {
		in.UserMetadata = map[string]string{"X-Amz-Meta-Author": "Alice"}
	})
	if objA.ETag != storagetest.MD5Hex(payload) || objA.SHA256 == nil || *objA.SHA256 != wantSHA {
		t.Fatalf("unexpected digest metadata: %+v", objA)
	}

	diskBlobs := countDiskBlobs(t, env.Dirs.CASBlobsDir())
	if len(diskBlobs) != 1 || diskBlobs[wantKey] == nil {
		t.Fatalf("disk blobs = %v, want only %s", diskBlobs, wantKey)
	}
	if runtime.GOOS != "windows" && diskBlobs[wantKey].Mode().Perm() != 0o400 {
		t.Fatalf("blob mode = %o, want 0400", diskBlobs[wantKey].Mode().Perm())
	}
	assertStagingEmpty(t, env.Dirs.CASStagingDir())

	// Cross-bucket dedup with unknown ContentLength.
	env.act.MustPut("bucket-b", "copy.txt", payload, func(in *storage.PutObjectInput) {
		in.ContentLength = -1
		in.ContentType = "text/plain"
	})
	assertCASBlobCounts(t, env, 1)

	// Deleting bucket-a preserves the shared blob for bucket-b.
	env.act.MustDelete("bucket-a", "dir/hello.txt")
	gotB, _ := env.act.MustGet("bucket-b", "copy.txt")
	if !bytes.Equal(gotB, payload) {
		t.Fatal("bucket-b shared blob read mismatch")
	}

	// Failed commit (If-None-Match: *) with brand-new payload must leak 0 blobs/rows.
	newPayload := []byte("brand new payload that fails precondition")
	_, err := env.backend.PutObject(env.Ctx, storage.PutObjectInput{
		Bucket: "bucket-b", Key: "copy.txt", ContentLength: int64(len(newPayload)),
		Body: bytes.NewReader(newPayload), Preconditions: storage.Preconditions{IfNoneMatch: "*"},
	})
	storagetest.AssertErrIs(t, err, storage.ErrPreconditionFailed, "If-None-Match:*")
	assertCASBlobCounts(t, env, 1)

	// Overwrite eagerly unlinks old blob; final delete leaves 0 blobs/rows and 0 bucket counters.
	env.act.MustPut("bucket-b", "copy.txt", newPayload)
	newSHA := sha256HexBytes(newPayload)
	if after := countDiskBlobs(t, env.Dirs.CASBlobsDir()); len(after) != 1 || after[newSHA[:2]+"/"+newSHA] == nil {
		t.Fatalf("expected only new blob after overwrite, got %v", after)
	}
	env.act.MustDelete("bucket-b", "copy.txt")
	assertCASBlobCounts(t, env, 0)
	bInfo, err := env.backend.GetBucket(env.Ctx, "bucket-b")
	if err != nil || bInfo.LogicalBytes != 0 || bInfo.ObjectCount != 0 {
		t.Fatalf("bucket-b counters = (%d, %d, err=%v), want (0, 0)", bInfo.LogicalBytes, bInfo.ObjectCount, err)
	}
}

func assertCASBlobCounts(t *testing.T, env *casTestEnv, want int) {
	t.Helper()
	if n := len(countDiskBlobs(t, env.Dirs.CASBlobsDir())); n != want {
		t.Fatalf("disk blob count = %d, want %d", n, want)
	}
	if n, err := db.SelectOne[int](env.Ctx, "SELECT COUNT(*) FROM blobs"); err != nil || n != want {
		t.Fatalf("SQLite blobs count = (%d, %v), want %d", n, err, want)
	}
}

func TestCASBlobStoreOpenRange(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0)
	mustCreateCASBucket(t, env, "range-bucket", 0, 0)

	data := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	env.act.MustPut("range-bucket", "xorb.bin", data)

	sha := sha256HexBytes(data)
	blob := storage.Blob{
		SHA256: sha, Size: int64(len(data)), StoredSize: int64(len(data)),
		Encoding: "raw", StorageKey: sha[:2] + "/" + sha,
	}
	rc, err := env.backend.OpenRange(env.Ctx, blob, 10, 6)
	if err != nil {
		t.Fatalf("OpenRange: %v", err)
	}
	if got := string(storagetest.ReadAllAndClose(t, rc)); got != "ABCDEF" {
		t.Fatalf("OpenRange = %q, want ABCDEF", got)
	}
	_, err = env.backend.OpenRange(env.Ctx, blob, 35, 5)
	storagetest.AssertErrIs(t, err, storage.ErrInvalidRange, "OpenRange out-of-bounds")
}

func TestMultipartProductionFloorAndUnusedPartEagerUnlink(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0) // default production 5 MiB floor
	mustCreateCASBucket(t, env, "mp-bucket", 0, 1)

	// Fill max_objects=1; multipart overwrite of same key must succeed.
	env.act.MustPut("mp-bucket", "obj.bin", []byte("initial-object"))

	up, err := env.backend.CreateMultipartUpload(env.Ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-bucket", Key: "obj.bin", ContentType: "application/x-test",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	smallPart := bytes.Repeat([]byte("s"), 1<<20)
	p1Small := mustUploadCASPart(t, env, "mp-bucket", "obj.bin", up.UploadID, 1, smallPart)
	p2 := mustUploadCASPart(t, env, "mp-bucket", "obj.bin", up.UploadID, 2, []byte("tail-part-2"))

	// Production 5 MiB floor rejects 1 MiB non-final part.
	_, err = env.backend.CompleteMultipartUpload(env.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-bucket", Key: "obj.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: p1Small.ETag}, {PartNumber: 2, ETag: p2.ETag}},
	})
	storagetest.AssertErrIs(t, err, storage.ErrEntityTooSmall, "non-final part < 5 MiB")

	// Replacing part 1 with 5 MiB eagerly unlinks old 1 MiB blob.
	part1Data := bytes.Repeat([]byte("A"), storage.MinMultipartPartSize)
	part1Data[len(part1Data)-1] = 'Z'
	p1 := mustUploadCASPart(t, env, "mp-bucket", "obj.bin", up.UploadID, 1, part1Data)
	smallSHA := sha256HexBytes(smallPart)
	if countDiskBlobs(t, env.Dirs.CASBlobsDir())[smallSHA[:2]+"/"+smallSHA] != nil {
		t.Fatal("replaced small part blob was not eagerly unlinked")
	}

	// Upload unused part 3, then complete with parts 1 & 2 only.
	mustUploadCASPart(t, env, "mp-bucket", "obj.bin", up.UploadID, 3, []byte("unused-part-3"))
	completed, err := env.backend.CompleteMultipartUpload(env.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "mp-bucket", Key: "obj.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: p1.ETag}, {PartNumber: 2, ETag: p2.ETag}},
	})
	if err != nil || completed.Size != int64(len(part1Data)+len("tail-part-2")) {
		t.Fatalf("CompleteMultipartUpload = (%+v, %v)", completed, err)
	}

	// Overwritten init blob and unused part 3 blob must both be eagerly unlinked (only 2 live blobs remain).
	assertCASBlobCounts(t, env, 2)

	// Discontinuous range spanning the part 1 / part 2 boundary.
	crossStart := int64(len(part1Data) - 4)
	gotCross, _ := env.act.MustGet("mp-bucket", "obj.bin", func(in *storage.GetObjectInput) {
		in.Range = &storage.ByteRange{Start: crossStart, End: crossStart + 9}
	})
	if string(gotCross) != "AAAZtail-p" {
		t.Fatalf("cross-part slice = %q, want AAAZtail-p", gotCross)
	}
}

func mustUploadCASPart(t *testing.T, env *casTestEnv, bucket, key, uploadID string, partNum int, data []byte) storage.MultipartPart {
	t.Helper()
	p, err := env.backend.UploadPart(env.Ctx, storage.UploadPartInput{
		Bucket: bucket, Key: key, UploadID: uploadID, PartNumber: partNum,
		ContentLength: int64(len(data)), Body: bytes.NewReader(data),
	})
	if err != nil {
		t.Fatalf("UploadPart(%s/%s #%d): %v", bucket, key, partNum, err)
	}
	return p
}

func TestZeroCopyCopyObjectAndUploadPartCopy(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, storagetest.RapidMinMultipartPartSize)
	mustCreateCASBucket(t, env, "src", 0, 0)
	mustCreateCASBucket(t, env, "dst", 0, 0)

	// Insert non-CAS bucket to verify direct CAS backend rejects cross-kind CopyObject with ErrConflict.
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(env.Ctx, db.Values{
		"name": "mem-only", "storage_type": "memory", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatalf("insert memory bucket: %v", err)
	}

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	env.act.MustPut("src", "source.bin", payload)
	_, err := env.backend.CopyObject(env.Ctx, storage.CopyObjectInput{
		SourceBucket: "src", SourceKey: "source.bin", DestBucket: "mem-only", DestKey: "x",
	})
	storagetest.AssertErrIs(t, err, storage.ErrConflict, "cross-kind CopyObject on CAS backend")

	// True zero-copy CopyObject keeps exactly 1 blob row and 1 on-disk blob file.
	env.act.MustCopy("src", "source.bin", "dst", "copied.bin")
	assertCASBlobCounts(t, env, 1)

	// UploadPartCopy with sub-range slicing (BlobOffset != 0) + cross-segment UploadPartCopy.
	up, err := env.backend.CreateMultipartUpload(env.Ctx, storage.CreateMultipartUploadInput{Bucket: "dst", Key: "assembled.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	p1Buf := bytes.Repeat([]byte("P"), storagetest.RapidMinMultipartPartSize)
	p1 := mustUploadCASPart(t, env, "dst", "assembled.bin", up.UploadID, 1, p1Buf)
	p2, err := env.backend.UploadPartCopy(env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: "src", SourceKey: "source.bin", DestBucket: "dst", DestKey: "assembled.bin",
		UploadID: up.UploadID, PartNumber: 2, CopySourceRange: &storage.ByteRange{Start: 10, End: 19},
	})
	if err != nil || p2.Size != 10 || p2.BlobOffset != 10 {
		t.Fatalf("UploadPartCopy subRange = (%+v, %v), want size=10 offset=10", p2, err)
	}
	if _, err := env.backend.CompleteMultipartUpload(env.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "dst", Key: "assembled.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: p1.ETag}, {PartNumber: 2, ETag: p2.ETag}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	// UploadPartCopy slicing across the boundary of the 2-segment assembled.bin still creates zero new blobs!
	up2, err := env.backend.CreateMultipartUpload(env.Ctx, storage.CreateMultipartUploadInput{Bucket: "dst", Key: "cross.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload 2: %v", err)
	}
	cpCross, err := env.backend.UploadPartCopy(env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: "dst", SourceKey: "assembled.bin", DestBucket: "dst", DestKey: "cross.bin",
		UploadID: up2.UploadID, PartNumber: 1,
		CopySourceRange: &storage.ByteRange{Start: int64(len(p1Buf) - 3), End: int64(len(p1Buf) + 4)},
	})
	if err != nil {
		t.Fatalf("UploadPartCopy cross: %v", err)
	}
	if _, err := env.backend.CompleteMultipartUpload(env.Ctx, storage.CompleteMultipartUploadInput{
		Bucket: "dst", Key: "cross.bin", UploadID: up2.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: cpCross.ETag}},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload 2: %v", err)
	}
	got, _ := env.act.MustGet("dst", "cross.bin")
	if string(got) != "PPPabcde" {
		t.Fatalf("cross.bin = %q, want PPPabcde", got)
	}
	assertCASBlobCounts(t, env, 2) // still only source.bin + p1Buf blobs!
}

func TestCorruptedBlobHealingAndMissingBlobDetection(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0)
	mustCreateCASBucket(t, env, "heal", 0, 0)

	valid := []byte("healthy payload bytes")
	sha := sha256HexBytes(valid)
	blobPath := filepath.Join(env.Dirs.CASBlobsDir(), sha[:2], sha)
	env.act.MustPut("heal", "doc.txt", valid)

	// Corrupt physical blob & flag corrupted_at -> GetObject & HeadObject return ErrCorruptedObject.
	if err := os.Chmod(blobPath, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := os.WriteFile(blobPath, []byte("CORRUPTED!!!!!!!!!!!!"), 0o444); err != nil {
		t.Fatalf("corrupt file: %v", err)
	}
	if _, err := db.Exec(env.Ctx, "UPDATE blobs SET corrupted_at = ? WHERE sha256 = ?", time.Now().UTC(), sha); err != nil {
		t.Fatalf("flag corrupted_at: %v", err)
	}
	_, err := env.backend.GetObject(env.Ctx, storage.GetObjectInput{Bucket: "heal", Key: "doc.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "GetObject corrupted")
	_, err = env.backend.HeadObject(env.Ctx, storage.HeadObjectInput{Bucket: "heal", Key: "doc.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "HeadObject corrupted")

	// Re-uploading identical payload heals physical file and clears corrupted_at.
	env.act.MustPut("heal", "doc2.txt", valid)
	if got, _ := env.act.MustGet("heal", "doc.txt"); !bytes.Equal(got, valid) {
		t.Fatal("healed doc.txt did not return valid bytes")
	}

	// Deleting physical blob file on disk -> ErrCorruptedObject; re-upload heals it.
	if err := layout.RemoveReadOnly(blobPath); err != nil {
		t.Fatalf("RemoveReadOnly: %v", err)
	}
	_, err = env.backend.GetObject(env.Ctx, storage.GetObjectInput{Bucket: "heal", Key: "doc.txt"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "GetObject missing blob file")
	env.act.MustPut("heal", "doc3.txt", valid)
	if got, _ := env.act.MustGet("heal", "doc.txt"); !bytes.Equal(got, valid) {
		t.Fatal("healed missing file did not return valid bytes")
	}
}

func TestConcurrentDedupVsEagerUnlinkAndPreconditions(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0)
	mustCreateCASBucket(t, env, "race-a", 0, 0)
	mustCreateCASBucket(t, env, "race-b", 0, 0)

	t.Run("dedup_vs_unlink", func(t *testing.T) { verifyConcurrentDedupUnlink(t, env) })
	t.Run("if_none_match_race", func(t *testing.T) { verifyConcurrentIfNoneMatchRace(t, env) })
}

func verifyConcurrentDedupUnlink(t *testing.T, env *casTestEnv) {
	t.Helper()
	shared := bytes.Repeat([]byte("race-dedup-payload-"), 256)
	var wg sync.WaitGroup
	for id := range 16 {
		wg.Go(func() {
			bucket := "race-a"
			if id%2 == 1 {
				bucket = "race-b"
			}
			key := fmt.Sprintf("k-%d", id%4)
			for iter := range 10 {
				if _, err := env.backend.PutObject(env.Ctx, storage.PutObjectInput{
					Bucket: bucket, Key: key, ContentLength: int64(len(shared)), Body: bytes.NewReader(shared),
				}); err != nil {
					t.Errorf("PutObject(%s/%s): %v", bucket, key, err)
					return
				}
				if iter%3 == 0 {
					if _, err := env.backend.DeleteObject(env.Ctx, storage.DeleteObjectInput{Bucket: bucket, Key: key}); err != nil {
						t.Errorf("DeleteObject(%s/%s): %v", bucket, key, err)
						return
					}
				}
			}
		})
	}
	wg.Wait()

	for _, bName := range []string{"race-a", "race-b"} {
		list, err := env.backend.ListObjectsV2(env.Ctx, storage.ListObjectsInput{Bucket: bName})
		if err != nil {
			t.Fatalf("ListObjectsV2(%s): %v", bName, err)
		}
		for _, obj := range list.Contents {
			env.act.MustDelete(bName, obj.Key)
		}
	}
	assertCASBlobCounts(t, env, 0)
	assertStagingEmpty(t, env.Dirs.CASStagingDir())
}

func verifyConcurrentIfNoneMatchRace(t *testing.T, env *casTestEnv) {
	t.Helper()
	start := make(chan struct{})
	var wins, precondErrs atomic.Int32
	var wg sync.WaitGroup
	for id := range 8 {
		wg.Go(func() {
			<-start
			body := fmt.Appendf(nil, "winner-%d", id)
			_, err := env.backend.PutObject(env.Ctx, storage.PutObjectInput{
				Bucket: "race-a", Key: "create-once", ContentLength: int64(len(body)),
				Body: bytes.NewReader(body), Preconditions: storage.Preconditions{IfNoneMatch: "*"},
			})
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, storage.ErrPreconditionFailed):
				precondErrs.Add(1)
			default:
				t.Errorf("unexpected If-None-Match err: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || precondErrs.Load() != 7 {
		t.Fatalf("If-None-Match race wins=%d precondErrs=%d, want 1 and 7", wins.Load(), precondErrs.Load())
	}
}

func TestQuotaAndDiskFloorIntegration(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	freeDB := int64(5000)
	env := newCASEnv(t, true, 0, storagetest.WithQuotaConfig(quota.Config{
		DiskMinFreeBytes: 1000,
		FreeSpaceFunc: func(dir string) (int64, error) {
			mu.Lock()
			defer mu.Unlock()
			if filepath.Base(dir) == "db" {
				return freeDB, nil
			}
			return 5000, nil
		},
	}))
	mustCreateCASBucket(t, env, "q-bucket", 50, 1)
	env.act.MustPut("q-bucket", "k1", bytes.Repeat([]byte("1"), 20))

	// Unknown-length overwrite exceeding max_bytes aborts mid-stream cleanly without leaking staging files.
	_, err := env.backend.PutObject(env.Ctx, storage.PutObjectInput{
		Bucket: "q-bucket", Key: "k1", ContentLength: -1, Body: bytes.NewReader(bytes.Repeat([]byte("2"), 60)),
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "unknown-length overrun")
	assertStagingEmpty(t, env.Dirs.CASStagingDir())

	// Disk free-space floor -> ErrInsufficientStorage while DeleteObject still succeeds.
	mu.Lock()
	freeDB = 900
	mu.Unlock()
	_, err = env.backend.PutObject(env.Ctx, storage.PutObjectInput{
		Bucket: "q-bucket", Key: "k1", ContentLength: 5, Body: bytes.NewReader([]byte("12345")),
	})
	storagetest.AssertErrIs(t, err, storage.ErrInsufficientStorage, "PutObject below disk floor")
	env.act.MustDelete("q-bucket", "k1")
}

type chunkGateReader struct {
	chunks      [][]byte
	idx         int
	beforeChunk int
	onGate      func()
	release     <-chan struct{}
	gatedOnce   bool
}

func (r *chunkGateReader) Read(p []byte) (int, error) {
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	if !r.gatedOnce && r.idx == r.beforeChunk {
		r.gatedOnce = true
		if r.onGate != nil {
			r.onGate()
		}
		if r.release != nil {
			<-r.release
		}
	}
	n := copy(p, r.chunks[r.idx])
	r.chunks[r.idx] = r.chunks[r.idx][n:]
	if len(r.chunks[r.idx]) == 0 {
		r.idx++
	}
	return n, nil
}

func TestConcurrentPutObjectAndCopyObjectMaxBytes(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0)
	mustCreateCASBucket(t, env, "src-cap", 0, 0)
	mustCreateCASBucket(t, env, "dst-cap", 100, 0)
	env.act.MustPut("src-cap", "sixty", bytes.Repeat([]byte("S"), 60))

	reserved := make(chan struct{})
	release := make(chan struct{})
	putErrCh := make(chan error, 1)
	go func() {
		_, err := env.backend.PutObject(env.Ctx, storage.PutObjectInput{
			Bucket: "dst-cap", Key: "put-sixty", ContentLength: 60,
			Body: &chunkGateReader{
				chunks: [][]byte{bytes.Repeat([]byte("P"), 60)}, beforeChunk: 0,
				onGate: func() { close(reserved) }, release: release,
			},
		})
		putErrCh <- err
	}()

	<-reserved
	_, copyErr := env.backend.CopyObject(env.Ctx, storage.CopyObjectInput{
		SourceBucket: "src-cap", SourceKey: "sixty", DestBucket: "dst-cap", DestKey: "copied-sixty",
	})
	close(release)
	putErr := <-putErrCh

	storagetest.AssertErrIs(t, copyErr, storage.ErrQuotaExceeded, "CopyObject during 60B in-flight PutObject")
	if putErr != nil {
		t.Fatalf("PutObject err = %v", putErr)
	}
	bkt, err := env.backend.GetBucket(env.Ctx, "dst-cap")
	if err != nil || bkt.LogicalBytes != 60 {
		t.Fatalf("dst-cap LogicalBytes = (%d, %v), want 60", bkt.LogicalBytes, err)
	}
}

func TestConcurrentUnknownLengthPutAndUploadPartCopyMaxBytes(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0)
	mustCreateCASBucket(t, env, "src-mp", 0, 0)
	mustCreateCASBucket(t, env, "dst-mp", 100, 0)
	env.act.MustPut("src-mp", "sixty", bytes.Repeat([]byte("C"), 60))

	t.Run("copy_commits_first_blocks_second_chunk", func(t *testing.T) {
		up, err := env.backend.CreateMultipartUpload(env.Ctx, storage.CreateMultipartUploadInput{Bucket: "dst-mp", Key: "mp-obj"})
		if err != nil {
			t.Fatalf("CreateMultipartUpload: %v", err)
		}
		gated, release := make(chan struct{}), make(chan struct{})
		putErrCh := make(chan error, 1)
		go func() {
			_, err := env.backend.PutObject(env.Ctx, storage.PutObjectInput{
				Bucket: "dst-mp", Key: "unknown-put", ContentLength: -1,
				Body: &chunkGateReader{
					chunks:      [][]byte{bytes.Repeat([]byte("A"), 30), bytes.Repeat([]byte("B"), 30)},
					beforeChunk: 1, onGate: func() { close(gated) }, release: release,
				},
			})
			putErrCh <- err
		}()
		<-gated
		if _, err := env.backend.UploadPartCopy(env.Ctx, storage.UploadPartCopyInput{
			SourceBucket: "src-mp", SourceKey: "sixty", DestBucket: "dst-mp", DestKey: "mp-obj", UploadID: up.UploadID, PartNumber: 1,
		}); err != nil {
			close(release)
			t.Fatalf("UploadPartCopy: %v", err)
		}
		close(release)
		storagetest.AssertErrIs(t, <-putErrCh, storage.ErrQuotaExceeded, "second chunk after UploadPartCopy")
		if err := env.backend.AbortMultipartUpload(env.Ctx, storage.AbortMultipartUploadInput{
			Bucket: "dst-mp", Key: "mp-obj", UploadID: up.UploadID,
		}); err != nil {
			t.Fatalf("AbortMultipartUpload: %v", err)
		}
	})

	t.Run("inflight_50B_blocks_60B_upload_part_copy", func(t *testing.T) {
		up, err := env.backend.CreateMultipartUpload(env.Ctx, storage.CreateMultipartUploadInput{Bucket: "dst-mp", Key: "mp-obj-2"})
		if err != nil {
			t.Fatalf("CreateMultipartUpload: %v", err)
		}
		gated, release := make(chan struct{}), make(chan struct{})
		putErrCh := make(chan error, 1)
		go func() {
			_, err := env.backend.PutObject(env.Ctx, storage.PutObjectInput{
				Bucket: "dst-mp", Key: "unknown-put-50", ContentLength: -1,
				Body: &chunkGateReader{
					chunks:      [][]byte{bytes.Repeat([]byte("D"), 50), []byte("E")},
					beforeChunk: 1, onGate: func() { close(gated) }, release: release,
				},
			})
			putErrCh <- err
		}()
		<-gated
		_, copyErr := env.backend.UploadPartCopy(env.Ctx, storage.UploadPartCopyInput{
			SourceBucket: "src-mp", SourceKey: "sixty", DestBucket: "dst-mp", DestKey: "mp-obj-2", UploadID: up.UploadID, PartNumber: 1,
		})
		close(release)
		putErr := <-putErrCh
		storagetest.AssertErrIs(t, copyErr, storage.ErrQuotaExceeded, "60B copy during 50B in-flight")
		if putErr != nil {
			t.Fatalf("PutObject 51B err = %v", putErr)
		}
	})
}

func TestCASUploadPartCopyPayloadMD5AndOverwriteAtCeiling(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, storagetest.RapidMinMultipartPartSize)
	mustCreateCASBucket(t, env, "src-b", 0, 0)
	mustCreateCASBucket(t, env, "dst-b", 0, 0)

	srcBytes := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	env.act.MustPut("src-b", "plain.bin", srcBytes)

	up, err := env.backend.CreateMultipartUpload(env.Ctx, storage.CreateMultipartUploadInput{Bucket: "dst-b", Key: "copied.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	rangePart, err := env.backend.UploadPartCopy(env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: "src-b", SourceKey: "plain.bin", DestBucket: "dst-b", DestKey: "copied.bin",
		UploadID: up.UploadID, PartNumber: 1, CopySourceRange: &storage.ByteRange{Start: 4, End: 19},
	})
	if err != nil || rangePart.ETag != storagetest.MD5Hex(srcBytes[4:20]) {
		t.Fatalf("ranged UploadPartCopy = (%+v, %v), want ETag %q", rangePart, err, storagetest.MD5Hex(srcBytes[4:20]))
	}

	// Full UploadPartCopy of a multipart source returns exact MD5 of concatenated source bytes.
	p1 := bytes.Repeat([]byte("P"), storagetest.RapidMinMultipartPartSize)
	p2 := []byte("tail-bytes-for-multipart-source")
	env.act.MustCompleteMultipart("src-b", "mp-src.bin", [][]byte{p1, p2})
	mpFullPart, err := env.backend.UploadPartCopy(env.Ctx, storage.UploadPartCopyInput{
		SourceBucket: "src-b", SourceKey: "mp-src.bin", DestBucket: "dst-b", DestKey: "copied.bin",
		UploadID: up.UploadID, PartNumber: 2,
	})
	h := md5.New() // #nosec G401 -- verify S3 part ETag MD5
	_, _ = h.Write(p1)
	_, _ = h.Write(p2)
	wantFull := hex.EncodeToString(h.Sum(nil))
	if err != nil || mpFullPart.ETag != wantFull {
		t.Fatalf("multipart-source UploadPartCopy = (%+v, %v), want ETag %q", mpFullPart, err, wantFull)
	}

	// Overwrite at exact 100B bucket ceiling succeeds; 101B fails.
	mustCreateCASBucket(t, env, "tight-b", 100, 0)
	env.act.MustPut("tight-b", "k.bin", bytes.Repeat([]byte("x"), 100))
	env.act.MustPut("tight-b", "k.bin", bytes.Repeat([]byte("y"), 100))
	_, err = env.backend.PutObject(env.Ctx, storage.PutObjectInput{
		Bucket: "tight-b", Key: "k.bin", ContentLength: 101, Body: bytes.NewReader(bytes.Repeat([]byte("z"), 101)),
	})
	storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, "101B overwrite at 100B ceiling")
}

func TestCASMultiSegmentReaderPinnedAcrossConcurrentDelete(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, storagetest.RapidMinMultipartPartSize)
	mustCreateCASBucket(t, env, "pin-b", 0, 0)

	p1 := bytes.Repeat([]byte("A"), storagetest.RapidMinMultipartPartSize)
	p2 := bytes.Repeat([]byte("B"), 16*1024)
	env.act.MustCompleteMultipart("pin-b", "multi.bin", [][]byte{p1, p2})

	got, err := env.backend.GetObject(env.Ctx, storage.GetObjectInput{Bucket: "pin-b", Key: "multi.bin"})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	defer func() { _ = got.Body.Close() }()

	head := make([]byte, 1024)
	if _, err := io.ReadFull(got.Body, head); err != nil {
		t.Fatalf("ReadFull head: %v", err)
	}
	// Delete object while reader is mid-stream on segment 0 (segment 1 not opened yet).
	env.act.MustDelete("pin-b", "multi.bin")

	rest := storagetest.ReadAllAndClose(t, got.Body)
	want := append(append([]byte(nil), p1...), p2...)
	if !bytes.Equal(append(head, rest...), want) {
		t.Fatalf("pinned multi-segment stream mismatch")
	}
	// Closing pinned reader triggers deferred eager unlink of all blobs.
	assertCASBlobCounts(t, env, 0)
}

func TestScrubTightensLegacy0444BlobModeTo0400(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file mode tightening is Unix-only")
	}
	env := newCASEnv(t, true, 0)
	mustCreateCASBucket(t, env, "tighten-cas", 0, 0)

	payload := []byte("legacy-0444-cas-blob-payload")
	env.act.MustPut("tighten-cas", "doc.txt", payload)

	sum := sha256HexBytes(payload)
	blobPath := filepath.Join(env.Dirs.CASBlobsDir(), sum[:2], sum)
	if err := os.Chmod(blobPath, 0o444); err != nil {
		t.Fatalf("Chmod legacy 0444: %v", err)
	}

	cands, err := env.backend.ListBlobsForScrub(env.Ctx, env.backend.BootWatermark().Add(time.Hour), nil, 0, false, 10)
	if err != nil || len(cands) != 1 {
		t.Fatalf("ListBlobsForScrub = (%d, %v)", len(cands), err)
	}
	if res, err := env.backend.VerifyBlobForScrub(env.Ctx, cands[0], nil); err != nil || res.Outcome != cas.ScrubOutcomeValid {
		t.Fatalf("VerifyBlobForScrub = (%+v, %v)", res, err)
	}
	info, err := os.Stat(blobPath)
	if err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("blob mode after scrub = (%o, %v), want 0400", info.Mode().Perm(), err)
	}
}
