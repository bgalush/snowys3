package cas_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

func TestCASVersioningSweeperAndScrubberWithNoncurrentAndDeleteMarkers(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, true, nil)

	store := storage.NewStore(env.backend, nil, nil)
	if _, err := env.backend.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        "ver-maint",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := store.SetBucketVersioning(env.ctx, "ver-maint", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	p1 := []byte("noncurrent-version-payload-alpha")
	p2 := []byte("current-version-payload-beta")
	sha1 := sha256HexBytes(p1)
	sha2 := sha256HexBytes(p2)

	v1, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "ver-maint",
		Key:           "item.bin",
		ContentLength: int64(len(p1)),
		Body:          bytes.NewReader(p1),
	})
	if err != nil {
		t.Fatalf("PutObject v1: %v", err)
	}
	v2, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "ver-maint",
		Key:           "item.bin",
		ContentLength: int64(len(p2)),
		Body:          bytes.NewReader(p2),
	})
	if err != nil {
		t.Fatalf("PutObject v2: %v", err)
	}

	// Insert a delete marker on another key (and on item.bin then delete it later).
	dm, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{
		Bucket: "ver-maint",
		Key:    "ghost.bin",
	})
	if err != nil || !dm.DeleteMarker {
		t.Fatalf("DeleteObject(ghost.bin) = %+v, err=%v", dm, err)
	}

	// Both blobs must remain on disk (v1 is noncurrent, v2 is current).
	if blobs := countDiskBlobs(t, env.dirs.CASBlobsDir()); len(blobs) != 2 {
		t.Fatalf("expected 2 blobs on disk, got %d", len(blobs))
	}

	// 1. Orphan sweeper MUST NOT delete noncurrent version's blob even with future watermark!
	sweepRes, err := env.backend.SweepOrphansBefore(env.ctx, time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("SweepOrphansBefore: %v", err)
	}
	if sweepRes.BlobRowsRemoved != 0 || sweepRes.BlobFilesRemoved != 0 {
		t.Fatalf("sweeper unexpectedly removed live/noncurrent blobs: %+v", sweepRes)
	}
	if blobs := countDiskBlobs(t, env.dirs.CASBlobsDir()); len(blobs) != 2 {
		t.Fatalf("expected 2 blobs preserved after sweep, got %d", len(blobs))
	}

	// 2. Scrubber skips delete markers and verifies BOTH current & noncurrent blobs as valid!
	cands, err := env.backend.ListBlobsForScrub(env.ctx, time.Now().UTC().Add(time.Hour), nil, 0, false, 100)
	if err != nil {
		t.Fatalf("ListBlobsForScrub: %v", err)
	}
	if len(cands) != 2 {
		t.Fatalf("expected 2 scrub candidates (skipping delete marker), got %d", len(cands))
	}
	for _, c := range cands {
		res, err := env.backend.VerifyBlobForScrub(env.ctx, c, nil)
		if err != nil {
			t.Fatalf("VerifyBlobForScrub(%s): %v", c.SHA256, err)
		}
		if res.Outcome != cas.ScrubOutcomeValid {
			t.Fatalf("VerifyBlobForScrub(%s) = %q, want valid", c.SHA256, res.Outcome)
		}
	}

	// 3. Corrupt ONLY the noncurrent version's blob on disk -> scrubber detects bit-rot!
	v1BlobPath := filepath.Join(env.dirs.CASBlobsDir(), sha1[:2], sha1)
	if err := os.Chmod(v1BlobPath, layout.FileMode); err != nil {
		t.Fatalf("chmod v1 blob: %v", err)
	}
	corrupted := append([]byte(nil), p1...)
	corrupted[0] ^= 0xff
	if err := os.WriteFile(v1BlobPath, corrupted, layout.FileMode); err != nil {
		t.Fatalf("corrupt v1 blob: %v", err)
	}
	if err := os.Chmod(v1BlobPath, 0o444); err != nil {
		t.Fatalf("re-chmod v1 blob: %v", err)
	}

	cands2, err := env.backend.ListBlobsForScrub(env.ctx, time.Now().UTC().Add(time.Hour), nil, 0, false, 100)
	if err != nil {
		t.Fatalf("ListBlobsForScrub(2): %v", err)
	}
	var sawCorrupt bool
	for _, c := range cands2 {
		res, err := env.backend.VerifyBlobForScrub(env.ctx, c, nil)
		if err != nil {
			t.Fatalf("VerifyBlobForScrub(%s): %v", c.SHA256, err)
		}
		if c.SHA256 == sha1 {
			if res.Outcome != cas.ScrubOutcomeCorrupted {
				t.Fatalf("expected noncurrent blob %s outcome corrupted, got %q", sha1, res.Outcome)
			}
			sawCorrupt = true
		} else if c.SHA256 == sha2 && res.Outcome != cas.ScrubOutcomeValid {
			t.Fatalf("expected current blob %s outcome valid, got %q", sha2, res.Outcome)
		}
	}
	if !sawCorrupt {
		t.Fatal("scrubber did not verify noncurrent blob")
	}

	// Reading corrupted noncurrent version MUST fail with ErrCorruptedObject, while current v2 still reads cleanly!
	if _, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "ver-maint", Key: "item.bin", VersionID: v1.VersionID,
	}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject(corrupt noncurrent v1) err = %v, want ErrCorruptedObject", err)
	}
	if _, err := env.backend.HeadObject(env.ctx, storage.HeadObjectInput{
		Bucket: "ver-maint", Key: "item.bin", VersionID: v1.VersionID,
	}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("HeadObject(corrupt noncurrent v1) err = %v, want ErrCorruptedObject", err)
	}
	gotV2, err := env.backend.GetObject(env.ctx, storage.GetObjectInput{
		Bucket: "ver-maint", Key: "item.bin", VersionID: v2.VersionID,
	})
	if err != nil {
		t.Fatalf("GetObject(healthy current v2): %v", err)
	}
	if !bytes.Equal(readAllBody(t, gotV2.Body), p2) {
		t.Fatal("v2 payload mismatch")
	}

	// 4. Permanently deleting v1 eagerly unlinks its blob while preserving v2's blob.
	if _, err := env.backend.DeleteObject(env.ctx, storage.DeleteObjectInput{
		Bucket: "ver-maint", Key: "item.bin", VersionID: v1.VersionID,
	}); err != nil {
		t.Fatalf("DeleteObject(v1): %v", err)
	}
	diskBlobs := countDiskBlobs(t, env.dirs.CASBlobsDir())
	if len(diskBlobs) != 1 || diskBlobs[sha2[:2]+"/"+sha2] == nil {
		t.Fatalf("expected only v2 blob after deleting v1, got %v", diskBlobs)
	}
	if n, err := db.SelectOne[int](env.ctx, "SELECT COUNT(*) FROM blobs"); err != nil || n != 1 {
		t.Fatalf("blobs table count = %d (err=%v), want 1", n, err)
	}

	// 5. Suspended null replacement eagerly unlinks old null blob while preserving v2's blob.
	if err := store.SetBucketVersioning(env.ctx, "ver-maint", storage.VersioningSuspended); err != nil {
		t.Fatalf("SetBucketVersioning(suspended): %v", err)
	}
	pNull1 := []byte("suspended-null-one")
	pNull2 := []byte("suspended-null-two-different")
	shaNull2 := sha256HexBytes(pNull2)
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket: "ver-maint", Key: "item.bin", ContentLength: int64(len(pNull1)), Body: bytes.NewReader(pNull1),
	}); err != nil {
		t.Fatalf("PutObject(null1): %v", err)
	}
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket: "ver-maint", Key: "item.bin", ContentLength: int64(len(pNull2)), Body: bytes.NewReader(pNull2),
	}); err != nil {
		t.Fatalf("PutObject(null2): %v", err)
	}
	diskBlobs = countDiskBlobs(t, env.dirs.CASBlobsDir())
	if len(diskBlobs) != 2 || diskBlobs[sha2[:2]+"/"+sha2] == nil || diskBlobs[shaNull2[:2]+"/"+shaNull2] == nil {
		t.Fatalf("expected v2 + null2 blobs only (null1 eagerly unlinked), got %v", diskBlobs)
	}
}
