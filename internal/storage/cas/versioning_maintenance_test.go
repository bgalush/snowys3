package cas_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestCASVersioningSweeperAndScrubberWithNoncurrentAndDeleteMarkers(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0)
	store := storage.NewStore(env.backend, nil, nil)
	mustCreateCASBucket(t, env, "ver-maint", 0, 0)
	if err := store.SetBucketVersioning(env.Ctx, "ver-maint", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	p1 := []byte("noncurrent-version-payload-alpha")
	p2 := []byte("current-version-payload-beta")
	v1 := env.act.MustPut("ver-maint", "item.bin", p1)
	v2 := env.act.MustPut("ver-maint", "item.bin", p2)
	if dm := env.act.MustDelete("ver-maint", "ghost.bin"); !dm.DeleteMarker {
		t.Fatalf("DeleteObject(ghost.bin) = %+v, want DeleteMarker", dm)
	}

	verifySweeperAndCleanScrub(t, env)
	verifyCorruptedNoncurrentBlob(t, env, p1, p2, v1.VersionID, v2.VersionID)
	verifyVersionDeletionAndSuspendedUnlink(t, env, store, p2, v1.VersionID)
}

func verifySweeperAndCleanScrub(t *testing.T, env *casTestEnv) {
	t.Helper()
	assertCASBlobCounts(t, env, 2)

	sweepRes, err := env.backend.SweepOrphansBefore(env.Ctx, time.Now().UTC().Add(time.Hour))
	if err != nil || sweepRes.BlobRowsRemoved != 0 || sweepRes.BlobFilesRemoved != 0 {
		t.Fatalf("sweeper removed live/noncurrent blobs: (%+v, %v)", sweepRes, err)
	}
	assertCASBlobCounts(t, env, 2)

	cands, err := env.backend.ListBlobsForScrub(env.Ctx, time.Now().UTC().Add(time.Hour), nil, 0, false, 100)
	if err != nil || len(cands) != 2 {
		t.Fatalf("ListBlobsForScrub = (%d, %v), want 2", len(cands), err)
	}
	for _, c := range cands {
		if res, err := env.backend.VerifyBlobForScrub(env.Ctx, c, nil); err != nil || res.Outcome != cas.ScrubOutcomeValid {
			t.Fatalf("VerifyBlobForScrub(%s) = (%+v, %v), want valid", c.SHA256, res, err)
		}
	}
}

func verifyCorruptedNoncurrentBlob(t *testing.T, env *casTestEnv, p1, p2 []byte, v1ID, v2ID string) {
	t.Helper()
	sha1, sha2 := sha256HexBytes(p1), sha256HexBytes(p2)
	v1Path := filepath.Join(env.Dirs.CASBlobsDir(), sha1[:2], sha1)
	corrupted := append([]byte(nil), p1...)
	corrupted[0] ^= 0xff
	if err := os.Chmod(v1Path, layout.FileMode); err != nil {
		t.Fatalf("chmod v1: %v", err)
	}
	if err := os.WriteFile(v1Path, corrupted, 0o444); err != nil {
		t.Fatalf("corrupt v1: %v", err)
	}

	cands, err := env.backend.ListBlobsForScrub(env.Ctx, time.Now().UTC().Add(time.Hour), nil, 0, false, 100)
	if err != nil {
		t.Fatalf("ListBlobsForScrub(2): %v", err)
	}
	var sawCorrupt bool
	for _, c := range cands {
		res, err := env.backend.VerifyBlobForScrub(env.Ctx, c, nil)
		if err != nil {
			t.Fatalf("VerifyBlobForScrub(%s): %v", c.SHA256, err)
		}
		if c.SHA256 == sha1 && res.Outcome == cas.ScrubOutcomeCorrupted {
			sawCorrupt = true
		} else if c.SHA256 == sha2 && res.Outcome != cas.ScrubOutcomeValid {
			t.Fatalf("current blob %s = %q, want valid", sha2, res.Outcome)
		}
	}
	if !sawCorrupt {
		t.Fatal("scrubber did not flag noncurrent blob as corrupted")
	}

	_, err = env.backend.GetObject(env.Ctx, storage.GetObjectInput{Bucket: "ver-maint", Key: "item.bin", VersionID: v1ID})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "GetObject corrupted v1")
	_, err = env.backend.HeadObject(env.Ctx, storage.HeadObjectInput{Bucket: "ver-maint", Key: "item.bin", VersionID: v1ID})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "HeadObject corrupted v1")

	if gotV2, _ := env.act.MustGet("ver-maint", "item.bin", func(in *storage.GetObjectInput) { in.VersionID = v2ID }); !bytes.Equal(gotV2, p2) {
		t.Fatal("healthy current v2 payload mismatch")
	}
}

func verifyVersionDeletionAndSuspendedUnlink(t *testing.T, env *casTestEnv, store *storage.Store, p2 []byte, v1ID string) {
	t.Helper()
	sha2 := sha256HexBytes(p2)
	env.act.MustDelete("ver-maint", "item.bin", func(in *storage.DeleteObjectInput) { in.VersionID = v1ID })
	assertCASBlobCounts(t, env, 1)
	if blobs := countDiskBlobs(t, env.Dirs.CASBlobsDir()); blobs[sha2[:2]+"/"+sha2] == nil {
		t.Fatalf("expected only v2 blob remaining, got %v", blobs)
	}

	// Suspended null replacement eagerly unlinks old null blob while preserving v2's blob.
	if err := store.SetBucketVersioning(env.Ctx, "ver-maint", storage.VersioningSuspended); err != nil {
		t.Fatalf("SetBucketVersioning(suspended): %v", err)
	}
	env.act.MustPut("ver-maint", "item.bin", []byte("suspended-null-one"))
	pNull2 := []byte("suspended-null-two-different")
	env.act.MustPut("ver-maint", "item.bin", pNull2)
	shaNull2 := sha256HexBytes(pNull2)
	blobs := countDiskBlobs(t, env.Dirs.CASBlobsDir())
	if len(blobs) != 2 || blobs[sha2[:2]+"/"+sha2] == nil || blobs[shaNull2[:2]+"/"+shaNull2] == nil {
		t.Fatalf("expected v2 + null2 blobs only, got %v", blobs)
	}
}
