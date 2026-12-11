package cas_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestCASEncryptedDiskQuotaAccountsCiphertextOverhead(t *testing.T) {
	t.Parallel()

	// DiskMaxBytes=110: 100B plaintext encrypts to 116B (>110B), 94B encrypts to 110B (==110B).
	env := newCASEnv(t, true, 0, storagetest.WithEphemeralKeyRing(), storagetest.WithQuotaConfig(quota.Config{DiskMaxBytes: 110}))
	mustCreateCASBucket(t, env, "enc-q", 100, 0)

	for _, tc := range []struct {
		key  string
		size int64
	}{
		{"known-over.bin", 100},
		{"stream-over.bin", -1},
	} {
		_, err := env.backend.PutObject(env.Ctx, storage.PutObjectInput{
			Bucket: "enc-q", Key: tc.key, ContentLength: tc.size,
			Body: bytes.NewReader(bytes.Repeat([]byte("a"), 100)), SSEAlgorithm: sse.AlgorithmAES256,
		})
		storagetest.AssertErrIs(t, err, storage.ErrQuotaExceeded, tc.key)
	}

	env.act.MustPut("enc-q", "exact-fit.bin", bytes.Repeat([]byte("c"), 94), func(in *storage.PutObjectInput) {
		in.ContentLength = -1
		in.SSEAlgorithm = sse.AlgorithmAES256
	})
	bkt, err := env.backend.GetBucket(env.Ctx, "enc-q")
	if err != nil || bkt.LogicalBytes != 94 {
		t.Fatalf("LogicalBytes = (%d, %v), want 94 plaintext", bkt.LogicalBytes, err)
	}

	// Bucket logical quota stays on plaintext bytes with generous DiskMaxBytes.
	env2 := newCASEnv(t, true, 0, storagetest.WithEphemeralKeyRing(), storagetest.WithQuotaConfig(quota.Config{DiskMaxBytes: 1000}))
	mustCreateCASBucket(t, env2, "logical-q", 100, 0)
	env2.act.MustPut("logical-q", "fit.bin", bytes.Repeat([]byte("d"), 100), func(in *storage.PutObjectInput) {
		in.SSEAlgorithm = sse.AlgorithmAES256
	})
}

func TestCASScrubberRejectsMissingOrConflictingEncryptedBlobMetadata(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0, storagetest.WithEphemeralKeyRing())
	mustCreateCASBucket(t, env, "scrub-xor", 0, 0)
	env.act.MustPut("scrub-xor", "k.bin", bytes.Repeat([]byte("s"), 32), func(in *storage.PutObjectInput) {
		in.SSEAlgorithm = sse.AlgorithmAES256
	})

	cands, err := env.backend.ListBlobsForScrub(env.Ctx, env.backend.BootWatermark().Add(1e15), nil, 0, false, 10)
	if err != nil || len(cands) != 1 || cands[0].WrappedDEK == nil || *cands[0].WrappedDEK == "" {
		t.Fatalf("ListBlobsForScrub = (%+v, %v)", cands, err)
	}

	missingBoth := cands[0]
	missingBoth.WrappedDEK, missingBoth.SSECustomerKeyMD5 = nil, nil
	if res, err := env.backend.VerifyBlobForScrub(env.Ctx, missingBoth, nil); err != nil || res.Outcome != cas.ScrubOutcomeCorrupted {
		t.Fatalf("missing both metadata = (%+v, %v), want corrupted", res, err)
	}

	conflicting := cands[0]
	conflicting.UpdatedAt = time.Time{}
	fakeMD5 := "1B2M2Y8AsgTpgAmY7PhCfg=="
	conflicting.SSECustomerKeyMD5 = &fakeMD5
	if res, err := env.backend.VerifyBlobForScrub(env.Ctx, conflicting, nil); err != nil || res.Outcome != cas.ScrubOutcomeCorrupted {
		t.Fatalf("conflicting metadata = (%+v, %v), want corrupted", res, err)
	}
}

func TestCASScrubberWrongKeyIsUnverifiableNotCorruptedAndDetectsRealBitRot(t *testing.T) {
	t.Parallel()
	key1 := "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	keyWrong := "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 32))

	kr1, _ := sse.NewKeyRing(true, key1)
	krWrong, _ := sse.NewKeyRing(true, keyWrong)
	krDisabled, _ := sse.NewKeyRing(false, "")

	env := newCASEnv(t, true, 0, storagetest.WithKeyRing(kr1))
	mustCreateCASBucket(t, env, "scrub-key", 0, 0)
	env.act.MustPut("scrub-key", "doc.bin", bytes.Repeat([]byte("recoverable-secret-"), 64), func(in *storage.PutObjectInput) {
		in.SSEAlgorithm = sse.AlgorithmAES256
	})

	// Wrong or disabled keyring yields ScrubOutcomeUnverifiable with zero DB mutation.
	for _, kr := range []*sse.KeyRing{krWrong, krDisabled} {
		beBad, err := cas.New(cas.Config{Dirs: env.Dirs, Gate: env.Gate, Quota: env.Quota, DevMode: true, KeyRing: kr})
		if err != nil {
			t.Fatalf("cas.New: %v", err)
		}
		cands, err := beBad.ListBlobsForScrub(env.Ctx, beBad.BootWatermark().Add(time.Hour), nil, 0, false, 10)
		if err != nil || len(cands) != 1 {
			t.Fatalf("ListBlobsForScrub = (%d, %v)", len(cands), err)
		}
		if res, err := beBad.VerifyBlobForScrub(env.Ctx, cands[0], nil); err != nil || res.Outcome != cas.ScrubOutcomeUnverifiable {
			t.Fatalf("VerifyBlobForScrub = (%+v, %v), want unverifiable", res, err)
		}
		row, err := db.SelectOne[struct {
			CorruptedAt    *time.Time `db:"corrupted_at"`
			LastVerifiedAt *time.Time `db:"last_verified_at"`
		}](env.Ctx, `SELECT corrupted_at, last_verified_at FROM blobs WHERE id = ?`, cands[0].ID)
		if err != nil || row.CorruptedAt != nil || row.LastVerifiedAt != nil {
			t.Fatalf("unexpected DB mutation: row=%+v err=%v", row, err)
		}
	}

	// Transient pace I/O error propagates without flagging corrupted_at.
	cands, _ := env.backend.ListBlobsForScrub(env.Ctx, env.backend.BootWatermark().Add(time.Hour), nil, 0, false, 10)
	ioBoom := errors.New("simulated transient EIO")
	_, err := env.backend.VerifyBlobForScrub(env.Ctx, cands[0], func(context.Context, int64) error { return ioBoom })
	storagetest.AssertErrIs(t, err, ioBoom, "transient pace I/O error")

	// Real disk bit-rot under wrong master key is still caught via ciphertext SHA-256.
	blobPath := filepath.Join(env.Dirs.CASBlobsDir(), filepath.FromSlash(cands[0].StorageKey))
	_ = os.Chmod(blobPath, 0o600)
	raw, _ := os.ReadFile(blobPath)
	raw[0] ^= 0xff
	if err := os.WriteFile(blobPath, raw, 0o600); err != nil {
		t.Fatalf("corrupt blob: %v", err)
	}
	beWrong, _ := cas.New(cas.Config{Dirs: env.Dirs, Gate: env.Gate, Quota: env.Quota, DevMode: true, KeyRing: krWrong})
	if res, err := beWrong.VerifyBlobForScrub(env.Ctx, cands[0], nil); err != nil || res.Outcome != cas.ScrubOutcomeCorrupted {
		t.Fatalf("bit-rot under wrong key = (%+v, %v), want corrupted", res, err)
	}
}

func TestCASOpenRangeRejectsConflictingSSEMetadataAndAllowsZeroByteWithoutKeyRing(t *testing.T) {
	t.Parallel()
	env := newCASEnv(t, true, 0, storagetest.WithEphemeralKeyRing())
	mustCreateCASBucket(t, env, "edge-sse", 0, 0)

	env.act.MustPut("edge-sse", "empty.bin", nil, func(in *storage.PutObjectInput) { in.SSEAlgorithm = sse.AlgorithmAES256 })
	env.act.MustPut("edge-sse", "nonempty.bin", bytes.Repeat([]byte("x"), 16), func(in *storage.PutObjectInput) { in.SSEAlgorithm = sse.AlgorithmAES256 })

	cands, err := env.backend.ListBlobsForScrub(env.Ctx, env.backend.BootWatermark().Add(time.Hour), nil, 0, false, 10)
	if err != nil {
		t.Fatalf("ListBlobsForScrub: %v", err)
	}
	var encCand cas.ScrubBlobCandidate
	for _, c := range cands {
		if c.Encoding == sse.EncodingAES256GCMv1 {
			encCand = c
			break
		}
	}

	fakeMD5 := "1B2M2Y8AsgTpgAmY7PhCfg=="
	_, openErr := env.backend.OpenRange(env.Ctx, storage.Blob{
		ID: encCand.ID, SHA256: encCand.SHA256, Size: encCand.Size, StoredSize: encCand.StoredSize,
		Encoding: storage.BlobEncoding(encCand.Encoding), StorageKey: encCand.StorageKey,
		WrappedDEK: encCand.WrappedDEK, ChunkSize: encCand.ChunkSize, NoncePrefix: encCand.NoncePrefix,
		SSECustomerKeyMD5: &fakeMD5,
	}, 0, encCand.Size)
	storagetest.AssertErrIs(t, openErr, storage.ErrCorruptedObject, "OpenRange conflicting SSE metadata")

	// Disabled keyring still reads 0-byte SSE-S3 object, while failing closed on non-empty SSE-S3.
	krDisabled, _ := sse.NewKeyRing(false, "")
	beNoKey, err := cas.New(cas.Config{Dirs: env.Dirs, Gate: env.Gate, Quota: env.Quota, DevMode: true, KeyRing: krDisabled})
	if err != nil {
		t.Fatalf("cas.New(disabled): %v", err)
	}
	noKeyAct := storagetest.NewActions(t, env.Ctx, beNoKey)
	if head := noKeyAct.MustHead("edge-sse", "empty.bin"); head.SSEAlgorithm != sse.AlgorithmAES256 {
		t.Fatalf("HeadObject 0-byte SSEAlgorithm = %q", head.SSEAlgorithm)
	}
	if got, _ := noKeyAct.MustGet("edge-sse", "empty.bin"); len(got) != 0 {
		t.Fatalf("GetObject 0-byte len = %d", len(got))
	}
	if _, err := beNoKey.ListObjectParts(env.Ctx, storage.ListObjectPartsInput{Bucket: "edge-sse", Key: "empty.bin"}); err != nil {
		t.Fatalf("ListObjectParts 0-byte: %v", err)
	}
	_, err = beNoKey.HeadObject(env.Ctx, storage.HeadObjectInput{Bucket: "edge-sse", Key: "nonempty.bin"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "HeadObject non-empty without keyring")

	// Corrupt envelope metadata pointing at raw blob must still fail closed without keyring.
	if _, err := db.Exec(env.Ctx, `UPDATE blobs SET encoding = 'raw', wrapped_dek = NULL, nonce_prefix = NULL WHERE id = ?`, encCand.ID); err != nil {
		t.Fatalf("corrupt blob metadata: %v", err)
	}
	_, err = beNoKey.GetObject(env.Ctx, storage.GetObjectInput{Bucket: "edge-sse", Key: "nonempty.bin"})
	storagetest.AssertErrIs(t, err, storage.ErrCorruptedObject, "GetObject missing envelope")
}

func TestCASRotationDoesNotInvalidateInFlightScrubVerification(t *testing.T) {
	t.Parallel()
	key1 := "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x21}, 32))
	key2 := "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))

	kr1, _ := sse.NewKeyRing(true, key1)
	env := newCASEnv(t, true, 0, storagetest.WithKeyRing(kr1))
	mustCreateCASBucket(t, env, "scrub-rot", 0, 0)
	env.act.MustPut("scrub-rot", "live.bin", bytes.Repeat([]byte("r"), 64), func(in *storage.PutObjectInput) {
		in.SSEAlgorithm = sse.AlgorithmAES256
	})

	krRot, _ := sse.NewKeyRing(true, key2, key1)
	credRot, _ := s3auth.NewSecretCodec(true, key2, key1)
	beRot, _ := cas.New(cas.Config{Dirs: env.Dirs, Gate: env.Gate, Quota: env.Quota, DevMode: true, KeyRing: krRot})

	cands, err := beRot.ListBlobsForScrub(env.Ctx, beRot.BootWatermark().Add(time.Hour), nil, 0, false, 10)
	if err != nil || len(cands) != 1 {
		t.Fatalf("ListBlobsForScrub = (%d, %v)", len(cands), err)
	}
	rotRes, err := sse.RotateDatabaseKeys(env.Ctx, env.Gate, krRot, credRot, 16)
	if err != nil || rotRes.RewrappedBlobs != 1 {
		t.Fatalf("RotateDatabaseKeys = (%+v, %v)", rotRes, err)
	}
	if res, err := beRot.VerifyBlobForScrub(env.Ctx, cands[0], nil); err != nil || res.Outcome != cas.ScrubOutcomeValid {
		t.Fatalf("VerifyBlobForScrub after rotation = (%+v, %v), want valid", res, err)
	}
}
