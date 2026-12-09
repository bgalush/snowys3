package cas_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

func newEncryptedTestEnv(t *testing.T, quotaCfg *quota.Config) *testEnv {
	t.Helper()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())
	if err := app.Call(ctx, console.New(nil, io.Discard, io.Discard), "migrate", "--force"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	gate := sqlitex.NewWriterGate()

	cfg := quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	}
	if quotaCfg != nil {
		cfg = *quotaCfg
		if cfg.DBDir == "" {
			cfg.DBDir = dirs.DBDir
		}
		if cfg.CASDir == "" {
			cfg.CASDir = dirs.CASDir
		}
		if cfg.BucketsDir == "" {
			cfg.BucketsDir = dirs.BucketsDir
		}
	}
	qm := quota.NewManager(cfg)

	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("sse.NewEphemeralKeyRing: %v", err)
	}
	be, err := cas.New(cas.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
		KeyRing: kr,
	})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	return &testEnv{
		ctx:     ctx,
		dirs:    dirs,
		gate:    gate,
		quota:   qm,
		backend: be,
	}
}

func TestCASEncryptedDiskQuotaAccountsCiphertextOverhead(t *testing.T) {
	t.Parallel()

	// DiskMaxBytes = 110: 100B plaintext encrypts to 116B (> 110B), 94B plaintext encrypts to 110B (== 110B).
	env := newEncryptedTestEnv(t, &quota.Config{DiskMaxBytes: 110})
	mustCreateBucket(t, env, "enc-q", 100, 0)

	// 1. Known-length 100B SSE-S3 (116B ciphertext > 110B disk cap) MUST fail ErrQuotaExceeded.
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "enc-q",
		Key:           "known-over.bin",
		ContentLength: 100,
		Body:          bytes.NewReader(bytes.Repeat([]byte("a"), 100)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("known-length encrypted PutObject over DiskMaxBytes err = %v, want ErrQuotaExceeded", err)
	}

	// 2. Unknown-length 100B SSE-S3 (116B ciphertext > 110B disk cap) MUST fail ErrQuotaExceeded.
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "enc-q",
		Key:           "stream-over.bin",
		ContentLength: -1,
		Body:          bytes.NewReader(bytes.Repeat([]byte("b"), 100)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("unknown-length encrypted PutObject over DiskMaxBytes err = %v, want ErrQuotaExceeded", err)
	}

	// 3. Unknown-length 94B SSE-S3 (110B ciphertext == 110B disk cap) succeeds!
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "enc-q",
		Key:           "exact-fit.bin",
		ContentLength: -1,
		Body:          bytes.NewReader(bytes.Repeat([]byte("c"), 94)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("unknown-length 94B encrypted PutObject at exact 110B disk cap: %v", err)
	}

	bkt, err := env.backend.GetBucket(env.ctx, "enc-q")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bkt.LogicalBytes != 94 {
		t.Fatalf("bucket LogicalBytes = %d, want 94 (plaintext)", bkt.LogicalBytes)
	}

	// 4. Bucket logical quota stays on plaintext bytes: with generous DiskMaxBytes, 100B plaintext fits MaxBytes=100.
	env2 := newEncryptedTestEnv(t, &quota.Config{DiskMaxBytes: 1000})
	mustCreateBucket(t, env2, "logical-q", 100, 0)
	if _, err := env2.backend.PutObject(env2.ctx, storage.PutObjectInput{
		Bucket:        "logical-q",
		Key:           "fit-logical.bin",
		ContentLength: 100,
		Body:          bytes.NewReader(bytes.Repeat([]byte("d"), 100)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("100B SSE-S3 inside 100B bucket logical quota: %v", err)
	}
}

func TestCASScrubberRejectsMissingOrConflictingEncryptedBlobMetadata(t *testing.T) {
	t.Parallel()

	env := newEncryptedTestEnv(t, nil)
	mustCreateBucket(t, env, "scrub-xor", 0, 0)

	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "scrub-xor",
		Key:           "k.bin",
		ContentLength: 32,
		Body:          bytes.NewReader(bytes.Repeat([]byte("s"), 32)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	candidates, err := env.backend.ListBlobsForScrub(env.ctx, env.backend.BootWatermark().Add(1e15), nil, 0, false, 10)
	if err != nil || len(candidates) != 1 {
		t.Fatalf("ListBlobsForScrub = %d, err=%v", len(candidates), err)
	}
	orig := candidates[0]
	if orig.WrappedDEK == nil || *orig.WrappedDEK == "" {
		t.Fatalf("expected non-empty wrapped_dek on SSE-S3 blob")
	}

	// Case 1: Missing BOTH wrapped_dek and sse_customer_key_md5 -> ScrubOutcomeCorrupted.
	missingBoth := orig
	missingBoth.WrappedDEK = nil
	missingBoth.SSECustomerKeyMD5 = nil
	res1, err := env.backend.VerifyBlobForScrub(env.ctx, missingBoth, nil)
	if err != nil || res1.Outcome != cas.ScrubOutcomeCorrupted {
		t.Fatalf("missing both metadata scrub = %+v, err=%v; want ScrubOutcomeCorrupted", res1, err)
	}

	// Case 2: BOTH wrapped_dek and sse_customer_key_md5 populated -> ScrubOutcomeCorrupted.
	conflicting := orig
	conflicting.UpdatedAt = time.Time{} // refresh optimistic lock snapshot after Case 1 update
	fakeMD5 := "1B2M2Y8AsgTpgAmY7PhCfg=="
	conflicting.SSECustomerKeyMD5 = &fakeMD5
	res2, err := env.backend.VerifyBlobForScrub(env.ctx, conflicting, nil)
	if err != nil || res2.Outcome != cas.ScrubOutcomeCorrupted {
		t.Fatalf("conflicting metadata scrub = %+v, err=%v; want ScrubOutcomeCorrupted", res2, err)
	}
}

func TestCASScrubberWrongKeyIsUnverifiableNotCorruptedAndDetectsRealBitRot(t *testing.T) {
	t.Parallel()

	key1 := "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	keyWrong := "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 32))

	env := newEncryptedTestEnv(t, nil)
	kr1, err := sse.NewKeyRing(true, key1)
	if err != nil {
		t.Fatalf("NewKeyRing(key1): %v", err)
	}
	beGood, err := cas.New(cas.Config{Dirs: env.dirs, Gate: env.gate, Quota: env.quota, DevMode: true, KeyRing: kr1})
	if err != nil {
		t.Fatalf("cas.New(key1): %v", err)
	}
	if _, err := beGood.CreateBucket(env.ctx, storage.CreateBucketInput{Name: "scrub-key"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	payload := bytes.Repeat([]byte("recoverable-secret-payload-"), 128)
	if _, err := beGood.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "scrub-key",
		Key:           "doc.bin",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	// Simulate operator restarting with wrong master key (or disabled keyring).
	krWrong, _ := sse.NewKeyRing(true, keyWrong)
	krDisabled, _ := sse.NewKeyRing(false, "")
	for _, tc := range []struct {
		name string
		kr   *sse.KeyRing
	}{
		{"wrong_key", krWrong},
		{"no_key", krDisabled},
	} {
		beBad, err := cas.New(cas.Config{Dirs: env.dirs, Gate: env.gate, Quota: env.quota, DevMode: true, KeyRing: tc.kr})
		if err != nil {
			t.Fatalf("cas.New(%s): %v", tc.name, err)
		}
		cands, err := beBad.ListBlobsForScrub(env.ctx, beBad.BootWatermark().Add(time.Hour), nil, 0, false, 10)
		if err != nil || len(cands) != 1 {
			t.Fatalf("%s ListBlobsForScrub = (%d, %v)", tc.name, len(cands), err)
		}
		res, err := beBad.VerifyBlobForScrub(env.ctx, cands[0], nil)
		if err != nil {
			t.Fatalf("%s VerifyBlobForScrub err = %v", tc.name, err)
		}
		if res.Outcome != cas.ScrubOutcomeUnverifiable {
			t.Fatalf("%s VerifyBlobForScrub outcome = %q, want %q (reason=%q)", tc.name, res.Outcome, cas.ScrubOutcomeUnverifiable, res.Reason)
		}
		// Must NOT write blobs.corrupted_at or advance last_verified_at!
		row, err := db.SelectOne[struct {
			CorruptedAt    *time.Time `db:"corrupted_at"`
			LastVerifiedAt *time.Time `db:"last_verified_at"`
		}](env.ctx, `SELECT corrupted_at, last_verified_at FROM blobs WHERE id = ?`, cands[0].ID)
		if err != nil {
			t.Fatalf("%s select blob: %v", tc.name, err)
		}
		if row.CorruptedAt != nil || row.LastVerifiedAt != nil {
			t.Fatalf("%s must not write corrupted_at/last_verified_at, got (%v, %v)", tc.name, row.CorruptedAt, row.LastVerifiedAt)
		}
	}

	// Once operator fixes key config, object is IMMEDIATELY readable without waiting for next scrub pass!
	out, err := beGood.GetObject(env.ctx, storage.GetObjectInput{Bucket: "scrub-key", Key: "doc.bin"})
	if err != nil {
		t.Fatalf("GetObject after fixing key config: %v", err)
	}
	got, _ := io.ReadAll(out.Body)
	_ = out.Body.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("GetObject payload mismatch after fixing key config")
	}

	// Transient pace/I/O error during SSE-S3 scrub MUST propagate error without setting corrupted_at (Finding #7).
	cands, _ := beGood.ListBlobsForScrub(env.ctx, beGood.BootWatermark().Add(time.Hour), nil, 0, false, 10)
	ioBoom := errors.New("simulated transient EIO")
	_, scrubErr := beGood.VerifyBlobForScrub(env.ctx, cands[0], func(_ context.Context, _ int64) error {
		return ioBoom
	})
	if !errors.Is(scrubErr, ioBoom) {
		t.Fatalf("VerifyBlobForScrub transient I/O err = %v, want %v", scrubErr, ioBoom)
	}
	corruptedAt, _ := db.SelectOne[*time.Time](env.ctx, `SELECT corrupted_at FROM blobs WHERE id = ?`, cands[0].ID)
	if corruptedAt != nil {
		t.Fatalf("transient I/O error set blobs.corrupted_at = %v, want nil", corruptedAt)
	}

	// Real disk bit-rot under wrong master key IS still caught via ciphertext SHA-256!
	beWrong, _ := cas.New(cas.Config{Dirs: env.dirs, Gate: env.gate, Quota: env.quota, DevMode: true, KeyRing: krWrong})
	blobPath := filepath.Join(env.dirs.CASBlobsDir(), filepath.FromSlash(cands[0].StorageKey))
	_ = os.Chmod(blobPath, 0o600)
	rawDisk, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("ReadFile blob: %v", err)
	}
	rawDisk[0] ^= 0xff
	if err := os.WriteFile(blobPath, rawDisk, 0o600); err != nil {
		t.Fatalf("corrupt blob file: %v", err)
	}
	resRot, err := beWrong.VerifyBlobForScrub(env.ctx, cands[0], nil)
	if err != nil || resRot.Outcome != cas.ScrubOutcomeCorrupted {
		t.Fatalf("bit-rot under wrong key = (%+v, %v), want ScrubOutcomeCorrupted", resRot, err)
	}
}

func TestCASOpenRangeRejectsConflictingSSEMetadataAndAllowsZeroByteWithoutKeyRing(t *testing.T) {
	t.Parallel()

	env := newEncryptedTestEnv(t, nil)
	mustCreateBucket(t, env, "edge-sse", 0, 0)

	// 1. Upload a 0-byte SSE-S3 object and a non-empty SSE-S3 object.
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "edge-sse",
		Key:           "empty.bin",
		ContentLength: 0,
		Body:          bytes.NewReader(nil),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject 0-byte SSE-S3: %v", err)
	}
	if _, err := env.backend.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "edge-sse",
		Key:           "nonempty.bin",
		ContentLength: 16,
		Body:          bytes.NewReader(bytes.Repeat([]byte("x"), 16)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject 16-byte SSE-S3: %v", err)
	}

	// Finding #8: OpenRange must reject blob with BOTH wrapped_dek and sse_customer_key_md5 populated.
	cands, err := env.backend.ListBlobsForScrub(env.ctx, env.backend.BootWatermark().Add(time.Hour), nil, 0, false, 10)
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
	_, openErr := env.backend.OpenRange(env.ctx, storage.Blob{
		ID:                encCand.ID,
		SHA256:            encCand.SHA256,
		Size:              encCand.Size,
		StoredSize:        encCand.StoredSize,
		Encoding:          encCand.Encoding,
		StorageKey:        encCand.StorageKey,
		WrappedDEK:        encCand.WrappedDEK,
		ChunkSize:         encCand.ChunkSize,
		NoncePrefix:       encCand.NoncePrefix,
		SSECustomerKeyMD5: &fakeMD5,
	}, 0, encCand.Size)
	if !errors.Is(openErr, storage.ErrCorruptedObject) {
		t.Fatalf("OpenRange conflicting SSE metadata err = %v, want ErrCorruptedObject", openErr)
	}

	// Finding #9: Disabled keyring MUST still allow reading 0-byte SSE-S3 object across Get/Head/ListParts,
	// while non-empty SSE-S3 object still fails closed with ErrCorruptedObject.
	krDisabled, _ := sse.NewKeyRing(false, "")
	beNoKey, err := cas.New(cas.Config{Dirs: env.dirs, Gate: env.gate, Quota: env.quota, DevMode: true, KeyRing: krDisabled})
	if err != nil {
		t.Fatalf("cas.New(disabled): %v", err)
	}
	if headObj, err := beNoKey.HeadObject(env.ctx, storage.HeadObjectInput{Bucket: "edge-sse", Key: "empty.bin"}); err != nil || headObj.SSEAlgorithm != sse.AlgorithmAES256 {
		t.Fatalf("HeadObject 0-byte SSE-S3 without keyring = (%+v, %v)", headObj, err)
	}
	getOut, err := beNoKey.GetObject(env.ctx, storage.GetObjectInput{Bucket: "edge-sse", Key: "empty.bin"})
	if err != nil {
		t.Fatalf("GetObject 0-byte SSE-S3 without keyring: %v", err)
	}
	gotEmpty, _ := io.ReadAll(getOut.Body)
	_ = getOut.Body.Close()
	if len(gotEmpty) != 0 {
		t.Fatalf("GetObject 0-byte body len = %d, want 0", len(gotEmpty))
	}
	if _, err := beNoKey.ListObjectParts(env.ctx, storage.ListObjectPartsInput{Bucket: "edge-sse", Key: "empty.bin"}); err != nil {
		t.Fatalf("ListObjectParts 0-byte SSE-S3 without keyring: %v", err)
	}
	if _, err := beNoKey.HeadObject(env.ctx, storage.HeadObjectInput{Bucket: "edge-sse", Key: "nonempty.bin"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("HeadObject non-empty SSE-S3 without keyring err = %v, want ErrCorruptedObject", err)
	}

	// Non-empty SSE-S3 object with corrupt metadata pointing at a raw blob (no wrapped_dek)
	// must still fail closed when the keyring is unavailable.
	if _, err := db.Exec(env.ctx, `UPDATE blobs SET encoding = 'raw', wrapped_dek = NULL, nonce_prefix = NULL WHERE id = ?`, encCand.ID); err != nil {
		t.Fatalf("corrupt blob metadata: %v", err)
	}
	if _, err := beNoKey.HeadObject(env.ctx, storage.HeadObjectInput{Bucket: "edge-sse", Key: "nonempty.bin"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("HeadObject non-empty SSE-S3 with missing envelope err = %v, want ErrCorruptedObject", err)
	}
	if _, err := beNoKey.GetObject(env.ctx, storage.GetObjectInput{Bucket: "edge-sse", Key: "nonempty.bin"}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("GetObject non-empty SSE-S3 with missing envelope err = %v, want ErrCorruptedObject", err)
	}
}

func TestCASRotationDoesNotInvalidateInFlightScrubVerification(t *testing.T) {
	t.Parallel()

	key1 := "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x21}, 32))
	key2 := "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))

	env := newEncryptedTestEnv(t, nil)
	kr1, _ := sse.NewKeyRing(true, key1)
	be1, _ := cas.New(cas.Config{Dirs: env.dirs, Gate: env.gate, Quota: env.quota, DevMode: true, KeyRing: kr1})
	if _, err := be1.CreateBucket(env.ctx, storage.CreateBucketInput{Name: "scrub-rot"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := be1.PutObject(env.ctx, storage.PutObjectInput{
		Bucket:        "scrub-rot",
		Key:           "live.bin",
		ContentLength: 64,
		Body:          bytes.NewReader(bytes.Repeat([]byte("r"), 64)),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	krRot, _ := sse.NewKeyRing(true, key2, key1)
	credRot, _ := s3auth.NewSecretCodec(true, key2, key1)
	beRot, _ := cas.New(cas.Config{Dirs: env.dirs, Gate: env.gate, Quota: env.quota, DevMode: true, KeyRing: krRot})

	// Capture candidate BEFORE rotation (simulating an in-flight scrub sweep).
	cands, err := beRot.ListBlobsForScrub(env.ctx, beRot.BootWatermark().Add(time.Hour), nil, 0, false, 10)
	if err != nil || len(cands) != 1 {
		t.Fatalf("ListBlobsForScrub = (%d, %v)", len(cands), err)
	}

	// Run online rotation while the scrub candidate is in flight.
	rotRes, err := sse.RotateDatabaseKeys(env.ctx, env.gate, krRot, credRot, 16)
	if err != nil || rotRes.RewrappedBlobs != 1 {
		t.Fatalf("RotateDatabaseKeys = (%+v, %v), want RewrappedBlobs=1", rotRes, err)
	}

	// In-flight scrub verification MUST succeed as ScrubOutcomeValid (NOT ScrubOutcomeSkipped).
	res, err := beRot.VerifyBlobForScrub(env.ctx, cands[0], nil)
	if err != nil || res.Outcome != cas.ScrubOutcomeValid {
		t.Fatalf("VerifyBlobForScrub after concurrent rotation = (%+v, %v), want ScrubOutcomeValid", res, err)
	}
}
