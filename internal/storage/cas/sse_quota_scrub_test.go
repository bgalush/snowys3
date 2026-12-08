package cas_test

import (
	"bytes"
	"context"
	"errors"
	"io"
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
