package cas_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
	"github.com/bgalush/snowys3/internal/testutil"
)

const (
	casCrashHelperEnv = "GO_WANT_CAS_CRASH_HELPER"
	casCrashDirEnv    = "CAS_CRASH_DATA_DIR"
	casCrashKeyEnv    = "CAS_CRASH_TARGET_KEY"
)

type blockingCrashReader struct {
	payload  []byte
	offset   int
	signaled bool
}

func (r *blockingCrashReader) Read(p []byte) (int, error) {
	if r.offset < len(r.payload) {
		n := copy(p, r.payload[r.offset:])
		r.offset += n
		return n, nil
	}
	if !r.signaled {
		r.signaled = true
		_, _ = fmt.Fprintln(os.Stdout, "READY")
		_ = os.Stdout.Sync()
	}
	var buf [1]byte
	_, _ = os.Stdin.Read(buf[:])
	return 0, io.EOF
}

func openCASCrashBackend(dirs layout.Dirs) (*laravel.App, context.Context, *cas.Backend, error) {
	app, err := bootstrap.New(bootstrap.Config{
		Dev:     true,
		Storage: snowycfg.StorageConfig{DataDir: dirs.DataDir, SQLiteSyncOff: true},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	ctx := app.Context(context.Background())
	qm := quota.NewManager(quota.Config{DBDir: dirs.DBDir, CASDir: dirs.CASDir, BucketsDir: dirs.BucketsDir})
	be, err := cas.New(cas.Config{Dirs: dirs, Gate: sqlitex.NewWriterGate(), Quota: qm, DevMode: true})
	if err != nil {
		_ = app.Close()
		return nil, nil, nil, err
	}
	return app, ctx, be, nil
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv(casCrashHelperEnv) != "1" {
		return
	}
	dataDir := os.Getenv(casCrashDirEnv)
	if dataDir == "" {
		os.Exit(2)
	}
	targetKey := os.Getenv(casCrashKeyEnv)
	if targetKey == "" {
		targetKey = "interrupted.bin"
	}

	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		fmt.Fprintf(os.Stderr, "layout.Resolve: %v\n", err)
		os.Exit(2)
	}
	app, ctx, be, err := openCASCrashBackend(dirs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openCASCrashBackend: %v\n", err)
		os.Exit(2)
	}
	defer func() { _ = app.Close() }()

	// Stream 64 KiB into cas/staging/ and block mid-body waiting for SIGKILL.
	r := &blockingCrashReader{payload: []byte(strings.Repeat("staged-cas-crash-bytes!", 3000))}
	_, _ = be.PutObject(ctx, storage.PutObjectInput{
		Bucket: "crash-cas", Key: targetKey, ContentLength: -1, Body: r,
	})
	os.Exit(0)
}

func TestCasMidWriteSIGKILLRecovery(t *testing.T) {
	t.Parallel()

	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}
	testutil.SeedSQLiteDB(t, dirs.DBPath())

	const committedData = "committed-cas-payload-v1"
	committedETag := seedCASCrashBucket(t, dirs, committedData)

	// 1. SIGKILL mid-write on a brand-new key leaves staging orphan, swept cleanly on reboot.
	testutil.SpawnAndKillAtReady(t, "TestHelperProcess", []string{
		casCrashHelperEnv + "=1",
		casCrashDirEnv + "=" + dirs.DataDir,
		casCrashKeyEnv + "=interrupted.bin",
	}, 15*time.Second)
	assertCASRecoveryClean(t, dirs, committedData, committedETag, true)

	// 2. SIGKILL mid-overwrite of existing key preserves original bytes, ETag, and bucket quota.
	testutil.SpawnAndKillAtReady(t, "TestHelperProcess", []string{
		casCrashHelperEnv + "=1",
		casCrashDirEnv + "=" + dirs.DataDir,
		casCrashKeyEnv + "=committed.txt",
	}, 15*time.Second)
	assertCASRecoveryClean(t, dirs, committedData, committedETag, false)
}

func seedCASCrashBucket(t *testing.T, dirs layout.Dirs, committedData string) string {
	t.Helper()
	app, ctx, be, err := openCASCrashBackend(dirs)
	if err != nil {
		t.Fatalf("openCASCrashBackend(seed): %v", err)
	}
	act := storagetest.NewActions(t, ctx, be)
	act.MustCreateBucket("crash-cas", storage.StorageCAS)
	obj := act.MustPut("crash-cas", "committed.txt", []byte(committedData))
	if err := app.Close(); err != nil {
		t.Fatalf("app.Close(seed): %v", err)
	}
	return obj.ETag
}

func assertCASRecoveryClean(t *testing.T, dirs layout.Dirs, committedData, committedETag string, checkInterruptedAbsent bool) {
	t.Helper()
	stagedBefore, err := os.ReadDir(dirs.CASStagingDir())
	if err != nil || len(stagedBefore) == 0 {
		t.Fatalf("expected orphaned CAS staging temp file after SIGKILL, got %d (err=%v)", len(stagedBefore), err)
	}

	app, ctx, be, err := openCASCrashBackend(dirs)
	if err != nil {
		t.Fatalf("openCASCrashBackend(recover): %v", err)
	}
	defer func() { _ = app.Close() }()

	sweepRes, err := be.SweepOrphansBefore(ctx, time.Now().Add(time.Second))
	if err != nil || sweepRes.StagingFilesRemoved < 1 {
		t.Fatalf("SweepOrphansBefore = (%+v, %v), want StagingFilesRemoved >= 1", sweepRes, err)
	}
	assertStagingEmpty(t, dirs.CASStagingDir())

	act := storagetest.NewActions(t, ctx, be)
	got, out := act.MustGet("crash-cas", "committed.txt")
	if string(got) != committedData || out.Object.ETag != committedETag {
		t.Fatalf("committed.txt = (%q, etag=%q), want (%q, %q)", got, out.Object.ETag, committedData, committedETag)
	}
	if checkInterruptedAbsent {
		_, err = be.GetObject(ctx, storage.GetObjectInput{Bucket: "crash-cas", Key: "interrupted.bin"})
		storagetest.AssertErrIs(t, err, storage.ErrNoSuchKey, "interrupted.bin absent")
	}

	bkt, err := be.GetBucket(ctx, "crash-cas")
	if err != nil || bkt.ObjectCount != 1 || bkt.LogicalBytes != int64(len(committedData)) {
		t.Fatalf("bucket counters = (%d, %d, err=%v), want (1, %d)", bkt.ObjectCount, bkt.LogicalBytes, err, len(committedData))
	}
}
