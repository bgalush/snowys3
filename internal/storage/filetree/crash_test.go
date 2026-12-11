package filetree

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
	"github.com/bgalush/snowys3/internal/testutil"
)

const (
	ftCrashHelperEnv = "GO_WANT_FILETREE_CRASH_HELPER"
	ftCrashDirEnv    = "FT_CRASH_DATA_DIR"
	ftCrashKeyEnv    = "FT_CRASH_KEY"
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

func openFiletreeCrashBackend(dirs layout.Dirs) (*db.DB, context.Context, *FiletreeBackend, error) {
	conn, err := db.Open(db.Config{URL: testutil.SQLiteURL(dirs.DBPath())}, sqlite.Driver)
	if err != nil {
		return nil, nil, nil, err
	}
	ctx := conn.Context(context.Background())
	qm := quota.NewManager(quota.Config{DBDir: dirs.DBDir, CASDir: dirs.CASDir, BucketsDir: dirs.BucketsDir})
	fb, err := New(Config{Dirs: dirs, Gate: sqlitex.NewWriterGate(), Quota: qm, DevMode: true})
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	return conn, ctx, fb, nil
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv(ftCrashHelperEnv) != "1" {
		return
	}
	dataDir, key := os.Getenv(ftCrashDirEnv), os.Getenv(ftCrashKeyEnv)
	if dataDir == "" || key == "" {
		os.Exit(2)
	}
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		fmt.Fprintf(os.Stderr, "layout.Resolve: %v\n", err)
		os.Exit(2)
	}
	conn, ctx, fb, err := openFiletreeCrashBackend(dirs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openFiletreeCrashBackend: %v\n", err)
		os.Exit(2)
	}
	defer func() { _ = conn.Close() }()

	r := &blockingCrashReader{payload: []byte(strings.Repeat("staged-filetree-crash-payload!", 2500))}
	_, _ = fb.PutObject(ctx, storage.PutObjectInput{
		Bucket: "crash-ft", Key: key, ContentLength: -1, Body: r,
	})
	os.Exit(0)
}

func TestFiletreeMidWriteSIGKILLRecovery(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}
	testutil.SeedSQLiteDB(t, dirs.DBPath())

	const originalData = "original-filetree-intact-bytes"
	originalETag := seedFiletreeCrashBucket(t, dirs, originalData)

	// SIGKILL mid-overwrite of docs/existing.txt AND mid-create of docs/partial.bin.
	for _, key := range []string{"docs/existing.txt", "docs/partial.bin"} {
		testutil.SpawnAndKillAtReady(t, "TestHelperProcess", []string{
			ftCrashHelperEnv + "=1",
			ftCrashDirEnv + "=" + dirs.DataDir,
			ftCrashKeyEnv + "=" + key,
		}, 15*time.Second)
	}

	assertFiletreeDiskStateBeforeSweep(t, dirs, originalData)
	assertFiletreeRecoveryClean(t, dirs, originalData, originalETag)
}

func seedFiletreeCrashBucket(t *testing.T, dirs layout.Dirs, originalData string) string {
	t.Helper()
	conn, ctx, fb, err := openFiletreeCrashBackend(dirs)
	if err != nil {
		t.Fatalf("openFiletreeCrashBackend(seed): %v", err)
	}
	act := storagetest.NewActions(t, ctx, fb)
	act.MustCreateBucket("crash-ft", storage.StorageFiletree)
	obj := act.MustPut("crash-ft", "docs/existing.txt", []byte(originalData))
	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close(seed): %v", err)
	}
	return obj.ETag
}

func assertFiletreeDiskStateBeforeSweep(t *testing.T, dirs layout.Dirs, originalData string) {
	t.Helper()
	bucketRoot := filepath.Join(dirs.BucketsDir, "crash-ft")
	if diskExisting, err := os.ReadFile(filepath.Join(bucketRoot, "docs", "existing.txt")); err != nil || string(diskExisting) != originalData {
		t.Fatalf("existing.txt on disk = (%q, %v), want %q", diskExisting, err, originalData)
	}
	if _, err := os.Stat(filepath.Join(bucketRoot, "docs", "partial.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial.bin stat err = %v, want os.ErrNotExist", err)
	}
	staged, err := os.ReadDir(filepath.Join(bucketRoot, stagingDirName))
	if err != nil || len(staged) < 2 {
		t.Fatalf("expected >= 2 staged temp files after 2 SIGKILLs, got %d (err=%v)", len(staged), err)
	}
}

func assertFiletreeRecoveryClean(t *testing.T, dirs layout.Dirs, originalData, originalETag string) {
	t.Helper()
	conn, ctx, fb, err := openFiletreeCrashBackend(dirs)
	if err != nil {
		t.Fatalf("openFiletreeCrashBackend(recover): %v", err)
	}
	defer func() { _ = conn.Close() }()

	sweepRes, err := fb.SweepStagingOrphans(ctx, time.Now().Add(time.Second))
	if err != nil || sweepRes.FilesRemoved < 2 {
		t.Fatalf("SweepStagingOrphans = (%+v, %v), want FilesRemoved >= 2", sweepRes, err)
	}
	assertStagingClean(t, filepath.Join(dirs.BucketsDir, "crash-ft"))

	act := storagetest.NewActions(t, ctx, fb)
	got, out := act.MustGet("crash-ft", "docs/existing.txt")
	if string(got) != originalData || out.Object.ETag != originalETag {
		t.Fatalf("existing.txt = (%q, etag=%q), want (%q, %q)", got, out.Object.ETag, originalData, originalETag)
	}
	_, err = fb.GetObject(ctx, storage.GetObjectInput{Bucket: "crash-ft", Key: "docs/partial.bin"})
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchKey, "partial.bin absent")

	bkt, err := fb.GetBucket(ctx, "crash-ft")
	if err != nil || bkt.ObjectCount != 1 || bkt.LogicalBytes != int64(len(originalData)) {
		t.Fatalf("bucket counters = (%d, %d, err=%v), want (1, %d)", bkt.ObjectCount, bkt.LogicalBytes, err, len(originalData))
	}
}
