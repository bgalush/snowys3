package filetree

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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

func TestHelperProcess(t *testing.T) {
	if os.Getenv(ftCrashHelperEnv) != "1" {
		return
	}
	dataDir := os.Getenv(ftCrashDirEnv)
	key := os.Getenv(ftCrashKeyEnv)
	if dataDir == "" || key == "" {
		os.Exit(2)
	}

	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		fmt.Fprintf(os.Stderr, "layout.Resolve: %v\n", err)
		os.Exit(2)
	}
	conn, err := db.Open(db.Config{URL: testutil.SQLiteURL(dirs.DBPath())}, sqlite.Driver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "db.Open: %v\n", err)
		os.Exit(2)
	}
	defer func() { _ = conn.Close() }()

	ctx := conn.Context(context.Background())
	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})
	fb, err := New(Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "filetree.New: %v\n", err)
		os.Exit(2)
	}

	r := &blockingCrashReader{
		payload: []byte(strings.Repeat("staged-filetree-crash-payload!", 2500)),
	}
	_, _ = fb.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "crash-ft",
		Key:           key,
		ContentLength: -1,
		Body:          r,
	})
	os.Exit(0)
}

func spawnAndKillFiletreePut(t *testing.T, dataDir, key string) {
	t.Helper()

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(),
		ftCrashHelperEnv+"=1",
		ftCrashDirEnv+"="+dataDir,
		ftCrashKeyEnv+"="+key,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	defer func() { _ = stdin.Close() }()

	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}

	readyCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "READY" {
				readyCh <- nil
				return
			}
		}
		if err := sc.Err(); err != nil {
			readyCh <- err
			return
		}
		readyCh <- errors.New("child exited before printing READY")
	}()

	select {
	case err := <-readyCh:
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("wait for child READY(%s): %v", key, err)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for filetree crash helper(%s) READY", key)
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("cmd.Process.Kill(%s): %v", key, err)
	}
	_ = cmd.Wait()
}

func TestFiletreeMidWriteSIGKILLRecovery(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	// 1. Seed an existing filetree object and close DB cleanly.
	testutil.SeedSQLiteDB(t, dirs.DBPath())
	originalData := "original-filetree-intact-bytes"
	{
		conn, err := db.Open(db.Config{URL: testutil.SQLiteURL(dirs.DBPath())}, sqlite.Driver)
		if err != nil {
			t.Fatalf("db.Open(seed): %v", err)
		}
		ctx := conn.Context(context.Background())
		gate := sqlitex.NewWriterGate()
		qm := quota.NewManager(quota.Config{
			DBDir:      dirs.DBDir,
			CASDir:     dirs.CASDir,
			BucketsDir: dirs.BucketsDir,
		})
		fb, err := New(Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
		if err != nil {
			_ = conn.Close()
			t.Fatalf("filetree.New(seed): %v", err)
		}
		if _, err := fb.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "crash-ft",
			StorageType: storage.StorageFiletree,
		}); err != nil {
			_ = conn.Close()
			t.Fatalf("CreateBucket: %v", err)
		}
		if _, err := fb.PutObject(ctx, storage.PutObjectInput{
			Bucket:        "crash-ft",
			Key:           "docs/existing.txt",
			ContentLength: int64(len(originalData)),
			Body:          strings.NewReader(originalData),
		}); err != nil {
			_ = conn.Close()
			t.Fatalf("PutObject(existing.txt): %v", err)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("conn.Close(seed): %v", err)
		}
	}

	// 2. SIGKILL mid-overwrite of docs/existing.txt and mid-create of docs/partial.bin.
	spawnAndKillFiletreePut(t, dirs.DataDir, "docs/existing.txt")
	spawnAndKillFiletreePut(t, dirs.DataDir, "docs/partial.bin")

	bucketRoot := filepath.Join(dirs.BucketsDir, "crash-ft")
	// Existing file on disk MUST remain completely untouched.
	diskExisting, err := os.ReadFile(filepath.Join(bucketRoot, "docs", "existing.txt"))
	if err != nil {
		t.Fatalf("ReadFile(existing.txt): %v", err)
	}
	if string(diskExisting) != originalData {
		t.Fatalf("existing.txt on disk = %q, want %q", string(diskExisting), originalData)
	}
	// Interrupted new key MUST NOT be visible at the target path.
	if _, err := os.Stat(filepath.Join(bucketRoot, "docs", "partial.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial.bin stat err = %v, want os.ErrNotExist", err)
	}
	// Orphaned staging files exist under .snowy-staging/.
	stagingDir := filepath.Join(bucketRoot, stagingDirName)
	stagedBefore, err := os.ReadDir(stagingDir)
	if err != nil {
		t.Fatalf("ReadDir(.snowy-staging): %v", err)
	}
	if len(stagedBefore) < 2 {
		t.Fatalf("expected >= 2 staged temp files after 2 SIGKILLs, got %d", len(stagedBefore))
	}

	// 3. Reboot filetree backend, run staging orphan sweep, and verify full cleanliness.
	conn, err := db.Open(db.Config{URL: testutil.SQLiteURL(dirs.DBPath())}, sqlite.Driver)
	if err != nil {
		t.Fatalf("db.Open(recover): %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ctx := conn.Context(context.Background())
	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})
	fb, err := New(Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("filetree.New(recover): %v", err)
	}

	sweepRes, err := fb.SweepStagingOrphans(ctx, time.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("SweepStagingOrphans: %v", err)
	}
	if sweepRes.FilesRemoved < 2 {
		t.Fatalf("FilesRemoved = %d, want >= 2", sweepRes.FilesRemoved)
	}

	stagedAfter, err := os.ReadDir(stagingDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadDir(.snowy-staging after sweep): %v", err)
	}
	if len(stagedAfter) != 0 {
		t.Fatalf("expected 0 staged files after sweep, got %d", len(stagedAfter))
	}

	// Verify GetObject and bucket quota counters remain exact.
	out, err := fb.GetObject(ctx, storage.GetObjectInput{Bucket: "crash-ft", Key: "docs/existing.txt"})
	if err != nil {
		t.Fatalf("GetObject(existing.txt): %v", err)
	}
	got, err := io.ReadAll(out.Body)
	_ = out.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll(existing.txt): %v", err)
	}
	if string(got) != originalData {
		t.Fatalf("GetObject(existing.txt) = %q, want %q", string(got), originalData)
	}
	if _, err := fb.GetObject(ctx, storage.GetObjectInput{Bucket: "crash-ft", Key: "docs/partial.bin"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("GetObject(partial.bin) err = %v, want ErrNoSuchKey", err)
	}

	bkt, err := fb.GetBucket(ctx, "crash-ft")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bkt.ObjectCount != 1 || bkt.LogicalBytes != int64(len(originalData)) {
		t.Fatalf("bucket counters = (count=%d, bytes=%d), want (1, %d)",
			bkt.ObjectCount, bkt.LogicalBytes, len(originalData))
	}
}
