package cas_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

const (
	casCrashHelperEnv = "GO_WANT_CAS_CRASH_HELPER"
	casCrashDirEnv    = "CAS_CRASH_DATA_DIR"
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
	// Block until the parent process terminates us with SIGKILL (or closes stdin).
	var buf [1]byte
	_, _ = os.Stdin.Read(buf[:])
	return 0, io.EOF
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv(casCrashHelperEnv) != "1" {
		return
	}
	dataDir := os.Getenv(casCrashDirEnv)
	if dataDir == "" {
		os.Exit(2)
	}

	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		fmt.Fprintf(os.Stderr, "layout.Resolve: %v\n", err)
		os.Exit(2)
	}
	app, err := bootstrap.New(bootstrap.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       dirs.DataDir,
			SQLiteSyncOff: true,
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap.New: %v\n", err)
		os.Exit(2)
	}
	defer func() { _ = app.Close() }()

	ctx := app.Context(context.Background())
	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})
	be, err := cas.New(cas.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "cas.New: %v\n", err)
		os.Exit(2)
	}

	// Stream 64 KiB into cas/staging/ and block mid-body waiting for SIGKILL.
	r := &blockingCrashReader{
		payload: []byte(strings.Repeat("staged-cas-crash-bytes!", 3000)),
	}
	_, _ = be.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "crash-cas",
		Key:           "interrupted.bin",
		ContentLength: -1,
		Body:          r,
	})
	os.Exit(0)
}

func TestCasMidWriteSIGKILLRecovery(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	// 1. Seed initial committed object and close DB cleanly before spawning child.
	testutil.SeedSQLiteDB(t, dirs.DBPath())
	committedData := "committed-cas-payload-v1"
	{
		app, err := bootstrap.New(bootstrap.Config{
			Dev: true,
			Storage: snowycfg.StorageConfig{
				DataDir:       dirs.DataDir,
				SQLiteSyncOff: true,
			},
		})
		if err != nil {
			t.Fatalf("bootstrap.New(seed): %v", err)
		}
		ctx := app.Context(context.Background())
		gate := sqlitex.NewWriterGate()
		qm := quota.NewManager(quota.Config{
			DBDir:      dirs.DBDir,
			CASDir:     dirs.CASDir,
			BucketsDir: dirs.BucketsDir,
		})
		be, err := cas.New(cas.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
		if err != nil {
			_ = app.Close()
			t.Fatalf("cas.New(seed): %v", err)
		}
		if _, err := be.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        "crash-cas",
			StorageType: storage.StorageCAS,
		}); err != nil {
			_ = app.Close()
			t.Fatalf("CreateBucket: %v", err)
		}
		if _, err := be.PutObject(ctx, storage.PutObjectInput{
			Bucket:        "crash-cas",
			Key:           "committed.txt",
			ContentLength: int64(len(committedData)),
			Body:          strings.NewReader(committedData),
		}); err != nil {
			_ = app.Close()
			t.Fatalf("PutObject(committed.txt): %v", err)
		}
		if err := app.Close(); err != nil {
			t.Fatalf("app.Close(seed): %v", err)
		}
	}

	// 2. Spawn subprocess streaming a CAS object into staging, wait for READY, then SIGKILL.
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(),
		casCrashHelperEnv+"=1",
		casCrashDirEnv+"="+dirs.DataDir,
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
			t.Fatalf("wait for child READY: %v", err)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("timed out waiting for CAS crash helper to reach READY")
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("cmd.Process.Kill (SIGKILL): %v", err)
	}
	_ = cmd.Wait()

	// Confirm the SIGKILL left an orphaned staging file in cas/staging/.
	stagedBefore, err := os.ReadDir(dirs.CASStagingDir())
	if err != nil {
		t.Fatalf("ReadDir(CASStagingDir): %v", err)
	}
	if len(stagedBefore) == 0 {
		t.Fatal("expected orphaned CAS staging temp file after SIGKILL, got 0")
	}

	// 3. Reboot CAS backend, sweep pre-boot orphans, and assert full recovery + quota parity.
	app, err := bootstrap.New(bootstrap.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       dirs.DataDir,
			SQLiteSyncOff: true,
		},
	})
	if err != nil {
		t.Fatalf("bootstrap.New(recover): %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())
	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})
	be, err := cas.New(cas.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("cas.New(recover): %v", err)
	}

	sweepRes, err := be.SweepOrphansBefore(ctx, time.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("SweepOrphansBefore: %v", err)
	}
	if sweepRes.StagingFilesRemoved < 1 {
		t.Fatalf("StagingFilesRemoved = %d, want >= 1", sweepRes.StagingFilesRemoved)
	}

	stagedAfter, err := os.ReadDir(dirs.CASStagingDir())
	if err != nil {
		t.Fatalf("ReadDir(CASStagingDir after sweep): %v", err)
	}
	if len(stagedAfter) != 0 {
		t.Fatalf("expected 0 CAS staging files after orphan sweep, got %d", len(stagedAfter))
	}

	// Committed object is byte-for-byte intact.
	out, err := be.GetObject(ctx, storage.GetObjectInput{Bucket: "crash-cas", Key: "committed.txt"})
	if err != nil {
		t.Fatalf("GetObject(committed.txt): %v", err)
	}
	got, err := io.ReadAll(out.Body)
	_ = out.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll(committed.txt): %v", err)
	}
	if string(got) != committedData {
		t.Fatalf("committed.txt = %q, want %q", string(got), committedData)
	}

	// Interrupted upload is absent.
	if _, err := be.GetObject(ctx, storage.GetObjectInput{Bucket: "crash-cas", Key: "interrupted.bin"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("GetObject(interrupted.bin) err = %v, want ErrNoSuchKey", err)
	}

	// Bucket quota counters remain exact.
	bkt, err := be.GetBucket(ctx, "crash-cas")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bkt.ObjectCount != 1 || bkt.LogicalBytes != int64(len(committedData)) {
		t.Fatalf("bucket counters = (count=%d, bytes=%d), want (1, %d)",
			bkt.ObjectCount, bkt.LogicalBytes, len(committedData))
	}
}
