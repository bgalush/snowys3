package backups

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
)

const (
	backupCrashHelperEnv = "GO_WANT_BACKUP_CRASH_HELPER"
	backupCrashDirEnv    = "BACKUP_CRASH_DATA_DIR"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv(backupCrashHelperEnv) != "1" {
		return
	}
	dataDir := os.Getenv(backupCrashDirEnv)
	if dataDir == "" {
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

	mgr, err := New(Config{
		Dirs:      dirs,
		Retention: 7,
		DevMode:   true,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "backups.New: %v\n", err)
		os.Exit(2)
	}
	mgr.beforePromoteHook = func(_ string) {
		_, _ = fmt.Fprintln(os.Stdout, "READY")
		_ = os.Stdout.Sync()
		var buf [1]byte
		_, _ = os.Stdin.Read(buf[:])
	}

	_, _ = mgr.Create(conn.Context(context.Background()))
	os.Exit(0)
}

func assertSQLiteIntegrityOK(t *testing.T, dbPath string) {
	t.Helper()
	conn, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", dbPath, err)
	}
	defer func() { _ = conn.Close() }()
	var res string
	if err := conn.QueryRow("PRAGMA integrity_check").Scan(&res); err != nil {
		t.Fatalf("PRAGMA integrity_check(%s): %v", dbPath, err)
	}
	if res != "ok" {
		t.Fatalf("PRAGMA integrity_check(%s) = %q, want ok", dbPath, res)
	}
}

func TestBackupMidWriteSIGKILLRecovery(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	// 1. Seed live DB and create an initial healthy backup snapshot.
	testutil.SeedSQLiteDB(t, dirs.DBPath())
	var baselineBackup BackupInfo
	{
		conn, err := db.Open(db.Config{URL: testutil.SQLiteURL(dirs.DBPath())}, sqlite.Driver)
		if err != nil {
			t.Fatalf("db.Open(seed): %v", err)
		}
		mgr, err := New(Config{
			Dirs:      dirs,
			Retention: 7,
			DevMode:   true,
			Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			_ = conn.Close()
			t.Fatalf("backups.New(seed): %v", err)
		}
		baselineBackup, err = mgr.Create(conn.Context(context.Background()))
		if err != nil {
			_ = conn.Close()
			t.Fatalf("mgr.Create(baseline): %v", err)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("conn.Close(seed): %v", err)
		}
	}

	// 2. Spawn subprocess creating a second backup, wait for READY (after VACUUM INTO .tmp,
	// before atomic rename), and send SIGKILL.
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(),
		backupCrashHelperEnv+"=1",
		backupCrashDirEnv+"="+dirs.DataDir,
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
		t.Fatal("timed out waiting for backup crash helper READY")
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("cmd.Process.Kill: %v", err)
	}
	_ = cmd.Wait()

	// 3. Verify .tmp artifact was left behind, never promoted as a visible backup,
	// live DB and baseline backup pass integrity checks, and a subsequent backup succeeds.
	entries, err := os.ReadDir(dirs.BackupDir)
	if err != nil {
		t.Fatalf("ReadDir(BackupDir): %v", err)
	}
	var sawTmp bool
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			sawTmp = true
		}
	}
	if !sawTmp {
		t.Fatal("expected orphaned .tmp backup file after SIGKILL before promote")
	}

	assertSQLiteIntegrityOK(t, dirs.DBPath())
	assertSQLiteIntegrityOK(t, filepath.Join(dirs.BackupDir, baselineBackup.Name))

	conn, err := db.Open(db.Config{URL: testutil.SQLiteURL(dirs.DBPath())}, sqlite.Driver)
	if err != nil {
		t.Fatalf("db.Open(recover): %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	mgr, err := New(Config{
		Dirs:      dirs,
		Retention: 7,
		DevMode:   true,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("backups.New(recover): %v", err)
	}

	listed, err := mgr.List(conn.Context(context.Background()))
	if err != nil {
		t.Fatalf("mgr.List: %v", err)
	}
	if len(listed) != 1 || listed[0].Name != baselineBackup.Name {
		t.Fatalf("mgr.List after SIGKILL = %+v, want only baseline %q", listed, baselineBackup.Name)
	}

	postCrash, err := mgr.Create(conn.Context(context.Background()))
	if err != nil {
		t.Fatalf("mgr.Create(post-crash): %v", err)
	}
	assertSQLiteIntegrityOK(t, filepath.Join(dirs.BackupDir, postCrash.Name))
}

func TestBackupCreateRespectsContextCancelWhileWaitingForLock(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}
	testutil.SeedSQLiteDB(t, dirs.DBPath())

	conn, err := db.Open(db.Config{URL: testutil.SQLiteURL(dirs.DBPath())}, sqlite.Driver)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	mgr, err := New(Config{
		Dirs:      dirs,
		Retention: 7,
		DevMode:   true,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	mgr.beforePromoteHook = func(_ string) {
		close(entered)
		<-release
	}

	firstDone := make(chan error, 1)
	go func() {
		_, createErr := mgr.Create(conn.Context(context.Background()))
		firstDone <- createErr
	}()

	<-entered

	// Second caller waiting on serialization semaphore must abort promptly when its ctx expires.
	waitCtx, cancel := context.WithTimeout(conn.Context(context.Background()), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, secondErr := mgr.Create(waitCtx)
	elapsed := time.Since(start)
	if !errors.Is(secondErr, context.DeadlineExceeded) {
		close(release)
		t.Fatalf("second Create err = %v, want context.DeadlineExceeded (firstErr=%v)", secondErr, <-firstDone)
	}
	if elapsed > 2*time.Second {
		close(release)
		t.Fatalf("second Create waited %v despite 100ms timeout (firstErr=%v)", elapsed, <-firstDone)
	}

	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first Create failed: %v", err)
	}
}
