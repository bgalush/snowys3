package restore

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
)

const (
	restoreCrashHelperEnv = "GO_WANT_RESTORE_CRASH_HELPER"
	restoreCrashDirEnv    = "RESTORE_CRASH_DATA_DIR"
	restoreCrashSnapEnv   = "RESTORE_CRASH_SNAP_FILE"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv(restoreCrashHelperEnv) != "1" {
		return
	}
	dataDir := os.Getenv(restoreCrashDirEnv)
	snapFile := os.Getenv(restoreCrashSnapEnv)
	if dataDir == "" || snapFile == "" {
		os.Exit(2)
	}

	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		fmt.Fprintf(os.Stderr, "layout.Resolve: %v\n", err)
		os.Exit(2)
	}

	// Pause right after staging, validation, reconciliation, and pre-restore backup,
	// immediately before the atomic rename into snowy.sqlite.
	installSnapshotFn = func(_ *os.Root, _, _, _ string) error {
		_, _ = fmt.Fprintln(os.Stdout, "READY")
		_ = os.Stdout.Sync()
		var buf [1]byte
		_, _ = os.Stdin.Read(buf[:])
		return errors.New("child not killed")
	}

	_, _ = Run(context.Background(), Options{
		SnapshotFile: snapFile,
		Dirs:         dirs,
	})
	os.Exit(0)
}

func seedBucketMarker(t *testing.T, dbPath, bucketName string) {
	t.Helper()
	conn, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", dbPath, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Exec(`
		INSERT INTO buckets (name, storage_type, created_at, updated_at)
		VALUES (?, 'cas', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
	`, bucketName); err != nil {
		t.Fatalf("insert marker bucket %q: %v", bucketName, err)
	}
}

func listBucketNamesSQL(t *testing.T, dbPath string) []string {
	t.Helper()
	conn, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", dbPath, err)
	}
	defer func() { _ = conn.Close() }()

	var integrity string
	if err := conn.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("PRAGMA integrity_check(%s) = (%q, %v), want ok", dbPath, integrity, err)
	}

	rows, err := conn.Query("SELECT name FROM buckets ORDER BY name ASC")
	if err != nil {
		t.Fatalf("select buckets: %v", err)
	}
	defer func() { _ = rows.Close() }()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan bucket name: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err: %v", err)
	}
	return names
}

func TestRestoreMidSwapSIGKILLRecovery(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	// 1. Seed live DB with marker bucket "live-before-restore" and snapshot with "from-snapshot".
	testutil.SeedSQLiteDB(t, dirs.DBPath())
	seedBucketMarker(t, dirs.DBPath(), "live-before-restore")

	snapPath := filepath.Join(t.TempDir(), "snap.sqlite")
	testutil.SeedSQLiteDB(t, snapPath)
	seedBucketMarker(t, snapPath, "from-snapshot")

	// 2. Spawn subprocess executing restore.Run; wait for READY right before atomic swap, then SIGKILL.
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(),
		restoreCrashHelperEnv+"=1",
		restoreCrashDirEnv+"="+dirs.DataDir,
		restoreCrashSnapEnv+"="+snapPath,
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
		t.Fatal("timed out waiting for restore crash helper READY")
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("cmd.Process.Kill: %v", err)
	}
	_ = cmd.Wait()

	// 3. Verify live snowy.sqlite is completely untouched and healthy after SIGKILL.
	liveBuckets := listBucketNamesSQL(t, dirs.DBPath())
	if len(liveBuckets) != 1 || liveBuckets[0] != "live-before-restore" {
		t.Fatalf("live buckets after mid-restore SIGKILL = %v, want [live-before-restore]", liveBuckets)
	}

	// 4. Subsequent restore.Run acquires lock cleanly and completes atomic swap.
	summary, err := Run(context.Background(), Options{
		SnapshotFile: snapPath,
		Dirs:         dirs,
	})
	if err != nil {
		t.Fatalf("post-crash restore.Run: %v", err)
	}
	if summary.BackupPath == "" {
		t.Fatal("expected non-empty pre-restore BackupPath on recovery restore")
	}
	restoredBuckets := listBucketNamesSQL(t, dirs.DBPath())
	if len(restoredBuckets) != 1 || restoredBuckets[0] != "from-snapshot" {
		t.Fatalf("live buckets after post-crash restore = %v, want [from-snapshot]", restoredBuckets)
	}
}
