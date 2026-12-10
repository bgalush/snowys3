package restore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
)

func TestRestoreAutoMigratesOlderSnapshotAndIncludesBackupPathOnSwapError(t *testing.T) {
	// Not parallel because this test temporarily overrides package-level hooks.
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	// Seed a live DB and an "older" snapshot with PRAGMA user_version = 0.
	testutil.SeedSQLiteDB(t, dirs.DBPath())
	olderSnap := filepath.Join(t.TempDir(), "older-v0.sqlite")
	testutil.SeedSQLiteDB(t, olderSnap)

	snapDB, err := sql.Open("sqlite", olderSnap)
	if err != nil {
		t.Fatalf("open olderSnap: %v", err)
	}
	if _, err := snapDB.Exec("PRAGMA user_version = 0"); err != nil {
		_ = snapDB.Close()
		t.Fatalf("set user_version=0: %v", err)
	}
	_ = snapDB.Close()

	// 1. Verify older snapshot (< current) triggers migrateStagedDB BEFORE reconciliation!
	origMigrate := migrateStagedDB
	t.Cleanup(func() { migrateStagedDB = origMigrate })
	var migrateCalled bool
	migrateStagedDB = func(ctx context.Context, dbPath string) error {
		migrateCalled = true
		if err := origMigrate(ctx, dbPath); err != nil {
			return err
		}
		// Ensure PRAGMA user_version is stamped back to SchemaVersion after migration.
		conn, openErr := sql.Open("sqlite", dbPath)
		if openErr != nil {
			return openErr
		}
		defer func() { _ = conn.Close() }()
		_, execErr := conn.ExecContext(ctx, "PRAGMA user_version = 1")
		return execErr
	}

	summary, err := Run(context.Background(), Options{
		SnapshotFile: olderSnap,
		Dirs:         dirs,
	})
	if err != nil {
		t.Fatalf("Run(older snapshot): %v", err)
	}
	if !migrateCalled {
		t.Fatal("expected migrateStagedDB to be called for snapshot with user_version < SchemaVersion")
	}
	if summary.BackupPath == "" {
		t.Fatal("expected non-empty BackupPath")
	}

	// Verify restored live DB has user_version == SchemaVersion.
	checkDB, err := sql.Open("sqlite", dirs.DBPath())
	if err != nil {
		t.Fatalf("open restored live db: %v", err)
	}
	var gotVer int
	if err := checkDB.QueryRow("PRAGMA user_version").Scan(&gotVer); err != nil {
		_ = checkDB.Close()
		t.Fatalf("query user_version: %v", err)
	}
	_ = checkDB.Close()
	if gotVer != migrations.SchemaVersion {
		t.Fatalf("restored user_version = %d, want %d", gotVer, migrations.SchemaVersion)
	}

	// 2. Verify post-backup swap failure ALWAYS includes BackupPath in the returned error.
	origInstall := installSnapshotFn
	t.Cleanup(func() { installSnapshotFn = origInstall })
	installSnapshotFn = func(_ *os.Root, _, _, _ string) error {
		return errors.New("simulated atomic rename failure")
	}

	failSummary, err := Run(context.Background(), Options{
		SnapshotFile: olderSnap,
		Dirs:         dirs,
	})
	if err == nil {
		t.Fatal("expected error from simulated install failure")
	}
	if failSummary.BackupPath == "" {
		t.Fatal("expected BackupPath to be populated in Summary on post-backup error")
	}
	if !strings.Contains(err.Error(), failSummary.BackupPath) {
		t.Fatalf("error %q does not include BackupPath %q", err.Error(), failSummary.BackupPath)
	}
	if _, statErr := os.Stat(failSummary.BackupPath); statErr != nil {
		t.Fatalf("expected pre-restore backup file to exist at %s: %v", failSummary.BackupPath, statErr)
	}
}

func TestInstallSnapshotRestoresLiveSidecarsOnRenameFailure(t *testing.T) {
	// Not parallel because this test overrides package-level renameDBFn.
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	dbName := filepath.Base(dirs.DBPath())
	tmpName := dbName + ".restore.test1234.tmp"
	if err := os.WriteFile(dirs.DBPath(), []byte("live-db-bytes"), 0o600); err != nil {
		t.Fatalf("write live db: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirs.DBDir, tmpName), []byte("staged-restored-db-bytes"), 0o600); err != nil {
		t.Fatalf("write staged db: %v", err)
	}

	walPath := dirs.DBPath() + "-wal"
	shmPath := dirs.DBPath() + "-shm"
	wantWAL := []byte("live-wal-bytes-must-survive-failed-rename")
	wantSHM := []byte("live-shm-bytes-must-survive-failed-rename")
	if err := os.WriteFile(walPath, wantWAL, 0o600); err != nil {
		t.Fatalf("write live wal: %v", err)
	}
	if err := os.WriteFile(shmPath, wantSHM, 0o600); err != nil {
		t.Fatalf("write live shm: %v", err)
	}

	dbRoot, err := os.OpenRoot(dirs.DBDir)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = dbRoot.Close() })

	origRename := renameDBFn
	t.Cleanup(func() { renameDBFn = origRename })
	renameDBFn = func(_ *os.Root, _, _ string) error {
		return errors.New("simulated rename failure")
	}

	if err := installSnapshot(dbRoot, tmpName, dbName, dirs.DBDir); err == nil {
		t.Fatal("expected error from simulated rename failure")
	}

	// Live -wal and -shm must be restored intact when atomic Rename fails, with no stray .aside-* files.
	gotWAL, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("live -wal missing after failed rename: %v", err)
	}
	if string(gotWAL) != string(wantWAL) {
		t.Fatalf("live -wal content = %q, want %q", string(gotWAL), string(wantWAL))
	}
	gotSHM, err := os.ReadFile(shmPath)
	if err != nil {
		t.Fatalf("live -shm missing after failed rename: %v", err)
	}
	if string(gotSHM) != string(wantSHM) {
		t.Fatalf("live -shm content = %q, want %q", string(gotSHM), string(wantSHM))
	}
	entries, err := os.ReadDir(dirs.DBDir)
	if err != nil {
		t.Fatalf("ReadDir(DBDir): %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".aside") {
			t.Fatalf("leftover aside sidecar after failed rename: %s", e.Name())
		}
	}

	// Seed a stale aside sidecar from a simulated prior crashed restore to verify cleanup on success.
	staleAside := filepath.Join(dirs.DBDir, dbName+".restore.priorcrash.tmp.aside-wal")
	if err := os.WriteFile(staleAside, []byte("stale-aside"), 0o600); err != nil {
		t.Fatalf("write stale aside sidecar: %v", err)
	}

	// Restoring normal rename succeeds, swaps the staged DB into place, and deletes aside sidecars.
	renameDBFn = origRename
	if err := installSnapshot(dbRoot, tmpName, dbName, dirs.DBDir); err != nil {
		t.Fatalf("installSnapshot after restoring renameDBFn: %v", err)
	}
	gotDB, err := os.ReadFile(dirs.DBPath())
	if err != nil {
		t.Fatalf("read installed db: %v", err)
	}
	if string(gotDB) != "staged-restored-db-bytes" {
		t.Fatalf("installed db content = %q, want staged-restored-db-bytes", string(gotDB))
	}
	for _, path := range []string{walPath, shmPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected superseded sidecar %s to be deleted after successful rename (err=%v)", path, err)
		}
	}
	entries, err = os.ReadDir(dirs.DBDir)
	if err != nil {
		t.Fatalf("ReadDir(DBDir) after success: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".aside") {
			t.Fatalf("leftover aside sidecar after successful rename: %s", e.Name())
		}
	}
}
