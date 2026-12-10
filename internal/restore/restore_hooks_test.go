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
