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
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/vectors"
)

func assertFileEquals(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(got) != want {
		t.Fatalf("%s content = %q, want %q", path, string(got), want)
	}
}

func assertNoAsideFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".aside") {
			t.Fatalf("leftover aside sidecar in %s: %s", dir, e.Name())
		}
	}
}

func TestRestoreAutoMigratesOlderSnapshotAndIncludesBackupPathOnSwapError(t *testing.T) {
	// Not parallel because this test temporarily overrides package-level hooks.
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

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

	// 1. Older snapshot (< current) triggers migrateStagedDB BEFORE reconciliation.
	origMigrate := migrateStagedDB
	t.Cleanup(func() { migrateStagedDB = origMigrate })
	var migrateCalled bool
	migrateStagedDB = func(ctx context.Context, dbPath string) error {
		migrateCalled = true
		if err := origMigrate(ctx, dbPath); err != nil {
			return err
		}
		conn, openErr := sql.Open("sqlite", dbPath)
		if openErr != nil {
			return openErr
		}
		defer func() { _ = conn.Close() }()
		_, execErr := conn.ExecContext(ctx, "PRAGMA user_version = 1")
		return execErr
	}

	summary, err := Run(context.Background(), Options{SnapshotFile: olderSnap, Dirs: dirs})
	if err != nil || !migrateCalled || summary.BackupPath == "" {
		t.Fatalf("Run(older) = (%+v, %v), migrateCalled=%v", summary, err, migrateCalled)
	}
	checkDB, err := sql.Open("sqlite", dirs.DBPath())
	if err != nil {
		t.Fatalf("open restored live db: %v", err)
	}
	var gotVer int
	if err := checkDB.QueryRow("PRAGMA user_version").Scan(&gotVer); err != nil || gotVer != migrations.SchemaVersion {
		_ = checkDB.Close()
		t.Fatalf("restored user_version = %d (err=%v), want %d", gotVer, err, migrations.SchemaVersion)
	}
	_ = checkDB.Close()

	// 2. Post-backup swap failure ALWAYS includes BackupPath in the returned error.
	origInstall := installSnapshotFn
	t.Cleanup(func() { installSnapshotFn = origInstall })
	installSnapshotFn = func(_ *os.Root, _, _, _ string) error {
		return errors.New("simulated atomic rename failure")
	}

	failSummary, err := Run(context.Background(), Options{SnapshotFile: olderSnap, Dirs: dirs})
	if err == nil || failSummary.BackupPath == "" || !strings.Contains(err.Error(), failSummary.BackupPath) {
		t.Fatalf("expected error containing BackupPath: summary=%+v err=%v", failSummary, err)
	}
	if _, statErr := os.Stat(failSummary.BackupPath); statErr != nil {
		t.Fatalf("expected pre-restore backup at %s: %v", failSummary.BackupPath, statErr)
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
	walPath := dirs.DBPath() + "-wal"
	shmPath := dirs.DBPath() + "-shm"
	for path, body := range map[string]string{
		dirs.DBPath():                      "live-db-bytes",
		filepath.Join(dirs.DBDir, tmpName): "staged-restored-db-bytes",
		walPath:                            "live-wal-bytes-must-survive-failed-rename",
		shmPath:                            "live-shm-bytes-must-survive-failed-rename",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	dbRoot, err := os.OpenRoot(dirs.DBDir)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = dbRoot.Close() })

	origRename := renameDBFn
	t.Cleanup(func() { renameDBFn = origRename })
	renameDBFn = func(_ *os.Root, _, _ string) error { return errors.New("simulated rename failure") }

	if err := installSnapshot(dbRoot, tmpName, dbName, dirs.DBDir); err == nil {
		t.Fatal("expected error from simulated rename failure")
	}
	assertFileEquals(t, walPath, "live-wal-bytes-must-survive-failed-rename")
	assertFileEquals(t, shmPath, "live-shm-bytes-must-survive-failed-rename")
	assertNoAsideFiles(t, dirs.DBDir)

	// Stale aside sidecar from a prior crash is cleaned up on subsequent successful install.
	if err := os.WriteFile(filepath.Join(dirs.DBDir, dbName+".restore.priorcrash.tmp.aside-wal"), []byte("stale-aside"), 0o600); err != nil {
		t.Fatalf("write stale aside: %v", err)
	}
	renameDBFn = origRename
	if err := installSnapshot(dbRoot, tmpName, dbName, dirs.DBDir); err != nil {
		t.Fatalf("installSnapshot after restoring renameDBFn: %v", err)
	}
	assertFileEquals(t, dirs.DBPath(), "staged-restored-db-bytes")
	for _, path := range []string{walPath, shmPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected superseded sidecar %s deleted (err=%v)", path, err)
		}
	}
	assertNoAsideFiles(t, dirs.DBDir)
}

func TestRestoreInstallVectorsFailureAfterDBSwapIncludesBackupPathAndWarning(t *testing.T) {
	// Not parallel because this test overrides package-level installVectorsFn.
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	testutil.SeedSQLiteDB(t, dirs.DBPath())
	snapPath := filepath.Join(t.TempDir(), "snap.sqlite")
	testutil.SeedSQLiteDB(t, snapPath)

	// Seed a real vectors.sqlite so stageAndReconcileVectorsDB produces a non-nil stagedVec.
	vecMgr, err := vectors.NewManager(vectors.Config{
		VectorsDBPath:    dirs.VectorsDBPath(),
		EnsureVectorsDir: dirs.EnsureVectorsDir,
	})
	if err != nil {
		t.Fatalf("vectors.NewManager: %v", err)
	}
	if _, err := vecMgr.CreateIndex(context.Background(), vectors.BucketRef{ID: 1, Name: "orphan", StorageType: storage.StorageCAS}, vectors.CreateIndexInput{
		Name: "default", Dimension: 2, DistanceMetric: vectors.MetricCosine,
	}); err != nil {
		t.Fatalf("CreateIndex: %v", err)
	}
	if err := vecMgr.Close(context.Background()); err != nil {
		t.Fatalf("vecMgr.Close: %v", err)
	}

	origInstallVec := installVectorsFn
	t.Cleanup(func() { installVectorsFn = origInstallVec })
	installVectorsFn = func(_ *os.Root, _, _, _ string) error {
		return errors.New("simulated vectors swap EIO")
	}

	summary, err := Run(context.Background(), Options{SnapshotFile: snapPath, Dirs: dirs})
	if err == nil {
		t.Fatal("expected error when installVectorsFn fails after snowy.sqlite swap")
	}
	if summary.BackupPath == "" {
		t.Fatal("expected BackupPath populated in summary on post-swap vectors install failure")
	}
	if !strings.Contains(err.Error(), "live snowy.sqlite was updated") || !strings.Contains(err.Error(), summary.BackupPath) {
		t.Fatalf("error %q missing expected warning and BackupPath %q", err.Error(), summary.BackupPath)
	}
	if _, statErr := os.Stat(summary.BackupPath); statErr != nil {
		t.Fatalf("pre-restore backup missing at %s: %v", summary.BackupPath, statErr)
	}
}
