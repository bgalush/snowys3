package backups_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
)

func openTestSQLiteDB(t *testing.T, dbPath string) (*db.DB, context.Context) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), layout.DirMode); err != nil {
		t.Fatalf("mkdir db dir: %v", err)
	}
	testutil.SeedSQLiteDB(t, dbPath)
	conn, err := db.Open(db.Config{URL: testutil.SQLiteURL(dbPath)}, sqlite.Driver)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, conn.Context(context.Background())
}

func verifySnapshotIntegrity(t *testing.T, snapPath string) *sql.DB {
	t.Helper()
	sqlDB, err := sql.Open("sqlite", snapPath)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", snapPath, err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	var check string
	if err := sqlDB.QueryRow("PRAGMA integrity_check").Scan(&check); err != nil {
		t.Fatalf("PRAGMA integrity_check: %v", err)
	}
	if check != "ok" {
		t.Fatalf("integrity_check = %q, want ok", check)
	}
	return sqlDB
}

func assertOpenDeleteErr(t *testing.T, mgr *backups.Manager, name string, want error) {
	t.Helper()
	if f, _, err := mgr.Open(name); !errors.Is(err, want) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("Open(%q) err = %v, want %v", name, err, want)
	}
	if err := mgr.Delete(name); !errors.Is(err, want) {
		t.Fatalf("Delete(%q) err = %v, want %v", name, err, want)
	}
}

func TestValidFilenameAllowlist(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		want bool
	}{
		{"snowy-20261206T120000Z.sqlite", true},
		{"snowy-20261206T120000Z-1.sqlite", true},
		{"snowy-20261206T120000Z-42.sqlite", true},
		{"", false},
		{"snowy.sqlite", false},
		{"snowy-20261206T120000Z.sqlite.tmp", false},
		{"snowy-20261206T120000Z.bak", false},
		{"../snowy-20261206T120000Z.sqlite", false},
		{"sub/snowy-20261206T120000Z.sqlite", false},
		{`sub\snowy-20261206T120000Z.sqlite`, false},
		{"snowy-20261206T120000Z-.sqlite", false},
		{"snowy-20261206T120000Z-abc.sqlite", false},
		{"snowy-20261206T120000Z.sqlite\x00", false},
		{"SNOWY-20261206T120000Z.sqlite", false},
		{"..", false},
	}
	for _, tc := range cases {
		if got := backups.ValidFilename(tc.name); got != tc.want {
			t.Errorf("ValidFilename(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNewValidation(t *testing.T) {
	t.Parallel()
	dir := layout.Dirs{BackupDir: t.TempDir()}
	for _, tc := range []struct {
		name string
		cfg  backups.Config
	}{
		{"empty BackupDir", backups.Config{}},
		{"negative Retention", backups.Config{Dirs: dir, Retention: -1}},
		{"negative DiskMinFreeBytes", backups.Config{Dirs: dir, DiskMinFreeBytes: -10}},
	} {
		if _, err := backups.New(tc.cfg); err == nil {
			t.Errorf("New(%s): expected error, got nil", tc.name)
		}
	}
}

func TestCreateVerifyPermissionsAndSingleQuotePath(t *testing.T) {
	t.Parallel()
	// Include a single quote in the backup dir name to verify SQL escaping in VACUUM INTO.
	dirs, err := layout.Resolve(layout.Options{
		DataDir:   t.TempDir(),
		BackupDir: filepath.Join(t.TempDir(), "ops's-backups"),
	})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}

	_, ctx := openTestSQLiteDB(t, dirs.DBPath())
	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":             "photos",
		"storage_type":     "cas",
		"anonymous_access": "private",
		"max_bytes":        0,
		"max_objects":      0,
		"logical_bytes":    0,
		"object_count":     0,
		"dirty_scan":       false,
		"created_at":       now,
		"updated_at":       now,
	}); err != nil {
		t.Fatalf("insert bucket: %v", err)
	}

	mgr, err := backups.New(backups.Config{
		Dirs:      dirs,
		Retention: 0,
		DevMode:   false, // exercise fsync + dir sync path
	})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	info, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("mgr.Create: %v", err)
	}
	if !backups.ValidFilename(info.Name) || info.Size <= 0 {
		t.Fatalf("unexpected created backup info: %+v", info)
	}

	snapPath := filepath.Join(dirs.BackupDir, info.Name)
	if _, err := os.Stat(snapPath + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .tmp file to be cleaned up, stat err = %v", err)
	}
	assertBackupPerms(t, dirs.BackupDir, snapPath)

	sqlDB := verifySnapshotIntegrity(t, snapPath)
	var count int
	if err := sqlDB.QueryRow("SELECT COUNT(*) FROM buckets WHERE name = 'photos'").Scan(&count); err != nil {
		t.Fatalf("query snapshot buckets: %v", err)
	}
	if count != 1 {
		t.Fatalf("snapshot bucket count = %d, want 1", count)
	}
}

func assertBackupPerms(t *testing.T, backupDir, snapPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	dirInfo, err := os.Stat(backupDir)
	if err != nil {
		t.Fatalf("stat backup dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != layout.DirMode {
		t.Fatalf("backup dir perm = %#o, want %#o", perm, layout.DirMode)
	}
	fileInfo, err := os.Stat(snapPath)
	if err != nil {
		t.Fatalf("stat snapshot: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != layout.FileMode {
		t.Fatalf("snapshot file perm = %#o, want %#o", perm, layout.FileMode)
	}
}

func TestConcurrentCreateSerializationAndRetentionPruning(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	_, ctx := openTestSQLiteDB(t, dirs.DBPath())

	if err := os.MkdirAll(dirs.BackupDir, layout.DirMode); err != nil {
		t.Fatalf("mkdir backup dir: %v", err)
	}
	oldestName := "snowy-20250101T000000Z.sqlite"
	for name, body := range map[string]string{
		oldestName:                          "old",
		"README.txt":                        "ignore",
		"snowy-20250101T000000Z.sqlite.tmp": "tmp",
	} {
		if err := os.WriteFile(filepath.Join(dirs.BackupDir, name), []byte(body), layout.FileMode); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	mgr, err := backups.New(backups.Config{Dirs: dirs, Retention: 2, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Go(func() {
			_, createErr := mgr.Create(ctx)
			errs <- createErr
		})
	}
	wg.Wait()
	close(errs)

	for createErr := range errs {
		if createErr != nil {
			t.Fatalf("concurrent Create failed: %v", createErr)
		}
	}

	list, err := mgr.List(ctx)
	if err != nil {
		t.Fatalf("mgr.List: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 retained snapshots, got %d: %+v", len(list), list)
	}
	for _, snap := range list {
		if snap.Name == oldestName {
			t.Fatalf("expected %s to be pruned by retention=2", oldestName)
		}
	}
	if _, err := os.Stat(filepath.Join(dirs.BackupDir, "README.txt")); err != nil {
		t.Fatalf("non-snapshot file should remain untouched: %v", err)
	}
}

func TestListNumericOrderingAndSymlinkRejection(t *testing.T) {
	t.Parallel()
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	// Non-existent backup dir lists cleanly as non-nil empty slice.
	empty, err := mgr.List(context.Background())
	if err != nil {
		t.Fatalf("List missing dir: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}

	if err := os.MkdirAll(dirs.BackupDir, layout.DirMode); err != nil {
		t.Fatalf("mkdir backup dir: %v", err)
	}
	seedNames := []string{
		"snowy-20261205T100000Z.sqlite",
		"snowy-20261206T120000Z.sqlite",
		"snowy-20261206T120000Z-2.sqlite",
		"snowy-20261206T120000Z-10.sqlite",
	}
	for _, n := range seedNames {
		if err := os.WriteFile(filepath.Join(dirs.BackupDir, n), []byte("data-"+n), layout.FileMode); err != nil {
			t.Fatalf("write %s: %v", n, err)
		}
	}

	// Symlink masquerading with a valid snapshot filename must be ignored by List and refused by Open/Delete.
	outsideFile := filepath.Join(t.TempDir(), "secret.sqlite")
	if err := os.WriteFile(outsideFile, []byte("secret"), layout.FileMode); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	symlinkName := "snowy-20261207T000000Z.sqlite"
	if err := os.Symlink(outsideFile, filepath.Join(dirs.BackupDir, symlinkName)); err != nil && runtime.GOOS != "windows" {
		t.Fatalf("symlink: %v", err)
	} else if err == nil {
		assertOpenDeleteErr(t, mgr, symlinkName, backups.ErrBackupNotFound)
	}

	list, err := mgr.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	wantOrder := []string{
		"snowy-20261206T120000Z-10.sqlite",
		"snowy-20261206T120000Z-2.sqlite",
		"snowy-20261206T120000Z.sqlite",
		"snowy-20261205T100000Z.sqlite",
	}
	if len(list) != len(wantOrder) {
		t.Fatalf("List len = %d, want %d (%+v)", len(list), len(wantOrder), list)
	}
	for i, want := range wantOrder {
		if list[i].Name != want {
			t.Fatalf("List[%d].Name = %q, want %q", i, list[i].Name, want)
		}
	}

	for _, bad := range []string{"../etc/passwd", "foo.sqlite", "snowy-20261206T120000Z.sqlite.tmp"} {
		assertOpenDeleteErr(t, mgr, bad, backups.ErrInvalidBackupName)
	}
}
