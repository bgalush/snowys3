package backups_test

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

func openTestSQLiteDB(t *testing.T, dbPath string) (*db.DB, context.Context) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), layout.DirMode); err != nil {
		t.Fatalf("mkdir db dir: %v", err)
	}
	conn, err := db.Open(db.Config{URL: "sqlite://" + filepath.ToSlash(dbPath)}, sqlite.Driver)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ctx := conn.Context(context.Background())
	if _, err := (db.Migrator{DB: conn, Migrations: migrations.All}).Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return conn, ctx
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

func TestValidFilenameAllowlist(t *testing.T) {
	valid := []string{
		"snowy-20261206T120000Z.sqlite",
		"snowy-20261206T120000Z-1.sqlite",
		"snowy-20261206T120000Z-42.sqlite",
	}
	for _, name := range valid {
		if !backups.ValidFilename(name) {
			t.Errorf("ValidFilename(%q) = false, want true", name)
		}
	}

	invalid := []string{
		"",
		"snowy.sqlite",
		"snowy-20261206T120000Z.sqlite.tmp",
		"snowy-20261206T120000Z.bak",
		"../snowy-20261206T120000Z.sqlite",
		"sub/snowy-20261206T120000Z.sqlite",
		`sub\snowy-20261206T120000Z.sqlite`,
		"snowy-20261206T120000Z-.sqlite",
		"snowy-20261206T120000Z-abc.sqlite",
		"snowy-20261206T120000Z.sqlite\x00",
		"SNOWY-20261206T120000Z.sqlite",
		"..",
	}
	for _, name := range invalid {
		if backups.ValidFilename(name) {
			t.Errorf("ValidFilename(%q) = true, want false", name)
		}
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := backups.New(backups.Config{}); err == nil {
		t.Fatal("expected error for empty BackupDir")
	}
	if _, err := backups.New(backups.Config{
		Dirs:      layout.Dirs{BackupDir: t.TempDir()},
		Retention: -1,
	}); err == nil {
		t.Fatal("expected error for negative Retention")
	}
	if _, err := backups.New(backups.Config{
		Dirs:             layout.Dirs{BackupDir: t.TempDir()},
		DiskMinFreeBytes: -10,
	}); err == nil {
		t.Fatal("expected error for negative DiskMinFreeBytes")
	}
}

func TestCreateVerifyPermissionsAndSingleQuotePath(t *testing.T) {
	// Include a single quote in the backup dir name to verify SQL escaping in VACUUM INTO.
	baseDir := filepath.Join(t.TempDir(), "ops's-backups")
	dirs, err := layout.Resolve(layout.Options{
		DataDir:   t.TempDir(),
		BackupDir: baseDir,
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
	if !backups.ValidFilename(info.Name) {
		t.Fatalf("created filename %q does not match allowlist", info.Name)
	}
	if info.Size <= 0 {
		t.Fatalf("expected positive backup size, got %d", info.Size)
	}

	snapPath := filepath.Join(dirs.BackupDir, info.Name)
	if _, err := os.Stat(snapPath + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .tmp file to be cleaned up, stat err = %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dirs.BackupDir)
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

	sqlDB := verifySnapshotIntegrity(t, snapPath)
	var count int
	if err := sqlDB.QueryRow("SELECT COUNT(*) FROM buckets WHERE name = 'photos'").Scan(&count); err != nil {
		t.Fatalf("query snapshot buckets: %v", err)
	}
	if count != 1 {
		t.Fatalf("snapshot bucket count = %d, want 1", count)
	}
}

func TestCreateDiskFloorGuard(t *testing.T) {
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	_, ctx := openTestSQLiteDB(t, dirs.DBPath())

	mgr, err := backups.New(backups.Config{
		Dirs:             dirs,
		DiskMinFreeBytes: 1 << 30, // 1 GiB
		FreeSpaceFunc: func(string) (int64, error) {
			return 512 << 20, nil // 512 MiB <= floor
		},
	})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	_, err = mgr.Create(ctx)
	if !errors.Is(err, storage.ErrInsufficientStorage) {
		t.Fatalf("Create err = %v, want storage.ErrInsufficientStorage", err)
	}

	list, err := mgr.List(ctx)
	if err != nil {
		t.Fatalf("mgr.List: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected 0 snapshots after floor rejection, got %d", len(list))
	}
}

func TestConcurrentCreateSerializationAndRetentionPruning(t *testing.T) {
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	_, ctx := openTestSQLiteDB(t, dirs.DBPath())

	// Seed an older snapshot to verify retention prunes oldest first.
	if err := os.MkdirAll(dirs.BackupDir, layout.DirMode); err != nil {
		t.Fatalf("mkdir backup dir: %v", err)
	}
	oldestName := "snowy-20250101T000000Z.sqlite"
	if err := os.WriteFile(filepath.Join(dirs.BackupDir, oldestName), []byte("old"), layout.FileMode); err != nil {
		t.Fatalf("write oldest placeholder: %v", err)
	}
	// Also write noise files that must be ignored by List and never pruned.
	if err := os.WriteFile(filepath.Join(dirs.BackupDir, "README.txt"), []byte("ignore"), layout.FileMode); err != nil {
		t.Fatalf("write README: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirs.BackupDir, "snowy-20250101T000000Z.sqlite.tmp"), []byte("tmp"), layout.FileMode); err != nil {
		t.Fatalf("write tmp: %v", err)
	}

	mgr, err := backups.New(backups.Config{
		Dirs:      dirs,
		Retention: 2,
		DevMode:   true,
	})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, createErr := mgr.Create(ctx)
			errs <- createErr
		}()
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

func TestListOrderingOpenDeleteAndTraversalProtection(t *testing.T) {
	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	mgr, err := backups.New(backups.Config{Dirs: dirs, DevMode: true})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	// Non-existent backup dir lists cleanly as empty slice.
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
	names := []string{
		"snowy-20261205T100000Z.sqlite",
		"snowy-20261206T120000Z.sqlite",
		"snowy-20261206T120000Z-2.sqlite",
		"snowy-20261206T120000Z-10.sqlite",
	}
	for _, n := range names {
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
		if f, _, openErr := mgr.Open(symlinkName); !errors.Is(openErr, backups.ErrBackupNotFound) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("Open symlink err = %v, want ErrBackupNotFound", openErr)
		}
		if delErr := mgr.Delete(symlinkName); !errors.Is(delErr, backups.ErrBackupNotFound) {
			t.Fatalf("Delete symlink err = %v, want ErrBackupNotFound", delErr)
		}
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

	// Open valid snapshot and verify content.
	f, info, err := mgr.Open("snowy-20261206T120000Z-2.sqlite")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	gotBytes, readErr := io.ReadAll(f)
	closeErr := f.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read/close opened snapshot: read=%v close=%v", readErr, closeErr)
	}
	if string(gotBytes) != "data-snowy-20261206T120000Z-2.sqlite" {
		t.Fatalf("opened bytes = %q", string(gotBytes))
	}
	if info.Size != int64(len(gotBytes)) {
		t.Fatalf("info.Size = %d, want %d", info.Size, len(gotBytes))
	}

	// Invalid names reject with ErrInvalidBackupName.
	for _, bad := range []string{"../etc/passwd", "foo.sqlite", "snowy-20261206T120000Z.sqlite.tmp"} {
		if f, _, err := mgr.Open(bad); !errors.Is(err, backups.ErrInvalidBackupName) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("Open(%q) err = %v, want ErrInvalidBackupName", bad, err)
		}
		if err := mgr.Delete(bad); !errors.Is(err, backups.ErrInvalidBackupName) {
			t.Fatalf("Delete(%q) err = %v, want ErrInvalidBackupName", bad, err)
		}
	}

	// Missing valid name returns ErrBackupNotFound.
	if f, _, err := mgr.Open("snowy-20260101T000000Z.sqlite"); !errors.Is(err, backups.ErrBackupNotFound) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("Open missing err = %v, want ErrBackupNotFound", err)
	}
	if err := mgr.Delete("snowy-20260101T000000Z.sqlite"); !errors.Is(err, backups.ErrBackupNotFound) {
		t.Fatalf("Delete missing err = %v, want ErrBackupNotFound", err)
	}

	// Delete removes snapshot cleanly.
	if err := mgr.Delete("snowy-20261206T120000Z-2.sqlite"); err != nil {
		t.Fatalf("Delete valid: %v", err)
	}
	if f, _, err := mgr.Open("snowy-20261206T120000Z-2.sqlite"); !errors.Is(err, backups.ErrBackupNotFound) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("Open after Delete err = %v, want ErrBackupNotFound", err)
	}
}

func TestCreateBackupWithSingleQuoteInDirPath(t *testing.T) {
	base := filepath.Join(t.TempDir(), "dir'with'quote")
	dirs, err := layout.Resolve(layout.Options{DataDir: base})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	_, ctx := openTestSQLiteDB(t, dirs.DBPath())

	mgr, err := backups.New(backups.Config{
		Dirs:    dirs,
		DevMode: true,
	})
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	info, err := mgr.Create(ctx)
	if err != nil {
		t.Fatalf("Create in quoted dir: %v", err)
	}
	verifySnapshotIntegrity(t, filepath.Join(dirs.BackupDir, info.Name))
}
