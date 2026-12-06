package layout_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bgalush/snowys3/internal/storage/layout"
)

func TestResolveRelativeAndSplitVolumes(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)

	dirs, err := layout.Resolve(layout.Options{DataDir: "./data"})
	if err != nil {
		t.Fatalf("Resolve relative: %v", err)
	}

	wantData := filepath.Join(base, "data")
	if dirs.DataDir != wantData {
		t.Fatalf("DataDir = %q, want %q", dirs.DataDir, wantData)
	}
	if dirs.DBPath() != filepath.Join(wantData, "db", "snowy.sqlite") {
		t.Fatalf("DBPath = %q, want %q", dirs.DBPath(), filepath.Join(wantData, "db", "snowy.sqlite"))
	}
	if dirs.LockPath() != filepath.Join(wantData, "db", "snowy.lock") {
		t.Fatalf("LockPath = %q, want %q", dirs.LockPath(), filepath.Join(wantData, "db", "snowy.lock"))
	}

	nvmeDB := filepath.Join(base, "nvme", "db")
	nasCAS := filepath.Join(base, "nas", "cas")
	nasBuckets := filepath.Join(base, "nas", "buckets")
	nasBackups := filepath.Join(base, "nas", "backups")

	split, err := layout.Resolve(layout.Options{
		DataDir:    "./data",
		DBDir:      "./nvme/db",
		CASDir:     nasCAS,
		BucketsDir: nasBuckets,
		BackupDir:  nasBackups,
	})
	if err != nil {
		t.Fatalf("Resolve split: %v", err)
	}

	if split.DBDir != nvmeDB {
		t.Fatalf("DBDir = %q, want %q", split.DBDir, nvmeDB)
	}
	if split.CASDir != nasCAS || split.BucketsDir != nasBuckets || split.BackupDir != nasBackups {
		t.Fatalf("unexpected split dirs: %+v", split)
	}

	if err := split.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	for _, dir := range []string{split.DBDir, split.CASBlobsDir(), split.CASStagingDir(), split.BucketsDir, split.BackupDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != layout.DirMode {
			t.Fatalf("%s perm = %o, want %o", dir, info.Mode().Perm(), layout.DirMode)
		}
	}
}

func TestAdvisoryFileLockMutualExclusion(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "db", "snowy.lock")

	first, err := layout.AcquireLock(lockPath)
	if err != nil {
		t.Fatalf("first AcquireLock: %v", err)
	}

	if _, err := layout.AcquireLock(lockPath); !errors.Is(err, layout.ErrLocked) {
		_ = first.Release()
		t.Fatalf("second AcquireLock err = %v, want ErrLocked", err)
	}

	if err := first.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	// Idempotent release.
	if err := first.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}

	second, err := layout.AcquireLock(lockPath)
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	if err := second.Release(); err != nil {
		t.Fatalf("second.Release: %v", err)
	}
}

func TestTightensPreexistingPermissiveDirectoriesAndFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits do not apply on Windows")
	}

	base := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: base})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	// Pre-create db/ and backups/ with permissive 0755 permissions and db/snowy.sqlite with 0644.
	for _, dir := range []string{dirs.DBDir, dirs.BackupDir, dirs.CASDir, dirs.BucketsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("pre-create %s: %v", dir, err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("chmod 0755 %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(dirs.DBPath(), nil, 0o644); err != nil {
		t.Fatalf("pre-create sqlite: %v", err)
	}
	if err := os.Chmod(dirs.DBPath(), 0o644); err != nil {
		t.Fatalf("chmod 0644 sqlite: %v", err)
	}
	if err := os.WriteFile(dirs.LockPath(), nil, 0o644); err != nil {
		t.Fatalf("pre-create lock: %v", err)
	}
	if err := os.Chmod(dirs.LockPath(), 0o644); err != nil {
		t.Fatalf("chmod 0644 lock: %v", err)
	}

	if err := dirs.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if err := layout.EnsurePrivateFile(dirs.DBPath()); err != nil {
		t.Fatalf("EnsurePrivateFile: %v", err)
	}
	lock, err := layout.AcquireLock(dirs.LockPath())
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	t.Cleanup(func() { _ = lock.Release() })

	for _, dir := range []string{dirs.DBDir, dirs.BackupDir, dirs.CASDir, dirs.BucketsDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if info.Mode().Perm() != layout.DirMode {
			t.Fatalf("%s perm = %o, want %o", dir, info.Mode().Perm(), layout.DirMode)
		}
	}
	for _, file := range []string{dirs.DBPath(), dirs.LockPath()} {
		info, err := os.Stat(file)
		if err != nil {
			t.Fatalf("stat %s: %v", file, err)
		}
		if info.Mode().Perm() != layout.FileMode {
			t.Fatalf("%s perm = %o, want %o", file, info.Mode().Perm(), layout.FileMode)
		}
	}
}
