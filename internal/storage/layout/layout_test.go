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

func TestLayoutVersionMarkerInitValidateAndDowngradeGuard(t *testing.T) {
	t.Parallel()

	// 1. Unified DataDir: Ensure stamps version=1 across DataDir, DBDir, CASDir, and BucketsDir.
	base := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: base})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	for _, dir := range []string{dirs.DataDir, dirs.DBDir, dirs.CASDir, dirs.BucketsDir} {
		markerPath := filepath.Join(dir, layout.VersionMarkerFile)
		raw, err := os.ReadFile(markerPath)
		if err != nil {
			t.Fatalf("read marker %s: %v", markerPath, err)
		}
		if string(raw) != "{\"version\":1}\n" {
			t.Fatalf("marker %s = %q, want %q", markerPath, string(raw), "{\"version\":1}\n")
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(markerPath)
			if err != nil {
				t.Fatalf("stat marker %s: %v", markerPath, err)
			}
			if info.Mode().Perm() != layout.FileMode {
				t.Fatalf("marker %s perm = %#o, want %#o", markerPath, info.Mode().Perm(), layout.FileMode)
			}
		}
	}

	// Re-running Ensure and ValidateVersion is idempotent.
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	if err := dirs.ValidateVersion(); err != nil {
		t.Fatalf("ValidateVersion: %v", err)
	}

	// 2. Future layout version (> 1) fails fast with ErrUnsupportedLayoutVersion.
	futureMarker := filepath.Join(dirs.CASDir, layout.VersionMarkerFile)
	if err := os.WriteFile(futureMarker, []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write future marker: %v", err)
	}
	if err := dirs.ValidateVersion(); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("ValidateVersion(v2) err = %v, want ErrUnsupportedLayoutVersion", err)
	}
	if err := dirs.Ensure(); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("Ensure(v2) err = %v, want ErrUnsupportedLayoutVersion", err)
	}

	// 3. Invalid markers (malformed JSON, version 0, unknown field, symlink) fail with ErrInvalidLayoutVersion.
	for _, bad := range []struct {
		name    string
		content string
	}{
		{"malformed", "{bad"},
		{"zero_version", `{"version":0}`},
		{"negative_version", `{"version":-1}`},
		{"unknown_field", `{"version":1,"extra":true}`},
		{"trailing_garbage", `{"version":1}{"version":1}`},
	} {
		t.Run(bad.name, func(t *testing.T) {
			d := t.TempDir()
			if err := os.WriteFile(filepath.Join(d, layout.VersionMarkerFile), []byte(bad.content), 0o600); err != nil {
				t.Fatalf("write bad marker: %v", err)
			}
			if err := layout.ValidateDirVersion(d); !errors.Is(err, layout.ErrInvalidLayoutVersion) {
				t.Fatalf("ValidateDirVersion(%s) err = %v, want ErrInvalidLayoutVersion", bad.name, err)
			}
			if err := layout.EnsureDirVersion(d); !errors.Is(err, layout.ErrInvalidLayoutVersion) {
				t.Fatalf("EnsureDirVersion(%s) err = %v, want ErrInvalidLayoutVersion", bad.name, err)
			}
		})
	}

	if runtime.GOOS != "windows" {
		symDir := t.TempDir()
		target := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(target, []byte("{\"version\":1}\n"), 0o600); err != nil {
			t.Fatalf("write symlink target: %v", err)
		}
		if err := os.Symlink(target, filepath.Join(symDir, layout.VersionMarkerFile)); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if err := layout.ValidateDirVersion(symDir); !errors.Is(err, layout.ErrInvalidLayoutVersion) {
			t.Fatalf("ValidateDirVersion(symlink) err = %v, want ErrInvalidLayoutVersion", err)
		}
	}

	// 4. Split-volume overrides: unused DataDir is not created, while DBDir/CASDir/BucketsDir are stamped.
	splitBase := t.TempDir()
	unusedData := filepath.Join(splitBase, "unused-data")
	split, err := layout.Resolve(layout.Options{
		DataDir:    unusedData,
		DBDir:      filepath.Join(splitBase, "nvme-db"),
		CASDir:     filepath.Join(splitBase, "nas-cas"),
		BucketsDir: filepath.Join(splitBase, "nas-buckets"),
		BackupDir:  filepath.Join(splitBase, "nas-backups"),
	})
	if err != nil {
		t.Fatalf("Resolve split: %v", err)
	}
	// Read-only ValidateVersion on nonexistent dirs must succeed without creating them.
	if err := split.ValidateVersion(); err != nil {
		t.Fatalf("ValidateVersion(empty split): %v", err)
	}
	if _, err := os.Stat(split.DBDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ValidateVersion should not create DBDir, stat err = %v", err)
	}

	if err := split.Ensure(); err != nil {
		t.Fatalf("Ensure split: %v", err)
	}
	if _, err := os.Stat(unusedData); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unused DataDir should not be created when all subdirs are overridden, stat err = %v", err)
	}
	for _, dir := range []string{split.DBDir, split.CASDir, split.BucketsDir} {
		if _, err := os.Stat(filepath.Join(dir, layout.VersionMarkerFile)); err != nil {
			t.Fatalf("expected version marker in %s: %v", dir, err)
		}
	}
}
