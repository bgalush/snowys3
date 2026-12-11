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
	if dirs.VectorsDir != filepath.Join(wantData, "vectors") {
		t.Fatalf("VectorsDir = %q, want %q", dirs.VectorsDir, filepath.Join(wantData, "vectors"))
	}
	if dirs.VectorsDBPath() != filepath.Join(wantData, "vectors", "vectors.sqlite") {
		t.Fatalf("VectorsDBPath = %q, want %q", dirs.VectorsDBPath(), filepath.Join(wantData, "vectors", "vectors.sqlite"))
	}

	nvmeDB := filepath.Join(base, "nvme", "db")
	nvmeVectors := filepath.Join(base, "nvme", "vectors")
	nasCAS := filepath.Join(base, "nas", "cas")
	nasBuckets := filepath.Join(base, "nas", "buckets")
	nasBackups := filepath.Join(base, "nas", "backups")

	split, err := layout.Resolve(layout.Options{
		DataDir:    "./data",
		DBDir:      "./nvme/db",
		CASDir:     nasCAS,
		BucketsDir: nasBuckets,
		BackupDir:  nasBackups,
		VectorsDir: "./nvme/vectors",
	})
	if err != nil {
		t.Fatalf("Resolve split: %v", err)
	}

	if split.DBDir != nvmeDB {
		t.Fatalf("DBDir = %q, want %q", split.DBDir, nvmeDB)
	}
	if split.VectorsDir != nvmeVectors {
		t.Fatalf("VectorsDir = %q, want %q", split.VectorsDir, nvmeVectors)
	}
	if split.VectorsDBPath() != filepath.Join(nvmeVectors, "vectors.sqlite") {
		t.Fatalf("split VectorsDBPath = %q, want %q", split.VectorsDBPath(), filepath.Join(nvmeVectors, "vectors.sqlite"))
	}
	if split.CASDir != nasCAS || split.BucketsDir != nasBuckets || split.BackupDir != nasBackups {
		t.Fatalf("unexpected split dirs: %+v", split)
	}

	if err := split.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if _, err := os.Stat(split.VectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Ensure must keep VectorsDir lazy, stat err = %v", err)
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

func TestVectorsDirLazyInitAndVersionValidation(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: base})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	wantVectorsDir := filepath.Join(base, "vectors")
	if dirs.VectorsDir != wantVectorsDir {
		t.Fatalf("VectorsDir = %q, want %q", dirs.VectorsDir, wantVectorsDir)
	}
	if dirs.VectorsDBPath() != filepath.Join(wantVectorsDir, "vectors.sqlite") {
		t.Fatalf("VectorsDBPath = %q, want %q", dirs.VectorsDBPath(), filepath.Join(wantVectorsDir, "vectors.sqlite"))
	}

	// ValidateVersion and Ensure must succeed without creating vectors/.
	if err := dirs.ValidateVersion(); err != nil {
		t.Fatalf("ValidateVersion before Ensure: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if _, err := os.Stat(dirs.VectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Ensure created VectorsDir eagerly, stat err = %v", err)
	}
	for _, dir := range dirs.VersionMarkerDirs() {
		if dir == dirs.VectorsDir {
			t.Fatalf("VersionMarkerDirs() unexpectedly included nonexistent VectorsDir %q", dir)
		}
	}

	// EnsureVectorsDir lazily creates vectors/ (0700) and stamps 0600 {"version":1}\n.
	if err := dirs.EnsureVectorsDir(); err != nil {
		t.Fatalf("EnsureVectorsDir: %v", err)
	}
	dirInfo, err := os.Stat(dirs.VectorsDir)
	if err != nil {
		t.Fatalf("stat VectorsDir: %v", err)
	}
	if !dirInfo.IsDir() {
		t.Fatalf("VectorsDir is not a directory")
	}
	if runtime.GOOS != "windows" && dirInfo.Mode().Perm() != layout.DirMode {
		t.Fatalf("VectorsDir perm = %#o, want %#o", dirInfo.Mode().Perm(), layout.DirMode)
	}

	markerPath := filepath.Join(dirs.VectorsDir, layout.VersionMarkerFile)
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatalf("read vectors marker: %v", err)
	}
	if string(raw) != "{\"version\":1}\n" {
		t.Fatalf("vectors marker = %q, want %q", string(raw), "{\"version\":1}\n")
	}
	if runtime.GOOS != "windows" {
		markerInfo, err := os.Stat(markerPath)
		if err != nil {
			t.Fatalf("stat vectors marker: %v", err)
		}
		if markerInfo.Mode().Perm() != layout.FileMode {
			t.Fatalf("vectors marker perm = %#o, want %#o", markerInfo.Mode().Perm(), layout.FileMode)
		}
	}

	// Once VectorsDir exists, VersionMarkerDirs() includes it and repeated calls stay idempotent.
	var foundVectors bool
	for _, dir := range dirs.VersionMarkerDirs() {
		if dir == dirs.VectorsDir {
			foundVectors = true
		}
	}
	if !foundVectors {
		t.Fatalf("VersionMarkerDirs() = %v, want to include existing VectorsDir %q", dirs.VersionMarkerDirs(), dirs.VectorsDir)
	}
	if err := dirs.EnsureVectorsDir(); err != nil {
		t.Fatalf("second EnsureVectorsDir: %v", err)
	}
	if err := dirs.ValidateVersion(); err != nil {
		t.Fatalf("ValidateVersion with v1 vectors marker: %v", err)
	}

	// Future layout version in vectors/.snowy-layout-version fails fast everywhere.
	if err := os.WriteFile(markerPath, []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write v2 vectors marker: %v", err)
	}
	if err := dirs.ValidateVersion(); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("ValidateVersion(vectors v2) err = %v, want ErrUnsupportedLayoutVersion", err)
	}
	if err := dirs.Ensure(); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("Ensure(vectors v2) err = %v, want ErrUnsupportedLayoutVersion", err)
	}
	if err := dirs.EnsureVectorsDir(); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("EnsureVectorsDir(vectors v2) err = %v, want ErrUnsupportedLayoutVersion", err)
	}

	// Malformed marker in vectors/ fails with ErrInvalidLayoutVersion.
	if err := os.WriteFile(markerPath, []byte("{bad"), 0o600); err != nil {
		t.Fatalf("write bad vectors marker: %v", err)
	}
	if err := dirs.ValidateVersion(); !errors.Is(err, layout.ErrInvalidLayoutVersion) {
		t.Fatalf("ValidateVersion(vectors bad) err = %v, want ErrInvalidLayoutVersion", err)
	}

	// Empty VectorsDir is rejected cleanly by EnsureVectorsDir.
	if err := (layout.Dirs{}).EnsureVectorsDir(); err == nil {
		t.Fatal("EnsureVectorsDir on empty Dirs = nil, want error")
	}

	// Explicit override on a split volume: EnsureVectorsDir creates and stamps the override path,
	// and if parent DataDir holds v2, EnsureVectorsDir fails fast before creating nested vectors/.
	v2Data := t.TempDir()
	if err := os.WriteFile(filepath.Join(v2Data, layout.VersionMarkerFile), []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write v2 data marker: %v", err)
	}
	nestedDirs, err := layout.Resolve(layout.Options{DataDir: v2Data})
	if err != nil {
		t.Fatalf("Resolve v2Data: %v", err)
	}
	if err := nestedDirs.EnsureVectorsDir(); !errors.Is(err, layout.ErrUnsupportedLayoutVersion) {
		t.Fatalf("EnsureVectorsDir under v2 DataDir err = %v, want ErrUnsupportedLayoutVersion", err)
	}
	if _, err := os.Stat(nestedDirs.VectorsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("EnsureVectorsDir should not create VectorsDir under v2 DataDir, stat err = %v", err)
	}

	// Explicit split override independent of v2Data succeeds cleanly.
	splitOverride := filepath.Join(t.TempDir(), "nvme-vectors")
	splitDirs, err := layout.Resolve(layout.Options{
		DataDir:    v2Data,
		VectorsDir: splitOverride,
	})
	if err != nil {
		t.Fatalf("Resolve splitOverride: %v", err)
	}
	if splitDirs.VectorsDir != splitOverride {
		t.Fatalf("splitDirs.VectorsDir = %q, want %q", splitDirs.VectorsDir, splitOverride)
	}
	if err := splitDirs.EnsureVectorsDir(); err != nil {
		t.Fatalf("EnsureVectorsDir(splitOverride): %v", err)
	}
	if _, err := os.Stat(filepath.Join(splitOverride, layout.VersionMarkerFile)); err != nil {
		t.Fatalf("expected marker in splitOverride: %v", err)
	}
}
