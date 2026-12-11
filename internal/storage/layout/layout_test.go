package layout_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/bgalush/snowys3/internal/storage/layout"
)

func mustResolve(t *testing.T, opts layout.Options) layout.Dirs {
	t.Helper()
	dirs, err := layout.Resolve(opts)
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	return dirs
}

func assertNotExist(t *testing.T, path, msg string) {
	t.Helper()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s (%s): stat err = %v, want os.ErrNotExist", msg, path, err)
	}
}

func assertPerm(t *testing.T, path string, wantDir bool, wantPerm os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if wantDir && !info.IsDir() {
		t.Fatalf("%s is not a directory", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != wantPerm {
		t.Fatalf("%s perm = %#o, want %#o", path, info.Mode().Perm(), wantPerm)
	}
}

func assertVersionMarkerV1(t *testing.T, dir string) {
	t.Helper()
	markerPath := filepath.Join(dir, layout.VersionMarkerFile)
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatalf("read marker %s: %v", markerPath, err)
	}
	if string(raw) != "{\"version\":1}\n" {
		t.Fatalf("marker %s = %q, want %q", markerPath, string(raw), "{\"version\":1}\n")
	}
	assertPerm(t, markerPath, false, layout.FileMode)
}

func assertErrIs(t *testing.T, err, target error, label string) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s err = %v, want %v", label, err, target)
	}
}

func TestResolveRelativeAndSplitVolumes(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)

	dirs := mustResolve(t, layout.Options{DataDir: "./data"})
	wantData := filepath.Join(base, "data")
	checks := [][2]string{
		{dirs.DataDir, wantData},
		{dirs.DBPath(), filepath.Join(wantData, "db", "snowy.sqlite")},
		{dirs.LockPath(), filepath.Join(wantData, "db", "snowy.lock")},
		{dirs.VectorsDir, filepath.Join(wantData, "vectors")},
		{dirs.VectorsDBPath(), filepath.Join(wantData, "vectors", "vectors.sqlite")},
	}
	for _, c := range checks {
		if c[0] != c[1] {
			t.Fatalf("resolved path = %q, want %q", c[0], c[1])
		}
	}

	nasCAS := filepath.Join(base, "nas", "cas")
	nasBuckets := filepath.Join(base, "nas", "buckets")
	nasBackups := filepath.Join(base, "nas", "backups")
	split := mustResolve(t, layout.Options{
		DataDir:    "./data",
		DBDir:      "./nvme/db",
		CASDir:     nasCAS,
		BucketsDir: nasBuckets,
		BackupDir:  nasBackups,
		VectorsDir: "./nvme/vectors",
	})
	splitChecks := [][2]string{
		{split.DBDir, filepath.Join(base, "nvme", "db")},
		{split.VectorsDir, filepath.Join(base, "nvme", "vectors")},
		{split.VectorsDBPath(), filepath.Join(base, "nvme", "vectors", "vectors.sqlite")},
		{split.CASDir, nasCAS},
		{split.BucketsDir, nasBuckets},
		{split.BackupDir, nasBackups},
	}
	for _, c := range splitChecks {
		if c[0] != c[1] {
			t.Fatalf("split path = %q, want %q", c[0], c[1])
		}
	}

	if err := split.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	assertNotExist(t, split.VectorsDir, "Ensure must keep VectorsDir lazy")
	for _, dir := range []string{split.DBDir, split.CASBlobsDir(), split.CASStagingDir(), split.BucketsDir, split.BackupDir} {
		assertPerm(t, dir, true, layout.DirMode)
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
	for range 2 {
		if err := first.Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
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

	dirs := mustResolve(t, layout.Options{DataDir: t.TempDir()})
	targetDirs := []string{dirs.DBDir, dirs.BackupDir, dirs.CASDir, dirs.BucketsDir}
	for _, dir := range targetDirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("pre-create %s: %v", dir, err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("chmod 0755 %s: %v", dir, err)
		}
	}
	for _, file := range []string{dirs.DBPath(), dirs.LockPath()} {
		if err := os.WriteFile(file, nil, 0o644); err != nil {
			t.Fatalf("pre-create %s: %v", file, err)
		}
		if err := os.Chmod(file, 0o644); err != nil {
			t.Fatalf("chmod 0644 %s: %v", file, err)
		}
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

	for _, dir := range targetDirs {
		assertPerm(t, dir, true, layout.DirMode)
	}
	for _, file := range []string{dirs.DBPath(), dirs.LockPath()} {
		assertPerm(t, file, false, layout.FileMode)
	}
}

func TestLayoutVersionMarkerInitValidateAndDowngradeGuard(t *testing.T) {
	t.Parallel()
	t.Run("unified_init_and_v2_downgrade_guard", testLayoutUnifiedInitAndV2Guard)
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
		t.Run(bad.name, func(t *testing.T) { testLayoutInvalidMarker(t, bad.content) })
	}
	t.Run("symlink_rejected", testLayoutSymlinkMarkerRejected)
	t.Run("split_volume_skips_unused_data_dir", testLayoutSplitVolumeSkipsUnusedDataDir)
}

func testLayoutUnifiedInitAndV2Guard(t *testing.T) {
	t.Parallel()
	dirs := mustResolve(t, layout.Options{DataDir: t.TempDir()})
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	for _, dir := range []string{dirs.DataDir, dirs.DBDir, dirs.CASDir, dirs.BucketsDir} {
		assertVersionMarkerV1(t, dir)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	if err := dirs.ValidateVersion(); err != nil {
		t.Fatalf("ValidateVersion: %v", err)
	}

	futureMarker := filepath.Join(dirs.CASDir, layout.VersionMarkerFile)
	if err := os.WriteFile(futureMarker, []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write future marker: %v", err)
	}
	assertErrIs(t, dirs.ValidateVersion(), layout.ErrUnsupportedLayoutVersion, "ValidateVersion(v2)")
	assertErrIs(t, dirs.Ensure(), layout.ErrUnsupportedLayoutVersion, "Ensure(v2)")
}

func testLayoutInvalidMarker(t *testing.T, content string) {
	t.Parallel()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, layout.VersionMarkerFile), []byte(content), 0o600); err != nil {
		t.Fatalf("write bad marker: %v", err)
	}
	assertErrIs(t, layout.ValidateDirVersion(d), layout.ErrInvalidLayoutVersion, "ValidateDirVersion")
	assertErrIs(t, layout.EnsureDirVersion(d), layout.ErrInvalidLayoutVersion, "EnsureDirVersion")
}

func testLayoutSymlinkMarkerRejected(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on Windows")
	}
	symDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte("{\"version\":1}\n"), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(symDir, layout.VersionMarkerFile)); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	assertErrIs(t, layout.ValidateDirVersion(symDir), layout.ErrInvalidLayoutVersion, "ValidateDirVersion(symlink)")
}

func testLayoutSplitVolumeSkipsUnusedDataDir(t *testing.T) {
	t.Parallel()
	splitBase := t.TempDir()
	unusedData := filepath.Join(splitBase, "unused-data")
	split := mustResolve(t, layout.Options{
		DataDir:    unusedData,
		DBDir:      filepath.Join(splitBase, "nvme-db"),
		CASDir:     filepath.Join(splitBase, "nas-cas"),
		BucketsDir: filepath.Join(splitBase, "nas-buckets"),
		BackupDir:  filepath.Join(splitBase, "nas-backups"),
	})
	if err := split.ValidateVersion(); err != nil {
		t.Fatalf("ValidateVersion(empty split): %v", err)
	}
	assertNotExist(t, split.DBDir, "ValidateVersion must not create DBDir")

	if err := split.Ensure(); err != nil {
		t.Fatalf("Ensure split: %v", err)
	}
	assertNotExist(t, unusedData, "unused DataDir should not be created")
	for _, dir := range []string{split.DBDir, split.CASDir, split.BucketsDir} {
		assertVersionMarkerV1(t, dir)
	}
}

func TestVectorsDirLazyInitAndVersionValidation(t *testing.T) {
	t.Parallel()
	t.Run("lazy_init_and_marker_validation", testVectorsDirLazyInitAndMarkers)
	t.Run("empty_and_split_override", testVectorsDirEmptyAndSplitOverride)
}

func testVectorsDirLazyInitAndMarkers(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	dirs := mustResolve(t, layout.Options{DataDir: base})
	wantVectorsDir := filepath.Join(base, "vectors")
	if dirs.VectorsDir != wantVectorsDir || dirs.VectorsDBPath() != filepath.Join(wantVectorsDir, "vectors.sqlite") {
		t.Fatalf("unexpected vectors paths: dir=%q db=%q", dirs.VectorsDir, dirs.VectorsDBPath())
	}

	if err := dirs.ValidateVersion(); err != nil {
		t.Fatalf("ValidateVersion before Ensure: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	assertNotExist(t, dirs.VectorsDir, "Ensure must not eagerly create VectorsDir")
	if slices.Contains(dirs.VersionMarkerDirs(), dirs.VectorsDir) {
		t.Fatalf("VersionMarkerDirs() unexpectedly included nonexistent VectorsDir %q", dirs.VectorsDir)
	}

	if err := dirs.EnsureVectorsDir(); err != nil {
		t.Fatalf("EnsureVectorsDir: %v", err)
	}
	assertPerm(t, dirs.VectorsDir, true, layout.DirMode)
	assertVersionMarkerV1(t, dirs.VectorsDir)
	if !slices.Contains(dirs.VersionMarkerDirs(), dirs.VectorsDir) {
		t.Fatalf("VersionMarkerDirs() missing existing VectorsDir %q", dirs.VectorsDir)
	}
	if err := dirs.EnsureVectorsDir(); err != nil {
		t.Fatalf("second EnsureVectorsDir: %v", err)
	}
	if err := dirs.ValidateVersion(); err != nil {
		t.Fatalf("ValidateVersion with v1 vectors marker: %v", err)
	}

	markerPath := filepath.Join(dirs.VectorsDir, layout.VersionMarkerFile)
	if err := os.WriteFile(markerPath, []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write v2 vectors marker: %v", err)
	}
	assertErrIs(t, dirs.ValidateVersion(), layout.ErrUnsupportedLayoutVersion, "ValidateVersion(vectors v2)")
	assertErrIs(t, dirs.Ensure(), layout.ErrUnsupportedLayoutVersion, "Ensure(vectors v2)")
	assertErrIs(t, dirs.EnsureVectorsDir(), layout.ErrUnsupportedLayoutVersion, "EnsureVectorsDir(vectors v2)")

	if err := os.WriteFile(markerPath, []byte("{bad"), 0o600); err != nil {
		t.Fatalf("write bad vectors marker: %v", err)
	}
	assertErrIs(t, dirs.ValidateVersion(), layout.ErrInvalidLayoutVersion, "ValidateVersion(vectors bad)")
}

func testVectorsDirEmptyAndSplitOverride(t *testing.T) {
	t.Parallel()
	if err := (layout.Dirs{}).EnsureVectorsDir(); err == nil {
		t.Fatal("EnsureVectorsDir on empty Dirs = nil, want error")
	}

	v2Data := t.TempDir()
	if err := os.WriteFile(filepath.Join(v2Data, layout.VersionMarkerFile), []byte("{\"version\":2}\n"), 0o600); err != nil {
		t.Fatalf("write v2 data marker: %v", err)
	}
	nestedDirs := mustResolve(t, layout.Options{DataDir: v2Data})
	assertErrIs(t, nestedDirs.EnsureVectorsDir(), layout.ErrUnsupportedLayoutVersion, "EnsureVectorsDir under v2 DataDir")
	assertNotExist(t, nestedDirs.VectorsDir, "EnsureVectorsDir must not create under v2 DataDir")

	splitOverride := filepath.Join(t.TempDir(), "nvme-vectors")
	splitDirs := mustResolve(t, layout.Options{DataDir: v2Data, VectorsDir: splitOverride})
	if splitDirs.VectorsDir != splitOverride {
		t.Fatalf("splitDirs.VectorsDir = %q, want %q", splitDirs.VectorsDir, splitOverride)
	}
	if err := splitDirs.EnsureVectorsDir(); err != nil {
		t.Fatalf("EnsureVectorsDir(splitOverride): %v", err)
	}
	assertVersionMarkerV1(t, splitOverride)
}
