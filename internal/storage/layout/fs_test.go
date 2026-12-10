package layout_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bgalush/snowys3/internal/storage/layout"
)

func TestSyncDirAndSyncRootDir(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	sub := filepath.Join(base, "nested", "dir")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	if err := layout.SyncDir(sub); err != nil {
		t.Fatalf("SyncDir(valid): %v", err)
	}

	missing := filepath.Join(base, "does-not-exist")
	if err := layout.SyncDir(missing); runtime.GOOS != "windows" && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SyncDir(missing) err = %v, want os.ErrNotExist", err)
	}

	if err := layout.SyncRootDir(nil, "."); runtime.GOOS != "windows" && err == nil {
		t.Fatal("SyncRootDir(nil, .) = nil, want error")
	}

	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	if err := layout.SyncRootDir(root, ""); err != nil {
		t.Fatalf("SyncRootDir(root, \"\"): %v", err)
	}
	if err := layout.SyncRootDir(root, "nested/dir"); err != nil {
		t.Fatalf("SyncRootDir(root, nested/dir): %v", err)
	}

	if err := layout.SyncRootDir(root, "missing-subdir"); runtime.GOOS != "windows" && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SyncRootDir(missing-subdir) err = %v, want os.ErrNotExist", err)
	}
	if err := layout.SyncRootDir(root, "../outside"); runtime.GOOS != "windows" && err == nil {
		t.Fatal("SyncRootDir(../outside) = nil, want containment error")
	}
}

func TestRemoveReadOnly(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	roFile := filepath.Join(base, "readonly.blob")
	if err := os.WriteFile(roFile, []byte("immutable"), 0o444); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(roFile, 0o444); err != nil {
			t.Fatalf("Chmod 0444: %v", err)
		}
	}

	if err := layout.RemoveReadOnly(roFile); err != nil {
		t.Fatalf("RemoveReadOnly(readonly): %v", err)
	}
	if _, err := os.Stat(roFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat after RemoveReadOnly err = %v, want os.ErrNotExist", err)
	}

	missing := filepath.Join(base, "never-existed")
	if err := layout.RemoveReadOnly(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RemoveReadOnly(missing) err = %v, want os.ErrNotExist", err)
	}
}

func TestFreeSpace(t *testing.T) {
	t.Parallel()
	avail, err := layout.FreeSpace(t.TempDir())
	if err != nil {
		t.Fatalf("FreeSpace(TempDir): %v", err)
	}
	if avail <= 0 {
		t.Fatalf("FreeSpace(TempDir) = %d, want > 0", avail)
	}

	if _, err := layout.FreeSpace(filepath.Join(t.TempDir(), "nonexistent")); err == nil {
		t.Fatal("FreeSpace(nonexistent) = nil, want error")
	}
}
