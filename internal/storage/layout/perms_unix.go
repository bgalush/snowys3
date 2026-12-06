//go:build unix

package layout

import (
	"fmt"
	"os"
	"path/filepath"
)

func ensurePrivateDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	if err := os.MkdirAll(cleanDir, DirMode); err != nil {
		return fmt.Errorf("create directory %s: %w", cleanDir, err)
	}

	info, err := os.Lstat(cleanDir)
	if err != nil {
		return fmt.Errorf("stat directory %s: %w", cleanDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("path %s exists and is not a directory", cleanDir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(cleanDir, DirMode); err != nil {
			return fmt.Errorf("restrict permissions on directory %s: %w", cleanDir, err)
		}
	}
	return nil
}

// EnsurePrivateFile creates path (if absent) and enforces 0600 permissions inside a 0700 parent directory.
func EnsurePrivateFile(path string) error {
	cleanPath := filepath.Clean(path)
	if err := ensurePrivateDir(filepath.Dir(cleanPath)); err != nil {
		return err
	}

	f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_RDWR, FileMode) //nolint:gosec // G304: path resolved from operator data/db dir
	if err != nil {
		return fmt.Errorf("open private file %s: %w", cleanPath, err)
	}

	chmodErr := tightenOpenFile(f, cleanPath)
	closeErr := f.Close()
	if chmodErr != nil {
		return chmodErr
	}
	return closeErr
}

func tightenOpenFile(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(FileMode); err != nil {
			return fmt.Errorf("restrict permissions on %s: %w", path, err)
		}
	}
	return nil
}

// TightenFileIfExists enforces 0600 permissions on an existing regular file (such as SQLite -wal/-shm sidecars).
func TightenFileIfExists(path string) error {
	cleanPath := filepath.Clean(path)
	info, err := os.Lstat(cleanPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", cleanPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to modify symlink %s", cleanPath)
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(cleanPath, FileMode); err != nil {
			return fmt.Errorf("restrict permissions on %s: %w", cleanPath, err)
		}
	}
	return nil
}
