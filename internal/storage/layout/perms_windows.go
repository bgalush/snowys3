//go:build windows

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
	info, err := os.Stat(cleanDir)
	if err != nil {
		return fmt.Errorf("stat directory %s: %w", cleanDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("path %s exists and is not a directory", cleanDir)
	}
	return nil
}

// EnsurePrivateFile creates path if absent inside its parent directory.
func EnsurePrivateFile(path string) error {
	cleanPath := filepath.Clean(path)
	if err := ensurePrivateDir(filepath.Dir(cleanPath)); err != nil {
		return err
	}

	f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_RDWR, FileMode) //nolint:gosec // G304: path resolved from operator data/db dir
	if err != nil {
		return fmt.Errorf("open private file %s: %w", cleanPath, err)
	}
	return f.Close()
}

// TightenFileIfExists is a no-op on Windows where POSIX mode bits do not govern ACLs.
func TightenFileIfExists(string) error {
	return nil
}
