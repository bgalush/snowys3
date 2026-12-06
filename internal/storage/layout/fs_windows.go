//go:build windows

package layout

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// SyncDir flushes directory entry metadata to disk on POSIX systems. No-op on Windows.
func SyncDir(string) error {
	return nil
}

// SyncRootDir opens relDir (or "." if empty) inside an os.Root and fsyncs it on POSIX. No-op on Windows.
func SyncRootDir(*os.Root, string) error {
	return nil
}

// RemoveReadOnly removes path, clearing read-only attributes on Windows before unlinking.
// Preserves os.ErrNotExist if path does not exist.
func RemoveReadOnly(path string) error {
	clean := filepath.Clean(path)
	if err := os.Chmod(clean, FileMode); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear read-only attribute on %s: %w", clean, err)
	}
	return os.Remove(clean)
}

// FreeSpace returns available bytes for unprivileged callers on the filesystem containing path.
func FreeSpace(path string) (int64, error) {
	clean := filepath.Clean(path)
	ptr, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return 0, fmt.Errorf("encode path %s: %w", clean, err)
	}

	var avail uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &avail, nil, nil); err != nil {
		return 0, fmt.Errorf("get disk free space %s: %w", clean, err)
	}
	if avail > math.MaxInt64 {
		return math.MaxInt64, nil
	}
	return int64(avail), nil
}
