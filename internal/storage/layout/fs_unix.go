//go:build unix

package layout

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// SyncDir flushes directory entry metadata to disk on POSIX systems. No-op on Windows.
func SyncDir(dirPath string) error {
	cleanPath := filepath.Clean(dirPath)
	f, err := os.Open(cleanPath) //nolint:gosec // G304: directory path resolved from storage layout
	if err != nil {
		return fmt.Errorf("open dir %s: %w", cleanPath, err)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	return errors.Join(syncErr, closeErr)
}

// SyncRootDir opens relDir (or "." if empty) inside an os.Root and fsyncs it on POSIX. No-op on Windows.
func SyncRootDir(root *os.Root, relDir string) error {
	if root == nil {
		return errors.New("sync root dir: nil root")
	}
	if relDir == "" {
		relDir = "."
	}
	f, err := root.Open(relDir)
	if err != nil {
		return fmt.Errorf("open root dir %s: %w", relDir, err)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	return errors.Join(syncErr, closeErr)
}

// RemoveReadOnly removes path, clearing read-only attributes on Windows before unlinking.
// Preserves os.ErrNotExist if path does not exist.
func RemoveReadOnly(path string) error {
	return os.Remove(filepath.Clean(path))
}

// FreeSpace returns available bytes for unprivileged callers on the filesystem containing path.
func FreeSpace(path string) (int64, error) {
	cleanPath := filepath.Clean(path)
	var st unix.Statfs_t
	if err := unix.Statfs(cleanPath, &st); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", cleanPath, err)
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("statfs %s: invalid block size %d", cleanPath, st.Bsize)
	}

	bsize := uint64(st.Bsize)
	bavail := st.Bavail
	if bavail > uint64(math.MaxInt64)/bsize {
		return math.MaxInt64, nil
	}
	avail := bavail * bsize
	if avail > math.MaxInt64 {
		return math.MaxInt64, nil
	}
	return int64(avail), nil
}
