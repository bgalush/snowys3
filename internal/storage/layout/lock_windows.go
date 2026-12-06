//go:build windows

package layout

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
)

// FileLock holds an exclusive advisory lock on <DBDir>/snowy.lock.
type FileLock struct {
	mu   sync.Mutex
	file *os.File
}

// AcquireLock acquires a non-blocking exclusive advisory lock on path.
func AcquireLock(path string) (*FileLock, error) {
	cleanPath := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(cleanPath), DirMode); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}

	f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_RDWR, FileMode) //nolint:gosec // G304: lock path resolved from operator data/db dir
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", cleanPath, err)
	}

	var ol windows.Overlapped
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	if err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, fmt.Errorf("%w (%s)", ErrLocked, cleanPath)
		}
		return nil, fmt.Errorf("lock %s: %w", cleanPath, err)
	}

	return &FileLock{file: f}, nil
}

// Release unlocks and closes the lock file. Calling Release multiple times is safe.
func (l *FileLock) Release() error {
	if l == nil {
		return nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return nil
	}

	f := l.file
	l.file = nil

	var ol windows.Overlapped
	unlockErr := windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
	closeErr := f.Close()
	return errors.Join(unlockErr, closeErr)
}
