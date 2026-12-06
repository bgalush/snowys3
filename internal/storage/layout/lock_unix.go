//go:build unix

package layout

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// FileLock holds an exclusive advisory lock on <DBDir>/snowy.lock.
type FileLock struct {
	mu   sync.Mutex
	file *os.File
}

// AcquireLock acquires a non-blocking exclusive advisory lock on path.
func AcquireLock(path string) (*FileLock, error) {
	cleanPath := filepath.Clean(path)
	if err := ensurePrivateDir(filepath.Dir(cleanPath)); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_RDWR, FileMode) //nolint:gosec // G304: lock path resolved from operator data/db dir
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", cleanPath, err)
	}

	if err := tightenOpenFile(f, cleanPath); err != nil {
		_ = f.Close()
		return nil, err
	}

	fd, err := unixFD(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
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

	var unlockErr error
	if fd, err := unixFD(f); err != nil {
		unlockErr = err
	} else {
		unlockErr = unix.Flock(fd, unix.LOCK_UN)
	}
	closeErr := f.Close()
	return errors.Join(unlockErr, closeErr)
}

func unixFD(f *os.File) (int, error) {
	fd := f.Fd()
	if fd > math.MaxInt {
		return 0, fmt.Errorf("file descriptor %d overflows int", fd)
	}
	return int(fd), nil
}
