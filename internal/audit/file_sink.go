package audit

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxSizeBytes is the default built-in file rotation size threshold (100 MiB).
	DefaultMaxSizeBytes int64 = 100 << 20
	// DefaultMaxBackups is the default maximum number of rotated audit files to retain.
	DefaultMaxBackups = 10
	// DefaultMaxAge is the default maximum age of rotated audit files before pruning (30 days).
	DefaultMaxAge = 30 * 24 * time.Hour

	auditDirPerm  os.FileMode = 0o750
	auditFilePerm os.FileMode = 0o600

	backupTimestampLayout = "20060102T150405.000000000Z"
)

// FileSinkOptions configures a pure-Go RotatingFileSink.
type FileSinkOptions struct {
	// Path is the active JSONL audit file path. Required.
	Path string
	// MaxSizeBytes triggers built-in rotation when current size + len(line) > MaxSizeBytes.
	// Zero disables built-in size rotation (e.g., when external logrotate + SIGHUP is used).
	// A negative value falls back to DefaultMaxSizeBytes (100 MiB).
	MaxSizeBytes int64
	// MaxBackups limits the number of retained rotated backups.
	// Zero disables count-based pruning. A negative value falls back to DefaultMaxBackups (10).
	MaxBackups int
	// MaxAge limits the maximum age of retained rotated backups.
	// Zero disables age-based pruning. A negative value falls back to DefaultMaxAge (30 days).
	MaxAge time.Duration
	// Compress gzip-compresses rotated backup files with a .gz suffix when true.
	Compress bool
	// Now overrides the clock for backup naming and MaxAge pruning (defaults to time.Now).
	Now func() time.Time
}

// DefaultFileSinkOptions returns FileSinkOptions populated with SnowyS3's production defaults
// (100 MiB max size, 10 backups, 30-day max age, gzip compression enabled).
func DefaultFileSinkOptions(path string) FileSinkOptions {
	return FileSinkOptions{
		Path:         path,
		MaxSizeBytes: DefaultMaxSizeBytes,
		MaxBackups:   DefaultMaxBackups,
		MaxAge:       DefaultMaxAge,
		Compress:     true,
	}
}

// RotatingFileSink is a pure-Go, zero-dependency append-only JSONL file sink supporting
// 0750 directory / 0600 file permissions, size/count/age rotation, gzip compression,
// optional fsync per write, and SIGHUP-safe Reopen().
type RotatingFileSink struct {
	mu           sync.Mutex
	opts         FileSinkOptions
	now          func() time.Time
	file         *os.File
	size         int64
	closed       bool
	lastRotateTS time.Time
}

// NewRotatingFileSink creates and opens a RotatingFileSink at opts.Path, ensuring the
// parent directory exists with 0750 permissions and the active file has 0600 permissions.
func NewRotatingFileSink(opts FileSinkOptions) (*RotatingFileSink, error) {
	if strings.TrimSpace(opts.Path) == "" {
		return nil, ErrInvalidFilePath
	}
	if opts.MaxSizeBytes < 0 {
		opts.MaxSizeBytes = DefaultMaxSizeBytes
	}
	if opts.MaxBackups < 0 {
		opts.MaxBackups = DefaultMaxBackups
	}
	if opts.MaxAge < 0 {
		opts.MaxAge = DefaultMaxAge
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	s := &RotatingFileSink{
		opts: opts,
		now:  nowFn,
	}
	if err := s.openLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// Name returns the safe sink identifier "file" (never the filesystem path).
func (s *RotatingFileSink) Name() string {
	return SinkNameFile
}

// Write appends a single JSONL line, rotating first if MaxSizeBytes > 0 and adding line
// would exceed MaxSizeBytes on a non-empty file. When sync is true, file.Sync() is called.
func (s *RotatingFileSink) Write(line []byte, sync bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrSinkClosed
	}

	buf := ensureNewline(line)
	if s.file == nil {
		if err := s.openLocked(); err != nil {
			return err
		}
	}

	if s.opts.MaxSizeBytes > 0 && s.size > 0 && s.size+int64(len(buf)) > s.opts.MaxSizeBytes {
		if err := s.rotateLocked(); err != nil {
			return err
		}
	}

	n, err := s.file.Write(buf)
	if err != nil {
		return fmt.Errorf("audit file sink write: %w", err)
	}
	if n < len(buf) {
		return io.ErrShortWrite
	}
	s.size += int64(n)

	if sync {
		if err := s.file.Sync(); err != nil {
			return fmt.Errorf("audit file sink sync: %w", err)
		}
	}
	return nil
}

// Reopen closes the current file handle (if open) and opens or creates opts.Path with
// 0600 permissions. Intended for SIGHUP integration with external logrotate.
func (s *RotatingFileSink) Reopen() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrSinkClosed
	}

	var closeErr error
	if s.file != nil {
		_ = s.file.Sync()
		closeErr = s.file.Close()
		s.file = nil
		s.size = 0
	}

	if err := s.openLocked(); err != nil {
		return errors.Join(closeErr, err)
	}
	return closeErr
}

// Close syncs and closes the active file handle cleanly. Close is idempotent.
func (s *RotatingFileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true

	if s.file == nil {
		return nil
	}
	syncErr := s.file.Sync()
	closeErr := s.file.Close()
	s.file = nil
	s.size = 0
	return errors.Join(syncErr, closeErr)
}

func (s *RotatingFileSink) openLocked() error {
	dir := filepath.Dir(s.opts.Path)
	if err := os.MkdirAll(dir, auditDirPerm); err != nil {
		return fmt.Errorf("audit file sink mkdir: %w", err)
	}
	if runtime.GOOS != "windows" {
		if dirInfo, statErr := os.Lstat(dir); statErr == nil &&
			dirInfo.IsDir() &&
			dirInfo.Mode()&os.ModeSticky == 0 &&
			dirInfo.Mode().Perm()&0o027 != 0 {
			if err := os.Chmod(dir, auditDirPerm); err != nil {
				return fmt.Errorf("audit file sink chmod dir: %w", err)
			}
		}
	}

	//nolint:gosec // G304: operator-configured audit log path
	f, err := os.OpenFile(s.opts.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, auditFilePerm)
	if err != nil {
		return fmt.Errorf("audit file sink open: %w", err)
	}

	if err := f.Chmod(auditFilePerm); err != nil {
		_ = f.Close()
		return fmt.Errorf("audit file sink chmod: %w", err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("audit file sink stat: %w", err)
	}

	s.file = f
	s.size = info.Size()
	return nil
}

func (s *RotatingFileSink) rotateLocked() error {
	if s.file != nil {
		_ = s.file.Sync()
		if err := s.file.Close(); err != nil {
			s.file = nil
			s.size = 0
			return fmt.Errorf("audit file sink close before rotate: %w", err)
		}
		s.file = nil
		s.size = 0
	}

	now := s.nextRotateTimeLocked()
	rotatedPath := s.backupPathLocked(now)

	if err := os.Rename(s.opts.Path, rotatedPath); err != nil {
		// Reopen the active file best-effort so future writes can still attempt recovery.
		_ = s.openLocked()
		return fmt.Errorf("audit file sink rename: %w", err)
	}

	if err := os.Chmod(rotatedPath, auditFilePerm); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = s.openLocked()
		return fmt.Errorf("audit file sink chmod rotated: %w", err)
	}

	// Open the fresh active file before compression/pruning so new writes have a valid destination.
	if err := s.openLocked(); err != nil {
		return err
	}

	if s.opts.Compress {
		if err := compressBackupFile(rotatedPath, now); err != nil {
			return err
		}
	}

	s.pruneBackupsLocked(now)
	return nil
}

func (s *RotatingFileSink) nextRotateTimeLocked() time.Time {
	now := s.now().UTC()
	if !now.After(s.lastRotateTS) {
		now = s.lastRotateTS.Add(time.Nanosecond)
	}
	s.lastRotateTS = now
	return now
}

func (s *RotatingFileSink) backupPathLocked(ts time.Time) string {
	dir := filepath.Dir(s.opts.Path)
	base := filepath.Base(s.opts.Path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)

	for {
		name := fmt.Sprintf("%s-%s%s", stem, ts.Format(backupTimestampLayout), ext)
		candidate := filepath.Join(dir, name)
		_, errPlain := os.Stat(candidate)
		_, errGz := os.Stat(candidate + ".gz")
		if errors.Is(errPlain, os.ErrNotExist) && errors.Is(errGz, os.ErrNotExist) {
			s.lastRotateTS = ts
			return candidate
		}
		ts = ts.Add(time.Nanosecond)
	}
}

func compressBackupFile(srcPath string, modTime time.Time) error {
	dstPath := srcPath + ".gz"
	tmpPath := dstPath + ".tmp"

	//nolint:gosec // G304: rotated audit log path derived from operator-configured path
	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("audit file sink open for gzip: %w", err)
	}

	//nolint:gosec // G304: rotated gzip path derived from operator-configured path
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, auditFilePerm)
	if err != nil {
		_ = src.Close()
		return fmt.Errorf("audit file sink create gzip: %w", err)
	}

	if err := dst.Chmod(auditFilePerm); err != nil {
		_ = dst.Close()
		_ = src.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("audit file sink chmod gzip: %w", err)
	}

	gz := gzip.NewWriter(dst)
	gz.Name = filepath.Base(srcPath)
	gz.ModTime = modTime

	_, copyErr := io.Copy(gz, src)
	gzCloseErr := gz.Close()
	srcCloseErr := src.Close()
	syncErr := dst.Sync()
	dstCloseErr := dst.Close()

	if err := errors.Join(copyErr, gzCloseErr, srcCloseErr, syncErr, dstCloseErr); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("audit file sink compress: %w", err)
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("audit file sink finalize gzip: %w", err)
	}
	_ = os.Chmod(dstPath, auditFilePerm)
	_ = os.Chtimes(dstPath, modTime, modTime)

	if err := os.Remove(srcPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("audit file sink remove uncompressed rotated file: %w", err)
	}
	return nil
}

type backupEntry struct {
	path      string
	timestamp time.Time
	ageTime   time.Time
}

func (s *RotatingFileSink) pruneBackupsLocked(now time.Time) {
	if s.opts.MaxBackups <= 0 && s.opts.MaxAge <= 0 {
		return
	}

	dir := filepath.Dir(s.opts.Path)
	base := filepath.Base(s.opts.Path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	prefix := stem + "-"

	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}

	backups := make([]backupEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ts, ok := parseBackupFilename(entry.Name(), prefix, ext)
		if !ok {
			continue
		}
		ageTime := ts
		if info, statErr := entry.Info(); statErr == nil && info.ModTime().Before(ageTime) {
			ageTime = info.ModTime().UTC()
		}
		backups = append(backups, backupEntry{
			path:      filepath.Join(dir, entry.Name()),
			timestamp: ts,
			ageTime:   ageTime,
		})
	}

	// Sort newest-first so index >= MaxBackups removes the oldest backups.
	sort.Slice(backups, func(i, j int) bool {
		if !backups[i].timestamp.Equal(backups[j].timestamp) {
			return backups[i].timestamp.After(backups[j].timestamp)
		}
		return backups[i].path > backups[j].path
	})

	kept := 0
	for _, b := range backups {
		expiredByAge := s.opts.MaxAge > 0 && now.Sub(b.ageTime) > s.opts.MaxAge
		exceedsCount := s.opts.MaxBackups > 0 && kept >= s.opts.MaxBackups
		if expiredByAge || exceedsCount {
			_ = os.Remove(b.path)
			continue
		}
		kept++
	}
}

func parseBackupFilename(name, prefix, ext string) (time.Time, bool) {
	if !strings.HasPrefix(name, prefix) {
		return time.Time{}, false
	}
	rest := strings.TrimPrefix(name, prefix)
	rest = strings.TrimSuffix(rest, ".gz")
	if ext != "" {
		if !strings.HasSuffix(rest, ext) {
			return time.Time{}, false
		}
		rest = strings.TrimSuffix(rest, ext)
	}
	ts, err := time.Parse(backupTimestampLayout, rest)
	if err != nil {
		return time.Time{}, false
	}
	return ts.UTC(), true
}
