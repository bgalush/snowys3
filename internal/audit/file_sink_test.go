package audit

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRotatingFileSinkPermissionsAndName(t *testing.T) {
	t.Parallel()

	baseDir := t.TempDir()
	auditDir := filepath.Join(baseDir, "nested", "audit")
	auditPath := filepath.Join(auditDir, "audit.jsonl")

	sink, err := NewRotatingFileSink(DefaultFileSinkOptions(auditPath))
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	if sink.Name() != SinkNameFile {
		t.Fatalf("sink.Name() = %q, want %q", sink.Name(), SinkNameFile)
	}

	dirInfo, err := os.Stat(auditDir)
	if err != nil {
		t.Fatalf("stat audit dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o750 {
		t.Fatalf("audit dir perm = %#o, want 0750", perm)
	}

	fileInfo, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("stat active file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("active file perm = %#o, want 0600", perm)
	}

	// Verify existing file with loose permissions is tightened to 0600 on open.
	loosePath := filepath.Join(baseDir, "loose.jsonl")
	if err := os.WriteFile(loosePath, []byte(`{"pre":true}`+"\n"), 0o644); err != nil {
		t.Fatalf("WriteFile loose: %v", err)
	}
	looseSink, err := NewRotatingFileSink(DefaultFileSinkOptions(loosePath))
	if err != nil {
		t.Fatalf("NewRotatingFileSink(loose): %v", err)
	}
	defer func() { _ = looseSink.Close() }()

	looseInfo, err := os.Stat(loosePath)
	if err != nil {
		t.Fatalf("stat loose file: %v", err)
	}
	if perm := looseInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("tightened file perm = %#o, want 0600", perm)
	}
}

func TestRotatingFileSinkSizeGzipAndMaxBackups(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	current := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		current = current.Add(time.Second)
		return current
	}

	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path:         path,
		MaxSizeBytes: 80,
		MaxBackups:   2,
		MaxAge:       0,
		Compress:     true,
		Now:          clock,
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}

	// Write 6 lines of ~50 bytes each -> triggers multiple rotations.
	for i := range 6 {
		line := fmt.Sprintf(`{"seq":%d,"padding":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, i)
		if err := sink.Write([]byte(line), i%2 == 0); err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}

	var gzFiles []string
	for _, e := range entries {
		if e.Name() == "audit.jsonl" {
			continue
		}
		if strings.HasSuffix(e.Name(), ".gz") {
			gzFiles = append(gzFiles, filepath.Join(dir, e.Name()))
		} else {
			t.Fatalf("unexpected uncompressed backup file: %s", e.Name())
		}
	}
	if len(gzFiles) != 2 {
		t.Fatalf("retained .gz backups = %d (%v), want 2 (MaxBackups)", len(gzFiles), gzFiles)
	}

	// Verify 0600 permissions and valid gzip decompression of JSONL content.
	for _, gzPath := range gzFiles {
		info, err := os.Stat(gzPath)
		if err != nil {
			t.Fatalf("stat %s: %v", gzPath, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("rotated gzip perm = %#o, want 0600", perm)
		}

		f, err := os.Open(gzPath)
		if err != nil {
			t.Fatalf("open %s: %v", gzPath, err)
		}
		gzr, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			t.Fatalf("gzip.NewReader(%s): %v", gzPath, err)
		}
		raw, err := io.ReadAll(gzr)
		_ = gzr.Close()
		_ = f.Close()
		if err != nil {
			t.Fatalf("read gzip %s: %v", gzPath, err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) == 0 {
			t.Fatalf("empty gzipped backup %s", gzPath)
		}
		for _, l := range lines {
			var obj map[string]any
			if err := json.Unmarshal([]byte(l), &obj); err != nil {
				t.Fatalf("invalid JSON in gzipped backup %s: %v (%q)", gzPath, err, l)
			}
		}
	}
}

func TestRotatingFileSinkMaxAgePruning(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path:         path,
		MaxSizeBytes: 50,
		MaxBackups:   10,
		MaxAge:       24 * time.Hour,
		Compress:     false,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}

	// Rotation 1 at day 1.
	if err := sink.Write([]byte(`{"seq":1,"pad":"123456789012345678901234567890"}`), false); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	if err := sink.Write([]byte(`{"seq":2,"pad":"123456789012345678901234567890"}`), false); err != nil {
		t.Fatalf("write 2: %v", err)
	}

	// Advance clock by 48 hours (> MaxAge 24h) and trigger another rotation.
	now = now.Add(48 * time.Hour)
	if err := sink.Write([]byte(`{"seq":3,"pad":"123456789012345678901234567890"}`), false); err != nil {
		t.Fatalf("write 3: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}

	var backups []string
	for _, e := range entries {
		if e.Name() != "audit.jsonl" {
			backups = append(backups, e.Name())
			info, statErr := e.Info()
			if statErr != nil {
				t.Fatalf("Info: %v", statErr)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("uncompressed backup perm = %#o, want 0600", perm)
			}
		}
	}
	if len(backups) != 1 {
		t.Fatalf("expected 1 backup after MaxAge pruning, got %d: %v", len(backups), backups)
	}
}

func TestRotatingFileSinkDisabledRotation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path:         path,
		MaxSizeBytes: 0, // Explicitly disabled.
		MaxBackups:   5,
		MaxAge:       24 * time.Hour,
		Compress:     true,
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}

	for i := range 50 {
		line := fmt.Sprintf(`{"seq":%d,"msg":"%s"}`, i, strings.Repeat("x", 100))
		if err := sink.Write([]byte(line), false); err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "audit.jsonl" {
		t.Fatalf("expected only active audit.jsonl when MaxSizeBytes=0, got %d entries", len(entries))
	}
}

func TestRotatingFileSinkReopenAfterExternalRename(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	activePath := filepath.Join(dir, "audit.jsonl")
	renamedPath := filepath.Join(dir, "audit.jsonl.1")

	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path:         activePath,
		MaxSizeBytes: 0,
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	if err := sink.Write([]byte(`{"event":"before-rename"}`), true); err != nil {
		t.Fatalf("write before rename: %v", err)
	}

	// Simulate external logrotate moving the active file.
	if err := os.Rename(activePath, renamedPath); err != nil {
		t.Fatalf("os.Rename: %v", err)
	}

	// Writes before SIGHUP still go to the renamed inode.
	if err := sink.Write([]byte(`{"event":"before-reopen"}`), false); err != nil {
		t.Fatalf("write before reopen: %v", err)
	}

	// Simulate SIGHUP Reopen().
	if err := sink.Reopen(); err != nil {
		t.Fatalf("Reopen: %v", err)
	}

	if err := sink.Write([]byte(`{"event":"after-reopen"}`), true); err != nil {
		t.Fatalf("write after reopen: %v", err)
	}

	oldBytes, err := os.ReadFile(renamedPath)
	if err != nil {
		t.Fatalf("read renamed file: %v", err)
	}
	if !strings.Contains(string(oldBytes), "before-rename") || !strings.Contains(string(oldBytes), "before-reopen") {
		t.Fatalf("renamed file missing pre-reopen events: %q", string(oldBytes))
	}
	if strings.Contains(string(oldBytes), "after-reopen") {
		t.Fatalf("renamed file unexpectedly received post-reopen event")
	}

	newBytes, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatalf("read new active file: %v", err)
	}
	if strings.TrimSpace(string(newBytes)) != `{"event":"after-reopen"}` {
		t.Fatalf("new active file = %q, want only after-reopen event", string(newBytes))
	}

	info, err := os.Stat(activePath)
	if err != nil {
		t.Fatalf("stat new active file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("reopened active file perm = %#o, want 0600", perm)
	}
}

func TestRotatingFileSinkClosedAndInvalidPath(t *testing.T) {
	t.Parallel()

	if _, err := NewRotatingFileSink(FileSinkOptions{Path: "   "}); !errors.Is(err, ErrInvalidFilePath) {
		t.Fatalf("empty path err = %v, want %v", err, ErrInvalidFilePath)
	}

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, err := NewRotatingFileSink(DefaultFileSinkOptions(path))
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("second Close should be idempotent: %v", err)
	}
	if err := sink.Write([]byte(`{}`), false); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("Write after Close err = %v, want %v", err, ErrSinkClosed)
	}
	if err := sink.Reopen(); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("Reopen after Close err = %v, want %v", err, ErrSinkClosed)
	}
}

func TestRotatingFileSinkConcurrentWritesUnderRace(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path:         path,
		MaxSizeBytes: 512,
		MaxBackups:   5,
		Compress:     true,
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 25 {
				line := fmt.Sprintf(`{"worker":%d,"seq":%d,"stream":"audit"}`, worker, i)
				if err := sink.Write([]byte(line), i%5 == 0); err != nil {
					t.Errorf("worker %d write %d: %v", worker, i, err)
					return
				}
				if i == 12 && worker == 0 {
					if err := sink.Reopen(); err != nil {
						t.Errorf("Reopen: %v", err)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()

	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Active file must contain intact JSONL lines.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("corrupted JSONL line after concurrent writes: %v (%q)", err, line)
		}
	}
}

func TestRotatingFileSinkTightensExistingDirectoryPermissions(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permissions not enforced on Windows")
	}

	parent := filepath.Join(t.TempDir(), "preexisting-0755")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatalf("Chmod(0755): %v", err)
	}

	sink, err := NewRotatingFileSink(DefaultFileSinkOptions(filepath.Join(parent, "audit.jsonl")))
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	info, err := os.Stat(parent)
	if err != nil {
		t.Fatalf("Stat(parent): %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o750 {
		t.Fatalf("existing audit dir perm = %#o, want 0750", perm)
	}
}
