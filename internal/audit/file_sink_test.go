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

func assertModePerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != want {
		t.Fatalf("%s perm = %#o, want %#o", path, perm, want)
	}
}

func assertValidJSONL(t *testing.T, raw []byte) int {
	t.Helper()
	count := 0
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("invalid JSONL line: %v (%q)", err, line)
		}
		count++
	}
	return count
}

func readGzipJSONLLines(t *testing.T, gzPath string) int {
	t.Helper()
	f, err := os.Open(gzPath)
	if err != nil {
		t.Fatalf("open %s: %v", gzPath, err)
	}
	defer func() { _ = f.Close() }()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip.NewReader(%s): %v", gzPath, err)
	}
	defer func() { _ = gzr.Close() }()

	raw, err := io.ReadAll(gzr)
	if err != nil {
		t.Fatalf("read gzip %s: %v", gzPath, err)
	}
	return assertValidJSONL(t, raw)
}

func TestRotatingFileSinkPermissionsAndTightening(t *testing.T) {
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
	if runtime.GOOS == "windows" {
		return
	}
	assertModePerm(t, auditDir, 0o750)
	assertModePerm(t, auditPath, 0o600)

	// Pre-existing loose file (0644) and loose dir (0755) are tightened to 0600 / 0750.
	looseDir := filepath.Join(baseDir, "preexisting-0755")
	if err := os.MkdirAll(looseDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_ = os.Chmod(looseDir, 0o755)
	loosePath := filepath.Join(looseDir, "loose.jsonl")
	if err := os.WriteFile(loosePath, []byte(`{"pre":true}`+"\n"), 0o644); err != nil {
		t.Fatalf("WriteFile loose: %v", err)
	}

	looseSink, err := NewRotatingFileSink(DefaultFileSinkOptions(loosePath))
	if err != nil {
		t.Fatalf("NewRotatingFileSink(loose): %v", err)
	}
	defer func() { _ = looseSink.Close() }()
	assertModePerm(t, looseDir, 0o750)
	assertModePerm(t, loosePath, 0o600)
}

func TestRotatingFileSinkSizeGzipAndMaxBackups(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	current := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path:         filepath.Join(dir, "audit.jsonl"),
		MaxSizeBytes: 80,
		MaxBackups:   2,
		Compress:     true,
		Now: func() time.Time {
			current = current.Add(time.Second)
			return current
		},
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}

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
		if !strings.HasSuffix(e.Name(), ".gz") {
			t.Fatalf("unexpected uncompressed backup file: %s", e.Name())
		}
		gzFiles = append(gzFiles, filepath.Join(dir, e.Name()))
	}
	if len(gzFiles) != 2 {
		t.Fatalf("retained .gz backups = %d (%v), want 2", len(gzFiles), gzFiles)
	}
	for _, gzPath := range gzFiles {
		assertModePerm(t, gzPath, 0o600)
		if n := readGzipJSONLLines(t, gzPath); n == 0 {
			t.Fatalf("empty gzipped backup %s", gzPath)
		}
	}
}

func TestRotatingFileSinkMaxAgePruning(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path:         filepath.Join(dir, "audit.jsonl"),
		MaxSizeBytes: 50,
		MaxBackups:   10,
		MaxAge:       24 * time.Hour,
		Compress:     false,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}

	pad := `,"pad":"123456789012345678901234567890"}`
	if err := sink.Write([]byte(`{"seq":1`+pad), false); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	if err := sink.Write([]byte(`{"seq":2`+pad), false); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	now = now.Add(48 * time.Hour)
	if err := sink.Write([]byte(`{"seq":3`+pad), false); err != nil {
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
			assertModePerm(t, filepath.Join(dir, e.Name()), 0o600)
		}
	}
	if len(backups) != 1 {
		t.Fatalf("expected 1 backup after MaxAge pruning, got %d: %v", len(backups), backups)
	}
}

func TestRotatingFileSinkDisabledRotation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path:         filepath.Join(dir, "audit.jsonl"),
		MaxSizeBytes: 0,
		MaxBackups:   5,
		MaxAge:       24 * time.Hour,
		Compress:     true,
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}
	for i := range 50 {
		if err := sink.Write([]byte(fmt.Sprintf(`{"seq":%d,"msg":"%s"}`, i, strings.Repeat("x", 100))), false); err != nil {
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

func TestRotatingFileSinkClosedAndInvalidPath(t *testing.T) {
	t.Parallel()

	if _, err := NewRotatingFileSink(FileSinkOptions{Path: "   "}); !errors.Is(err, ErrInvalidFilePath) {
		t.Fatalf("empty path err = %v, want %v", err, ErrInvalidFilePath)
	}

	sink, err := NewRotatingFileSink(DefaultFileSinkOptions(filepath.Join(t.TempDir(), "audit.jsonl")))
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := sink.Write([]byte(`{}`), false); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("Write after Close err = %v, want %v", err, ErrSinkClosed)
	}
	if err := sink.Reopen(); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("Reopen after Close err = %v, want %v", err, ErrSinkClosed)
	}
}

func runConcurrentFileSinkWorker(t *testing.T, sink *RotatingFileSink, worker int) {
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
}

func TestRotatingFileSinkConcurrentWritesUnderRace(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, err := NewRotatingFileSink(FileSinkOptions{
		Path: path, MaxSizeBytes: 512, MaxBackups: 5, Compress: true,
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() { runConcurrentFileSinkWorker(t, sink, g) })
	}
	wg.Wait()

	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	assertValidJSONL(t, raw)
}
