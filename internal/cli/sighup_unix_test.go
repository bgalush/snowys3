//go:build unix

package cli

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/testutil"
)

func TestSIGHUPReopen(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	rotatedPath := filepath.Join(dir, "audit.jsonl.1")

	sink, err := audit.NewRotatingFileSink(audit.FileSinkOptions{
		Path:         logPath,
		MaxSizeBytes: 0, // disable internal rotation; simulate external logrotate
	})
	if err != nil {
		t.Fatalf("NewRotatingFileSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	if err := sink.Write([]byte(`{"seq":1}`+"\n"), false); err != nil {
		t.Fatalf("write seq 1: %v", err)
	}
	if err := os.Rename(logPath, rotatedPath); err != nil {
		t.Fatalf("rename audit log: %v", err)
	}

	var reopenCount atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stop := startSIGHUPReopen(ctx, func() error {
		err := sink.Reopen()
		reopenCount.Add(1)
		return err
	}, slog.New(slog.DiscardHandler))
	defer stop()

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}
	pollUntil(t, 3*time.Second, "SIGHUP reopen handler", func() bool { return reopenCount.Load() > 0 })

	if err := sink.Write([]byte(`{"seq":2}`+"\n"), false); err != nil {
		t.Fatalf("write seq 2: %v", err)
	}

	oldData, err := os.ReadFile(rotatedPath)
	if err != nil || !strings.Contains(string(oldData), `{"seq":1}`) {
		t.Fatalf("rotated file = (%q, %v), want seq 1", string(oldData), err)
	}
	newData, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(newData), `{"seq":2}`) {
		t.Fatalf("reopened file = (%q, %v), want seq 2", string(newData), err)
	}
}

func TestSIGHUPReopenLogsError(t *testing.T) {
	var logBuf testutil.SyncBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var called atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stop := startSIGHUPReopen(ctx, func() error {
		called.Add(1)
		return errors.New("permission denied")
	}, logger)
	defer stop()

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}
	pollUntil(t, 3*time.Second, "SIGHUP reopen error handler", func() bool { return called.Load() > 0 })
	stop()

	got := logBuf.String()
	if !strings.Contains(got, "SIGHUP reload failed") || !strings.Contains(got, "permission denied") {
		t.Fatalf("expected SIGHUP reload error log, got: %s", got)
	}
}
