//go:build unix

package cli

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/audit"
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

	deadline := time.Now().Add(3 * time.Second)
	for reopenCount.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for SIGHUP reopen handler")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := sink.Write([]byte(`{"seq":2}`+"\n"), false); err != nil {
		t.Fatalf("write seq 2: %v", err)
	}

	oldData, err := os.ReadFile(rotatedPath)
	if err != nil {
		t.Fatalf("read rotated file: %v", err)
	}
	newData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read reopened file: %v", err)
	}
	if !strings.Contains(string(oldData), `{"seq":1}`) {
		t.Fatalf("expected seq 1 in rotated file, got %q", string(oldData))
	}
	if !strings.Contains(string(newData), `{"seq":2}`) {
		t.Fatalf("expected seq 2 in reopened file, got %q", string(newData))
	}
}
