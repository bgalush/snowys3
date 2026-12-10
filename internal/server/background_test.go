package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestRunBackgroundTaskErrorVisibility(t *testing.T) {
	t.Parallel()

	t.Run("logs non-canceled error while server context is active", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

		runBackgroundTask(context.Background(), logger, "queue worker", func(context.Context) error {
			return errors.New("sqlite disk full")
		})

		got := buf.String()
		if !strings.Contains(got, `"level":"ERROR"`) ||
			!strings.Contains(got, `"msg":"background queue worker exited with error"`) ||
			!strings.Contains(got, `"component":"queue worker"`) ||
			!strings.Contains(got, `"error":"sqlite disk full"`) {
			t.Fatalf("unexpected error log output: %s", got)
		}
	})

	t.Run("suppresses context.Canceled and post-shutdown errors", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

		runBackgroundTask(context.Background(), logger, "scheduler", func(context.Context) error {
			return fmt.Errorf("shutdown: %w", context.Canceled)
		})

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		runBackgroundTask(canceledCtx, logger, "queue worker", func(context.Context) error {
			return errors.New("closed during shutdown")
		})
		runBackgroundTask(context.Background(), logger, "scheduler", func(context.Context) error {
			return nil
		})

		if buf.Len() != 0 {
			t.Fatalf("expected no error logs on clean shutdown / nil return, got: %s", buf.String())
		}
	})
}
