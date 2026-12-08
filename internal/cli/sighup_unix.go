//go:build unix

package cli

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// startSIGHUPReopen registers a SIGHUP handler that invokes reopen (for external
// logrotate compatibility) until ctx is canceled or the returned stop function is called.
func startSIGHUPReopen(ctx context.Context, reopen func() error, logger *slog.Logger) func() {
	if reopen == nil {
		return func() {}
	}

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)

	done := make(chan struct{})
	stopCh := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ch:
				if logger != nil {
					logger.Debug("received SIGHUP; reopening audit sinks")
				}
				if err := reopen(); err != nil && logger != nil {
					logger.Error("failed to reopen audit sinks on SIGHUP", "error", err)
				}
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(ch)
			close(stopCh)
			<-done
		})
	}
}
