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

// startSIGHUPReopen registers a SIGHUP handler that invokes reload (reopening audit
// sinks and reloading TLS certificates) until ctx is canceled or the returned stop
// function is called.
func startSIGHUPReopen(ctx context.Context, reload func() error, logger *slog.Logger) func() {
	if reload == nil {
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
					logger.Debug("received SIGHUP; reloading audit sinks and TLS certificate")
				}
				if err := reload(); err != nil && logger != nil {
					logger.Error("SIGHUP reload failed", "error", err)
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
