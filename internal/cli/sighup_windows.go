//go:build !unix

package cli

import (
	"context"
	"log/slog"
)

// startSIGHUPReopen is a no-op on platforms without POSIX SIGHUP.
func startSIGHUPReopen(_ context.Context, _ func() error, _ *slog.Logger) func() {
	return func() {}
}
