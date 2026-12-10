package cli

import (
	"fmt"
	"os"
	"testing"

	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/testutil"
)

func TestMain(m *testing.M) {
	raw, err := testutil.TemplateDBBytes()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "internal/cli TestMain: build template DB: %v\n", err)
		os.Exit(2)
	}
	if len(raw) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "internal/cli TestMain: template DB is empty")
		os.Exit(2)
	}
	SetTestServerDefaults(func(cfg *server.Config) {
		if cfg.Security.HashingRounds == 0 {
			cfg.Security.HashingRounds = hash.MinRounds
		}
		if len(cfg.Storage.TemplateDB) == 0 {
			cfg.Storage.TemplateDB = raw
		}
		cfg.Storage.SQLiteSyncOff = true
		cfg.Maintenance.DisableShutdownBackup = true
		cfg.Maintenance.DisableBackgroundWorkers = true
	})
	os.Exit(m.Run())
}
