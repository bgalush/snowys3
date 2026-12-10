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
		if cfg.HashingRounds == 0 {
			cfg.HashingRounds = hash.MinRounds
		}
		if len(cfg.TemplateDB) == 0 {
			cfg.TemplateDB = raw
		}
		cfg.SQLiteSyncOff = true
		cfg.DisableShutdownBackup = true
		cfg.DisableBackgroundWorkers = true
	})
	os.Exit(m.Run())
}
