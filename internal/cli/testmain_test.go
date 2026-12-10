package cli

import (
	"os"
	"testing"

	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/testutil"
)

func TestMain(m *testing.M) {
	if raw, err := testutil.TemplateDBBytes(); err == nil {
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
	}
	os.Exit(m.Run())
}
