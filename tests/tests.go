package tests

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/services"
)

func New(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "db", "test.sqlite")
	testutil.SeedSQLiteDB(t, dbPath)
	defaults := []laraveltest.Option{
		laraveltest.Env(map[string]string{
			"APP_ENV":           "testing",
			"APP_DEBUG":         "true",
			"APP_KEY":           crypt.GenerateKey(crypt.AES256CBC),
			"BCRYPT_ROUNDS":     "4",
			"CACHE_STORE":       "memory",
			"DATABASE_URL":      testutil.SQLiteURL(dbPath),
			"MAIL_MAILER":       "log",
			"OTEL_SDK_DISABLED": "true",
			"QUEUE_CONNECTION":  "sync",
			"SESSION_DRIVER":    "memory",
			"WORKFLOW_STORE":    "memory",
		}),
	}

	client := laraveltest.New(t, bootstrap.OptionsForTesting(dataDir), append(defaults, with...)...)
	t.Cleanup(func() {
		if svc := services.From(client.Context()); svc != nil && svc.Notifications != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = svc.Notifications.Close(ctx)
			cancel()
		}
	})
	return client
}

// NewServer constructs a *server.Server with fast test defaults (pre-migrated
// SQLite template, synchronous=OFF, minimum bcrypt rounds, and disabled shutdown
// backups) while preserving any caller-supplied config fields.
func NewServer(t testing.TB, ctx context.Context, cfg server.Config) (*server.Server, error) {
	t.Helper()
	if cfg.Security.HashingRounds == 0 {
		cfg.Security.HashingRounds = hash.MinRounds
	}
	if len(cfg.Storage.TemplateDB) == 0 {
		cfg.Storage.TemplateDB = testutil.MustTemplateDBBytes(t)
	}
	cfg.Storage.SQLiteSyncOff = true
	cfg.Maintenance.DisableShutdownBackup = true
	return server.New(ctx, cfg)
}
