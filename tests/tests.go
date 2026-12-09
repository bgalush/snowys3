package tests

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/services"
)

func New(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	dataDir := t.TempDir()
	dbPath := filepath.ToSlash(filepath.Join(dataDir, "db", "test.sqlite"))
	defaults := []laraveltest.Option{
		laraveltest.Env(map[string]string{
			"APP_ENV":           "testing",
			"APP_DEBUG":         "true",
			"APP_KEY":           crypt.GenerateKey(crypt.AES256CBC),
			"BCRYPT_ROUNDS":     "4",
			"CACHE_STORE":       "memory",
			"DATABASE_URL":      "sqlite://" + dbPath,
			"MAIL_MAILER":       "log",
			"OTEL_SDK_DISABLED": "true",
			"QUEUE_CONNECTION":  "sync",
			"SESSION_DRIVER":    "memory",
			"WORKFLOW_STORE":    "memory",
		}),
		laraveltest.RefreshDatabase,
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
