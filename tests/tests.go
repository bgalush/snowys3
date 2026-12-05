package tests

import (
	"path/filepath"
	"testing"

	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/bootstrap"
)

func New(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	dbPath := filepath.ToSlash(filepath.Join(t.TempDir(), "test.sqlite"))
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

	return laraveltest.New(t, bootstrap.Options(), append(defaults, with...)...)
}
