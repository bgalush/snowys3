package testutil

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/sqlitex"
)

var (
	templateOnce  sync.Once
	templateBytes []byte
	templateErr   error
)

// TemplateDBBytes returns the bytes of a freshly migrated, WAL-checkpointed
// SQLite database containing all canonical migrations. The template is built
// once per test binary so tests can clone it in sub-millisecond time instead
// of re-running all migrations under -race.
func TemplateDBBytes() ([]byte, error) {
	templateOnce.Do(func() {
		templateBytes, templateErr = buildTemplateDB()
	})
	if templateErr != nil {
		return nil, templateErr
	}
	return templateBytes, nil
}

func buildTemplateDB() ([]byte, error) {
	tmpDir, err := os.MkdirTemp("", "snowy-template-db-*")
	if err != nil {
		return nil, fmt.Errorf("create template temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	dbPath := filepath.Join(tmpDir, "template.sqlite")
	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = tmpDir
	lcfg.Database.URL = SQLiteURL(dbPath)
	lcfg.Cache.Store = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		return nil, fmt.Errorf("laravel.New(template): %w", err)
	}

	ctx := app.Context(context.Background())
	if err := app.Call(ctx, console.New(nil, io.Discard, io.Discard), "migrate", "--force"); err != nil {
		_ = app.Close()
		return nil, fmt.Errorf("migrate(template): %w", err)
	}
	if _, err := db.Exec(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		_ = app.Close()
		return nil, fmt.Errorf("wal_checkpoint(template): %w", err)
	}
	if err := app.Close(); err != nil {
		return nil, fmt.Errorf("app.Close(template): %w", err)
	}

	raw, err := os.ReadFile(dbPath) //nolint:gosec // G304: internal temp file created above
	if err != nil {
		return nil, fmt.Errorf("read template db: %w", err)
	}
	return raw, nil
}

// SQLiteURL builds a SQLite connection URL for dbPath with synchronous=OFF
// for fast ephemeral test execution.
func SQLiteURL(dbPath string) string {
	return "sqlite://" + filepath.ToSlash(dbPath) + "?_pragma=synchronous(0)"
}

// MustTemplateDBBytes returns the cached migrated SQLite template bytes or fails t.
func MustTemplateDBBytes(t testing.TB) []byte {
	t.Helper()
	raw, err := TemplateDBBytes()
	if err != nil {
		t.Fatalf("testutil.TemplateDBBytes: %v", err)
	}
	return raw
}

// SeedSQLiteDBPath atomically copies the pre-migrated SQLite template to dbPath
// if the file does not exist or is empty, returning (seeded, err).
func SeedSQLiteDBPath(dbPath string) (bool, error) {
	raw, err := TemplateDBBytes()
	if err != nil {
		return false, err
	}
	return sqlitex.SeedDBIfEmpty(dbPath, raw)
}

// WriteFreshSQLiteDB atomically writes a fresh copy of the pre-migrated SQLite
// template to dbPath, replacing any existing database file and removing stale
// -wal/-shm sidecars.
func WriteFreshSQLiteDB(dbPath string) error {
	raw, err := TemplateDBBytes()
	if err != nil {
		return err
	}
	return sqlitex.WriteDBAtomic(dbPath, raw)
}

// SeedSQLiteDB atomically writes a fresh copy of the pre-migrated SQLite
// template to dbPath, overwriting any prior file at dbPath so reusing a path
// across subtests never silently inherits mutated state. Callers reusing an
// existing dbPath must close any previously opened *laravel.App / SQLite
// connections on dbPath before reseeding.
func SeedSQLiteDB(t testing.TB, dbPath string) {
	t.Helper()
	if err := WriteFreshSQLiteDB(dbPath); err != nil {
		t.Fatalf("testutil.SeedSQLiteDB(%s): %v", dbPath, err)
	}
}

// OpenMigratedApp opens a *laravel.App backed by a freshly seeded copy of the
// migrated SQLite template at dbPath with synchronous=OFF and registers
// app.Close on t.Cleanup. If reusing an existing dbPath, close any prior app on
// that path before calling OpenMigratedApp.
func OpenMigratedApp(t testing.TB, basePath, dbPath string) (*laravel.App, context.Context) {
	t.Helper()

	SeedSQLiteDB(t, dbPath)

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = basePath
	lcfg.Database.URL = SQLiteURL(dbPath)
	lcfg.Cache.Store = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	return app, app.Context(context.Background())
}
