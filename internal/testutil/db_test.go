package testutil_test

import (
	"path/filepath"
	"testing"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/testutil"
)

func TestOpenMigratedAppReusingDBPathResetsMutatedState(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dbPath := filepath.Join(base, "snowy.sqlite")

	app1, ctx1 := testutil.OpenMigratedApp(t, base, dbPath)
	if _, err := db.Exec(ctx1, `
		INSERT INTO buckets (name, storage_type, anonymous_access, created_at, updated_at)
		VALUES ('leaked-bucket', 'cas', 'private', '2026-12-09T00:00:00Z', '2026-12-09T00:00:00Z')
	`); err != nil {
		t.Fatalf("insert bucket: %v", err)
	}
	if err := app1.Close(); err != nil {
		t.Fatalf("app1.Close: %v", err)
	}

	// Reusing the same dbPath via OpenMigratedApp must atomically overwrite with a fresh template.
	_, ctx2 := testutil.OpenMigratedApp(t, base, dbPath)
	count, err := db.SelectOne[int](ctx2, "SELECT COUNT(*) FROM buckets")
	if err != nil {
		t.Fatalf("select count: %v", err)
	}
	if count != 0 {
		t.Fatalf("reused dbPath inherited %d buckets, want 0", count)
	}
}

func TestSeedSQLiteDBPathReportsSeeded(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "seeded.sqlite")
	seeded, err := testutil.SeedSQLiteDBPath(dbPath)
	if err != nil || !seeded {
		t.Fatalf("first SeedSQLiteDBPath = (%v, %v), want (true, nil)", seeded, err)
	}
	seeded, err = testutil.SeedSQLiteDBPath(dbPath)
	if err != nil || seeded {
		t.Fatalf("second SeedSQLiteDBPath = (%v, %v), want (false, nil)", seeded, err)
	}
}
