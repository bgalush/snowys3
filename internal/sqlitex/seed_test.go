package sqlitex_test

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/sqlitex"
)

func TestSeedDBIfEmptyAtomicAndPreservesExisting(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "nested", "snowy.sqlite")
	tpl := []byte("SQLite format 3\x00template-bytes")

	// Empty template is a no-op.
	if seeded, err := sqlitex.SeedDBIfEmpty(dbPath, nil); err != nil || seeded {
		t.Fatalf("SeedDBIfEmpty(nil) = (%v, %v), want (false, nil)", seeded, err)
	}

	// Missing DB is atomically seeded with 0600 permissions and no leftover temp files.
	seeded, err := sqlitex.SeedDBIfEmpty(dbPath, tpl)
	if err != nil || !seeded {
		t.Fatalf("SeedDBIfEmpty(missing) = (%v, %v), want (true, nil)", seeded, err)
	}
	got, err := os.ReadFile(dbPath)
	if err != nil || !bytes.Equal(got, tpl) {
		t.Fatalf("seeded DB mismatch: got=%q err=%v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dbPath)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("seeded DB mode = %o, want 0600", info.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(filepath.Dir(dbPath))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".snowy-seed-") {
			t.Fatalf("leaked temp seed file: %s", e.Name())
		}
	}

	// Existing non-empty DB is preserved (returns seeded=false).
	other := []byte("SQLite format 3\x00other-template")
	seeded, err = sqlitex.SeedDBIfEmpty(dbPath, other)
	if err != nil || seeded {
		t.Fatalf("SeedDBIfEmpty(existing) = (%v, %v), want (false, nil)", seeded, err)
	}
	got, err = os.ReadFile(dbPath)
	if err != nil || !bytes.Equal(got, tpl) {
		t.Fatalf("existing DB was modified: got=%q err=%v", got, err)
	}

	// Zero-byte DB + stale sidecars get re-seeded cleanly.
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatalf("truncate db: %v", err)
	}
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if err := os.WriteFile(sidecar, []byte("stale"), 0o600); err != nil {
			t.Fatalf("write sidecar: %v", err)
		}
	}
	seeded, err = sqlitex.SeedDBIfEmpty(dbPath, other)
	if err != nil || !seeded {
		t.Fatalf("SeedDBIfEmpty(zero-byte) = (%v, %v), want (true, nil)", seeded, err)
	}
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if _, err := os.Stat(sidecar); !os.IsNotExist(err) {
			t.Fatalf("expected stale sidecar %s removed, stat err=%v", sidecar, err)
		}
	}
}
