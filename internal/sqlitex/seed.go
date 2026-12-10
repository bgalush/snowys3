package sqlitex

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bgalush/snowys3/internal/storage/layout"
)

// SeedDBIfEmpty atomically writes template bytes to dbPath via temp-file +
// rename when dbPath does not exist or is zero bytes. If dbPath already exists
// and is non-empty, it returns (false, nil) without modifying the file.
// Any stale -wal/-shm sidecars are removed when seeding a fresh file.
func SeedDBIfEmpty(dbPath string, template []byte) (seeded bool, err error) {
	if len(template) == 0 {
		return false, nil
	}
	info, err := os.Stat(dbPath)
	if err == nil && info.Size() > 0 {
		return false, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("stat sqlite db %s: %w", dbPath, err)
	}
	if err := WriteDBAtomic(dbPath, template); err != nil {
		return false, err
	}
	return true, nil
}

// WriteDBAtomic atomically replaces dbPath with raw bytes via temp-file +
// rename (mode 0600) and removes any stale -wal/-shm sidecars so SQLite never
// replays old WAL frames against a freshly written database file.
func WriteDBAtomic(dbPath string, raw []byte) error {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir db parent: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".snowy-seed-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp sqlite db: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp sqlite db: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp sqlite db: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp sqlite db: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp sqlite db: %w", err)
	}
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Remove(sidecar); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale sidecar %s: %w", sidecar, err)
		}
	}
	if err := os.Rename(tmpPath, dbPath); err != nil {
		return fmt.Errorf("rename temp sqlite db: %w", err)
	}
	cleanup = false
	if err := layout.SyncDir(dir); err != nil {
		return fmt.Errorf("sync db parent dir: %w", err)
	}
	return nil
}
