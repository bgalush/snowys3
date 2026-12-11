package sqlitex_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgalush/snowys3/internal/sqlitex"
)

func TestCheckpointWALTruncate_IdleAndBusyExternalReader(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "test.sqlite")
	dsn := "file:" + filepath.ToSlash(dbPath) + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=wal_autocheckpoint(0)"

	writerDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open writer db: %v", err)
	}
	defer func() { _ = writerDB.Close() }()
	// Pin to a single connection so the post-checkpoint PRAGMA busy_timeout check
	// inspects the exact connection returned to the pool by CheckpointWALTruncate.
	writerDB.SetMaxOpenConns(1)
	writerDB.SetMaxIdleConns(1)

	ctx := context.Background()
	if _, err := writerDB.ExecContext(ctx, "CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT)"); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if _, err := writerDB.ExecContext(ctx, "INSERT INTO items(body) VALUES ('first')"); err != nil {
		t.Fatalf("insert first: %v", err)
	}

	// Simulate an external WAL reader (like Litestream) holding a read transaction.
	readerDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open external reader db: %v", err)
	}
	defer func() { _ = readerDB.Close() }()

	readTx, err := readerDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("begin read tx: %v", err)
	}
	var count int
	if err := readTx.QueryRowContext(ctx, "SELECT COUNT(*) FROM items").Scan(&count); err != nil || count != 1 {
		_ = readTx.Rollback()
		t.Fatalf("read tx count = %d, err = %v", count, err)
	}

	// Write a newer WAL frame while the external reader holds an older snapshot.
	if _, err := writerDB.ExecContext(ctx, "INSERT INTO items(body) VALUES ('second')"); err != nil {
		_ = readTx.Rollback()
		t.Fatalf("insert second: %v", err)
	}

	start := time.Now()
	cpErr := sqlitex.CheckpointWALTruncate(ctx, writerDB, 100*time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(cpErr, sqlitex.ErrWALCheckpointBusy) {
		_ = readTx.Rollback()
		t.Fatalf("CheckpointWALTruncate with active external reader err = %v, want ErrWALCheckpointBusy", cpErr)
	}
	if elapsed > 2*time.Second {
		_ = readTx.Rollback()
		t.Fatalf("CheckpointWALTruncate stalled for %v despite 100ms busy timeout", elapsed)
	}

	// Verify the pooled connection's busy_timeout was restored to 5000ms.
	var restoredTimeout int
	if err := writerDB.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&restoredTimeout); err != nil {
		_ = readTx.Rollback()
		t.Fatalf("read PRAGMA busy_timeout: %v", err)
	}
	if restoredTimeout != 5000 {
		_ = readTx.Rollback()
		t.Fatalf("restored busy_timeout = %d, want 5000", restoredTimeout)
	}

	// Release external reader and confirm WAL checkpoint now succeeds cleanly.
	if err := readTx.Rollback(); err != nil {
		t.Fatalf("rollback read tx: %v", err)
	}
	if err := sqlitex.CheckpointWALTruncate(ctx, writerDB, 100*time.Millisecond); err != nil {
		t.Fatalf("CheckpointWALTruncate after reader release: %v", err)
	}
}
