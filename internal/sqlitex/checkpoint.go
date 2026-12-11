package sqlitex

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const (
	// ShutdownWALCheckpointBusyTimeout caps how long shutdown PRAGMA
	// wal_checkpoint(TRUNCATE) waits for external WAL readers (such as
	// Litestream) before returning ErrWALCheckpointBusy.
	ShutdownWALCheckpointBusyTimeout = 250 * time.Millisecond

	defaultBusyTimeoutMS = 5000
)

// ErrWALCheckpointBusy reports that PRAGMA wal_checkpoint(TRUNCATE) could not
// truncate the WAL because another connection or external reader holds a WAL
// read lock.
var ErrWALCheckpointBusy = errors.New("wal_checkpoint(TRUNCATE) busy")

// CheckpointWALTruncate executes PRAGMA wal_checkpoint(TRUNCATE) on a single
// pinned connection from pool. When busyTimeout > 0, it temporarily lowers
// PRAGMA busy_timeout on that connection for the duration of the checkpoint
// (restoring the previous timeout before returning the connection to pool) so
// clean shutdown does not stall behind long-lived external WAL readers.
func CheckpointWALTruncate(ctx context.Context, pool *sql.DB, busyTimeout time.Duration) error {
	if pool == nil {
		return nil
	}
	conn, err := pool.Conn(ctx)
	if err != nil {
		return fmt.Errorf("wal_checkpoint(TRUNCATE) conn: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if busyTimeout > 0 {
		prevMS := defaultBusyTimeoutMS
		var scanned int
		if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&scanned); err == nil && scanned >= 0 {
			prevMS = scanned
		}
		ms := max(int(busyTimeout.Milliseconds()), 1)
		if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout = "+strconv.Itoa(ms)); err != nil {
			return fmt.Errorf("wal_checkpoint(TRUNCATE) set busy_timeout: %w", err)
		}
		defer func() {
			restoreCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_, _ = conn.ExecContext(restoreCtx, "PRAGMA busy_timeout = "+strconv.Itoa(prevMS))
		}()
	}

	var busy, logFrames, checkpointed int
	if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("wal_checkpoint(TRUNCATE): %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("%w (%d/%d frames checkpointed)", ErrWALCheckpointBusy, checkpointed, logFrames)
	}
	return nil
}
