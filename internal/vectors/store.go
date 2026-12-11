package vectors

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	_ "modernc.org/sqlite"     // Pure-Go SQLite driver (CGO_ENABLED=0).
	_ "modernc.org/sqlite/vec" // Pure-Go sqlite-vec extension (CGO_ENABLED=0).

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

const (
	persistentPageSize        = 16384
	minIndexCreationDiskBytes = 4 * persistentPageSize
	selectiveCandidateLimit   = 2000
	selectiveRatioDenom       = 5 // candidateCount <= 20% of totalCount
	maxPoolConns              = 8
	writeRetryBaseBackoff     = 25 * time.Millisecond

	indexListCursorResource = "vector_indexes"
	itemListCursorResource  = "vector_items"
)

// sqliteStore encapsulates a single SQLite database (either persistent
// vectors.sqlite or private in-RAM :memory:) with its own serialized write gate.
type sqliteStore struct {
	db        *sql.DB
	dbPath    string
	ephemeral bool
	writeSem  chan struct{}
	logger    *slog.Logger
	nowFn     func() time.Time
}

func openPersistentStore(ctx context.Context, dbPath string, logger *slog.Logger, nowFn func() time.Time) (*sqliteStore, error) {
	cleanPath := filepath.Clean(dbPath)
	if err := layout.EnsurePrivateFile(cleanPath); err != nil {
		return nil, fmt.Errorf("prepare persistent vectors db %s: %w", cleanPath, err)
	}

	dsn := persistentSQLiteDSN(cleanPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open persistent vectors db %s: %w", cleanPath, err)
	}

	maxConns := max(4, min(runtime.NumCPU(), maxPoolConns))
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(min(4, maxConns))

	s := &sqliteStore{
		db:        db,
		dbPath:    cleanPath,
		ephemeral: false,
		writeSem:  make(chan struct{}, 1),
		logger:    logger,
		nowFn:     nowFn,
	}

	if err := s.initPersistent(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := tightenVectorSidecars(cleanPath); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func openEphemeralStore(ctx context.Context, logger *slog.Logger, nowFn func() time.Time) (*sqliteStore, error) {
	db, err := sql.Open("sqlite", ":memory:?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)")
	if err != nil {
		return nil, fmt.Errorf("open ephemeral vectors db: %w", err)
	}
	// SQLite :memory: databases are bound to a single connection; keep exactly 1
	// immortal connection so tables never reset and zero files touch disk.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	s := &sqliteStore{
		db:        db,
		ephemeral: true,
		writeSem:  make(chan struct{}, 1),
		logger:    logger,
		nowFn:     nowFn,
	}

	if err := s.initSchema(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func persistentSQLiteDSN(dbPath string) string {
	u := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(dbPath),
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "foreign_keys(ON)")
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *sqliteStore) initPersistent(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("connect persistent vectors db: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// PRAGMA page_size must run before journal_mode=WAL or any table creation
	// so fresh databases adopt 16 KiB pages (eliminating 4 KiB page slack on
	// 768d float32 blobs). On existing databases SQLite safely ignores it.
	pragmas := []string{
		fmt.Sprintf("PRAGMA page_size = %d", persistentPageSize),
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = NORMAL",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA foreign_keys = ON",
	}
	for _, pragma := range pragmas {
		if _, err := conn.ExecContext(ctx, pragma); err != nil {
			return fmt.Errorf("exec %s: %w", pragma, err)
		}
	}

	return initRegistrySchema(ctx, conn)
}

func (s *sqliteStore) initSchema(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("connect ephemeral vectors db: %w", err)
	}
	defer func() { _ = conn.Close() }()

	return initRegistrySchema(ctx, conn)
}

func initRegistrySchema(ctx context.Context, conn *sql.Conn) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS vector_indexes (
	id                           INTEGER PRIMARY KEY AUTOINCREMENT,
	bucket_id                    INTEGER NOT NULL,
	bucket_name                  TEXT NOT NULL,
	name                         TEXT NOT NULL,
	data_type                    TEXT NOT NULL CHECK (data_type = 'float32'),
	dimension                    INTEGER NOT NULL CHECK (dimension >= 1 AND dimension <= 4096),
	distance_metric              TEXT NOT NULL CHECK (distance_metric IN ('cosine', 'euclidean')),
	index_mode                   TEXT NOT NULL DEFAULT 'standard' CHECK (index_mode IN ('standard')),
	non_filterable_metadata_keys TEXT NOT NULL DEFAULT '[]',
	created_at                   TEXT NOT NULL,
	UNIQUE(bucket_id, name)
);
CREATE INDEX IF NOT EXISTS idx_vector_indexes_bucket_name ON vector_indexes(bucket_id, name);
`
	if _, err := conn.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("create vector_indexes schema: %w", err)
	}
	return nil
}

func tightenVectorSidecars(dbPath string) error {
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := layout.TightenFileIfExists(p); err != nil {
			return err
		}
	}
	return nil
}

func itemsTableName(indexID int64) string {
	return fmt.Sprintf("idx_%d_items", indexID)
}

func vecTableName(indexID int64) string {
	return fmt.Sprintf("idx_%d_vec", indexID)
}

func itemsObjectIndexName(indexID int64) string {
	return fmt.Sprintf("idx_%d_items_object", indexID)
}

func vec0MetricName(metric string) string {
	if metric == MetricEuclidean {
		return "L2"
	}
	return "cosine"
}

func vecDistanceFuncName(metric string) string {
	if metric == MetricEuclidean {
		return "vec_distance_L2"
	}
	return "vec_distance_cosine"
}

func (s *sqliteStore) acquireWriteSem(ctx context.Context) (func(), error) {
	select {
	case s.writeSem <- struct{}{}:
		return func() { <-s.writeSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func isSQLiteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") ||
		strings.Contains(msg, "SQLITE_LOCKED") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

func isSQLiteUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "SQLITE_CONSTRAINT_UNIQUE")
}

func isNoSuchTableErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "no such table:")
}

// withWriteTx runs fn inside a serialized BEGIN IMMEDIATE transaction with
// lock-contention retries. When the transaction commits cleanly, afterCommit
// runs while still holding the write semaphore so in-memory mirrors observe
// committed changes in strict commit order.
func (s *sqliteStore) withWriteTx(ctx context.Context, fn func(conn *sql.Conn) error, afterCommit func()) error {
	release, err := s.acquireWriteSem(ctx)
	if err != nil {
		return err
	}
	defer release()

	for attempt := 1; attempt <= sqlitex.DefaultWriteAttempts; attempt++ {
		err = s.runWriteAttempt(ctx, fn)
		if err == nil {
			if afterCommit != nil {
				afterCommit()
			}
			return nil
		}
		if !isSQLiteBusyErr(err) || attempt == sqlitex.DefaultWriteAttempts || ctx.Err() != nil {
			if attempt > 1 {
				s.logger.ErrorContext(ctx, "vectors sqlite write transaction failed after retries",
					"attempts", attempt,
					"error", err,
				)
			}
			return err
		}
		s.logger.WarnContext(ctx, "retrying vectors sqlite write transaction after lock contention",
			"attempt", attempt,
			"error", err,
		)
		timer := time.NewTimer(time.Duration(attempt) * writeRetryBaseBackoff)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
	return err
}

func (s *sqliteStore) runWriteAttempt(ctx context.Context, fn func(conn *sql.Conn) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}

	if err := fn(conn); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		return err
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		return err
	}
	return nil
}

func (s *sqliteStore) withReadTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return fn(tx)
}

func (s *sqliteStore) ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *sqliteStore) close(ctx context.Context) error {
	release, err := s.acquireWriteSem(ctx)
	if err != nil {
		// Fall back to closing DB directly if context already canceled.
		return s.db.Close()
	}
	defer release()

	var cpErr error
	if !s.ephemeral {
		s.db.SetMaxIdleConns(0)
		if err := s.checkpointWALTruncate(ctx); err != nil {
			if errors.Is(err, sqlitex.ErrWALCheckpointBusy) || isSQLiteBusyErr(err) {
				if s.logger != nil {
					s.logger.WarnContext(ctx, "vectors.sqlite shutdown wal_checkpoint(TRUNCATE) skipped; external WAL reader active", "error", err)
				}
			} else {
				cpErr = err
			}
		}
	}
	closeErr := s.db.Close()
	var permErr error
	if !s.ephemeral && s.dbPath != "" {
		permErr = tightenVectorSidecars(s.dbPath)
	}
	return errors.Join(cpErr, closeErr, permErr)
}

func (s *sqliteStore) checkpointWALTruncate(ctx context.Context) error {
	if err := sqlitex.CheckpointWALTruncate(ctx, s.db, sqlitex.ShutdownWALCheckpointBusyTimeout); err != nil {
		return fmt.Errorf("vectors %w", err)
	}
	return nil
}

func (s *sqliteStore) loadIndexedBucketCounts(ctx context.Context) (map[int64]int, error) {
	counts := make(map[int64]int)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT bucket_id, COUNT(*) FROM vector_indexes GROUP BY bucket_id")
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var bucketID int64
			var cnt int
			if err := rows.Scan(&bucketID, &cnt); err != nil {
				return err
			}
			if cnt > 0 {
				counts[bucketID] = cnt
			}
		}
		return rows.Err()
	})
	return counts, err
}

type indexRowScanner interface {
	Scan(dest ...any) error
}

func scanIndexRow(sc indexRowScanner) (Index, error) {
	var idx Index
	var nfRaw string
	var createdRaw string
	if err := sc.Scan(
		&idx.ID,
		&idx.BucketID,
		&idx.BucketName,
		&idx.Name,
		&idx.DataType,
		&idx.Dimension,
		&idx.DistanceMetric,
		&idx.IndexMode,
		&nfRaw,
		&createdRaw,
	); err != nil {
		return Index{}, err
	}

	var nf []string
	if nfRaw != "" {
		if err := json.Unmarshal([]byte(nfRaw), &nf); err != nil {
			return Index{}, fmt.Errorf("decode non_filterable_metadata_keys for index %d: %w", idx.ID, err)
		}
	}
	if nf == nil {
		nf = []string{}
	}
	idx.NonFilterableMetadataKeys = nf

	createdAt, err := time.Parse(time.RFC3339Nano, createdRaw)
	if err != nil {
		return Index{}, fmt.Errorf("parse created_at for index %d: %w", idx.ID, err)
	}
	idx.CreatedAt = createdAt.UTC()
	return idx, nil
}

type sqlQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func selectIndexByName(ctx context.Context, q sqlQuerier, bucketID int64, name string) (Index, error) {
	const query = `
SELECT id, bucket_id, bucket_name, name, data_type, dimension, distance_metric, index_mode, non_filterable_metadata_keys, created_at
FROM vector_indexes
WHERE bucket_id = ? AND name = ?
`
	idx, err := scanIndexRow(q.QueryRowContext(ctx, query, bucketID, name))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Index{}, ErrIndexNotFound
		}
		return Index{}, err
	}
	return idx, nil
}

func countIndexItems(ctx context.Context, q sqlQuerier, indexID int64) (int64, error) {
	//nolint:gosec // G201: table name derived strictly from internal int64 index ID
	query := fmt.Sprintf("SELECT COUNT(*) FROM %s", itemsTableName(indexID))
	var count int64
	if err := q.QueryRowContext(ctx, query).Scan(&count); err != nil {
		if isNoSuchTableErr(err) {
			return 0, ErrIndexNotFound
		}
		return 0, err
	}
	return count, nil
}

func (s *sqliteStore) createIndex(ctx context.Context, bucket BucketRef, in validatedIndexInput, afterCommit func()) (Index, error) {
	nfJSON, err := json.Marshal(in.NonFilterableMetadataKeys)
	if err != nil {
		return Index{}, fmt.Errorf("encode non_filterable_metadata_keys: %w", err)
	}
	createdAt := s.nowFn().UTC()

	var created Index
	err = s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var existing int64
		checkErr := conn.QueryRowContext(ctx,
			"SELECT id FROM vector_indexes WHERE bucket_id = ? AND name = ?",
			bucket.ID, in.Name,
		).Scan(&existing)
		if checkErr == nil {
			return ErrIndexAlreadyExists
		}
		if !errors.Is(checkErr, sql.ErrNoRows) {
			return checkErr
		}

		res, err := conn.ExecContext(ctx, `
INSERT INTO vector_indexes (
	bucket_id, bucket_name, name, data_type, dimension, distance_metric, index_mode, non_filterable_metadata_keys, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			bucket.ID,
			bucket.Name,
			in.Name,
			in.DataType,
			in.Dimension,
			in.DistanceMetric,
			in.IndexMode,
			string(nfJSON),
			createdAt.Format(time.RFC3339Nano),
		)
		if err != nil {
			if isSQLiteUniqueErr(err) {
				return ErrIndexAlreadyExists
			}
			return fmt.Errorf("insert vector_indexes row: %w", err)
		}

		indexID, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("read vector_indexes last insert id: %w", err)
		}

		if err := createIndexTables(ctx, conn, indexID, in.Dimension, in.DistanceMetric); err != nil {
			return err
		}

		nfCopy := append([]string{}, in.NonFilterableMetadataKeys...)
		created = Index{
			ID:                        indexID,
			BucketID:                  bucket.ID,
			BucketName:                bucket.Name,
			Name:                      in.Name,
			DataType:                  in.DataType,
			Dimension:                 in.Dimension,
			DistanceMetric:            in.DistanceMetric,
			IndexMode:                 in.IndexMode,
			NonFilterableMetadataKeys: nfCopy,
			VectorCount:               0,
			CreatedAt:                 createdAt,
		}
		return nil
	}, afterCommit)
	if err != nil {
		return Index{}, err
	}
	return created, nil
}

func createIndexTables(ctx context.Context, conn *sql.Conn, indexID int64, dim int, metric string) error {
	itemsTbl := itemsTableName(indexID)
	vecTbl := vecTableName(indexID)
	objIdx := itemsObjectIndexName(indexID)

	//nolint:gosec // G201: identifiers derived strictly from internal int64 index ID and validated constants
	itemsDDL := fmt.Sprintf(`
CREATE TABLE %s (
	item_id        INTEGER PRIMARY KEY AUTOINCREMENT,
	key            TEXT NOT NULL UNIQUE,
	object_key     TEXT NOT NULL DEFAULT '',
	version_id     TEXT NOT NULL DEFAULT '',
	content_hash   TEXT NOT NULL DEFAULT '',
	metadata_json  TEXT NOT NULL DEFAULT '{}',
	updated_at     TEXT NOT NULL
)`, itemsTbl)
	if _, err := conn.ExecContext(ctx, itemsDDL); err != nil {
		return fmt.Errorf("create items table %s: %w", itemsTbl, err)
	}

	//nolint:gosec // G201: identifiers derived strictly from internal int64 index ID
	idxDDL := fmt.Sprintf(
		"CREATE INDEX %s ON %s(object_key, version_id) WHERE object_key != ''",
		objIdx, itemsTbl,
	)
	if _, err := conn.ExecContext(ctx, idxDDL); err != nil {
		return fmt.Errorf("create object index %s: %w", objIdx, err)
	}

	//nolint:gosec // G201: identifiers derived strictly from internal int64 index ID, validated int dim, and metric enum
	vecDDL := fmt.Sprintf(
		"CREATE VIRTUAL TABLE %s USING vec0(item_id INTEGER PRIMARY KEY, embedding float[%d] distance_metric=%s)",
		vecTbl, dim, vec0MetricName(metric),
	)
	if _, err := conn.ExecContext(ctx, vecDDL); err != nil {
		return fmt.Errorf("create vec0 table %s: %w", vecTbl, err)
	}
	return nil
}

func dropIndexTables(ctx context.Context, conn *sql.Conn, indexID int64) error {
	//nolint:gosec // G201: table names derived strictly from internal int64 index ID
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s", vecTableName(indexID))); err != nil {
		return fmt.Errorf("drop vec table for index %d: %w", indexID, err)
	}
	//nolint:gosec // G201: table names derived strictly from internal int64 index ID
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s", itemsTableName(indexID))); err != nil {
		return fmt.Errorf("drop items table for index %d: %w", indexID, err)
	}
	return nil
}

func (s *sqliteStore) getIndex(ctx context.Context, bucketID int64, name string) (Index, error) {
	var out Index
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		idx, err := selectIndexByName(ctx, tx, bucketID, name)
		if err != nil {
			return err
		}
		cnt, err := countIndexItems(ctx, tx, idx.ID)
		if err != nil {
			return err
		}
		idx.VectorCount = cnt
		out = idx
		return nil
	})
	return out, err
}

func (s *sqliteStore) listIndexes(ctx context.Context, bucketID int64, limit int, afterName string) (ListIndexesResult, error) {
	result := ListIndexesResult{Items: []Index{}}
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var rows *sql.Rows
		var err error
		if afterName != "" {
			rows, err = tx.QueryContext(ctx, `
SELECT id, bucket_id, bucket_name, name, data_type, dimension, distance_metric, index_mode, non_filterable_metadata_keys, created_at
FROM vector_indexes
WHERE bucket_id = ? AND name > ?
ORDER BY name ASC
LIMIT ?`, bucketID, afterName, limit+1)
		} else {
			rows, err = tx.QueryContext(ctx, `
SELECT id, bucket_id, bucket_name, name, data_type, dimension, distance_metric, index_mode, non_filterable_metadata_keys, created_at
FROM vector_indexes
WHERE bucket_id = ?
ORDER BY name ASC
LIMIT ?`, bucketID, limit+1)
		}
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		var items []Index
		for rows.Next() {
			idx, err := scanIndexRow(rows)
			if err != nil {
				return err
			}
			items = append(items, idx)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		hasMore := len(items) > limit
		if hasMore {
			items = items[:limit]
		}
		for i := range items {
			cnt, err := countIndexItems(ctx, tx, items[i].ID)
			if err != nil {
				return err
			}
			items[i].VectorCount = cnt
		}
		if items == nil {
			items = []Index{}
		}
		result.Items = items
		if hasMore && len(items) > 0 {
			result.NextCursor = encodeListCursor(indexListCursorResource, "", items[len(items)-1].Name)
		}
		return nil
	})
	return result, err
}

func sumIndexMemoryBytes(ctx context.Context, conn *sql.Conn, indexID int64, dim int) (int64, error) {
	//nolint:gosec // G201: table name derived strictly from internal int64 index ID
	query := fmt.Sprintf(
		"SELECT COALESCE(SUM(%d + LENGTH(CAST(key AS BLOB)) + LENGTH(CAST(object_key AS BLOB)) + LENGTH(CAST(version_id AS BLOB)) + LENGTH(CAST(content_hash AS BLOB)) + LENGTH(CAST(metadata_json AS BLOB)) + %d), 0) FROM %s",
		int64(dim)*4,
		itemMemoryOverheadBytes,
		itemsTableName(indexID),
	)
	var total int64
	if err := conn.QueryRowContext(ctx, query).Scan(&total); err != nil {
		if isNoSuchTableErr(err) {
			return 0, nil
		}
		return 0, err
	}
	return total, nil
}

func (s *sqliteStore) deleteIndex(ctx context.Context, bucketID int64, name string, afterCommit func(freedBytes int64)) error {
	var freed int64
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		freed = 0
		idx, err := selectIndexByName(ctx, conn, bucketID, name)
		if err != nil {
			return err
		}
		if s.ephemeral {
			freed, err = sumIndexMemoryBytes(ctx, conn, idx.ID, idx.Dimension)
			if err != nil {
				return err
			}
		}
		if err := dropIndexTables(ctx, conn, idx.ID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "DELETE FROM vector_indexes WHERE id = ?", idx.ID); err != nil {
			return fmt.Errorf("delete vector_indexes row %d: %w", idx.ID, err)
		}
		return nil
	}, func() {
		if afterCommit != nil {
			afterCommit(freed)
		}
	})
}

func (s *sqliteStore) putVectors(
	ctx context.Context,
	bucketID int64,
	indexName string,
	rawItems []VectorInput,
	diskFloor DiskFloorChecker,
	reserveMem func(delta int64) error,
	releaseMem func(bytes int64),
) (int, error) {
	nowStr := s.nowFn().UTC().Format(time.RFC3339Nano)
	var upserted int
	var reservedDelta int64
	var releaseAfter int64

	releaseReserved := func() {
		if reservedDelta > 0 && releaseMem != nil {
			releaseMem(reservedDelta)
			reservedDelta = 0
		}
	}

	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		releaseReserved()
		releaseAfter = 0

		idx, items, err := preparePutInTx(ctx, conn, bucketID, indexName, rawItems)
		if err != nil {
			return err
		}

		existingIDs, delta, err := s.guardPutCapacity(ctx, conn, idx, items, diskFloor, reserveMem)
		if err != nil {
			return err
		}
		if delta > 0 {
			reservedDelta = delta
		} else if delta < 0 {
			releaseAfter = -delta
		}

		if err := applyPutBatch(ctx, conn, idx.ID, items, existingIDs, nowStr); err != nil {
			releaseReserved()
			return err
		}

		upserted = len(items)
		return nil
	}, func() {
		if releaseAfter > 0 && releaseMem != nil {
			releaseMem(releaseAfter)
		}
	})
	if err != nil {
		releaseReserved()
		return 0, err
	}
	return upserted, nil
}

func (s *sqliteStore) guardPutCapacity(
	ctx context.Context,
	conn *sql.Conn,
	idx Index,
	items []validatedVectorItem,
	diskFloor DiskFloorChecker,
	reserveMem func(delta int64) error,
) (map[string]int64, int64, error) {
	newTotalBytes := sumValidatedMemoryBytes(idx.Dimension, items)
	existingIDs, oldTotalBytes, err := loadExistingForPut(ctx, conn, idx, items)
	if err != nil {
		return nil, 0, err
	}

	delta := newTotalBytes - oldTotalBytes
	if !s.ephemeral {
		if diskFloor != nil {
			if err := diskFloor(max(delta, 0)); err != nil {
				return nil, 0, err
			}
		}
		return existingIDs, 0, nil
	}

	if delta > 0 && reserveMem != nil {
		if err := reserveMem(delta); err != nil {
			return nil, 0, err
		}
	}
	return existingIDs, delta, nil
}

func preparePutInTx(
	ctx context.Context,
	conn *sql.Conn,
	bucketID int64,
	indexName string,
	rawItems []VectorInput,
) (Index, []validatedVectorItem, error) {
	idx, err := selectIndexByName(ctx, conn, bucketID, indexName)
	if err != nil {
		return Index{}, nil, err
	}
	items, err := validatePutBatch(idx, rawItems)
	if err != nil {
		return Index{}, nil, err
	}
	return idx, items, nil
}

func sumValidatedMemoryBytes(dim int, items []validatedVectorItem) int64 {
	var total int64
	for _, item := range items {
		total += estimateItemMemoryBytes(
			dim,
			item.Key,
			item.ObjectKey,
			item.VersionID,
			item.ContentHash,
			item.MetadataJSON,
		)
	}
	return total
}

func loadExistingForPut(
	ctx context.Context,
	conn *sql.Conn,
	idx Index,
	items []validatedVectorItem,
) (map[string]int64, int64, error) {
	existing := make(map[string]int64)
	var oldBytes int64

	itemsTbl := itemsTableName(idx.ID)
	//nolint:gosec // G201: table name derived strictly from internal int64 index ID
	stmt, err := conn.PrepareContext(ctx, fmt.Sprintf(
		"SELECT item_id, object_key, version_id, content_hash, metadata_json FROM %s WHERE key = ?",
		itemsTbl,
	))
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = stmt.Close() }()

	for _, item := range items {
		var itemID int64
		var objKey, verID, hash, meta string
		err := stmt.QueryRowContext(ctx, item.Key).Scan(&itemID, &objKey, &verID, &hash, &meta)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		existing[item.Key] = itemID
		oldBytes += estimateItemMemoryBytes(idx.Dimension, item.Key, objKey, verID, hash, meta)
	}
	return existing, oldBytes, nil
}

func applyPutBatch(
	ctx context.Context,
	conn *sql.Conn,
	indexID int64,
	items []validatedVectorItem,
	existingIDs map[string]int64,
	nowStr string,
) error {
	itemsTbl := itemsTableName(indexID)
	vecTbl := vecTableName(indexID)

	//nolint:gosec // G201: table names derived strictly from internal int64 index ID
	insertItemStmt, err := conn.PrepareContext(ctx, fmt.Sprintf(
		"INSERT INTO %s (key, object_key, version_id, content_hash, metadata_json, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
		itemsTbl,
	))
	if err != nil {
		return err
	}
	defer func() { _ = insertItemStmt.Close() }()

	//nolint:gosec // G201: table names derived strictly from internal int64 index ID
	updateItemStmt, err := conn.PrepareContext(ctx, fmt.Sprintf(
		"UPDATE %s SET object_key = ?, version_id = ?, content_hash = ?, metadata_json = ?, updated_at = ? WHERE item_id = ?",
		itemsTbl,
	))
	if err != nil {
		return err
	}
	defer func() { _ = updateItemStmt.Close() }()

	//nolint:gosec // G201: table names derived strictly from internal int64 index ID
	deleteVecStmt, err := conn.PrepareContext(ctx, fmt.Sprintf(
		"DELETE FROM %s WHERE item_id = ?",
		vecTbl,
	))
	if err != nil {
		return err
	}
	defer func() { _ = deleteVecStmt.Close() }()

	//nolint:gosec // G201: table names derived strictly from internal int64 index ID
	insertVecStmt, err := conn.PrepareContext(ctx, fmt.Sprintf(
		"INSERT INTO %s (item_id, embedding) VALUES (?, ?)",
		vecTbl,
	))
	if err != nil {
		return err
	}
	defer func() { _ = insertVecStmt.Close() }()

	for _, item := range items {
		if existingID, ok := existingIDs[item.Key]; ok {
			if _, err := updateItemStmt.ExecContext(ctx,
				item.ObjectKey, item.VersionID, item.ContentHash, item.MetadataJSON, nowStr, existingID,
			); err != nil {
				return fmt.Errorf("update vector item %q: %w", item.Key, err)
			}
			if _, err := deleteVecStmt.ExecContext(ctx, existingID); err != nil {
				return fmt.Errorf("delete old vec0 row for %q: %w", item.Key, err)
			}
			if _, err := insertVecStmt.ExecContext(ctx, existingID, item.Blob); err != nil {
				return fmt.Errorf("re-insert vec0 row for %q: %w", item.Key, err)
			}
			continue
		}

		res, err := insertItemStmt.ExecContext(ctx,
			item.Key, item.ObjectKey, item.VersionID, item.ContentHash, item.MetadataJSON, nowStr,
		)
		if err != nil {
			return fmt.Errorf("insert vector item %q: %w", item.Key, err)
		}
		itemID, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("read vector item id for %q: %w", item.Key, err)
		}
		if _, err := insertVecStmt.ExecContext(ctx, itemID, item.Blob); err != nil {
			return fmt.Errorf("insert vec0 row for %q: %w", item.Key, err)
		}
	}
	return nil
}

func (s *sqliteStore) getVectors(
	ctx context.Context,
	bucketID int64,
	indexName string,
	keys []string,
	returnVector bool,
	returnMetadata bool,
) ([]VectorItem, error) {
	items := []VectorItem{}
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		idx, err := selectIndexByName(ctx, tx, bucketID, indexName)
		if err != nil {
			return err
		}

		placeholders := strings.Repeat("?,", len(keys))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(keys))
		for i, k := range keys {
			args[i] = k
		}

		itemsTbl := itemsTableName(idx.ID)
		var query string
		if returnVector {
			//nolint:gosec // G201: table names derived strictly from internal int64 index ID; keys bound via '?'
			query = fmt.Sprintf(`
SELECT i.key, i.object_key, i.version_id, i.content_hash, i.metadata_json, i.updated_at, v.embedding
FROM %s i
JOIN %s v ON v.item_id = i.item_id
WHERE i.key IN (%s)
ORDER BY i.key ASC`, itemsTbl, vecTableName(idx.ID), placeholders)
		} else {
			//nolint:gosec // G201: table name derived strictly from internal int64 index ID; keys bound via '?'
			query = fmt.Sprintf(`
SELECT key, object_key, version_id, content_hash, metadata_json, updated_at
FROM %s
WHERE key IN (%s)
ORDER BY key ASC`, itemsTbl, placeholders)
		}

		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			if isNoSuchTableErr(err) {
				return ErrIndexNotFound
			}
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			item, err := scanVectorItemRow(rows, idx.Dimension, returnVector, returnMetadata)
			if err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func scanVectorItemRow(rows *sql.Rows, dim int, returnVector, returnMetadata bool) (VectorItem, error) {
	var item VectorItem
	var metaRaw, updatedRaw string
	var blob []byte

	var err error
	if returnVector {
		err = rows.Scan(&item.Key, &item.ObjectKey, &item.VersionID, &item.ContentHash, &metaRaw, &updatedRaw, &blob)
	} else {
		err = rows.Scan(&item.Key, &item.ObjectKey, &item.VersionID, &item.ContentHash, &metaRaw, &updatedRaw)
	}
	if err != nil {
		return VectorItem{}, err
	}

	ts, err := time.Parse(time.RFC3339Nano, updatedRaw)
	if err != nil {
		return VectorItem{}, fmt.Errorf("parse vector item updated_at: %w", err)
	}
	item.UpdatedAt = ts.UTC()

	if returnMetadata {
		item.Metadata = json.RawMessage(metaRaw)
	}
	if returnVector {
		vec, err := DecodeFloat32Vector(blob, dim)
		if err != nil {
			return VectorItem{}, err
		}
		item.Vector = vec
	}
	return item, nil
}

func (s *sqliteStore) listItems(
	ctx context.Context,
	bucketID int64,
	indexName string,
	limit int,
	afterKey string,
	prefix string,
	returnMetadata bool,
) (ListItemsResult, error) {
	result := ListItemsResult{Items: []VectorItem{}}
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		idx, err := selectIndexByName(ctx, tx, bucketID, indexName)
		if err != nil {
			return err
		}

		query, args := buildListItemsQuery(idx.ID, prefix, afterKey, limit+1)
		items, err := queryItemRows(ctx, tx, query, args, idx.Dimension, returnMetadata)
		if err != nil {
			return err
		}

		hasMore := len(items) > limit
		if hasMore {
			items = items[:limit]
		}
		result.Items = items
		if hasMore && len(items) > 0 {
			result.NextCursor = encodeListCursor(itemListCursorResource, prefixCursorScope(prefix), items[len(items)-1].Key)
		}
		return nil
	})
	return result, err
}

func buildListItemsQuery(indexID int64, prefix, afterKey string, fetchLimit int) (string, []any) {
	var where []string
	var args []any
	if prefix != "" {
		where = append(where, "substr(key, 1, length(?)) = ?")
		args = append(args, prefix, prefix)
	}
	if afterKey != "" {
		where = append(where, "key > ?")
		args = append(args, afterKey)
	}

	var qb strings.Builder
	fmt.Fprintf(&qb, "SELECT key, object_key, version_id, content_hash, metadata_json, updated_at FROM %s", itemsTableName(indexID))
	if len(where) > 0 {
		qb.WriteString(" WHERE ")
		qb.WriteString(strings.Join(where, " AND "))
	}
	qb.WriteString(" ORDER BY key ASC LIMIT ?")
	args = append(args, fetchLimit)
	return qb.String(), args
}

func queryItemRows(
	ctx context.Context,
	tx *sql.Tx,
	query string,
	args []any,
	dim int,
	returnMetadata bool,
) ([]VectorItem, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		if isNoSuchTableErr(err) {
			return nil, ErrIndexNotFound
		}
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	items := []VectorItem{}
	for rows.Next() {
		item, err := scanVectorItemRow(rows, dim, false, returnMetadata)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *sqliteStore) deleteVectors(
	ctx context.Context,
	bucketID int64,
	indexName string,
	keys []string,
	afterCommit func(freedBytes int64),
) (int, error) {
	var deleted int
	var freed int64

	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		deleted = 0
		freed = 0

		idx, err := selectIndexByName(ctx, conn, bucketID, indexName)
		if err != nil {
			return err
		}

		placeholders := strings.Repeat("?,", len(keys))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(keys))
		for i, k := range keys {
			args[i] = k
		}

		itemsTbl := itemsTableName(idx.ID)
		//nolint:gosec // G201: table name derived strictly from internal int64 index ID; keys bound via '?'
		selQuery := fmt.Sprintf(
			"SELECT item_id, key, object_key, version_id, content_hash, metadata_json FROM %s WHERE key IN (%s)",
			itemsTbl, placeholders,
		)
		ids, bytesToFree, err := selectIDsAndMemory(ctx, conn, idx.Dimension, s.ephemeral, selQuery, args...)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}

		if err := deleteItemIDs(ctx, conn, idx.ID, ids); err != nil {
			return err
		}
		deleted = len(ids)
		freed = bytesToFree
		return nil
	}, func() {
		if afterCommit != nil {
			afterCommit(freed)
		}
	})
	return deleted, err
}

func selectIDsAndMemory(
	ctx context.Context,
	conn *sql.Conn,
	dim int,
	trackMem bool,
	query string,
	args ...any,
) ([]int64, int64, error) {
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	var ids []int64
	var freed int64
	for rows.Next() {
		var id int64
		var key, objKey, verID, hash, meta string
		if err := rows.Scan(&id, &key, &objKey, &verID, &hash, &meta); err != nil {
			return nil, 0, err
		}
		ids = append(ids, id)
		if trackMem {
			freed += estimateItemMemoryBytes(dim, key, objKey, verID, hash, meta)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return ids, freed, nil
}

func deleteItemIDs(ctx context.Context, conn *sql.Conn, indexID int64, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	//nolint:gosec // G201: table names derived strictly from internal int64 index ID
	delVecStmt, err := conn.PrepareContext(ctx, fmt.Sprintf("DELETE FROM %s WHERE item_id = ?", vecTableName(indexID)))
	if err != nil {
		return err
	}
	defer func() { _ = delVecStmt.Close() }()

	//nolint:gosec // G201: table names derived strictly from internal int64 index ID
	delItemStmt, err := conn.PrepareContext(ctx, fmt.Sprintf("DELETE FROM %s WHERE item_id = ?", itemsTableName(indexID)))
	if err != nil {
		return err
	}
	defer func() { _ = delItemStmt.Close() }()

	for _, id := range ids {
		if _, err := delVecStmt.ExecContext(ctx, id); err != nil {
			return err
		}
		if _, err := delItemStmt.ExecContext(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqliteStore) queryVectors(ctx context.Context, bucketID int64, indexName string, in QueryInput) ([]QueryHit, string, error) {
	hits := []QueryHit{}
	var metric string

	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		idx, err := selectIndexByName(ctx, tx, bucketID, indexName)
		if err != nil {
			return err
		}
		metric = idx.DistanceMetric

		topK, qBlob, compiled, err := validateQueryInput(idx, in)
		if err != nil {
			return err
		}

		rawHits, err := executeVectorQuery(ctx, tx, idx, qBlob, topK, compiled, in.ReturnVector)
		if err != nil {
			return err
		}

		filtered := filterHitsByMaxDistance(rawHits, in.MaxDistance)
		if in.ReturnVector && len(filtered) > 0 {
			if err := hydrateHitVectors(ctx, tx, idx, filtered); err != nil {
				return err
			}
		}

		hits = buildQueryHits(filtered, in)
		return nil
	})
	return hits, metric, err
}

func executeVectorQuery(
	ctx context.Context,
	tx *sql.Tx,
	idx Index,
	qBlob []byte,
	topK int,
	compiled *CompiledFilter,
	returnVector bool,
) ([]rawQueryHit, error) {
	var rawHits []rawQueryHit
	var err error
	if compiled == nil {
		rawHits, err = runUnfilteredKNN(ctx, tx, idx, qBlob, topK)
	} else {
		rawHits, err = runFilteredQuery(ctx, tx, idx, qBlob, topK, compiled, returnVector)
	}
	if err != nil {
		if isNoSuchTableErr(err) {
			return nil, ErrIndexNotFound
		}
		return nil, err
	}
	return rawHits, nil
}

func filterHitsByMaxDistance(rawHits []rawQueryHit, maxDist *float64) []rawQueryHit {
	filtered := make([]rawQueryHit, 0, len(rawHits))
	for _, h := range rawHits {
		if h.distance < 0 {
			h.distance = 0
		}
		if maxDist != nil && h.distance > *maxDist {
			continue
		}
		filtered = append(filtered, h)
	}
	return filtered
}

func buildQueryHits(filtered []rawQueryHit, in QueryInput) []QueryHit {
	returnDistance := boolOrDefault(in.ReturnDistance, true)
	returnMetadata := boolOrDefault(in.ReturnMetadata, true)

	hits := make([]QueryHit, 0, len(filtered))
	for _, h := range filtered {
		qh := QueryHit{
			Key:         h.key,
			ObjectKey:   h.objectKey,
			VersionID:   h.versionID,
			ContentHash: h.contentHash,
		}
		if returnDistance {
			d := h.distance
			qh.Distance = &d
		}
		if returnMetadata {
			qh.Metadata = json.RawMessage(h.metadataJSON)
		}
		if in.ReturnVector {
			qh.Vector = h.vector
		}
		hits = append(hits, qh)
	}
	return hits
}

type rawQueryHit struct {
	itemID       int64
	distance     float64
	key          string
	objectKey    string
	versionID    string
	contentHash  string
	metadataJSON string
	vector       []float32
}

func runUnfilteredKNN(ctx context.Context, tx *sql.Tx, idx Index, qBlob []byte, topK int) ([]rawQueryHit, error) {
	//nolint:gosec // G201: table names derived strictly from internal int64 index ID; query vector and k bound via '?'
	query := fmt.Sprintf(`
WITH knn AS (
	SELECT item_id, distance
	FROM %s
	WHERE embedding MATCH ? AND k = ?
)
SELECT k.item_id, k.distance, i.key, i.object_key, i.version_id, i.content_hash, i.metadata_json
FROM knn k
JOIN %s i ON i.item_id = k.item_id
ORDER BY k.distance ASC, i.key ASC`, vecTableName(idx.ID), itemsTableName(idx.ID))

	rows, err := tx.QueryContext(ctx, query, qBlob, topK)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	return scanRawQueryHits(rows, idx.Dimension, false)
}

func runFilteredQuery(
	ctx context.Context,
	tx *sql.Tx,
	idx Index,
	qBlob []byte,
	topK int,
	compiled *CompiledFilter,
	returnVector bool,
) ([]rawQueryHit, error) {
	totalCount, err := countIndexItems(ctx, tx, idx.ID)
	if err != nil {
		return nil, err
	}
	if totalCount == 0 {
		return nil, nil
	}

	itemsTbl := itemsTableName(idx.ID)
	//nolint:gosec // G201: table name from internal int64 ID; compiled.SQL contains only trusted templates with bound '?'
	candQuery := fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s", itemsTbl, compiled.SQL)
	var candidateCount int64
	if err := tx.QueryRowContext(ctx, candQuery, compiled.Args...).Scan(&candidateCount); err != nil {
		return nil, err
	}
	if candidateCount == 0 {
		return nil, nil
	}

	// Adaptive planner:
	// - Selective filter (<= 2000 rows or <= 20% of index): evaluate distance
	//   only over filtered rows via vec_distance_cosine / vec_distance_L2.
	// - Broad filter: execute vec0 KNN with item_id IN (SELECT ...) pre-filter.
	if candidateCount <= selectiveCandidateLimit || candidateCount*selectiveRatioDenom <= totalCount {
		return runSelectiveFilteredQuery(ctx, tx, idx, qBlob, topK, compiled, returnVector)
	}
	return runBroadFilteredKNN(ctx, tx, idx, qBlob, topK, compiled)
}

func runSelectiveFilteredQuery(
	ctx context.Context,
	tx *sql.Tx,
	idx Index,
	qBlob []byte,
	topK int,
	compiled *CompiledFilter,
	returnVector bool,
) ([]rawQueryHit, error) {
	distFn := vecDistanceFuncName(idx.DistanceMetric)
	vecCol := ""
	if returnVector {
		vecCol = ", v.embedding"
	}

	//nolint:gosec // G201: table/function names from internal ID/enum; compiled.SQL uses only bound '?' parameters
	query := fmt.Sprintf(`
SELECT i.item_id,
       %s(v.embedding, ?) AS distance,
       i.key, i.object_key, i.version_id, i.content_hash, i.metadata_json%s
FROM %s i
JOIN %s v ON v.item_id = i.item_id
WHERE %s
ORDER BY distance ASC, i.key ASC
LIMIT ?`, distFn, vecCol, itemsTableName(idx.ID), vecTableName(idx.ID), compiled.SQL)

	args := make([]any, 0, len(compiled.Args)+2)
	args = append(args, qBlob)
	args = append(args, compiled.Args...)
	args = append(args, topK)

	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	return scanRawQueryHits(rows, idx.Dimension, returnVector)
}

func runBroadFilteredKNN(
	ctx context.Context,
	tx *sql.Tx,
	idx Index,
	qBlob []byte,
	topK int,
	compiled *CompiledFilter,
) ([]rawQueryHit, error) {
	//nolint:gosec // G201: table names from internal int64 ID; compiled.SQL uses only bound '?' parameters
	query := fmt.Sprintf(`
WITH knn AS (
	SELECT item_id, distance
	FROM %s
	WHERE item_id IN (SELECT item_id FROM %s WHERE %s)
	  AND embedding MATCH ?
	  AND k = ?
)
SELECT k.item_id, k.distance, i.key, i.object_key, i.version_id, i.content_hash, i.metadata_json
FROM knn k
JOIN %s i ON i.item_id = k.item_id
ORDER BY k.distance ASC, i.key ASC`, vecTableName(idx.ID), itemsTableName(idx.ID), compiled.SQL, itemsTableName(idx.ID))

	args := make([]any, 0, len(compiled.Args)+2)
	args = append(args, compiled.Args...)
	args = append(args, qBlob, topK)

	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	return scanRawQueryHits(rows, idx.Dimension, false)
}

func scanRawQueryHits(rows *sql.Rows, dim int, hasBlob bool) ([]rawQueryHit, error) {
	var hits []rawQueryHit
	for rows.Next() {
		var h rawQueryHit
		var blob []byte
		var err error
		if hasBlob {
			err = rows.Scan(&h.itemID, &h.distance, &h.key, &h.objectKey, &h.versionID, &h.contentHash, &h.metadataJSON, &blob)
		} else {
			err = rows.Scan(&h.itemID, &h.distance, &h.key, &h.objectKey, &h.versionID, &h.contentHash, &h.metadataJSON)
		}
		if err != nil {
			return nil, err
		}
		if hasBlob {
			vec, err := DecodeFloat32Vector(blob, dim)
			if err != nil {
				return nil, err
			}
			h.vector = vec
		}
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return hits, nil
}

func hydrateHitVectors(ctx context.Context, tx *sql.Tx, idx Index, hits []rawQueryHit) error {
	needIDs := make([]any, 0, len(hits))
	for _, h := range hits {
		if len(h.vector) == 0 {
			needIDs = append(needIDs, h.itemID)
		}
	}
	if len(needIDs) == 0 {
		return nil
	}

	placeholders := strings.Repeat("?,", len(needIDs))
	placeholders = placeholders[:len(placeholders)-1]
	//nolint:gosec // G201: table name from internal int64 ID; IDs bound via '?'
	query := fmt.Sprintf("SELECT item_id, embedding FROM %s WHERE item_id IN (%s)", vecTableName(idx.ID), placeholders)
	rows, err := tx.QueryContext(ctx, query, needIDs...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	byID := make(map[int64][]float32, len(needIDs))
	for rows.Next() {
		var id int64
		var blob []byte
		if err := rows.Scan(&id, &blob); err != nil {
			return err
		}
		vec, err := DecodeFloat32Vector(blob, idx.Dimension)
		if err != nil {
			return err
		}
		byID[id] = vec
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range hits {
		if len(hits[i].vector) == 0 {
			hits[i].vector = byID[hits[i].itemID]
		}
	}
	return nil
}

func (s *sqliteStore) bucketHasVectors(ctx context.Context, bucketID int64) (bool, error) {
	var has bool
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		ids, err := selectBucketIndexIDs(ctx, tx, bucketID)
		if err != nil {
			return err
		}
		for _, id := range ids {
			cnt, err := countIndexItems(ctx, tx, id)
			if err != nil {
				if errors.Is(err, ErrIndexNotFound) {
					continue
				}
				return err
			}
			if cnt > 0 {
				has = true
				return nil
			}
		}
		return nil
	})
	return has, err
}

func selectBucketIndexIDs(ctx context.Context, tx *sql.Tx, bucketID int64) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id FROM vector_indexes WHERE bucket_id = ?", bucketID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type indexIDDim struct {
	id  int64
	dim int
}

func selectBucketIndexIDDims(ctx context.Context, conn *sql.Conn, bucketID int64) ([]indexIDDim, error) {
	rows, err := conn.QueryContext(ctx, "SELECT id, dimension FROM vector_indexes WHERE bucket_id = ?", bucketID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []indexIDDim
	for rows.Next() {
		var r indexIDDim
		if err := rows.Scan(&r.id, &r.dim); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *sqliteStore) dropBucketIndexes(ctx context.Context, bucketID int64, afterCommit func(freedBytes int64)) error {
	var freed int64
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		freed = 0
		indexes, err := selectBucketIndexIDDims(ctx, conn, bucketID)
		if err != nil {
			return err
		}
		if len(indexes) == 0 {
			return nil
		}
		for _, idx := range indexes {
			if s.ephemeral {
				b, err := sumIndexMemoryBytes(ctx, conn, idx.id, idx.dim)
				if err != nil {
					return err
				}
				freed += b
			}
			if err := dropIndexTables(ctx, conn, idx.id); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx, "DELETE FROM vector_indexes WHERE bucket_id = ?", bucketID); err != nil {
			return fmt.Errorf("delete vector_indexes for bucket %d: %w", bucketID, err)
		}
		return nil
	}, func() {
		if afterCommit != nil {
			afterCommit(freed)
		}
	})
}

func (s *sqliteStore) deleteByObject(
	ctx context.Context,
	bucketID int64,
	objectKey string,
	versionID string,
	afterCommit func(freedBytes int64),
) (int, error) {
	var deleted int
	var freed int64

	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		deleted = 0
		freed = 0

		indexes, err := selectBucketIndexIDDims(ctx, conn, bucketID)
		if err != nil {
			return err
		}
		for _, idx := range indexes {
			var query string
			var args []any
			itemsTbl := itemsTableName(idx.id)
			if versionID != "" {
				// Including object_key != '' enables SQLite to use the partial index idx_<id>_items_object.
				//nolint:gosec // G201: table name derived strictly from internal int64 index ID; values bound via '?'
				query = fmt.Sprintf(
					"SELECT item_id, key, object_key, version_id, content_hash, metadata_json FROM %s WHERE object_key != '' AND object_key = ? AND (version_id = '' OR version_id = ?)",
					itemsTbl,
				)
				args = []any{objectKey, versionID}
			} else {
				//nolint:gosec // G201: table name derived strictly from internal int64 index ID; value bound via '?'
				query = fmt.Sprintf(
					"SELECT item_id, key, object_key, version_id, content_hash, metadata_json FROM %s WHERE object_key != '' AND object_key = ?",
					itemsTbl,
				)
				args = []any{objectKey}
			}

			ids, bytesToFree, err := selectIDsAndMemory(ctx, conn, idx.dim, s.ephemeral, query, args...)
			if err != nil {
				return err
			}
			if len(ids) == 0 {
				continue
			}
			if err := deleteItemIDs(ctx, conn, idx.id, ids); err != nil {
				return err
			}
			deleted += len(ids)
			freed += bytesToFree
		}
		return nil
	}, func() {
		if afterCommit != nil {
			afterCommit(freed)
		}
	})
	return deleted, err
}

type reconcileRow struct {
	id         int64
	bucketID   int64
	bucketName string
}

func selectAllReconcileRows(ctx context.Context, conn *sql.Conn) ([]reconcileRow, error) {
	rows, err := conn.QueryContext(ctx, "SELECT id, bucket_id, bucket_name FROM vector_indexes")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var all []reconcileRow
	for rows.Next() {
		var r reconcileRow
		if err := rows.Scan(&r.id, &r.bucketID, &r.bucketName); err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, rows.Err()
}

func (s *sqliteStore) reconcileBuckets(
	ctx context.Context,
	validBuckets map[int64]string,
	afterCommit func(droppedBucketCounts map[int64]int),
) (ReconcileStats, error) {
	var stats ReconcileStats
	var droppedPerBucket map[int64]int

	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		stats = ReconcileStats{}
		droppedPerBucket = make(map[int64]int)

		all, err := selectAllReconcileRows(ctx, conn)
		if err != nil {
			return err
		}

		for _, r := range all {
			stats.CheckedIndexes++
			expectedName, ok := validBuckets[r.bucketID]
			if ok && expectedName == r.bucketName {
				stats.PreservedIndexes++
				continue
			}
			if err := dropIndexTables(ctx, conn, r.id); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, "DELETE FROM vector_indexes WHERE id = ?", r.id); err != nil {
				return fmt.Errorf("delete orphaned vector_indexes row %d: %w", r.id, err)
			}
			stats.DroppedIndexes++
			droppedPerBucket[r.bucketID]++
		}
		stats.DroppedBuckets = len(droppedPerBucket)
		return nil
	}, func() {
		if afterCommit != nil {
			afterCommit(droppedPerBucket)
		}
	})
	return stats, err
}

func selectAllIndexIDs(ctx context.Context, tx *sql.Tx) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id FROM vector_indexes")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *sqliteStore) stats(ctx context.Context) (GlobalStats, error) {
	var gs GlobalStats
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		ids, err := selectAllIndexIDs(ctx, tx)
		if err != nil {
			return err
		}

		gs.Indexes = int64(len(ids))
		for _, id := range ids {
			cnt, err := countIndexItems(ctx, tx, id)
			if err != nil {
				if errors.Is(err, ErrIndexNotFound) {
					continue
				}
				return err
			}
			gs.Items += cnt
		}
		return nil
	})
	return gs, err
}
