package restore

import (
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

const (
	backupTimestampLayout = "20060102T150405Z"
	maxBackupCollisions   = 10000
	maxTempNameAttempts   = 16
	maxContentTypeLen     = 255
)

var requiredTables = []string{"buckets", "objects", "blobs", "users"}

// Options configures an offline SQLite snapshot restore and storage reconciliation run.
type Options struct {
	SnapshotFile string
	Dirs         layout.Dirs
	// LockHeld reports whether the caller already holds <DBDir>/snowy.lock.
	// When false (the default), Run acquires and releases the advisory lock itself.
	LockHeld bool
	// RunID optionally overrides the generated run correlation ID.
	RunID string
	// Logger receives structured run_id-correlated diagnostic logs when non-nil.
	Logger *slog.Logger
	// Audit optionally receives a system_mutation audit event correlated by RunID.
	Audit *audit.Dispatcher
}

// Summary reports the actions taken during an offline restore and reconciliation run.
type Summary struct {
	RunID                  string `json:"run_id,omitempty"`
	BackupPath             string `json:"backup_path"`
	PrunedBlobs            int64  `json:"pruned_blobs"`
	PrunedObjects          int64  `json:"pruned_objects"`
	PrunedUploads          int64  `json:"pruned_uploads"`
	IndexedFiletreeObjects int64  `json:"indexed_filetree_objects"`
	UpdatedFiletreeObjects int64  `json:"updated_filetree_objects"`
	ResetMemoryBuckets     int64  `json:"reset_memory_buckets"`
	ReconciledBuckets      int64  `json:"reconciled_buckets"`
}

// String renders a concise human-readable recovery summary for CLI output.
func (s Summary) String() string {
	var b strings.Builder
	b.WriteString("Restore completed successfully.\n")
	if s.BackupPath != "" {
		fmt.Fprintf(&b, "  Pre-restore backup:       %s\n", s.BackupPath)
	}
	fmt.Fprintf(&b, "  Reconciled buckets:       %d\n", s.ReconciledBuckets)
	fmt.Fprintf(&b, "  Reset memory buckets:     %d\n", s.ResetMemoryBuckets)
	fmt.Fprintf(&b, "  Pruned blobs:             %d\n", s.PrunedBlobs)
	fmt.Fprintf(&b, "  Pruned objects:           %d\n", s.PrunedObjects)
	fmt.Fprintf(&b, "  Pruned multipart uploads: %d\n", s.PrunedUploads)
	fmt.Fprintf(&b, "  Indexed filetree objects: %d\n", s.IndexedFiletreeObjects)
	fmt.Fprintf(&b, "  Updated filetree objects: %d", s.UpdatedFiletreeObjects)
	return b.String()
}

type bucketRecord struct {
	ID          int64
	Name        string
	StorageType storage.StorageType
}

type blobRecord struct {
	ID         int64
	StorageKey string
}

type trackedObject struct {
	ID          int64
	Key         string
	Size        int64
	FileMtimeNs *int64
}

type uploadRecord struct {
	ID       int64
	UploadID string
}

type partRecord struct {
	ID         int64
	PartNumber int
	Size       int64
}

// Run validates opts.SnapshotFile, backs up any existing snowy.sqlite, atomically installs
// the snapshot, and reconciles memory, cas, and filetree buckets plus quota counters.
func Run(ctx context.Context, opts Options) (summary Summary, runErr error) {
	start := time.Now()
	runID := strings.TrimSpace(opts.RunID)
	if runID == "" {
		runID = newRestoreRunID()
	}
	summary.RunID = runID

	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	logger.InfoContext(ctx, "offline restore started",
		"run_id", runID,
		"snapshot_file", opts.SnapshotFile,
		"db_dir", opts.Dirs.DBDir,
	)

	defer func() {
		durationMS := time.Since(start).Milliseconds()
		if runErr != nil {
			logger.ErrorContext(ctx, "offline restore failed",
				"run_id", runID,
				"error", runErr,
				"duration_ms", durationMS,
			)
			if opts.Audit != nil && opts.Audit.ShouldAudit(audit.CategorySystemMutation) {
				_ = opts.Audit.EmitOutcome(ctx, audit.Event{
					RunID:      runID,
					Category:   audit.CategorySystemMutation,
					Action:     "Restore.Run",
					Actor:      audit.Actor{AuthType: audit.AuthTypeSystem},
					ErrorCode:  "RestoreFailed",
					DurationMS: durationMS,
				})
			}
			return
		}
		logger.InfoContext(ctx, "offline restore completed",
			"run_id", runID,
			"backup_path", summary.BackupPath,
			"reconciled_buckets", summary.ReconciledBuckets,
			"reset_memory_buckets", summary.ResetMemoryBuckets,
			"pruned_blobs", summary.PrunedBlobs,
			"pruned_objects", summary.PrunedObjects,
			"pruned_uploads", summary.PrunedUploads,
			"indexed_filetree_objects", summary.IndexedFiletreeObjects,
			"updated_filetree_objects", summary.UpdatedFiletreeObjects,
			"duration_ms", durationMS,
		)
		if opts.Audit != nil && opts.Audit.ShouldAudit(audit.CategorySystemMutation) {
			_ = opts.Audit.EmitOutcome(ctx, audit.Event{
				RunID:      runID,
				Category:   audit.CategorySystemMutation,
				Action:     "Restore.Run",
				Actor:      audit.Actor{AuthType: audit.AuthTypeSystem},
				DurationMS: durationMS,
			})
		}
	}()

	if err := ctx.Err(); err != nil {
		return summary, err
	}
	if err := validateOptions(opts); err != nil {
		return summary, err
	}

	if err := opts.Dirs.EnsureDBDir(); err != nil {
		return summary, fmt.Errorf("ensure db dir: %w", err)
	}
	if !opts.LockHeld {
		lock, err := layout.AcquireLock(opts.Dirs.LockPath())
		if err != nil {
			return summary, err
		}
		defer func() { _ = lock.Release() }()
	}

	dbRoot, err := os.OpenRoot(opts.Dirs.DBDir)
	if err != nil {
		return summary, fmt.Errorf("open db root: %w", err)
	}
	defer func() { _ = dbRoot.Close() }()

	dbPath := opts.Dirs.DBPath()
	dbName := filepath.Base(dbPath)
	tmpName, err := stageSnapshotIntoRoot(opts.SnapshotFile, dbRoot, opts.Dirs.DBDir, dbName)
	if err != nil {
		return summary, fmt.Errorf("stage snapshot: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = dbRoot.Remove(tmpName)
		}
	}()

	tmpPath := filepath.Join(opts.Dirs.DBDir, tmpName)
	if err := validateStagedSnapshot(ctx, tmpPath); err != nil {
		return summary, err
	}

	bakPath, err := backupExistingDB(ctx, dbRoot, opts.Dirs.DBDir, dbName)
	if err != nil {
		return summary, err
	}
	summary.BackupPath = bakPath

	if err := installSnapshot(dbRoot, tmpName, dbName, opts.Dirs.DBDir); err != nil {
		return summary, err
	}
	cleanupTmp = false

	if err := reconcileRestoredDB(ctx, opts.Dirs, &summary); err != nil {
		return summary, err
	}
	return summary, nil
}

func newRestoreRunID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("restore-%d", time.Now().UTC().UnixNano())
	}
	return "restore-" + hex.EncodeToString(raw[:])
}

func validateOptions(opts Options) error {
	if strings.TrimSpace(opts.SnapshotFile) == "" {
		return errors.New("restore requires a non-empty snapshot file path")
	}
	if strings.TrimSpace(opts.Dirs.DBDir) == "" {
		return errors.New("restore requires a non-empty DBDir")
	}
	info, err := os.Stat(opts.SnapshotFile)
	if err != nil {
		return fmt.Errorf("stat snapshot %s: %w", opts.SnapshotFile, err)
	}
	if info.IsDir() {
		return fmt.Errorf("snapshot path %s is a directory", opts.SnapshotFile)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("snapshot path %s is not a regular file", opts.SnapshotFile)
	}
	return nil
}

func validateStagedSnapshot(ctx context.Context, stagedPath string) error {
	conn, err := sql.Open("sqlite", sqliteReadOnlyDSN(stagedPath))
	if err != nil {
		return fmt.Errorf("validate snapshot: open sqlite: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if err := verifyIntegrityCheck(ctx, conn); err != nil {
		return err
	}
	if err := verifyRequiredTables(ctx, conn); err != nil {
		return err
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("validate snapshot: close sqlite: %w", err)
	}
	return nil
}

func verifyIntegrityCheck(ctx context.Context, conn *sql.DB) error {
	rows, err := conn.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return fmt.Errorf("validate snapshot: integrity check failed: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var results []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return fmt.Errorf("validate snapshot: read integrity check result: %w", err)
		}
		results = append(results, line)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("validate snapshot: integrity check failed: %w", err)
	}
	if len(results) != 1 || results[0] != "ok" {
		return fmt.Errorf("validate snapshot: PRAGMA integrity_check failed: %s", strings.Join(results, "; "))
	}
	return nil
}

func verifyRequiredTables(ctx context.Context, conn *sql.DB) error {
	rows, err := conn.QueryContext(ctx, `
		SELECT name
		FROM sqlite_master
		WHERE type = 'table' AND name IN ('buckets', 'objects', 'blobs', 'users')
	`)
	if err != nil {
		return fmt.Errorf("validate snapshot: inspect schema tables: %w", err)
	}
	defer func() { _ = rows.Close() }()

	present := make(map[string]bool, len(requiredTables))
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("validate snapshot: scan table name: %w", err)
		}
		present[name] = true
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("validate snapshot: iterate tables: %w", err)
	}

	var missing []string
	for _, table := range requiredTables {
		if !present[table] {
			missing = append(missing, table)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("validate snapshot: missing required SnowyS3 tables: %s", strings.Join(missing, ", "))
	}
	return nil
}

func backupExistingDB(ctx context.Context, dbRoot *os.Root, dbDir, dbName string) (string, error) {
	info, err := dbRoot.Lstat(dbName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("stat existing database %s: %w", dbName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("existing database path %s is not a regular file", dbName)
	}

	bakName, err := choosePreRestoreBackupName(dbRoot, dbName, time.Now().UTC())
	if err != nil {
		return "", err
	}
	dbPath := filepath.Join(dbDir, dbName)
	bakPath := filepath.Join(dbDir, bakName)

	// Prefer a standalone VACUUM INTO copy so any uncheckpointed WAL frames are captured;
	// if the live database is corrupted, fall back to a raw byte copy confined to dbRoot.
	if err := vacuumLiveDBToBackup(ctx, dbPath, bakPath); err != nil {
		_ = dbRoot.Remove(bakName)
		if copyErr := copyPrivateFileIntoRoot(dbPath, dbRoot, dbDir, bakName); copyErr != nil {
			return "", fmt.Errorf("backup existing database to %s: %w", bakPath, copyErr)
		}
		return bakPath, nil
	}

	if err := layout.TightenFileIfExists(bakPath); err != nil {
		return "", fmt.Errorf("tighten pre-restore backup permissions: %w", err)
	}
	if err := syncRootFile(dbRoot, bakName); err != nil {
		return "", fmt.Errorf("sync pre-restore backup: %w", err)
	}
	return bakPath, nil
}

func vacuumLiveDBToBackup(ctx context.Context, dbPath, bakPath string) error {
	absBak, err := filepath.Abs(bakPath)
	if err != nil {
		return err
	}
	if strings.IndexByte(absBak, 0) >= 0 {
		return errors.New("backup path contains null byte")
	}

	conn, err := sql.Open("sqlite", sqliteLiveBackupDSN(dbPath))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, "VACUUM INTO ?", absBak); err != nil {
		return err
	}
	return conn.Close()
}

func choosePreRestoreBackupName(dbRoot *os.Root, dbName string, now time.Time) (string, error) {
	ts := now.UTC().Format(backupTimestampLayout)
	base := fmt.Sprintf("%s.pre-restore.%s.bak", dbName, ts)
	if exists, err := rootEntryExists(dbRoot, base); err != nil {
		return "", err
	} else if !exists {
		return base, nil
	}

	for i := 1; i <= maxBackupCollisions; i++ {
		candidate := fmt.Sprintf("%s.pre-restore.%s-%d.bak", dbName, ts, i)
		exists, err := rootEntryExists(dbRoot, candidate)
		if err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("exhausted pre-restore backup suffixes for timestamp %s", ts)
}

func installSnapshot(dbRoot *os.Root, tmpName, dbName, dbDir string) error {
	for _, sidecar := range []string{dbName + "-wal", dbName + "-shm"} {
		if err := dbRoot.Remove(sidecar); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale sqlite sidecar %s: %w", sidecar, err)
		}
	}

	if err := layout.TightenFileIfExists(filepath.Join(dbDir, tmpName)); err != nil {
		return fmt.Errorf("tighten staged snapshot permissions: %w", err)
	}
	if err := syncRootFile(dbRoot, tmpName); err != nil {
		return fmt.Errorf("sync staged snapshot: %w", err)
	}
	if err := dbRoot.Rename(tmpName, dbName); err != nil {
		return fmt.Errorf("install restored snapshot: %w", err)
	}
	if err := syncRootFile(dbRoot, dbName); err != nil {
		return fmt.Errorf("sync restored database: %w", err)
	}
	if err := layout.SyncDir(dbDir); err != nil {
		return fmt.Errorf("sync db dir: %w", err)
	}
	return nil
}

func reconcileRestoredDB(ctx context.Context, dirs layout.Dirs, summary *Summary) error {
	dbPath := dirs.DBPath()
	sqlDB, _, err := sqlite.Driver.Open(db.Config{URL: "sqlite://" + filepath.ToSlash(dbPath)})
	if err != nil {
		return fmt.Errorf("open restored sqlite database: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	defer func() { _ = sqlDB.Close() }()

	if _, err := sqlDB.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
		return fmt.Errorf("enable foreign keys on restored database: %w", err)
	}

	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin restore reconciliation transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	buckets, err := loadBuckets(ctx, tx)
	if err != nil {
		return err
	}
	if err := reconcileMemoryBuckets(ctx, tx, buckets, now, summary); err != nil {
		return err
	}
	if err := reconcileCASBlobs(ctx, tx, dirs.CASBlobsDir(), summary); err != nil {
		return err
	}
	if err := reconcileFiletreeBuckets(ctx, tx, dirs.BucketsDir, buckets, now, summary); err != nil {
		return err
	}
	if err := recomputeBucketQuotas(ctx, tx, buckets, now, summary); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit restore reconciliation: %w", err)
	}

	if _, err := sqlDB.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("checkpoint restored database: %w", err)
	}
	if err := sqlDB.Close(); err != nil {
		return fmt.Errorf("close restored database: %w", err)
	}

	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := layout.TightenFileIfExists(p); err != nil {
			return fmt.Errorf("tighten restored sqlite file %s: %w", p, err)
		}
	}
	if err := layout.SyncDir(dirs.DBDir); err != nil {
		return fmt.Errorf("sync db dir after reconciliation: %w", err)
	}
	return nil
}

func loadBuckets(ctx context.Context, tx *sql.Tx) ([]bucketRecord, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, name, storage_type FROM buckets ORDER BY id ASC")
	if err != nil {
		return nil, fmt.Errorf("load buckets: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []bucketRecord
	for rows.Next() {
		var b bucketRecord
		var rawType string
		if err := rows.Scan(&b.ID, &b.Name, &rawType); err != nil {
			return nil, fmt.Errorf("scan bucket row: %w", err)
		}
		b.StorageType = storage.StorageType(rawType)
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate buckets: %w", err)
	}
	return out, nil
}

func reconcileMemoryBuckets(ctx context.Context, tx *sql.Tx, buckets []bucketRecord, now time.Time, summary *Summary) error {
	for _, b := range buckets {
		if b.StorageType != storage.StorageMemory {
			continue
		}

		res, err := tx.ExecContext(ctx, "DELETE FROM multipart_uploads WHERE bucket_id = ?", b.ID)
		if err != nil {
			return fmt.Errorf("clear memory bucket %q multipart uploads: %w", b.Name, err)
		}
		if n, err := res.RowsAffected(); err == nil {
			summary.PrunedUploads += n
		}

		res, err = tx.ExecContext(ctx, "DELETE FROM objects WHERE bucket_id = ?", b.ID)
		if err != nil {
			return fmt.Errorf("clear memory bucket %q objects: %w", b.Name, err)
		}
		if n, err := res.RowsAffected(); err == nil {
			summary.PrunedObjects += n
		}

		if _, err := tx.ExecContext(
			ctx,
			"UPDATE buckets SET logical_bytes = 0, object_count = 0, dirty_scan = 0, updated_at = ? WHERE id = ?",
			now, b.ID,
		); err != nil {
			return fmt.Errorf("reset memory bucket %q counters: %w", b.Name, err)
		}
		summary.ResetMemoryBuckets++
	}
	return nil
}

func reconcileCASBlobs(ctx context.Context, tx *sql.Tx, casBlobsDir string, summary *Summary) error {
	blobs, err := loadBlobs(ctx, tx)
	if err != nil {
		return err
	}

	var casRoot *os.Root
	if trimmed := strings.TrimSpace(casBlobsDir); trimmed != "" {
		root, openErr := os.OpenRoot(trimmed)
		if openErr != nil && !errors.Is(openErr, os.ErrNotExist) {
			return fmt.Errorf("open cas blobs root: %w", openErr)
		}
		casRoot = root
	}
	if casRoot != nil {
		defer func() { _ = casRoot.Close() }()
	}

	var missingIDs []int64
	for _, blob := range blobs {
		if !casBlobFileExists(casRoot, blob.StorageKey) {
			missingIDs = append(missingIDs, blob.ID)
		}
	}
	if len(missingIDs) == 0 {
		return nil
	}

	if err := stageMissingBlobIDs(ctx, tx, missingIDs); err != nil {
		return err
	}
	defer func() {
		_, _ = tx.ExecContext(ctx, "DROP TABLE IF EXISTS _restore_missing_blobs")
	}()

	if err := pruneCASReferencesToMissingBlobs(ctx, tx, summary); err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx, "DELETE FROM blobs WHERE id IN (SELECT id FROM _restore_missing_blobs)")
	if err != nil {
		return fmt.Errorf("delete missing cas blobs: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil {
		summary.PrunedBlobs += n
	}
	return nil
}

func loadBlobs(ctx context.Context, tx *sql.Tx) ([]blobRecord, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, storage_key FROM blobs ORDER BY id ASC")
	if err != nil {
		return nil, fmt.Errorf("load blobs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []blobRecord
	for rows.Next() {
		var b blobRecord
		if err := rows.Scan(&b.ID, &b.StorageKey); err != nil {
			return nil, fmt.Errorf("scan blob row: %w", err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate blobs: %w", err)
	}
	return out, nil
}

func casBlobFileExists(casRoot *os.Root, storageKey string) bool {
	if casRoot == nil {
		return false
	}
	trimmed := strings.TrimSpace(storageKey)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.ContainsRune(trimmed, '\\') {
		return false
	}
	cleanRel := path.Clean(trimmed)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return false
	}
	info, err := casRoot.Lstat(cleanRel)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular()
}

func stageMissingBlobIDs(ctx context.Context, tx *sql.Tx, missingIDs []int64) error {
	if _, err := tx.ExecContext(ctx, "CREATE TEMP TABLE _restore_missing_blobs (id INTEGER PRIMARY KEY)"); err != nil {
		return fmt.Errorf("create temp missing blobs table: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO _restore_missing_blobs (id) VALUES (?)")
	if err != nil {
		return fmt.Errorf("prepare insert missing blob id: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, id := range missingIDs {
		if _, err := stmt.ExecContext(ctx, id); err != nil {
			return fmt.Errorf("stage missing blob id %d: %w", id, err)
		}
	}
	return nil
}

func pruneCASReferencesToMissingBlobs(ctx context.Context, tx *sql.Tx, summary *Summary) error {
	// Delete CAS objects referencing missing blobs (cascades object_segments).
	res, err := tx.ExecContext(ctx, `
		DELETE FROM objects
		WHERE id IN (
			SELECT DISTINCT object_id
			FROM object_segments
			WHERE blob_id IN (SELECT id FROM _restore_missing_blobs)
		)
	`)
	if err != nil {
		return fmt.Errorf("prune cas objects referencing missing blobs: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil {
		summary.PrunedObjects += n
	}

	// Promote the newest remaining version to is_latest=1 for any (bucket_id, key)
	// whose current version was pruned due to missing CAS blobs.
	if _, err := tx.ExecContext(ctx, `
		UPDATE objects
		SET is_latest = 1, noncurrent_since = NULL
		WHERE id IN (
			SELECT id FROM (
				SELECT id,
				       ROW_NUMBER() OVER (PARTITION BY bucket_id, key ORDER BY created_at DESC, id DESC) AS rn
				FROM objects o
				WHERE NOT EXISTS (
					SELECT 1 FROM objects l
					WHERE l.bucket_id = o.bucket_id AND l.key = o.key AND l.is_latest = 1
				)
			)
			WHERE rn = 1
		)
	`); err != nil {
		return fmt.Errorf("promote remaining object versions after cas prune: %w", err)
	}

	// Track multipart uploads that contain any part referencing a missing blob.
	affectedUploads, err := loadAffectedCASMultipartUploads(ctx, tx)
	if err != nil {
		return err
	}
	if len(affectedUploads) == 0 {
		return nil
	}

	// Delete broken multipart_parts (cascades multipart_part_segments).
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM multipart_parts
		WHERE blob_id IN (SELECT id FROM _restore_missing_blobs)
		   OR id IN (
			   SELECT DISTINCT multipart_part_id
			   FROM multipart_part_segments
			   WHERE blob_id IN (SELECT id FROM _restore_missing_blobs)
		   )
	`); err != nil {
		return fmt.Errorf("prune cas multipart parts referencing missing blobs: %w", err)
	}

	// Prune any affected upload that has zero remaining valid parts.
	for _, uploadID := range affectedUploads {
		var remaining int64
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM multipart_parts WHERE multipart_upload_id = ?", uploadID).Scan(&remaining); err != nil {
			return fmt.Errorf("count remaining parts for upload %d: %w", uploadID, err)
		}
		if remaining > 0 {
			continue
		}
		delRes, err := tx.ExecContext(ctx, "DELETE FROM multipart_uploads WHERE id = ?", uploadID)
		if err != nil {
			return fmt.Errorf("prune empty cas multipart upload %d: %w", uploadID, err)
		}
		if n, err := delRes.RowsAffected(); err == nil {
			summary.PrunedUploads += n
		}
	}
	return nil
}

func loadAffectedCASMultipartUploads(ctx context.Context, tx *sql.Tx) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT DISTINCT mp.multipart_upload_id
		FROM multipart_parts mp
		WHERE mp.blob_id IN (SELECT id FROM _restore_missing_blobs)
		   OR EXISTS (
			   SELECT 1
			   FROM multipart_part_segments mps
			   WHERE mps.multipart_part_id = mp.id
			     AND mps.blob_id IN (SELECT id FROM _restore_missing_blobs)
		   )
	`)
	if err != nil {
		return nil, fmt.Errorf("find cas multipart uploads referencing missing blobs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan affected upload id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate affected upload ids: %w", err)
	}
	return ids, nil
}

func reconcileFiletreeBuckets(ctx context.Context, tx *sql.Tx, bucketsDir string, buckets []bucketRecord, now time.Time, summary *Summary) error {
	var bucketsRoot *os.Root
	if trimmed := strings.TrimSpace(bucketsDir); trimmed != "" {
		root, err := os.OpenRoot(trimmed)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("open buckets root: %w", err)
		}
		bucketsRoot = root
	}
	if bucketsRoot != nil {
		defer func() { _ = bucketsRoot.Close() }()
	}

	for _, b := range buckets {
		if b.StorageType != storage.StorageFiletree {
			continue
		}
		if err := reconcileOneFiletreeBucket(ctx, tx, bucketsRoot, b, now, summary); err != nil {
			return err
		}
	}
	return nil
}

func reconcileOneFiletreeBucket(ctx context.Context, tx *sql.Tx, bucketsRoot *os.Root, bucket bucketRecord, now time.Time, summary *Summary) error {
	if !naming.ValidBucketName(bucket.Name) {
		return fmt.Errorf("invalid filetree bucket name %q in snapshot", bucket.Name)
	}
	if bucketsRoot == nil {
		return pruneMissingFiletreeBucket(ctx, tx, bucket, summary)
	}
	root, err := bucketsRoot.OpenRoot(bucket.Name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pruneMissingFiletreeBucket(ctx, tx, bucket, summary)
		}
		return fmt.Errorf("open filetree bucket root %q: %w", bucket.Name, err)
	}
	defer func() { _ = root.Close() }()

	tracked, err := loadBucketObjects(ctx, tx, bucket.ID)
	if err != nil {
		return err
	}

	seen, err := syncFiletreeDiskObjects(ctx, tx, root, bucket, tracked, now, summary)
	if err != nil {
		return err
	}

	for key, obj := range tracked {
		if _, ok := seen[key]; ok {
			continue
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM objects WHERE id = ?", obj.ID); err != nil {
			return fmt.Errorf("prune missing filetree object %s/%s: %w", bucket.Name, key, err)
		}
		summary.PrunedObjects++
	}

	return reconcileFiletreeMultipartUploads(ctx, tx, root, bucket, now, summary)
}

func pruneMissingFiletreeBucket(ctx context.Context, tx *sql.Tx, bucket bucketRecord, summary *Summary) error {
	res, err := tx.ExecContext(ctx, "DELETE FROM multipart_uploads WHERE bucket_id = ?", bucket.ID)
	if err != nil {
		return fmt.Errorf("prune missing filetree bucket %q uploads: %w", bucket.Name, err)
	}
	if n, err := res.RowsAffected(); err == nil {
		summary.PrunedUploads += n
	}

	res, err = tx.ExecContext(ctx, "DELETE FROM objects WHERE bucket_id = ?", bucket.ID)
	if err != nil {
		return fmt.Errorf("prune missing filetree bucket %q objects: %w", bucket.Name, err)
	}
	if n, err := res.RowsAffected(); err == nil {
		summary.PrunedObjects += n
	}
	return nil
}

func loadBucketObjects(ctx context.Context, tx *sql.Tx, bucketID int64) (map[string]trackedObject, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, key, size, file_mtime_ns
		FROM objects
		WHERE bucket_id = ?
	`, bucketID)
	if err != nil {
		return nil, fmt.Errorf("load objects for bucket %d: %w", bucketID, err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]trackedObject)
	for rows.Next() {
		var obj trackedObject
		var mtime sql.NullInt64
		if err := rows.Scan(&obj.ID, &obj.Key, &obj.Size, &mtime); err != nil {
			return nil, fmt.Errorf("scan bucket object: %w", err)
		}
		if mtime.Valid {
			v := mtime.Int64
			obj.FileMtimeNs = &v
		}
		out[obj.Key] = obj
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate bucket objects: %w", err)
	}
	return out, nil
}

func syncFiletreeDiskObjects(
	ctx context.Context,
	tx *sql.Tx,
	root *os.Root,
	bucket bucketRecord,
	tracked map[string]trackedObject,
	now time.Time,
	summary *Summary,
) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(tracked))
	walkErr := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".snowy") || d.Type()&fs.ModeSymlink != 0 {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}

		key, keyErr := filetree.SafePath(rel)
		if keyErr != nil {
			return nil
		}
		info, statErr := root.Lstat(key)
		if statErr != nil || !info.Mode().IsRegular() {
			return nil
		}

		seen[key] = struct{}{}
		return upsertFiletreeObject(ctx, tx, root, bucket, key, info, tracked, now, summary)
	})
	if walkErr != nil {
		return nil, fmt.Errorf("walk filetree bucket %q: %w", bucket.Name, walkErr)
	}
	return seen, nil
}

func upsertFiletreeObject(
	ctx context.Context,
	tx *sql.Tx,
	root *os.Root,
	bucket bucketRecord,
	key string,
	info os.FileInfo,
	tracked map[string]trackedObject,
	now time.Time,
	summary *Summary,
) error {
	mtimeNs := info.ModTime().UTC().UnixNano()
	if existing, ok := tracked[key]; ok {
		if existing.Size == info.Size() && existing.FileMtimeNs != nil && *existing.FileMtimeNs == mtimeNs {
			return nil
		}
		size, md5Hex, sha256Hex, err := hashRootFile(root, key)
		if err != nil {
			return fmt.Errorf("hash modified filetree object %s/%s: %w", bucket.Name, key, err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE objects
			SET is_latest = 1, size = ?, etag = ?, sha256 = ?, file_mtime_ns = ?,
			    corrupted_at = NULL, last_verified_at = ?, updated_at = ?
			WHERE id = ?
		`, size, md5Hex, sha256Hex, mtimeNs, now, now, existing.ID); err != nil {
			return fmt.Errorf("update modified filetree object %s/%s: %w", bucket.Name, key, err)
		}
		summary.UpdatedFiletreeObjects++
		return nil
	}

	size, md5Hex, sha256Hex, err := hashRootFile(root, key)
	if err != nil {
		return fmt.Errorf("hash untracked filetree object %s/%s: %w", bucket.Name, key, err)
	}
	contentType := inferContentType(key)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO objects (
			bucket_id, key, version_id, is_latest, size, etag, sha256,
			content_type, user_metadata, file_mtime_ns, corrupted_at,
			last_verified_at, created_at, updated_at
		) VALUES (?, ?, 'null', 1, ?, ?, ?, ?, '{}', ?, NULL, ?, ?, ?)
	`, bucket.ID, key, size, md5Hex, sha256Hex, contentType, mtimeNs, now, now, now); err != nil {
		return fmt.Errorf("insert untracked filetree object %s/%s: %w", bucket.Name, key, err)
	}
	summary.IndexedFiletreeObjects++
	return nil
}

func reconcileFiletreeMultipartUploads(ctx context.Context, tx *sql.Tx, root *os.Root, bucket bucketRecord, now time.Time, summary *Summary) error {
	uploads, err := loadBucketMultipartUploads(ctx, tx, bucket.ID)
	if err != nil {
		return err
	}

	for _, up := range uploads {
		if err := reconcileOneFiletreeUpload(ctx, tx, root, bucket.Name, up, now, summary); err != nil {
			return err
		}
	}
	return nil
}

func reconcileOneFiletreeUpload(ctx context.Context, tx *sql.Tx, root *os.Root, bucketName string, up uploadRecord, now time.Time, summary *Summary) error {
	if !isSafeUploadID(up.UploadID) {
		return fmt.Errorf("invalid multipart upload_id %q in snapshot for bucket %q", up.UploadID, bucketName)
	}

	parts, err := loadUploadParts(ctx, tx, up.ID)
	if err != nil {
		return err
	}

	var (
		prunedParts    int
		remainingParts int
		remainingBytes int64
	)
	for _, p := range parts {
		partRel := path.Join(".snowy-staging", "mp-"+up.UploadID, fmt.Sprintf("%d.part", p.PartNumber))
		info, statErr := root.Lstat(partRel)
		if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			if _, err := tx.ExecContext(ctx, "DELETE FROM multipart_parts WHERE id = ?", p.ID); err != nil {
				return fmt.Errorf("prune missing filetree part %s/%s#%d: %w", bucketName, up.UploadID, p.PartNumber, err)
			}
			prunedParts++
			continue
		}
		remainingParts++
		remainingBytes += p.Size
	}

	if prunedParts == 0 {
		return nil
	}
	if remainingParts == 0 {
		res, err := tx.ExecContext(ctx, "DELETE FROM multipart_uploads WHERE id = ?", up.ID)
		if err != nil {
			return fmt.Errorf("prune empty filetree multipart upload %s/%s: %w", bucketName, up.UploadID, err)
		}
		if n, err := res.RowsAffected(); err == nil {
			summary.PrunedUploads += n
		}
		return nil
	}

	if _, err := tx.ExecContext(ctx, "UPDATE multipart_uploads SET staged_bytes = ?, updated_at = ? WHERE id = ?", remainingBytes, now, up.ID); err != nil {
		return fmt.Errorf("update filetree multipart staged_bytes %s/%s: %w", bucketName, up.UploadID, err)
	}
	return nil
}

func loadBucketMultipartUploads(ctx context.Context, tx *sql.Tx, bucketID int64) ([]uploadRecord, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, upload_id FROM multipart_uploads WHERE bucket_id = ? ORDER BY id ASC", bucketID)
	if err != nil {
		return nil, fmt.Errorf("load multipart uploads for bucket %d: %w", bucketID, err)
	}
	defer func() { _ = rows.Close() }()

	var out []uploadRecord
	for rows.Next() {
		var u uploadRecord
		if err := rows.Scan(&u.ID, &u.UploadID); err != nil {
			return nil, fmt.Errorf("scan multipart upload: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate multipart uploads: %w", err)
	}
	return out, nil
}

func loadUploadParts(ctx context.Context, tx *sql.Tx, uploadRowID int64) ([]partRecord, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, part_number, size FROM multipart_parts WHERE multipart_upload_id = ? ORDER BY part_number ASC", uploadRowID)
	if err != nil {
		return nil, fmt.Errorf("load parts for upload %d: %w", uploadRowID, err)
	}
	defer func() { _ = rows.Close() }()

	var out []partRecord
	for rows.Next() {
		var p partRecord
		if err := rows.Scan(&p.ID, &p.PartNumber, &p.Size); err != nil {
			return nil, fmt.Errorf("scan multipart part: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate multipart parts: %w", err)
	}
	return out, nil
}

func recomputeBucketQuotas(ctx context.Context, tx *sql.Tx, buckets []bucketRecord, now time.Time, summary *Summary) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE multipart_uploads
		SET staged_bytes = COALESCE((
			SELECT SUM(size)
			FROM multipart_parts
			WHERE multipart_parts.multipart_upload_id = multipart_uploads.id
		), 0)
	`); err != nil {
		return fmt.Errorf("recompute multipart staged_bytes: %w", err)
	}

	for _, b := range buckets {
		var objectCount, objectBytes, stagedBytes int64
		if err := tx.QueryRowContext(
			ctx,
			"SELECT COUNT(*), COALESCE(SUM(size), 0) FROM objects WHERE bucket_id = ?",
			b.ID,
		).Scan(&objectCount, &objectBytes); err != nil {
			return fmt.Errorf("compute object counters for bucket %q: %w", b.Name, err)
		}
		if err := tx.QueryRowContext(
			ctx,
			"SELECT COALESCE(SUM(staged_bytes), 0) FROM multipart_uploads WHERE bucket_id = ?",
			b.ID,
		).Scan(&stagedBytes); err != nil {
			return fmt.Errorf("compute staged bytes for bucket %q: %w", b.Name, err)
		}

		if _, err := tx.ExecContext(
			ctx,
			"UPDATE buckets SET logical_bytes = ?, object_count = ?, dirty_scan = 0, updated_at = ? WHERE id = ?",
			objectBytes+stagedBytes, objectCount, now, b.ID,
		); err != nil {
			return fmt.Errorf("update quota counters for bucket %q: %w", b.Name, err)
		}
		summary.ReconciledBuckets++
	}
	return nil
}

func hashRootFile(root *os.Root, key string) (size int64, md5Hex, sha256Hex string, err error) {
	f, err := root.Open(key)
	if err != nil {
		return 0, "", "", err
	}
	defer func() { _ = f.Close() }()

	md5Hash := md5.New() // #nosec G401 -- S3 ETag specification requires MD5
	shaHash := sha256.New()
	written, err := io.Copy(io.MultiWriter(md5Hash, shaHash), f)
	if err != nil {
		return 0, "", "", err
	}
	return written, hex.EncodeToString(md5Hash.Sum(nil)), hex.EncodeToString(shaHash.Sum(nil)), nil
}

func inferContentType(key string) string {
	ext := path.Ext(key)
	if ext != "" {
		if ct := strings.TrimSpace(mime.TypeByExtension(ext)); ct != "" && len(ct) <= maxContentTypeLen {
			return ct
		}
	}
	return storage.DefaultContentType
}

func sqliteReadOnlyDSN(dbPath string) string {
	u := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(dbPath),
	}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Set("immutable", "1")
	q.Add("_pragma", "query_only(1)")
	u.RawQuery = q.Encode()
	return u.String()
}

func sqliteLiveBackupDSN(dbPath string) string {
	u := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(dbPath),
	}
	q := url.Values{}
	q.Set("mode", "rw")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	return u.String()
}

func stageSnapshotIntoRoot(srcPath string, dbRoot *os.Root, dbDir, dbName string) (string, error) {
	src, err := os.Open(filepath.Clean(srcPath)) //nolint:gosec // G304: operator-specified snapshot path
	if err != nil {
		return "", fmt.Errorf("open source %s: %w", srcPath, err)
	}
	defer func() { _ = src.Close() }()

	dst, tmpName, err := createExclusiveTempInRoot(dbRoot, dbName)
	if err != nil {
		return "", err
	}
	if err := writeAndClosePrivateRootFile(src, dst, dbRoot, dbDir, tmpName); err != nil {
		return "", err
	}
	return tmpName, nil
}

func createExclusiveTempInRoot(dbRoot *os.Root, dbName string) (*os.File, string, error) {
	var raw [16]byte
	for range maxTempNameAttempts {
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, "", fmt.Errorf("generate staging filename entropy: %w", err)
		}
		tmpName := fmt.Sprintf("%s.restore.%s.tmp", dbName, hex.EncodeToString(raw[:]))
		f, err := dbRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, layout.FileMode)
		if err == nil {
			return f, tmpName, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", fmt.Errorf("create staging file %s: %w", tmpName, err)
		}
	}
	return nil, "", errors.New("exhausted unique restore staging filenames")
}

func copyPrivateFileIntoRoot(srcPath string, dbRoot *os.Root, dbDir, dstName string) error {
	src, err := os.Open(filepath.Clean(srcPath)) //nolint:gosec // G304: live database path inside DBDir
	if err != nil {
		return fmt.Errorf("open source %s: %w", srcPath, err)
	}
	defer func() { _ = src.Close() }()

	dst, err := dbRoot.OpenFile(dstName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, layout.FileMode)
	if err != nil {
		return fmt.Errorf("create destination %s: %w", dstName, err)
	}
	return writeAndClosePrivateRootFile(src, dst, dbRoot, dbDir, dstName)
}

func writeAndClosePrivateRootFile(src io.Reader, dst *os.File, dbRoot *os.Root, dbDir, dstName string) error {
	_, copyErr := io.Copy(dst, src)
	syncErr := dst.Sync()
	closeErr := dst.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		_ = dbRoot.Remove(dstName)
		return err
	}
	return layout.TightenFileIfExists(filepath.Join(dbDir, dstName))
}

func syncRootFile(dbRoot *os.Root, name string) error {
	f, err := dbRoot.Open(name)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	return errors.Join(syncErr, closeErr)
}

func isSafeUploadID(uploadID string) bool {
	if uploadID == "" || uploadID == "." || uploadID == ".." {
		return false
	}
	if strings.ContainsAny(uploadID, "/\\\x00") || strings.Contains(uploadID, "..") {
		return false
	}
	return true
}

func rootEntryExists(dbRoot *os.Root, name string) (bool, error) {
	_, err := dbRoot.Lstat(name)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}
