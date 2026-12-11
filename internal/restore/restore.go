package restore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

const (
	backupTimestampLayout = "20060102T150405Z"
	maxBackupCollisions   = 10000
	maxTempNameAttempts   = 16
)

var (
	// ErrUnsupportedSchemaVersion reports that a snapshot has a schema version or
	// migration history newer than this binary supports (downgrade protection).
	ErrUnsupportedSchemaVersion = errors.New("unsupported snapshot schema version")

	// ErrForeignKeyViolation reports that PRAGMA foreign_key_check found violations.
	ErrForeignKeyViolation = errors.New("snapshot foreign key check failed")

	// Test hooks for schema version and migration behavior; production uses canonical defaults.
	currentSchemaVersion = func() int { return migrations.SchemaVersion }
	knownMigrationNames  = defaultKnownMigrationNames
	migrateStagedDB      = bootstrap.MigrateSQLiteFile
	installSnapshotFn    = installSnapshot
	installVectorsFn     = installSnapshot
	renameDBFn           = func(dbRoot *os.Root, oldname, newname string) error { return dbRoot.Rename(oldname, newname) }
)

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
	RunID                  string `json:"run_id,omitempty" yaml:"run_id,omitempty"`
	BackupPath             string `json:"backup_path" yaml:"backup_path"`
	PrunedBlobs            int64  `json:"pruned_blobs" yaml:"pruned_blobs"`
	PrunedObjects          int64  `json:"pruned_objects" yaml:"pruned_objects"`
	PrunedUploads          int64  `json:"pruned_uploads" yaml:"pruned_uploads"`
	IndexedFiletreeObjects int64  `json:"indexed_filetree_objects" yaml:"indexed_filetree_objects"`
	UpdatedFiletreeObjects int64  `json:"updated_filetree_objects" yaml:"updated_filetree_objects"`
	ResetMemoryBuckets     int64  `json:"reset_memory_buckets" yaml:"reset_memory_buckets"`
	ReconciledBuckets      int64  `json:"reconciled_buckets" yaml:"reconciled_buckets"`
	ClearedJobs            int64  `json:"cleared_jobs,omitempty" yaml:"cleared_jobs,omitempty"`
	ClearedWorkflowRuns    int64  `json:"cleared_workflow_runs,omitempty" yaml:"cleared_workflow_runs,omitempty"`
	PrunedVectorIndexes    int64  `json:"pruned_vector_indexes,omitempty" yaml:"pruned_vector_indexes,omitempty"`
	PreservedVectorIndexes int64  `json:"preserved_vector_indexes,omitempty" yaml:"preserved_vector_indexes,omitempty"`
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
	fmt.Fprintf(&b, "  Updated filetree objects: %d\n", s.UpdatedFiletreeObjects)
	fmt.Fprintf(&b, "  Cleared stale jobs:       %d\n", s.ClearedJobs)
	fmt.Fprintf(&b, "  Cleared workflow runs:    %d", s.ClearedWorkflowRuns)
	if s.PrunedVectorIndexes > 0 || s.PreservedVectorIndexes > 0 {
		fmt.Fprintf(&b, "\n  Pruned vector indexes:    %d\n", s.PrunedVectorIndexes)
		fmt.Fprintf(&b, "  Preserved vector indexes: %d", s.PreservedVectorIndexes)
	}
	return b.String()
}

// Run validates opts.SnapshotFile, migrates and reconciles a staged copy of the
// snapshot (memory, cas, filetree via filetreescan, stale jobs/workflows, quotas,
// FK check, and WAL truncate), backs up any existing snowy.sqlite, and atomically
// swaps the reconciled staged copy into place only after all checks succeed.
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
	intentFailed := false
	defer func() {
		if !intentFailed {
			recordRestoreOutcome(ctx, logger, opts.Audit, runID, start, summary, runErr)
		}
	}()

	if err := ctx.Err(); err != nil {
		return summary, err
	}
	if err := validateOptions(opts); err != nil {
		return summary, err
	}
	if err := opts.Dirs.ValidateVersion(); err != nil {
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

	if opts.Audit != nil && opts.Audit.ShouldAudit(audit.CategorySystemMutation) {
		if err := opts.Audit.EmitIntent(ctx, audit.Event{
			RunID:    runID,
			Category: audit.CategorySystemMutation,
			Action:   "Restore.Run",
			Actor:    audit.Actor{AuthType: audit.AuthTypeSystem},
		}); err != nil {
			intentFailed = true
			logger.ErrorContext(ctx, "offline restore aborted: strict audit intent failed", "run_id", runID, "error", err)
			return summary, fmt.Errorf("restore: audit intent failed: %w", err)
		}
	}

	return executeLockedRestore(ctx, opts, logger, &summary)
}

func executeLockedRestore(ctx context.Context, opts Options, logger *slog.Logger, summary *Summary) (Summary, error) {
	dbRoot, err := os.OpenRoot(opts.Dirs.DBDir)
	if err != nil {
		return *summary, fmt.Errorf("open db root: %w", err)
	}
	defer func() { _ = dbRoot.Close() }()

	dbName := filepath.Base(opts.Dirs.DBPath())
	tmpName, err := stageSnapshotIntoRoot(opts.SnapshotFile, dbRoot, opts.Dirs.DBDir, dbName)
	if err != nil {
		return *summary, fmt.Errorf("stage snapshot: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			removeStagedFiles(dbRoot, tmpName)
		}
	}()

	tmpPath := filepath.Join(opts.Dirs.DBDir, tmpName)
	snapVersion, err := validateStagedSnapshot(ctx, tmpPath)
	if err != nil {
		return *summary, err
	}

	targetVersion := currentSchemaVersion()
	if snapVersion < targetVersion {
		if err := migrateStagedDB(ctx, tmpPath); err != nil {
			return *summary, fmt.Errorf("migrate staged snapshot: %w", err)
		}
		removeStagedSidecars(dbRoot, tmpName)
		if err := verifyPostMigrationSchemaVersion(ctx, tmpPath, targetVersion); err != nil {
			return *summary, err
		}
	}

	validPersistentBuckets, err := reconcileStagedDB(ctx, tmpPath, opts.Dirs, summary)
	if err != nil {
		return *summary, err
	}
	removeStagedSidecars(dbRoot, tmpName)

	stagedVec, err := stageAndReconcileVectorsDB(ctx, opts.Dirs, validPersistentBuckets, logger)
	if err != nil {
		return *summary, err
	}
	defer stagedVec.cleanup()

	bakPath, err := backupExistingDB(ctx, dbRoot, opts.Dirs.DBDir, dbName)
	if err != nil {
		return *summary, err
	}
	summary.BackupPath = bakPath

	if err := installSnapshotFn(dbRoot, tmpName, dbName, opts.Dirs.DBDir); err != nil {
		if summary.BackupPath != "" {
			return *summary, fmt.Errorf("%w (pre-restore backup preserved at %s)", err, summary.BackupPath)
		}
		return *summary, err
	}
	cleanupTmp = false

	if stagedVec != nil {
		if err := installVectorsFn(stagedVec.root, stagedVec.tmpName, stagedVec.dbName, stagedVec.dir); err != nil {
			if summary.BackupPath != "" {
				return *summary, fmt.Errorf("install reconciled vectors database: %w (live snowy.sqlite was updated; pre-restore backup preserved at %s)", err, summary.BackupPath)
			}
			return *summary, fmt.Errorf("install reconciled vectors database: %w", err)
		}
		stagedVec.cleanupTemp = false
		recordVectorsReconcileSummary(ctx, stagedVec.stats, summary, logger, summary.RunID)
	}
	return *summary, nil
}

func recordRestoreOutcome(
	ctx context.Context,
	logger *slog.Logger,
	aud *audit.Dispatcher,
	runID string,
	start time.Time,
	summary Summary,
	runErr error,
) {
	durationMS := time.Since(start).Milliseconds()
	if runErr != nil {
		logger.ErrorContext(ctx, "offline restore failed",
			"run_id", runID,
			"backup_path", summary.BackupPath,
			"error", runErr,
			"duration_ms", durationMS,
		)
		emitRestoreAudit(ctx, logger, aud, runID, "RestoreFailed", durationMS)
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
		"cleared_jobs", summary.ClearedJobs,
		"cleared_workflow_runs", summary.ClearedWorkflowRuns,
		"pruned_vector_indexes", summary.PrunedVectorIndexes,
		"preserved_vector_indexes", summary.PreservedVectorIndexes,
		"duration_ms", durationMS,
	)
	emitRestoreAudit(ctx, logger, aud, runID, "", durationMS)
}

func emitRestoreAudit(ctx context.Context, logger *slog.Logger, aud *audit.Dispatcher, runID, errCode string, durationMS int64) {
	if aud == nil || !aud.ShouldAudit(audit.CategorySystemMutation) {
		return
	}
	if err := aud.EmitOutcome(ctx, audit.Event{
		RunID:      runID,
		Category:   audit.CategorySystemMutation,
		Action:     "Restore.Run",
		Actor:      audit.Actor{AuthType: audit.AuthTypeSystem},
		ErrorCode:  errCode,
		DurationMS: durationMS,
	}); err != nil && logger != nil {
		logger.WarnContext(ctx, "restore audit outcome emission failed", "run_id", runID, "error", err)
	}
}

func newRestoreRunID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("restore-%d", time.Now().UTC().UnixNano())
	}
	return "restore-" + hex.EncodeToString(raw[:])
}

func removeStagedFiles(dbRoot *os.Root, tmpName string) {
	_ = dbRoot.Remove(tmpName)
	removeStagedSidecars(dbRoot, tmpName)
}

func removeStagedSidecars(dbRoot *os.Root, tmpName string) {
	_ = dbRoot.Remove(tmpName + "-wal")
	_ = dbRoot.Remove(tmpName + "-shm")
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

	// Stage copies of any existing -wal/-shm sidecars BEFORE opening SQLite with mode=rw
	// for VACUUM INTO: SQLite can remove or truncate sidecars during recovery on a damaged DB.
	stagedSidecars, err := copyLiveSidecarsForBackup(dbRoot, dbDir, dbName, bakName)
	if err != nil {
		return "", fmt.Errorf("backup existing database sidecars for %s: %w", bakPath, err)
	}

	// Prefer a standalone VACUUM INTO copy so any uncheckpointed WAL frames are folded into
	// a single file; if the live database is corrupted, fall back to copying snowy.sqlite
	// while preserving the pre-captured -wal/-shm sidecars alongside it.
	if err := vacuumLiveDBToBackup(ctx, dbPath, bakPath); err != nil {
		_ = dbRoot.Remove(bakName)
		if copyErr := copyPrivateFileIntoRoot(dbPath, dbRoot, dbDir, bakName); copyErr != nil {
			removeRootFiles(dbRoot, stagedSidecars)
			return "", fmt.Errorf("backup existing database to %s: %w", bakPath, copyErr)
		}
		if syncErr := layout.SyncDir(dbDir); syncErr != nil {
			_ = dbRoot.Remove(bakName)
			removeRootFiles(dbRoot, stagedSidecars)
			return "", fmt.Errorf("sync db dir after raw backup: %w", syncErr)
		}
		return bakPath, nil
	}

	// VACUUM INTO succeeded and folded all WAL frames into bakPath; remove redundant sidecar copies.
	removeRootFiles(dbRoot, stagedSidecars)

	if err := layout.TightenFileIfExists(bakPath); err != nil {
		return "", fmt.Errorf("tighten pre-restore backup permissions: %w", err)
	}
	if err := syncRootFile(dbRoot, bakName); err != nil {
		return "", fmt.Errorf("sync pre-restore backup: %w", err)
	}
	if err := layout.SyncDir(dbDir); err != nil {
		return "", fmt.Errorf("sync db dir after backup: %w", err)
	}
	return bakPath, nil
}

func copyLiveSidecarsForBackup(dbRoot *os.Root, dbDir, dbName, bakName string) ([]string, error) {
	var created []string
	for _, suffix := range []string{"-wal", "-shm"} {
		srcName := dbName + suffix
		dstName := bakName + suffix
		copied, err := copyOptionalSidecarIntoRoot(dbRoot, dbDir, srcName, dstName)
		if err != nil {
			removeRootFiles(dbRoot, created)
			return nil, err
		}
		if copied {
			created = append(created, dstName)
		}
	}
	return created, nil
}

func removeRootFiles(dbRoot *os.Root, names []string) {
	for _, name := range names {
		_ = dbRoot.Remove(name)
	}
}

func copyOptionalSidecarIntoRoot(dbRoot *os.Root, dbDir, srcName, dstName string) (bool, error) {
	info, err := dbRoot.Lstat(srcName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat live sqlite sidecar %s: %w", srcName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("live sqlite sidecar %s is not a regular file", srcName)
	}
	if err := copyPrivateFileIntoRoot(filepath.Join(dbDir, srcName), dbRoot, dbDir, dstName); err != nil {
		return false, fmt.Errorf("copy live sqlite sidecar %s: %w", srcName, err)
	}
	return true, nil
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

type movedSidecar struct {
	live  string
	aside string
}

func installSnapshot(dbRoot *os.Root, tmpName, dbName, dbDir string) error {
	if err := layout.TightenFileIfExists(filepath.Join(dbDir, tmpName)); err != nil {
		return fmt.Errorf("tighten staged snapshot permissions: %w", err)
	}
	if err := syncRootFile(dbRoot, tmpName); err != nil {
		return fmt.Errorf("sync staged snapshot: %w", err)
	}

	// Move live -wal/-shm sidecars aside BEFORE swapping the staged DB so a failed
	// Rename can restore them intact without truncating the live database's WAL.
	var moved []movedSidecar
	for _, suffix := range []string{"-wal", "-shm"} {
		live := dbName + suffix
		aside := tmpName + ".aside" + suffix
		if err := dbRoot.Rename(live, aside); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			for _, m := range moved {
				_ = dbRoot.Rename(m.aside, m.live)
			}
			return fmt.Errorf("move aside live sqlite sidecar %s: %w", live, err)
		}
		moved = append(moved, movedSidecar{live: live, aside: aside})
	}
	if len(moved) > 0 {
		// Persist the sidecar renames before renaming the staged DB so a power
		// loss cannot reorder the two renames and re-attach old WAL frames to
		// the newly restored database file.
		if err := layout.SyncDir(dbDir); err != nil {
			errs := []error{fmt.Errorf("sync db dir after moving sidecars aside: %w", err)}
			for _, m := range moved {
				if rErr := dbRoot.Rename(m.aside, m.live); rErr != nil {
					errs = append(errs, fmt.Errorf("restore live sqlite sidecar %s: %w", m.live, rErr))
				}
			}
			return errors.Join(errs...)
		}
	}

	if err := renameDBFn(dbRoot, tmpName, dbName); err != nil {
		errs := []error{fmt.Errorf("install restored snapshot: %w", err)}
		for _, m := range moved {
			if rErr := dbRoot.Rename(m.aside, m.live); rErr != nil {
				errs = append(errs, fmt.Errorf("restore live sqlite sidecar %s: %w", m.live, rErr))
			}
		}
		return errors.Join(errs...)
	}

	// Remove the aside sidecar copies and sweep any stale aside sidecars from
	// prior interrupted restores only AFTER the atomic DB rename succeeds.
	for _, m := range moved {
		if rmErr := dbRoot.Remove(m.aside); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("remove superseded sqlite sidecar %s: %w", m.aside, rmErr)
		}
	}
	if err := sweepStaleAsideSidecars(dbRoot, dbDir, dbName); err != nil {
		return err
	}

	if err := syncRootFile(dbRoot, dbName); err != nil {
		return fmt.Errorf("sync restored database: %w", err)
	}
	if err := layout.SyncDir(dbDir); err != nil {
		return fmt.Errorf("sync db dir: %w", err)
	}
	return nil
}

func sweepStaleAsideSidecars(dbRoot *os.Root, dbDir, dbName string) error {
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		return fmt.Errorf("read db dir for stale aside sidecars: %w", err)
	}
	prefix := dbName + ".restore."
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		if !strings.HasSuffix(name, ".aside-wal") && !strings.HasSuffix(name, ".aside-shm") {
			continue
		}
		if rmErr := dbRoot.Remove(name); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("remove stale aside sidecar %s: %w", name, rmErr)
		}
	}
	return nil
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
