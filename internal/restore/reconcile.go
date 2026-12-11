package restore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/internal/filetreescan"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/vectors"
)

type bucketRecord struct {
	ID          int64               `db:"id"`
	Name        string              `db:"name"`
	StorageType storage.StorageType `db:"storage_type"`
}

type blobRecord struct {
	ID         int64  `db:"id"`
	StorageKey string `db:"storage_key"`
}

type uploadRecord struct {
	ID       int64  `db:"id"`
	UploadID string `db:"upload_id"`
}

type partRecord struct {
	ID         int64 `db:"id"`
	PartNumber int   `db:"part_number"`
	Size       int64 `db:"size"`
}

type fkViolationRow struct {
	Table  string        `db:"table"`
	RowID  sql.NullInt64 `db:"rowid"`
	Parent string        `db:"parent"`
	FKID   int           `db:"fkid"`
}

var staleQueueWorkflowTables = []string{
	"jobs",
	"job_batch_jobs",
	"job_batches",
	"workflow_attributes",
	"workflow_resumes",
	"workflow_waits",
	"workflow_steps",
	"workflow_runs",
}

func reconcileStagedDB(ctx context.Context, stagedPath string, dirs layout.Dirs, summary *Summary) (map[int64]string, error) {
	stagedDB, err := db.Open(db.Config{
		URL:            "sqlite://" + filepath.ToSlash(stagedPath),
		MaxConnections: 1,
	}, sqlite.Driver)
	if err != nil {
		return nil, fmt.Errorf("open staged sqlite database: %w", err)
	}
	defer func() { _ = stagedDB.Close() }()

	dbCtx := stagedDB.Context(ctx)
	if _, err := db.Exec(dbCtx, "PRAGMA foreign_keys = ON"); err != nil {
		return nil, fmt.Errorf("enable foreign keys on staged database: %w", err)
	}

	gate := sqlitex.NewWriterGate()
	now := time.Now().UTC()

	buckets, err := db.Select[bucketRecord](dbCtx, "SELECT id, name, storage_type FROM buckets ORDER BY id ASC")
	if err != nil {
		return nil, fmt.Errorf("load buckets: %w", err)
	}

	if err := gate.Write(dbCtx, func(txCtx context.Context) error {
		if err := reconcileMemoryBuckets(txCtx, buckets, now, summary); err != nil {
			return err
		}
		if err := reconcileCASBlobs(txCtx, dirs.CASBlobsDir(), summary); err != nil {
			return err
		}
		return clearStaleQueueAndWorkflows(txCtx, summary)
	}); err != nil {
		return nil, err
	}

	if err := reconcileFiletreeBuckets(dbCtx, gate, dirs, buckets, now, summary); err != nil {
		return nil, err
	}

	if err := gate.Write(dbCtx, func(txCtx context.Context) error {
		return recomputeBucketQuotas(txCtx, buckets, now, summary)
	}); err != nil {
		return nil, err
	}

	if err := verifyReconciledForeignKeys(dbCtx); err != nil {
		return nil, err
	}

	cp, err := db.SelectOne[struct {
		Busy         int `db:"busy"`
		Log          int `db:"log"`
		Checkpointed int `db:"checkpointed"`
	}](dbCtx, "PRAGMA wal_checkpoint(TRUNCATE)")
	if err != nil {
		return nil, fmt.Errorf("checkpoint staged database: %w", err)
	}
	if cp.Busy != 0 {
		return nil, fmt.Errorf("checkpoint staged database: wal_checkpoint(TRUNCATE) busy (%d/%d frames checkpointed)", cp.Checkpointed, cp.Log)
	}
	if err := stagedDB.Close(); err != nil {
		return nil, fmt.Errorf("close staged database: %w", err)
	}

	validPersistentBuckets := make(map[int64]string, len(buckets))
	for _, b := range buckets {
		if b.StorageType != storage.StorageMemory {
			validPersistentBuckets[b.ID] = b.Name
		}
	}
	return validPersistentBuckets, nil
}

type stagedVectorsRestore struct {
	root        *os.Root
	dir         string
	dbName      string
	tmpName     string
	stats       vectors.ReconcileStats
	cleanupTemp bool
}

func (s *stagedVectorsRestore) cleanup() {
	if s == nil {
		return
	}
	if s.cleanupTemp && s.root != nil && s.tmpName != "" {
		removeStagedFiles(s.root, s.tmpName)
	}
	if s.root != nil {
		_ = s.root.Close()
		s.root = nil
	}
}

func stageAndReconcileVectorsDB(
	ctx context.Context,
	dirs layout.Dirs,
	validBuckets map[int64]string,
	logger *slog.Logger,
) (*stagedVectorsRestore, error) {
	if strings.TrimSpace(dirs.VectorsDir) == "" {
		return nil, nil
	}
	vecRoot, err := openOptionalRoot(dirs.VectorsDir, "vectors")
	if err != nil {
		return nil, err
	}
	if vecRoot == nil {
		return nil, nil
	}

	closeRoot := true
	defer func() {
		if closeRoot {
			_ = vecRoot.Close()
		}
	}()

	vecDBPath := dirs.VectorsDBPath()
	vecDBName := filepath.Base(vecDBPath)
	info, err := vecRoot.Lstat(vecDBName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat vectors database %s: %w", vecDBPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("vectors database path %s is not a regular file", vecDBPath)
	}

	tmpName, err := stageSnapshotIntoRoot(vecDBPath, vecRoot, dirs.VectorsDir, vecDBName)
	if err != nil {
		return nil, fmt.Errorf("stage vectors database: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			removeStagedFiles(vecRoot, tmpName)
		}
	}()

	// Stage any existing WAL file alongside the staged copy (omitting -shm so
	// SQLite rebuilds the wal-index cleanly) without touching live vectors.sqlite.
	if _, err := copyOptionalSidecarIntoRoot(vecRoot, dirs.VectorsDir, vecDBName+"-wal", tmpName+"-wal"); err != nil {
		return nil, fmt.Errorf("stage vectors database wal: %w", err)
	}

	stagedPath := filepath.Join(dirs.VectorsDir, tmpName)
	if err := verifyStagedVectorsIntegrity(ctx, stagedPath); err != nil {
		return nil, err
	}

	mgr, err := vectors.NewManager(vectors.Config{
		VectorsDBPath: stagedPath,
		Logger:        logger,
	})
	if err != nil {
		return nil, fmt.Errorf("open staged vectors database for reconciliation: %w", err)
	}

	stats, recErr := mgr.ReconcileBuckets(ctx, validBuckets)
	closeErr := mgr.Close(ctx)
	if err := errors.Join(recErr, closeErr); err != nil {
		return nil, fmt.Errorf("reconcile staged vectors database: %w", err)
	}
	removeStagedSidecars(vecRoot, tmpName)

	cleanupTmp = false
	closeRoot = false
	return &stagedVectorsRestore{
		root:        vecRoot,
		dir:         dirs.VectorsDir,
		dbName:      vecDBName,
		tmpName:     tmpName,
		stats:       stats,
		cleanupTemp: true,
	}, nil
}

func recordVectorsReconcileSummary(
	ctx context.Context,
	stats vectors.ReconcileStats,
	summary *Summary,
	logger *slog.Logger,
	runID string,
) {
	summary.PrunedVectorIndexes = int64(stats.DroppedIndexes)
	summary.PreservedVectorIndexes = int64(stats.PreservedIndexes)

	if logger == nil {
		return
	}
	if stats.DroppedIndexes > 0 {
		logger.WarnContext(ctx, "offline restore pruned orphaned vector indexes",
			"run_id", runID,
			"checked_indexes", stats.CheckedIndexes,
			"pruned_vector_indexes", stats.DroppedIndexes,
			"dropped_buckets", stats.DroppedBuckets,
			"preserved_vector_indexes", stats.PreservedIndexes,
		)
		return
	}
	logger.InfoContext(ctx, "offline restore reconciled vector indexes",
		"run_id", runID,
		"checked_indexes", stats.CheckedIndexes,
		"pruned_vector_indexes", stats.DroppedIndexes,
		"preserved_vector_indexes", stats.PreservedIndexes,
	)
}

func verifyReconciledForeignKeys(ctx context.Context) error {
	rows, err := db.Select[fkViolationRow](ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("post-reconcile PRAGMA foreign_key_check failed: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	limit := min(len(rows), maxFKViolationSamples)
	samples := make([]string, 0, limit)
	for _, r := range rows[:limit] {
		if r.RowID.Valid {
			samples = append(samples, fmt.Sprintf("%s(rowid=%d->%s)", r.Table, r.RowID.Int64, r.Parent))
		} else {
			samples = append(samples, fmt.Sprintf("%s(->%s)", r.Table, r.Parent))
		}
	}
	return fmt.Errorf("post-reconcile: %w: %d violation(s): %s", ErrForeignKeyViolation, len(rows), strings.Join(samples, ", "))
}

func clearStaleQueueAndWorkflows(ctx context.Context, summary *Summary) error {
	existingTables, err := existingTableSet(ctx, staleQueueWorkflowTables)
	if err != nil {
		return fmt.Errorf("inspect queue/workflow tables: %w", err)
	}
	for _, tbl := range staleQueueWorkflowTables {
		if !existingTables[tbl] {
			continue
		}
		res, err := db.Exec(ctx, "DELETE FROM "+tbl)
		if err != nil {
			return fmt.Errorf("clear stale %s rows: %w", tbl, err)
		}
		n, _ := res.RowsAffected()
		switch tbl {
		case "jobs":
			summary.ClearedJobs += n
		case "workflow_runs":
			summary.ClearedWorkflowRuns += n
		}
	}
	return nil
}

func existingTableSet(ctx context.Context, names []string) (map[string]bool, error) {
	rows, err := db.Select[struct {
		Name string `db:"name"`
	}](ctx, "SELECT name FROM sqlite_master WHERE type = 'table'")
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = false
	}
	for _, r := range rows {
		if _, tracked := want[r.Name]; tracked {
			want[r.Name] = true
		}
	}
	return want, nil
}

func reconcileMemoryBuckets(ctx context.Context, buckets []bucketRecord, now time.Time, summary *Summary) error {
	for _, b := range buckets {
		if b.StorageType != storage.StorageMemory {
			continue
		}

		res, err := db.Exec(ctx, "DELETE FROM multipart_uploads WHERE bucket_id = ?", b.ID)
		if err != nil {
			return fmt.Errorf("clear memory bucket %q multipart uploads: %w", b.Name, err)
		}
		if n, err := res.RowsAffected(); err == nil {
			summary.PrunedUploads += n
		}

		res, err = db.Exec(ctx, "DELETE FROM objects WHERE bucket_id = ?", b.ID)
		if err != nil {
			return fmt.Errorf("clear memory bucket %q objects: %w", b.Name, err)
		}
		if n, err := res.RowsAffected(); err == nil {
			summary.PrunedObjects += n
		}

		if _, err := db.Exec(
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

func reconcileCASBlobs(ctx context.Context, casBlobsDir string, summary *Summary) error {
	blobs, err := db.Select[blobRecord](ctx, "SELECT id, storage_key FROM blobs ORDER BY id ASC")
	if err != nil {
		return fmt.Errorf("load blobs: %w", err)
	}

	casRoot, err := openOptionalRoot(casBlobsDir, "cas blobs")
	if err != nil {
		return err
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

	if err := stageMissingBlobIDs(ctx, missingIDs); err != nil {
		return err
	}
	defer func() {
		_, _ = db.Exec(ctx, "DROP TABLE IF EXISTS _restore_missing_blobs")
	}()

	if err := pruneCASReferencesToMissingBlobs(ctx, summary); err != nil {
		return err
	}

	res, err := db.Exec(ctx, "DELETE FROM blobs WHERE id IN (SELECT id FROM _restore_missing_blobs)")
	if err != nil {
		return fmt.Errorf("delete missing cas blobs: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil {
		summary.PrunedBlobs += n
	}
	return nil
}

func openOptionalRoot(dir, label string) (*os.Root, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, nil
	}
	root, err := os.OpenRoot(trimmed)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open %s root: %w", label, err)
	}
	return root, nil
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

func stageMissingBlobIDs(ctx context.Context, missingIDs []int64) error {
	if _, err := db.Exec(ctx, "CREATE TEMP TABLE _restore_missing_blobs (id INTEGER PRIMARY KEY)"); err != nil {
		return fmt.Errorf("create temp missing blobs table: %w", err)
	}
	for _, id := range missingIDs {
		if _, err := db.Exec(ctx, "INSERT INTO _restore_missing_blobs (id) VALUES (?)", id); err != nil {
			return fmt.Errorf("stage missing blob id %d: %w", id, err)
		}
	}
	return nil
}

func pruneCASReferencesToMissingBlobs(ctx context.Context, summary *Summary) error {
	res, err := db.Exec(ctx, `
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
	if _, err := db.Exec(ctx, `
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

	affectedUploads, err := db.Select[int64](ctx, `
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
		return fmt.Errorf("find cas multipart uploads referencing missing blobs: %w", err)
	}
	if len(affectedUploads) == 0 {
		return nil
	}

	if _, err := db.Exec(ctx, `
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

	return pruneEmptyCASMultipartUploads(ctx, affectedUploads, summary)
}

func pruneEmptyCASMultipartUploads(ctx context.Context, uploadIDs []int64, summary *Summary) error {
	for _, uploadID := range uploadIDs {
		remaining, err := db.SelectOne[int64](ctx, "SELECT COUNT(*) FROM multipart_parts WHERE multipart_upload_id = ?", uploadID)
		if err != nil {
			return fmt.Errorf("count remaining parts for upload %d: %w", uploadID, err)
		}
		if remaining > 0 {
			continue
		}
		delRes, err := db.Exec(ctx, "DELETE FROM multipart_uploads WHERE id = ?", uploadID)
		if err != nil {
			return fmt.Errorf("prune empty cas multipart upload %d: %w", uploadID, err)
		}
		if n, err := delRes.RowsAffected(); err == nil {
			summary.PrunedUploads += n
		}
	}
	return nil
}

func reconcileFiletreeBuckets(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	dirs layout.Dirs,
	buckets []bucketRecord,
	now time.Time,
	summary *Summary,
) error {
	bucketsRoot, err := openOptionalRoot(dirs.BucketsDir, "buckets")
	if err != nil {
		return err
	}
	if bucketsRoot != nil {
		defer func() { _ = bucketsRoot.Close() }()
	}

	for _, b := range buckets {
		if b.StorageType != storage.StorageFiletree {
			continue
		}
		if err := reconcileOneFiletreeBucket(ctx, gate, dirs, bucketsRoot, b, now, summary); err != nil {
			return err
		}
	}
	return nil
}

func reconcileOneFiletreeBucket(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	dirs layout.Dirs,
	bucketsRoot *os.Root,
	bucket bucketRecord,
	now time.Time,
	summary *Summary,
) error {
	if !naming.ValidBucketName(bucket.Name) {
		return fmt.Errorf("invalid filetree bucket name %q in snapshot", bucket.Name)
	}
	if bucketsRoot == nil {
		return gate.Write(ctx, func(txCtx context.Context) error {
			return pruneMissingFiletreeBucket(txCtx, bucket, summary)
		})
	}

	info, err := bucketsRoot.Lstat(bucket.Name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return gate.Write(ctx, func(txCtx context.Context) error {
				return pruneMissingFiletreeBucket(txCtx, bucket, summary)
			})
		}
		return fmt.Errorf("stat filetree bucket root %q: %w", bucket.Name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("filetree bucket root %q is not a regular directory", bucket.Name)
	}

	scanRes, err := filetreescan.ScanBucket(ctx, dirs, gate, bucket.ID, bucket.Name, true)
	if err != nil {
		return fmt.Errorf("scan filetree bucket %q: %w", bucket.Name, err)
	}
	summary.IndexedFiletreeObjects += scanRes.Added
	summary.UpdatedFiletreeObjects += scanRes.Modified
	summary.PrunedObjects += scanRes.Pruned

	root, err := bucketsRoot.OpenRoot(bucket.Name)
	if err != nil {
		return fmt.Errorf("open filetree bucket root %q: %w", bucket.Name, err)
	}
	defer func() { _ = root.Close() }()

	return gate.Write(ctx, func(txCtx context.Context) error {
		return reconcileFiletreeMultipartUploads(txCtx, root, bucket, now, summary)
	})
}

func pruneMissingFiletreeBucket(ctx context.Context, bucket bucketRecord, summary *Summary) error {
	res, err := db.Exec(ctx, "DELETE FROM multipart_uploads WHERE bucket_id = ?", bucket.ID)
	if err != nil {
		return fmt.Errorf("prune missing filetree bucket %q uploads: %w", bucket.Name, err)
	}
	if n, err := res.RowsAffected(); err == nil {
		summary.PrunedUploads += n
	}

	res, err = db.Exec(ctx, "DELETE FROM objects WHERE bucket_id = ?", bucket.ID)
	if err != nil {
		return fmt.Errorf("prune missing filetree bucket %q objects: %w", bucket.Name, err)
	}
	if n, err := res.RowsAffected(); err == nil {
		summary.PrunedObjects += n
	}
	return nil
}

func reconcileFiletreeMultipartUploads(ctx context.Context, root *os.Root, bucket bucketRecord, now time.Time, summary *Summary) error {
	uploads, err := db.Select[uploadRecord](ctx, "SELECT id, upload_id FROM multipart_uploads WHERE bucket_id = ? ORDER BY id ASC", bucket.ID)
	if err != nil {
		return fmt.Errorf("load multipart uploads for bucket %d: %w", bucket.ID, err)
	}

	for _, up := range uploads {
		if err := reconcileOneFiletreeUpload(ctx, root, bucket.Name, up, now, summary); err != nil {
			return err
		}
	}
	return nil
}

func reconcileOneFiletreeUpload(ctx context.Context, root *os.Root, bucketName string, up uploadRecord, now time.Time, summary *Summary) error {
	if !isSafeUploadID(up.UploadID) {
		return fmt.Errorf("invalid multipart upload_id %q in snapshot for bucket %q", up.UploadID, bucketName)
	}

	parts, err := db.Select[partRecord](ctx, "SELECT id, part_number, size FROM multipart_parts WHERE multipart_upload_id = ? ORDER BY part_number ASC", up.ID)
	if err != nil {
		return fmt.Errorf("load parts for upload %d: %w", up.ID, err)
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
			if _, err := db.Exec(ctx, "DELETE FROM multipart_parts WHERE id = ?", p.ID); err != nil {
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
		res, err := db.Exec(ctx, "DELETE FROM multipart_uploads WHERE id = ?", up.ID)
		if err != nil {
			return fmt.Errorf("prune empty filetree multipart upload %s/%s: %w", bucketName, up.UploadID, err)
		}
		if n, err := res.RowsAffected(); err == nil {
			summary.PrunedUploads += n
		}
		return nil
	}

	if _, err := db.Exec(ctx, "UPDATE multipart_uploads SET staged_bytes = ?, updated_at = ? WHERE id = ?", remainingBytes, now, up.ID); err != nil {
		return fmt.Errorf("update filetree multipart staged_bytes %s/%s: %w", bucketName, up.UploadID, err)
	}
	return nil
}

func recomputeBucketQuotas(ctx context.Context, buckets []bucketRecord, now time.Time, summary *Summary) error {
	if _, err := db.Exec(ctx, `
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
		totals, err := db.SelectOne[struct {
			ObjectCount int64 `db:"object_count"`
			ObjectBytes int64 `db:"object_bytes"`
		}](ctx, "SELECT COUNT(*) AS object_count, COALESCE(SUM(size), 0) AS object_bytes FROM objects WHERE bucket_id = ?", b.ID)
		if err != nil {
			return fmt.Errorf("compute object counters for bucket %q: %w", b.Name, err)
		}
		stagedBytes, err := db.SelectOne[int64](ctx, "SELECT COALESCE(SUM(staged_bytes), 0) FROM multipart_uploads WHERE bucket_id = ?", b.ID)
		if err != nil {
			return fmt.Errorf("compute staged bytes for bucket %q: %w", b.Name, err)
		}

		if _, err := db.Exec(
			ctx,
			"UPDATE buckets SET logical_bytes = ?, object_count = ?, dirty_scan = 0, updated_at = ? WHERE id = ?",
			totals.ObjectBytes+stagedBytes, totals.ObjectCount, now, b.ID,
		); err != nil {
			return fmt.Errorf("update quota counters for bucket %q: %w", b.Name, err)
		}
		summary.ReconciledBuckets++
	}
	return nil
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
