package filetree

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
)

const scrubReadChunkSize = 64 * 1024

// StagingSweepResult summarizes pre-boot staging artifacts removed across filetree buckets.
type StagingSweepResult struct {
	FilesRemoved int
	DirsRemoved  int
}

// ScrubOutcome classifies the integrity verification outcome for a filetree object.
type ScrubOutcome string

const (
	ScrubOutcomeValid     ScrubOutcome = "valid"
	ScrubOutcomeCorrupted ScrubOutcome = "corrupted"
	ScrubOutcomeSkipped   ScrubOutcome = "skipped"
)

// ScrubObjectCandidate describes a filetree object row selected for background scrubbing.
type ScrubObjectCandidate struct {
	ID             int64      `db:"id"`
	BucketName     string     `db:"bucket_name"`
	Key            string     `db:"key"`
	Size           int64      `db:"size"`
	FileMtimeNs    *int64     `db:"file_mtime_ns"`
	SHA256         *string    `db:"sha256"`
	CorruptedAt    *time.Time `db:"corrupted_at"`
	LastVerifiedAt *time.Time `db:"last_verified_at"`
}

// ScrubObjectResult reports the verification outcome and bytes hashed for a filetree object.
type ScrubObjectResult struct {
	ObjectID     int64
	Bucket       string
	Key          string
	BytesRead    int64
	Outcome      ScrubOutcome
	ActualSHA256 string
	Reason       string
	Healed       bool
}

// SweepStagingOrphans removes pre-boot staging temp files and orphaned multipart staging
// directories under buckets/*/.snowy-staging/, skipping active multipart uploads recorded
// in SQLite and any staging artifact newer than or equal to bootWatermark.
func (fb *FiletreeBackend) SweepStagingOrphans(ctx context.Context, bootWatermark time.Time) (StagingSweepResult, error) {
	var total StagingSweepResult
	if bootWatermark.IsZero() {
		return total, nil
	}
	if err := ctx.Err(); err != nil {
		return total, err
	}

	type ftBucket struct {
		ID   int64  `db:"id"`
		Name string `db:"name"`
	}
	buckets, err := db.Select[ftBucket](ctx, `
		SELECT id, name
		FROM buckets
		WHERE storage_type = ?
		ORDER BY id ASC
	`, string(storage.StorageFiletree))
	if err != nil {
		return total, fmt.Errorf("list filetree buckets for staging sweep: %w", err)
	}

	for _, b := range buckets {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		if !naming.ValidBucketName(b.Name) {
			continue
		}
		res, err := fb.sweepBucketStaging(ctx, b.ID, b.Name, bootWatermark)
		total.FilesRemoved += res.FilesRemoved
		total.DirsRemoved += res.DirsRemoved
		if err != nil {
			return total, err
		}
	}

	return total, nil
}

func (fb *FiletreeBackend) sweepBucketStaging(
	ctx context.Context,
	bucketID int64,
	bucketName string,
	bootWatermark time.Time,
) (StagingSweepResult, error) {
	var res StagingSweepResult

	root, err := fb.openBucketRoot(bucketName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, err
	}
	defer func() { _ = root.Close() }()

	stagingEntries, err := readRootDirEntries(root, stagingDirName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, fmt.Errorf("read staging dir for bucket %q: %w", bucketName, err)
	}
	if len(stagingEntries) == 0 {
		return res, nil
	}

	activeUploads, err := selectActiveUploadIDs(ctx, bucketID)
	if err != nil {
		return res, fmt.Errorf("list active uploads for bucket %q: %w", bucketName, err)
	}

	for _, entry := range stagingEntries {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		files, dirs, err := fb.sweepStagingEntry(ctx, root, bucketID, entry.Name(), activeUploads, bootWatermark)
		res.FilesRemoved += files
		res.DirsRemoved += dirs
		if err != nil {
			return res, err
		}
	}

	return res, nil
}

func (fb *FiletreeBackend) sweepStagingEntry(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	name string,
	activeUploads map[string]struct{},
	bootWatermark time.Time,
) (int, int, error) {
	if !isSafeStagingEntryName(name) {
		return 0, 0, nil
	}
	rel := path.Join(stagingDirName, name)
	info, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, fmt.Errorf("lstat staging entry %q: %w", name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, 0, nil
	}

	if info.IsDir() {
		uploadID, ok := strings.CutPrefix(name, "mp-")
		if !ok || uploadID == "" {
			return 0, 0, nil
		}
		return fb.sweepMultipartStagingDir(ctx, root, bucketID, uploadID, rel, info, activeUploads, bootWatermark)
	}

	if !info.ModTime().Before(bootWatermark) {
		return 0, 0, nil
	}
	if err := root.Remove(rel); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, fmt.Errorf("remove staging file %q: %w", name, err)
	}
	return 1, 0, nil
}

func (fb *FiletreeBackend) sweepMultipartStagingDir(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	uploadID string,
	dirRel string,
	dirInfo os.FileInfo,
	activeUploads map[string]struct{},
	bootWatermark time.Time,
) (int, int, error) {
	if _, active := activeUploads[uploadID]; active {
		files, err := fb.sweepActiveMultipartTemps(ctx, root, uploadID, dirRel, bootWatermark)
		return files, 0, err
	}

	stale, err := isMultipartDirOlderThan(root, dirRel, dirInfo, bootWatermark)
	if err != nil || !stale {
		return 0, 0, err
	}

	unlockUpload := fb.uploadLock.Lock(uploadID)
	defer unlockUpload()

	exists, err := db.SelectOne[int](ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM multipart_uploads
			WHERE bucket_id = ? AND upload_id = ?
		)
	`, bucketID, uploadID)
	if err != nil {
		return 0, 0, fmt.Errorf("recheck multipart upload %q: %w", uploadID, err)
	}
	if exists != 0 {
		return 0, 0, nil
	}

	if err := root.RemoveAll(dirRel); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, fmt.Errorf("remove orphan multipart dir %q: %w", dirRel, err)
	}
	return 0, 1, nil
}

func (fb *FiletreeBackend) sweepActiveMultipartTemps(
	ctx context.Context,
	root *os.Root,
	uploadID string,
	dirRel string,
	bootWatermark time.Time,
) (int, error) {
	entries, err := readRootDirEntries(root, dirRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}

	removed := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		deleted, err := fb.removeStaleMultipartTemp(root, uploadID, dirRel, entry.Name(), bootWatermark)
		if err != nil {
			return removed, err
		}
		if deleted {
			removed++
		}
	}

	return removed, nil
}

func (fb *FiletreeBackend) removeStaleMultipartTemp(
	root *os.Root,
	uploadID string,
	dirRel string,
	name string,
	bootWatermark time.Time,
) (bool, error) {
	if !isSafeStagingEntryName(name) || (!strings.HasSuffix(name, ".tmp") && !strings.HasSuffix(name, ".bak")) {
		return false, nil
	}
	childRel := path.Join(dirRel, name)
	info, err := root.Lstat(childRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.ModTime().Before(bootWatermark) {
		return false, nil
	}

	unlockUpload := fb.uploadLock.Lock(uploadID)
	defer unlockUpload()

	reInfo, statErr := root.Lstat(childRel)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		}
		return false, statErr
	}
	if reInfo.IsDir() || reInfo.Mode()&os.ModeSymlink != 0 || !reInfo.ModTime().Before(bootWatermark) {
		return false, nil
	}
	if err := root.Remove(childRel); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("remove stale multipart temp %q: %w", childRel, err)
	}
	return true, nil
}

func isMultipartDirOlderThan(root *os.Root, dirRel string, dirInfo os.FileInfo, bootWatermark time.Time) (bool, error) {
	if !dirInfo.ModTime().Before(bootWatermark) {
		return false, nil
	}
	entries, err := readRootDirEntries(root, dirRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !isSafeStagingEntryName(name) {
			return false, nil
		}
		info, err := root.Lstat(path.Join(dirRel, name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.ModTime().Before(bootWatermark) {
			return false, nil
		}
	}
	return true, nil
}

func readRootDirEntries(root *os.Root, dirRel string) ([]os.DirEntry, error) {
	f, err := root.Open(dirRel)
	if err != nil {
		return nil, err
	}
	entries, readErr := f.ReadDir(-1)
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	return entries, closeErr
}

func selectActiveUploadIDs(ctx context.Context, bucketID int64) (map[string]struct{}, error) {
	ids, err := db.Select[string](ctx, "SELECT upload_id FROM multipart_uploads WHERE bucket_id = ?", bucketID)
	if err != nil {
		return nil, err
	}
	active := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		active[id] = struct{}{}
	}
	return active, nil
}

func isSafeStagingEntryName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\")
}

// ListObjectsForScrub returns a page of latest filetree objects ordered by oldest
// last_verified_at (NULLS FIRST, then ID ASC), constrained to rows verified at or
// before verifiedAtOrBefore.
func (fb *FiletreeBackend) ListObjectsForScrub(
	ctx context.Context,
	verifiedAtOrBefore time.Time,
	cursorLastVerified *time.Time,
	cursorID int64,
	hasCursor bool,
	limit int,
) ([]ScrubObjectCandidate, error) {
	if limit <= 0 {
		return nil, nil
	}

	var (
		sb   strings.Builder
		args []any
	)
	sb.WriteString(`
		SELECT o.id, b.name AS bucket_name, o.key, o.size, o.file_mtime_ns, o.sha256, o.corrupted_at, o.last_verified_at
		FROM objects o
		JOIN buckets b ON b.id = o.bucket_id
		WHERE b.storage_type = ?
		  AND o.is_latest = 1
		  AND o.is_delete_marker = 0
		  AND o.sha256 IS NOT NULL
		  AND o.file_mtime_ns IS NOT NULL
		  AND (o.last_verified_at IS NULL OR o.last_verified_at <= ?)
	`)
	args = append(args, string(storage.StorageFiletree), verifiedAtOrBefore.UTC())

	if hasCursor {
		if cursorLastVerified == nil {
			sb.WriteString(" AND ((o.last_verified_at IS NULL AND o.id > ?) OR o.last_verified_at IS NOT NULL)")
			args = append(args, cursorID)
		} else {
			ts := cursorLastVerified.UTC()
			sb.WriteString(" AND (o.last_verified_at > ? OR (o.last_verified_at = ? AND o.id > ?))")
			args = append(args, ts, ts, cursorID)
		}
	}

	sb.WriteString(" ORDER BY (o.last_verified_at IS NOT NULL) ASC, o.last_verified_at ASC, o.id ASC LIMIT ?")
	args = append(args, limit)

	return db.Select[ScrubObjectCandidate](ctx, sb.String(), args...)
}

// VerifyObjectForScrub verifies a filetree object through os.Root + SafePath without
// holding WriterGate during file hashing. If size and mtime match SQLite while SHA-256
// mismatches, objects.corrupted_at is set; out-of-band size/mtime changes or deletions
// are skipped cleanly for scan/watch rather than falsely flagged as bit-rot.
func (fb *FiletreeBackend) VerifyObjectForScrub(
	ctx context.Context,
	bucketName string,
	objID int64,
	key string,
	expectedSize int64,
	expectedMtimeNs *int64,
	expectedSHA256 string,
) (ScrubObjectResult, error) {
	return fb.VerifyObjectForScrubWithPace(ctx, bucketName, objID, key, expectedSize, expectedMtimeNs, expectedSHA256, nil)
}

// VerifyObjectForScrubWithPace behaves like VerifyObjectForScrub and invokes pace
// after each read chunk to enforce scrubber I/O throughput budgets.
func (fb *FiletreeBackend) VerifyObjectForScrubWithPace(
	ctx context.Context,
	bucketName string,
	objID int64,
	key string,
	expectedSize int64,
	expectedMtimeNs *int64,
	expectedSHA256 string,
	pace func(ctx context.Context, n int64) error,
) (ScrubObjectResult, error) {
	res := ScrubObjectResult{
		ObjectID: objID,
		Bucket:   bucketName,
		Key:      key,
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	if !naming.ValidBucketName(bucketName) || expectedMtimeNs == nil || expectedSHA256 == "" {
		res.Outcome = ScrubOutcomeSkipped
		res.Reason = "missing scrub metadata"
		return res, nil
	}

	safeKey, err := SafePath(key)
	if err != nil {
		res.Outcome = ScrubOutcomeSkipped
		res.Reason = "invalid object key"
		return res, nil
	}

	bytesRead, actualSHA, skipped, skipReason, hashErr := fb.hashObjectUnderRoot(
		ctx, bucketName, safeKey, expectedSize, *expectedMtimeNs, pace,
	)
	res.BytesRead = bytesRead
	res.ActualSHA256 = actualSHA
	if hashErr != nil {
		return res, hashErr
	}
	if skipped {
		res.Outcome = ScrubOutcomeSkipped
		res.Reason = skipReason
		return res, nil
	}

	outcome := ScrubOutcomeValid
	reason := ""
	if bytesRead != expectedSize || actualSHA != expectedSHA256 {
		outcome = ScrubOutcomeCorrupted
		reason = "filetree sha256 mismatch with unchanged size and mtime"
	}

	return fb.recordObjectVerification(ctx, objID, expectedSize, *expectedMtimeNs, expectedSHA256, res, outcome, reason)
}

func (fb *FiletreeBackend) hashObjectUnderRoot(
	ctx context.Context,
	bucketName string,
	safeKey string,
	expectedSize int64,
	expectedMtimeNs int64,
	pace func(ctx context.Context, n int64) error,
) (bytesRead int64, actualSHA string, skipped bool, skipReason string, err error) {
	root, err := fb.openBucketRoot(bucketName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, storage.ErrConflict) {
			return 0, "", true, "bucket root unavailable", nil
		}
		return 0, "", false, "", err
	}
	defer func() { _ = root.Close() }()

	linfo, err := root.Lstat(safeKey)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", true, "file missing out-of-band", nil
		}
		return 0, "", false, "", fmt.Errorf("lstat filetree object: %w", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return 0, "", true, "path is not a regular file", nil
	}
	if linfo.Size() != expectedSize || linfo.ModTime().UnixNano() != expectedMtimeNs {
		return 0, "", true, "size or mtime changed out-of-band", nil
	}

	f, err := root.Open(safeKey)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", true, "file missing out-of-band", nil
		}
		return 0, "", false, "", fmt.Errorf("open filetree object: %w", err)
	}
	defer func() { _ = f.Close() }()

	preInfo, err := f.Stat()
	if err != nil {
		return 0, "", false, "", fmt.Errorf("stat opened filetree object: %w", err)
	}
	if !preInfo.Mode().IsRegular() || preInfo.Size() != expectedSize || preInfo.ModTime().UnixNano() != expectedMtimeNs {
		return 0, "", true, "size or mtime changed before read", nil
	}

	n, digestHex, err := hashFilePaced(ctx, f, pace)
	if err != nil {
		return n, "", false, "", err
	}

	postInfo, err := f.Stat()
	if err != nil {
		return n, "", false, "", fmt.Errorf("stat filetree object after read: %w", err)
	}
	if postInfo.Size() != expectedSize || postInfo.ModTime().UnixNano() != expectedMtimeNs {
		return n, digestHex, true, "size or mtime changed during read", nil
	}

	return n, digestHex, false, "", nil
}

func (fb *FiletreeBackend) recordObjectVerification(
	ctx context.Context,
	objID int64,
	expectedSize int64,
	expectedMtimeNs int64,
	expectedSHA256 string,
	res ScrubObjectResult,
	outcome ScrubOutcome,
	reason string,
) (ScrubObjectResult, error) {
	now := nowUTC(ctx)
	type updateResult struct {
		affected   int64
		wasCorrupt bool
	}

	upd, err := sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (updateResult, error) {
		var wasCorrupt bool
		if outcome == ScrubOutcomeValid {
			corruptFlag, selErr := db.SelectOne[int](txCtx, `
				SELECT CASE WHEN corrupted_at IS NOT NULL THEN 1 ELSE 0 END
				FROM objects
				WHERE id = ? AND size = ? AND file_mtime_ns = ? AND sha256 = ?
			`, objID, expectedSize, expectedMtimeNs, expectedSHA256)
			if selErr != nil {
				if db.IsNotFound(selErr) {
					return updateResult{}, nil
				}
				return updateResult{}, selErr
			}
			wasCorrupt = corruptFlag != 0
		}

		if outcome == ScrubOutcomeValid {
			execRes, execErr := db.Exec(txCtx, `
				UPDATE objects
				SET last_verified_at = ?, corrupted_at = NULL, updated_at = ?
				WHERE id = ? AND size = ? AND file_mtime_ns = ? AND sha256 = ?
			`, now, now, objID, expectedSize, expectedMtimeNs, expectedSHA256)
			if execErr != nil {
				return updateResult{}, execErr
			}
			affected, _ := execRes.RowsAffected()
			return updateResult{affected: affected, wasCorrupt: wasCorrupt}, nil
		}

		execRes, execErr := db.Exec(txCtx, `
			UPDATE objects
			SET corrupted_at = COALESCE(corrupted_at, ?), last_verified_at = ?, updated_at = ?
			WHERE id = ? AND size = ? AND file_mtime_ns = ? AND sha256 = ?
		`, now, now, now, objID, expectedSize, expectedMtimeNs, expectedSHA256)
		if execErr != nil {
			return updateResult{}, execErr
		}
		affected, _ := execRes.RowsAffected()
		return updateResult{affected: affected, wasCorrupt: wasCorrupt}, nil
	})
	if err != nil {
		return res, fmt.Errorf("update filetree object %d verification state: %w", objID, err)
	}
	if upd.affected == 0 {
		res.Outcome = ScrubOutcomeSkipped
		res.Reason = "object changed concurrently"
		return res, nil
	}

	res.Outcome = outcome
	res.Reason = reason
	if outcome == ScrubOutcomeValid && upd.wasCorrupt {
		res.Healed = true
	}
	return res, nil
}

func hashFilePaced(
	ctx context.Context,
	r io.Reader,
	pace func(ctx context.Context, n int64) error,
) (int64, string, error) {
	h := sha256.New()
	buf := make([]byte, scrubReadChunkSize)
	var total int64

	for {
		if err := ctx.Err(); err != nil {
			return total, "", err
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			total += int64(n)
			if pace != nil {
				if err := pace(ctx, int64(n)); err != nil {
					return total, "", err
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			return total, hex.EncodeToString(h.Sum(nil)), nil
		}
		if readErr != nil {
			return total, "", readErr
		}
	}
}
