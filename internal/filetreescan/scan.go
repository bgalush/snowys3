package filetreescan

import (
	"cmp"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

const (
	// DefaultBatchSize is the default number of keys processed per scan batch.
	DefaultBatchSize = 100

	hashReadChunkSize = 64 * 1024
	sqlSelectChunk    = 500
	sqlDeleteChunk    = 200
	maxContentTypeLen = 255
	maxHashAttempts   = 3
)

// DryRunResult summarizes a stat-only diff preview for a filetree bucket without
// reading file payloads or mutating SQLite.
type DryRunResult struct {
	Bucket         string `json:"bucket"`
	Added          int64  `json:"added"`
	Modified       int64  `json:"modified"`
	Missing        int64  `json:"missing"`
	Prune          bool   `json:"prune"`
	TotalDiskFiles int64  `json:"total_disk_files"`
	TotalDiskBytes int64  `json:"total_disk_bytes"`
}

// BatchResult reports the outcomes of scanning one batch of candidate keys.
type BatchResult struct {
	Added     int64 `json:"added"`
	Modified  int64 `json:"modified"`
	Unchanged int64 `json:"unchanged"`
	Skipped   int64 `json:"skipped"`
	BytesRead int64 `json:"bytes_read"`
}

// BucketCounters holds reconciled authoritative quota counters for a bucket.
type BucketCounters struct {
	LogicalBytes int64 `json:"logical_bytes"`
	ObjectCount  int64 `json:"object_count"`
}

// ScanResult summarizes a completed filetree bucket scan run.
type ScanResult struct {
	Bucket         string `json:"bucket"`
	Prune          bool   `json:"prune"`
	Added          int64  `json:"added"`
	Modified       int64  `json:"modified"`
	Unchanged      int64  `json:"unchanged"`
	Pruned         int64  `json:"pruned"`
	Skipped        int64  `json:"skipped"`
	BytesRead      int64  `json:"bytes_read"`
	TotalDiskFiles int64  `json:"total_disk_files"`
	LogicalBytes   int64  `json:"logical_bytes"`
	ObjectCount    int64  `json:"object_count"`
}

// FileAction describes what IndexSingleFile did for one relative key.
type FileAction string

const (
	FileActionAdded     FileAction = "added"
	FileActionModified  FileAction = "modified"
	FileActionUnchanged FileAction = "unchanged"
	FileActionMissing   FileAction = "missing"
	FileActionSkipped   FileAction = "skipped"
)

// SingleFileResult reports the outcome of indexing a single filetree key.
type SingleFileResult struct {
	Action    FileAction `json:"action"`
	Size      int64      `json:"size"`
	BytesRead int64      `json:"bytes_read"`
}

type bucketMetaRow struct {
	ID          int64  `db:"id"`
	StorageType string `db:"storage_type"`
}

type trackedObjectRow struct {
	ID          int64      `db:"id"`
	Key         string     `db:"key"`
	Size        int64      `db:"size"`
	FileMtimeNs *int64     `db:"file_mtime_ns"`
	CorruptedAt *time.Time `db:"corrupted_at"`
}

type hashedCandidate struct {
	Key         string
	Size        int64
	MtimeNs     int64
	MD5Hex      string
	SHA256Hex   string
	ContentType string
	PreExisting *trackedObjectRow
}

type missingCandidate struct {
	ID          int64
	Size        int64
	FileMtimeNs *int64
}

type bucketTotalsRow struct {
	ObjectCount int64 `db:"object_count"`
	ObjectBytes int64 `db:"object_bytes"`
}

// DryRun walks the filetree bucket directory using stat-only checks (no file
// reads/hashing, no SQLite mutations) and compares regular files on disk against
// tracked SQLite objects by size, file_mtime_ns, and corrupted_at.
func DryRun(ctx context.Context, dirs layout.Dirs, bucketName string, prune bool) (DryRunResult, error) {
	if err := ctx.Err(); err != nil {
		return DryRunResult{}, err
	}
	if !naming.ValidBucketName(bucketName) {
		return DryRunResult{}, storage.ErrInvalidBucketName
	}

	bkt, err := selectFiletreeBucket(ctx, bucketName)
	if err != nil {
		return DryRunResult{}, err
	}

	tracked, err := loadAllTrackedObjects(ctx, bkt.ID)
	if err != nil {
		return DryRunResult{}, err
	}

	res := DryRunResult{
		Bucket: bucketName,
		Prune:  prune,
	}

	root, err := openBucketRoot(dirs.BucketsDir, bucketName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			res.Missing = int64(len(tracked))
			return res, nil
		}
		return DryRunResult{}, err
	}
	defer func() { _ = root.Close() }()

	seen := make(map[string]struct{}, len(tracked))
	err = walkRegularFiles(ctx, root, func(key string, info os.FileInfo) error {
		seen[key] = struct{}{}
		res.TotalDiskFiles++
		res.TotalDiskBytes += info.Size()

		existing, ok := tracked[key]
		if !ok {
			res.Added++
			return nil
		}
		if !objectMatchesStat(existing, info.Size(), info.ModTime().UTC().UnixNano()) {
			res.Modified++
		}
		return nil
	})
	if err != nil {
		return DryRunResult{}, fmt.Errorf("dry-run walk bucket %q: %w", bucketName, err)
	}

	for key := range tracked {
		if _, ok := seen[key]; !ok {
			res.Missing++
		}
	}
	return res, nil
}

// ListCandidateKeys discovers all valid, non-symlink, non-.snowy regular files
// inside buckets/{bucketName} via os.Root + filetree.SafePath, returned in
// deterministic lexical order.
func ListCandidateKeys(ctx context.Context, dirs layout.Dirs, bucketName string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := openBucketRoot(dirs.BucketsDir, bucketName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, nil
		}
		return nil, err
	}
	defer func() { _ = root.Close() }()

	keys := make([]string, 0)
	err = walkRegularFiles(ctx, root, func(key string, _ os.FileInfo) error {
		keys = append(keys, key)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list candidate keys for bucket %q: %w", bucketName, err)
	}

	slices.Sort(keys)
	return keys, nil
}

var errPageLimitReached = errors.New("scan page limit reached")

// ListCandidateKeysPage enumerates up to limit valid, non-symlink, non-.snowy regular
// files in buckets/{bucketName} strictly after afterKey in exact ASCII key order,
// pruning subtrees <= afterKey without opening them. hasMore reports whether at least
// one additional key exists after the returned page.
func ListCandidateKeysPage(
	ctx context.Context,
	dirs layout.Dirs,
	bucketName, afterKey string,
	limit int,
) ([]string, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if limit <= 0 {
		return []string{}, false, nil
	}

	root, err := openBucketRoot(dirs.BucketsDir, bucketName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = root.Close() }()

	keys := make([]string, 0, min(limit, DefaultBatchSize))
	err = walkKeysPageDir(ctx, root, "", afterKey, limit, &keys)
	if err != nil {
		if errors.Is(err, errPageLimitReached) {
			return keys[:limit], true, nil
		}
		return nil, false, fmt.Errorf("list candidate keys page for bucket %q: %w", bucketName, err)
	}
	return keys, false, nil
}

type sortedPageEntry struct {
	name    string
	sortKey string
	isDir   bool
}

func walkKeysPageDir(
	ctx context.Context,
	root *os.Root,
	dirRel, afterKey string,
	limit int,
	keys *[]string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	openPath := "."
	dirPrefix := ""
	if dirRel != "" {
		openPath = dirRel
		dirPrefix = dirRel + "/"
	}

	entries, err := readRootDirEntries(root, openPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	sorted := sortDirEntriesForKeyOrder(root, dirPrefix, entries)
	for _, entry := range sorted {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel := dirPrefix + entry.name
		if entry.isDir {
			subPrefix := rel + "/"
			if !shouldDescendDir(subPrefix, afterKey) {
				continue
			}
			if err := walkKeysPageDir(ctx, root, rel, afterKey, limit, keys); err != nil {
				return err
			}
			continue
		}

		safeKey, keyErr := filetree.SafePath(rel)
		if keyErr != nil || (afterKey != "" && safeKey <= afterKey) {
			continue
		}
		*keys = append(*keys, safeKey)
		if len(*keys) > limit {
			return errPageLimitReached
		}
	}
	return nil
}

func sortDirEntriesForKeyOrder(root *os.Root, dirPrefix string, entries []os.DirEntry) []sortedPageEntry {
	out := make([]sortedPageEntry, 0, len(entries))
	for _, d := range entries {
		name := d.Name()
		if strings.HasPrefix(name, ".snowy") {
			continue
		}
		rel := dirPrefix + name
		info, err := root.Lstat(rel)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.IsDir() {
			out = append(out, sortedPageEntry{name: name, sortKey: name + "/", isDir: true})
			continue
		}
		if info.Mode().IsRegular() {
			out = append(out, sortedPageEntry{name: name, sortKey: name, isDir: false})
		}
	}
	slices.SortFunc(out, func(a, b sortedPageEntry) int {
		return cmp.Compare(a.sortKey, b.sortKey)
	})
	return out
}

func shouldDescendDir(subPrefix, afterKey string) bool {
	if afterKey == "" {
		return true
	}
	return strings.HasPrefix(afterKey, subPrefix) || subPrefix > afterKey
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

// ProcessBatch inspects keys on disk, hashes any new, modified, or previously
// corrupted files OUTSIDE WriterGate, and commits SQLite object upserts plus
// incremental bucket counter deltas inside WriterGate without enforcing bucket
// quota ceilings on out-of-band files.
func ProcessBatch(
	ctx context.Context,
	dirs layout.Dirs,
	gate *sqlitex.WriterGate,
	bucketID int64,
	bucketName string,
	keys []string,
) (BatchResult, error) {
	if err := ctx.Err(); err != nil {
		return BatchResult{}, err
	}
	if len(keys) == 0 {
		return BatchResult{}, nil
	}

	root, err := openBucketRoot(dirs.BucketsDir, bucketName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BatchResult{Skipped: int64(len(keys))}, nil
		}
		return BatchResult{}, err
	}
	defer func() { _ = root.Close() }()

	safeKeys, invalidCount := sanitizeAndDedupKeys(keys)
	res := BatchResult{Skipped: invalidCount}
	if len(safeKeys) == 0 {
		return res, nil
	}

	tracked, err := loadTrackedObjectsForKeys(ctx, bucketID, safeKeys)
	if err != nil {
		return BatchResult{}, err
	}

	prepared, prepUnchanged, prepSkipped, bytesRead, err := hashChangedCandidates(ctx, root, safeKeys, tracked)
	if err != nil {
		return BatchResult{}, err
	}
	res.Unchanged += prepUnchanged
	res.Skipped += prepSkipped
	res.BytesRead += bytesRead

	if len(prepared) == 0 {
		return res, nil
	}

	commitRes, err := commitHashedCandidates(ctx, gate, bucketID, prepared)
	if err != nil {
		return BatchResult{}, err
	}
	res.Added += commitRes.Added
	res.Modified += commitRes.Modified
	res.Unchanged += commitRes.Unchanged
	res.Skipped += commitRes.Skipped
	return res, nil
}

// PruneMissing removes tracked SQLite object rows in bucketID whose underlying
// regular file is no longer present on disk, performing all filesystem stat
// checks OUTSIDE WriterGate and batched optimistic deletes INSIDE WriterGate.
func PruneMissing(
	ctx context.Context,
	dirs layout.Dirs,
	gate *sqlitex.WriterGate,
	bucketID int64,
	bucketName string,
) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	root, err := openBucketRoot(dirs.BucketsDir, bucketName)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if root != nil {
		defer func() { _ = root.Close() }()
	}

	missing, err := findMissingTrackedObjects(ctx, root, bucketID)
	if err != nil {
		return 0, err
	}
	if len(missing) == 0 {
		return 0, nil
	}

	return deleteMissingCandidates(ctx, gate, bucketID, missing)
}

// ReconcileBucketCounters recomputes exact logical_bytes (live objects plus
// staged multipart bytes) and object_count for bucketID, clears dirty_scan = 0,
// and updates last_scanned_at inside WriterGate.
func ReconcileBucketCounters(ctx context.Context, gate *sqlitex.WriterGate, bucketID int64) (BucketCounters, error) {
	if err := ctx.Err(); err != nil {
		return BucketCounters{}, err
	}
	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (BucketCounters, error) {
		totals, err := db.SelectOne[bucketTotalsRow](txCtx, `
			SELECT COUNT(*) AS object_count, COALESCE(SUM(size), 0) AS object_bytes
			FROM objects
			WHERE bucket_id = ? AND is_latest = 1
		`, bucketID)
		if err != nil {
			return BucketCounters{}, fmt.Errorf("reconcile bucket %d object totals: %w", bucketID, err)
		}

		stagedBytes, err := db.SelectOne[int64](txCtx, `
			SELECT COALESCE(SUM(staged_bytes), 0)
			FROM multipart_uploads
			WHERE bucket_id = ?
		`, bucketID)
		if err != nil {
			return BucketCounters{}, fmt.Errorf("reconcile bucket %d staged bytes: %w", bucketID, err)
		}

		logicalBytes := totals.ObjectBytes + stagedBytes
		now := nowUTC(txCtx)
		execRes, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = ?, object_count = ?, dirty_scan = 0, last_scanned_at = ?, updated_at = ?
			WHERE id = ?
		`, logicalBytes, totals.ObjectCount, now, now, bucketID)
		if err != nil {
			return BucketCounters{}, fmt.Errorf("reconcile bucket %d counters: %w", bucketID, err)
		}
		if affected, _ := execRes.RowsAffected(); affected == 0 {
			return BucketCounters{}, storage.ErrNoSuchBucket
		}

		return BucketCounters{
			LogicalBytes: logicalBytes,
			ObjectCount:  totals.ObjectCount,
		}, nil
	})
}

// IndexSingleFile indexes or updates a single filetree key by hashing outside
// WriterGate (skipping re-hash when size, file_mtime_ns match and corrupted_at
// is NULL) and committing the object upsert + bucket counter delta inside WriterGate.
func IndexSingleFile(
	ctx context.Context,
	dirs layout.Dirs,
	gate *sqlitex.WriterGate,
	bucketID int64,
	bucketName, relKey string,
) (SingleFileResult, error) {
	if err := ctx.Err(); err != nil {
		return SingleFileResult{}, err
	}
	safeKey, err := filetree.SafePath(relKey)
	if err != nil {
		return SingleFileResult{Action: FileActionSkipped}, nil
	}

	root, err := openBucketRoot(dirs.BucketsDir, bucketName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SingleFileResult{Action: FileActionMissing}, nil
		}
		return SingleFileResult{}, err
	}
	defer func() { _ = root.Close() }()

	linfo, isSym, err := lstatNoSymlinkPath(root, safeKey)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SingleFileResult{Action: FileActionMissing}, nil
		}
		return SingleFileResult{}, fmt.Errorf("lstat %s/%s: %w", bucketName, safeKey, err)
	}
	if isSym || !linfo.Mode().IsRegular() {
		return SingleFileResult{Action: FileActionSkipped}, nil
	}

	existing, err := selectTrackedObjectOptional(ctx, bucketID, safeKey)
	if err != nil {
		return SingleFileResult{}, err
	}
	mtimeNs := linfo.ModTime().UTC().UnixNano()
	if existing != nil && objectMatchesStat(*existing, linfo.Size(), mtimeNs) {
		return SingleFileResult{Action: FileActionUnchanged, Size: linfo.Size()}, nil
	}

	candidate, status, bytesRead, err := hashCandidateUnderRoot(ctx, root, safeKey)
	if err != nil {
		return SingleFileResult{}, err
	}
	if status != FileActionAdded {
		return SingleFileResult{Action: status, BytesRead: bytesRead}, nil
	}

	candidate.PreExisting = existing
	commitRes, err := commitHashedCandidates(ctx, gate, bucketID, []hashedCandidate{candidate})
	if err != nil {
		return SingleFileResult{}, err
	}
	action := FileActionUnchanged
	switch {
	case commitRes.Added > 0:
		action = FileActionAdded
	case commitRes.Modified > 0:
		action = FileActionModified
	case commitRes.Skipped > 0:
		action = FileActionSkipped
	}
	return SingleFileResult{
		Action:    action,
		Size:      candidate.Size,
		BytesRead: bytesRead,
	}, nil
}

// DeleteSingleFile removes a single tracked object key from SQLite and adjusts
// bucket logical_bytes and object_count atomically inside WriterGate.
func DeleteSingleFile(ctx context.Context, gate *sqlitex.WriterGate, bucketID int64, relKey string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	safeKey, err := filetree.SafePath(relKey)
	if err != nil {
		return false, nil
	}

	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (bool, error) {
		existing, err := selectTrackedObjectOptional(txCtx, bucketID, safeKey)
		if err != nil {
			return false, err
		}
		if existing == nil {
			return false, nil
		}
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ? AND bucket_id = ?", existing.ID, bucketID); err != nil {
			return false, fmt.Errorf("delete tracked object %q: %w", safeKey, err)
		}
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = MAX(0, logical_bytes - ?),
			    object_count = MAX(0, object_count - 1),
			    updated_at = ?
			WHERE id = ?
		`, existing.Size, nowUTC(txCtx), bucketID); err != nil {
			return false, fmt.Errorf("adjust bucket %d counters after delete: %w", bucketID, err)
		}
		return true, nil
	})
}

// DeletePath removes any tracked object matching relKey exactly OR nested
// underneath relKey + "/" (handling removed or renamed directories cleanly),
// adjusting bucket logical_bytes and object_count atomically inside WriterGate.
func DeletePath(ctx context.Context, gate *sqlitex.WriterGate, bucketID int64, relKey string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	safeKey, err := filetree.SafePath(relKey)
	if err != nil {
		return 0, nil
	}

	prefix := safeKey + "/"
	upper, hasUpper := storage.PrefixUpperBound(prefix)

	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (int64, error) {
		var (
			totals bucketTotalsRow
			selErr error
		)
		if hasUpper {
			totals, selErr = db.SelectOne[bucketTotalsRow](txCtx, `
				SELECT COUNT(*) AS object_count, COALESCE(SUM(size), 0) AS object_bytes
				FROM objects
				WHERE bucket_id = ? AND is_latest = 1
				  AND (key = ? COLLATE BINARY OR (key >= ? COLLATE BINARY AND key < ? COLLATE BINARY))
			`, bucketID, safeKey, prefix, upper)
		} else {
			totals, selErr = db.SelectOne[bucketTotalsRow](txCtx, `
				SELECT COUNT(*) AS object_count, COALESCE(SUM(size), 0) AS object_bytes
				FROM objects
				WHERE bucket_id = ? AND is_latest = 1
				  AND (key = ? COLLATE BINARY OR key >= ? COLLATE BINARY)
			`, bucketID, safeKey, prefix)
		}
		if selErr != nil {
			return 0, fmt.Errorf("count tracked objects under %q: %w", safeKey, selErr)
		}
		if totals.ObjectCount == 0 {
			return 0, nil
		}

		var delErr error
		if hasUpper {
			_, delErr = db.Exec(txCtx, `
				DELETE FROM objects
				WHERE bucket_id = ? AND is_latest = 1
				  AND (key = ? COLLATE BINARY OR (key >= ? COLLATE BINARY AND key < ? COLLATE BINARY))
			`, bucketID, safeKey, prefix, upper)
		} else {
			_, delErr = db.Exec(txCtx, `
				DELETE FROM objects
				WHERE bucket_id = ? AND is_latest = 1
				  AND (key = ? COLLATE BINARY OR key >= ? COLLATE BINARY)
			`, bucketID, safeKey, prefix)
		}
		if delErr != nil {
			return 0, fmt.Errorf("delete tracked objects under %q: %w", safeKey, delErr)
		}

		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = MAX(0, logical_bytes - ?),
			    object_count = MAX(0, object_count - ?),
			    updated_at = ?
			WHERE id = ?
		`, totals.ObjectBytes, totals.ObjectCount, nowUTC(txCtx), bucketID); err != nil {
			return 0, fmt.Errorf("adjust bucket %d counters after path delete: %w", bucketID, err)
		}
		return totals.ObjectCount, nil
	})
}

// MarkBucketDirty sets buckets.dirty_scan = 1 for bucketID inside WriterGate.
func MarkBucketDirty(ctx context.Context, gate *sqlitex.WriterGate, bucketID int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return gate.Write(ctx, func(txCtx context.Context) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET dirty_scan = 1, updated_at = ? WHERE id = ?", nowUTC(txCtx), bucketID)
		return err
	})
}

// ScanBucket runs a complete synchronous chunked scan (list, process batches,
// optional prune, and counter reconciliation), useful for watcher catch-up scans.
func ScanBucket(
	ctx context.Context,
	dirs layout.Dirs,
	gate *sqlitex.WriterGate,
	bucketID int64,
	bucketName string,
	prune bool,
) (ScanResult, error) {
	res := ScanResult{
		Bucket: bucketName,
		Prune:  prune,
	}

	var cursor string
	for {
		keys, hasMore, err := ListCandidateKeysPage(ctx, dirs, bucketName, cursor, DefaultBatchSize)
		if err != nil {
			return ScanResult{}, err
		}
		if len(keys) > 0 {
			res.TotalDiskFiles += int64(len(keys))
			batch, err := ProcessBatch(ctx, dirs, gate, bucketID, bucketName, keys)
			if err != nil {
				return ScanResult{}, err
			}
			res.Added += batch.Added
			res.Modified += batch.Modified
			res.Unchanged += batch.Unchanged
			res.Skipped += batch.Skipped
			res.BytesRead += batch.BytesRead
			cursor = keys[len(keys)-1]
		}
		if !hasMore {
			break
		}
	}

	if prune {
		pruned, err := PruneMissing(ctx, dirs, gate, bucketID, bucketName)
		if err != nil {
			return ScanResult{}, err
		}
		res.Pruned = pruned
	}

	counters, err := ReconcileBucketCounters(ctx, gate, bucketID)
	if err != nil {
		return ScanResult{}, err
	}
	res.LogicalBytes = counters.LogicalBytes
	res.ObjectCount = counters.ObjectCount
	return res, nil
}

func openBucketRoot(bucketsDir, bucketName string) (*os.Root, error) {
	if !naming.ValidBucketName(bucketName) {
		return nil, storage.ErrInvalidBucketName
	}
	if strings.TrimSpace(bucketsDir) == "" {
		return nil, errors.New("filetreescan: buckets directory is not configured")
	}

	parentRoot, err := os.OpenRoot(bucketsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("open buckets dir: %w", err)
	}
	defer func() { _ = parentRoot.Close() }()

	info, err := parentRoot.Lstat(bucketName)
	if err != nil {
		return nil, fmt.Errorf("stat bucket root %q: %w", bucketName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: bucket root %q is not a regular directory", storage.ErrConflict, bucketName)
	}

	root, err := parentRoot.OpenRoot(bucketName)
	if err != nil {
		return nil, fmt.Errorf("open bucket root %q: %w", bucketName, err)
	}
	return root, nil
}

func walkRegularFiles(ctx context.Context, root *os.Root, visit func(key string, info os.FileInfo) error) error {
	return fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".snowy") {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}

		key, keyErr := filetree.SafePath(rel)
		if keyErr != nil {
			return nil
		}
		info, statErr := root.Lstat(key)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return nil
			}
			return statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil
		}
		return visit(key, info)
	})
}

func sanitizeAndDedupKeys(rawKeys []string) ([]string, int64) {
	seen := make(map[string]struct{}, len(rawKeys))
	out := make([]string, 0, len(rawKeys))
	var invalid int64
	for _, raw := range rawKeys {
		key, err := filetree.SafePath(raw)
		if err != nil {
			invalid++
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out, invalid
}

func hashChangedCandidates(
	ctx context.Context,
	root *os.Root,
	keys []string,
	tracked map[string]trackedObjectRow,
) ([]hashedCandidate, int64, int64, int64, error) {
	var (
		prepared  []hashedCandidate
		unchanged int64
		skipped   int64
		bytesRead int64
	)

	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return nil, unchanged, skipped, bytesRead, err
		}
		linfo, isSym, err := lstatNoSymlinkPath(root, key)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				skipped++
				continue
			}
			return nil, unchanged, skipped, bytesRead, fmt.Errorf("lstat %q: %w", key, err)
		}
		if isSym || !linfo.Mode().IsRegular() {
			skipped++
			continue
		}

		mtimeNs := linfo.ModTime().UTC().UnixNano()
		existing, hasExisting := tracked[key]
		if hasExisting && objectMatchesStat(existing, linfo.Size(), mtimeNs) {
			unchanged++
			continue
		}

		candidate, status, n, err := hashCandidateUnderRoot(ctx, root, key)
		bytesRead += n
		if err != nil {
			return nil, unchanged, skipped, bytesRead, err
		}
		if status != FileActionAdded {
			skipped++
			continue
		}
		if hasExisting {
			pre := existing
			candidate.PreExisting = &pre
		}
		prepared = append(prepared, candidate)
	}

	return prepared, unchanged, skipped, bytesRead, nil
}

func hashCandidateUnderRoot(ctx context.Context, root *os.Root, key string) (hashedCandidate, FileAction, int64, error) {
	var totalRead int64
	for range maxHashAttempts {
		if err := ctx.Err(); err != nil {
			return hashedCandidate{}, FileActionSkipped, totalRead, err
		}
		candidate, status, n, retry, err := hashCandidateOnce(ctx, root, key)
		totalRead += n
		if err != nil || !retry {
			return candidate, status, totalRead, err
		}
	}
	return hashedCandidate{}, FileActionSkipped, totalRead, nil
}

func hashCandidateOnce(ctx context.Context, root *os.Root, key string) (hashedCandidate, FileAction, int64, bool, error) {
	return hashCandidateOnceHooked(ctx, root, key, nil)
}

func hashCandidateOnceHooked(ctx context.Context, root *os.Root, key string, afterHash func()) (hashedCandidate, FileAction, int64, bool, error) {
	prePathInfo, isSym, err := lstatNoSymlinkPath(root, key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return hashedCandidate{}, FileActionMissing, 0, false, nil
		}
		return hashedCandidate{}, FileActionSkipped, 0, false, fmt.Errorf("pre-lstat %q: %w", key, err)
	}
	if isSym || !prePathInfo.Mode().IsRegular() {
		return hashedCandidate{}, FileActionSkipped, 0, false, nil
	}

	f, err := root.Open(key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return hashedCandidate{}, FileActionMissing, 0, false, nil
		}
		return hashedCandidate{}, FileActionSkipped, 0, false, fmt.Errorf("open %q: %w", key, err)
	}
	defer func() { _ = f.Close() }()

	preInfo, err := f.Stat()
	if err != nil {
		return hashedCandidate{}, FileActionSkipped, 0, false, fmt.Errorf("stat %q: %w", key, err)
	}
	if !preInfo.Mode().IsRegular() {
		return hashedCandidate{}, FileActionSkipped, 0, false, nil
	}
	if !os.SameFile(prePathInfo, preInfo) {
		return hashedCandidate{}, FileActionSkipped, 0, true, nil
	}
	preSize := preInfo.Size()
	preMtime := preInfo.ModTime().UTC().UnixNano()

	written, md5Hex, sha256Hex, err := hashReader(ctx, f)
	if err != nil {
		return hashedCandidate{}, FileActionSkipped, written, false, err
	}
	if afterHash != nil {
		afterHash()
	}

	postInfo, err := f.Stat()
	if err != nil {
		return hashedCandidate{}, FileActionSkipped, written, false, fmt.Errorf("post-stat %q: %w", key, err)
	}
	postSize := postInfo.Size()
	postMtime := postInfo.ModTime().UTC().UnixNano()
	if written != preSize || written != postSize || preMtime != postMtime {
		return hashedCandidate{}, FileActionSkipped, written, true, nil
	}

	// Re-check every path component and verify inode identity (os.SameFile) so an unlinked FD,
	// symlink swap, or atomic rename replacement with identical size/mtime cannot commit stale data.
	pathInfo, isSym, err := lstatNoSymlinkPath(root, key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return hashedCandidate{}, FileActionMissing, written, false, nil
		}
		return hashedCandidate{}, FileActionSkipped, written, false, fmt.Errorf("post-lstat %q: %w", key, err)
	}
	if isSym || !pathInfo.Mode().IsRegular() {
		return hashedCandidate{}, FileActionSkipped, written, false, nil
	}
	if !os.SameFile(preInfo, pathInfo) || pathInfo.Size() != written || pathInfo.ModTime().UTC().UnixNano() != postMtime {
		return hashedCandidate{}, FileActionSkipped, written, true, nil
	}

	return hashedCandidate{
		Key:         key,
		Size:        written,
		MtimeNs:     postMtime,
		MD5Hex:      md5Hex,
		SHA256Hex:   sha256Hex,
		ContentType: inferContentType(key),
	}, FileActionAdded, written, false, nil
}

func hashReader(ctx context.Context, r io.Reader) (int64, string, string, error) {
	md5Hash := md5.New() // #nosec G401 -- S3 ETag specification requires MD5
	shaHash := sha256.New()
	buf := make([]byte, hashReadChunkSize)
	var total int64

	for {
		if err := ctx.Err(); err != nil {
			return total, "", "", err
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			_, _ = md5Hash.Write(buf[:n])
			_, _ = shaHash.Write(buf[:n])
			total += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			return total, hex.EncodeToString(md5Hash.Sum(nil)), hex.EncodeToString(shaHash.Sum(nil)), nil
		}
		if readErr != nil {
			return total, "", "", readErr
		}
	}
}

func commitHashedCandidates(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	bucketID int64,
	items []hashedCandidate,
) (BatchResult, error) {
	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (BatchResult, error) {
		if err := ensureFiletreeBucketExistsTx(txCtx, bucketID); err != nil {
			return BatchResult{}, err
		}

		var (
			res        BatchResult
			byteDelta  int64
			countDelta int64
			now        = nowUTC(txCtx)
		)

		for _, item := range items {
			existing, err := selectTrackedObjectOptional(txCtx, bucketID, item.Key)
			if err != nil {
				return BatchResult{}, err
			}
			if trackedRowChangedConcurrently(item.PreExisting, existing) {
				res.Skipped++
				continue
			}
			if existing != nil {
				if objectMatchesStat(*existing, item.Size, item.MtimeNs) {
					res.Unchanged++
					continue
				}
				if _, err := db.Exec(txCtx, `
					UPDATE objects
					SET is_latest = 1, size = ?, etag = ?, sha256 = ?, file_mtime_ns = ?,
					    checksum_algorithm = NULL, checksum_type = NULL, checksum_value = NULL,
					    corrupted_at = NULL, last_verified_at = ?, updated_at = ?
					WHERE id = ?
				`, item.Size, item.MD5Hex, item.SHA256Hex, item.MtimeNs, now, now, existing.ID); err != nil {
					return BatchResult{}, fmt.Errorf("update scanned object %q: %w", item.Key, err)
				}
				if _, err := db.Exec(txCtx, `DELETE FROM object_parts WHERE object_id = ?`, existing.ID); err != nil {
					return BatchResult{}, fmt.Errorf("clear stale object_parts for scanned object %q: %w", item.Key, err)
				}
				byteDelta += item.Size - existing.Size
				res.Modified++
				continue
			}

			if _, err := db.Exec(txCtx, `
				INSERT INTO objects (
					bucket_id, key, version_id, is_latest, size, etag, sha256,
					content_type, user_metadata, file_mtime_ns, corrupted_at,
					last_verified_at, created_at, updated_at
				) VALUES (?, ?, 'null', 1, ?, ?, ?, ?, '{}', ?, NULL, ?, ?, ?)
			`, bucketID, item.Key, item.Size, item.MD5Hex, item.SHA256Hex, item.ContentType, item.MtimeNs, now, now, now); err != nil {
				return BatchResult{}, fmt.Errorf("insert scanned object %q: %w", item.Key, err)
			}
			byteDelta += item.Size
			countDelta++
			res.Added++
		}

		if byteDelta != 0 || countDelta != 0 {
			if _, err := db.Exec(txCtx, `
				UPDATE buckets
				SET logical_bytes = MAX(0, logical_bytes + ?),
				    object_count = MAX(0, object_count + ?),
				    updated_at = ?
				WHERE id = ?
			`, byteDelta, countDelta, now, bucketID); err != nil {
				return BatchResult{}, fmt.Errorf("update bucket %d counters during scan: %w", bucketID, err)
			}
		}

		return res, nil
	})
}

func trackedRowChangedConcurrently(pre, cur *trackedObjectRow) bool {
	if pre == nil {
		return cur != nil
	}
	if cur == nil {
		return true
	}
	if cur.ID != pre.ID || cur.Size != pre.Size || !sameInt64Ptr(cur.FileMtimeNs, pre.FileMtimeNs) {
		return true
	}
	if pre.CorruptedAt != nil && cur.CorruptedAt == nil {
		return true
	}
	return false
}

func sameInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func findMissingTrackedObjects(ctx context.Context, root *os.Root, bucketID int64) ([]missingCandidate, error) {
	var (
		missing []missingCandidate
		afterID int64
	)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rows, err := db.Select[trackedObjectRow](ctx, `
			SELECT id, key, size, file_mtime_ns, corrupted_at
			FROM objects
			WHERE bucket_id = ? AND is_latest = 1 AND id > ?
			ORDER BY id ASC
			LIMIT ?
		`, bucketID, afterID, sqlSelectChunk)
		if err != nil {
			return nil, fmt.Errorf("load tracked objects for prune: %w", err)
		}
		if len(rows) == 0 {
			return missing, nil
		}

		for _, row := range rows {
			afterID = row.ID
			isMissing, err := isTrackedObjectMissingOnDisk(root, row.Key)
			if err != nil {
				return nil, err
			}
			if isMissing {
				missing = append(missing, missingCandidate{
					ID:          row.ID,
					Size:        row.Size,
					FileMtimeNs: row.FileMtimeNs,
				})
			}
		}
		if len(rows) < sqlSelectChunk {
			return missing, nil
		}
	}
}

func isTrackedObjectMissingOnDisk(root *os.Root, rawKey string) (bool, error) {
	if root == nil {
		return true, nil
	}
	key, err := filetree.SafePath(rawKey)
	if err != nil {
		return true, nil
	}
	info, isSym, err := lstatNoSymlinkPath(root, key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, fmt.Errorf("lstat tracked key %q during prune: %w", key, err)
	}
	if isSym || !info.Mode().IsRegular() {
		return true, nil
	}
	return false, nil
}

// lstatNoSymlinkPath calls root.Lstat on every prefix component of safeKey so a
// symlink in an intermediate directory is detected just like a leaf symlink.
func lstatNoSymlinkPath(root *os.Root, safeKey string) (os.FileInfo, bool, error) {
	parts := strings.Split(safeKey, "/")
	cur := ""
	var leaf os.FileInfo
	for i, part := range parts {
		if i == 0 {
			cur = part
		} else {
			cur += "/" + part
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				return nil, false, os.ErrNotExist
			}
			return nil, false, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return info, true, nil
		}
		if i < len(parts)-1 && !info.IsDir() {
			return nil, false, os.ErrNotExist
		}
		leaf = info
	}
	return leaf, false, nil
}

func deleteMissingCandidates(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	bucketID int64,
	missing []missingCandidate,
) (int64, error) {
	var totalPruned int64
	for start := 0; start < len(missing); start += sqlDeleteChunk {
		end := min(start+sqlDeleteChunk, len(missing))
		batch := missing[start:end]

		pruned, err := sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (int64, error) {
			var (
				batchPruned int64
				freedBytes  int64
			)
			for _, m := range batch {
				var mtimeArg any
				if m.FileMtimeNs != nil {
					mtimeArg = *m.FileMtimeNs
				}
				res, err := db.Exec(txCtx, `
					DELETE FROM objects
					WHERE id = ? AND bucket_id = ? AND size = ? AND file_mtime_ns IS ?
				`, m.ID, bucketID, m.Size, mtimeArg)
				if err != nil {
					return 0, fmt.Errorf("prune missing object id %d: %w", m.ID, err)
				}
				if affected, _ := res.RowsAffected(); affected > 0 {
					batchPruned += affected
					freedBytes += m.Size
				}
			}
			if batchPruned > 0 {
				if _, err := db.Exec(txCtx, `
					UPDATE buckets
					SET logical_bytes = MAX(0, logical_bytes - ?),
					    object_count = MAX(0, object_count - ?),
					    updated_at = ?
					WHERE id = ?
				`, freedBytes, batchPruned, nowUTC(txCtx), bucketID); err != nil {
					return 0, fmt.Errorf("adjust bucket %d counters during prune: %w", bucketID, err)
				}
			}
			return batchPruned, nil
		})
		if err != nil {
			return totalPruned, err
		}
		totalPruned += pruned
	}
	return totalPruned, nil
}

func ensureFiletreeBucketExistsTx(ctx context.Context, bucketID int64) error {
	storageType, err := db.SelectOne[string](ctx, "SELECT storage_type FROM buckets WHERE id = ?", bucketID)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.ErrNoSuchBucket
		}
		return fmt.Errorf("lookup bucket id %d: %w", bucketID, err)
	}
	if storage.StorageType(storageType) != storage.StorageFiletree {
		return fmt.Errorf("%w: bucket id %d is %q, not filetree", storage.ErrConflict, bucketID, storageType)
	}
	return nil
}

func selectFiletreeBucket(ctx context.Context, bucketName string) (bucketMetaRow, error) {
	bkt, err := db.SelectOne[bucketMetaRow](ctx, `
		SELECT id, storage_type
		FROM buckets
		WHERE name = ?
	`, bucketName)
	if err != nil {
		if db.IsNotFound(err) {
			return bucketMetaRow{}, storage.ErrNoSuchBucket
		}
		return bucketMetaRow{}, fmt.Errorf("lookup bucket %q: %w", bucketName, err)
	}
	if storage.StorageType(bkt.StorageType) != storage.StorageFiletree {
		return bucketMetaRow{}, fmt.Errorf("%w: bucket %q is %q, not filetree", storage.ErrConflict, bucketName, bkt.StorageType)
	}
	return bkt, nil
}

func loadAllTrackedObjects(ctx context.Context, bucketID int64) (map[string]trackedObjectRow, error) {
	rows, err := db.Select[trackedObjectRow](ctx, `
		SELECT id, key, size, file_mtime_ns, corrupted_at
		FROM objects
		WHERE bucket_id = ? AND is_latest = 1
	`, bucketID)
	if err != nil {
		return nil, fmt.Errorf("load tracked objects for bucket %d: %w", bucketID, err)
	}
	out := make(map[string]trackedObjectRow, len(rows))
	for _, r := range rows {
		out[r.Key] = r
	}
	return out, nil
}

func loadTrackedObjectsForKeys(ctx context.Context, bucketID int64, keys []string) (map[string]trackedObjectRow, error) {
	out := make(map[string]trackedObjectRow, len(keys))
	for start := 0; start < len(keys); start += sqlSelectChunk {
		end := min(start+sqlSelectChunk, len(keys))
		chunk := keys[start:end]

		rows, err := db.Table("objects").
			Where("bucket_id", "=", bucketID).
			Where("is_latest", "=", 1).
			WhereIn("key", chunk).
			Select("id", "key", "size", "file_mtime_ns", "corrupted_at").
			Get[trackedObjectRow](ctx)
		if err != nil {
			return nil, fmt.Errorf("load batch tracked objects for bucket %d: %w", bucketID, err)
		}
		for _, r := range rows {
			out[r.Key] = r
		}
	}
	return out, nil
}

func selectTrackedObjectOptional(ctx context.Context, bucketID int64, key string) (*trackedObjectRow, error) {
	row, err := db.SelectOne[trackedObjectRow](ctx, `
		SELECT id, key, size, file_mtime_ns, corrupted_at
		FROM objects
		WHERE bucket_id = ? AND key = ? AND version_id = 'null'
	`, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("select tracked object %q: %w", key, err)
	}
	return &row, nil
}

func objectMatchesStat(row trackedObjectRow, size, mtimeNs int64) bool {
	return row.CorruptedAt == nil &&
		row.Size == size &&
		row.FileMtimeNs != nil &&
		*row.FileMtimeNs == mtimeNs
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

func nowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}
