package filetree

import (
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

const (
	defaultMultipartTTL = 7 * 24 * time.Hour
	maxListLimit        = 1000
	listBatchSize       = 1000
)

// Backend is an alias for FiletreeBackend.
type Backend = FiletreeBackend

// Config configures FiletreeBackend.
type Config struct {
	Dirs         layout.Dirs
	Gate         *sqlitex.WriterGate
	Quota        *quota.Manager
	Logger       *slog.Logger
	DevMode      bool
	MultipartTTL time.Duration
	// MinMultipartPartSize overrides storage.MinMultipartPartSize when > 0 (test-only; never expose via CLI flags or env vars).
	MinMultipartPartSize int64
}

// FiletreeBackend stores objects as plain POSIX files inside buckets/{bucket}/
// contained by Go os.Root handles, with per-bucket .snowy-staging/ staging.
type FiletreeBackend struct {
	dirs                 layout.Dirs
	gate                 *sqlitex.WriterGate
	quota                *quota.Manager
	logger               *slog.Logger
	devMode              bool
	multipartTTL         time.Duration
	minMultipartPartSize int64

	keyLock    keyedLocker[keyLockID]
	uploadLock keyedLocker[string]
	dirMu      sync.Mutex

	// Optional hooks for unit tests exercising rollback and dirty_scan fallback.
	testBeforeRenameCommit func(ctx context.Context) error
	testFailReverseRename  bool
}

var (
	_ storage.CoreBackend        = (*FiletreeBackend)(nil)
	_ storage.WriterGateProvider = (*FiletreeBackend)(nil)
	_ storage.MultipartReaper    = (*FiletreeBackend)(nil)
)

type keyLockID struct {
	bucketID int64
	key      string
}

type refLock struct {
	mu   sync.Mutex
	refs int
}

type keyedLocker[K comparable] struct {
	mu    sync.Mutex
	locks map[K]*refLock
}

func (l *keyedLocker[K]) Lock(k K) func() {
	l.mu.Lock()
	if l.locks == nil {
		l.locks = make(map[K]*refLock)
	}
	entry, ok := l.locks[k]
	if !ok {
		entry = &refLock{}
		l.locks[k] = entry
	}
	entry.refs++
	l.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		l.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(l.locks, k)
		}
		l.mu.Unlock()
	}
}

func (fb *FiletreeBackend) lockTwoKeys(a, b keyLockID) func() {
	if a == b {
		return fb.keyLock.Lock(a)
	}
	if a.bucketID > b.bucketID || (a.bucketID == b.bucketID && a.key > b.key) {
		a, b = b, a
	}
	unlockA := fb.keyLock.Lock(a)
	unlockB := fb.keyLock.Lock(b)
	return func() {
		unlockB()
		unlockA()
	}
}

// New constructs a FiletreeBackend.
func New(cfg Config) (*FiletreeBackend, error) {
	if cfg.Dirs.BucketsDir == "" {
		return nil, errors.New("filetree backend requires non-empty Dirs.BucketsDir")
	}
	gate := cfg.Gate
	if gate == nil {
		gate = sqlitex.NewWriterGate()
	}
	qm := cfg.Quota
	if qm == nil {
		qm = quota.NewManager(quota.Config{
			DBDir:      cfg.Dirs.DBDir,
			CASDir:     cfg.Dirs.CASDir,
			BucketsDir: cfg.Dirs.BucketsDir,
		})
	}
	ttl := cfg.MultipartTTL
	if ttl <= 0 {
		ttl = defaultMultipartTTL
	}
	minPartSize := cfg.MinMultipartPartSize
	if minPartSize <= 0 {
		minPartSize = storage.MinMultipartPartSize
	}
	return &FiletreeBackend{
		dirs:                 cfg.Dirs,
		gate:                 gate,
		quota:                qm,
		logger:               cfg.Logger,
		devMode:              cfg.DevMode,
		multipartTTL:         ttl,
		minMultipartPartSize: minPartSize,
	}, nil
}

func (fb *FiletreeBackend) Kind() storage.StorageType {
	return storage.StorageFiletree
}

func (fb *FiletreeBackend) WriterGate() *sqlitex.WriterGate {
	if fb == nil {
		return nil
	}
	return fb.gate
}

func errFiletreeSSENotSupported() error {
	return storage.NewS3Error(storage.ErrInvalidBucketState, "filetree buckets do not support server-side encryption")
}

func (fb *FiletreeBackend) bucketDir(bucketName string) string {
	return filepath.Join(fb.dirs.BucketsDir, bucketName)
}

func (fb *FiletreeBackend) createAndOpenBucketRoot(bucketName string) (*os.Root, error) {
	if err := os.MkdirAll(fb.dirs.BucketsDir, layout.DirMode); err != nil {
		return nil, fmt.Errorf("create buckets dir: %w", err)
	}
	parentRoot, err := os.OpenRoot(fb.dirs.BucketsDir)
	if err != nil {
		return nil, fmt.Errorf("open buckets dir: %w", err)
	}
	defer func() { _ = parentRoot.Close() }()

	info, lstatErr := parentRoot.Lstat(bucketName)
	switch {
	case lstatErr == nil:
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: bucket path %q is not a regular directory", storage.ErrConflict, bucketName)
		}
	case errors.Is(lstatErr, os.ErrNotExist):
		if err := parentRoot.Mkdir(bucketName, layout.DirMode); err != nil {
			return nil, fmt.Errorf("create bucket dir: %w", mapFSError(err))
		}
	default:
		return nil, fmt.Errorf("stat bucket dir: %w", mapFSError(lstatErr))
	}

	root, err := parentRoot.OpenRoot(bucketName)
	if err != nil {
		return nil, fmt.Errorf("open bucket root %q: %w", bucketName, mapFSError(err))
	}
	return root, nil
}

func (fb *FiletreeBackend) openBucketRoot(bucketName string) (*os.Root, error) {
	parentRoot, err := os.OpenRoot(fb.dirs.BucketsDir)
	if err != nil {
		return nil, fmt.Errorf("open buckets dir: %w", err)
	}
	defer func() { _ = parentRoot.Close() }()

	info, err := parentRoot.Lstat(bucketName)
	if err != nil {
		return nil, fmt.Errorf("open bucket root %q: %w", bucketName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: bucket root %q is not a regular directory", storage.ErrConflict, bucketName)
	}
	root, err := parentRoot.OpenRoot(bucketName)
	if err != nil {
		return nil, fmt.Errorf("open bucket root %q: %w", bucketName, mapFSError(err))
	}
	return root, nil
}

func (fb *FiletreeBackend) ensureStaging(root *os.Root) error {
	info, err := root.Lstat(stagingDirName)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%w: staging path is not a directory", storage.ErrConflict)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return mapFSError(err)
	}
	if err := root.MkdirAll(stagingDirName, layout.DirMode); err != nil {
		return mapFSError(err)
	}
	return nil
}

func (fb *FiletreeBackend) writeStagedFile(root *os.Root, relPath string, src io.Reader, validator *storage.ChecksumValidator) (int64, string, string, storage.ChecksumValues, error) {
	f, err := root.OpenFile(relPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, layout.FileMode)
	if err != nil {
		return 0, "", "", storage.ChecksumValues{}, mapFSError(err)
	}

	shaH := sha256.New()
	md5H := md5.New() // #nosec G401 -- S3 ETag specification requires MD5
	writers := []io.Writer{f, shaH, md5H}
	if w := validator.Writer(); w != nil {
		writers = append(writers, w)
	}
	mw := io.MultiWriter(writers...)

	written, copyErr := io.Copy(mw, src)
	if copyErr != nil {
		_ = f.Close()
		_ = root.Remove(relPath)
		return 0, "", "", storage.ChecksumValues{}, copyErr
	}

	shaSum := shaH.Sum(nil)
	md5Sum := md5H.Sum(nil)
	checksumVals, verifyErr := validator.Verify(md5Sum, shaSum)
	if verifyErr != nil {
		_ = f.Close()
		_ = root.Remove(relPath)
		return 0, "", "", storage.ChecksumValues{}, verifyErr
	}

	if !fb.devMode {
		if syncErr := f.Sync(); syncErr != nil {
			_ = f.Close()
			_ = root.Remove(relPath)
			return 0, "", "", storage.ChecksumValues{}, syncErr
		}
	}
	if closeErr := f.Close(); closeErr != nil {
		_ = root.Remove(relPath)
		return 0, "", "", storage.ChecksumValues{}, closeErr
	}

	return written, hex.EncodeToString(shaSum), hex.EncodeToString(md5Sum), checksumVals, nil
}

func (fb *FiletreeBackend) installStagedFile(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	key, tmpRel string,
) (string, int64, error) {
	backupRel, err := backupExistingObjectFile(root, key, tmpRel)
	if err != nil {
		return "", 0, err
	}

	if err := fb.moveIntoPlace(root, tmpRel, key); err != nil {
		if backupRel != "" {
			if rbErr := fb.moveIntoPlace(root, backupRel, key); rbErr != nil {
				fb.markDirtyScan(ctx, bucketID)
			}
		}
		_ = root.Remove(tmpRel)
		return "", 0, err
	}

	finalInfo, err := root.Stat(key)
	if err != nil {
		fb.rollbackMovedObject(ctx, root, bucketID, key, backupRel)
		return "", 0, mapFSError(err)
	}
	mtimeNs := finalInfo.ModTime().UnixNano()

	if !fb.devMode {
		if err := layout.SyncRootDir(root, rootParentDir(key)); err != nil {
			fb.rollbackMovedObject(ctx, root, bucketID, key, backupRel)
			return "", 0, err
		}
	}
	return backupRel, mtimeNs, nil
}

func backupExistingObjectFile(root *os.Root, key, tmpRel string) (string, error) {
	info, statErr := root.Stat(key)
	switch {
	case statErr == nil:
		if info.IsDir() {
			_ = root.Remove(tmpRel)
			return "", storage.ErrConflict
		}
		backupRel := path.Join(stagingDirName, "put-bak-"+uuid.NewString()+".tmp")
		if err := root.Rename(key, backupRel); err != nil {
			_ = root.Remove(tmpRel)
			return "", mapFSError(err)
		}
		return backupRel, nil
	case !errors.Is(statErr, os.ErrNotExist):
		_ = root.Remove(tmpRel)
		return "", mapFSError(statErr)
	default:
		return "", nil
	}
}

func (fb *FiletreeBackend) rollbackMovedObject(ctx context.Context, root *os.Root, bucketID int64, key, backupRel string) {
	var rbErr error
	if backupRel != "" {
		rbErr = fb.moveIntoPlace(root, backupRel, key)
	} else {
		rbErr = root.Remove(key)
		if errors.Is(rbErr, os.ErrNotExist) {
			rbErr = nil
		}
		if rbErr == nil {
			fb.pruneEmptyParents(root, key)
		}
	}
	if rbErr != nil {
		fb.markDirtyScan(ctx, bucketID)
	}
}

func (fb *FiletreeBackend) markDirtyScan(ctx context.Context, bucketID int64) {
	noCancel := context.WithoutCancel(ctx)
	if fb.logger != nil {
		fb.logger.WarnContext(ctx, "marking filetree bucket dirty_scan=1 after filesystem rollback failure", "bucket_id", bucketID)
	}
	if err := fb.gate.Write(noCancel, func(txCtx context.Context) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET dirty_scan = 1, updated_at = ? WHERE id = ?", nowUTC(txCtx), bucketID)
		return err
	}); err != nil && fb.logger != nil {
		fb.logger.ErrorContext(ctx, "failed to set dirty_scan=1 on filetree bucket", "bucket_id", bucketID, "error", err)
	}
}

func (fb *FiletreeBackend) ensureParentDirs(root *os.Root, key string) error {
	parent := path.Dir(key)
	if parent == "." || parent == "" {
		return nil
	}
	if err := root.MkdirAll(parent, layout.DirMode); err != nil {
		return mapFSError(err)
	}
	return nil
}

func (fb *FiletreeBackend) moveIntoPlace(root *os.Root, srcRel, dstRel string) error {
	fb.dirMu.Lock()
	defer fb.dirMu.Unlock()

	if err := fb.ensureParentDirs(root, dstRel); err != nil {
		return err
	}
	if err := root.Rename(srcRel, dstRel); err != nil {
		return mapFSError(err)
	}
	return nil
}

func (fb *FiletreeBackend) pruneEmptyParents(root *os.Root, key string) {
	fb.dirMu.Lock()
	defer fb.dirMu.Unlock()

	dir := path.Dir(key)
	for dir != "." && dir != "" && dir != "/" && dir != stagingDirName {
		if err := root.Remove(dir); err != nil {
			return
		}
		dir = path.Dir(dir)
	}
}

func checkTargetSlotFreeOfDir(root *os.Root, key string) error {
	info, err := root.Stat(key)
	if err == nil {
		if info.IsDir() {
			return storage.ErrConflict
		}
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return mapFSError(err)
}

func mapFSError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%w: %w", storage.ErrConflict, err)
	}
	if errors.Is(err, syscall.ENAMETOOLONG) || errors.Is(err, os.ErrInvalid) || strings.Contains(err.Error(), "path escapes from parent") {
		return fmt.Errorf("%w: %w", storage.ErrInvalidKey, err)
	}
	return err
}

func rootParentDir(key string) string {
	dir := path.Dir(key)
	if dir == "." {
		return ""
	}
	return dir
}

func (fb *FiletreeBackend) snapshotFn(bucketID int64) func(context.Context) (quota.Snapshot, error) {
	return func(ctx context.Context) (quota.Snapshot, error) {
		b, err := selectBucketByID(ctx, bucketID)
		if err != nil {
			return quota.Snapshot{}, err
		}
		if b.StorageType != storage.StorageFiletree {
			return quota.Snapshot{}, storage.ErrConflict
		}
		globalDisk, err := db.SelectOne[int64](ctx, `
			SELECT
				COALESCE((SELECT SUM(stored_size) FROM blobs), 0) +
				COALESCE((SELECT SUM(o.size) FROM objects o JOIN buckets b ON b.id = o.bucket_id WHERE b.storage_type = 'filetree'), 0) +
				COALESCE((SELECT SUM(mu.staged_bytes) FROM multipart_uploads mu JOIN buckets b ON b.id = mu.bucket_id WHERE b.storage_type = 'filetree'), 0)`,
		)
		if err != nil {
			return quota.Snapshot{}, err
		}
		return quota.Snapshot{
			BucketMaxBytes:   b.MaxBytes,
			BucketMaxObjects: b.MaxObjects,
			CommittedBytes:   b.LogicalBytes,
			CommittedObjects: b.ObjectCount,
			GlobalDiskUsed:   globalDisk,
		}, nil
	}
}

func nowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return sqlitecommon.NowUTC(ctx)
}
