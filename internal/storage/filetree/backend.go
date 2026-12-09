package filetree

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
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

var _ storage.Backend = (*FiletreeBackend)(nil)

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
		devMode:              cfg.DevMode,
		multipartTTL:         ttl,
		minMultipartPartSize: minPartSize,
	}, nil
}

func (fb *FiletreeBackend) Kind() storage.StorageType {
	return storage.StorageFiletree
}

func (fb *FiletreeBackend) CreateBucket(ctx context.Context, in storage.CreateBucketInput) (storage.Bucket, error) {
	if !naming.ValidBucketName(in.Name) {
		return storage.Bucket{}, storage.ErrInvalidBucketName
	}
	st := in.StorageType
	if st == "" {
		st = storage.StorageFiletree
	}
	if !st.Valid() {
		return storage.Bucket{}, fmt.Errorf("%w: %q", storage.ErrInvalidStorageType, in.StorageType)
	}
	if st != storage.StorageFiletree {
		return storage.Bucket{}, fmt.Errorf("%w: bucket storage type %q is not filetree", storage.ErrConflict, st)
	}
	access := in.AnonymousAccess
	if access == "" {
		access = storage.AccessPrivate
	}
	if !access.Valid() {
		return storage.Bucket{}, fmt.Errorf("%w: invalid anonymous access %q", storage.ErrInvalidArgument, in.AnonymousAccess)
	}
	if in.MaxBytes < 0 || in.MaxObjects < 0 {
		return storage.Bucket{}, fmt.Errorf("%w: negative bucket quota", storage.ErrInvalidArgument)
	}
	if in.ObjectLockEnabled {
		return storage.Bucket{}, storage.NewS3Error(storage.ErrInvalidBucketState, "filetree buckets do not support object lock")
	}
	if access != storage.AccessPrivate && in.PublicAccessBlock.BlocksPublicPolicy() {
		return storage.Bucket{}, storage.ErrPublicPolicyBlocked
	}
	pabJSON, err := storage.EncodePublicAccessBlockJSON(in.PublicAccessBlock)
	if err != nil {
		return storage.Bucket{}, err
	}

	now := nowUTC(ctx)
	bucket, err := sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.Bucket, error) {
		var corsPtr *string
		if in.CORSRules != "" {
			c := in.CORSRules
			corsPtr = &c
		}
		err := db.Table("buckets").Insert(txCtx, db.Values{
			"name":                       in.Name,
			"storage_type":               string(storage.StorageFiletree),
			"owner_id":                   in.OwnerID,
			"anonymous_access":           string(access),
			"cors_rules":                 corsPtr,
			"public_access_block_config": pabJSON,
			"max_bytes":                  in.MaxBytes,
			"max_objects":                in.MaxObjects,
			"logical_bytes":              0,
			"object_count":               0,
			"dirty_scan":                 false,
			"created_at":                 now,
			"updated_at":                 now,
		})
		if err != nil {
			if db.IsUniqueViolation(err) {
				return storage.Bucket{}, storage.ErrBucketAlreadyExists
			}
			return storage.Bucket{}, err
		}
		return selectBucketByName(txCtx, in.Name)
	})
	if err != nil {
		return storage.Bucket{}, err
	}

	root, err := fb.createAndOpenBucketRoot(in.Name)
	if err != nil {
		fb.rollbackCreateBucketRow(ctx, bucket.ID)
		return storage.Bucket{}, err
	}
	defer func() { _ = root.Close() }()

	if err := fb.ensureStaging(root); err != nil {
		fb.rollbackCreateBucketRow(ctx, bucket.ID)
		return storage.Bucket{}, err
	}
	if !fb.devMode {
		if err := layout.SyncDir(fb.dirs.BucketsDir); err != nil {
			fb.rollbackCreateBucketRow(ctx, bucket.ID)
			return storage.Bucket{}, err
		}
	}

	return bucket, nil
}

func (fb *FiletreeBackend) rollbackCreateBucketRow(ctx context.Context, bucketID int64) {
	_ = fb.gate.Write(context.WithoutCancel(ctx), func(txCtx context.Context) error {
		_, err := db.Exec(txCtx, "DELETE FROM buckets WHERE id = ?", bucketID)
		return err
	})
}

func (fb *FiletreeBackend) GetBucket(ctx context.Context, name string) (storage.Bucket, error) {
	return fb.getBucket(ctx, name)
}

func (fb *FiletreeBackend) ListBuckets(ctx context.Context) ([]storage.Bucket, error) {
	rows, err := db.Select[bucketRow](ctx, `
		SELECT id, name, storage_type, owner_id, anonymous_access, cors_rules,
		       versioning_status, public_access_block_config, website_config, notification_config, tags_json, lifecycle_json,
		       max_bytes, max_objects, logical_bytes, object_count, dirty_scan,
		       created_at, updated_at
		FROM buckets
		WHERE storage_type = ?
		ORDER BY name COLLATE BINARY ASC
	`, string(storage.StorageFiletree))
	if err != nil {
		return nil, err
	}
	out := make([]storage.Bucket, 0, len(rows))
	for _, r := range rows {
		bkt, convErr := r.toStorage()
		if convErr != nil {
			return nil, convErr
		}
		out = append(out, bkt)
	}
	return out, nil
}

func (fb *FiletreeBackend) UpdateBucket(ctx context.Context, in storage.UpdateBucketInput) (storage.Bucket, error) {
	if err := storage.ValidateUpdateBucketInput(in); err != nil {
		return storage.Bucket{}, err
	}
	return sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.Bucket, error) {
		cur, err := selectBucketByName(txCtx, in.Name)
		if err != nil {
			return storage.Bucket{}, err
		}
		if cur.StorageType != storage.StorageFiletree {
			return storage.Bucket{}, fmt.Errorf("%w: bucket %q is %q, not filetree", storage.ErrConflict, in.Name, cur.StorageType)
		}
		vals := db.Values{"updated_at": nowUTC(txCtx)}
		if in.AnonymousAccess != nil {
			if *in.AnonymousAccess != storage.AccessPrivate && cur.PublicAccessBlock.BlocksPublicPolicy() {
				return storage.Bucket{}, storage.ErrPublicPolicyBlocked
			}
			vals["anonymous_access"] = string(*in.AnonymousAccess)
		}
		if in.CORSRules != nil {
			if *in.CORSRules == "" {
				vals["cors_rules"] = nil
			} else {
				cors := *in.CORSRules
				vals["cors_rules"] = &cors
			}
		}
		if in.MaxBytes != nil {
			vals["max_bytes"] = *in.MaxBytes
		}
		if in.MaxObjects != nil {
			vals["max_objects"] = *in.MaxObjects
		}
		if in.SetOwnerID {
			vals["owner_id"] = in.OwnerID
		}
		if _, err := db.Table("buckets").WhereEq("id", cur.ID).Update(txCtx, vals); err != nil {
			return storage.Bucket{}, err
		}
		return selectBucketByID(txCtx, cur.ID)
	})
}

func (fb *FiletreeBackend) DeleteBucket(ctx context.Context, name string) error {
	b, err := fb.getBucket(ctx, name)
	if err != nil {
		return err
	}

	err = fb.gate.Write(ctx, func(txCtx context.Context) error {
		cur, err := selectBucketByName(txCtx, name)
		if err != nil {
			return err
		}
		if cur.StorageType != storage.StorageFiletree {
			return storage.ErrConflict
		}
		objCount, err := db.SelectOne[int64](txCtx, "SELECT COUNT(*) FROM objects WHERE bucket_id = ?", cur.ID)
		if err != nil {
			return err
		}
		if objCount > 0 {
			return storage.ErrBucketNotEmpty
		}
		mpCount, err := db.SelectOne[int64](txCtx, "SELECT COUNT(*) FROM multipart_uploads WHERE bucket_id = ?", cur.ID)
		if err != nil {
			return err
		}
		if mpCount > 0 {
			return storage.ErrBucketNotEmpty
		}
		_, err = db.Exec(txCtx, "DELETE FROM buckets WHERE id = ?", cur.ID)
		return err
	})
	if err != nil {
		return err
	}

	root, openErr := fb.openBucketRoot(b.Name)
	if openErr == nil {
		remErr := root.RemoveAll(stagingDirName)
		closeErr := root.Close()
		if remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
			return fmt.Errorf("remove staging dir: %w", errors.Join(remErr, closeErr))
		}
		if closeErr != nil {
			return closeErr
		}
	} else if !errors.Is(openErr, os.ErrNotExist) && !errors.Is(openErr, storage.ErrConflict) {
		return fmt.Errorf("open bucket root for delete: %w", openErr)
	}

	if err := os.Remove(fb.bucketDir(b.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove bucket dir: %w", err)
	}
	return nil
}

func (fb *FiletreeBackend) SetBucketVersioning(ctx context.Context, bucket string, status string) error {
	if err := storage.ValidateVersioningStatus(status); err != nil {
		return err
	}
	if _, err := fb.getBucket(ctx, bucket); err != nil {
		return err
	}
	return storage.NewS3Error(storage.ErrInvalidBucketState, "filetree buckets do not support object versioning")
}

func (fb *FiletreeBackend) PutObject(ctx context.Context, in storage.PutObjectInput) (storage.Object, error) {
	if storage.HasAnySSEWriteParams(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.Object{}, errFiletreeSSENotSupported()
	}
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if in.Body == nil && in.ContentLength > 0 {
		return storage.Object{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}
	validator, err := storage.NewChecksumValidator(in.Checksum)
	if err != nil {
		return storage.Object{}, err
	}
	contentType := storage.NormalizeContentType(in.ContentType)
	userMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
	if err != nil {
		return storage.Object{}, err
	}
	metaJSON, err := encodeUserMetadata(userMeta)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.Object{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(in.Tags)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.Object{}, err
	}
	hdrs := objectHTTPHeaders{
		cacheControl:            in.CacheControl,
		contentDisposition:      in.ContentDisposition,
		contentEncoding:         in.ContentEncoding,
		contentLanguage:         in.ContentLanguage,
		expires:                 in.Expires,
		websiteRedirectLocation: in.WebsiteRedirectLocation,
	}

	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWriteObjectLock(false, in.Retention, in.LegalHold, nowUTC(ctx)); err != nil {
		return storage.Object{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = root.Close() }()

	if err := fb.ensureStaging(root); err != nil {
		return storage.Object{}, err
	}

	// Fast preflight precondition / collision / quota check outside keyLock so
	// concurrent PutObject streams to the same key stage in parallel without
	// deadlocking on keyLock; preconditions and dir collisions are re-verified
	// atomically under keyLock before moving the staged file into place.
	existingObj, err := selectObjectOptional(ctx, b.ID, key)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(existingObj, in.Preconditions, true); err != nil {
		return storage.Object{}, err
	}
	if err := checkTargetSlotFreeOfDir(root, key); err != nil {
		return storage.Object{}, err
	}

	body := in.Body
	contentLength := in.ContentLength
	if body == nil {
		body = bytes.NewReader(nil)
		if contentLength < 0 {
			contentLength = 0
		}
	}

	var existingBytes int64
	if existingObj != nil {
		existingBytes = existingObj.Size
	}
	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      b.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: contentLength,
		ExistingBytes: existingBytes,
		IsNewObject:   existingObj == nil,
	}, fb.snapshotFn(b.ID))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	tmpRel := path.Join(stagingDirName, "put-"+uuid.NewString()+".tmp")
	writtenSize, sha256Hex, md5Hex, checksumVals, err := fb.writeStagedFile(root, tmpRel, res.BoundedReader(body), validator)
	if err != nil {
		return storage.Object{}, err
	}
	if contentLength >= 0 && writtenSize != contentLength {
		_ = root.Remove(tmpRel)
		return storage.Object{}, fmt.Errorf("%w: content length mismatch (got %d, want %d)", storage.ErrInvalidArgument, writtenSize, contentLength)
	}
	if checksumVals.Algorithm.Valid() {
		checksumVals.Type = storage.ChecksumTypeFullObject
	}

	obj, err := fb.commitPutStagedObject(ctx, root, b.ID, key, tmpRel, writtenSize, md5Hex, sha256Hex, contentType, metaJSON, tagsJSON, hdrs, checksumVals, in.Preconditions, res)
	if err != nil {
		return storage.Object{}, err
	}
	return obj, nil
}

type objectHTTPHeaders struct {
	cacheControl            string
	contentDisposition      string
	contentEncoding         string
	contentLanguage         string
	expires                 string
	websiteRedirectLocation string
}

func (fb *FiletreeBackend) commitPutStagedObject(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	key, tmpRel string,
	writtenSize int64,
	etag, sha256Hex, contentType, metaJSON, tagsJSON string,
	hdrs objectHTTPHeaders,
	checksum storage.ChecksumValues,
	cond storage.Preconditions,
	res *quota.Reservation,
) (storage.Object, error) {
	unlockKey := fb.keyLock.Lock(keyLockID{bucketID: bucketID, key: key})
	defer unlockKey()

	existingObj, err := selectObjectOptional(ctx, bucketID, key)
	if err != nil {
		_ = root.Remove(tmpRel)
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(existingObj, cond, true); err != nil {
		_ = root.Remove(tmpRel)
		return storage.Object{}, err
	}
	if err := checkTargetSlotFreeOfDir(root, key); err != nil {
		_ = root.Remove(tmpRel)
		return storage.Object{}, err
	}

	return fb.commitStagedObjectWithRoot(ctx, root, bucketID, key, tmpRel, writtenSize, etag, sha256Hex, contentType, metaJSON, tagsJSON, hdrs, checksum, res)
}

func (fb *FiletreeBackend) commitStagedObjectWithRoot(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	key, tmpRel string,
	writtenSize int64,
	etag, sha256Hex, contentType, metaJSON, tagsJSON string,
	hdrs objectHTTPHeaders,
	checksum storage.ChecksumValues,
	res *quota.Reservation,
) (storage.Object, error) {
	var backupRel string
	cleanupStaging := func() {
		_ = root.Remove(tmpRel)
		if backupRel != "" {
			_ = root.Remove(backupRel)
		}
	}

	info, statErr := root.Stat(key)
	switch {
	case statErr == nil:
		if info.IsDir() {
			cleanupStaging()
			return storage.Object{}, storage.ErrConflict
		}
		backupRel = path.Join(stagingDirName, "put-bak-"+uuid.NewString()+".tmp")
		if err := root.Rename(key, backupRel); err != nil {
			_ = root.Remove(tmpRel)
			return storage.Object{}, mapFSError(err)
		}
	case !errors.Is(statErr, os.ErrNotExist):
		cleanupStaging()
		return storage.Object{}, mapFSError(statErr)
	}

	if err := fb.moveIntoPlace(root, tmpRel, key); err != nil {
		if backupRel != "" {
			if rbErr := fb.moveIntoPlace(root, backupRel, key); rbErr != nil {
				fb.markDirtyScan(ctx, bucketID)
			}
		}
		_ = root.Remove(tmpRel)
		return storage.Object{}, err
	}

	finalInfo, err := root.Stat(key)
	if err != nil {
		fb.rollbackMovedObject(ctx, root, bucketID, key, backupRel)
		return storage.Object{}, mapFSError(err)
	}
	mtimeNs := finalInfo.ModTime().UnixNano()

	if !fb.devMode {
		if err := layout.SyncRootDir(root, rootParentDir(key)); err != nil {
			fb.rollbackMovedObject(ctx, root, bucketID, key, backupRel)
			return storage.Object{}, err
		}
	}

	var committed storage.Object
	err = fb.quota.WriteGateCommitWithInFlight(ctx, fb.gate, res, bucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		curBucket, bErr := selectBucketByID(txCtx, bucketID)
		if bErr != nil {
			return bErr
		}
		if curBucket.StorageType != storage.StorageFiletree {
			return storage.ErrConflict
		}

		existing, oErr := selectObjectOptional(txCtx, bucketID, key)
		if oErr != nil {
			return oErr
		}

		now := nowUTC(txCtx)
		var oldSize int64
		var countDelta int64
		if existing != nil {
			oldSize = existing.Size
		}
		if curBucket.MaxBytes > 0 && curBucket.LogicalBytes+otherInFlightBucketBytes-oldSize+writtenSize > curBucket.MaxBytes {
			return storage.ErrQuotaExceeded
		}
		if existing != nil {
			if _, err := db.Exec(txCtx, `
				UPDATE objects
				SET is_latest = 1, size = ?, etag = ?, sha256 = ?, content_type = ?, user_metadata = ?,
				    tags_json = ?, cache_control = ?, content_disposition = ?, content_encoding = ?, content_language = ?, expires_at_http = ?,
				    website_redirect_location = ?,
				    checksum_algorithm = ?, checksum_type = ?, checksum_value = ?,
				    file_mtime_ns = ?, corrupted_at = NULL, last_verified_at = ?, updated_at = ?
				WHERE id = ?`,
				writtenSize, etag, sha256Hex, contentType, metaJSON,
				tagsJSON, optionalStringPtr(hdrs.cacheControl), optionalStringPtr(hdrs.contentDisposition),
				optionalStringPtr(hdrs.contentEncoding), optionalStringPtr(hdrs.contentLanguage), optionalStringPtr(hdrs.expires),
				hdrs.websiteRedirectLocation,
				optionalStringPtr(string(checksum.Algorithm)), optionalStringPtr(string(checksum.Type)), optionalStringPtr(checksum.Value),
				mtimeNs, now, now, existing.ID,
			); err != nil {
				return err
			}
			if _, err := db.Exec(txCtx, "DELETE FROM object_parts WHERE object_id = ?", existing.ID); err != nil {
				return err
			}
		} else {
			countDelta = 1
			if curBucket.MaxObjects > 0 && curBucket.ObjectCount+1 > curBucket.MaxObjects {
				return storage.ErrQuotaExceeded
			}
			if _, err := db.SelectOne[int64](txCtx, `
				INSERT INTO objects (
					bucket_id, key, version_id, is_latest, size, etag, sha256,
					content_type, user_metadata, tags_json,
					cache_control, content_disposition, content_encoding, content_language, expires_at_http,
					website_redirect_location,
					checksum_algorithm, checksum_type, checksum_value,
					file_mtime_ns, corrupted_at, last_verified_at, created_at, updated_at
				) VALUES (?, ?, 'null', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
				RETURNING id`,
				bucketID, key, writtenSize, etag, sha256Hex, contentType, metaJSON, tagsJSON,
				optionalStringPtr(hdrs.cacheControl), optionalStringPtr(hdrs.contentDisposition),
				optionalStringPtr(hdrs.contentEncoding), optionalStringPtr(hdrs.contentLanguage), optionalStringPtr(hdrs.expires),
				hdrs.websiteRedirectLocation,
				optionalStringPtr(string(checksum.Algorithm)), optionalStringPtr(string(checksum.Type)), optionalStringPtr(checksum.Value),
				mtimeNs, now, now, now,
			); err != nil {
				return err
			}
		}

		byteDelta := writtenSize - oldSize
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = logical_bytes + ?, object_count = object_count + ?, updated_at = ?
			WHERE id = ?`,
			byteDelta, countDelta, now, bucketID,
		); err != nil {
			return err
		}

		committed, err = selectObject(txCtx, bucketID, key)
		return err
	})
	if err != nil {
		fb.rollbackMovedObject(ctx, root, bucketID, key, backupRel)
		return storage.Object{}, err
	}

	if backupRel != "" {
		_ = root.Remove(backupRel)
	}
	return committed, nil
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
	_ = fb.gate.Write(noCancel, func(txCtx context.Context) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET dirty_scan = 1, updated_at = ? WHERE id = ?", nowUTC(txCtx), bucketID)
		return err
	})
}

func (fb *FiletreeBackend) GetObject(ctx context.Context, in storage.GetObjectInput) (storage.GetObjectOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, in.Range != nil); err != nil {
		return storage.GetObjectOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if in.VersionID != "" && in.VersionID != storage.NullVersionID {
		return storage.GetObjectOutput{}, storage.ErrNoSuchVersion
	}

	obj, err := selectObject(ctx, b.ID, key)
	if err != nil {
		if in.VersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return storage.GetObjectOutput{}, storage.ErrNoSuchVersion
		}
		return storage.GetObjectOutput{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.GetObjectOutput{}, storage.ErrCorruptedObject
	}
	if err := storage.ValidateReadSSECustomer("", "", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.EvaluatePreconditions(&obj, in.Preconditions, false); err != nil {
		return storage.GetObjectOutput{}, err
	}

	resolvedRange, statusCode, emptySlice, err := resolveFiletreeGetSlice(ctx, &obj, in)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storage.GetObjectOutput{}, storage.ErrCorruptedObject
		}
		return storage.GetObjectOutput{}, err
	}
	f, openErr := root.Open(key)
	_ = root.Close()
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return storage.GetObjectOutput{}, storage.ErrCorruptedObject
		}
		return storage.GetObjectOutput{}, mapFSError(openErr)
	}

	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return storage.GetObjectOutput{}, mapFSError(statErr)
	}
	if info.IsDir() {
		_ = f.Close()
		return storage.GetObjectOutput{}, storage.ErrConflict
	}

	if emptySlice {
		_ = f.Close()
		return storage.GetObjectOutput{
			Object:     obj,
			Body:       io.NopCloser(bytes.NewReader(nil)),
			StatusCode: statusCode,
		}, nil
	}

	if resolvedRange != nil {
		if _, err := f.Seek(resolvedRange.Start, io.SeekStart); err != nil {
			_ = f.Close()
			return storage.GetObjectOutput{}, fmt.Errorf("seek range start: %w", err)
		}
		return storage.GetObjectOutput{
			Object:       obj,
			Body:         &rangeReadCloser{r: io.LimitReader(f, resolvedRange.Length), f: f},
			ContentRange: resolvedRange,
			StatusCode:   statusCode,
		}, nil
	}

	return storage.GetObjectOutput{
		Object:     obj,
		Body:       f,
		StatusCode: http.StatusOK,
	}, nil
}

func resolveFiletreeGetSlice(ctx context.Context, obj *storage.Object, in storage.GetObjectInput) (*storage.ResolvedRange, int, bool, error) {
	if in.PartNumber > 0 {
		parts, pErr := selectObjectParts(ctx, obj.ID)
		if pErr != nil {
			return nil, 0, false, pErr
		}
		obj.PartsCount = len(parts)
		sc, pr, partCS, rErr := storage.ResolveObjectPartSlice(*obj, parts, in.PartNumber)
		if rErr != nil {
			return nil, 0, false, rErr
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		return pr, sc, pr == nil, nil
	}
	partsCount, cErr := countObjectParts(ctx, obj.ID)
	if cErr != nil {
		return nil, 0, false, cErr
	}
	obj.PartsCount = partsCount
	if in.Range != nil {
		rr, rErr := in.Range.Resolve(obj.Size)
		if rErr != nil {
			return nil, 0, false, rErr
		}
		return &rr, http.StatusPartialContent, false, nil
	}
	return nil, http.StatusOK, false, nil
}

type rangeReadCloser struct {
	r io.Reader
	f *os.File
}

func (rc *rangeReadCloser) Read(p []byte) (int, error) {
	return rc.r.Read(p)
}

func (rc *rangeReadCloser) Close() error {
	return rc.f.Close()
}

func (fb *FiletreeBackend) HeadObject(ctx context.Context, in storage.HeadObjectInput) (storage.Object, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, false); err != nil {
		return storage.Object{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}
	if in.VersionID != "" && in.VersionID != storage.NullVersionID {
		return storage.Object{}, storage.ErrNoSuchVersion
	}

	obj, err := selectObject(ctx, b.ID, key)
	if err != nil {
		if in.VersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return storage.Object{}, storage.ErrNoSuchVersion
		}
		return storage.Object{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.Object{}, storage.ErrCorruptedObject
	}
	if err := storage.ValidateReadSSECustomer("", "", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.Object{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, err
	}
	info, statErr := root.Stat(key)
	_ = root.Close()
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, mapFSError(statErr)
	}
	if info.IsDir() {
		return storage.Object{}, storage.ErrConflict
	}

	if err := storage.EvaluatePreconditions(&obj, in.Preconditions, false); err != nil {
		return storage.Object{}, err
	}

	if in.PartNumber > 0 {
		parts, pErr := selectObjectParts(ctx, obj.ID)
		if pErr != nil {
			return storage.Object{}, pErr
		}
		obj.PartsCount = len(parts)
		_, pr, partCS, rErr := storage.ResolveObjectPartSlice(obj, parts, in.PartNumber)
		if rErr != nil {
			return storage.Object{}, rErr
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		return obj, nil
	}

	partsCount, cErr := countObjectParts(ctx, obj.ID)
	if cErr != nil {
		return storage.Object{}, cErr
	}
	obj.PartsCount = partsCount
	return obj, nil
}

func (fb *FiletreeBackend) ListObjectParts(ctx context.Context, in storage.ListObjectPartsInput) (storage.ListObjectPartsOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	maxParts, marker, err := storage.NormalizeListObjectPartsInput(in)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if in.VersionID != "" && in.VersionID != storage.NullVersionID {
		return storage.ListObjectPartsOutput{}, storage.ErrNoSuchVersion
	}

	obj, err := selectObject(ctx, b.ID, key)
	if err != nil {
		if in.VersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return storage.ListObjectPartsOutput{}, storage.ErrNoSuchVersion
		}
		return storage.ListObjectPartsOutput{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.ListObjectPartsOutput{}, storage.ErrCorruptedObject
	}
	if err := storage.ValidateReadSSECustomer("", "", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storage.ListObjectPartsOutput{}, storage.ErrCorruptedObject
		}
		return storage.ListObjectPartsOutput{}, err
	}
	info, statErr := root.Stat(key)
	_ = root.Close()
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return storage.ListObjectPartsOutput{}, storage.ErrCorruptedObject
		}
		return storage.ListObjectPartsOutput{}, mapFSError(statErr)
	}
	if info.IsDir() {
		return storage.ListObjectPartsOutput{}, storage.ErrConflict
	}

	totalParts, err := countObjectParts(ctx, obj.ID)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	obj.PartsCount = totalParts

	out := storage.ListObjectPartsOutput{
		Object:           obj,
		TotalPartsCount:  totalParts,
		PartNumberMarker: marker,
		MaxParts:         maxParts,
	}
	if totalParts == 0 {
		return out, nil
	}

	parts, err := selectObjectPartsPage(ctx, obj.ID, marker, maxParts+1)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if len(parts) > maxParts {
		out.IsTruncated = true
		parts = parts[:maxParts]
		out.NextPartNumberMarker = parts[len(parts)-1].PartNumber
	}
	out.Parts = parts
	return out, nil
}

func (fb *FiletreeBackend) DeleteObject(ctx context.Context, in storage.DeleteObjectInput) (storage.DeleteObjectOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if in.VersionID != "" && in.VersionID != storage.NullVersionID {
		return storage.DeleteObjectOutput{}, nil
	}

	unlockKey := fb.keyLock.Lock(keyLockID{bucketID: b.ID, key: key})
	defer unlockKey()

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return storage.DeleteObjectOutput{}, err
		}
		root = nil
	} else {
		defer func() { _ = root.Close() }()
		if info, statErr := root.Stat(key); statErr == nil {
			if info.IsDir() {
				return storage.DeleteObjectOutput{}, storage.ErrConflict
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return storage.DeleteObjectOutput{}, mapFSError(statErr)
		}
	}

	existed, err := sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (bool, error) {
		existing, err := selectObjectOptional(txCtx, b.ID, key)
		if err != nil {
			return false, err
		}
		if existing == nil {
			return false, nil
		}
		if in.VersionID == "" && in.IfCurrentMatch != nil && (existing.IsDeleteMarker || !in.IfCurrentMatch.Matches(existing.VersionID, existing.CreatedAt, existing.UpdatedAt, existing.ETag)) {
			return false, nil
		}
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", existing.ID); err != nil {
			return false, err
		}
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = MAX(0, logical_bytes - ?), object_count = MAX(0, object_count - 1), updated_at = ?
			WHERE id = ?`,
			existing.Size, nowUTC(txCtx), b.ID,
		); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if !existed {
		return storage.DeleteObjectOutput{}, nil
	}
	out := storage.DeleteObjectOutput{
		VersionID: in.VersionID,
		Deleted:   true,
	}
	if root == nil {
		return out, nil
	}

	if err := root.Remove(key); err != nil && !errors.Is(err, os.ErrNotExist) {
		fb.markDirtyScan(ctx, b.ID)
		return storage.DeleteObjectOutput{}, mapFSError(err)
	}
	fb.pruneEmptyParents(root, key)
	if !fb.devMode {
		_ = layout.SyncRootDir(root, rootParentDir(key))
	}
	return out, nil
}

func (fb *FiletreeBackend) ListObjectsV2(ctx context.Context, in storage.ListObjectsInput) (storage.ListObjectsOutput, error) {
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectsOutput{}, err
	}
	maxKeys, err := normalizeListLimit(in.MaxKeys)
	if err != nil {
		return storage.ListObjectsOutput{}, err
	}

	out := storage.ListObjectsOutput{
		Name:              b.Name,
		Prefix:            in.Prefix,
		Delimiter:         in.Delimiter,
		ContinuationToken: in.ContinuationToken,
		StartAfter:        in.StartAfter,
		MaxKeys:           maxKeys,
		Contents:          []storage.Object{},
		CommonPrefixes:    []storage.CommonPrefix{},
	}
	if maxKeys == 0 {
		return out, nil
	}

	origCursor := in.StartAfter
	if in.ContinuationToken != "" {
		origCursor = in.ContinuationToken
	}
	batchCur := origCursor

	var activeCP string
	var lastConsumedKey string

	for {
		rows, err := selectObjectPage(ctx, b.ID, in.Prefix, batchCur, listBatchSize)
		if err != nil {
			return storage.ListObjectsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			obj, convErr := row.toStorage()
			if convErr != nil {
				return storage.ListObjectsOutput{}, convErr
			}

			if in.Delimiter != "" {
				rest := strings.TrimPrefix(obj.Key, in.Prefix)
				if idx := strings.Index(rest, in.Delimiter); idx >= 0 {
					cp := in.Prefix + rest[:idx+len(in.Delimiter)]
					if cp <= origCursor || cp == activeCP {
						lastConsumedKey = obj.Key
						continue
					}
					if out.KeyCount >= maxKeys {
						out.IsTruncated = true
						out.NextContinuationToken = lastConsumedKey
						return out, nil
					}
					out.CommonPrefixes = append(out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
					out.KeyCount++
					activeCP = cp
					lastConsumedKey = obj.Key
					continue
				}
			}

			if out.KeyCount >= maxKeys {
				out.IsTruncated = true
				out.NextContinuationToken = lastConsumedKey
				return out, nil
			}
			activeCP = ""
			out.Contents = append(out.Contents, obj)
			out.KeyCount++
			lastConsumedKey = obj.Key
		}

		batchCur = rows[len(rows)-1].Key
		if len(rows) < listBatchSize {
			break
		}
	}

	return out, nil
}

func (fb *FiletreeBackend) ListObjectVersions(ctx context.Context, in storage.ListObjectVersionsInput) (storage.ListObjectVersionsOutput, error) {
	if in.VersionIDMarker != "" && in.KeyMarker == "" {
		return storage.ListObjectVersionsOutput{}, fmt.Errorf("%w: version-id-marker requires key-marker", storage.ErrInvalidArgument)
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}
	maxKeys, err := normalizeListLimit(in.MaxKeys)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}

	out := storage.ListObjectVersionsOutput{
		Name:            b.Name,
		Prefix:          in.Prefix,
		Delimiter:       in.Delimiter,
		KeyMarker:       in.KeyMarker,
		VersionIDMarker: in.VersionIDMarker,
		MaxKeys:         maxKeys,
		Versions:        []storage.ObjectVersion{},
		DeleteMarkers:   []storage.DeleteMarkerEntry{},
		CommonPrefixes:  []storage.CommonPrefix{},
	}
	if maxKeys == 0 {
		return out, nil
	}

	batchCur := in.KeyMarker
	acc := &ftVersionListAcc{
		in:      in,
		maxKeys: maxKeys,
		out:     &out,
	}

	for {
		rows, err := selectObjectPage(ctx, b.ID, in.Prefix, batchCur, listBatchSize)
		if err != nil {
			return storage.ListObjectVersionsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			if acc.add(row) {
				return out, nil
			}
		}

		batchCur = rows[len(rows)-1].Key
		if len(rows) < listBatchSize {
			break
		}
	}

	return out, nil
}

type ftVersionListAcc struct {
	in            storage.ListObjectVersionsInput
	maxKeys       int
	out           *storage.ListObjectVersionsOutput
	slotCount     int
	activeCP      string
	lastKey       string
	lastWasPrefix bool
}

func (a *ftVersionListAcc) truncate() bool {
	a.out.IsTruncated = true
	a.out.NextKeyMarker = a.lastKey
	if !a.lastWasPrefix {
		a.out.NextVersionIDMarker = storage.NullVersionID
	}
	return true
}

func (a *ftVersionListAcc) add(row objectRow) bool {
	if a.in.Delimiter != "" {
		rest := strings.TrimPrefix(row.Key, a.in.Prefix)
		if idx := strings.Index(rest, a.in.Delimiter); idx >= 0 {
			cp := a.in.Prefix + rest[:idx+len(a.in.Delimiter)]
			if (a.in.KeyMarker != "" && cp <= a.in.KeyMarker) || cp == a.activeCP {
				a.lastKey = row.Key
				if cp == a.activeCP {
					a.lastWasPrefix = true
				}
				return false
			}
			if a.slotCount >= a.maxKeys {
				return a.truncate()
			}
			a.out.CommonPrefixes = append(a.out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
			a.slotCount++
			a.activeCP = cp
			a.lastKey = row.Key
			a.lastWasPrefix = true
			return false
		}
	}

	a.activeCP = ""
	if a.slotCount >= a.maxKeys {
		return a.truncate()
	}
	ver := storage.ObjectVersion{
		Key:          row.Key,
		VersionID:    storage.NullVersionID,
		IsLatest:     true,
		Size:         row.Size,
		ETag:         row.ETag,
		LastModified: row.UpdatedAt,
	}
	a.out.Versions = append(a.out.Versions, ver)
	a.out.Entries = append(a.out.Entries, storage.ListVersionEntry{
		Version: ver,
	})
	a.slotCount++
	a.lastKey = row.Key
	a.lastWasPrefix = false
	return false
}

func (fb *FiletreeBackend) CopyObject(ctx context.Context, in storage.CopyObjectInput) (storage.Object, error) {
	if storage.HasAnySSEWriteParams(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.Object{}, errFiletreeSSENotSupported()
	}
	if err := storage.ValidateReadSSECustomer("", "", in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.Object{}, err
	}
	if in.SourceVersionID != "" && in.SourceVersionID != storage.NullVersionID {
		return storage.Object{}, storage.ErrNoSuchVersion
	}
	if in.ChecksumAlgorithm != storage.ChecksumNone {
		parsedAlg, err := storage.ParseChecksumAlgorithm(string(in.ChecksumAlgorithm))
		if err != nil {
			return storage.Object{}, err
		}
		in.ChecksumAlgorithm = parsedAlg
	}
	replaceTags, err := storage.ParseTaggingDirective(in.TaggingDirective)
	if err != nil {
		return storage.Object{}, err
	}
	var replaceTagsJSON string
	if replaceTags {
		if err := storage.ValidateObjectTags(in.Tags); err != nil {
			return storage.Object{}, err
		}
		replaceTagsJSON, err = storage.EncodeTagsJSON(in.Tags)
		if err != nil {
			return storage.Object{}, err
		}
	}
	srcKey, err := SafePath(in.SourceKey)
	if err != nil {
		return storage.Object{}, err
	}
	dstKey, err := SafePath(in.DestKey)
	if err != nil {
		return storage.Object{}, err
	}
	srcBucket, dstBucket, err := fb.resolveCopyBuckets(ctx, in)
	if err != nil {
		return storage.Object{}, err
	}

	unlockKeys := fb.lockTwoKeys(
		keyLockID{bucketID: srcBucket.ID, key: srcKey},
		keyLockID{bucketID: dstBucket.ID, key: dstKey},
	)
	defer unlockKeys()

	srcObj, err := selectObject(ctx, srcBucket.ID, srcKey)
	if err != nil {
		if in.SourceVersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return storage.Object{}, storage.ErrNoSuchVersion
		}
		return storage.Object{}, err
	}
	if srcObj.CorruptedAt != nil {
		return storage.Object{}, storage.ErrCorruptedObject
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return storage.Object{}, err
	}

	var dstExisting *storage.Object
	if srcBucket.ID == dstBucket.ID && srcKey == dstKey {
		dstExisting = &srcObj
	} else {
		dstExisting, err = selectObjectOptional(ctx, dstBucket.ID, dstKey)
		if err != nil {
			return storage.Object{}, err
		}
	}
	if err := storage.EvaluatePreconditions(dstExisting, in.DestPreconditions, true); err != nil {
		return storage.Object{}, err
	}

	contentType := srcObj.ContentType
	userMeta := srcObj.UserMetadata
	websiteRedirect := srcObj.WebsiteRedirectLocation
	hdrs := objectHTTPHeaders{
		cacheControl:            srcObj.CacheControl,
		contentDisposition:      srcObj.ContentDisposition,
		contentEncoding:         srcObj.ContentEncoding,
		contentLanguage:         srcObj.ContentLanguage,
		expires:                 srcObj.Expires,
		websiteRedirectLocation: websiteRedirect,
	}
	if in.ReplaceMetadata {
		contentType = storage.NormalizeContentType(in.ContentType)
		userMeta, err = storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
		if err != nil {
			return storage.Object{}, err
		}
		websiteRedirect = ""
		hdrs = objectHTTPHeaders{
			cacheControl:            in.CacheControl,
			contentDisposition:      in.ContentDisposition,
			contentEncoding:         in.ContentEncoding,
			contentLanguage:         in.ContentLanguage,
			expires:                 in.Expires,
			websiteRedirectLocation: websiteRedirect,
		}
	}
	if in.HasWebsiteRedirectLocation {
		websiteRedirect = in.WebsiteRedirectLocation
		hdrs.websiteRedirectLocation = websiteRedirect
	}
	if err := storage.ValidateWebsiteRedirectLocation(hdrs.websiteRedirectLocation); err != nil {
		return storage.Object{}, err
	}
	metaJSON, err := encodeUserMetadata(userMeta)
	if err != nil {
		return storage.Object{}, err
	}
	tagsJSON := replaceTagsJSON
	if !replaceTags {
		tagsJSON, err = selectObjectTagsJSONByID(ctx, srcObj.ID)
		if err != nil {
			return storage.Object{}, err
		}
	}

	srcRoot, err := fb.openBucketRoot(srcBucket.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = srcRoot.Close() }()

	if srcBucket.ID == dstBucket.ID && srcKey == dstKey {
		return fb.copySameKeyInPlace(ctx, srcRoot, srcObj, dstBucket.ID, srcKey, dstKey, in, replaceTags, contentType, metaJSON, tagsJSON, hdrs)
	}

	srcFile, openErr := srcRoot.Open(srcKey)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, mapFSError(openErr)
	}
	defer func() { _ = srcFile.Close() }()

	srcInfo, statErr := srcFile.Stat()
	if statErr != nil {
		return storage.Object{}, mapFSError(statErr)
	}
	if srcInfo.IsDir() {
		return storage.Object{}, storage.ErrConflict
	}

	dstRoot, err := fb.openBucketRoot(dstBucket.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = dstRoot.Close() }()

	if err := fb.ensureStaging(dstRoot); err != nil {
		return storage.Object{}, err
	}
	if err := checkTargetSlotFreeOfDir(dstRoot, dstKey); err != nil {
		return storage.Object{}, err
	}

	var dstExistingBytes int64
	if dstExisting != nil {
		dstExistingBytes = dstExisting.Size
	}
	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      dstBucket.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: srcObj.Size,
		ExistingBytes: dstExistingBytes,
		IsNewObject:   dstExisting == nil,
	}, fb.snapshotFn(dstBucket.ID))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	targetChecksumAlg := in.ChecksumAlgorithm
	if targetChecksumAlg == storage.ChecksumNone && srcObj.Checksum.Algorithm.Valid() {
		targetChecksumAlg = srcObj.Checksum.Algorithm
	}
	var copyValidator *storage.ChecksumValidator
	if targetChecksumAlg.Valid() {
		copyValidator, err = storage.NewChecksumValidator(storage.ChecksumSpec{Algorithm: targetChecksumAlg})
		if err != nil {
			return storage.Object{}, err
		}
	}

	tmpRel := path.Join(stagingDirName, "put-"+uuid.NewString()+".tmp")
	writtenSize, sha256Hex, md5Hex, copyChecksum, err := fb.writeStagedFile(dstRoot, tmpRel, res.BoundedReader(srcFile), copyValidator)
	if err != nil {
		return storage.Object{}, err
	}
	if writtenSize != srcObj.Size {
		_ = dstRoot.Remove(tmpRel)
		return storage.Object{}, storage.ErrCorruptedObject
	}
	if copyChecksum.Algorithm.Valid() {
		copyChecksum.Type = storage.ChecksumTypeFullObject
	}

	return fb.commitStagedObjectWithRoot(ctx, dstRoot, dstBucket.ID, dstKey, tmpRel, writtenSize, md5Hex, sha256Hex, contentType, metaJSON, tagsJSON, hdrs, copyChecksum, res)
}

func (fb *FiletreeBackend) resolveCopyBuckets(ctx context.Context, in storage.CopyObjectInput) (storage.Bucket, storage.Bucket, error) {
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.Bucket{}, storage.Bucket{}, err
	}
	srcBucket, err := fb.getBucket(ctx, in.SourceBucket)
	if err != nil {
		return storage.Bucket{}, storage.Bucket{}, err
	}
	dstBucket, err := fb.getBucket(ctx, in.DestBucket)
	if err != nil {
		return storage.Bucket{}, storage.Bucket{}, err
	}
	if err := storage.ValidateWriteObjectLock(false, in.Retention, in.LegalHold, nowUTC(ctx)); err != nil {
		return storage.Bucket{}, storage.Bucket{}, err
	}
	return srcBucket, dstBucket, nil
}

func (fb *FiletreeBackend) copySameKeyInPlace(
	ctx context.Context,
	srcRoot *os.Root,
	srcObj storage.Object,
	dstBucketID int64,
	srcKey, dstKey string,
	in storage.CopyObjectInput,
	replaceTags bool,
	contentType, metaJSON, tagsJSON string,
	hdrs objectHTTPHeaders,
) (storage.Object, error) {
	info, statErr := srcRoot.Stat(srcKey)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, mapFSError(statErr)
	}
	if info.IsDir() {
		return storage.Object{}, storage.ErrConflict
	}

	dstChecksum, clearParts, checksumChanged, err := resolveFiletreeSameKeyChecksum(srcRoot, srcKey, srcObj, in.ChecksumAlgorithm)
	if err != nil {
		return storage.Object{}, err
	}
	if !in.ReplaceMetadata && !replaceTags && !checksumChanged && !in.HasWebsiteRedirectLocation {
		partsCount, cErr := countObjectParts(ctx, srcObj.ID)
		if cErr != nil {
			return storage.Object{}, cErr
		}
		srcObj.PartsCount = partsCount
		return srcObj, nil
	}

	return sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.Object, error) {
		now := nowUTC(txCtx)
		if _, err := db.Exec(txCtx, `
			UPDATE objects
			SET content_type = ?, user_metadata = ?, tags_json = ?,
			    cache_control = ?, content_disposition = ?, content_encoding = ?, content_language = ?, expires_at_http = ?,
			    website_redirect_location = ?,
			    checksum_algorithm = ?, checksum_type = ?, checksum_value = ?,
			    updated_at = ?
			WHERE id = ?`,
			contentType, metaJSON, tagsJSON,
			optionalStringPtr(hdrs.cacheControl), optionalStringPtr(hdrs.contentDisposition),
			optionalStringPtr(hdrs.contentEncoding), optionalStringPtr(hdrs.contentLanguage), optionalStringPtr(hdrs.expires),
			hdrs.websiteRedirectLocation,
			optionalStringPtr(string(dstChecksum.Algorithm)), optionalStringPtr(string(dstChecksum.Type)), optionalStringPtr(dstChecksum.Value),
			now, srcObj.ID,
		); err != nil {
			return storage.Object{}, err
		}
		if clearParts {
			if _, err := db.Exec(txCtx, "DELETE FROM object_parts WHERE object_id = ?", srcObj.ID); err != nil {
				return storage.Object{}, err
			}
		}
		obj, err := selectObject(txCtx, dstBucketID, dstKey)
		if err != nil {
			return storage.Object{}, err
		}
		partsCount, cErr := countObjectParts(txCtx, obj.ID)
		if cErr != nil {
			return storage.Object{}, cErr
		}
		obj.PartsCount = partsCount
		return obj, nil
	})
}

func resolveFiletreeSameKeyChecksum(
	srcRoot *os.Root,
	srcKey string,
	srcObj storage.Object,
	reqAlg storage.ChecksumAlgorithm,
) (storage.ChecksumValues, bool, bool, error) {
	if !reqAlg.Valid() {
		return srcObj.Checksum, false, false, nil
	}
	if srcObj.Checksum.Algorithm == reqAlg && srcObj.Checksum.Type == storage.ChecksumTypeFullObject && srcObj.Checksum.Value != "" {
		return srcObj.Checksum, false, false, nil
	}
	f, openErr := srcRoot.Open(srcKey)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return storage.ChecksumValues{}, false, false, storage.ErrCorruptedObject
		}
		return storage.ChecksumValues{}, false, false, mapFSError(openErr)
	}
	csVal, csErr := storage.ComputeChecksumReader(reqAlg, f)
	_ = f.Close()
	if csErr != nil {
		return storage.ChecksumValues{}, false, false, csErr
	}
	return storage.ChecksumValues{
		Algorithm: reqAlg,
		Type:      storage.ChecksumTypeFullObject,
		Value:     csVal,
	}, srcObj.Checksum.Algorithm != reqAlg, true, nil
}

func (fb *FiletreeBackend) RenameObject(ctx context.Context, in storage.RenameObjectInput) (storage.Object, error) {
	if in.SourceVersionID != "" {
		return storage.Object{}, fmt.Errorf("%w: rename source versionId is not supported", storage.ErrInvalidArgument)
	}
	bucketName := in.Bucket
	if bucketName == "" {
		bucketName = in.SourceBucket
	}
	if in.SourceBucket != "" && in.SourceBucket != bucketName {
		return storage.Object{}, fmt.Errorf("%w: cross-bucket rename is not supported", storage.ErrInvalidArgument)
	}

	srcKey, err := SafePath(in.SourceKey)
	if err != nil {
		return storage.Object{}, err
	}
	dstKey, err := SafePath(in.DestKey)
	if err != nil {
		return storage.Object{}, err
	}

	b, err := fb.getBucket(ctx, bucketName)
	if err != nil {
		return storage.Object{}, err
	}

	unlockKeys := fb.lockTwoKeys(
		keyLockID{bucketID: b.ID, key: srcKey},
		keyLockID{bucketID: b.ID, key: dstKey},
	)
	defer unlockKeys()

	srcObj, err := selectObject(ctx, b.ID, srcKey)
	if err != nil {
		return storage.Object{}, err
	}
	if srcObj.CorruptedAt != nil {
		return storage.Object{}, storage.ErrCorruptedObject
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return storage.Object{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = root.Close() }()

	if srcKey == dstKey {
		return verifySelfRename(root, srcObj, srcKey, in.DestPreconditions)
	}

	dstObj, err := selectObjectOptional(ctx, b.ID, dstKey)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(dstObj, in.DestPreconditions, true); err != nil {
		return storage.Object{}, err
	}

	dstExists, err := validateRenamePaths(root, srcKey, dstKey)
	if err != nil {
		return storage.Object{}, err
	}

	if err := fb.ensureStaging(root); err != nil {
		return storage.Object{}, err
	}
	if err := fb.ensureParentDirs(root, dstKey); err != nil {
		return storage.Object{}, err
	}

	var backupRel string
	if dstExists {
		backupRel = path.Join(stagingDirName, "rename-bak-"+uuid.NewString()+".tmp")
		if err := root.Rename(dstKey, backupRel); err != nil {
			return storage.Object{}, mapFSError(err)
		}
	}

	if err := fb.moveIntoPlace(root, srcKey, dstKey); err != nil {
		if backupRel != "" {
			_ = fb.moveIntoPlace(root, backupRel, dstKey)
		}
		return storage.Object{}, err
	}

	if err := fb.syncRenameDirs(root, srcKey, dstKey); err != nil {
		fb.rollbackRename(ctx, root, b.ID, srcKey, dstKey, backupRel)
		return storage.Object{}, err
	}

	renamed, err := sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.Object, error) {
		return fb.commitRenameTx(txCtx, b.ID, srcObj.ID, dstKey)
	})
	if err != nil {
		fb.rollbackRename(ctx, root, b.ID, srcKey, dstKey, backupRel)
		return storage.Object{}, err
	}

	if backupRel != "" {
		_ = root.Remove(backupRel)
	}
	fb.pruneEmptyParents(root, srcKey)
	return renamed, nil
}

func verifySelfRename(root *os.Root, srcObj storage.Object, srcKey string, destPrecond storage.Preconditions) (storage.Object, error) {
	if err := storage.EvaluatePreconditions(&srcObj, destPrecond, true); err != nil {
		return storage.Object{}, err
	}
	info, statErr := root.Stat(srcKey)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, mapFSError(statErr)
	}
	if info.IsDir() {
		return storage.Object{}, storage.ErrConflict
	}
	return srcObj, nil
}

func validateRenamePaths(root *os.Root, srcKey, dstKey string) (bool, error) {
	// Check destination path FIRST so directories are never backed up or overwritten.
	dstInfo, dstStatErr := root.Stat(dstKey)
	if dstStatErr == nil && dstInfo.IsDir() {
		return false, storage.ErrConflict
	}
	if dstStatErr != nil && !errors.Is(dstStatErr, os.ErrNotExist) {
		return false, mapFSError(dstStatErr)
	}

	srcInfo, srcStatErr := root.Stat(srcKey)
	if srcStatErr != nil {
		if errors.Is(srcStatErr, os.ErrNotExist) {
			return false, storage.ErrCorruptedObject
		}
		return false, mapFSError(srcStatErr)
	}
	if srcInfo.IsDir() {
		return false, storage.ErrConflict
	}
	return dstStatErr == nil, nil
}

func (fb *FiletreeBackend) syncRenameDirs(root *os.Root, srcKey, dstKey string) error {
	if fb.devMode {
		return nil
	}
	if err := layout.SyncRootDir(root, rootParentDir(dstKey)); err != nil {
		return err
	}
	if rootParentDir(srcKey) != rootParentDir(dstKey) {
		return layout.SyncRootDir(root, rootParentDir(srcKey))
	}
	return nil
}

func (fb *FiletreeBackend) commitRenameTx(txCtx context.Context, bucketID, srcObjID int64, dstKey string) (storage.Object, error) {
	if fb.testBeforeRenameCommit != nil {
		if hookErr := fb.testBeforeRenameCommit(txCtx); hookErr != nil {
			return storage.Object{}, hookErr
		}
	}

	var overwrittenSize int64
	var countDelta int64
	oldDst, oErr := selectObjectOptional(txCtx, bucketID, dstKey)
	if oErr != nil {
		return storage.Object{}, oErr
	}
	if oldDst != nil {
		overwrittenSize = oldDst.Size
		countDelta = -1
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", oldDst.ID); err != nil {
			return storage.Object{}, err
		}
	}

	now := nowUTC(txCtx)
	if _, err := db.Exec(txCtx, "UPDATE objects SET key = ?, updated_at = ? WHERE id = ?", dstKey, now, srcObjID); err != nil {
		return storage.Object{}, err
	}
	if overwrittenSize != 0 || countDelta != 0 {
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = logical_bytes - ?, object_count = object_count + ?, updated_at = ?
			WHERE id = ?`,
			overwrittenSize, countDelta, now, bucketID,
		); err != nil {
			return storage.Object{}, err
		}
	}

	return selectObject(txCtx, bucketID, dstKey)
}

func (fb *FiletreeBackend) rollbackRename(ctx context.Context, root *os.Root, bucketID int64, srcKey, dstKey, backupRel string) {
	if fb.testFailReverseRename {
		fb.markDirtyScan(ctx, bucketID)
		return
	}
	if err := fb.moveIntoPlace(root, dstKey, srcKey); err != nil {
		fb.markDirtyScan(ctx, bucketID)
		return
	}
	if backupRel != "" {
		if err := fb.moveIntoPlace(root, backupRel, dstKey); err != nil {
			fb.markDirtyScan(ctx, bucketID)
			return
		}
	}
}

func (fb *FiletreeBackend) CreateMultipartUpload(ctx context.Context, in storage.CreateMultipartUploadInput) (storage.MultipartUpload, error) {
	if storage.HasAnySSEWriteParams(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.MultipartUpload{}, errFiletreeSSENotSupported()
	}
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	checksumAlg, err := storage.ParseChecksumAlgorithm(string(in.ChecksumAlgorithm))
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.MultipartUpload{}, err
	}
	checksumType, err := storage.ValidateMultipartChecksumConfig(checksumAlg, in.ChecksumType)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	contentType := storage.NormalizeContentType(in.ContentType)
	userMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	metaJSON, err := encodeUserMetadata(userMeta)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.MultipartUpload{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(in.Tags)
	if err != nil {
		return storage.MultipartUpload{}, err
	}

	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateWriteObjectLock(false, in.Retention, in.LegalHold, nowUTC(ctx)); err != nil {
		return storage.MultipartUpload{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	defer func() { _ = root.Close() }()

	if err := fb.ensureStaging(root); err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := checkTargetSlotFreeOfDir(root, key); err != nil {
		return storage.MultipartUpload{}, err
	}

	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.MultipartUpload{}, err
	}
	uploadID := uuid.NewString()
	outTags := map[string]string{}
	if len(in.Tags) > 0 {
		outTags = maps.Clone(in.Tags)
	}
	return sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.MultipartUpload, error) {
		now := nowUTC(txCtx)
		expiresAt := now.Add(fb.multipartTTL)
		id, err := db.SelectOne[int64](txCtx, `
			INSERT INTO multipart_uploads (
				upload_id, bucket_id, key, content_type, user_metadata, tags_json,
				cache_control, content_disposition, content_encoding, content_language, expires_at_http,
				website_redirect_location,
				checksum_algorithm, checksum_type,
				staged_bytes, expires_at, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
			RETURNING id`,
			uploadID, b.ID, key, contentType, metaJSON, tagsJSON,
			optionalStringPtr(in.CacheControl), optionalStringPtr(in.ContentDisposition),
			optionalStringPtr(in.ContentEncoding), optionalStringPtr(in.ContentLanguage), optionalStringPtr(in.Expires),
			in.WebsiteRedirectLocation,
			optionalStringPtr(string(checksumAlg)), optionalStringPtr(string(checksumType)),
			expiresAt, now, now,
		)
		if err != nil {
			return storage.MultipartUpload{}, err
		}
		return storage.MultipartUpload{
			ID:                      id,
			UploadID:                uploadID,
			BucketID:                b.ID,
			Bucket:                  b.Name,
			Key:                     key,
			ContentType:             contentType,
			CacheControl:            in.CacheControl,
			ContentDisposition:      in.ContentDisposition,
			ContentEncoding:         in.ContentEncoding,
			ContentLanguage:         in.ContentLanguage,
			Expires:                 in.Expires,
			UserMetadata:            userMeta,
			Tags:                    outTags,
			ChecksumAlgorithm:       checksumAlg,
			ChecksumType:            checksumType,
			WebsiteRedirectLocation: in.WebsiteRedirectLocation,
			StagedBytes:             0,
			ExpiresAt:               expiresAt,
			CreatedAt:               now,
			UpdatedAt:               now,
		}, nil
	})
}

func (fb *FiletreeBackend) UploadPart(ctx context.Context, in storage.UploadPartInput) (storage.MultipartPart, error) {
	if storage.HasAnySSEWriteParams("", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.MultipartPart{}, errFiletreeSSENotSupported()
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d out of range 1..%d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if in.Body == nil && in.ContentLength > 0 {
		return storage.MultipartPart{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}

	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	// Validate upload existence and reserve quota outside uploadLock so concurrent
	// part uploads (and overlapping retries on the same part number) stream in parallel
	// without deadlocking on the per-upload lock.
	upload, err := selectUpload(ctx, b.ID, key, in.UploadID)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	effectiveSpec, err := storage.PrepareUploadPartChecksum(upload.ChecksumAlgorithm, in.Checksum)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	validator, err := storage.NewChecksumValidator(effectiveSpec)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	body := in.Body
	contentLength := in.ContentLength
	if body == nil {
		body = bytes.NewReader(nil)
		if contentLength < 0 {
			contentLength = 0
		}
	}

	var existingPartBytes int64
	if existingPart, pErr := selectPartOptional(ctx, upload.ID, in.PartNumber); pErr != nil {
		return storage.MultipartPart{}, pErr
	} else if existingPart != nil {
		existingPartBytes = existingPart.Size
	}

	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      b.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: contentLength,
		ExistingBytes: existingPartBytes,
		IsNewObject:   false,
	}, fb.snapshotFn(b.ID))
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer res.Release()

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer func() { _ = root.Close() }()

	staged, err := fb.stagePartToTemp(ctx, root, b.ID, in.UploadID, key, in.PartNumber, contentLength, res.BoundedReader(body), validator)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	return fb.commitStagedPart(ctx, root, b.ID, upload.ID, in.UploadID, key, in.PartNumber, staged, res)
}

func (fb *FiletreeBackend) UploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	if storage.HasAnySSEWriteParams("", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.MultipartPart{}, errFiletreeSSENotSupported()
	}
	if err := storage.ValidateReadSSECustomer("", "", in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d out of range 1..%d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.SourceVersionID != "" && in.SourceVersionID != storage.NullVersionID {
		return storage.MultipartPart{}, storage.ErrNoSuchVersion
	}
	if in.CopySourceRange != nil && (in.CopySourceRange.Suffix != 0 || in.CopySourceRange.End < 0) {
		return storage.MultipartPart{}, storage.ErrInvalidRange
	}
	srcKey, err := SafePath(in.SourceKey)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	dstKey, err := SafePath(in.DestKey)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	srcBucket, err := fb.getBucket(ctx, in.SourceBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	dstBucket, err := fb.getBucket(ctx, in.DestBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	upload, err := selectUpload(ctx, dstBucket.ID, dstKey, in.UploadID)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	dstRoot, err := fb.openBucketRoot(dstBucket.Name)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer func() { _ = dstRoot.Close() }()

	staged, res, err := fb.stagePartCopyFromSource(ctx, srcBucket, srcKey, dstBucket, dstKey, upload, dstRoot, in)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer res.Release()

	return fb.commitStagedPart(ctx, dstRoot, dstBucket.ID, upload.ID, in.UploadID, dstKey, in.PartNumber, staged, res)
}

func (fb *FiletreeBackend) stagePartCopyFromSource(
	ctx context.Context,
	srcBucket storage.Bucket,
	srcKey string,
	dstBucket storage.Bucket,
	dstKey string,
	upload storage.MultipartUpload,
	dstRoot *os.Root,
	in storage.UploadPartCopyInput,
) (stagedPartFile, *quota.Reservation, error) {
	unlockSrc := fb.keyLock.Lock(keyLockID{bucketID: srcBucket.ID, key: srcKey})
	defer unlockSrc()

	srcObj, err := selectObject(ctx, srcBucket.ID, srcKey)
	if err != nil {
		if in.SourceVersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return stagedPartFile{}, nil, storage.ErrNoSuchVersion
		}
		return stagedPartFile{}, nil, err
	}
	if srcObj.CorruptedAt != nil {
		return stagedPartFile{}, nil, storage.ErrCorruptedObject
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return stagedPartFile{}, nil, err
	}

	copyStart, copyLen, err := resolveFiletreeCopyPartRange(in.CopySourceRange, srcObj.Size)
	if err != nil {
		return stagedPartFile{}, nil, err
	}

	srcRoot, err := fb.openBucketRoot(srcBucket.Name)
	if err != nil {
		return stagedPartFile{}, nil, err
	}
	defer func() { _ = srcRoot.Close() }()

	srcFile, openErr := openFiletreeCopySource(srcRoot, srcKey, copyStart)
	if openErr != nil {
		return stagedPartFile{}, nil, openErr
	}
	defer func() { _ = srcFile.Close() }()

	var existingCopyPartBytes int64
	if existingPart, pErr := selectPartOptional(ctx, upload.ID, in.PartNumber); pErr != nil {
		return stagedPartFile{}, nil, pErr
	} else if existingPart != nil {
		existingCopyPartBytes = existingPart.Size
	}

	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      dstBucket.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: copyLen,
		ExistingBytes: existingCopyPartBytes,
		IsNewObject:   false,
	}, fb.snapshotFn(dstBucket.ID))
	if err != nil {
		return stagedPartFile{}, nil, err
	}

	var partValidator *storage.ChecksumValidator
	if upload.ChecksumAlgorithm.Valid() {
		partValidator, err = storage.NewChecksumValidator(storage.ChecksumSpec{Algorithm: upload.ChecksumAlgorithm})
		if err != nil {
			res.Release()
			return stagedPartFile{}, nil, err
		}
	}

	staged, err := fb.stagePartToTemp(ctx, dstRoot, dstBucket.ID, in.UploadID, dstKey, in.PartNumber, copyLen, res.BoundedReader(io.LimitReader(srcFile, copyLen)), partValidator)
	if err != nil {
		res.Release()
		return stagedPartFile{}, nil, err
	}
	return staged, res, nil
}

func resolveFiletreeCopyPartRange(copyRange *storage.ByteRange, srcSize int64) (int64, int64, error) {
	if copyRange == nil {
		return 0, srcSize, nil
	}
	rr, err := copyRange.ResolveCopyRange(srcSize)
	if err != nil {
		return 0, 0, err
	}
	return rr.Start, rr.Length, nil
}

func openFiletreeCopySource(srcRoot *os.Root, srcKey string, copyStart int64) (*os.File, error) {
	srcFile, openErr := srcRoot.Open(srcKey)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return nil, storage.ErrCorruptedObject
		}
		return nil, mapFSError(openErr)
	}
	srcInfo, statErr := srcFile.Stat()
	if statErr != nil {
		_ = srcFile.Close()
		return nil, mapFSError(statErr)
	}
	if srcInfo.IsDir() {
		_ = srcFile.Close()
		return nil, storage.ErrConflict
	}
	if copyStart > 0 {
		if _, err := srcFile.Seek(copyStart, io.SeekStart); err != nil {
			_ = srcFile.Close()
			return nil, fmt.Errorf("seek copy source: %w", err)
		}
	}
	return srcFile, nil
}

type stagedPartFile struct {
	mpDirRel     string
	tmpRel       string
	writtenSize  int64
	md5Hex       string
	checksumVals storage.ChecksumValues
}

func (fb *FiletreeBackend) stagePartToTemp(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	uploadID, key string,
	partNumber int,
	expectedLen int64,
	src io.Reader,
	validator *storage.ChecksumValidator,
) (stagedPartFile, error) {
	if err := fb.ensureStaging(root); err != nil {
		return stagedPartFile{}, err
	}
	mpDirRel := path.Join(stagingDirName, "mp-"+uploadID)
	if err := root.MkdirAll(mpDirRel, layout.DirMode); err != nil {
		return stagedPartFile{}, mapFSError(err)
	}

	tmpRel := path.Join(mpDirRel, fmt.Sprintf("%d.%s.tmp", partNumber, uuid.NewString()))
	writtenSize, _, md5Hex, checksumVals, err := fb.writeStagedFile(root, tmpRel, src, validator)
	if err != nil {
		if _, uErr := selectUpload(ctx, bucketID, key, uploadID); errors.Is(uErr, storage.ErrNoSuchUpload) {
			return stagedPartFile{}, storage.ErrNoSuchUpload
		}
		return stagedPartFile{}, err
	}
	if expectedLen >= 0 && writtenSize != expectedLen {
		_ = root.Remove(tmpRel)
		return stagedPartFile{}, fmt.Errorf("%w: part size mismatch (got %d, want %d)", storage.ErrInvalidArgument, writtenSize, expectedLen)
	}
	return stagedPartFile{
		mpDirRel:     mpDirRel,
		tmpRel:       tmpRel,
		writtenSize:  writtenSize,
		md5Hex:       md5Hex,
		checksumVals: checksumVals,
	}, nil
}

func (fb *FiletreeBackend) commitStagedPart(
	ctx context.Context,
	root *os.Root,
	bucketID, uploadRowID int64,
	uploadID, key string,
	partNumber int,
	staged stagedPartFile,
	res *quota.Reservation,
) (storage.MultipartPart, error) {
	unlockUpload := fb.uploadLock.Lock(uploadID)
	defer unlockUpload()

	if _, uErr := selectUpload(ctx, bucketID, key, uploadID); uErr != nil {
		_ = root.Remove(staged.tmpRel)
		if errors.Is(uErr, storage.ErrNoSuchUpload) {
			_ = root.RemoveAll(staged.mpDirRel)
		}
		return storage.MultipartPart{}, uErr
	}

	partRel := path.Join(staged.mpDirRel, fmt.Sprintf("%d.part", partNumber))
	bakRel, err := fb.swapStagedPartFile(root, staged.mpDirRel, staged.tmpRel, partRel, partNumber)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	var part storage.MultipartPart
	err = fb.quota.WriteGateCommitWithInFlight(ctx, fb.gate, res, bucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		var txErr error
		part, txErr = upsertFiletreePartTx(txCtx, bucketID, uploadRowID, uploadID, key, partNumber, staged.writtenSize, staged.md5Hex, staged.checksumVals, otherInFlightBucketBytes)
		return txErr
	})
	if err != nil {
		rollbackStagedPartFile(root, staged.mpDirRel, partRel, bakRel, errors.Is(err, storage.ErrNoSuchUpload))
		return storage.MultipartPart{}, err
	}

	if bakRel != "" {
		_ = root.Remove(bakRel)
	}
	part.Checksum = staged.checksumVals
	return part, nil
}

func (fb *FiletreeBackend) swapStagedPartFile(root *os.Root, mpDirRel, tmpRel, partRel string, partNumber int) (string, error) {
	var bakRel string
	if _, statErr := root.Stat(partRel); statErr == nil {
		bakRel = path.Join(mpDirRel, fmt.Sprintf("%d.%s.bak", partNumber, uuid.NewString()))
		if err := root.Rename(partRel, bakRel); err != nil {
			_ = root.Remove(tmpRel)
			return "", mapFSError(err)
		}
	}
	if err := root.Rename(tmpRel, partRel); err != nil {
		if bakRel != "" {
			_ = root.Rename(bakRel, partRel)
		}
		_ = root.Remove(tmpRel)
		return "", mapFSError(err)
	}
	if !fb.devMode {
		if err := layout.SyncRootDir(root, mpDirRel); err != nil {
			rollbackStagedPartFile(root, mpDirRel, partRel, bakRel, false)
			return "", err
		}
	}
	return bakRel, nil
}

func rollbackStagedPartFile(root *os.Root, mpDirRel, partRel, bakRel string, uploadMissing bool) {
	if uploadMissing {
		_ = root.RemoveAll(mpDirRel)
		return
	}
	if bakRel != "" {
		_ = root.Rename(bakRel, partRel)
		return
	}
	_ = root.Remove(partRel)
}

func upsertFiletreePartTx(
	txCtx context.Context,
	bucketID, uploadRowID int64,
	uploadID, key string,
	partNumber int,
	writtenSize int64,
	md5Hex string,
	checksumVals storage.ChecksumValues,
	otherInFlightBucketBytes int64,
) (storage.MultipartPart, error) {
	curBucket, bErr := selectBucketByID(txCtx, bucketID)
	if bErr != nil {
		return storage.MultipartPart{}, bErr
	}
	curUpload, uErr := selectUpload(txCtx, bucketID, key, uploadID)
	if uErr != nil {
		return storage.MultipartPart{}, uErr
	}

	var persistedPartCS *string
	if curUpload.ChecksumAlgorithm.Valid() && checksumVals.Algorithm == curUpload.ChecksumAlgorithm {
		persistedPartCS = optionalStringPtr(checksumVals.Value)
	}

	existingPart, pErr := selectPartOptional(txCtx, uploadRowID, partNumber)
	if pErr != nil {
		return storage.MultipartPart{}, pErr
	}

	now := nowUTC(txCtx)
	var oldPartSize int64
	if existingPart != nil {
		oldPartSize = existingPart.Size
	}
	if curBucket.MaxBytes > 0 && curBucket.LogicalBytes+otherInFlightBucketBytes-oldPartSize+writtenSize > curBucket.MaxBytes {
		return storage.MultipartPart{}, storage.ErrQuotaExceeded
	}
	if existingPart != nil {
		if _, err := db.Exec(txCtx, `
			UPDATE multipart_parts
			SET size = ?, etag = ?, blob_id = NULL, blob_offset = 0, checksum_value = ?, updated_at = ?
			WHERE id = ?`,
			writtenSize, md5Hex, persistedPartCS, now, existingPart.ID,
		); err != nil {
			return storage.MultipartPart{}, err
		}
	} else {
		if _, err := db.SelectOne[int64](txCtx, `
			INSERT INTO multipart_parts (
				multipart_upload_id, part_number, size, etag,
				blob_id, blob_offset, checksum_value, created_at, updated_at
			) VALUES (?, ?, ?, ?, NULL, 0, ?, ?, ?)
			RETURNING id`,
			uploadRowID, partNumber, writtenSize, md5Hex, persistedPartCS, now, now,
		); err != nil {
			return storage.MultipartPart{}, err
		}
	}

	deltaStaged := writtenSize - oldPartSize
	if _, err := db.Exec(txCtx, `
		UPDATE multipart_uploads
		SET staged_bytes = staged_bytes + ?, updated_at = ?
		WHERE id = ?`,
		deltaStaged, now, uploadRowID,
	); err != nil {
		return storage.MultipartPart{}, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes + ?, updated_at = ?
		WHERE id = ?`,
		deltaStaged, now, bucketID,
	); err != nil {
		return storage.MultipartPart{}, err
	}

	return selectPart(txCtx, uploadRowID, partNumber)
}

func (fb *FiletreeBackend) CompleteMultipartUpload(ctx context.Context, in storage.CompleteMultipartUploadInput) (storage.Object, error) {
	if storage.HasAnySSEWriteParams("", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.Object{}, errFiletreeSSENotSupported()
	}
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if len(in.Parts) == 0 {
		return storage.Object{}, storage.ErrInvalidPart
	}

	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}

	unlockUpload := fb.uploadLock.Lock(in.UploadID)
	defer unlockUpload()

	unlockKey := fb.keyLock.Lock(keyLockID{bucketID: b.ID, key: key})
	defer unlockKey()

	upload, err := selectUpload(ctx, b.ID, key, in.UploadID)
	if err != nil {
		return storage.Object{}, err
	}

	storedParts, err := selectAllParts(ctx, upload.ID)
	if err != nil {
		return storage.Object{}, err
	}
	partNums, orderedParts, totalSize, finalETag, err := validateFiletreeCompleteParts(in.Parts, storedParts, fb.minMultipartPartSize)
	if err != nil {
		return storage.Object{}, err
	}

	storedSummaries := make([]storage.StoredPartSummary, len(orderedParts))
	for i, sp := range orderedParts {
		storedSummaries[i] = storage.StoredPartSummary{
			PartNumber:    sp.PartNumber,
			Size:          sp.Size,
			ChecksumValue: sp.Checksum.Value,
		}
	}
	finalChecksum, err := storage.ResolveCompleteMultipartChecksum(
		upload.ChecksumAlgorithm,
		upload.ChecksumType,
		in.Parts,
		storedSummaries,
		in,
	)
	if err != nil {
		return storage.Object{}, err
	}

	existingObj, err := selectObjectOptional(ctx, b.ID, key)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(existingObj, in.DestinationPreconditions, true); err != nil {
		return storage.Object{}, err
	}
	if existingObj == nil && b.MaxObjects > 0 && b.ObjectCount >= b.MaxObjects {
		return storage.Object{}, storage.ErrQuotaExceeded
	}

	existingBytes := upload.StagedBytes
	if existingObj != nil {
		existingBytes += existingObj.Size
	}
	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      b.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: totalSize,
		ExistingBytes: existingBytes,
		IsNewObject:   existingObj == nil,
	}, fb.snapshotFn(b.ID))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = root.Close() }()

	if err := fb.ensureStaging(root); err != nil {
		return storage.Object{}, err
	}
	if err := checkTargetSlotFreeOfDir(root, key); err != nil {
		return storage.Object{}, err
	}

	mpDirRel := path.Join(stagingDirName, "mp-"+in.UploadID)
	tmpRel := path.Join(stagingDirName, "put-"+uuid.NewString()+".tmp")
	concatSize, sha256Hex, err := fb.concatenateParts(root, mpDirRel, partNums, tmpRel)
	if err != nil {
		return storage.Object{}, err
	}
	if concatSize != totalSize {
		_ = root.Remove(tmpRel)
		return storage.Object{}, storage.ErrCorruptedObject
	}

	backupRel, err := backupExistingObjectFile(root, key, tmpRel)
	if err != nil {
		return storage.Object{}, err
	}

	if err := fb.moveIntoPlace(root, tmpRel, key); err != nil {
		if backupRel != "" {
			if rbErr := fb.moveIntoPlace(root, backupRel, key); rbErr != nil {
				fb.markDirtyScan(ctx, b.ID)
			}
		}
		_ = root.Remove(tmpRel)
		return storage.Object{}, err
	}

	finalInfo, err := root.Stat(key)
	if err != nil {
		fb.rollbackMovedObject(ctx, root, b.ID, key, backupRel)
		return storage.Object{}, mapFSError(err)
	}
	mtimeNs := finalInfo.ModTime().UnixNano()

	if !fb.devMode {
		if err := layout.SyncRootDir(root, rootParentDir(key)); err != nil {
			fb.rollbackMovedObject(ctx, root, b.ID, key, backupRel)
			return storage.Object{}, err
		}
	}

	metaJSON, err := encodeUserMetadata(upload.UserMetadata)
	if err != nil {
		fb.rollbackMovedObject(ctx, root, b.ID, key, backupRel)
		return storage.Object{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(upload.Tags)
	if err != nil {
		fb.rollbackMovedObject(ctx, root, b.ID, key, backupRel)
		return storage.Object{}, err
	}
	hdrs := objectHTTPHeaders{
		cacheControl:            upload.CacheControl,
		contentDisposition:      upload.ContentDisposition,
		contentEncoding:         upload.ContentEncoding,
		contentLanguage:         upload.ContentLanguage,
		expires:                 upload.Expires,
		websiteRedirectLocation: upload.WebsiteRedirectLocation,
	}

	var committed storage.Object
	err = fb.quota.WriteGateCommitWithInFlight(ctx, fb.gate, res, b.ID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		var txErr error
		committed, txErr = commitFiletreeCompleteMultipartTx(
			txCtx, b.ID, key, in.UploadID, upload.ContentType, metaJSON, tagsJSON, hdrs, finalChecksum, orderedParts, totalSize, finalETag, sha256Hex, mtimeNs, otherInFlightBucketBytes,
		)
		return txErr
	})
	if err != nil {
		fb.rollbackMovedObject(ctx, root, b.ID, key, backupRel)
		return storage.Object{}, err
	}

	if backupRel != "" {
		_ = root.Remove(backupRel)
	}
	_ = root.RemoveAll(mpDirRel)
	return committed, nil
}

func validateFiletreeCompleteParts(reqParts []storage.CompletePart, storedParts []storage.MultipartPart, minPartSize int64) ([]int, []storage.MultipartPart, int64, string, error) {
	partByNum := make(map[int]storage.MultipartPart, len(storedParts))
	for _, sp := range storedParts {
		partByNum[sp.PartNumber] = sp
	}

	partNums := make([]int, len(reqParts))
	orderedParts := make([]storage.MultipartPart, len(reqParts))
	partETags := make([]string, len(reqParts))
	partSizes := make([]int64, len(reqParts))
	var totalSize int64
	prevNum := 0
	for i, reqPart := range reqParts {
		if reqPart.PartNumber < 1 || reqPart.PartNumber > storage.MaxMultipartPartNumber {
			return nil, nil, 0, "", storage.ErrInvalidPart
		}
		if reqPart.PartNumber <= prevNum {
			return nil, nil, 0, "", storage.ErrInvalidPartOrder
		}
		prevNum = reqPart.PartNumber

		sp, ok := partByNum[reqPart.PartNumber]
		if !ok {
			return nil, nil, 0, "", storage.ErrInvalidPart
		}
		if storage.NormalizeETag(reqPart.ETag) != storage.NormalizeETag(sp.ETag) {
			return nil, nil, 0, "", storage.ErrInvalidPart
		}

		partNums[i] = reqPart.PartNumber
		orderedParts[i] = sp
		partETags[i] = sp.ETag
		partSizes[i] = sp.Size
		totalSize += sp.Size
	}
	for i := range len(reqParts) - 1 {
		if partSizes[i] < minPartSize {
			return nil, nil, 0, "", storage.ErrEntityTooSmall
		}
	}

	finalETag, err := storage.ComputeMultipartETag(partETags)
	if err != nil {
		return nil, nil, 0, "", err
	}
	return partNums, orderedParts, totalSize, finalETag, nil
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

func commitFiletreeCompleteMultipartTx(
	txCtx context.Context,
	bucketID int64,
	key, uploadID, contentType, metaJSON, tagsJSON string,
	hdrs objectHTTPHeaders,
	checksum storage.ChecksumValues,
	orderedParts []storage.MultipartPart,
	totalSize int64,
	finalETag, sha256Hex string,
	mtimeNs int64,
	otherInFlightBucketBytes int64,
) (storage.Object, error) {
	curBucket, bErr := selectBucketByID(txCtx, bucketID)
	if bErr != nil {
		return storage.Object{}, bErr
	}
	curUpload, uErr := selectUpload(txCtx, bucketID, key, uploadID)
	if uErr != nil {
		return storage.Object{}, uErr
	}
	curObj, oErr := selectObjectOptional(txCtx, bucketID, key)
	if oErr != nil {
		return storage.Object{}, oErr
	}

	var oldObjSize int64
	if curObj != nil {
		oldObjSize = curObj.Size
	}
	newLogical := max(curBucket.LogicalBytes-curUpload.StagedBytes-oldObjSize+totalSize, 0)
	if curBucket.MaxBytes > 0 && newLogical+otherInFlightBucketBytes > curBucket.MaxBytes {
		return storage.Object{}, storage.ErrQuotaExceeded
	}

	now := nowUTC(txCtx)
	var (
		countDelta int64
		objID      int64
	)
	if curObj != nil {
		oldObjSize = curObj.Size
		objID = curObj.ID
		if _, err := db.Exec(txCtx, `
			UPDATE objects
			SET is_latest = 1, size = ?, etag = ?, sha256 = ?, content_type = ?, user_metadata = ?,
			    tags_json = ?, cache_control = ?, content_disposition = ?, content_encoding = ?, content_language = ?, expires_at_http = ?,
			    website_redirect_location = ?,
			    checksum_algorithm = ?, checksum_type = ?, checksum_value = ?,
			    file_mtime_ns = ?, corrupted_at = NULL, last_verified_at = ?, updated_at = ?
			WHERE id = ?`,
			totalSize, finalETag, sha256Hex, contentType, metaJSON,
			tagsJSON, optionalStringPtr(hdrs.cacheControl), optionalStringPtr(hdrs.contentDisposition),
			optionalStringPtr(hdrs.contentEncoding), optionalStringPtr(hdrs.contentLanguage), optionalStringPtr(hdrs.expires),
			hdrs.websiteRedirectLocation,
			optionalStringPtr(string(checksum.Algorithm)), optionalStringPtr(string(checksum.Type)), optionalStringPtr(checksum.Value),
			mtimeNs, now, now, curObj.ID,
		); err != nil {
			return storage.Object{}, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM object_parts WHERE object_id = ?", curObj.ID); err != nil {
			return storage.Object{}, err
		}
	} else {
		countDelta = 1
		if curBucket.MaxObjects > 0 && curBucket.ObjectCount+1 > curBucket.MaxObjects {
			return storage.Object{}, storage.ErrQuotaExceeded
		}
		var insErr error
		objID, insErr = db.SelectOne[int64](txCtx, `
			INSERT INTO objects (
				bucket_id, key, version_id, is_latest, size, etag, sha256,
				content_type, user_metadata, tags_json,
				cache_control, content_disposition, content_encoding, content_language, expires_at_http,
				website_redirect_location,
				checksum_algorithm, checksum_type, checksum_value,
				file_mtime_ns, corrupted_at, last_verified_at, created_at, updated_at
			) VALUES (?, ?, 'null', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
			RETURNING id`,
			bucketID, key, totalSize, finalETag, sha256Hex, contentType, metaJSON, tagsJSON,
			optionalStringPtr(hdrs.cacheControl), optionalStringPtr(hdrs.contentDisposition),
			optionalStringPtr(hdrs.contentEncoding), optionalStringPtr(hdrs.contentLanguage), optionalStringPtr(hdrs.expires),
			hdrs.websiteRedirectLocation,
			optionalStringPtr(string(checksum.Algorithm)), optionalStringPtr(string(checksum.Type)), optionalStringPtr(checksum.Value),
			mtimeNs, now, now, now,
		)
		if insErr != nil {
			return storage.Object{}, insErr
		}
	}

	partRows := make([]db.Values, 0, len(orderedParts))
	var partOffset int64
	for idx, sp := range orderedParts {
		var partCS *string
		if curUpload.ChecksumAlgorithm.Valid() {
			partCS = optionalStringPtr(sp.Checksum.Value)
		}
		partRows = append(partRows, db.Values{
			"object_id":      objID,
			"part_number":    idx + 1,
			"byte_offset":    partOffset,
			"size":           sp.Size,
			"etag":           sp.ETag,
			"checksum_value": partCS,
		})
		partOffset += sp.Size
	}
	if err := insertObjectPartsBatched(txCtx, partRows); err != nil {
		return storage.Object{}, err
	}

	if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE id = ?", curUpload.ID); err != nil {
		return storage.Object{}, err
	}

	byteDelta := totalSize - curUpload.StagedBytes - oldObjSize
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes + ?, object_count = object_count + ?, updated_at = ?
		WHERE id = ?`,
		byteDelta, countDelta, now, bucketID,
	); err != nil {
		return storage.Object{}, err
	}

	committed, err := selectObject(txCtx, bucketID, key)
	if err != nil {
		return storage.Object{}, err
	}
	committed.PartsCount = len(orderedParts)
	return committed, nil
}

func (fb *FiletreeBackend) AbortMultipartUpload(ctx context.Context, in storage.AbortMultipartUploadInput) error {
	key, err := SafePath(in.Key)
	if err != nil {
		return err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return err
	}

	unlockUpload := fb.uploadLock.Lock(in.UploadID)
	defer unlockUpload()

	err = fb.gate.Write(ctx, func(txCtx context.Context) error {
		upload, err := selectUploadForAbort(txCtx, b.ID, key, in.UploadID)
		if err != nil {
			return err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE id = ?", upload.ID); err != nil {
			return err
		}
		if upload.StagedBytes != 0 {
			if _, err := db.Exec(txCtx, `
				UPDATE buckets
				SET logical_bytes = MAX(0, logical_bytes - ?), updated_at = ?
				WHERE id = ?`,
				upload.StagedBytes, nowUTC(txCtx), b.ID,
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	root, openErr := fb.openBucketRoot(b.Name)
	if openErr == nil {
		_ = root.RemoveAll(path.Join(stagingDirName, "mp-"+in.UploadID))
		_ = root.Close()
	}
	return nil
}

func (fb *FiletreeBackend) ReapExpiredMultipartUploads(ctx context.Context) (int, error) {
	type expiredUpload struct {
		BucketName string `db:"bucket_name"`
		Key        string `db:"key"`
		UploadID   string `db:"upload_id"`
	}
	rows, err := db.Select[expiredUpload](ctx, `
		SELECT b.name AS bucket_name, u.key, u.upload_id
		FROM multipart_uploads u
		JOIN buckets b ON b.id = u.bucket_id
		WHERE b.storage_type = ? AND u.expires_at <= ?
		ORDER BY u.expires_at ASC
	`, string(storage.StorageFiletree), nowUTC(ctx))
	if err != nil {
		return 0, err
	}
	reaped := 0
	for _, r := range rows {
		if err := fb.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
			Bucket:   r.BucketName,
			Key:      r.Key,
			UploadID: r.UploadID,
		}); err != nil {
			if errors.Is(err, storage.ErrNoSuchUpload) || errors.Is(err, storage.ErrNoSuchBucket) {
				continue
			}
			return reaped, err
		}
		reaped++
	}
	return reaped, nil
}

func (fb *FiletreeBackend) ListMultipartUploads(ctx context.Context, in storage.ListMultipartUploadsInput) (storage.ListMultipartUploadsOutput, error) {
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}
	maxUploads, err := normalizeListLimit(in.MaxUploads)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}

	out := storage.ListMultipartUploadsOutput{
		Bucket:         b.Name,
		Prefix:         in.Prefix,
		Delimiter:      in.Delimiter,
		KeyMarker:      in.KeyMarker,
		UploadIDMarker: in.UploadIDMarker,
		MaxUploads:     maxUploads,
		Uploads:        []storage.MultipartUpload{},
		CommonPrefixes: []storage.CommonPrefix{},
	}
	if maxUploads == 0 {
		return out, nil
	}

	keyMarker := in.KeyMarker
	uploadIDMarker := in.UploadIDMarker
	count := 0
	var activeCP string
	var lastConsumedKey string
	var lastConsumedUploadID string

	for {
		rows, err := selectUploadPage(ctx, b.ID, in.Prefix, keyMarker, uploadIDMarker, listBatchSize, in.IncludeExpired)
		if err != nil {
			return storage.ListMultipartUploadsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			u, convErr := row.toStorage(b.Name)
			if convErr != nil {
				return storage.ListMultipartUploadsOutput{}, convErr
			}

			if in.Delimiter != "" {
				rest := strings.TrimPrefix(u.Key, in.Prefix)
				if idx := strings.Index(rest, in.Delimiter); idx >= 0 {
					cp := in.Prefix + rest[:idx+len(in.Delimiter)]
					if cp == activeCP {
						lastConsumedKey = u.Key
						lastConsumedUploadID = u.UploadID
						continue
					}
					if count >= maxUploads {
						out.IsTruncated = true
						out.NextKeyMarker = lastConsumedKey
						out.NextUploadIDMarker = lastConsumedUploadID
						return out, nil
					}
					out.CommonPrefixes = append(out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
					count++
					activeCP = cp
					lastConsumedKey = u.Key
					lastConsumedUploadID = u.UploadID
					continue
				}
			}

			if count >= maxUploads {
				out.IsTruncated = true
				out.NextKeyMarker = lastConsumedKey
				out.NextUploadIDMarker = lastConsumedUploadID
				return out, nil
			}
			activeCP = ""
			out.Uploads = append(out.Uploads, u)
			count++
			lastConsumedKey = u.Key
			lastConsumedUploadID = u.UploadID
		}

		last := rows[len(rows)-1]
		keyMarker = last.Key
		uploadIDMarker = last.UploadID
		if len(rows) < listBatchSize {
			break
		}
	}

	return out, nil
}

func (fb *FiletreeBackend) ListParts(ctx context.Context, in storage.ListPartsInput) (storage.ListPartsOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}
	upload, err := selectUpload(ctx, b.ID, key, in.UploadID)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}
	maxParts, err := normalizeListLimit(in.MaxParts)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	out := storage.ListPartsOutput{
		Bucket:            b.Name,
		Key:               key,
		UploadID:          in.UploadID,
		ChecksumAlgorithm: upload.ChecksumAlgorithm,
		ChecksumType:      upload.ChecksumType,
		PartNumberMarker:  in.PartNumberMarker,
		MaxParts:          maxParts,
		Parts:             []storage.MultipartPart{},
	}
	if maxParts == 0 {
		return out, nil
	}

	rows, err := db.Select[partRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ? AND part_number > ?
		ORDER BY part_number ASC
		LIMIT ?`,
		upload.ID, in.PartNumberMarker, maxParts+1,
	)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	if len(rows) > maxParts {
		out.IsTruncated = true
		rows = rows[:maxParts]
	}
	for _, r := range rows {
		p := r.toStorage()
		if upload.ChecksumAlgorithm.Valid() && p.Checksum.Value != "" {
			p.Checksum.Algorithm = upload.ChecksumAlgorithm
		}
		out.Parts = append(out.Parts, p)
	}
	if out.IsTruncated && len(out.Parts) > 0 {
		out.NextPartNumberMarker = out.Parts[len(out.Parts)-1].PartNumber
	}
	return out, nil
}

func (fb *FiletreeBackend) GetObjectTagging(ctx context.Context, in storage.GetObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	row, err := selectObjectRowForTagging(ctx, b.ID, key, in.VersionID)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	tags, err := storage.DecodeTagsJSON(row.TagsJSON)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return storage.ObjectTaggingOutput{
		VersionID: row.VersionID,
		Tags:      tags,
	}, nil
}

func (fb *FiletreeBackend) PutObjectTagging(ctx context.Context, in storage.PutObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(in.Tags)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}

	versionID, err := sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (string, error) {
		b, err := fb.getBucket(txCtx, in.Bucket)
		if err != nil {
			return "", err
		}
		row, err := selectObjectRowForTagging(txCtx, b.ID, key, in.VersionID)
		if err != nil {
			return "", err
		}
		if _, err := db.Exec(txCtx, "UPDATE objects SET tags_json = ? WHERE id = ?", tagsJSON, row.ID); err != nil {
			return "", err
		}
		return row.VersionID, nil
	})
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	outTags := map[string]string{}
	if len(in.Tags) > 0 {
		outTags = maps.Clone(in.Tags)
	}
	return storage.ObjectTaggingOutput{
		VersionID: versionID,
		Tags:      outTags,
	}, nil
}

func (fb *FiletreeBackend) DeleteObjectTagging(ctx context.Context, in storage.DeleteObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}

	versionID, err := sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (string, error) {
		b, err := fb.getBucket(txCtx, in.Bucket)
		if err != nil {
			return "", err
		}
		row, err := selectObjectRowForTagging(txCtx, b.ID, key, in.VersionID)
		if err != nil {
			return "", err
		}
		if _, err := db.Exec(txCtx, "UPDATE objects SET tags_json = '{}' WHERE id = ?", row.ID); err != nil {
			return "", err
		}
		return row.VersionID, nil
	})
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return storage.ObjectTaggingOutput{
		VersionID: versionID,
		Tags:      map[string]string{},
	}, nil
}

func (fb *FiletreeBackend) GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error) {
	if !naming.ValidBucketName(bucket) {
		return nil, storage.ErrNoSuchBucket
	}
	row, err := selectBucketRowByName(ctx, bucket)
	if err != nil {
		return nil, err
	}
	if storage.StorageType(row.StorageType) != storage.StorageFiletree {
		return nil, fmt.Errorf("%w: bucket %q has storage type %s", storage.ErrConflict, bucket, row.StorageType)
	}
	tags, err := storage.DecodeTagsJSON(row.TagsJSON)
	if err != nil {
		return nil, err
	}
	if len(tags) == 0 {
		return nil, storage.ErrNoSuchTagSet
	}
	return tags, nil
}

func (fb *FiletreeBackend) PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) error {
	if err := storage.ValidateBucketTags(tags); err != nil {
		return err
	}
	tagsJSON, err := storage.EncodeTagsJSON(tags)
	if err != nil {
		return err
	}
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		b, err := fb.getBucket(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET tags_json = ?, updated_at = ? WHERE id = ?", tagsJSON, nowUTC(txCtx), b.ID)
		return err
	})
}

func (fb *FiletreeBackend) DeleteBucketTagging(ctx context.Context, bucket string) error {
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		b, err := fb.getBucket(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET tags_json = '{}', updated_at = ? WHERE id = ?", nowUTC(txCtx), b.ID)
		return err
	})
}

func (fb *FiletreeBackend) GetBucketLifecycle(ctx context.Context, bucket string) (string, error) {
	if !naming.ValidBucketName(bucket) {
		return "", storage.ErrNoSuchBucket
	}
	row, err := selectBucketRowByName(ctx, bucket)
	if err != nil {
		return "", err
	}
	if storage.StorageType(row.StorageType) != storage.StorageFiletree {
		return "", fmt.Errorf("%w: bucket %q has storage type %s", storage.ErrConflict, bucket, row.StorageType)
	}
	if row.LifecycleJSON == nil || strings.TrimSpace(*row.LifecycleJSON) == "" {
		return "", storage.ErrNoSuchLifecycleConfiguration
	}
	return *row.LifecycleJSON, nil
}

func (fb *FiletreeBackend) PutBucketLifecycle(ctx context.Context, bucket string, lifecycleJSON string) error {
	if err := storage.ValidateLifecycleJSON(lifecycleJSON); err != nil {
		return err
	}
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		b, err := fb.getBucket(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET lifecycle_json = ?, updated_at = ? WHERE id = ?", lifecycleJSON, nowUTC(txCtx), b.ID)
		return err
	})
}

func (fb *FiletreeBackend) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		b, err := fb.getBucket(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET lifecycle_json = NULL, updated_at = ? WHERE id = ?", nowUTC(txCtx), b.ID)
		return err
	})
}

func (fb *FiletreeBackend) ListLifecycleObjectPage(ctx context.Context, in storage.ListLifecycleObjectPageInput) (storage.ListLifecycleObjectPageOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}

	limit := storage.NormalizeLifecyclePageLimit(in.Limit)

	type lifecycleRow struct {
		Key             string     `db:"key"`
		VersionID       string     `db:"version_id"`
		IsLatest        bool       `db:"is_latest"`
		IsDeleteMarker  bool       `db:"is_delete_marker"`
		NoncurrentSince *time.Time `db:"noncurrent_since"`
		Size            int64      `db:"size"`
		ETag            string     `db:"etag"`
		TagsJSON        string     `db:"tags_json"`
		CreatedAt       time.Time  `db:"created_at"`
		UpdatedAt       time.Time  `db:"updated_at"`
	}

	var (
		query string
		args  []any
	)
	if in.AfterKey == "" {
		query = `
			SELECT key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, tags_json, created_at, updated_at
			FROM objects
			WHERE bucket_id = ? AND is_latest = 1 AND is_delete_marker = 0
			ORDER BY key COLLATE BINARY ASC
			LIMIT ?`
		args = []any{b.ID, limit + 1}
	} else {
		query = `
			SELECT key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, tags_json, created_at, updated_at
			FROM objects
			WHERE bucket_id = ? AND is_latest = 1 AND is_delete_marker = 0 AND key > ? COLLATE BINARY
			ORDER BY key COLLATE BINARY ASC
			LIMIT ?`
		args = []any{b.ID, in.AfterKey, limit + 1}
	}

	rows, err := db.Select[lifecycleRow](ctx, query, args...)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	if len(rows) == 0 {
		return storage.ListLifecycleObjectPageOutput{}, nil
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	groups := make([]storage.LifecycleKeyGroup, 0, len(rows))
	for _, r := range rows {
		tags, err := storage.DecodeTagsJSON(r.TagsJSON)
		if err != nil {
			return storage.ListLifecycleObjectPageOutput{}, err
		}
		groups = append(groups, storage.LifecycleKeyGroup{
			Key: r.Key,
			Versions: []storage.LifecycleObjectVersion{
				{
					Key:             r.Key,
					VersionID:       r.VersionID,
					IsLatest:        r.IsLatest,
					IsDeleteMarker:  r.IsDeleteMarker,
					Size:            r.Size,
					ETag:            r.ETag,
					CreatedAt:       r.CreatedAt,
					UpdatedAt:       r.UpdatedAt,
					NoncurrentSince: r.NoncurrentSince,
					Tags:            tags,
				},
			},
		})
	}

	out := storage.ListLifecycleObjectPageOutput{
		Keys:    groups,
		HasMore: hasMore,
	}
	if hasMore {
		out.NextAfterKey = rows[len(rows)-1].Key
	}
	return out, nil
}

func (fb *FiletreeBackend) GetObjectLockConfiguration(ctx context.Context, bucket string) (storage.ObjectLockConfig, error) {
	if _, err := fb.getBucket(ctx, bucket); err != nil {
		return storage.ObjectLockConfig{}, err
	}
	return storage.ObjectLockConfig{}, storage.ErrObjectLockConfigurationNotFound
}

func (fb *FiletreeBackend) PutObjectLockConfiguration(ctx context.Context, bucket string, cfg storage.ObjectLockConfig) error {
	if err := storage.ValidateObjectLockConfig(cfg); err != nil {
		return err
	}
	if _, err := fb.getBucket(ctx, bucket); err != nil {
		return err
	}
	return storage.NewS3Error(storage.ErrInvalidBucketState, "filetree buckets do not support object lock")
}

func (fb *FiletreeBackend) GetObjectRetention(ctx context.Context, in storage.GetObjectRetentionInput) (storage.ObjectRetention, error) {
	if _, err := SafePath(in.Key); err != nil {
		return storage.ObjectRetention{}, err
	}
	if _, err := fb.getBucket(ctx, in.Bucket); err != nil {
		return storage.ObjectRetention{}, err
	}
	return storage.ObjectRetention{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
}

func (fb *FiletreeBackend) PutObjectRetention(ctx context.Context, in storage.PutObjectRetentionInput) error {
	if _, err := SafePath(in.Key); err != nil {
		return err
	}
	if in.Retention != nil {
		if err := storage.ValidateWriteObjectLockSyntax(in.Retention, ""); err != nil {
			return err
		}
	}
	if _, err := fb.getBucket(ctx, in.Bucket); err != nil {
		return err
	}
	return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
}

func (fb *FiletreeBackend) GetObjectLegalHold(ctx context.Context, in storage.GetObjectLegalHoldInput) (storage.ObjectLegalHold, error) {
	if _, err := SafePath(in.Key); err != nil {
		return storage.ObjectLegalHold{}, err
	}
	if _, err := fb.getBucket(ctx, in.Bucket); err != nil {
		return storage.ObjectLegalHold{}, err
	}
	return storage.ObjectLegalHold{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
}

func (fb *FiletreeBackend) PutObjectLegalHold(ctx context.Context, in storage.PutObjectLegalHoldInput) error {
	if _, err := SafePath(in.Key); err != nil {
		return err
	}
	if err := storage.ValidateLegalHoldStatus(in.Status); err != nil {
		return err
	}
	if _, err := fb.getBucket(ctx, in.Bucket); err != nil {
		return err
	}
	return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
}

func errFiletreeSSENotSupported() error {
	return storage.NewS3Error(storage.ErrInvalidBucketState, "filetree buckets do not support server-side encryption")
}

func (fb *FiletreeBackend) GetBucketEncryption(ctx context.Context, bucket string) (string, error) {
	if _, err := fb.getBucket(ctx, bucket); err != nil {
		return "", err
	}
	return "", storage.ErrServerSideEncryptionConfigurationNotFound
}

func (fb *FiletreeBackend) PutBucketEncryption(ctx context.Context, bucket string, algorithm string) error {
	if err := storage.ValidateBucketEncryptionAlgorithm(algorithm); err != nil {
		return err
	}
	if _, err := fb.getBucket(ctx, bucket); err != nil {
		return err
	}
	return errFiletreeSSENotSupported()
}

func (fb *FiletreeBackend) DeleteBucketEncryption(ctx context.Context, bucket string) error {
	if _, err := fb.getBucket(ctx, bucket); err != nil {
		return err
	}
	return nil
}

func (fb *FiletreeBackend) GetPublicAccessBlock(ctx context.Context, bucket string) (storage.PublicAccessBlock, error) {
	bkt, err := fb.getBucket(ctx, bucket)
	if err != nil {
		return storage.PublicAccessBlock{}, err
	}
	if bkt.PublicAccessBlock == nil {
		return storage.PublicAccessBlock{}, storage.ErrNoSuchPublicAccessBlockConfiguration
	}
	return *bkt.PublicAccessBlock, nil
}

func (fb *FiletreeBackend) PutPublicAccessBlock(ctx context.Context, bucket string, cfg storage.PublicAccessBlock) error {
	encoded, err := storage.EncodePublicAccessBlockJSON(&cfg)
	if err != nil {
		return err
	}
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		cur, err := selectBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if cur.StorageType != storage.StorageFiletree {
			return fmt.Errorf("%w: bucket %q is %q, not filetree", storage.ErrConflict, bucket, cur.StorageType)
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET public_access_block_config = ?, updated_at = ? WHERE id = ?", encoded, nowUTC(txCtx), cur.ID)
		return err
	})
}

func (fb *FiletreeBackend) DeletePublicAccessBlock(ctx context.Context, bucket string) error {
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		cur, err := selectBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if cur.StorageType != storage.StorageFiletree {
			return fmt.Errorf("%w: bucket %q is %q, not filetree", storage.ErrConflict, bucket, cur.StorageType)
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET public_access_block_config = '', updated_at = ? WHERE id = ?", nowUTC(txCtx), cur.ID)
		return err
	})
}

func (fb *FiletreeBackend) GetBucketWebsite(ctx context.Context, bucket string) (storage.WebsiteConfig, error) {
	bkt, err := fb.getBucket(ctx, bucket)
	if err != nil {
		return storage.WebsiteConfig{}, err
	}
	if bkt.WebsiteConfig == nil {
		return storage.WebsiteConfig{}, storage.ErrNoSuchWebsiteConfiguration
	}
	return *bkt.WebsiteConfig.Clone(), nil
}

func (fb *FiletreeBackend) PutBucketWebsite(ctx context.Context, bucket string, cfg storage.WebsiteConfig) error {
	if err := storage.ValidateWebsiteConfig(cfg); err != nil {
		return err
	}
	encoded, err := storage.EncodeWebsiteConfigJSON(&cfg)
	if err != nil {
		return err
	}
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		cur, err := selectBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if cur.StorageType != storage.StorageFiletree {
			return fmt.Errorf("%w: bucket %q is %q, not filetree", storage.ErrConflict, bucket, cur.StorageType)
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET website_config = ?, updated_at = ? WHERE id = ?", encoded, nowUTC(txCtx), cur.ID)
		return err
	})
}

func (fb *FiletreeBackend) DeleteBucketWebsite(ctx context.Context, bucket string) error {
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		cur, err := selectBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if cur.StorageType != storage.StorageFiletree {
			return fmt.Errorf("%w: bucket %q is %q, not filetree", storage.ErrConflict, bucket, cur.StorageType)
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET website_config = '', updated_at = ? WHERE id = ?", nowUTC(txCtx), cur.ID)
		return err
	})
}

func (fb *FiletreeBackend) GetBucketNotification(ctx context.Context, bucket string) (storage.NotificationConfig, error) {
	bkt, err := fb.getBucket(ctx, bucket)
	if err != nil {
		return storage.NotificationConfig{}, err
	}
	return storage.DecodeNotificationConfigJSON(bkt.NotificationConfig)
}

func (fb *FiletreeBackend) PutBucketNotification(ctx context.Context, bucket string, cfg storage.NotificationConfig) error {
	norm, err := storage.NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return err
	}
	encoded, err := storage.EncodeNotificationConfigJSON(norm)
	if err != nil {
		return err
	}
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		cur, err := selectBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if cur.StorageType != storage.StorageFiletree {
			return fmt.Errorf("%w: bucket %q is %q, not filetree", storage.ErrConflict, bucket, cur.StorageType)
		}
		if err := storage.ValidateEnabledWebhookTargets(txCtx, norm); err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET notification_config = ?, updated_at = ? WHERE id = ?", encoded, nowUTC(txCtx), cur.ID)
		return err
	})
}

func (fb *FiletreeBackend) DeleteBucketNotification(ctx context.Context, bucket string) error {
	return fb.gate.Write(ctx, func(txCtx context.Context) error {
		cur, err := selectBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if cur.StorageType != storage.StorageFiletree {
			return fmt.Errorf("%w: bucket %q is %q, not filetree", storage.ErrConflict, bucket, cur.StorageType)
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET notification_config = '', updated_at = ? WHERE id = ?", nowUTC(txCtx), cur.ID)
		return err
	})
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

func (fb *FiletreeBackend) concatenateParts(root *os.Root, mpDirRel string, partNums []int, tmpRel string) (int64, string, error) {
	dst, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_RDWR, layout.FileMode)
	if err != nil {
		return 0, "", mapFSError(err)
	}

	shaH := sha256.New()
	mw := io.MultiWriter(dst, shaH)
	var total int64

	for _, num := range partNums {
		partRel := path.Join(mpDirRel, fmt.Sprintf("%d.part", num))
		partFile, err := root.Open(partRel)
		if err != nil {
			_ = dst.Close()
			_ = root.Remove(tmpRel)
			if errors.Is(err, os.ErrNotExist) {
				return 0, "", storage.ErrCorruptedObject
			}
			return 0, "", mapFSError(err)
		}
		n, copyErr := io.Copy(mw, partFile)
		closeErr := partFile.Close()
		if copyErr != nil {
			_ = dst.Close()
			_ = root.Remove(tmpRel)
			return 0, "", copyErr
		}
		if closeErr != nil {
			_ = dst.Close()
			_ = root.Remove(tmpRel)
			return 0, "", closeErr
		}
		total += n
	}

	if !fb.devMode {
		if err := dst.Sync(); err != nil {
			_ = dst.Close()
			_ = root.Remove(tmpRel)
			return 0, "", err
		}
	}
	if err := dst.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return 0, "", err
	}

	return total, hex.EncodeToString(shaH.Sum(nil)), nil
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

func (fb *FiletreeBackend) getBucket(ctx context.Context, name string) (storage.Bucket, error) {
	if !naming.ValidBucketName(name) {
		return storage.Bucket{}, storage.ErrNoSuchBucket
	}
	b, err := selectBucketByName(ctx, name)
	if err != nil {
		return storage.Bucket{}, err
	}
	if b.StorageType != storage.StorageFiletree {
		return storage.Bucket{}, fmt.Errorf("%w: bucket %q has storage type %s", storage.ErrConflict, name, b.StorageType)
	}
	return b, nil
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

func optionalStringPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

type bucketRow struct {
	ID                      int64     `db:"id"`
	Name                    string    `db:"name"`
	StorageType             string    `db:"storage_type"`
	OwnerID                 *int64    `db:"owner_id"`
	AnonymousAccess         string    `db:"anonymous_access"`
	CORSRules               *string   `db:"cors_rules"`
	VersioningStatus        string    `db:"versioning_status"`
	PublicAccessBlockConfig string    `db:"public_access_block_config"`
	WebsiteConfig           string    `db:"website_config"`
	NotificationConfig      string    `db:"notification_config"`
	TagsJSON                string    `db:"tags_json"`
	LifecycleJSON           *string   `db:"lifecycle_json"`
	MaxBytes                int64     `db:"max_bytes"`
	MaxObjects              int64     `db:"max_objects"`
	LogicalBytes            int64     `db:"logical_bytes"`
	ObjectCount             int64     `db:"object_count"`
	DirtyScan               bool      `db:"dirty_scan"`
	CreatedAt               time.Time `db:"created_at"`
	UpdatedAt               time.Time `db:"updated_at"`
}

func (r bucketRow) toStorage() (storage.Bucket, error) {
	pab, err := storage.DecodePublicAccessBlockJSON(r.PublicAccessBlockConfig)
	if err != nil {
		return storage.Bucket{}, fmt.Errorf("decode public_access_block_config for bucket %q: %w", r.Name, err)
	}
	websiteCfg, err := storage.DecodeWebsiteConfigJSON(r.WebsiteConfig)
	if err != nil {
		return storage.Bucket{}, fmt.Errorf("decode website_config for bucket %q: %w", r.Name, err)
	}
	return storage.Bucket{
		ID:                 r.ID,
		Name:               r.Name,
		StorageType:        storage.StorageType(r.StorageType),
		OwnerID:            r.OwnerID,
		AnonymousAccess:    storage.AnonymousAccess(r.AnonymousAccess),
		CORSRules:          derefString(r.CORSRules),
		VersioningStatus:   r.VersioningStatus,
		PublicAccessBlock:  pab,
		WebsiteConfig:      websiteCfg,
		NotificationConfig: r.NotificationConfig,
		LifecycleJSON:      derefString(r.LifecycleJSON),
		MaxBytes:           r.MaxBytes,
		MaxObjects:         r.MaxObjects,
		LogicalBytes:       r.LogicalBytes,
		ObjectCount:        r.ObjectCount,
		DirtyScan:          r.DirtyScan,
		CreatedAt:          r.CreatedAt,
		UpdatedAt:          r.UpdatedAt,
	}, nil
}

func selectBucketRowByName(ctx context.Context, name string) (bucketRow, error) {
	row, err := db.SelectOne[bucketRow](ctx, `
		SELECT id, name, storage_type, owner_id, anonymous_access, cors_rules,
		       versioning_status, public_access_block_config, website_config, notification_config, tags_json, lifecycle_json,
		       max_bytes, max_objects, logical_bytes, object_count, dirty_scan,
		       created_at, updated_at
		FROM buckets
		WHERE name = ?`, name)
	if err != nil {
		if db.IsNotFound(err) {
			return bucketRow{}, storage.ErrNoSuchBucket
		}
		return bucketRow{}, err
	}
	return row, nil
}

func selectBucketByName(ctx context.Context, name string) (storage.Bucket, error) {
	row, err := selectBucketRowByName(ctx, name)
	if err != nil {
		return storage.Bucket{}, err
	}
	return row.toStorage()
}

func selectBucketByID(ctx context.Context, id int64) (storage.Bucket, error) {
	row, err := db.SelectOne[bucketRow](ctx, `
		SELECT id, name, storage_type, owner_id, anonymous_access, cors_rules,
		       versioning_status, public_access_block_config, website_config, notification_config, tags_json, lifecycle_json,
		       max_bytes, max_objects, logical_bytes, object_count, dirty_scan,
		       created_at, updated_at
		FROM buckets
		WHERE id = ?`, id)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.Bucket{}, storage.ErrNoSuchBucket
		}
		return storage.Bucket{}, err
	}
	return row.toStorage()
}

type objectRow struct {
	ID                      int64      `db:"id"`
	BucketID                int64      `db:"bucket_id"`
	Key                     string     `db:"key"`
	VersionID               string     `db:"version_id"`
	IsLatest                bool       `db:"is_latest"`
	IsDeleteMarker          bool       `db:"is_delete_marker"`
	NoncurrentSince         *time.Time `db:"noncurrent_since"`
	Size                    int64      `db:"size"`
	ETag                    string     `db:"etag"`
	SHA256                  *string    `db:"sha256"`
	ContentType             string     `db:"content_type"`
	CacheControl            *string    `db:"cache_control"`
	ContentDisposition      *string    `db:"content_disposition"`
	ContentEncoding         *string    `db:"content_encoding"`
	ContentLanguage         *string    `db:"content_language"`
	ExpiresAtHTTP           *string    `db:"expires_at_http"`
	UserMetadata            string     `db:"user_metadata"`
	TagsJSON                string     `db:"tags_json"`
	FileMtimeNs             *int64     `db:"file_mtime_ns"`
	CorruptedAt             *time.Time `db:"corrupted_at"`
	LastVerifiedAt          *time.Time `db:"last_verified_at"`
	ChecksumAlgorithm       *string    `db:"checksum_algorithm"`
	ChecksumType            *string    `db:"checksum_type"`
	ChecksumValue           *string    `db:"checksum_value"`
	WebsiteRedirectLocation string     `db:"website_redirect_location"`
	CreatedAt               time.Time  `db:"created_at"`
	UpdatedAt               time.Time  `db:"updated_at"`
}

func (r objectRow) toStorage() (storage.Object, error) {
	meta, err := decodeUserMetadata(r.UserMetadata)
	if err != nil {
		return storage.Object{}, err
	}
	tags, err := storage.DecodeTagsJSON(r.TagsJSON)
	if err != nil {
		return storage.Object{}, err
	}
	return storage.Object{
		ID:                 r.ID,
		BucketID:           r.BucketID,
		Key:                r.Key,
		VersionID:          r.VersionID,
		IsLatest:           r.IsLatest,
		IsDeleteMarker:     r.IsDeleteMarker,
		NoncurrentSince:    r.NoncurrentSince,
		Size:               r.Size,
		ETag:               r.ETag,
		SHA256:             r.SHA256,
		ContentType:        r.ContentType,
		CacheControl:       derefString(r.CacheControl),
		ContentDisposition: derefString(r.ContentDisposition),
		ContentEncoding:    derefString(r.ContentEncoding),
		ContentLanguage:    derefString(r.ContentLanguage),
		Expires:            derefString(r.ExpiresAtHTTP),
		UserMetadata:       meta,
		TagCount:           len(tags),
		FileMtimeNs:        r.FileMtimeNs,
		CorruptedAt:        r.CorruptedAt,
		LastVerifiedAt:     r.LastVerifiedAt,
		Checksum: storage.ChecksumValues{
			Algorithm: storage.ChecksumAlgorithm(derefString(r.ChecksumAlgorithm)),
			Type:      storage.ChecksumType(derefString(r.ChecksumType)),
			Value:     derefString(r.ChecksumValue),
		},
		WebsiteRedirectLocation: r.WebsiteRedirectLocation,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
	}, nil
}

const objectSelectColumns = `id, bucket_id, key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, sha256,
		       content_type, cache_control, content_disposition, content_encoding, content_language, expires_at_http,
		       user_metadata, tags_json, file_mtime_ns, corrupted_at,
		       last_verified_at, checksum_algorithm, checksum_type, checksum_value, website_redirect_location, created_at, updated_at`

func selectObject(ctx context.Context, bucketID int64, key string) (storage.Object, error) {
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = ? AND key = ? AND version_id = 'null'`, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.Object{}, storage.ErrNoSuchKey
		}
		return storage.Object{}, err
	}
	return row.toStorage()
}

func selectObjectTagsJSONByID(ctx context.Context, id int64) (string, error) {
	raw, err := db.SelectOne[string](ctx, "SELECT tags_json FROM objects WHERE id = ?", id)
	if err != nil {
		if db.IsNotFound(err) {
			return "{}", storage.ErrNoSuchKey
		}
		return "", err
	}
	return raw, nil
}

func selectObjectRowForTagging(ctx context.Context, bucketID int64, key, versionID string) (objectRow, error) {
	var (
		row objectRow
		err error
	)
	if versionID == "" {
		row, err = db.SelectOne[objectRow](ctx, `
			SELECT `+objectSelectColumns+`
			FROM objects
			WHERE bucket_id = ? AND key = ? AND is_latest = 1`, bucketID, key)
		if err != nil {
			if db.IsNotFound(err) {
				return objectRow{}, storage.ErrNoSuchKey
			}
			return objectRow{}, err
		}
	} else {
		row, err = db.SelectOne[objectRow](ctx, `
			SELECT `+objectSelectColumns+`
			FROM objects
			WHERE bucket_id = ? AND key = ? AND version_id = ?`, bucketID, key, versionID)
		if err != nil {
			if db.IsNotFound(err) {
				return objectRow{}, storage.ErrNoSuchVersion
			}
			return objectRow{}, err
		}
	}
	if row.IsDeleteMarker {
		return objectRow{}, &storage.DeleteMarkerError{
			VersionID:        row.VersionID,
			LastModified:     row.UpdatedAt,
			IsLatest:         row.IsLatest,
			MethodNotAllowed: true,
		}
	}
	return row, nil
}

func selectObjectOptional(ctx context.Context, bucketID int64, key string) (*storage.Object, error) {
	obj, err := selectObject(ctx, bucketID, key)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchKey) {
			return nil, nil
		}
		return nil, err
	}
	return &obj, nil
}

func selectObjectPage(ctx context.Context, bucketID int64, prefix, afterKey string, limit int) ([]objectRow, error) {
	var args []any
	var sb strings.Builder
	sb.WriteString(`
		SELECT ` + objectSelectColumns + `
		FROM objects
		WHERE bucket_id = ? AND is_latest = 1 AND is_delete_marker = 0`)
	args = append(args, bucketID)

	if prefix != "" {
		sb.WriteString(" AND key >= ? COLLATE BINARY")
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			sb.WriteString(" AND key < ? COLLATE BINARY")
			args = append(args, upper)
		}
	}
	if afterKey != "" {
		sb.WriteString(" AND key > ? COLLATE BINARY")
		args = append(args, afterKey)
	}
	sb.WriteString(" ORDER BY key COLLATE BINARY ASC LIMIT ?")
	args = append(args, limit)

	return db.Select[objectRow](ctx, sb.String(), args...)
}

type uploadRow struct {
	ID                      int64     `db:"id"`
	UploadID                string    `db:"upload_id"`
	BucketID                int64     `db:"bucket_id"`
	Key                     string    `db:"key"`
	ContentType             string    `db:"content_type"`
	CacheControl            *string   `db:"cache_control"`
	ContentDisposition      *string   `db:"content_disposition"`
	ContentEncoding         *string   `db:"content_encoding"`
	ContentLanguage         *string   `db:"content_language"`
	ExpiresAtHTTP           *string   `db:"expires_at_http"`
	UserMetadata            string    `db:"user_metadata"`
	TagsJSON                string    `db:"tags_json"`
	ChecksumAlgorithm       *string   `db:"checksum_algorithm"`
	ChecksumType            *string   `db:"checksum_type"`
	WebsiteRedirectLocation string    `db:"website_redirect_location"`
	StagedBytes             int64     `db:"staged_bytes"`
	ExpiresAt               time.Time `db:"expires_at"`
	CreatedAt               time.Time `db:"created_at"`
	UpdatedAt               time.Time `db:"updated_at"`
}

func (r uploadRow) toStorage(bucketName string) (storage.MultipartUpload, error) {
	meta, err := decodeUserMetadata(r.UserMetadata)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	tags, err := storage.DecodeTagsJSON(r.TagsJSON)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	return storage.MultipartUpload{
		ID:                      r.ID,
		UploadID:                r.UploadID,
		BucketID:                r.BucketID,
		Bucket:                  bucketName,
		Key:                     r.Key,
		ContentType:             r.ContentType,
		CacheControl:            derefString(r.CacheControl),
		ContentDisposition:      derefString(r.ContentDisposition),
		ContentEncoding:         derefString(r.ContentEncoding),
		ContentLanguage:         derefString(r.ContentLanguage),
		Expires:                 derefString(r.ExpiresAtHTTP),
		UserMetadata:            meta,
		Tags:                    tags,
		ChecksumAlgorithm:       storage.ChecksumAlgorithm(derefString(r.ChecksumAlgorithm)),
		ChecksumType:            storage.ChecksumType(derefString(r.ChecksumType)),
		WebsiteRedirectLocation: r.WebsiteRedirectLocation,
		StagedBytes:             r.StagedBytes,
		ExpiresAt:               r.ExpiresAt,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
	}, nil
}

const uploadSelectColumns = `id, upload_id, bucket_id, key, content_type, cache_control, content_disposition, content_encoding, content_language, expires_at_http, user_metadata, tags_json,
		       checksum_algorithm, checksum_type, website_redirect_location, staged_bytes, expires_at, created_at, updated_at`

func selectUploadForAbort(ctx context.Context, bucketID int64, key, uploadID string) (storage.MultipartUpload, error) {
	row, err := db.SelectOne[uploadRow](ctx, `
		SELECT `+uploadSelectColumns+`
		FROM multipart_uploads
		WHERE upload_id = ? AND bucket_id = ? AND key = ?`, uploadID, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.MultipartUpload{}, storage.ErrNoSuchUpload
		}
		return storage.MultipartUpload{}, err
	}
	return row.toStorage("")
}

func selectUpload(ctx context.Context, bucketID int64, key, uploadID string) (storage.MultipartUpload, error) {
	up, err := selectUploadForAbort(ctx, bucketID, key, uploadID)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if !up.ExpiresAt.IsZero() && !nowUTC(ctx).Before(up.ExpiresAt) {
		return storage.MultipartUpload{}, storage.ErrNoSuchUpload
	}
	return up, nil
}

func selectUploadPage(ctx context.Context, bucketID int64, prefix, keyMarker, uploadIDMarker string, limit int, includeExpired bool) ([]uploadRow, error) {
	var args []any
	var sb strings.Builder
	sb.WriteString(`
		SELECT ` + uploadSelectColumns + `
		FROM multipart_uploads
		WHERE bucket_id = ?`)
	args = append(args, bucketID)
	if !includeExpired {
		sb.WriteString(" AND expires_at > ?")
		args = append(args, nowUTC(ctx))
	}

	if prefix != "" {
		sb.WriteString(" AND key >= ? COLLATE BINARY")
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			sb.WriteString(" AND key < ? COLLATE BINARY")
			args = append(args, upper)
		}
	}
	if keyMarker != "" && uploadIDMarker != "" {
		sb.WriteString(" AND (key > ? COLLATE BINARY OR (key = ? COLLATE BINARY AND upload_id > ?))")
		args = append(args, keyMarker, keyMarker, uploadIDMarker)
	} else if keyMarker != "" {
		sb.WriteString(" AND key > ? COLLATE BINARY")
		args = append(args, keyMarker)
	}
	sb.WriteString(" ORDER BY key COLLATE BINARY ASC, upload_id ASC LIMIT ?")
	args = append(args, limit)

	return db.Select[uploadRow](ctx, sb.String(), args...)
}

type partRow struct {
	ID                int64     `db:"id"`
	MultipartUploadID int64     `db:"multipart_upload_id"`
	PartNumber        int       `db:"part_number"`
	Size              int64     `db:"size"`
	ETag              string    `db:"etag"`
	BlobID            *int64    `db:"blob_id"`
	BlobOffset        int64     `db:"blob_offset"`
	ChecksumValue     *string   `db:"checksum_value"`
	CreatedAt         time.Time `db:"created_at"`
	UpdatedAt         time.Time `db:"updated_at"`
}

func (r partRow) toStorage() storage.MultipartPart {
	return storage.MultipartPart{
		ID:                r.ID,
		MultipartUploadID: r.MultipartUploadID,
		PartNumber:        r.PartNumber,
		Size:              r.Size,
		ETag:              r.ETag,
		BlobID:            r.BlobID,
		BlobOffset:        r.BlobOffset,
		Checksum: storage.ChecksumValues{
			Value: derefString(r.ChecksumValue),
		},
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}
}

func selectPart(ctx context.Context, uploadRowID int64, partNumber int) (storage.MultipartPart, error) {
	row, err := db.SelectOne[partRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ? AND part_number = ?`, uploadRowID, partNumber)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.MultipartPart{}, storage.ErrInvalidPart
		}
		return storage.MultipartPart{}, err
	}
	return row.toStorage(), nil
}

func selectPartOptional(ctx context.Context, uploadRowID int64, partNumber int) (*storage.MultipartPart, error) {
	p, err := selectPart(ctx, uploadRowID, partNumber)
	if err != nil {
		if errors.Is(err, storage.ErrInvalidPart) {
			return nil, nil
		}
		return nil, err
	}
	return &p, nil
}

func selectAllParts(ctx context.Context, uploadRowID int64) ([]storage.MultipartPart, error) {
	rows, err := db.Select[partRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ?
		ORDER BY part_number ASC`, uploadRowID)
	if err != nil {
		return nil, err
	}
	out := make([]storage.MultipartPart, len(rows))
	for i, r := range rows {
		out[i] = r.toStorage()
	}
	return out, nil
}

type objectPartRow struct {
	PartNumber    int     `db:"part_number"`
	ByteOffset    int64   `db:"byte_offset"`
	Size          int64   `db:"size"`
	ETag          string  `db:"etag"`
	ChecksumValue *string `db:"checksum_value"`
}

func (r objectPartRow) toStorage() storage.ObjectPart {
	return storage.ObjectPart{
		PartNumber:    r.PartNumber,
		ByteOffset:    r.ByteOffset,
		Size:          r.Size,
		ETag:          r.ETag,
		ChecksumValue: derefString(r.ChecksumValue),
	}
}

func selectObjectParts(ctx context.Context, objectID int64) ([]storage.ObjectPart, error) {
	rows, err := db.Select[objectPartRow](ctx, `
		SELECT part_number, byte_offset, size, etag, checksum_value
		FROM object_parts
		WHERE object_id = ?
		ORDER BY part_number ASC`, objectID)
	if err != nil {
		return nil, err
	}
	out := make([]storage.ObjectPart, len(rows))
	for i, r := range rows {
		out[i] = r.toStorage()
	}
	return out, nil
}

func selectObjectPartsPage(ctx context.Context, objectID int64, marker, limit int) ([]storage.ObjectPart, error) {
	rows, err := db.Select[objectPartRow](ctx, `
		SELECT part_number, byte_offset, size, etag, checksum_value
		FROM object_parts
		WHERE object_id = ? AND part_number > ?
		ORDER BY part_number ASC
		LIMIT ?`, objectID, marker, limit)
	if err != nil {
		return nil, err
	}
	out := make([]storage.ObjectPart, len(rows))
	for i, r := range rows {
		out[i] = r.toStorage()
	}
	return out, nil
}

func countObjectParts(ctx context.Context, objectID int64) (int, error) {
	return db.SelectOne[int](ctx, "SELECT COUNT(*) FROM object_parts WHERE object_id = ?", objectID)
}

func insertObjectPartsBatched(ctx context.Context, rows []db.Values) error {
	const batchSize = 1000
	for start := 0; start < len(rows); start += batchSize {
		end := min(start+batchSize, len(rows))
		if err := db.Table("object_parts").Insert(ctx, rows[start:end]...); err != nil {
			return err
		}
	}
	return nil
}

func normalizeListLimit(raw *int) (int, error) {
	if raw == nil {
		return maxListLimit, nil
	}
	if *raw < 0 {
		return 0, fmt.Errorf("%w: negative max limit %d", storage.ErrInvalidArgument, *raw)
	}
	if *raw > maxListLimit {
		return maxListLimit, nil
	}
	return *raw, nil
}

func encodeUserMetadata(meta map[string]string) (string, error) {
	if len(meta) == 0 {
		return "{}", nil
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("encode user metadata: %w", err)
	}
	return string(b), nil
}

func decodeUserMetadata(raw string) (map[string]string, error) {
	if raw == "" || raw == "{}" {
		return map[string]string{}, nil
	}
	var meta map[string]string
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return nil, fmt.Errorf("decode user metadata: %w", err)
	}
	if meta == nil {
		return map[string]string{}, nil
	}
	return meta, nil
}

func nowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}
