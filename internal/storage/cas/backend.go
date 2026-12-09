package cas

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

const (
	defaultMultipartTTL = 7 * 24 * time.Hour
	blobFileMode        = os.FileMode(0o444)
	maxListLimit        = 1000
	segmentInsertBatch  = 1000
)

// Config configures a CAS storage backend.
type Config struct {
	Dirs         layout.Dirs
	Gate         *sqlitex.WriterGate
	Quota        *quota.Manager
	KeyRing      *sse.KeyRing
	DevMode      bool
	MultipartTTL time.Duration
	// MinMultipartPartSize overrides storage.MinMultipartPartSize when > 0 (test-only; never expose via CLI flags or env vars).
	MinMultipartPartSize int64
}

// Backend implements storage.Backend and storage.BlobStore for content-addressable `cas` buckets.
type Backend struct {
	dirs                 layout.Dirs
	gate                 *sqlitex.WriterGate
	quota                *quota.Manager
	keyRing              *sse.KeyRing
	devMode              bool
	multipartTTL         time.Duration
	minMultipartPartSize int64
	digestLock           digestLocker
	staging              *StagingRegistry
	pins                 *blobPinRegistry
}

// CasBackend aliases Backend for callers referencing the component name directly.
type CasBackend = Backend

var (
	_ storage.Backend   = (*Backend)(nil)
	_ storage.BlobStore = (*Backend)(nil)
)

// New constructs a CasBackend and ensures CAS blob and staging directories exist.
func New(cfg Config) (*Backend, error) {
	if strings.TrimSpace(cfg.Dirs.CASDir) == "" {
		return nil, errors.New("cas backend requires non-empty Dirs.CASDir")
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

	for _, dir := range []string{cfg.Dirs.CASDir, cfg.Dirs.CASBlobsDir(), cfg.Dirs.CASStagingDir()} {
		if err := os.MkdirAll(dir, layout.DirMode); err != nil {
			return nil, fmt.Errorf("create cas dir %s: %w", dir, err)
		}
	}

	keyRing := cfg.KeyRing
	if keyRing == nil {
		if cfg.DevMode {
			var krErr error
			keyRing, krErr = sse.NewEphemeralKeyRing()
			if krErr != nil {
				return nil, fmt.Errorf("init ephemeral sse keyring: %w", krErr)
			}
		} else {
			keyRing, _ = sse.NewKeyRing(false, "")
		}
	}

	return &Backend{
		dirs:                 cfg.Dirs,
		gate:                 gate,
		quota:                qm,
		keyRing:              keyRing,
		devMode:              cfg.DevMode,
		multipartTTL:         ttl,
		minMultipartPartSize: minPartSize,
		staging:              NewStagingRegistry(time.Now().UTC()),
		pins:                 newBlobPinRegistry(),
	}, nil
}

// Kind returns storage.StorageCAS.
func (b *Backend) Kind() storage.StorageType {
	return storage.StorageCAS
}

// TrackStaging registers an active staging temp path so orphan sweepers skip it.
func (b *Backend) TrackStaging(path string) func() {
	return b.staging.Track(path)
}

// BootWatermark returns the server boot watermark recorded when the backend started.
func (b *Backend) BootWatermark() time.Time {
	return b.staging.BootWatermark()
}

// IsStagingActive reports whether path is currently registered in the active staging registry.
func (b *Backend) IsStagingActive(path string) bool {
	return b.staging.IsActive(path)
}

// CreateBucket creates a new `cas` bucket row in SQLite.
func (b *Backend) CreateBucket(ctx context.Context, in storage.CreateBucketInput) (storage.Bucket, error) {
	if !naming.ValidBucketName(in.Name) {
		return storage.Bucket{}, storage.ErrInvalidBucketName
	}
	kind := in.StorageType
	if kind == "" {
		kind = storage.StorageCAS
	}
	if !kind.Valid() {
		return storage.Bucket{}, fmt.Errorf("%w: %q", storage.ErrInvalidStorageType, in.StorageType)
	}
	if kind != storage.StorageCAS {
		return storage.Bucket{}, fmt.Errorf("%w: cas backend cannot create %q bucket", storage.ErrConflict, kind)
	}

	access := in.AnonymousAccess
	if access == "" {
		access = storage.AccessPrivate
	}
	if !access.Valid() {
		return storage.Bucket{}, fmt.Errorf("%w: invalid anonymous access %q", storage.ErrInvalidArgument, in.AnonymousAccess)
	}
	if in.MaxBytes < 0 || in.MaxObjects < 0 {
		return storage.Bucket{}, fmt.Errorf("%w: bucket quota limits must be non-negative", storage.ErrInvalidArgument)
	}
	if access != storage.AccessPrivate && in.PublicAccessBlock.BlocksPublicPolicy() {
		return storage.Bucket{}, storage.ErrPublicPolicyBlocked
	}
	pabJSON, err := storage.EncodePublicAccessBlockJSON(in.PublicAccessBlock)
	if err != nil {
		return storage.Bucket{}, err
	}

	return sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (storage.Bucket, error) {
		now := date.Now(txCtx).UTC()
		var corsRules *string
		if in.CORSRules != "" {
			cors := in.CORSRules
			corsRules = &cors
		}
		versioningStatus := storage.VersioningUnversioned
		if in.ObjectLockEnabled {
			versioningStatus = storage.VersioningEnabled
		}
		id, err := db.Table("buckets").InsertGetID(txCtx, db.Values{
			"name":                       in.Name,
			"storage_type":               string(storage.StorageCAS),
			"owner_id":                   in.OwnerID,
			"anonymous_access":           string(access),
			"cors_rules":                 corsRules,
			"versioning_status":          versioningStatus,
			"object_lock_enabled":        in.ObjectLockEnabled,
			"public_access_block_config": pabJSON,
			"max_bytes":                  in.MaxBytes,
			"max_objects":                in.MaxObjects,
			"logical_bytes":              int64(0),
			"object_count":               int64(0),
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

		return selectBucketByID(txCtx, id)
	})
}

// GetBucket returns the metadata for a `cas` bucket.
func (b *Backend) GetBucket(ctx context.Context, name string) (storage.Bucket, error) {
	return selectCASBucketByName(ctx, name)
}

// ListBuckets returns all `cas` buckets ordered by name ASC.
func (b *Backend) ListBuckets(ctx context.Context) ([]storage.Bucket, error) {
	rows, err := db.Select[bucketRow](ctx, `
		SELECT `+bucketSelectColumns+`
		FROM buckets
		WHERE storage_type = ?
		ORDER BY name COLLATE BINARY ASC
	`, string(storage.StorageCAS))
	if err != nil {
		return nil, err
	}
	out := make([]storage.Bucket, 0, len(rows))
	for _, r := range rows {
		bkt, convErr := r.toStorageBucket()
		if convErr != nil {
			return nil, convErr
		}
		out = append(out, bkt)
	}
	return out, nil
}

// UpdateBucket applies mutable bucket metadata and quota updates to a `cas` bucket.
func (b *Backend) UpdateBucket(ctx context.Context, in storage.UpdateBucketInput) (storage.Bucket, error) {
	if err := storage.ValidateUpdateBucketInput(in); err != nil {
		return storage.Bucket{}, err
	}
	return sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (storage.Bucket, error) {
		cur, err := selectCASBucketByName(txCtx, in.Name)
		if err != nil {
			return storage.Bucket{}, err
		}
		vals := db.Values{"updated_at": date.Now(txCtx).UTC()}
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

// DeleteBucket deletes an empty `cas` bucket, rejecting non-empty buckets with ErrBucketNotEmpty.
func (b *Backend) DeleteBucket(ctx context.Context, name string) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bucket, err := selectCASBucketByName(txCtx, name)
		if err != nil {
			return err
		}

		objCount, err := db.SelectOne[int64](txCtx, "SELECT COUNT(*) FROM objects WHERE bucket_id = ?", bucket.ID)
		if err != nil {
			return err
		}
		if objCount > 0 {
			return storage.ErrBucketNotEmpty
		}

		upCount, err := db.SelectOne[int64](txCtx, "SELECT COUNT(*) FROM multipart_uploads WHERE bucket_id = ?", bucket.ID)
		if err != nil {
			return err
		}
		if upCount > 0 {
			return storage.ErrBucketNotEmpty
		}

		_, err = db.Exec(txCtx, "DELETE FROM buckets WHERE id = ?", bucket.ID)
		return err
	})
}

// PurgeBucket atomically validates Object Lock immutability across all object
// versions in the bucket, removes all multipart uploads, objects, and the bucket
// row inside a single WriterGate transaction, and unlinks orphaned blobs after
// releasing the write gate.
func (b *Backend) PurgeBucket(ctx context.Context, name string, bypassGovernance bool) error {
	refs, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) ([]blobRef, error) {
		bucket, err := selectCASBucketByName(txCtx, name)
		if err != nil {
			return nil, err
		}

		now := date.Now(txCtx).UTC()
		type lockRow struct {
			RetentionMode   *string    `db:"retention_mode"`
			RetainUntilDate *time.Time `db:"retain_until_date"`
			LegalHoldStatus *string    `db:"legal_hold_status"`
		}
		lockedRows, err := db.Select[lockRow](txCtx, `
			SELECT retention_mode, retain_until_date, legal_hold_status
			FROM objects
			WHERE bucket_id = ?
			  AND is_delete_marker = 0
			  AND (legal_hold_status = 'ON' OR retain_until_date IS NOT NULL)
		`, bucket.ID)
		if err != nil {
			return nil, err
		}
		for _, r := range lockedRows {
			if err := storage.CheckObjectDeletable(storage.Object{
				IsDeleteMarker: false,
				Retention:      storage.ObjectRetentionFromColumns(r.RetentionMode, r.RetainUntilDate),
				LegalHold:      derefString(r.LegalHoldStatus),
			}, bypassGovernance, now); err != nil {
				return nil, err
			}
		}

		blobRefs, err := db.Select[blobRef](txCtx, `
			SELECT DISTINCT b.id, b.sha256, b.storage_key
			FROM blobs b
			WHERE b.id IN (
				SELECT os.blob_id
				FROM object_segments os
				JOIN objects o ON o.id = os.object_id
				WHERE o.bucket_id = ?
				UNION
				SELECT mp.blob_id
				FROM multipart_parts mp
				JOIN multipart_uploads mu ON mu.id = mp.multipart_upload_id
				WHERE mu.bucket_id = ? AND mp.blob_id IS NOT NULL
				UNION
				SELECT mps.blob_id
				FROM multipart_part_segments mps
				JOIN multipart_parts mp ON mp.id = mps.multipart_part_id
				JOIN multipart_uploads mu ON mu.id = mp.multipart_upload_id
				WHERE mu.bucket_id = ?
			)
		`, bucket.ID, bucket.ID, bucket.ID)
		if err != nil {
			return nil, err
		}

		if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE bucket_id = ?", bucket.ID); err != nil {
			return nil, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE bucket_id = ?", bucket.ID); err != nil {
			return nil, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM buckets WHERE id = ?", bucket.ID); err != nil {
			return nil, err
		}
		return blobRefs, nil
	})
	if err != nil {
		return err
	}
	if len(refs) > 0 {
		return b.eagerUnlinkBlobs(context.WithoutCancel(ctx), refs)
	}
	return nil
}

// SetBucketVersioning transitions a `cas` bucket's versioning status to "enabled" or "suspended".
func (b *Backend) SetBucketVersioning(ctx context.Context, bucket string, status string) error {
	if err := storage.ValidateVersioningStatus(status); err != nil {
		return err
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if bkt.ObjectLockEnabled && status == storage.VersioningSuspended {
			return storage.NewConflictBucketStateError("A bucket with Object Lock enabled cannot have versioning suspended")
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET versioning_status = ?, updated_at = ? WHERE id = ?", status, date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// PutObject streams payload to staging, promotes/deduplicates or heals the CAS blob under
// digestLock(sha256), commits metadata under QuotaManager.WriteGateCommit, and eagerly unlinks
// any overwritten unreferenced blobs.
func (b *Backend) PutObject(ctx context.Context, in storage.PutObjectInput) (storage.Object, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.Object{}, err
	}
	if in.ContentLength > 0 && in.Body == nil {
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

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}
	resolvedSSE, err := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, bucket.DefaultSSEAlgorithm)
	if err != nil {
		return storage.Object{}, err
	}
	if resolvedSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
		return storage.Object{}, storage.ErrSSENotConfigured
	}
	if err := storage.ValidateWriteObjectLock(bucket.ObjectLockEnabled, in.Retention, in.LegalHold, date.Now(ctx).UTC()); err != nil {
		return storage.Object{}, err
	}

	existingObj, err := selectLatestObjectOptional(ctx, bucket.ID, in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(liveLatestObject(existingObj), in.Preconditions, true); err != nil {
		return storage.Object{}, err
	}

	existingBytes, isNewObj, err := preflightWriteQuota(ctx, bucket, in.Key, existingObj)
	if err != nil {
		return storage.Object{}, err
	}
	res, err := b.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:              bucket.ID,
		StorageType:           storage.StorageCAS,
		ContentLength:         in.ContentLength,
		PhysicalContentLength: encryptedPhysicalLength(in.ContentLength, resolvedSSE),
		ExistingBytes:         existingBytes,
		IsNewObject:           isNewObj,
	}, b.quotaSnapshotFn(bucket.ID))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	staged, err := b.stagePayload(in.Body, in.ContentLength, res, validator, resolvedSSE)
	if err != nil {
		return storage.Object{}, err
	}
	defer staged.cleanup()
	if staged.checksum.Algorithm.Valid() {
		staged.checksum.Type = storage.ChecksumTypeFullObject
	}

	obj, oldBlobs, err := b.commitPutObjectUnderDigestLock(ctx, res, &staged, bucket.ID, in.Key, contentType, metaJSON, tagsJSON, hdrs, in.Preconditions, objectWriteLock{
		retention:                  in.Retention,
		legalHold:                  in.LegalHold,
		requireIntegrityForDefault: in.RequireIntegrityHeaderForDefaultRetention,
	})
	if err != nil {
		return storage.Object{}, err
	}

	if len(oldBlobs) > 0 {
		if unlinkErr := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), oldBlobs); unlinkErr != nil {
			return storage.Object{}, unlinkErr
		}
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

type objectWriteLock struct {
	retention                  *storage.ObjectRetention
	legalHold                  string
	requireIntegrityForDefault bool
}

func (b *Backend) commitPutObjectUnderDigestLock(
	ctx context.Context,
	res *quota.Reservation,
	staged *stagedBlob,
	bucketID int64,
	key string,
	contentType string,
	metaJSON string,
	tagsJSON string,
	hdrs objectHTTPHeaders,
	cond storage.Preconditions,
	lock objectWriteLock,
) (storage.Object, []blobRef, error) {
	unlock := b.digestLock.Lock(staged.sha256Hex)
	defer unlock()

	wroteNewDiskFile, err := b.ensureBlobOnDiskLocked(ctx, staged)
	if err != nil {
		if wroteNewDiskFile {
			b.cleanupUncommittedBlobLocked(context.WithoutCancel(ctx), staged.sha256Hex, staged.blobPath)
		}
		return storage.Object{}, nil, err
	}

	var (
		committed storage.Object
		oldBlobs  []blobRef
	)
	commitErr := b.quota.WriteGateCommitWithInFlight(ctx, b.gate, res, bucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		bucket, err := selectCASBucketByID(txCtx, bucketID)
		if err != nil {
			return err
		}

		now := date.Now(txCtx).UTC()
		if err := storage.ValidateWriteObjectLock(bucket.ObjectLockEnabled, lock.retention, lock.legalHold, now); err != nil {
			return err
		}
		if lock.requireIntegrityForDefault && bucket.ObjectLockDefault != nil {
			return storage.NewS3Error(storage.ErrInvalidRequest, "Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters")
		}
		blobID, err := upsertBlobRow(txCtx, staged, now)
		if err != nil {
			return err
		}

		existingObj, err := selectLatestObjectOptional(txCtx, bucket.ID, key)
		if err != nil {
			return err
		}
		if err := storage.EvaluatePreconditions(liveLatestObject(existingObj), cond, true); err != nil {
			return err
		}

		plan, err := planVersionedWrite(txCtx, bucket, key, existingObj)
		if err != nil {
			return err
		}
		if err := checkBucketWriteQuota(bucket, otherInFlightBucketBytes, plan.oldSize, staged.size, plan.deltaObjects); err != nil {
			return err
		}

		oldBlobs, err = collectReplacedObjectBlobsTx(txCtx, plan.replacedObj, staged.sha256Hex)
		if err != nil {
			return err
		}

		var objSHA *string
		if staged.sseAlg == "" && staged.sseCustomerAlg == "" {
			shaCopy := staged.sha256Hex
			objSHA = &shaCopy
		}
		resolvedRetention := storage.ResolveWriteRetention(bucket.ObjectLockDefault, lock.retention, now)
		objID, err := writeVersionedObjectRowTx(txCtx, bucket.ID, key, plan, versionedRowPayload{
			size:                 staged.size,
			etag:                 staged.md5Hex,
			sha256:               objSHA,
			contentType:          contentType,
			metaJSON:             metaJSON,
			tagsJSON:             tagsJSON,
			hdrs:                 hdrs,
			checksum:             staged.checksum,
			retention:            resolvedRetention,
			legalHold:            lock.legalHold,
			sseAlgorithm:         staged.sseAlg,
			sseCustomerAlgorithm: staged.sseCustomerAlg,
			sseCustomerKeyMD5:    staged.sseCustomerKeyMD5Val,
		}, now)
		if err != nil {
			return err
		}

		if err := db.Table("object_segments").Insert(txCtx, db.Values{
			"object_id":   objID,
			"seq":         0,
			"byte_offset": int64(0),
			"blob_offset": int64(0),
			"size":        staged.size,
			"blob_id":     blobID,
		}); err != nil {
			return err
		}

		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = MAX(0, logical_bytes + ?), object_count = MAX(0, object_count + ?), updated_at = ?
			WHERE id = ?
		`, staged.size-plan.oldSize, plan.deltaObjects, now, bucket.ID); err != nil {
			return err
		}

		committed, err = selectObjectByID(txCtx, objID)
		return err
	})
	if commitErr != nil {
		if wroteNewDiskFile {
			b.cleanupUncommittedBlobLocked(context.WithoutCancel(ctx), staged.sha256Hex, staged.blobPath)
		}
		return storage.Object{}, nil, commitErr
	}

	return committed, oldBlobs, nil
}

func checkBucketWriteQuota(bucket storage.Bucket, otherInFlightBucketBytes, oldSize, newSize, deltaObjects int64) error {
	if bucket.MaxBytes > 0 && bucket.LogicalBytes+otherInFlightBucketBytes-oldSize+newSize > bucket.MaxBytes {
		return storage.ErrQuotaExceeded
	}
	if deltaObjects > 0 && bucket.MaxObjects > 0 && bucket.ObjectCount+deltaObjects > bucket.MaxObjects {
		return storage.ErrQuotaExceeded
	}
	return nil
}

func collectReplacedObjectBlobsTx(txCtx context.Context, replacedObj *storage.Object, keepSHA string) ([]blobRef, error) {
	if replacedObj == nil || replacedObj.IsDeleteMarker {
		return nil, nil
	}
	refs, err := selectObjectBlobRefs(txCtx, replacedObj.ID)
	if err != nil {
		return nil, err
	}
	return filterBlobRefsExcludingSHA(refs, keepSHA), nil
}

// GetObject loads object and segment metadata via read-only SQLite queries, enforces corruption
// and preconditions, and returns a lock-free single- or multi-segment streaming reader.
func (b *Backend) GetObject(ctx context.Context, in storage.GetObjectInput) (storage.GetObjectOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, in.Range != nil); err != nil {
		return storage.GetObjectOutput{}, err
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}

	obj, err := selectObjectForRead(ctx, bucket.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.GetObjectOutput{}, fmt.Errorf("%w: object %q is flagged corrupted", storage.ErrCorruptedObject, in.Key)
	}
	if err := b.validateObjectReadSSE(ctx, obj, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.EvaluatePreconditions(&obj, in.Preconditions, false); err != nil {
		return storage.GetObjectOutput{}, err
	}

	segments, err := selectObjectSegmentsWithBlobs(ctx, obj.ID)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}

	slices, contentRange, statusCode, emptyBody, err := b.resolveGetObjectSlices(ctx, &obj, segments, in)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if emptyBody {
		return storage.GetObjectOutput{
			Object:     obj,
			Body:       io.NopCloser(bytes.NewReader(nil)),
			StatusCode: statusCode,
		}, nil
	}

	body, err := newMultiSegmentReader(ctx, b, slices, in.SSECustomerKey)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}

	return storage.GetObjectOutput{
		Object:       obj,
		Body:         body,
		ContentRange: contentRange,
		StatusCode:   statusCode,
	}, nil
}

func (b *Backend) resolveGetObjectSlices(
	ctx context.Context,
	obj *storage.Object,
	segments []segmentWithBlob,
	in storage.GetObjectInput,
) ([]segmentSlice, *storage.ResolvedRange, int, bool, error) {
	if in.PartNumber > 0 {
		parts, err := selectObjectParts(ctx, obj.ID)
		if err != nil {
			return nil, nil, 0, false, err
		}
		obj.PartsCount = len(parts)
		sc, pr, partCS, err := storage.ResolveObjectPartSlice(*obj, parts, in.PartNumber)
		if err != nil {
			return nil, nil, 0, false, err
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		if pr == nil {
			if err := verifySegmentsNotCorrupted(segments); err != nil {
				return nil, nil, 0, false, err
			}
			return nil, nil, sc, true, nil
		}
		slices := sliceSegmentsForRange(segments, pr.Start, pr.Length)
		if err := verifySlicesNotCorrupted(slices); err != nil {
			return nil, nil, 0, false, err
		}
		return slices, pr, sc, false, nil
	}

	partsCount, err := countObjectParts(ctx, obj.ID)
	if err != nil {
		return nil, nil, 0, false, err
	}
	obj.PartsCount = partsCount

	if in.Range != nil {
		resolved, err := in.Range.Resolve(obj.Size)
		if err != nil {
			return nil, nil, 0, false, err
		}
		slices := sliceSegmentsForRange(segments, resolved.Start, resolved.Length)
		if err := verifySlicesNotCorrupted(slices); err != nil {
			return nil, nil, 0, false, err
		}
		return slices, &resolved, http.StatusPartialContent, false, nil
	}

	if err := verifySegmentsNotCorrupted(segments); err != nil {
		return nil, nil, 0, false, err
	}
	if obj.Size == 0 {
		if len(segments) > 0 {
			rc, err := b.OpenRange(ctx, segments[0].Blob, 0, 0)
			if err != nil {
				return nil, nil, 0, false, err
			}
			_ = rc.Close()
		}
		return nil, nil, http.StatusOK, true, nil
	}
	return sliceSegmentsForRange(segments, 0, obj.Size), nil, http.StatusOK, false, nil
}

func verifySegmentsNotCorrupted(segments []segmentWithBlob) error {
	for _, seg := range segments {
		if seg.Blob.CorruptedAt != nil {
			return fmt.Errorf("%w: blob %s is flagged corrupted", storage.ErrCorruptedObject, seg.Blob.SHA256)
		}
	}
	return nil
}

func verifySlicesNotCorrupted(slices []segmentSlice) error {
	for _, sl := range slices {
		if sl.blob.CorruptedAt != nil {
			return fmt.Errorf("%w: blob %s is flagged corrupted", storage.ErrCorruptedObject, sl.blob.SHA256)
		}
	}
	return nil
}

// HeadObject returns object metadata after verifying integrity and HTTP/S3 preconditions.
func (b *Backend) HeadObject(ctx context.Context, in storage.HeadObjectInput) (storage.Object, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, false); err != nil {
		return storage.Object{}, err
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}

	obj, err := selectObjectForRead(ctx, bucket.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.Object{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.Object{}, fmt.Errorf("%w: object %q is flagged corrupted", storage.ErrCorruptedObject, in.Key)
	}
	if !in.SkipSSEValidation {
		if err := b.validateObjectReadSSE(ctx, obj, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
			return storage.Object{}, err
		}
	}

	hasCorruptBlob, err := db.SelectOne[int](ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM object_segments os
			JOIN blobs b ON b.id = os.blob_id
			WHERE os.object_id = ? AND b.corrupted_at IS NOT NULL
		)
	`, obj.ID)
	if err != nil {
		return storage.Object{}, err
	}
	if hasCorruptBlob != 0 {
		return storage.Object{}, fmt.Errorf("%w: object %q references corrupted blob", storage.ErrCorruptedObject, in.Key)
	}

	if err := storage.EvaluatePreconditions(&obj, in.Preconditions, false); err != nil {
		return storage.Object{}, err
	}

	if in.PartNumber > 0 {
		parts, err := selectObjectParts(ctx, obj.ID)
		if err != nil {
			return storage.Object{}, err
		}
		obj.PartsCount = len(parts)
		_, pr, partCS, err := storage.ResolveObjectPartSlice(obj, parts, in.PartNumber)
		if err != nil {
			return storage.Object{}, err
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		return obj, nil
	}

	partsCount, err := countObjectParts(ctx, obj.ID)
	if err != nil {
		return storage.Object{}, err
	}
	obj.PartsCount = partsCount
	return obj, nil
}

// ListObjectParts returns paginated completed-object part metadata for GetObjectAttributes.
func (b *Backend) ListObjectParts(ctx context.Context, in storage.ListObjectPartsInput) (storage.ListObjectPartsOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	maxParts, marker, err := storage.NormalizeListObjectPartsInput(in)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	obj, err := selectObjectForRead(ctx, bucket.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.ListObjectPartsOutput{}, fmt.Errorf("%w: object %q is flagged corrupted", storage.ErrCorruptedObject, in.Key)
	}
	if err := b.validateObjectReadSSE(ctx, obj, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.ListObjectPartsOutput{}, err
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

// DeleteObject handles unversioned permanent deletion, delete-marker insertion on enabled/suspended
// buckets, and version-specific permanent deletion with automatic promotion of the next newest version.
func (b *Backend) DeleteObject(ctx context.Context, in storage.DeleteObjectInput) (storage.DeleteObjectOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.DeleteObjectOutput{}, err
	}

	type deleteResult struct {
		out      storage.DeleteObjectOutput
		oldBlobs []blobRef
	}

	res, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (deleteResult, error) {
		bucket, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return deleteResult{}, err
		}

		now := date.Now(txCtx).UTC()
		if in.VersionID != "" {
			out, refs, err := deleteObjectByVersionTx(txCtx, bucket.ID, in.Key, in.VersionID, in.BypassGovernanceRetention, now)
			return deleteResult{out: out, oldBlobs: refs}, err
		}
		if in.IfCurrentMatch != nil {
			current, err := selectLatestObjectOptional(txCtx, bucket.ID, in.Key)
			if err != nil {
				return deleteResult{}, err
			}
			if current == nil || current.IsDeleteMarker || !in.IfCurrentMatch.Matches(current.VersionID, current.CreatedAt, current.UpdatedAt, current.ETag) {
				return deleteResult{}, nil
			}
		}

		switch bucket.VersioningStatus {
		case storage.VersioningEnabled:
			out, err := insertEnabledDeleteMarkerTx(txCtx, bucket.ID, in.Key, now)
			return deleteResult{out: out}, err
		case storage.VersioningSuspended:
			out, refs, err := insertSuspendedDeleteMarkerTx(txCtx, bucket.ID, in.Key, now)
			return deleteResult{out: out, oldBlobs: refs}, err
		default:
			out, refs, err := deleteUnversionedObjectTx(txCtx, bucket.ID, in.Key, now)
			return deleteResult{out: out, oldBlobs: refs}, err
		}
	})
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.DeleteObjectOutput{}, err
		}
	}
	return res.out, nil
}

// ListObjectsV2 lists objects in strict UTF-8 byte order (COLLATE BINARY) with prefix filtering
// and S3 Delimiter CommonPrefix grouping.
func (b *Backend) ListObjectsV2(ctx context.Context, in storage.ListObjectsInput) (storage.ListObjectsOutput, error) {
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectsOutput{}, err
	}

	maxKeys, err := resolveListLimit(in.MaxKeys)
	if err != nil {
		return storage.ListObjectsOutput{}, err
	}

	out := storage.ListObjectsOutput{
		Name:              in.Bucket,
		Prefix:            in.Prefix,
		Delimiter:         in.Delimiter,
		ContinuationToken: in.ContinuationToken,
		StartAfter:        in.StartAfter,
		MaxKeys:           maxKeys,
	}
	if maxKeys == 0 {
		return out, nil
	}

	cursor := in.StartAfter
	if in.ContinuationToken != "" {
		cursor = in.ContinuationToken
	}

	if in.Delimiter == "" {
		rows, err := selectObjectListBatch(ctx, bucket.ID, in.Prefix, cursor, maxKeys+1)
		if err != nil {
			return storage.ListObjectsOutput{}, err
		}
		if len(rows) > maxKeys {
			out.IsTruncated = true
			rows = rows[:maxKeys]
		}
		out.Contents = make([]storage.Object, 0, len(rows))
		for _, row := range rows {
			obj, convErr := row.toStorageObject()
			if convErr != nil {
				return storage.ListObjectsOutput{}, convErr
			}
			out.Contents = append(out.Contents, obj)
		}
		out.KeyCount = len(out.Contents)
		if out.IsTruncated && len(out.Contents) > 0 {
			out.NextContinuationToken = out.Contents[len(out.Contents)-1].Key
		}
		return out, nil
	}

	batchLimit := min(max(maxKeys*2, 256), maxListLimit)
	var (
		slotCount int
		activeCP  string
		lastKey   string
		batchCur  = cursor
	)

	for {
		rows, err := selectObjectListBatch(ctx, bucket.ID, in.Prefix, batchCur, batchLimit)
		if err != nil {
			return storage.ListObjectsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			rest := strings.TrimPrefix(row.Key, in.Prefix)
			if idx := strings.Index(rest, in.Delimiter); idx >= 0 {
				cp := in.Prefix + rest[:idx+len(in.Delimiter)]
				if cp <= cursor || cp == activeCP {
					lastKey = row.Key
					continue
				}
				if slotCount >= maxKeys {
					out.IsTruncated = true
					out.NextContinuationToken = lastKey
					out.KeyCount = len(out.Contents) + len(out.CommonPrefixes)
					return out, nil
				}
				activeCP = cp
				out.CommonPrefixes = append(out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
				slotCount++
				lastKey = row.Key
			} else {
				activeCP = ""
				if slotCount >= maxKeys {
					out.IsTruncated = true
					out.NextContinuationToken = lastKey
					out.KeyCount = len(out.Contents) + len(out.CommonPrefixes)
					return out, nil
				}
				obj, convErr := row.toStorageObject()
				if convErr != nil {
					return storage.ListObjectsOutput{}, convErr
				}
				out.Contents = append(out.Contents, obj)
				slotCount++
				lastKey = row.Key
			}
		}

		if len(rows) < batchLimit {
			break
		}
		batchCur = rows[len(rows)-1].Key
	}

	out.KeyCount = len(out.Contents) + len(out.CommonPrefixes)
	return out, nil
}

// ListObjectVersions lists object versions and delete markers ordered by key ASC
// (COLLATE BINARY) and newest-first within each key (created_at DESC, id DESC).
func (b *Backend) ListObjectVersions(ctx context.Context, in storage.ListObjectVersionsInput) (storage.ListObjectVersionsOutput, error) {
	if in.VersionIDMarker != "" && in.KeyMarker == "" {
		return storage.ListObjectVersionsOutput{}, fmt.Errorf("%w: version-id-marker requires key-marker", storage.ErrInvalidArgument)
	}
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}

	maxKeys, err := resolveListLimit(in.MaxKeys)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}

	out := storage.ListObjectVersionsOutput{
		Name:            in.Bucket,
		Prefix:          in.Prefix,
		Delimiter:       in.Delimiter,
		KeyMarker:       in.KeyMarker,
		VersionIDMarker: in.VersionIDMarker,
		MaxKeys:         maxKeys,
	}
	if maxKeys == 0 {
		return out, nil
	}

	cur, err := resolveVersionCursor(ctx, bucket.ID, in.KeyMarker, in.VersionIDMarker)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}

	batchLimit := min(max(maxKeys*2, 256), maxListLimit)
	if in.Delimiter == "" {
		batchLimit = maxKeys + 1
	}

	acc := &casVersionListAcc{
		in:      in,
		maxKeys: maxKeys,
		out:     &out,
	}

	for {
		rows, err := selectObjectVersionBatch(ctx, bucket.ID, in.Prefix, cur, batchLimit)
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

		if len(rows) < batchLimit {
			break
		}
		lastRow := rows[len(rows)-1]
		cur = versionCursor{
			key:       lastRow.Key,
			hasSub:    true,
			createdAt: lastRow.CreatedAt.UTC(),
			id:        lastRow.ID,
		}
	}

	return out, nil
}

type casVersionListAcc struct {
	in            storage.ListObjectVersionsInput
	maxKeys       int
	out           *storage.ListObjectVersionsOutput
	slotCount     int
	activeCP      string
	lastKey       string
	lastVersionID string
	lastWasPrefix bool
}

func (a *casVersionListAcc) truncate() bool {
	a.out.IsTruncated = true
	a.out.NextKeyMarker = a.lastKey
	if !a.lastWasPrefix {
		a.out.NextVersionIDMarker = a.lastVersionID
	}
	return true
}

func (a *casVersionListAcc) add(row objectRow) bool {
	if a.in.Delimiter != "" {
		rest := strings.TrimPrefix(row.Key, a.in.Prefix)
		if idx := strings.Index(rest, a.in.Delimiter); idx >= 0 {
			cp := a.in.Prefix + rest[:idx+len(a.in.Delimiter)]
			if (a.in.KeyMarker != "" && cp <= a.in.KeyMarker) || cp == a.activeCP {
				a.lastKey = row.Key
				a.lastVersionID = row.VersionID
				if cp == a.activeCP {
					a.lastWasPrefix = true
				}
				return false
			}
			if a.slotCount >= a.maxKeys {
				return a.truncate()
			}
			a.activeCP = cp
			a.out.CommonPrefixes = append(a.out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
			a.slotCount++
			a.lastKey = row.Key
			a.lastVersionID = row.VersionID
			a.lastWasPrefix = true
			return false
		}
	}

	a.activeCP = ""
	if a.slotCount >= a.maxKeys {
		return a.truncate()
	}
	if row.IsDeleteMarker {
		dm := storage.DeleteMarkerEntry{
			Key:          row.Key,
			VersionID:    row.VersionID,
			IsLatest:     row.IsLatest,
			LastModified: row.UpdatedAt,
		}
		a.out.DeleteMarkers = append(a.out.DeleteMarkers, dm)
		a.out.Entries = append(a.out.Entries, storage.ListVersionEntry{
			IsDeleteMarker: true,
			DeleteMarker:   dm,
		})
	} else {
		ver := storage.ObjectVersion{
			Key:          row.Key,
			VersionID:    row.VersionID,
			IsLatest:     row.IsLatest,
			Size:         row.Size,
			ETag:         row.ETag,
			LastModified: row.UpdatedAt,
			Retention:    storage.ObjectRetentionFromColumns(row.RetentionMode, row.RetainUntilDate),
			LegalHold:    derefString(row.LegalHoldStatus),
		}
		a.out.Versions = append(a.out.Versions, ver)
		a.out.Entries = append(a.out.Entries, storage.ListVersionEntry{
			Version: ver,
		})
	}
	a.slotCount++
	a.lastKey = row.Key
	a.lastVersionID = row.VersionID
	a.lastWasPrefix = false
	return false
}

type copyObjectResult struct {
	obj      storage.Object
	oldBlobs []blobRef
}

type preparedCopyChecksum struct {
	snapSrcID      int64
	snapSrcETag    string
	snapSrcSize    int64
	checksum       storage.ChecksumValues
	hasPrecomputed bool
}

// CopyObject performs zero-copy segment cloning between two `cas` buckets (or within one bucket).
func (b *Backend) CopyObject(ctx context.Context, in storage.CopyObjectInput) (storage.Object, error) {
	if err := validateCASKey(in.SourceKey); err != nil {
		return storage.Object{}, err
	}
	if err := validateCASKey(in.DestKey); err != nil {
		return storage.Object{}, err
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

	var replaceContentType string
	var replaceMetaJSON string
	if in.ReplaceMetadata {
		replaceContentType = storage.NormalizeContentType(in.ContentType)
		normMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
		if err != nil {
			return storage.Object{}, err
		}
		replaceMetaJSON, err = encodeUserMetadata(normMeta)
		if err != nil {
			return storage.Object{}, err
		}
	}

	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.Object{}, err
	}
	dstBucketInit, err := selectCASBucketByName(ctx, in.DestBucket)
	if err != nil {
		return storage.Object{}, err
	}
	dstSSE, err := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, dstBucketInit.DefaultSSEAlgorithm)
	if err != nil {
		return storage.Object{}, err
	}
	if dstSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
		return storage.Object{}, storage.ErrSSENotConfigured
	}
	if err := storage.ValidateWriteObjectLock(dstBucketInit.ObjectLockEnabled, in.Retention, in.LegalHold, date.Now(ctx).UTC()); err != nil {
		return storage.Object{}, err
	}

	srcBucketInit, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return storage.Object{}, err
	}
	srcObjInit, err := selectObjectForRead(ctx, srcBucketInit.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return storage.Object{}, err
	}
	if err := b.validateObjectReadSSE(ctx, srcObjInit, in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.Object{}, err
	}

	if !canZeroCopySSE(objectSSEMode(srcObjInit), dstSSE.Mode) {
		return b.copyObjectStreaming(ctx, in, replaceTags)
	}

	const maxCopyAttempts = 3
	res, err := b.commitCopyObjectWithRetry(ctx, dstBucketInit.ID, in, replaceContentType, replaceMetaJSON, replaceTags, replaceTagsJSON, maxCopyAttempts)
	if err != nil {
		if errors.Is(err, errCopyMustStream) {
			return b.copyObjectStreaming(ctx, in, replaceTags)
		}
		return storage.Object{}, err
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.Object{}, err
		}
	}
	return res.obj, nil
}

var errCopyMustStream = errors.New("copy encryption mode requires streaming re-encryption")

func objectSSEMode(obj storage.Object) string {
	if obj.SSECustomerAlgorithm != "" {
		return storage.SSEModeSSEC
	}
	if obj.SSEAlgorithm != "" {
		return storage.SSEModeSSES3
	}
	return storage.SSEModeNone
}

func uploadSSEMode(u storage.MultipartUpload) string {
	if u.SSECustomerAlgorithm != "" {
		return storage.SSEModeSSEC
	}
	if u.SSEAlgorithm != "" {
		return storage.SSEModeSSES3
	}
	return storage.SSEModeNone
}

func canZeroCopySSE(srcMode, dstMode string) bool {
	return (srcMode == storage.SSEModeNone && dstMode == storage.SSEModeNone) ||
		(srcMode == storage.SSEModeSSES3 && dstMode == storage.SSEModeSSES3)
}

func (b *Backend) validateObjectReadSSE(ctx context.Context, obj storage.Object, custAlg string, custKey []byte, custKeyMD5 string) error {
	if err := storage.ValidateReadSSECustomer(obj.SSECustomerAlgorithm, obj.SSECustomerKeyMD5, custAlg, custKey, custKeyMD5); err != nil {
		return err
	}
	if obj.SSEAlgorithm != "" && !b.keyRing.CanEncrypt() {
		// Only canonical 0-byte SSE-S3 objects (which reference the unencrypted 0-byte
		// raw blob with no wrapped_dek) remain readable without the master keyring.
		// Non-empty SSE-S3 objects must fail closed even if blob metadata is corrupt.
		if obj.Size != 0 {
			return fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
		hasNonEmptyOrWrappedBlob, err := db.SelectOne[int](ctx, `
			SELECT EXISTS(
				SELECT 1
				FROM object_segments os
				JOIN blobs b ON b.id = os.blob_id
				WHERE os.object_id = ?
				  AND (b.wrapped_dek IS NOT NULL OR b.encoding != ? OR b.size != 0 OR os.size != 0)
			)
		`, obj.ID, sse.EncodingRaw)
		if err != nil {
			return err
		}
		if hasNonEmptyOrWrappedBlob != 0 {
			return fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
	}
	return nil
}

func (b *Backend) copyObjectStreaming(ctx context.Context, in storage.CopyObjectInput, replaceTags bool) (storage.Object, error) {
	srcBucket, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return storage.Object{}, err
	}
	getOut, err := b.GetObject(ctx, storage.GetObjectInput{
		Bucket:               in.SourceBucket,
		Key:                  in.SourceKey,
		VersionID:            in.SourceVersionID,
		Preconditions:        in.SourcePreconditions,
		SSECustomerAlgorithm: in.CopySourceSSECustomerAlgorithm,
		SSECustomerKey:       in.CopySourceSSECustomerKey,
		SSECustomerKeyMD5:    in.CopySourceSSECustomerKeyMD5,
	})
	if err != nil {
		if errors.Is(err, storage.ErrNotModified) {
			return storage.Object{}, storage.ErrPreconditionFailed
		}
		return storage.Object{}, err
	}
	if getOut.Body != nil {
		defer func() { _ = getOut.Body.Close() }()
	}

	contentType := getOut.Object.ContentType
	cacheControl := getOut.Object.CacheControl
	contentDisposition := getOut.Object.ContentDisposition
	contentEncoding := getOut.Object.ContentEncoding
	contentLanguage := getOut.Object.ContentLanguage
	expires := getOut.Object.Expires
	userMeta := getOut.Object.UserMetadata
	websiteRedirect := getOut.Object.WebsiteRedirectLocation
	if in.ReplaceMetadata {
		contentType = in.ContentType
		cacheControl = in.CacheControl
		contentDisposition = in.ContentDisposition
		contentEncoding = in.ContentEncoding
		contentLanguage = in.ContentLanguage
		expires = in.Expires
		userMeta = in.UserMetadata
		websiteRedirect = ""
	}
	if in.HasWebsiteRedirectLocation {
		websiteRedirect = in.WebsiteRedirectLocation
	}
	if err := storage.ValidateWebsiteRedirectLocation(websiteRedirect); err != nil {
		return storage.Object{}, err
	}

	var tags map[string]string
	if replaceTags {
		tags = in.Tags
	} else if getOut.Object.TagCount > 0 {
		tagOut, tagErr := b.GetObjectTagging(ctx, storage.GetObjectTaggingInput{
			Bucket:    in.SourceBucket,
			Key:       in.SourceKey,
			VersionID: getOut.Object.VersionID,
		})
		if tagErr != nil {
			return storage.Object{}, tagErr
		}
		tags = tagOut.Tags
	}

	targetChecksumAlg := in.ChecksumAlgorithm
	if targetChecksumAlg == storage.ChecksumNone && getOut.Object.Checksum.Algorithm.Valid() {
		targetChecksumAlg = getOut.Object.Checksum.Algorithm
	}

	dstObj, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:                  in.DestBucket,
		Key:                     in.DestKey,
		ContentLength:           getOut.Object.Size,
		Body:                    getOut.Body,
		ContentType:             contentType,
		CacheControl:            cacheControl,
		ContentDisposition:      contentDisposition,
		ContentEncoding:         contentEncoding,
		ContentLanguage:         contentLanguage,
		Expires:                 expires,
		UserMetadata:            userMeta,
		Tags:                    tags,
		Preconditions:           in.DestPreconditions,
		Checksum:                storage.ChecksumSpec{Algorithm: targetChecksumAlg},
		Retention:               in.Retention,
		LegalHold:               in.LegalHold,
		SSEAlgorithm:            in.SSEAlgorithm,
		SSECustomerAlgorithm:    in.SSECustomerAlgorithm,
		SSECustomerKey:          in.SSECustomerKey,
		SSECustomerKeyMD5:       in.SSECustomerKeyMD5,
		WebsiteRedirectLocation: websiteRedirect,
	})
	if err != nil {
		return storage.Object{}, err
	}
	if srcBucket.VersioningStatus != storage.VersioningUnversioned {
		dstObj.CopySourceVersionID = getOut.Object.VersionID
	}
	return dstObj, nil
}

func (b *Backend) commitCopyObjectWithRetry(
	ctx context.Context,
	dstBucketID int64,
	in storage.CopyObjectInput,
	replaceContentType, replaceMetaJSON string,
	replaceTags bool,
	replaceTagsJSON string,
	maxAttempts int,
) (copyObjectResult, error) {
	var res copyObjectResult
	for attempt := range maxAttempts {
		var prepCS preparedCopyChecksum
		if in.ChecksumAlgorithm.Valid() {
			var (
				retry bool
				err   error
			)
			prepCS, retry, err = b.prepareCopyObjectChecksum(ctx, in, attempt+1 < maxAttempts)
			if err != nil {
				return copyObjectResult{}, err
			}
			if retry {
				continue
			}
		}

		commitErr := b.quota.WriteGateCommitWithInFlight(ctx, b.gate, nil, dstBucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
			var txErr error
			res, txErr = copyObjectTx(txCtx, in, replaceContentType, replaceMetaJSON, replaceTags, replaceTagsJSON, prepCS, otherInFlightBucketBytes)
			return txErr
		})
		if errors.Is(commitErr, errCopySourceChanged) {
			if attempt+1 < maxAttempts {
				continue
			}
			return copyObjectResult{}, storage.ErrConflict
		}
		if commitErr != nil {
			return copyObjectResult{}, commitErr
		}
		return res, nil
	}
	return res, nil
}

func (b *Backend) prepareCopyObjectChecksum(ctx context.Context, in storage.CopyObjectInput, canRetry bool) (preparedCopyChecksum, bool, error) {
	srcBucket, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return preparedCopyChecksum{}, false, err
	}
	srcObj, err := selectObjectForRead(ctx, srcBucket.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return preparedCopyChecksum{}, false, err
	}
	if srcObj.CorruptedAt != nil {
		return preparedCopyChecksum{}, false, fmt.Errorf("%w: source object %q is flagged corrupted", storage.ErrCorruptedObject, in.SourceKey)
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return preparedCopyChecksum{}, false, err
	}
	if srcObj.Checksum.Algorithm == in.ChecksumAlgorithm && srcObj.Checksum.Type == storage.ChecksumTypeFullObject && srcObj.Checksum.Value != "" {
		return preparedCopyChecksum{
			snapSrcID:      srcObj.ID,
			snapSrcETag:    srcObj.ETag,
			snapSrcSize:    srcObj.Size,
			checksum:       srcObj.Checksum,
			hasPrecomputed: true,
		}, false, nil
	}

	if srcObj.Size == 0 {
		val, err := storage.ComputeChecksumBase64(in.ChecksumAlgorithm, nil)
		if err != nil {
			return preparedCopyChecksum{}, false, err
		}
		return preparedCopyChecksum{
			snapSrcID:      srcObj.ID,
			snapSrcETag:    srcObj.ETag,
			snapSrcSize:    srcObj.Size,
			checksum:       storage.ChecksumValues{Algorithm: in.ChecksumAlgorithm, Type: storage.ChecksumTypeFullObject, Value: val},
			hasPrecomputed: true,
		}, false, nil
	}

	segs, err := selectObjectSegmentsWithBlobs(ctx, srcObj.ID)
	if err != nil {
		return preparedCopyChecksum{}, false, err
	}
	slices := sliceSegmentsForRange(segs, 0, srcObj.Size)
	for _, sl := range slices {
		if sl.blob.CorruptedAt != nil {
			return preparedCopyChecksum{}, false, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, sl.blob.SHA256)
		}
	}
	_, val, err := b.computeSegmentSlicesHashes(ctx, slices, false, in.ChecksumAlgorithm)
	if err != nil {
		if canRetry && errors.Is(err, storage.ErrCorruptedObject) {
			curObj, checkErr := selectObjectForRead(ctx, srcBucket.ID, in.SourceKey, in.SourceVersionID)
			if checkErr != nil || curObj.ID != srcObj.ID {
				return preparedCopyChecksum{}, true, nil
			}
		}
		return preparedCopyChecksum{}, false, err
	}
	return preparedCopyChecksum{
		snapSrcID:      srcObj.ID,
		snapSrcETag:    srcObj.ETag,
		snapSrcSize:    srcObj.Size,
		checksum:       storage.ChecksumValues{Algorithm: in.ChecksumAlgorithm, Type: storage.ChecksumTypeFullObject, Value: val},
		hasPrecomputed: true,
	}, false, nil
}

func resolveCopyObjectMetadata(
	srcObj storage.Object,
	in storage.CopyObjectInput,
	replaceContentType, replaceMetaJSON string,
) (string, string, objectHTTPHeaders, error) {
	if in.ReplaceMetadata {
		websiteRedirect := ""
		if in.HasWebsiteRedirectLocation {
			websiteRedirect = in.WebsiteRedirectLocation
		}
		if err := storage.ValidateWebsiteRedirectLocation(websiteRedirect); err != nil {
			return "", "", objectHTTPHeaders{}, err
		}
		return replaceContentType, replaceMetaJSON, objectHTTPHeaders{
			cacheControl:            in.CacheControl,
			contentDisposition:      in.ContentDisposition,
			contentEncoding:         in.ContentEncoding,
			contentLanguage:         in.ContentLanguage,
			expires:                 in.Expires,
			websiteRedirectLocation: websiteRedirect,
		}, nil
	}
	websiteRedirect := srcObj.WebsiteRedirectLocation
	if in.HasWebsiteRedirectLocation {
		websiteRedirect = in.WebsiteRedirectLocation
	}
	if err := storage.ValidateWebsiteRedirectLocation(websiteRedirect); err != nil {
		return "", "", objectHTTPHeaders{}, err
	}
	metaJSON, err := encodeUserMetadata(srcObj.UserMetadata)
	if err != nil {
		return "", "", objectHTTPHeaders{}, err
	}
	return srcObj.ContentType, metaJSON, objectHTTPHeaders{
		cacheControl:            srcObj.CacheControl,
		contentDisposition:      srcObj.ContentDisposition,
		contentEncoding:         srcObj.ContentEncoding,
		contentLanguage:         srcObj.ContentLanguage,
		expires:                 srcObj.Expires,
		websiteRedirectLocation: websiteRedirect,
	}, nil
}

func copyObjectTx(
	txCtx context.Context,
	in storage.CopyObjectInput,
	replaceContentType, replaceMetaJSON string,
	replaceTags bool,
	replaceTagsJSON string,
	prepCS preparedCopyChecksum,
	otherInFlightBucketBytes int64,
) (copyObjectResult, error) {
	srcBucket, err := selectCASBucketByName(txCtx, in.SourceBucket)
	if err != nil {
		return copyObjectResult{}, err
	}
	dstBucket, err := selectCASBucketByName(txCtx, in.DestBucket)
	if err != nil {
		return copyObjectResult{}, err
	}

	srcObj, err := selectObjectForRead(txCtx, srcBucket.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return copyObjectResult{}, err
	}
	if prepCS.hasPrecomputed && (srcObj.ID != prepCS.snapSrcID || srcObj.ETag != prepCS.snapSrcETag || srcObj.Size != prepCS.snapSrcSize) {
		return copyObjectResult{}, errCopySourceChanged
	}
	if srcObj.CorruptedAt != nil {
		return copyObjectResult{}, fmt.Errorf("%w: source object %q is flagged corrupted", storage.ErrCorruptedObject, in.SourceKey)
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return copyObjectResult{}, err
	}

	srcSegs, err := selectObjectSegmentsWithBlobs(txCtx, srcObj.ID)
	if err != nil {
		return copyObjectResult{}, err
	}
	keepBlobIDs := make(map[int64]struct{}, len(srcSegs))
	for _, seg := range srcSegs {
		if seg.Blob.CorruptedAt != nil {
			return copyObjectResult{}, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, seg.Blob.SHA256)
		}
		keepBlobIDs[seg.BlobID] = struct{}{}
	}

	dstObj, err := selectLatestObjectOptional(txCtx, dstBucket.ID, in.DestKey)
	if err != nil {
		return copyObjectResult{}, err
	}
	if err := storage.EvaluatePreconditions(liveLatestObject(dstObj), in.DestPreconditions, true); err != nil {
		return copyObjectResult{}, err
	}

	plan, err := planVersionedWrite(txCtx, dstBucket, in.DestKey, dstObj)
	if err != nil {
		return copyObjectResult{}, err
	}
	if err := checkBucketWriteQuota(dstBucket, otherInFlightBucketBytes, plan.oldSize, srcObj.Size, plan.deltaObjects); err != nil {
		return copyObjectResult{}, err
	}

	contentType, metaJSON, hdrs, err := resolveCopyObjectMetadata(srcObj, in, replaceContentType, replaceMetaJSON)
	if err != nil {
		return copyObjectResult{}, err
	}

	tagsJSON := replaceTagsJSON
	if !replaceTags {
		tagsJSON, err = selectObjectTagsJSONByID(txCtx, srcObj.ID)
		if err != nil {
			return copyObjectResult{}, err
		}
	}

	dstChecksum, srcParts, err := resolveCopyChecksumAndPartsTx(txCtx, srcObj, prepCS)
	if err != nil {
		return copyObjectResult{}, err
	}

	now := date.Now(txCtx).UTC()
	if err := storage.ValidateWriteObjectLock(dstBucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
		return copyObjectResult{}, err
	}
	var oldBlobs []blobRef
	if plan.replacedObj != nil && !plan.replacedObj.IsDeleteMarker {
		refs, err := selectObjectBlobRefs(txCtx, plan.replacedObj.ID)
		if err != nil {
			return copyObjectResult{}, err
		}
		oldBlobs = filterBlobRefsExcludingIDs(refs, keepBlobIDs)
	}

	dstSSE, err := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, dstBucket.DefaultSSEAlgorithm)
	if err != nil {
		return copyObjectResult{}, err
	}
	if !canZeroCopySSE(objectSSEMode(srcObj), dstSSE.Mode) {
		return copyObjectResult{}, errCopyMustStream
	}

	resolvedRetention := storage.ResolveWriteRetention(dstBucket.ObjectLockDefault, in.Retention, now)
	dstObjID, err := writeVersionedObjectRowTx(txCtx, dstBucket.ID, in.DestKey, plan, versionedRowPayload{
		size:         srcObj.Size,
		etag:         srcObj.ETag,
		sha256:       srcObj.SHA256,
		contentType:  contentType,
		metaJSON:     metaJSON,
		tagsJSON:     tagsJSON,
		hdrs:         hdrs,
		checksum:     dstChecksum,
		retention:    resolvedRetention,
		legalHold:    in.LegalHold,
		sseAlgorithm: dstSSE.Algorithm,
	}, now)
	if err != nil {
		return copyObjectResult{}, err
	}

	segRows := make([]db.Values, 0, len(srcSegs))
	for _, seg := range srcSegs {
		segRows = append(segRows, db.Values{
			"object_id":   dstObjID,
			"seq":         seg.Seq,
			"byte_offset": seg.ByteOffset,
			"blob_offset": seg.BlobOffset,
			"size":        seg.Size,
			"blob_id":     seg.BlobID,
		})
	}
	if err := insertObjectSegmentsBatched(txCtx, segRows); err != nil {
		return copyObjectResult{}, err
	}

	if err := insertObjectPartsFromSlice(txCtx, dstObjID, srcParts); err != nil {
		return copyObjectResult{}, err
	}

	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = MAX(0, logical_bytes + ?), object_count = MAX(0, object_count + ?), updated_at = ?
		WHERE id = ?
	`, srcObj.Size-plan.oldSize, plan.deltaObjects, now, dstBucket.ID); err != nil {
		return copyObjectResult{}, err
	}

	outObj, err := selectObjectByID(txCtx, dstObjID)
	if err != nil {
		return copyObjectResult{}, err
	}
	outObj.PartsCount = len(srcParts)
	if srcBucket.VersioningStatus != storage.VersioningUnversioned {
		outObj.CopySourceVersionID = srcObj.VersionID
	}
	return copyObjectResult{obj: outObj, oldBlobs: oldBlobs}, nil
}

func resolveCopyChecksumAndPartsTx(ctx context.Context, srcObj storage.Object, prepCS preparedCopyChecksum) (storage.ChecksumValues, []storage.ObjectPart, error) {
	dstChecksum := srcObj.Checksum
	preserveParts := true
	if prepCS.hasPrecomputed {
		dstChecksum = prepCS.checksum
		if srcObj.Checksum.Algorithm != prepCS.checksum.Algorithm {
			preserveParts = false
		}
	}
	if !preserveParts {
		return dstChecksum, nil, nil
	}
	srcParts, err := selectObjectParts(ctx, srcObj.ID)
	if err != nil {
		return storage.ChecksumValues{}, nil, err
	}
	return dstChecksum, srcParts, nil
}

// RenameObject atomically renames an object within the same `cas` bucket, overwriting any
// existing destination key (and eagerly unlinking its unreferenced blobs) while preserving
// object_count ceilings.
func (b *Backend) RenameObject(ctx context.Context, in storage.RenameObjectInput) (storage.Object, error) {
	bucketName := in.Bucket
	if bucketName == "" {
		bucketName = in.SourceBucket
	}
	if bucketName == "" {
		return storage.Object{}, storage.ErrNoSuchBucket
	}
	if in.Bucket != "" && in.SourceBucket != "" && in.Bucket != in.SourceBucket {
		return storage.Object{}, fmt.Errorf("%w: rename requires same source and destination bucket", storage.ErrInvalidArgument)
	}
	if in.SourceVersionID != "" {
		return storage.Object{}, fmt.Errorf("%w: versionId is not supported on rename", storage.ErrInvalidArgument)
	}
	if err := validateCASKey(in.SourceKey); err != nil {
		return storage.Object{}, err
	}
	if err := validateCASKey(in.DestKey); err != nil {
		return storage.Object{}, err
	}

	type renameResult struct {
		obj      storage.Object
		oldBlobs []blobRef
	}

	res, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (renameResult, error) {
		bucket, err := selectCASBucketByName(txCtx, bucketName)
		if err != nil {
			return renameResult{}, err
		}
		if bucket.VersioningStatus != storage.VersioningUnversioned {
			return renameResult{}, storage.NewS3Error(storage.ErrInvalidBucketState, "renameObject is not supported on versioned or suspended buckets")
		}

		srcObj, err := selectLatestObjectRequired(txCtx, bucket.ID, in.SourceKey)
		if err != nil {
			return renameResult{}, err
		}
		if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
			return renameResult{}, err
		}

		if in.SourceKey == in.DestKey {
			if err := storage.EvaluatePreconditions(&srcObj, in.DestPreconditions, true); err != nil {
				return renameResult{}, err
			}
			return renameResult{obj: srcObj}, nil
		}

		dstObj, err := selectLatestObjectOptional(txCtx, bucket.ID, in.DestKey)
		if err != nil {
			return renameResult{}, err
		}
		if err := storage.EvaluatePreconditions(dstObj, in.DestPreconditions, true); err != nil {
			return renameResult{}, err
		}

		now := date.Now(txCtx).UTC()
		var oldBlobs []blobRef
		if dstObj != nil {
			refs, err := selectObjectBlobRefs(txCtx, dstObj.ID)
			if err != nil {
				return renameResult{}, err
			}
			srcRefs, err := selectObjectBlobRefs(txCtx, srcObj.ID)
			if err != nil {
				return renameResult{}, err
			}
			keepIDs := make(map[int64]struct{}, len(srcRefs))
			for _, r := range srcRefs {
				keepIDs[r.ID] = struct{}{}
			}
			oldBlobs = filterBlobRefsExcludingIDs(refs, keepIDs)

			// Delete destination row before updating source key to satisfy objects_bucket_key_version_unique.
			if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", dstObj.ID); err != nil {
				return renameResult{}, err
			}
			if _, err := db.Exec(txCtx, `
				UPDATE buckets
				SET logical_bytes = logical_bytes - ?, object_count = object_count - 1, updated_at = ?
				WHERE id = ?
			`, dstObj.Size, now, bucket.ID); err != nil {
				return renameResult{}, err
			}
		}

		if _, err := db.Exec(txCtx, "UPDATE objects SET key = ?, updated_at = ? WHERE id = ?", in.DestKey, now, srcObj.ID); err != nil {
			return renameResult{}, err
		}

		outObj, err := selectObjectByID(txCtx, srcObj.ID)
		if err != nil {
			return renameResult{}, err
		}
		return renameResult{obj: outObj, oldBlobs: oldBlobs}, nil
	})
	if err != nil {
		return storage.Object{}, err
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.Object{}, err
		}
	}
	return res.obj, nil
}

// CreateMultipartUpload initializes a new multipart upload record in SQLite.
func (b *Backend) CreateMultipartUpload(ctx context.Context, in storage.CreateMultipartUploadInput) (storage.MultipartUpload, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.MultipartUpload{}, err
	}

	checksumAlg, err := storage.ParseChecksumAlgorithm(string(in.ChecksumAlgorithm))
	if err != nil {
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

	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.MultipartUpload{}, err
	}

	return sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (storage.MultipartUpload, error) {
		if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
			return storage.MultipartUpload{}, err
		}
		bucket, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return storage.MultipartUpload{}, err
		}
		resolvedSSE, err := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, bucket.DefaultSSEAlgorithm)
		if err != nil {
			return storage.MultipartUpload{}, err
		}
		if resolvedSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
			return storage.MultipartUpload{}, storage.ErrSSENotConfigured
		}

		now := date.Now(txCtx).UTC()
		if err := storage.ValidateWriteObjectLock(bucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
			return storage.MultipartUpload{}, err
		}
		expiresAt := now.Add(b.multipartTTL)
		uploadID := uuid.NewString()
		retMode, retainUntil := storage.RetentionColumns(in.Retention)

		var sseAlg, sseCustAlg, sseCustMD5 string
		switch resolvedSSE.Mode {
		case storage.SSEModeSSES3:
			sseAlg = resolvedSSE.Algorithm
		case storage.SSEModeSSEC:
			sseCustAlg = resolvedSSE.Algorithm
			sseCustMD5 = resolvedSSE.CustomerKeyMD5
		}

		id, err := db.Table("multipart_uploads").InsertGetID(txCtx, db.Values{
			"upload_id":                 uploadID,
			"bucket_id":                 bucket.ID,
			"key":                       in.Key,
			"content_type":              contentType,
			"user_metadata":             metaJSON,
			"tags_json":                 tagsJSON,
			"cache_control":             optionalStringPtr(in.CacheControl),
			"content_disposition":       optionalStringPtr(in.ContentDisposition),
			"content_encoding":          optionalStringPtr(in.ContentEncoding),
			"content_language":          optionalStringPtr(in.ContentLanguage),
			"expires_at_http":           optionalStringPtr(in.Expires),
			"checksum_algorithm":        optionalStringPtr(string(checksumAlg)),
			"checksum_type":             optionalStringPtr(string(checksumType)),
			"retention_mode":            retMode,
			"retain_until_date":         retainUntil,
			"legal_hold_status":         optionalStringPtr(in.LegalHold),
			"sse_algorithm":             optionalStringPtr(sseAlg),
			"sse_customer_algorithm":    optionalStringPtr(sseCustAlg),
			"sse_customer_key_md5":      optionalStringPtr(sseCustMD5),
			"website_redirect_location": in.WebsiteRedirectLocation,
			"staged_bytes":              int64(0),
			"expires_at":                expiresAt,
			"created_at":                now,
			"updated_at":                now,
		})
		if err != nil {
			return storage.MultipartUpload{}, err
		}

		return selectMultipartUploadByID(txCtx, id, bucket.Name)
	})
}

// UploadPart streams a multipart part to staging, promotes/deduplicates or heals the CAS blob
// under digestLock, commits multipart_parts + multipart_part_segments, and eagerly unlinks
// any replaced part blob.
func (b *Backend) UploadPart(ctx context.Context, in storage.UploadPartInput) (storage.MultipartPart, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d must be between 1 and %d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.ContentLength > 0 && in.Body == nil {
		return storage.MultipartPart{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	upload, err := selectMultipartUploadRequired(ctx, bucket.ID, in.Key, in.UploadID, bucket.Name)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if err := storage.ValidateUploadPartSSECustomer(upload.SSECustomerAlgorithm, upload.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, err
	}
	var partSSE storage.ResolvedSSE
	switch {
	case upload.SSECustomerAlgorithm != "":
		partSSE = storage.ResolvedSSE{
			Mode:           storage.SSEModeSSEC,
			Algorithm:      upload.SSECustomerAlgorithm,
			CustomerKey:    in.SSECustomerKey,
			CustomerKeyMD5: upload.SSECustomerKeyMD5,
		}
	case upload.SSEAlgorithm != "":
		if !b.keyRing.CanEncrypt() {
			return storage.MultipartPart{}, storage.ErrSSENotConfigured
		}
		partSSE = storage.ResolvedSSE{
			Mode:      storage.SSEModeSSES3,
			Algorithm: upload.SSEAlgorithm,
		}
	}

	effectiveSpec, err := storage.PrepareUploadPartChecksum(upload.ChecksumAlgorithm, in.Checksum)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	validator, err := storage.NewChecksumValidator(effectiveSpec)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	var existingPartBytes int64
	if existingPart, pErr := selectMultipartPartOptional(ctx, upload.ID, in.PartNumber); pErr != nil {
		return storage.MultipartPart{}, pErr
	} else if existingPart != nil {
		existingPartBytes = existingPart.Size
	}

	res, err := b.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:              bucket.ID,
		StorageType:           storage.StorageCAS,
		ContentLength:         in.ContentLength,
		PhysicalContentLength: encryptedPhysicalLength(in.ContentLength, partSSE),
		ExistingBytes:         existingPartBytes,
		IsNewObject:           false,
	}, b.quotaSnapshotFn(bucket.ID))
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer res.Release()

	staged, err := b.stagePayload(in.Body, in.ContentLength, res, validator, partSSE)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer staged.cleanup()

	part, oldBlobs, err := b.commitUploadPartUnderDigestLock(ctx, res, &staged, bucket.ID, bucket.Name, in.Key, in.UploadID, in.PartNumber)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	part.Checksum = staged.checksum
	part.SSEAlgorithm = upload.SSEAlgorithm
	part.SSECustomerAlgorithm = upload.SSECustomerAlgorithm
	part.SSECustomerKeyMD5 = upload.SSECustomerKeyMD5

	if len(oldBlobs) > 0 {
		if unlinkErr := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), oldBlobs); unlinkErr != nil {
			return storage.MultipartPart{}, unlinkErr
		}
	}
	return part, nil
}

func (b *Backend) commitUploadPartUnderDigestLock(
	ctx context.Context,
	res *quota.Reservation,
	staged *stagedBlob,
	bucketID int64,
	bucketName string,
	key string,
	uploadID string,
	partNumber int,
) (storage.MultipartPart, []blobRef, error) {
	unlock := b.digestLock.Lock(staged.sha256Hex)
	defer unlock()

	wroteNewDiskFile, err := b.ensureBlobOnDiskLocked(ctx, staged)
	if err != nil {
		if wroteNewDiskFile {
			b.cleanupUncommittedBlobLocked(context.WithoutCancel(ctx), staged.sha256Hex, staged.blobPath)
		}
		return storage.MultipartPart{}, nil, err
	}

	var (
		part     storage.MultipartPart
		oldBlobs []blobRef
	)
	commitErr := b.quota.WriteGateCommitWithInFlight(ctx, b.gate, res, bucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		bucket, err := selectCASBucketByID(txCtx, bucketID)
		if err != nil {
			return err
		}
		upload, err := selectMultipartUploadRequired(txCtx, bucket.ID, key, uploadID, bucketName)
		if err != nil {
			return err
		}

		now := date.Now(txCtx).UTC()
		blobID, err := upsertBlobRow(txCtx, staged, now)
		if err != nil {
			return err
		}

		existingPart, err := selectMultipartPartOptional(txCtx, upload.ID, partNumber)
		if err != nil {
			return err
		}

		var oldPartSize int64
		if existingPart != nil {
			oldPartSize = existingPart.Size
		}
		if bucket.MaxBytes > 0 && bucket.LogicalBytes+otherInFlightBucketBytes-oldPartSize+staged.size > bucket.MaxBytes {
			return storage.ErrQuotaExceeded
		}

		var persistedPartChecksum *string
		if upload.ChecksumAlgorithm.Valid() && staged.checksum.Algorithm == upload.ChecksumAlgorithm {
			persistedPartChecksum = optionalStringPtr(staged.checksum.Value)
		}

		var partID int64
		if existingPart != nil {
			refs, err := selectPartBlobRefs(txCtx, existingPart.ID, existingPart.BlobID)
			if err != nil {
				return err
			}
			oldBlobs = filterBlobRefsExcludingSHA(refs, staged.sha256Hex)

			if _, err := db.Exec(txCtx, `
				UPDATE multipart_parts
				SET size = ?, etag = ?, blob_id = ?, blob_offset = 0, checksum_value = ?, updated_at = ?
				WHERE id = ?
			`, staged.size, staged.md5Hex, blobID, persistedPartChecksum, now, existingPart.ID); err != nil {
				return err
			}
			if _, err := db.Exec(txCtx, "DELETE FROM multipart_part_segments WHERE multipart_part_id = ?", existingPart.ID); err != nil {
				return err
			}
			partID = existingPart.ID
		} else {
			partID, err = db.Table("multipart_parts").InsertGetID(txCtx, db.Values{
				"multipart_upload_id": upload.ID,
				"part_number":         partNumber,
				"size":                staged.size,
				"etag":                staged.md5Hex,
				"blob_id":             blobID,
				"blob_offset":         int64(0),
				"checksum_value":      persistedPartChecksum,
				"created_at":          now,
				"updated_at":          now,
			})
			if err != nil {
				return err
			}
		}

		if err := db.Table("multipart_part_segments").Insert(txCtx, db.Values{
			"multipart_part_id": partID,
			"seq":               0,
			"blob_offset":       int64(0),
			"size":              staged.size,
			"blob_id":           blobID,
		}); err != nil {
			return err
		}

		deltaBytes := staged.size - oldPartSize
		if _, err := db.Exec(txCtx, `
			UPDATE multipart_uploads
			SET staged_bytes = staged_bytes + ?, updated_at = ?
			WHERE id = ?
		`, deltaBytes, now, upload.ID); err != nil {
			return err
		}
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = logical_bytes + ?, updated_at = ?
			WHERE id = ?
		`, deltaBytes, now, bucket.ID); err != nil {
			return err
		}

		part, err = selectMultipartPartByID(txCtx, partID)
		return err
	})
	if commitErr != nil {
		if wroteNewDiskFile {
			b.cleanupUncommittedBlobLocked(context.WithoutCancel(ctx), staged.sha256Hex, staged.blobPath)
		}
		return storage.MultipartPart{}, nil, commitErr
	}

	return part, oldBlobs, nil
}

type preparedCopyPart struct {
	dstBucketID     int64
	snapSrcObj      storage.Object
	rangeStart      int64
	rangeLen        int64
	partETag        string
	partChecksumAlg storage.ChecksumAlgorithm
	partChecksumVal string
}

type copyPartResult struct {
	part     storage.MultipartPart
	oldBlobs []blobRef
}

type slicedPartSeg struct {
	blobID     int64
	blobOffset int64
	size       int64
}

var errCopySourceChanged = errors.New("copy source object changed concurrently")

// UploadPartCopy performs zero-copy segment slicing from a `cas` source object into a `cas`
// multipart upload part without copying payload bytes on disk. When slicing a range or
// copying from a multipart source, the exact payload MD5 ETag is computed outside the SQLite
// write transaction via lock-free OpenRange reads.
func (b *Backend) UploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	if err := validateUploadPartCopyInput(in); err != nil {
		return storage.MultipartPart{}, err
	}

	srcBucketInit, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	dstBucketInit, err := selectCASBucketByName(ctx, in.DestBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	uploadInit, err := selectMultipartUploadRequired(ctx, dstBucketInit.ID, in.DestKey, in.UploadID, dstBucketInit.Name)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if err := storage.ValidateUploadPartSSECustomer(uploadInit.SSECustomerAlgorithm, uploadInit.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, err
	}
	srcObjInit, err := selectObjectForRead(ctx, srcBucketInit.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if err := b.validateObjectReadSSE(ctx, srcObjInit, in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, err
	}
	if !canZeroCopySSE(objectSSEMode(srcObjInit), uploadSSEMode(uploadInit)) {
		return b.uploadPartCopyStreaming(ctx, in, srcBucketInit)
	}

	const maxCopyAttempts = 3

	var res copyPartResult
	for attempt := range maxCopyAttempts {
		prep, retry, err := b.prepareUploadPartCopy(ctx, in, attempt+1 < maxCopyAttempts)
		if err != nil {
			if errors.Is(err, errCopyMustStream) {
				return b.uploadPartCopyStreaming(ctx, in, srcBucketInit)
			}
			return storage.MultipartPart{}, err
		}
		if retry {
			continue
		}

		commitErr := b.quota.WriteGateCommitWithInFlight(ctx, b.gate, nil, prep.dstBucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
			var txErr error
			res, txErr = commitUploadPartCopyTx(txCtx, in, prep, otherInFlightBucketBytes)
			return txErr
		})
		if errors.Is(commitErr, errCopySourceChanged) {
			if attempt+1 < maxCopyAttempts {
				continue
			}
			return storage.MultipartPart{}, storage.ErrConflict
		}
		if errors.Is(commitErr, errCopyMustStream) {
			return b.uploadPartCopyStreaming(ctx, in, srcBucketInit)
		}
		if commitErr != nil {
			return storage.MultipartPart{}, commitErr
		}
		break
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.MultipartPart{}, err
		}
	}
	return res.part, nil
}

func (b *Backend) uploadPartCopyStreaming(ctx context.Context, in storage.UploadPartCopyInput, srcBucket storage.Bucket) (storage.MultipartPart, error) {
	getOut, err := b.GetObject(ctx, storage.GetObjectInput{
		Bucket:               in.SourceBucket,
		Key:                  in.SourceKey,
		VersionID:            in.SourceVersionID,
		Range:                in.CopySourceRange,
		Preconditions:        in.SourcePreconditions,
		SSECustomerAlgorithm: in.CopySourceSSECustomerAlgorithm,
		SSECustomerKey:       in.CopySourceSSECustomerKey,
		SSECustomerKeyMD5:    in.CopySourceSSECustomerKeyMD5,
	})
	if err != nil {
		if errors.Is(err, storage.ErrNotModified) {
			return storage.MultipartPart{}, storage.ErrPreconditionFailed
		}
		return storage.MultipartPart{}, err
	}
	if getOut.Body != nil {
		defer func() { _ = getOut.Body.Close() }()
	}
	if in.CopySourceRange != nil {
		if _, err := in.CopySourceRange.ResolveCopyRange(getOut.Object.Size); err != nil {
			return storage.MultipartPart{}, err
		}
	}
	contentLen := getOut.Object.Size
	if getOut.ContentRange != nil {
		contentLen = getOut.ContentRange.Length
	}
	part, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:               in.DestBucket,
		Key:                  in.DestKey,
		UploadID:             in.UploadID,
		PartNumber:           in.PartNumber,
		ContentLength:        contentLen,
		Body:                 getOut.Body,
		SSECustomerAlgorithm: in.SSECustomerAlgorithm,
		SSECustomerKey:       in.SSECustomerKey,
		SSECustomerKeyMD5:    in.SSECustomerKeyMD5,
	})
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if srcBucket.VersioningStatus != storage.VersioningUnversioned {
		part.CopySourceVersionID = getOut.Object.VersionID
	}
	return part, nil
}

func validateUploadPartCopyInput(in storage.UploadPartCopyInput) error {
	if err := validateCASKey(in.SourceKey); err != nil {
		return err
	}
	if err := validateCASKey(in.DestKey); err != nil {
		return err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return fmt.Errorf("%w: part number %d must be between 1 and %d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.CopySourceRange != nil && (in.CopySourceRange.Suffix != 0 || in.CopySourceRange.End < 0) {
		return storage.ErrInvalidRange
	}
	return nil
}

func (b *Backend) prepareUploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput, canRetry bool) (preparedCopyPart, bool, error) {
	srcBucketInit, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return preparedCopyPart{}, false, err
	}
	dstBucketInit, err := selectCASBucketByName(ctx, in.DestBucket)
	if err != nil {
		return preparedCopyPart{}, false, err
	}
	upload, err := selectMultipartUploadRequired(ctx, dstBucketInit.ID, in.DestKey, in.UploadID, dstBucketInit.Name)
	if err != nil {
		return preparedCopyPart{}, false, err
	}

	snapSrcObj, err := selectObjectForRead(ctx, srcBucketInit.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return preparedCopyPart{}, false, err
	}
	if snapSrcObj.CorruptedAt != nil {
		return preparedCopyPart{}, false, fmt.Errorf("%w: source object %q is flagged corrupted", storage.ErrCorruptedObject, in.SourceKey)
	}
	if err := storage.EvaluatePreconditions(&snapSrcObj, in.SourcePreconditions, true); err != nil {
		return preparedCopyPart{}, false, err
	}

	rangeStart, rangeLen, err := resolveCopyPartRange(in.CopySourceRange, snapSrcObj.Size)
	if err != nil {
		return preparedCopyPart{}, false, err
	}

	partETag, partChecksumVal, retry, err := b.resolveCopyPartDigests(ctx, srcBucketInit.ID, in, snapSrcObj, upload.ChecksumAlgorithm, rangeStart, rangeLen, canRetry)
	if err != nil || retry {
		return preparedCopyPart{}, retry, err
	}

	return preparedCopyPart{
		dstBucketID:     dstBucketInit.ID,
		snapSrcObj:      snapSrcObj,
		rangeStart:      rangeStart,
		rangeLen:        rangeLen,
		partETag:        partETag,
		partChecksumAlg: upload.ChecksumAlgorithm,
		partChecksumVal: partChecksumVal,
	}, false, nil
}

func resolveCopyPartRange(copyRange *storage.ByteRange, objSize int64) (int64, int64, error) {
	if copyRange == nil {
		return 0, objSize, nil
	}
	resolved, err := copyRange.ResolveCopyRange(objSize)
	if err != nil {
		return 0, 0, err
	}
	return resolved.Start, resolved.Length, nil
}

func (b *Backend) resolveCopyPartDigests(
	ctx context.Context,
	srcBucketID int64,
	in storage.UploadPartCopyInput,
	snapSrcObj storage.Object,
	checksumAlg storage.ChecksumAlgorithm,
	rangeStart, rangeLen int64,
	canRetry bool,
) (string, string, bool, error) {
	if rangeLen == 0 {
		var csVal string
		if checksumAlg.Valid() {
			var err error
			csVal, err = storage.ComputeChecksumBase64(checksumAlg, nil)
			if err != nil {
				return "", "", false, err
			}
		}
		return storage.EmptyMD5, csVal, false, nil
	}

	var partETag string
	needMD5 := true
	if !strings.Contains(snapSrcObj.ETag, "-") && in.CopySourceRange == nil {
		partETag = storage.NormalizeETag(snapSrcObj.ETag)
		needMD5 = false
	}

	var partCS string
	needCS := checksumAlg.Valid()
	if needCS && in.CopySourceRange == nil &&
		snapSrcObj.Checksum.Algorithm == checksumAlg &&
		snapSrcObj.Checksum.Type == storage.ChecksumTypeFullObject &&
		snapSrcObj.Checksum.Value != "" {
		partCS = snapSrcObj.Checksum.Value
		needCS = false
	}

	if !needMD5 && !needCS {
		return partETag, partCS, false, nil
	}

	snapSegs, err := selectObjectSegmentsWithBlobs(ctx, snapSrcObj.ID)
	if err != nil {
		return "", "", false, err
	}
	slices := sliceSegmentsForRange(snapSegs, rangeStart, rangeLen)
	for _, sl := range slices {
		if sl.blob.CorruptedAt != nil {
			return "", "", false, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, sl.blob.SHA256)
		}
	}
	algToHash := storage.ChecksumNone
	if needCS {
		algToHash = checksumAlg
	}
	computedMD5, computedCS, err := b.computeSegmentSlicesHashes(ctx, slices, needMD5, algToHash)
	if err != nil {
		if canRetry && errors.Is(err, storage.ErrCorruptedObject) {
			curObj, checkErr := selectObjectForRead(ctx, srcBucketID, in.SourceKey, in.SourceVersionID)
			if checkErr != nil || curObj.ID != snapSrcObj.ID {
				return "", "", true, nil
			}
		}
		return "", "", false, err
	}
	if needMD5 {
		partETag = computedMD5
	}
	if needCS {
		partCS = computedCS
	}
	return partETag, partCS, false, nil
}

func buildCopyPartSegments(srcSegs []segmentWithBlob, sourceKey string, rangeStart, rangeLen int64) ([]slicedPartSeg, map[int64]struct{}, error) {
	var newSegs []slicedPartSeg
	if rangeLen == 0 {
		if len(srcSegs) == 0 {
			return nil, nil, fmt.Errorf("%w: source object %q has no segments", storage.ErrCorruptedObject, sourceKey)
		}
		if srcSegs[0].Blob.CorruptedAt != nil {
			return nil, nil, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, srcSegs[0].Blob.SHA256)
		}
		newSegs = []slicedPartSeg{{blobID: srcSegs[0].BlobID, blobOffset: 0, size: 0}}
	} else {
		slices := sliceSegmentsForRange(srcSegs, rangeStart, rangeLen)
		newSegs = make([]slicedPartSeg, 0, len(slices))
		for _, sl := range slices {
			if sl.blob.CorruptedAt != nil {
				return nil, nil, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, sl.blob.SHA256)
			}
			newSegs = append(newSegs, slicedPartSeg{
				blobID:     sl.blob.ID,
				blobOffset: sl.blobOffset,
				size:       sl.length,
			})
		}
	}

	keepIDs := make(map[int64]struct{}, len(newSegs))
	for _, s := range newSegs {
		keepIDs[s.blobID] = struct{}{}
	}
	return newSegs, keepIDs, nil
}

func commitUploadPartCopyTx(
	txCtx context.Context,
	in storage.UploadPartCopyInput,
	prep preparedCopyPart,
	otherInFlightBucketBytes int64,
) (copyPartResult, error) {
	srcBucket, err := selectCASBucketByName(txCtx, in.SourceBucket)
	if err != nil {
		return copyPartResult{}, err
	}
	dstBucket, err := selectCASBucketByName(txCtx, in.DestBucket)
	if err != nil {
		return copyPartResult{}, err
	}

	upload, err := selectMultipartUploadRequired(txCtx, dstBucket.ID, in.DestKey, in.UploadID, dstBucket.Name)
	if err != nil {
		return copyPartResult{}, err
	}

	srcObj, err := selectObjectForRead(txCtx, srcBucket.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return copyPartResult{}, err
	}
	if srcObj.ID != prep.snapSrcObj.ID || srcObj.ETag != prep.snapSrcObj.ETag || srcObj.Size != prep.snapSrcObj.Size {
		return copyPartResult{}, errCopySourceChanged
	}
	if !canZeroCopySSE(objectSSEMode(srcObj), uploadSSEMode(upload)) {
		return copyPartResult{}, errCopyMustStream
	}
	if srcObj.CorruptedAt != nil {
		return copyPartResult{}, fmt.Errorf("%w: source object %q is flagged corrupted", storage.ErrCorruptedObject, in.SourceKey)
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return copyPartResult{}, err
	}

	srcSegs, err := selectObjectSegmentsWithBlobs(txCtx, srcObj.ID)
	if err != nil {
		return copyPartResult{}, err
	}
	newSegs, keepIDs, err := buildCopyPartSegments(srcSegs, in.SourceKey, prep.rangeStart, prep.rangeLen)
	if err != nil {
		return copyPartResult{}, err
	}

	existingPart, err := selectMultipartPartOptional(txCtx, upload.ID, in.PartNumber)
	if err != nil {
		return copyPartResult{}, err
	}
	var oldPartSize int64
	var oldBlobs []blobRef
	if existingPart != nil {
		oldPartSize = existingPart.Size
		refs, err := selectPartBlobRefs(txCtx, existingPart.ID, existingPart.BlobID)
		if err != nil {
			return copyPartResult{}, err
		}
		oldBlobs = filterBlobRefsExcludingIDs(refs, keepIDs)
	}

	if dstBucket.MaxBytes > 0 && dstBucket.LogicalBytes+otherInFlightBucketBytes-oldPartSize+prep.rangeLen > dstBucket.MaxBytes {
		return copyPartResult{}, storage.ErrQuotaExceeded
	}

	var partBlobID *int64
	var partBlobOffset int64
	if len(newSegs) == 1 {
		id := newSegs[0].blobID
		partBlobID = &id
		partBlobOffset = newSegs[0].blobOffset
	}

	now := date.Now(txCtx).UTC()
	var persistedPartCS *string
	if upload.ChecksumAlgorithm.Valid() {
		persistedPartCS = optionalStringPtr(prep.partChecksumVal)
	}
	var partID int64
	if existingPart != nil {
		if _, err := db.Exec(txCtx, `
			UPDATE multipart_parts
			SET size = ?, etag = ?, blob_id = ?, blob_offset = ?, checksum_value = ?, updated_at = ?
			WHERE id = ?
		`, prep.rangeLen, prep.partETag, partBlobID, partBlobOffset, persistedPartCS, now, existingPart.ID); err != nil {
			return copyPartResult{}, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM multipart_part_segments WHERE multipart_part_id = ?", existingPart.ID); err != nil {
			return copyPartResult{}, err
		}
		partID = existingPart.ID
	} else {
		partID, err = db.Table("multipart_parts").InsertGetID(txCtx, db.Values{
			"multipart_upload_id": upload.ID,
			"part_number":         in.PartNumber,
			"size":                prep.rangeLen,
			"etag":                prep.partETag,
			"blob_id":             partBlobID,
			"blob_offset":         partBlobOffset,
			"checksum_value":      persistedPartCS,
			"created_at":          now,
			"updated_at":          now,
		})
		if err != nil {
			return copyPartResult{}, err
		}
	}

	segRows := make([]db.Values, 0, len(newSegs))
	for seq, s := range newSegs {
		segRows = append(segRows, db.Values{
			"multipart_part_id": partID,
			"seq":               seq,
			"blob_offset":       s.blobOffset,
			"size":              s.size,
			"blob_id":           s.blobID,
		})
	}
	if err := insertMultipartPartSegmentsBatched(txCtx, segRows); err != nil {
		return copyPartResult{}, err
	}

	deltaBytes := prep.rangeLen - oldPartSize
	if _, err := db.Exec(txCtx, `
		UPDATE multipart_uploads
		SET staged_bytes = staged_bytes + ?, updated_at = ?
		WHERE id = ?
	`, deltaBytes, now, upload.ID); err != nil {
		return copyPartResult{}, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes + ?, updated_at = ?
		WHERE id = ?
	`, deltaBytes, now, dstBucket.ID); err != nil {
		return copyPartResult{}, err
	}

	outPart, err := selectMultipartPartByID(txCtx, partID)
	if err != nil {
		return copyPartResult{}, err
	}
	if upload.ChecksumAlgorithm.Valid() && outPart.Checksum.Value != "" {
		outPart.Checksum.Algorithm = upload.ChecksumAlgorithm
	}
	if srcBucket.VersioningStatus != storage.VersioningUnversioned {
		outPart.CopySourceVersionID = srcObj.VersionID
	}
	outPart.SSEAlgorithm = upload.SSEAlgorithm
	outPart.SSECustomerAlgorithm = upload.SSECustomerAlgorithm
	outPart.SSECustomerKeyMD5 = upload.SSECustomerKeyMD5
	return copyPartResult{part: outPart, oldBlobs: oldBlobs}, nil
}

func (b *Backend) computeSegmentSlicesHashes(ctx context.Context, slices []segmentSlice, needMD5 bool, alg storage.ChecksumAlgorithm) (string, string, error) {
	pinned, err := b.pinAndVerifySlices(ctx, slices)
	if err != nil {
		return "", "", err
	}
	defer b.unpinBlobs(ctx, pinned)

	var (
		writers []io.Writer
		md5H    hash.Hash
		csH     hash.Hash
	)
	if needMD5 {
		md5H = md5.New() // #nosec G401 -- S3 UploadPartCopy ETag requires MD5 of copied payload
		writers = append(writers, md5H)
	}
	if alg.Valid() {
		csH, err = storage.NewChecksumHash(alg)
		if err != nil {
			return "", "", err
		}
		writers = append(writers, csH)
	}
	mw := io.MultiWriter(writers...)

	for _, sl := range slices {
		if sl.length == 0 {
			continue
		}
		rc, err := b.OpenRange(ctx, sl.blob, sl.blobOffset, sl.length)
		if err != nil {
			return "", "", err
		}
		_, copyErr := io.Copy(mw, rc)
		closeErr := rc.Close()
		if copyErr != nil {
			return "", "", copyErr
		}
		if closeErr != nil {
			return "", "", closeErr
		}
	}

	var md5Hex, csB64 string
	if md5H != nil {
		md5Hex = hex.EncodeToString(md5H.Sum(nil))
	}
	if csH != nil {
		csB64 = base64.StdEncoding.EncodeToString(csH.Sum(nil))
	}
	return md5Hex, csB64, nil
}

type completeMultipartResult struct {
	obj      storage.Object
	oldBlobs []blobRef
}

type validatedCompleteParts struct {
	partsByNumber    map[int]storage.MultipartPart
	requestedPartIDs map[int64]struct{}
	totalSize        int64
	multipartETag    string
}

type flatObjectSegment struct {
	blobID     int64
	blobOffset int64
	byteOffset int64
	size       int64
}

// CompleteMultipartUpload validates part ordering/ETags/sizes, flattens part segments into
// object_segments without copying payload bytes, and eagerly unlinks overwritten object blobs
// as well as any unused uploaded part blobs.
func (b *Backend) CompleteMultipartUpload(ctx context.Context, in storage.CompleteMultipartUploadInput) (storage.Object, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.Object{}, err
	}

	bucketInit, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}

	var res completeMultipartResult
	err = b.quota.WriteGateCommitWithInFlight(ctx, b.gate, nil, bucketInit.ID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		var txErr error
		res, txErr = completeMultipartTx(txCtx, in, otherInFlightBucketBytes, b.minMultipartPartSize)
		return txErr
	})
	if err != nil {
		return storage.Object{}, err
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.Object{}, err
		}
	}
	return res.obj, nil
}

func validateCompleteMultipartParts(reqParts []storage.CompletePart, uploadedParts []storage.MultipartPart, minPartSize int64) (validatedCompleteParts, error) {
	if len(reqParts) == 0 {
		return validatedCompleteParts{}, fmt.Errorf("%w: at least one part is required", storage.ErrInvalidPart)
	}

	prevPartNum := 0
	for i, cp := range reqParts {
		if cp.PartNumber < 1 || cp.PartNumber > storage.MaxMultipartPartNumber {
			return validatedCompleteParts{}, fmt.Errorf("%w: part number %d out of range", storage.ErrInvalidPart, cp.PartNumber)
		}
		if i > 0 && cp.PartNumber <= prevPartNum {
			return validatedCompleteParts{}, storage.ErrInvalidPartOrder
		}
		prevPartNum = cp.PartNumber
	}

	partsByNumber := make(map[int]storage.MultipartPart, len(uploadedParts))
	for _, p := range uploadedParts {
		partsByNumber[p.PartNumber] = p
	}

	requestedPartIDs := make(map[int64]struct{}, len(reqParts))
	partETags := make([]string, 0, len(reqParts))
	var totalSize int64

	for i, reqPart := range reqParts {
		up, ok := partsByNumber[reqPart.PartNumber]
		if !ok {
			return validatedCompleteParts{}, fmt.Errorf("%w: missing part %d", storage.ErrInvalidPart, reqPart.PartNumber)
		}
		if storage.NormalizeETag(reqPart.ETag) != storage.NormalizeETag(up.ETag) {
			return validatedCompleteParts{}, fmt.Errorf("%w: part %d ETag mismatch", storage.ErrInvalidPart, reqPart.PartNumber)
		}
		if i < len(reqParts)-1 && up.Size < minPartSize {
			return validatedCompleteParts{}, fmt.Errorf("%w: part %d size %d is below minimum %d", storage.ErrEntityTooSmall, reqPart.PartNumber, up.Size, minPartSize)
		}
		requestedPartIDs[up.ID] = struct{}{}
		partETags = append(partETags, up.ETag)
		totalSize += up.Size
	}

	multipartETag, err := storage.ComputeMultipartETag(partETags)
	if err != nil {
		return validatedCompleteParts{}, err
	}

	return validatedCompleteParts{
		partsByNumber:    partsByNumber,
		requestedPartIDs: requestedPartIDs,
		totalSize:        totalSize,
		multipartETag:    multipartETag,
	}, nil
}

func flattenMultipartSegments(
	reqParts []storage.CompletePart,
	partsByNumber map[int]storage.MultipartPart,
	segsByPartID map[int64][]partSegmentRow,
	totalSize int64,
) ([]flatObjectSegment, map[int64]struct{}, []int64) {
	flatSegs := make([]flatObjectSegment, 0, len(reqParts))
	keepBlobIDs := make(map[int64]struct{}, len(reqParts))
	var droppedZeroRefs []int64
	var byteOffset int64

	for _, reqPart := range reqParts {
		up := partsByNumber[reqPart.PartNumber]
		partSegs := segsByPartID[up.ID]
		if len(partSegs) == 0 && up.BlobID != nil {
			partSegs = []partSegmentRow{{
				MultipartPartID: up.ID,
				Seq:             0,
				BlobOffset:      up.BlobOffset,
				Size:            up.Size,
				BlobID:          *up.BlobID,
			}}
		}
		for _, ps := range partSegs {
			if totalSize > 0 && ps.Size == 0 {
				droppedZeroRefs = append(droppedZeroRefs, ps.BlobID)
				continue
			}
			flatSegs = append(flatSegs, flatObjectSegment{
				blobID:     ps.BlobID,
				blobOffset: ps.BlobOffset,
				byteOffset: byteOffset,
				size:       ps.Size,
			})
			keepBlobIDs[ps.BlobID] = struct{}{}
			byteOffset += ps.Size
			if totalSize == 0 {
				break
			}
		}
	}

	return flatSegs, keepBlobIDs, droppedZeroRefs
}

func completeMultipartTx(
	txCtx context.Context,
	in storage.CompleteMultipartUploadInput,
	otherInFlightBucketBytes int64,
	minMultipartPartSize int64,
) (completeMultipartResult, error) {
	bucket, err := selectCASBucketByName(txCtx, in.Bucket)
	if err != nil {
		return completeMultipartResult{}, err
	}

	upload, err := selectMultipartUploadRequired(txCtx, bucket.ID, in.Key, in.UploadID, bucket.Name)
	if err != nil {
		return completeMultipartResult{}, err
	}
	if err := storage.ValidateCompleteMultipartSSECustomer(upload.SSECustomerAlgorithm, upload.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return completeMultipartResult{}, err
	}
	if (upload.Retention != nil || upload.LegalHold != "") && !bucket.ObjectLockEnabled {
		return completeMultipartResult{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}

	uploadedParts, err := selectAllMultipartParts(txCtx, upload.ID)
	if err != nil {
		return completeMultipartResult{}, err
	}
	validated, err := validateCompleteMultipartParts(in.Parts, uploadedParts, minMultipartPartSize)
	if err != nil {
		return completeMultipartResult{}, err
	}

	storedSummaries := make([]storage.StoredPartSummary, len(in.Parts))
	for i, reqPart := range in.Parts {
		up := validated.partsByNumber[reqPart.PartNumber]
		storedSummaries[i] = storage.StoredPartSummary{
			PartNumber:    up.PartNumber,
			Size:          up.Size,
			ChecksumValue: up.Checksum.Value,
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
		return completeMultipartResult{}, err
	}

	segsByPartID, err := selectAllMultipartPartSegments(txCtx, upload.ID)
	if err != nil {
		return completeMultipartResult{}, err
	}

	existingObj, err := selectLatestObjectOptional(txCtx, bucket.ID, in.Key)
	if err != nil {
		return completeMultipartResult{}, err
	}
	if err := storage.EvaluatePreconditions(liveLatestObject(existingObj), in.DestinationPreconditions, true); err != nil {
		return completeMultipartResult{}, err
	}

	plan, err := planVersionedWrite(txCtx, bucket, in.Key, existingObj)
	if err != nil {
		return completeMultipartResult{}, err
	}
	if plan.deltaObjects > 0 && bucket.MaxObjects > 0 && bucket.ObjectCount+plan.deltaObjects > bucket.MaxObjects {
		return completeMultipartResult{}, storage.ErrQuotaExceeded
	}

	newLogical := max(bucket.LogicalBytes-upload.StagedBytes-plan.oldSize+validated.totalSize, 0)
	if bucket.MaxBytes > 0 && newLogical+otherInFlightBucketBytes > bucket.MaxBytes {
		return completeMultipartResult{}, storage.ErrQuotaExceeded
	}

	flatSegs, keepBlobIDs, droppedZeroRefs := flattenMultipartSegments(in.Parts, validated.partsByNumber, segsByPartID, validated.totalSize)

	// Collect old blob refs from overwritten object AND unused (or dropped 0-byte) parts before deleting upload.
	var candidateRefs []blobRef
	if plan.replacedObj != nil && !plan.replacedObj.IsDeleteMarker {
		objRefs, err := selectObjectBlobRefs(txCtx, plan.replacedObj.ID)
		if err != nil {
			return completeMultipartResult{}, err
		}
		candidateRefs = append(candidateRefs, objRefs...)
	}
	uploadBlobRefs, err := selectUploadBlobRefsForUnusedParts(txCtx, upload.ID, validated.requestedPartIDs, droppedZeroRefs)
	if err != nil {
		return completeMultipartResult{}, err
	}
	candidateRefs = append(candidateRefs, uploadBlobRefs...)
	oldBlobs := filterBlobRefsExcludingIDs(candidateRefs, keepBlobIDs)

	if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE id = ?", upload.ID); err != nil {
		return completeMultipartResult{}, err
	}

	metaJSON, err := encodeUserMetadata(upload.UserMetadata)
	if err != nil {
		return completeMultipartResult{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(upload.Tags)
	if err != nil {
		return completeMultipartResult{}, err
	}
	now := date.Now(txCtx).UTC()
	var nilSHA *string
	resolvedRetention := storage.ResolveWriteRetention(bucket.ObjectLockDefault, upload.Retention, now)

	objID, err := writeVersionedObjectRowTx(txCtx, bucket.ID, in.Key, plan, versionedRowPayload{
		size:        validated.totalSize,
		etag:        validated.multipartETag,
		sha256:      nilSHA,
		contentType: upload.ContentType,
		metaJSON:    metaJSON,
		tagsJSON:    tagsJSON,
		hdrs: objectHTTPHeaders{
			cacheControl:            upload.CacheControl,
			contentDisposition:      upload.ContentDisposition,
			contentEncoding:         upload.ContentEncoding,
			contentLanguage:         upload.ContentLanguage,
			expires:                 upload.Expires,
			websiteRedirectLocation: upload.WebsiteRedirectLocation,
		},
		checksum:             finalChecksum,
		retention:            resolvedRetention,
		legalHold:            upload.LegalHold,
		sseAlgorithm:         upload.SSEAlgorithm,
		sseCustomerAlgorithm: upload.SSECustomerAlgorithm,
		sseCustomerKeyMD5:    upload.SSECustomerKeyMD5,
	}, now)
	if err != nil {
		return completeMultipartResult{}, err
	}

	segRows := make([]db.Values, 0, len(flatSegs))
	for seq, fs := range flatSegs {
		segRows = append(segRows, db.Values{
			"object_id":   objID,
			"seq":         seq,
			"byte_offset": fs.byteOffset,
			"blob_offset": fs.blobOffset,
			"size":        fs.size,
			"blob_id":     fs.blobID,
		})
	}
	if err := insertObjectSegmentsBatched(txCtx, segRows); err != nil {
		return completeMultipartResult{}, err
	}

	partRows := make([]db.Values, 0, len(in.Parts))
	var partOffset int64
	for idx, reqPart := range in.Parts {
		up := validated.partsByNumber[reqPart.PartNumber]
		var partCS *string
		if upload.ChecksumAlgorithm.Valid() {
			partCS = optionalStringPtr(up.Checksum.Value)
		}
		partRows = append(partRows, db.Values{
			"object_id":      objID,
			"part_number":    idx + 1,
			"byte_offset":    partOffset,
			"size":           up.Size,
			"etag":           up.ETag,
			"checksum_value": partCS,
		})
		partOffset += up.Size
	}
	if err := insertObjectPartsBatched(txCtx, partRows); err != nil {
		return completeMultipartResult{}, err
	}

	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = ?, object_count = MAX(0, object_count + ?), updated_at = ?
		WHERE id = ?
	`, newLogical, plan.deltaObjects, now, bucket.ID); err != nil {
		return completeMultipartResult{}, err
	}

	outObj, err := selectObjectByID(txCtx, objID)
	if err != nil {
		return completeMultipartResult{}, err
	}
	outObj.PartsCount = len(in.Parts)
	return completeMultipartResult{obj: outObj, oldBlobs: oldBlobs}, nil
}

// AbortMultipartUpload deletes the multipart upload, subtracts staged_bytes from the bucket,
// and eagerly unlinks any uploaded part blobs with zero remaining references.
func (b *Backend) AbortMultipartUpload(ctx context.Context, in storage.AbortMultipartUploadInput) error {
	if err := validateCASKey(in.Key); err != nil {
		return err
	}

	partBlobs, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) ([]blobRef, error) {
		bucket, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return nil, err
		}

		upload, err := selectMultipartUploadForAbort(txCtx, bucket.ID, in.Key, in.UploadID, bucket.Name)
		if err != nil {
			return nil, err
		}

		refs, err := selectAllUploadBlobRefs(txCtx, upload.ID)
		if err != nil {
			return nil, err
		}

		if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE id = ?", upload.ID); err != nil {
			return nil, err
		}

		now := date.Now(txCtx).UTC()
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = MAX(0, logical_bytes - ?), updated_at = ?
			WHERE id = ?
		`, upload.StagedBytes, now, bucket.ID); err != nil {
			return nil, err
		}

		return refs, nil
	})
	if err != nil {
		return err
	}

	if len(partBlobs) > 0 {
		return b.eagerUnlinkBlobs(context.WithoutCancel(ctx), partBlobs)
	}
	return nil
}

// ReapExpiredMultipartUploads aborts expired `cas` multipart uploads, releasing staged quota
// and eagerly unlinking unreferenced part blobs.
func (b *Backend) ReapExpiredMultipartUploads(ctx context.Context) (int, error) {
	type expiredUpload struct {
		BucketName string `db:"bucket_name"`
		Key        string `db:"key"`
		UploadID   string `db:"upload_id"`
	}
	now := date.Now(ctx).UTC()
	rows, err := db.Select[expiredUpload](ctx, `
		SELECT b.name AS bucket_name, u.key, u.upload_id
		FROM multipart_uploads u
		JOIN buckets b ON b.id = u.bucket_id
		WHERE b.storage_type = ? AND u.expires_at <= ?
		ORDER BY u.expires_at ASC
	`, string(storage.StorageCAS), now)
	if err != nil {
		return 0, err
	}
	reaped := 0
	for _, r := range rows {
		if err := b.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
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

// ListMultipartUploads lists active multipart uploads ordered by (key COLLATE BINARY, upload_id)
// with optional Prefix and Delimiter CommonPrefix grouping.
func (b *Backend) ListMultipartUploads(ctx context.Context, in storage.ListMultipartUploadsInput) (storage.ListMultipartUploadsOutput, error) {
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}

	maxUploads, err := resolveListLimit(in.MaxUploads)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}

	out := storage.ListMultipartUploadsOutput{
		Bucket:         in.Bucket,
		Prefix:         in.Prefix,
		Delimiter:      in.Delimiter,
		KeyMarker:      in.KeyMarker,
		UploadIDMarker: in.UploadIDMarker,
		MaxUploads:     maxUploads,
	}
	if maxUploads == 0 {
		return out, nil
	}

	if in.Delimiter == "" {
		rows, err := selectMultipartUploadListBatch(ctx, bucket.ID, in.Prefix, in.KeyMarker, in.UploadIDMarker, maxUploads+1, in.IncludeExpired)
		if err != nil {
			return storage.ListMultipartUploadsOutput{}, err
		}
		if len(rows) > maxUploads {
			out.IsTruncated = true
			rows = rows[:maxUploads]
		}
		out.Uploads = make([]storage.MultipartUpload, 0, len(rows))
		for _, row := range rows {
			up, convErr := row.toStorageUpload(bucket.Name)
			if convErr != nil {
				return storage.ListMultipartUploadsOutput{}, convErr
			}
			out.Uploads = append(out.Uploads, up)
		}
		if out.IsTruncated && len(out.Uploads) > 0 {
			last := out.Uploads[len(out.Uploads)-1]
			out.NextKeyMarker = last.Key
			out.NextUploadIDMarker = last.UploadID
		}
		return out, nil
	}

	batchLimit := min(max(maxUploads*2, 256), maxListLimit)
	var (
		slotCount      int
		activeCP       string
		lastKey        string
		lastUploadID   string
		lastWasPrefix  bool
		keyMarker      = in.KeyMarker
		uploadIDMarker = in.UploadIDMarker
	)

	for {
		rows, err := selectMultipartUploadListBatch(ctx, bucket.ID, in.Prefix, keyMarker, uploadIDMarker, batchLimit, in.IncludeExpired)
		if err != nil {
			return storage.ListMultipartUploadsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			rest := strings.TrimPrefix(row.Key, in.Prefix)
			if idx := strings.Index(rest, in.Delimiter); idx >= 0 {
				cp := in.Prefix + rest[:idx+len(in.Delimiter)]
				if cp == activeCP {
					lastKey = row.Key
					lastUploadID = row.UploadID
					lastWasPrefix = true
					continue
				}
				if slotCount >= maxUploads {
					out.IsTruncated = true
					out.NextKeyMarker = lastKey
					if !lastWasPrefix {
						out.NextUploadIDMarker = lastUploadID
					}
					return out, nil
				}
				activeCP = cp
				out.CommonPrefixes = append(out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
				slotCount++
				lastKey = row.Key
				lastUploadID = row.UploadID
				lastWasPrefix = true
			} else {
				activeCP = ""
				if slotCount >= maxUploads {
					out.IsTruncated = true
					out.NextKeyMarker = lastKey
					if !lastWasPrefix {
						out.NextUploadIDMarker = lastUploadID
					}
					return out, nil
				}
				up, convErr := row.toStorageUpload(bucket.Name)
				if convErr != nil {
					return storage.ListMultipartUploadsOutput{}, convErr
				}
				out.Uploads = append(out.Uploads, up)
				slotCount++
				lastKey = row.Key
				lastUploadID = row.UploadID
				lastWasPrefix = false
			}
		}

		if len(rows) < batchLimit {
			break
		}
		lastRow := rows[len(rows)-1]
		keyMarker = lastRow.Key
		uploadIDMarker = lastRow.UploadID
	}

	return out, nil
}

// ListParts returns uploaded parts for an active multipart upload ordered by part_number ASC.
func (b *Backend) ListParts(ctx context.Context, in storage.ListPartsInput) (storage.ListPartsOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ListPartsOutput{}, err
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	upload, err := selectMultipartUploadRequired(ctx, bucket.ID, in.Key, in.UploadID, bucket.Name)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	maxParts, err := resolveListLimit(in.MaxParts)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	out := storage.ListPartsOutput{
		Bucket:            in.Bucket,
		Key:               in.Key,
		UploadID:          in.UploadID,
		ChecksumAlgorithm: upload.ChecksumAlgorithm,
		ChecksumType:      upload.ChecksumType,
		PartNumberMarker:  in.PartNumberMarker,
		MaxParts:          maxParts,
	}
	if maxParts == 0 {
		return out, nil
	}

	rows, err := db.Select[multipartPartRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ? AND part_number > ?
		ORDER BY part_number ASC
		LIMIT ?
	`, upload.ID, in.PartNumberMarker, maxParts+1)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	if len(rows) > maxParts {
		out.IsTruncated = true
		rows = rows[:maxParts]
	}

	out.Parts = make([]storage.MultipartPart, 0, len(rows))
	for _, r := range rows {
		p := r.toStoragePart()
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

// GetObjectTagging returns the tag set and version ID for an object in a `cas` bucket.
func (b *Backend) GetObjectTagging(ctx context.Context, in storage.GetObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	row, err := selectObjectRowForTagging(ctx, bucket.ID, in.Key, in.VersionID)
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

// PutObjectTagging replaces the tag set of an object in a `cas` bucket without modifying LastModified.
func (b *Backend) PutObjectTagging(ctx context.Context, in storage.PutObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(in.Tags)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}

	versionID, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (string, error) {
		bucket, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return "", err
		}
		row, err := selectObjectRowForTagging(txCtx, bucket.ID, in.Key, in.VersionID)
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

// DeleteObjectTagging clears all tags on an object in a `cas` bucket without modifying LastModified.
func (b *Backend) DeleteObjectTagging(ctx context.Context, in storage.DeleteObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}

	versionID, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (string, error) {
		bucket, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return "", err
		}
		row, err := selectObjectRowForTagging(txCtx, bucket.ID, in.Key, in.VersionID)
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

// GetBucketTagging returns the tag set for a `cas` bucket, or ErrNoSuchTagSet if empty.
func (b *Backend) GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error) {
	row, err := selectCASBucketRowByName(ctx, bucket)
	if err != nil {
		return nil, err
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

// PutBucketTagging validates and replaces the tag set for a `cas` bucket.
func (b *Backend) PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) error {
	if err := storage.ValidateBucketTags(tags); err != nil {
		return err
	}
	tagsJSON, err := storage.EncodeTagsJSON(tags)
	if err != nil {
		return err
	}

	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET tags_json = ?, updated_at = ? WHERE id = ?", tagsJSON, date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// DeleteBucketTagging clears all tags on a `cas` bucket.
func (b *Backend) DeleteBucketTagging(ctx context.Context, bucket string) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET tags_json = '{}', updated_at = ? WHERE id = ?", date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// GetBucketLifecycle returns the stored lifecycle JSON for a `cas` bucket,
// or ErrNoSuchLifecycleConfiguration if unset.
func (b *Backend) GetBucketLifecycle(ctx context.Context, bucket string) (string, error) {
	row, err := selectCASBucketRowByName(ctx, bucket)
	if err != nil {
		return "", err
	}
	if row.LifecycleJSON == nil || strings.TrimSpace(*row.LifecycleJSON) == "" {
		return "", storage.ErrNoSuchLifecycleConfiguration
	}
	return *row.LifecycleJSON, nil
}

// PutBucketLifecycle persists a validated lifecycle JSON configuration on a `cas` bucket.
func (b *Backend) PutBucketLifecycle(ctx context.Context, bucket string, lifecycleJSON string) error {
	if err := storage.ValidateLifecycleJSON(lifecycleJSON); err != nil {
		return err
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET lifecycle_json = ?, updated_at = ? WHERE id = ?", lifecycleJSON, date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// DeleteBucketLifecycle clears the lifecycle configuration on a `cas` bucket.
// It is idempotent if no lifecycle configuration is set.
func (b *Backend) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET lifecycle_json = NULL, updated_at = ? WHERE id = ?", date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// ListLifecycleObjectPage returns a bounded page of distinct object keys strictly
// greater than in.AfterKey (COLLATE BINARY) with all of their versions ordered newest-first,
// without acquiring the SQLite WriterGate.
func (b *Backend) ListLifecycleObjectPage(ctx context.Context, in storage.ListLifecycleObjectPageInput) (storage.ListLifecycleObjectPageOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}

	limit := storage.NormalizeLifecyclePageLimit(in.Limit)

	var (
		keyQuery string
		keyArgs  []any
	)
	if in.AfterKey == "" {
		keyQuery = `
			SELECT DISTINCT key
			FROM objects
			WHERE bucket_id = ?
			ORDER BY key COLLATE BINARY ASC
			LIMIT ?
		`
		keyArgs = []any{bucket.ID, limit + 1}
	} else {
		keyQuery = `
			SELECT DISTINCT key
			FROM objects
			WHERE bucket_id = ? AND key > ? COLLATE BINARY
			ORDER BY key COLLATE BINARY ASC
			LIMIT ?
		`
		keyArgs = []any{bucket.ID, in.AfterKey, limit + 1}
	}

	keys, err := db.Select[string](ctx, keyQuery, keyArgs...)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	if len(keys) == 0 {
		return storage.ListLifecycleObjectPageOutput{}, nil
	}

	hasMore := len(keys) > limit
	if hasMore {
		keys = keys[:limit]
	}
	firstKey := keys[0]
	lastKey := keys[len(keys)-1]

	type lifecycleRow struct {
		Key             string     `db:"key"`
		VersionID       string     `db:"version_id"`
		IsLatest        bool       `db:"is_latest"`
		IsDeleteMarker  bool       `db:"is_delete_marker"`
		NoncurrentSince *time.Time `db:"noncurrent_since"`
		Size            int64      `db:"size"`
		ETag            string     `db:"etag"`
		TagsJSON        string     `db:"tags_json"`
		RetentionMode   *string    `db:"retention_mode"`
		RetainUntilDate *time.Time `db:"retain_until_date"`
		LegalHoldStatus *string    `db:"legal_hold_status"`
		CreatedAt       time.Time  `db:"created_at"`
		UpdatedAt       time.Time  `db:"updated_at"`
	}

	rows, err := db.Select[lifecycleRow](ctx, `
		SELECT key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, tags_json,
		       retention_mode, retain_until_date, legal_hold_status, created_at, updated_at
		FROM objects
		WHERE bucket_id = ? AND key >= ? COLLATE BINARY AND key <= ? COLLATE BINARY
		ORDER BY key COLLATE BINARY ASC, created_at DESC, id DESC
	`, bucket.ID, firstKey, lastKey)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}

	groups := make([]storage.LifecycleKeyGroup, 0, len(keys))
	for _, r := range rows {
		tags, err := storage.DecodeTagsJSON(r.TagsJSON)
		if err != nil {
			return storage.ListLifecycleObjectPageOutput{}, err
		}
		ver := storage.LifecycleObjectVersion{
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
			RetentionMode:   derefString(r.RetentionMode),
			RetainUntilDate: r.RetainUntilDate,
			LegalHoldStatus: derefString(r.LegalHoldStatus),
		}
		if len(groups) == 0 || groups[len(groups)-1].Key != r.Key {
			groups = append(groups, storage.LifecycleKeyGroup{
				Key:      r.Key,
				Versions: []storage.LifecycleObjectVersion{ver},
			})
			continue
		}
		g := &groups[len(groups)-1]
		if ver.IsLatest && len(g.Versions) > 0 && !g.Versions[0].IsLatest {
			g.Versions = append([]storage.LifecycleObjectVersion{ver}, g.Versions...)
		} else {
			g.Versions = append(g.Versions, ver)
		}
	}

	out := storage.ListLifecycleObjectPageOutput{
		Keys:    groups,
		HasMore: hasMore,
	}
	if hasMore {
		out.NextAfterKey = lastKey
	}
	return out, nil
}

// GetObjectLockConfiguration returns the Object Lock configuration for a `cas` bucket,
// or ErrObjectLockConfigurationNotFound if Object Lock is not enabled.
func (b *Backend) GetObjectLockConfiguration(ctx context.Context, bucket string) (storage.ObjectLockConfig, error) {
	bkt, err := selectCASBucketByName(ctx, bucket)
	if err != nil {
		return storage.ObjectLockConfig{}, err
	}
	if !bkt.ObjectLockEnabled {
		return storage.ObjectLockConfig{}, storage.ErrObjectLockConfigurationNotFound
	}
	return storage.ObjectLockConfig{
		Enabled:          true,
		DefaultRetention: storage.CloneObjectLockDefault(bkt.ObjectLockDefault),
	}, nil
}

// PutObjectLockConfiguration enables Object Lock (requiring VersioningEnabled) and
// persists optional DefaultRetention on a `cas` bucket.
func (b *Backend) PutObjectLockConfiguration(ctx context.Context, bucket string, cfg storage.ObjectLockConfig) error {
	if err := storage.ValidateObjectLockConfig(cfg); err != nil {
		return err
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if bkt.VersioningStatus != storage.VersioningEnabled {
			return storage.NewConflictBucketStateError("Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration")
		}
		mode, days, years := storage.DefaultRetentionColumns(cfg.DefaultRetention)
		_, err = db.Exec(txCtx, `
			UPDATE buckets
			SET object_lock_enabled = 1,
			    object_lock_default_mode = ?,
			    object_lock_default_days = ?,
			    object_lock_default_years = ?,
			    updated_at = ?
			WHERE id = ?
		`, mode, days, years, date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// GetObjectRetention returns the retention configuration of an object version in a `cas` bucket.
func (b *Backend) GetObjectRetention(ctx context.Context, in storage.GetObjectRetentionInput) (storage.ObjectRetention, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectRetention{}, err
	}
	bkt, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ObjectRetention{}, err
	}
	if !bkt.ObjectLockEnabled {
		return storage.ObjectRetention{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	row, err := selectObjectRowForTagging(ctx, bkt.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectRetention{}, err
	}
	ret := storage.ObjectRetentionFromColumns(row.RetentionMode, row.RetainUntilDate)
	if ret == nil {
		return storage.ObjectRetention{}, storage.ErrNoSuchObjectLockConfiguration
	}
	return *ret, nil
}

// PutObjectRetention atomically validates WORM transitions and updates retention on an object version
// in a `cas` bucket without modifying LastModified.
func (b *Backend) PutObjectRetention(ctx context.Context, in storage.PutObjectRetentionInput) error {
	if err := validateCASKey(in.Key); err != nil {
		return err
	}
	if in.Retention != nil {
		if err := storage.ValidateWriteObjectLockSyntax(in.Retention, ""); err != nil {
			return err
		}
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return err
		}
		if !bkt.ObjectLockEnabled {
			return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
		}
		row, err := selectObjectRowForTagging(txCtx, bkt.ID, in.Key, in.VersionID)
		if err != nil {
			return err
		}
		existing := storage.ObjectRetentionFromColumns(row.RetentionMode, row.RetainUntilDate)
		nextRet, err := storage.ValidateRetentionTransition(existing, in.Retention, in.BypassGovernanceRetention, date.Now(txCtx).UTC())
		if err != nil {
			return err
		}
		retMode, retainUntil := storage.RetentionColumns(nextRet)
		_, err = db.Exec(txCtx, `
			UPDATE objects
			SET retention_mode = ?, retain_until_date = ?
			WHERE id = ?
		`, retMode, retainUntil, row.ID)
		return err
	})
}

// GetObjectLegalHold returns the legal hold status of an object version in a `cas` bucket.
func (b *Backend) GetObjectLegalHold(ctx context.Context, in storage.GetObjectLegalHoldInput) (storage.ObjectLegalHold, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectLegalHold{}, err
	}
	bkt, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ObjectLegalHold{}, err
	}
	if !bkt.ObjectLockEnabled {
		return storage.ObjectLegalHold{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	row, err := selectObjectRowForTagging(ctx, bkt.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectLegalHold{}, err
	}
	if row.LegalHoldStatus == nil || *row.LegalHoldStatus == "" {
		return storage.ObjectLegalHold{}, storage.ErrNoSuchObjectLockConfiguration
	}
	return storage.ObjectLegalHold{Status: *row.LegalHoldStatus}, nil
}

// PutObjectLegalHold sets the legal hold status ("ON" or "OFF") on an object version
// in a `cas` bucket without modifying LastModified.
func (b *Backend) PutObjectLegalHold(ctx context.Context, in storage.PutObjectLegalHoldInput) error {
	if err := validateCASKey(in.Key); err != nil {
		return err
	}
	if err := storage.ValidateLegalHoldStatus(in.Status); err != nil {
		return err
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return err
		}
		if !bkt.ObjectLockEnabled {
			return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
		}
		row, err := selectObjectRowForTagging(txCtx, bkt.ID, in.Key, in.VersionID)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE objects SET legal_hold_status = ? WHERE id = ?", in.Status, row.ID)
		return err
	})
}

// GetBucketEncryption returns the bucket's default SSE algorithm ("AES256")
// or storage.ErrServerSideEncryptionConfigurationNotFound when unset.
func (b *Backend) GetBucketEncryption(ctx context.Context, bucket string) (string, error) {
	bkt, err := selectCASBucketByName(ctx, bucket)
	if err != nil {
		return "", err
	}
	if bkt.DefaultSSEAlgorithm == "" {
		return "", storage.ErrServerSideEncryptionConfigurationNotFound
	}
	return bkt.DefaultSSEAlgorithm, nil
}

// PutBucketEncryption configures default server-side encryption ("AES256") on a `cas` bucket.
func (b *Backend) PutBucketEncryption(ctx context.Context, bucket string, algorithm string) error {
	if err := storage.ValidateBucketEncryptionAlgorithm(algorithm); err != nil {
		return err
	}
	if !b.keyRing.CanEncrypt() {
		return storage.ErrSSENotConfigured
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET default_sse_algorithm = ?, updated_at = ? WHERE id = ?", algorithm, date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// DeleteBucketEncryption clears default server-side encryption on a `cas` bucket.
func (b *Backend) DeleteBucketEncryption(ctx context.Context, bucket string) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET default_sse_algorithm = NULL, updated_at = ? WHERE id = ?", date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// GetPublicAccessBlock returns the bucket's Public Access Block configuration
// or storage.ErrNoSuchPublicAccessBlockConfiguration when unset.
func (b *Backend) GetPublicAccessBlock(ctx context.Context, bucket string) (storage.PublicAccessBlock, error) {
	bkt, err := selectCASBucketByName(ctx, bucket)
	if err != nil {
		return storage.PublicAccessBlock{}, err
	}
	if bkt.PublicAccessBlock == nil {
		return storage.PublicAccessBlock{}, storage.ErrNoSuchPublicAccessBlockConfiguration
	}
	return *bkt.PublicAccessBlock, nil
}

// PutPublicAccessBlock persists the bucket's Public Access Block configuration.
func (b *Backend) PutPublicAccessBlock(ctx context.Context, bucket string, cfg storage.PublicAccessBlock) error {
	encoded, err := storage.EncodePublicAccessBlockJSON(&cfg)
	if err != nil {
		return err
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET public_access_block_config = ?, updated_at = ? WHERE id = ?", encoded, date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// DeletePublicAccessBlock clears the bucket's Public Access Block configuration idempotently.
func (b *Backend) DeletePublicAccessBlock(ctx context.Context, bucket string) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET public_access_block_config = '', updated_at = ? WHERE id = ?", date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// GetBucketWebsite returns the bucket's Static Website Hosting configuration
// or storage.ErrNoSuchWebsiteConfiguration when unset.
func (b *Backend) GetBucketWebsite(ctx context.Context, bucket string) (storage.WebsiteConfig, error) {
	bkt, err := selectCASBucketByName(ctx, bucket)
	if err != nil {
		return storage.WebsiteConfig{}, err
	}
	if bkt.WebsiteConfig == nil {
		return storage.WebsiteConfig{}, storage.ErrNoSuchWebsiteConfiguration
	}
	return *bkt.WebsiteConfig.Clone(), nil
}

// PutBucketWebsite validates and persists the bucket's Static Website Hosting configuration.
func (b *Backend) PutBucketWebsite(ctx context.Context, bucket string, cfg storage.WebsiteConfig) error {
	if err := storage.ValidateWebsiteConfig(cfg); err != nil {
		return err
	}
	encoded, err := storage.EncodeWebsiteConfigJSON(&cfg)
	if err != nil {
		return err
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET website_config = ?, updated_at = ? WHERE id = ?", encoded, date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// DeleteBucketWebsite clears the bucket's Static Website Hosting configuration idempotently.
func (b *Backend) DeleteBucketWebsite(ctx context.Context, bucket string) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET website_config = '', updated_at = ? WHERE id = ?", date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// GetBucketNotification returns the bucket's event notification configuration
// (returning an empty rule slice when unset).
func (b *Backend) GetBucketNotification(ctx context.Context, bucket string) (storage.NotificationConfig, error) {
	bkt, err := selectCASBucketByName(ctx, bucket)
	if err != nil {
		return storage.NotificationConfig{}, err
	}
	return storage.DecodeNotificationConfigJSON(bkt.NotificationConfig)
}

// PutBucketNotification validates and persists the bucket's event notification configuration.
func (b *Backend) PutBucketNotification(ctx context.Context, bucket string, cfg storage.NotificationConfig) error {
	norm, err := storage.NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return err
	}
	encoded, err := storage.EncodeNotificationConfigJSON(norm)
	if err != nil {
		return err
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if err := storage.ValidateEnabledWebhookTargets(txCtx, norm); err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET notification_config = ?, updated_at = ? WHERE id = ?", encoded, date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// DeleteBucketNotification clears the bucket's event notification configuration idempotently.
func (b *Backend) DeleteBucketNotification(ctx context.Context, bucket string) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, bucket)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE buckets SET notification_config = '', updated_at = ? WHERE id = ?", date.Now(txCtx).UTC(), bkt.ID)
		return err
	})
}

// --- Staging, Disk Promotion, and Eager Unlink Helpers ---

type stagedBlob struct {
	tmpPath              string
	sha256Hex            string
	md5Hex               string
	storageKey           string
	shardDir             string
	blobPath             string
	size                 int64
	storedSize           int64
	encoding             string
	wrappedDEK           *string
	chunkSize            int
	noncePrefix          *string
	sseCustomerKeyMD5    *string
	sseAlg               string
	sseCustomerAlg       string
	sseCustomerKeyMD5Val string
	checksum             storage.ChecksumValues
	untrack              func()
	removed              bool
}

func (s *stagedBlob) cleanup() {
	if !s.removed && s.tmpPath != "" {
		_ = os.Remove(s.tmpPath)
		s.removed = true
	}
	if s.untrack != nil {
		s.untrack()
	}
}

func (b *Backend) stagePayload(
	body io.Reader,
	declaredLen int64,
	res *quota.Reservation,
	validator *storage.ChecksumValidator,
	resolvedSSE storage.ResolvedSSE,
) (stagedBlob, error) {
	if body == nil {
		body = bytes.NewReader(nil)
	}
	if err := os.MkdirAll(b.dirs.CASStagingDir(), layout.DirMode); err != nil {
		return stagedBlob{}, fmt.Errorf("ensure cas staging dir: %w", err)
	}

	tmpPath := filepath.Join(b.dirs.CASStagingDir(), "put-"+uuid.NewString()+".tmp")
	untrack := b.staging.Track(tmpPath)

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, layout.FileMode) //nolint:gosec // G304: generated UUID staging path inside CASStagingDir
	if err != nil {
		untrack()
		return stagedBlob{}, fmt.Errorf("create staging file: %w", err)
	}

	removeOnErr := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		untrack()
	}

	if resolvedSSE.Mode != storage.SSEModeNone {
		return b.stageEncryptedPayload(f, tmpPath, untrack, removeOnErr, body, declaredLen, res, validator, resolvedSSE)
	}

	shaH := sha256.New()
	md5H := md5.New() // #nosec G401 -- S3 ETag specification requires MD5
	writers := []io.Writer{f, shaH, md5H}
	if w := validator.Writer(); w != nil {
		writers = append(writers, w)
	}
	mw := io.MultiWriter(writers...)

	written, err := io.Copy(mw, res.BoundedReader(body))
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}
	if declaredLen >= 0 && written != declaredLen {
		removeOnErr()
		return stagedBlob{}, fmt.Errorf("%w: content length mismatch (declared %d, got %d)", storage.ErrInvalidArgument, declaredLen, written)
	}

	shaSum := shaH.Sum(nil)
	md5Sum := md5H.Sum(nil)
	checksumVals, err := validator.Verify(md5Sum, shaSum)
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}

	if !b.devMode {
		if err := f.Sync(); err != nil {
			removeOnErr()
			return stagedBlob{}, fmt.Errorf("sync staging file: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		untrack()
		return stagedBlob{}, fmt.Errorf("close staging file: %w", err)
	}

	sha256Hex := hex.EncodeToString(shaSum)
	md5Hex := hex.EncodeToString(md5Sum)
	prefix := sha256Hex[:2]
	shardDir := filepath.Join(b.dirs.CASBlobsDir(), prefix)

	return stagedBlob{
		tmpPath:    tmpPath,
		sha256Hex:  sha256Hex,
		md5Hex:     md5Hex,
		storageKey: prefix + "/" + sha256Hex,
		shardDir:   shardDir,
		blobPath:   filepath.Join(shardDir, sha256Hex),
		size:       written,
		storedSize: written,
		encoding:   sse.EncodingRaw,
		checksum:   checksumVals,
		untrack:    untrack,
	}, nil
}

func (b *Backend) stageEncryptedPayload(
	f *os.File,
	tmpPath string,
	untrack func(),
	removeOnErr func(),
	body io.Reader,
	declaredLen int64,
	res *quota.Reservation,
	validator *storage.ChecksumValidator,
	resolvedSSE storage.ResolvedSSE,
) (stagedBlob, error) {
	var (
		encKey  []byte
		isSSES3 = resolvedSSE.Mode == storage.SSEModeSSES3
	)
	if isSSES3 {
		if !b.keyRing.CanEncrypt() {
			removeOnErr()
			return stagedBlob{}, storage.ErrSSENotConfigured
		}
		dek, err := sse.GenerateDEK()
		if err != nil {
			removeOnErr()
			return stagedBlob{}, err
		}
		defer clear(dek)
		encKey = dek
	} else {
		encKey = make([]byte, len(resolvedSSE.CustomerKey))
		copy(encKey, resolvedSSE.CustomerKey)
		defer clear(encKey)
	}

	noncePrefix, err := sse.GenerateNoncePrefix()
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}
	noncePrefixB64, err := sse.EncodeNoncePrefix(noncePrefix)
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}

	plainSHAH := sha256.New()
	md5H := md5.New() // #nosec G401 -- S3 ETag specification requires MD5
	plainWriters := []io.Writer{plainSHAH, md5H}
	if w := validator.Writer(); w != nil {
		plainWriters = append(plainWriters, w)
	}
	plainTee := io.TeeReader(res.BoundedReader(body), io.MultiWriter(plainWriters...))

	cipherSHAH := sha256.New()
	cipherDst := io.MultiWriter(&physicalQuotaWriter{dst: f, res: res}, cipherSHAH)

	plainSize, cipherSize, err := sse.EncryptStream(cipherDst, plainTee, encKey, noncePrefix, sse.DefaultChunkSize)
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}
	if declaredLen >= 0 && plainSize != declaredLen {
		removeOnErr()
		return stagedBlob{}, fmt.Errorf("%w: content length mismatch (declared %d, got %d)", storage.ErrInvalidArgument, declaredLen, plainSize)
	}

	plainSHASum := plainSHAH.Sum(nil)
	md5Sum := md5H.Sum(nil)
	checksumVals, err := validator.Verify(md5Sum, plainSHASum)
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}

	if !b.devMode {
		if err := f.Sync(); err != nil {
			removeOnErr()
			return stagedBlob{}, fmt.Errorf("sync staging file: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		untrack()
		return stagedBlob{}, fmt.Errorf("close staging file: %w", err)
	}

	cipherSHA256Hex := hex.EncodeToString(cipherSHAH.Sum(nil))
	md5Hex := hex.EncodeToString(md5Sum)
	prefix := cipherSHA256Hex[:2]
	shardDir := filepath.Join(b.dirs.CASBlobsDir(), prefix)

	out := stagedBlob{
		tmpPath:    tmpPath,
		sha256Hex:  cipherSHA256Hex,
		md5Hex:     md5Hex,
		storageKey: prefix + "/" + cipherSHA256Hex,
		shardDir:   shardDir,
		blobPath:   filepath.Join(shardDir, cipherSHA256Hex),
		size:       plainSize,
		storedSize: cipherSize,
		encoding:   sse.EncodingRaw,
		checksum:   checksumVals,
		untrack:    untrack,
	}
	if isSSES3 {
		out.sseAlg = resolvedSSE.Algorithm
	} else {
		out.sseCustomerAlg = resolvedSSE.Algorithm
		out.sseCustomerKeyMD5Val = resolvedSSE.CustomerKeyMD5
	}

	// Non-empty encrypted payloads use aes256gcm-v1 keyed by sha256(ciphertext);
	// 0-byte encrypted payloads reference the canonical 0-byte blob with SSE metadata on objects.
	if plainSize > 0 {
		out.encoding = sse.EncodingAES256GCMv1
		out.chunkSize = sse.DefaultChunkSize
		out.noncePrefix = &noncePrefixB64
		if isSSES3 {
			wrapped, wrapErr := b.keyRing.WrapDEK(encKey, noncePrefix)
			if wrapErr != nil {
				out.cleanup()
				return stagedBlob{}, wrapErr
			}
			out.wrappedDEK = &wrapped
		} else {
			md5Copy := resolvedSSE.CustomerKeyMD5
			out.sseCustomerKeyMD5 = &md5Copy
		}
	}

	return out, nil
}

func encryptedPhysicalLength(contentLength int64, resolvedSSE storage.ResolvedSSE) int64 {
	if resolvedSSE.Mode == storage.SSEModeNone || contentLength <= 0 {
		return contentLength
	}
	enc := sse.EncryptedSize(contentLength, sse.DefaultChunkSize)
	if enc < contentLength {
		return math.MaxInt64
	}
	return enc
}

// physicalQuotaWriter ensures unknown-length encrypted streams reserve per-chunk GCM
// authentication tag overhead against physical disk caps and free-space floors before
// ciphertext bytes are written to disk.
type physicalQuotaWriter struct {
	dst     io.Writer
	res     *quota.Reservation
	written int64
}

func (w *physicalQuotaWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	target := w.written + int64(len(p))
	if excess := target - w.res.ReservedBytes(); excess > 0 {
		if err := w.res.ConsumePhysical(excess); err != nil {
			return 0, err
		}
	}
	n, err := w.dst.Write(p)
	w.written += int64(n)
	return n, err
}

func (b *Backend) ensureBlobOnDiskLocked(ctx context.Context, staged *stagedBlob) (bool, error) {
	type existingBlobStatus struct {
		CorruptedAt *time.Time `db:"corrupted_at"`
		Size        int64      `db:"size"`
		StoredSize  int64      `db:"stored_size"`
	}

	existing, err := db.SelectOne[existingBlobStatus](ctx, "SELECT corrupted_at, size, stored_size FROM blobs WHERE sha256 = ?", staged.sha256Hex)
	needWrite := false
	switch {
	case db.IsNotFound(err):
		needWrite = true
	case err != nil:
		return false, err
	case existing.CorruptedAt != nil || existing.Size != staged.size || existing.StoredSize != staged.storedSize:
		needWrite = true
	default:
		info, statErr := os.Stat(staged.blobPath)
		if statErr != nil || info.Size() != staged.storedSize {
			needWrite = true
		}
	}

	if !needWrite {
		_ = os.Remove(staged.tmpPath)
		staged.removed = true
		return false, nil
	}

	if err := os.MkdirAll(staged.shardDir, layout.DirMode); err != nil {
		return false, fmt.Errorf("create blob shard dir %s: %w", staged.shardDir, err)
	}
	// Clear read-only mode if healing an existing corrupted blob file before rename.
	if err := os.Chmod(staged.blobPath, layout.FileMode); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("clear read-only mode on %s: %w", staged.blobPath, err)
	}
	if err := os.Rename(staged.tmpPath, staged.blobPath); err != nil {
		return false, fmt.Errorf("promote staging blob %s: %w", staged.sha256Hex, err)
	}
	staged.removed = true

	if err := os.Chmod(staged.blobPath, blobFileMode); err != nil {
		return true, fmt.Errorf("chmod blob %s: %w", staged.sha256Hex, err)
	}
	if !b.devMode {
		if err := layout.SyncDir(staged.shardDir); err != nil {
			return true, fmt.Errorf("sync blob shard dir %s: %w", staged.shardDir, err)
		}
	}
	return true, nil
}

func (b *Backend) cleanupUncommittedBlobLocked(ctx context.Context, sha256Hex, blobPath string) {
	exists, err := db.SelectOne[int](ctx, "SELECT EXISTS(SELECT 1 FROM blobs WHERE sha256 = ?)", sha256Hex)
	if err != nil || exists != 0 {
		return
	}
	_ = layout.RemoveReadOnly(blobPath)
}

func (b *Backend) eagerUnlinkBlobs(ctx context.Context, refs []blobRef) error {
	if len(refs) == 0 {
		return nil
	}
	seen := make(map[int64]struct{}, len(refs))
	for _, ref := range refs {
		if ref.ID == 0 {
			continue
		}
		if _, ok := seen[ref.ID]; ok {
			continue
		}
		seen[ref.ID] = struct{}{}

		if err := b.eagerUnlinkSingleBlob(ctx, ref); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) pinAndVerifySlices(ctx context.Context, slices []segmentSlice) ([]string, error) {
	shas := make([]string, 0, len(slices))
	for _, sl := range slices {
		shas = append(shas, sl.blob.SHA256)
	}
	pinned, ok := b.pins.Pin(shas)
	if !ok {
		return nil, fmt.Errorf("%w: source blob unlinked concurrently", storage.ErrCorruptedObject)
	}

	verified := make(map[string]struct{}, len(pinned))
	for _, sl := range slices {
		if _, done := verified[sl.blob.SHA256]; done {
			continue
		}
		blobPath, err := b.blobPathFromStorageKey(sl.blob.StorageKey)
		if err != nil {
			b.unpinBlobs(ctx, pinned)
			return nil, err
		}
		if _, err := os.Stat(blobPath); err != nil {
			b.unpinBlobs(ctx, pinned)
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("%w: missing blob %s", storage.ErrCorruptedObject, sl.blob.SHA256)
			}
			return nil, fmt.Errorf("stat blob %s: %w", sl.blob.SHA256, err)
		}
		verified[sl.blob.SHA256] = struct{}{}
	}
	return pinned, nil
}

func (b *Backend) unpinBlobs(ctx context.Context, uniqueSHAs []string) {
	toUnlink := b.pins.Unpin(uniqueSHAs)
	if len(toUnlink) > 0 {
		_ = b.eagerUnlinkBlobs(context.WithoutCancel(ctx), toUnlink)
	}
}

func (b *Backend) eagerUnlinkSingleBlob(ctx context.Context, ref blobRef) error {
	unlock := b.digestLock.Lock(ref.SHA256)
	defer unlock()

	var beganUnlink bool
	defer func() {
		if beganUnlink {
			b.pins.FinishUnlink(ref.SHA256)
		}
	}()

	deleted, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (bool, error) {
		inUse, err := db.SelectOne[int](txCtx, `
			SELECT (
				EXISTS(SELECT 1 FROM object_segments WHERE blob_id = ?) OR
				EXISTS(SELECT 1 FROM multipart_part_segments WHERE blob_id = ?) OR
				EXISTS(SELECT 1 FROM multipart_parts WHERE blob_id = ?)
			)
		`, ref.ID, ref.ID, ref.ID)
		if err != nil {
			return false, err
		}
		if inUse != 0 {
			return false, nil
		}
		if !b.pins.TryBeginUnlink(ref) {
			return false, nil
		}
		beganUnlink = true

		res, err := db.Exec(txCtx, "DELETE FROM blobs WHERE id = ?", ref.ID)
		if err != nil {
			return false, err
		}
		affected, _ := res.RowsAffected()
		return affected > 0, nil
	})
	if err != nil {
		return err
	}
	if !deleted {
		return nil
	}

	blobPath, err := b.blobPathFromStorageKey(ref.StorageKey)
	if err != nil {
		return err
	}
	if err := layout.RemoveReadOnly(blobPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove unreferenced blob %s: %w", ref.SHA256, err)
	}
	return nil
}

// --- Quota Snapshot & SQLite Queries ---

func (b *Backend) quotaSnapshotFn(bucketID int64) func(context.Context) (quota.Snapshot, error) {
	return func(ctx context.Context) (quota.Snapshot, error) {
		bucket, err := selectCASBucketByID(ctx, bucketID)
		if err != nil {
			return quota.Snapshot{}, err
		}
		globalDisk, err := db.SelectOne[int64](ctx, `
			SELECT
				COALESCE((SELECT SUM(stored_size) FROM blobs), 0) +
				COALESCE((SELECT SUM(o.size) FROM objects o JOIN buckets b ON b.id = o.bucket_id WHERE b.storage_type = 'filetree'), 0) +
				COALESCE((SELECT SUM(u.staged_bytes) FROM multipart_uploads u JOIN buckets b ON b.id = u.bucket_id WHERE b.storage_type = 'filetree'), 0)
		`)
		if err != nil {
			return quota.Snapshot{}, err
		}
		return quota.Snapshot{
			BucketMaxBytes:   bucket.MaxBytes,
			BucketMaxObjects: bucket.MaxObjects,
			CommittedBytes:   bucket.LogicalBytes,
			CommittedObjects: bucket.ObjectCount,
			GlobalDiskUsed:   globalDisk,
		}, nil
	}
}

func validateCASKey(key string) error {
	if key == "" || !utf8.ValidString(key) {
		return storage.ErrInvalidKey
	}
	return nil
}

func resolveListLimit(raw *int) (int, error) {
	if raw == nil {
		return maxListLimit, nil
	}
	if *raw < 0 {
		return 0, fmt.Errorf("%w: list limit must be non-negative", storage.ErrInvalidArgument)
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
	raw, err := json.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("encode user metadata: %w", err)
	}
	return string(raw), nil
}

func decodeUserMetadata(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return map[string]string{}, nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, fmt.Errorf("decode user metadata: %w", err)
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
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

const bucketSelectColumns = `id, name, storage_type, owner_id, anonymous_access, cors_rules, versioning_status, object_lock_enabled, object_lock_default_mode, object_lock_default_days, object_lock_default_years, default_sse_algorithm, public_access_block_config, website_config, notification_config, tags_json, lifecycle_json, max_bytes, max_objects, logical_bytes, object_count, dirty_scan, created_at, updated_at`

type bucketRow struct {
	ID                      int64     `db:"id"`
	Name                    string    `db:"name"`
	StorageType             string    `db:"storage_type"`
	OwnerID                 *int64    `db:"owner_id"`
	AnonymousAccess         string    `db:"anonymous_access"`
	CORSRules               *string   `db:"cors_rules"`
	VersioningStatus        string    `db:"versioning_status"`
	ObjectLockEnabled       bool      `db:"object_lock_enabled"`
	ObjectLockDefaultMode   *string   `db:"object_lock_default_mode"`
	ObjectLockDefaultDays   *int      `db:"object_lock_default_days"`
	ObjectLockDefaultYears  *int      `db:"object_lock_default_years"`
	DefaultSSEAlgorithm     *string   `db:"default_sse_algorithm"`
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

func (r bucketRow) toStorageBucket() (storage.Bucket, error) {
	pab, err := storage.DecodePublicAccessBlockJSON(r.PublicAccessBlockConfig)
	if err != nil {
		return storage.Bucket{}, fmt.Errorf("decode public_access_block_config for bucket %q: %w", r.Name, err)
	}
	websiteCfg, err := storage.DecodeWebsiteConfigJSON(r.WebsiteConfig)
	if err != nil {
		return storage.Bucket{}, fmt.Errorf("decode website_config for bucket %q: %w", r.Name, err)
	}
	return storage.Bucket{
		ID:                  r.ID,
		Name:                r.Name,
		StorageType:         storage.StorageType(r.StorageType),
		OwnerID:             r.OwnerID,
		AnonymousAccess:     storage.AnonymousAccess(r.AnonymousAccess),
		CORSRules:           derefString(r.CORSRules),
		VersioningStatus:    r.VersioningStatus,
		ObjectLockEnabled:   r.ObjectLockEnabled,
		ObjectLockDefault:   storage.ObjectLockDefaultFromColumns(r.ObjectLockDefaultMode, r.ObjectLockDefaultDays, r.ObjectLockDefaultYears),
		DefaultSSEAlgorithm: derefString(r.DefaultSSEAlgorithm),
		PublicAccessBlock:   pab,
		WebsiteConfig:       websiteCfg,
		NotificationConfig:  r.NotificationConfig,
		LifecycleJSON:       derefString(r.LifecycleJSON),
		MaxBytes:            r.MaxBytes,
		MaxObjects:          r.MaxObjects,
		LogicalBytes:        r.LogicalBytes,
		ObjectCount:         r.ObjectCount,
		DirtyScan:           r.DirtyScan,
		CreatedAt:           r.CreatedAt,
		UpdatedAt:           r.UpdatedAt,
	}, nil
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
	RetentionMode           *string    `db:"retention_mode"`
	RetainUntilDate         *time.Time `db:"retain_until_date"`
	LegalHoldStatus         *string    `db:"legal_hold_status"`
	SSEAlgorithm            *string    `db:"sse_algorithm"`
	SSECustomerAlgorithm    *string    `db:"sse_customer_algorithm"`
	SSECustomerKeyMD5       *string    `db:"sse_customer_key_md5"`
	WebsiteRedirectLocation string     `db:"website_redirect_location"`
	CreatedAt               time.Time  `db:"created_at"`
	UpdatedAt               time.Time  `db:"updated_at"`
}

func (r objectRow) toStorageObject() (storage.Object, error) {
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
		Retention:               storage.ObjectRetentionFromColumns(r.RetentionMode, r.RetainUntilDate),
		LegalHold:               derefString(r.LegalHoldStatus),
		SSEAlgorithm:            derefString(r.SSEAlgorithm),
		SSECustomerAlgorithm:    derefString(r.SSECustomerAlgorithm),
		SSECustomerKeyMD5:       derefString(r.SSECustomerKeyMD5),
		WebsiteRedirectLocation: r.WebsiteRedirectLocation,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
	}, nil
}

type multipartUploadRow struct {
	ID                      int64      `db:"id"`
	UploadID                string     `db:"upload_id"`
	BucketID                int64      `db:"bucket_id"`
	Key                     string     `db:"key"`
	ContentType             string     `db:"content_type"`
	CacheControl            *string    `db:"cache_control"`
	ContentDisposition      *string    `db:"content_disposition"`
	ContentEncoding         *string    `db:"content_encoding"`
	ContentLanguage         *string    `db:"content_language"`
	ExpiresAtHTTP           *string    `db:"expires_at_http"`
	UserMetadata            string     `db:"user_metadata"`
	TagsJSON                string     `db:"tags_json"`
	ChecksumAlgorithm       *string    `db:"checksum_algorithm"`
	ChecksumType            *string    `db:"checksum_type"`
	RetentionMode           *string    `db:"retention_mode"`
	RetainUntilDate         *time.Time `db:"retain_until_date"`
	LegalHoldStatus         *string    `db:"legal_hold_status"`
	SSEAlgorithm            *string    `db:"sse_algorithm"`
	SSECustomerAlgorithm    *string    `db:"sse_customer_algorithm"`
	SSECustomerKeyMD5       *string    `db:"sse_customer_key_md5"`
	WebsiteRedirectLocation string     `db:"website_redirect_location"`
	StagedBytes             int64      `db:"staged_bytes"`
	ExpiresAt               time.Time  `db:"expires_at"`
	CreatedAt               time.Time  `db:"created_at"`
	UpdatedAt               time.Time  `db:"updated_at"`
}

func (r multipartUploadRow) toStorageUpload(bucketName string) (storage.MultipartUpload, error) {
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
		Retention:               storage.ObjectRetentionFromColumns(r.RetentionMode, r.RetainUntilDate),
		LegalHold:               derefString(r.LegalHoldStatus),
		SSEAlgorithm:            derefString(r.SSEAlgorithm),
		SSECustomerAlgorithm:    derefString(r.SSECustomerAlgorithm),
		SSECustomerKeyMD5:       derefString(r.SSECustomerKeyMD5),
		WebsiteRedirectLocation: r.WebsiteRedirectLocation,
		StagedBytes:             r.StagedBytes,
		ExpiresAt:               r.ExpiresAt,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
	}, nil
}

type multipartPartRow struct {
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

func (r multipartPartRow) toStoragePart() storage.MultipartPart {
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

type partSegmentRow struct {
	ID              int64 `db:"id"`
	MultipartPartID int64 `db:"multipart_part_id"`
	Seq             int   `db:"seq"`
	BlobOffset      int64 `db:"blob_offset"`
	Size            int64 `db:"size"`
	BlobID          int64 `db:"blob_id"`
}

type blobRef struct {
	ID         int64  `db:"id"`
	SHA256     string `db:"sha256"`
	StorageKey string `db:"storage_key"`
}

func selectBucketByID(ctx context.Context, id int64) (storage.Bucket, error) {
	row, err := db.SelectOne[bucketRow](ctx, `
		SELECT `+bucketSelectColumns+`
		FROM buckets
		WHERE id = ?
	`, id)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.Bucket{}, storage.ErrNoSuchBucket
		}
		return storage.Bucket{}, err
	}
	return row.toStorageBucket()
}

func selectCASBucketByID(ctx context.Context, id int64) (storage.Bucket, error) {
	bucket, err := selectBucketByID(ctx, id)
	if err != nil {
		return storage.Bucket{}, err
	}
	if bucket.StorageType != storage.StorageCAS {
		return storage.Bucket{}, fmt.Errorf("%w: bucket %q is %q, expected cas", storage.ErrConflict, bucket.Name, bucket.StorageType)
	}
	return bucket, nil
}

func selectCASBucketRowByName(ctx context.Context, name string) (bucketRow, error) {
	row, err := db.SelectOne[bucketRow](ctx, `
		SELECT `+bucketSelectColumns+`
		FROM buckets
		WHERE name = ?
	`, name)
	if err != nil {
		if db.IsNotFound(err) {
			return bucketRow{}, storage.ErrNoSuchBucket
		}
		return bucketRow{}, err
	}
	if storage.StorageType(row.StorageType) != storage.StorageCAS {
		return bucketRow{}, fmt.Errorf("%w: bucket %q is %q, expected cas", storage.ErrConflict, row.Name, row.StorageType)
	}
	return row, nil
}

func selectCASBucketByName(ctx context.Context, name string) (storage.Bucket, error) {
	row, err := selectCASBucketRowByName(ctx, name)
	if err != nil {
		return storage.Bucket{}, err
	}
	return row.toStorageBucket()
}

const objectSelectColumns = `id, bucket_id, key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, sha256, content_type, cache_control, content_disposition, content_encoding, content_language, expires_at_http, user_metadata, tags_json, file_mtime_ns, corrupted_at, last_verified_at, checksum_algorithm, checksum_type, checksum_value, retention_mode, retain_until_date, legal_hold_status, sse_algorithm, sse_customer_algorithm, sse_customer_key_md5, website_redirect_location, created_at, updated_at`

func selectLatestObjectOptional(ctx context.Context, bucketID int64, key string) (*storage.Object, error) {
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = ? AND key = ? AND is_latest = 1
	`, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	obj, err := row.toStorageObject()
	if err != nil {
		return nil, err
	}
	return &obj, nil
}

func selectObjectByVersionOptional(ctx context.Context, bucketID int64, key, versionID string) (*storage.Object, error) {
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = ? AND key = ? AND version_id = ?
	`, bucketID, key, versionID)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	obj, err := row.toStorageObject()
	if err != nil {
		return nil, err
	}
	return &obj, nil
}

func selectObjectForRead(ctx context.Context, bucketID int64, key, versionID string) (storage.Object, error) {
	if versionID == "" {
		obj, err := selectLatestObjectOptional(ctx, bucketID, key)
		if err != nil {
			return storage.Object{}, err
		}
		if obj == nil {
			return storage.Object{}, storage.ErrNoSuchKey
		}
		if obj.IsDeleteMarker {
			return storage.Object{}, &storage.DeleteMarkerError{
				VersionID:        obj.VersionID,
				LastModified:     obj.UpdatedAt,
				IsLatest:         true,
				MethodNotAllowed: false,
			}
		}
		return *obj, nil
	}

	obj, err := selectObjectByVersionOptional(ctx, bucketID, key, versionID)
	if err != nil {
		return storage.Object{}, err
	}
	if obj == nil {
		return storage.Object{}, storage.ErrNoSuchVersion
	}
	if obj.IsDeleteMarker {
		return storage.Object{}, &storage.DeleteMarkerError{
			VersionID:        obj.VersionID,
			LastModified:     obj.UpdatedAt,
			IsLatest:         obj.IsLatest,
			MethodNotAllowed: true,
		}
	}
	return *obj, nil
}

func selectLatestObjectRequired(ctx context.Context, bucketID int64, key string) (storage.Object, error) {
	return selectObjectForRead(ctx, bucketID, key, "")
}

func liveLatestObject(obj *storage.Object) *storage.Object {
	if obj == nil || obj.IsDeleteMarker {
		return nil
	}
	return obj
}

type versionedWritePlan struct {
	versionID      string
	replacedObj    *storage.Object
	replaceInPlace bool
	oldSize        int64
	deltaObjects   int64
	demoteLatest   bool
}

type versionedRowPayload struct {
	size                 int64
	etag                 string
	sha256               *string
	contentType          string
	metaJSON             string
	tagsJSON             string
	hdrs                 objectHTTPHeaders
	checksum             storage.ChecksumValues
	retention            *storage.ObjectRetention
	legalHold            string
	sseAlgorithm         string
	sseCustomerAlgorithm string
	sseCustomerKeyMD5    string
}

func preflightWriteQuota(ctx context.Context, bucket storage.Bucket, key string, latestObj *storage.Object) (existingBytes int64, isNewObject bool, err error) {
	switch bucket.VersioningStatus {
	case storage.VersioningEnabled:
		return 0, true, nil
	case storage.VersioningSuspended:
		nullObj, err := selectObjectByVersionOptional(ctx, bucket.ID, key, storage.NullVersionID)
		if err != nil {
			return 0, false, err
		}
		if nullObj != nil {
			return nullObj.Size, false, nil
		}
		return 0, true, nil
	default:
		if latestObj != nil {
			return latestObj.Size, false, nil
		}
		return 0, true, nil
	}
}

func planVersionedWrite(txCtx context.Context, bucket storage.Bucket, key string, latestObj *storage.Object) (versionedWritePlan, error) {
	switch bucket.VersioningStatus {
	case storage.VersioningEnabled:
		vid, err := storage.GenerateVersionID()
		if err != nil {
			return versionedWritePlan{}, err
		}
		return versionedWritePlan{
			versionID:    vid,
			deltaObjects: 1,
			demoteLatest: latestObj != nil,
		}, nil
	case storage.VersioningSuspended:
		nullObj, err := selectObjectByVersionOptional(txCtx, bucket.ID, key, storage.NullVersionID)
		if err != nil {
			return versionedWritePlan{}, err
		}
		if nullObj != nil {
			return versionedWritePlan{
				versionID:      storage.NullVersionID,
				replacedObj:    nullObj,
				replaceInPlace: false,
				oldSize:        nullObj.Size,
				deltaObjects:   0,
				demoteLatest:   latestObj != nil && latestObj.ID != nullObj.ID,
			}, nil
		}
		return versionedWritePlan{
			versionID:    storage.NullVersionID,
			deltaObjects: 1,
			demoteLatest: latestObj != nil,
		}, nil
	default:
		if latestObj != nil {
			return versionedWritePlan{
				versionID:      storage.NullVersionID,
				replacedObj:    latestObj,
				replaceInPlace: true,
				oldSize:        latestObj.Size,
				deltaObjects:   0,
				demoteLatest:   false,
			}, nil
		}
		return versionedWritePlan{
			versionID:    storage.NullVersionID,
			deltaObjects: 1,
		}, nil
	}
}

func writeVersionedObjectRowTx(
	txCtx context.Context,
	bucketID int64,
	key string,
	plan versionedWritePlan,
	p versionedRowPayload,
	now time.Time,
) (int64, error) {
	retMode, retainUntil := storage.RetentionColumns(p.retention)
	if plan.replaceInPlace && plan.replacedObj != nil {
		if _, err := db.Exec(txCtx, `
			UPDATE objects
			SET is_latest = 1, is_delete_marker = 0, noncurrent_since = NULL,
			    size = ?, etag = ?, sha256 = ?, content_type = ?, user_metadata = ?,
			    tags_json = ?, cache_control = ?, content_disposition = ?, content_encoding = ?, content_language = ?, expires_at_http = ?,
			    checksum_algorithm = ?, checksum_type = ?, checksum_value = ?,
			    retention_mode = ?, retain_until_date = ?, legal_hold_status = ?,
			    sse_algorithm = ?, sse_customer_algorithm = ?, sse_customer_key_md5 = ?, website_redirect_location = ?,
			    corrupted_at = NULL, updated_at = ?
			WHERE id = ?
		`, p.size, p.etag, p.sha256, p.contentType, p.metaJSON,
			p.tagsJSON, optionalStringPtr(p.hdrs.cacheControl), optionalStringPtr(p.hdrs.contentDisposition),
			optionalStringPtr(p.hdrs.contentEncoding), optionalStringPtr(p.hdrs.contentLanguage), optionalStringPtr(p.hdrs.expires),
			optionalStringPtr(string(p.checksum.Algorithm)), optionalStringPtr(string(p.checksum.Type)), optionalStringPtr(p.checksum.Value),
			retMode, retainUntil, optionalStringPtr(p.legalHold),
			optionalStringPtr(p.sseAlgorithm), optionalStringPtr(p.sseCustomerAlgorithm), optionalStringPtr(p.sseCustomerKeyMD5), p.hdrs.websiteRedirectLocation,
			now, plan.replacedObj.ID); err != nil {
			return 0, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM object_segments WHERE object_id = ?", plan.replacedObj.ID); err != nil {
			return 0, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM object_parts WHERE object_id = ?", plan.replacedObj.ID); err != nil {
			return 0, err
		}
		return plan.replacedObj.ID, nil
	}

	if plan.replacedObj != nil {
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", plan.replacedObj.ID); err != nil {
			return 0, err
		}
	}
	if plan.demoteLatest {
		if _, err := db.Exec(txCtx, `
			UPDATE objects
			SET is_latest = 0, noncurrent_since = ?
			WHERE bucket_id = ? AND key = ? AND is_latest = 1
		`, now, bucketID, key); err != nil {
			return 0, err
		}
	}

	return db.Table("objects").InsertGetID(txCtx, db.Values{
		"bucket_id":                 bucketID,
		"key":                       key,
		"version_id":                plan.versionID,
		"is_latest":                 true,
		"is_delete_marker":          false,
		"noncurrent_since":          nil,
		"size":                      p.size,
		"etag":                      p.etag,
		"sha256":                    p.sha256,
		"content_type":              p.contentType,
		"user_metadata":             p.metaJSON,
		"tags_json":                 p.tagsJSON,
		"cache_control":             optionalStringPtr(p.hdrs.cacheControl),
		"content_disposition":       optionalStringPtr(p.hdrs.contentDisposition),
		"content_encoding":          optionalStringPtr(p.hdrs.contentEncoding),
		"content_language":          optionalStringPtr(p.hdrs.contentLanguage),
		"expires_at_http":           optionalStringPtr(p.hdrs.expires),
		"checksum_algorithm":        optionalStringPtr(string(p.checksum.Algorithm)),
		"checksum_type":             optionalStringPtr(string(p.checksum.Type)),
		"checksum_value":            optionalStringPtr(p.checksum.Value),
		"retention_mode":            retMode,
		"retain_until_date":         retainUntil,
		"legal_hold_status":         optionalStringPtr(p.legalHold),
		"sse_algorithm":             optionalStringPtr(p.sseAlgorithm),
		"sse_customer_algorithm":    optionalStringPtr(p.sseCustomerAlgorithm),
		"sse_customer_key_md5":      optionalStringPtr(p.sseCustomerKeyMD5),
		"website_redirect_location": p.hdrs.websiteRedirectLocation,
		"created_at":                now,
		"updated_at":                now,
	})
}

func deleteUnversionedObjectTx(txCtx context.Context, bucketID int64, key string, now time.Time) (storage.DeleteObjectOutput, []blobRef, error) {
	obj, err := selectLatestObjectOptional(txCtx, bucketID, key)
	if err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if obj == nil {
		return storage.DeleteObjectOutput{}, nil, nil
	}

	var refs []blobRef
	if !obj.IsDeleteMarker {
		refs, err = selectObjectBlobRefs(txCtx, obj.ID)
		if err != nil {
			return storage.DeleteObjectOutput{}, nil, err
		}
	}
	if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", obj.ID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = MAX(0, logical_bytes - ?), object_count = MAX(0, object_count - 1), updated_at = ?
		WHERE id = ?
	`, obj.Size, now, bucketID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	return storage.DeleteObjectOutput{Deleted: true}, refs, nil
}

func insertEnabledDeleteMarkerTx(txCtx context.Context, bucketID int64, key string, now time.Time) (storage.DeleteObjectOutput, error) {
	markerID, err := storage.GenerateVersionID()
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE objects
		SET is_latest = 0, noncurrent_since = ?
		WHERE bucket_id = ? AND key = ? AND is_latest = 1
	`, now, bucketID, key); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if _, err := db.Table("objects").InsertGetID(txCtx, db.Values{
		"bucket_id":        bucketID,
		"key":              key,
		"version_id":       markerID,
		"is_latest":        true,
		"is_delete_marker": true,
		"noncurrent_since": nil,
		"size":             int64(0),
		"etag":             "",
		"sha256":           nil,
		"content_type":     storage.DefaultContentType,
		"user_metadata":    "{}",
		"tags_json":        "{}",
		"created_at":       now,
		"updated_at":       now,
	}); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET object_count = object_count + 1, updated_at = ?
		WHERE id = ?
	`, now, bucketID); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	return storage.DeleteObjectOutput{
		VersionID:    markerID,
		DeleteMarker: true,
		Deleted:      true,
	}, nil
}

func insertSuspendedDeleteMarkerTx(txCtx context.Context, bucketID int64, key string, now time.Time) (storage.DeleteObjectOutput, []blobRef, error) {
	oldNull, err := selectObjectByVersionOptional(txCtx, bucketID, key, storage.NullVersionID)
	if err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	var (
		refs          []blobRef
		replacedBytes int64
		deltaObjects  int64 = 1
	)
	if oldNull != nil {
		if !oldNull.IsDeleteMarker {
			refs, err = selectObjectBlobRefs(txCtx, oldNull.ID)
			if err != nil {
				return storage.DeleteObjectOutput{}, nil, err
			}
		}
		replacedBytes = oldNull.Size
		deltaObjects = 0
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", oldNull.ID); err != nil {
			return storage.DeleteObjectOutput{}, nil, err
		}
	}
	if _, err := db.Exec(txCtx, `
		UPDATE objects
		SET is_latest = 0, noncurrent_since = ?
		WHERE bucket_id = ? AND key = ? AND is_latest = 1
	`, now, bucketID, key); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if _, err := db.Table("objects").InsertGetID(txCtx, db.Values{
		"bucket_id":        bucketID,
		"key":              key,
		"version_id":       storage.NullVersionID,
		"is_latest":        true,
		"is_delete_marker": true,
		"noncurrent_since": nil,
		"size":             int64(0),
		"etag":             "",
		"sha256":           nil,
		"content_type":     storage.DefaultContentType,
		"user_metadata":    "{}",
		"tags_json":        "{}",
		"created_at":       now,
		"updated_at":       now,
	}); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = MAX(0, logical_bytes - ?), object_count = MAX(0, object_count + ?), updated_at = ?
		WHERE id = ?
	`, replacedBytes, deltaObjects, now, bucketID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	return storage.DeleteObjectOutput{
		VersionID:    storage.NullVersionID,
		DeleteMarker: true,
		Deleted:      true,
	}, refs, nil
}

func deleteObjectByVersionTx(txCtx context.Context, bucketID int64, key, versionID string, bypassGovernance bool, now time.Time) (storage.DeleteObjectOutput, []blobRef, error) {
	obj, err := selectObjectByVersionOptional(txCtx, bucketID, key, versionID)
	if err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if obj == nil {
		return storage.DeleteObjectOutput{}, nil, nil
	}
	if err := storage.CheckObjectDeletable(*obj, bypassGovernance, now); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}

	var refs []blobRef
	if !obj.IsDeleteMarker {
		refs, err = selectObjectBlobRefs(txCtx, obj.ID)
		if err != nil {
			return storage.DeleteObjectOutput{}, nil, err
		}
	}
	if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", obj.ID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}

	if obj.IsLatest {
		nextID, nextErr := db.SelectOne[int64](txCtx, `
			SELECT id
			FROM objects
			WHERE bucket_id = ? AND key = ?
			ORDER BY created_at DESC, id DESC
			LIMIT 1
		`, bucketID, key)
		if nextErr != nil && !db.IsNotFound(nextErr) {
			return storage.DeleteObjectOutput{}, nil, nextErr
		}
		if nextErr == nil {
			if _, err := db.Exec(txCtx, "UPDATE objects SET is_latest = 1, noncurrent_since = NULL WHERE id = ?", nextID); err != nil {
				return storage.DeleteObjectOutput{}, nil, err
			}
		}
	}

	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = MAX(0, logical_bytes - ?), object_count = MAX(0, object_count - 1), updated_at = ?
		WHERE id = ?
	`, obj.Size, now, bucketID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}

	return storage.DeleteObjectOutput{
		VersionID:    obj.VersionID,
		DeleteMarker: obj.IsDeleteMarker,
		Deleted:      true,
	}, refs, nil
}

func selectObjectByID(ctx context.Context, id int64) (storage.Object, error) {
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE id = ?
	`, id)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.Object{}, storage.ErrNoSuchKey
		}
		return storage.Object{}, err
	}
	return row.toStorageObject()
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
			WHERE bucket_id = ? AND key = ? AND is_latest = 1
		`, bucketID, key)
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
			WHERE bucket_id = ? AND key = ? AND version_id = ?
		`, bucketID, key, versionID)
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

func selectObjectSegmentsWithBlobs(ctx context.Context, objectID int64) ([]segmentWithBlob, error) {
	type joinedSegmentRow struct {
		ID                int64      `db:"id"`
		ObjectID          int64      `db:"object_id"`
		Seq               int        `db:"seq"`
		ByteOffset        int64      `db:"byte_offset"`
		BlobOffset        int64      `db:"blob_offset"`
		Size              int64      `db:"size"`
		BlobID            int64      `db:"blob_id"`
		SHA256            string     `db:"sha256"`
		BlobSize          int64      `db:"blob_size"`
		StoredSize        int64      `db:"stored_size"`
		Encoding          string     `db:"encoding"`
		StorageKey        string     `db:"storage_key"`
		WrappedDEK        *string    `db:"wrapped_dek"`
		ChunkSize         int        `db:"chunk_size"`
		NoncePrefix       *string    `db:"nonce_prefix"`
		SSECustomerKeyMD5 *string    `db:"sse_customer_key_md5"`
		CorruptedAt       *time.Time `db:"corrupted_at"`
	}

	rows, err := db.Select[joinedSegmentRow](ctx, `
		SELECT
			os.id, os.object_id, os.seq, os.byte_offset, os.blob_offset, os.size, os.blob_id,
			b.sha256, b.size AS blob_size, b.stored_size, b.encoding, b.storage_key,
			b.wrapped_dek, b.chunk_size, b.nonce_prefix, b.sse_customer_key_md5, b.corrupted_at
		FROM object_segments os
		JOIN blobs b ON b.id = os.blob_id
		WHERE os.object_id = ?
		ORDER BY os.seq ASC
	`, objectID)
	if err != nil {
		return nil, err
	}

	out := make([]segmentWithBlob, 0, len(rows))
	for _, r := range rows {
		out = append(out, segmentWithBlob{
			ObjectSegment: storage.ObjectSegment{
				ID:         r.ID,
				ObjectID:   r.ObjectID,
				Seq:        r.Seq,
				ByteOffset: r.ByteOffset,
				BlobOffset: r.BlobOffset,
				Size:       r.Size,
				BlobID:     r.BlobID,
			},
			Blob: storage.Blob{
				ID:                r.BlobID,
				SHA256:            r.SHA256,
				Size:              r.BlobSize,
				StoredSize:        r.StoredSize,
				Encoding:          r.Encoding,
				StorageKey:        r.StorageKey,
				WrappedDEK:        r.WrappedDEK,
				ChunkSize:         r.ChunkSize,
				NoncePrefix:       r.NoncePrefix,
				SSECustomerKeyMD5: r.SSECustomerKeyMD5,
				CorruptedAt:       r.CorruptedAt,
			},
		})
	}
	return out, nil
}

func selectObjectListBatch(ctx context.Context, bucketID int64, prefix, cursor string, limit int) ([]objectRow, error) {
	where := "bucket_id = ? AND is_latest = 1 AND is_delete_marker = 0"
	args := []any{bucketID}
	if cursor != "" {
		where += " AND key > ? COLLATE BINARY"
		args = append(args, cursor)
	}
	if prefix != "" {
		where += " AND key >= ? COLLATE BINARY"
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			where += " AND key < ? COLLATE BINARY"
			args = append(args, upper)
		}
	}
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE %s
		ORDER BY key COLLATE BINARY ASC
		LIMIT ?
	`, where)
	return db.Select[objectRow](ctx, query, args...)
}

type versionCursor struct {
	key       string
	hasSub    bool
	createdAt time.Time
	id        int64
}

func resolveVersionCursor(ctx context.Context, bucketID int64, keyMarker, versionIDMarker string) (versionCursor, error) {
	if keyMarker == "" {
		return versionCursor{}, nil
	}
	if versionIDMarker == "" {
		return versionCursor{key: keyMarker}, nil
	}
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = ? AND key = ? AND version_id = ?
	`, bucketID, keyMarker, versionIDMarker)
	if err != nil {
		if db.IsNotFound(err) {
			return versionCursor{key: keyMarker}, nil
		}
		return versionCursor{}, err
	}
	return versionCursor{
		key:       row.Key,
		hasSub:    true,
		createdAt: row.CreatedAt.UTC(),
		id:        row.ID,
	}, nil
}

func selectObjectVersionBatch(ctx context.Context, bucketID int64, prefix string, cur versionCursor, limit int) ([]objectRow, error) {
	var out []objectRow
	remaining := limit

	if cur.hasSub && (prefix == "" || strings.HasPrefix(cur.key, prefix)) {
		sameKeyRows, err := db.Select[objectRow](ctx, `
			SELECT `+objectSelectColumns+`
			FROM objects
			WHERE bucket_id = ? AND key = ? COLLATE BINARY
			  AND (created_at < ? OR (created_at = ? AND id < ?))
			ORDER BY created_at DESC, id DESC
			LIMIT ?
		`, bucketID, cur.key, cur.createdAt, cur.createdAt, cur.id, remaining)
		if err != nil {
			return nil, err
		}
		out = append(out, sameKeyRows...)
		remaining -= len(sameKeyRows)
		if remaining <= 0 {
			return out, nil
		}
	}

	where := "bucket_id = ?"
	args := []any{bucketID}
	if cur.key != "" {
		where += " AND key > ? COLLATE BINARY"
		args = append(args, cur.key)
	}
	if prefix != "" {
		where += " AND key >= ? COLLATE BINARY"
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			where += " AND key < ? COLLATE BINARY"
			args = append(args, upper)
		}
	}
	args = append(args, remaining)

	query := fmt.Sprintf(`
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE %s
		ORDER BY key COLLATE BINARY ASC, created_at DESC, id DESC
		LIMIT ?
	`, where)
	nextRows, err := db.Select[objectRow](ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return append(out, nextRows...), nil
}

const multipartUploadSelectColumns = `id, upload_id, bucket_id, key, content_type, cache_control, content_disposition, content_encoding, content_language, expires_at_http, user_metadata, tags_json, checksum_algorithm, checksum_type, retention_mode, retain_until_date, legal_hold_status, sse_algorithm, sse_customer_algorithm, sse_customer_key_md5, website_redirect_location, staged_bytes, expires_at, created_at, updated_at`

func selectMultipartUploadListBatch(ctx context.Context, bucketID int64, prefix, keyMarker, uploadIDMarker string, limit int, includeExpired bool) ([]multipartUploadRow, error) {
	where := "bucket_id = ?"
	args := []any{bucketID}
	if !includeExpired {
		where += " AND expires_at > ?"
		args = append(args, date.Now(ctx).UTC())
	}

	if keyMarker != "" && uploadIDMarker != "" {
		where += " AND ((key > ? COLLATE BINARY) OR (key = ? COLLATE BINARY AND upload_id > ? COLLATE BINARY))"
		args = append(args, keyMarker, keyMarker, uploadIDMarker)
	} else if keyMarker != "" {
		where += " AND key > ? COLLATE BINARY"
		args = append(args, keyMarker)
	}

	if prefix != "" {
		where += " AND key >= ? COLLATE BINARY"
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			where += " AND key < ? COLLATE BINARY"
			args = append(args, upper)
		}
	}
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT `+multipartUploadSelectColumns+`
		FROM multipart_uploads
		WHERE %s
		ORDER BY key COLLATE BINARY ASC, upload_id COLLATE BINARY ASC
		LIMIT ?
	`, where)
	return db.Select[multipartUploadRow](ctx, query, args...)
}

func selectMultipartUploadByID(ctx context.Context, id int64, bucketName string) (storage.MultipartUpload, error) {
	row, err := db.SelectOne[multipartUploadRow](ctx, `
		SELECT `+multipartUploadSelectColumns+`
		FROM multipart_uploads
		WHERE id = ?
	`, id)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.MultipartUpload{}, storage.ErrNoSuchUpload
		}
		return storage.MultipartUpload{}, err
	}
	return row.toStorageUpload(bucketName)
}

func selectMultipartUploadForAbort(ctx context.Context, bucketID int64, key, uploadID, bucketName string) (storage.MultipartUpload, error) {
	row, err := db.SelectOne[multipartUploadRow](ctx, `
		SELECT `+multipartUploadSelectColumns+`
		FROM multipart_uploads
		WHERE upload_id = ? AND bucket_id = ? AND key = ?
	`, uploadID, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.MultipartUpload{}, storage.ErrNoSuchUpload
		}
		return storage.MultipartUpload{}, err
	}
	return row.toStorageUpload(bucketName)
}

func selectMultipartUploadRequired(ctx context.Context, bucketID int64, key, uploadID, bucketName string) (storage.MultipartUpload, error) {
	up, err := selectMultipartUploadForAbort(ctx, bucketID, key, uploadID, bucketName)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if !up.ExpiresAt.IsZero() && !date.Now(ctx).UTC().Before(up.ExpiresAt) {
		return storage.MultipartUpload{}, storage.ErrNoSuchUpload
	}
	return up, nil
}

func selectMultipartPartOptional(ctx context.Context, multipartUploadID int64, partNumber int) (*storage.MultipartPart, error) {
	row, err := db.SelectOne[multipartPartRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ? AND part_number = ?
	`, multipartUploadID, partNumber)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	part := row.toStoragePart()
	return &part, nil
}

func selectMultipartPartByID(ctx context.Context, id int64) (storage.MultipartPart, error) {
	row, err := db.SelectOne[multipartPartRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE id = ?
	`, id)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	return row.toStoragePart(), nil
}

func selectAllMultipartParts(ctx context.Context, multipartUploadID int64) ([]storage.MultipartPart, error) {
	rows, err := db.Select[multipartPartRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ?
		ORDER BY part_number ASC
	`, multipartUploadID)
	if err != nil {
		return nil, err
	}
	out := make([]storage.MultipartPart, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.toStoragePart())
	}
	return out, nil
}

func selectAllMultipartPartSegments(ctx context.Context, multipartUploadID int64) (map[int64][]partSegmentRow, error) {
	rows, err := db.Select[partSegmentRow](ctx, `
		SELECT mps.id, mps.multipart_part_id, mps.seq, mps.blob_offset, mps.size, mps.blob_id
		FROM multipart_part_segments mps
		JOIN multipart_parts mp ON mp.id = mps.multipart_part_id
		WHERE mp.multipart_upload_id = ?
		ORDER BY mps.multipart_part_id ASC, mps.seq ASC
	`, multipartUploadID)
	if err != nil {
		return nil, err
	}
	grouped := make(map[int64][]partSegmentRow)
	for _, r := range rows {
		grouped[r.MultipartPartID] = append(grouped[r.MultipartPartID], r)
	}
	return grouped, nil
}

func upsertBlobRow(ctx context.Context, staged *stagedBlob, now time.Time) (int64, error) {
	encoding := staged.encoding
	if encoding == "" {
		encoding = sse.EncodingRaw
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO blobs (
			sha256, size, stored_size, encoding, storage_key,
			wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5,
			corrupted_at, created_at, updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
		ON CONFLICT(sha256) DO UPDATE SET
			size = excluded.size,
			stored_size = excluded.stored_size,
			encoding = excluded.encoding,
			storage_key = excluded.storage_key,
			wrapped_dek = excluded.wrapped_dek,
			chunk_size = excluded.chunk_size,
			nonce_prefix = excluded.nonce_prefix,
			sse_customer_key_md5 = excluded.sse_customer_key_md5,
			corrupted_at = NULL,
			updated_at = excluded.updated_at
	`, staged.sha256Hex, staged.size, staged.storedSize, encoding, staged.storageKey,
		staged.wrappedDEK, staged.chunkSize, staged.noncePrefix, staged.sseCustomerKeyMD5,
		now, now); err != nil {
		return 0, err
	}
	return db.SelectOne[int64](ctx, "SELECT id FROM blobs WHERE sha256 = ?", staged.sha256Hex)
}

func selectObjectBlobRefs(ctx context.Context, objectID int64) ([]blobRef, error) {
	return db.Select[blobRef](ctx, `
		SELECT DISTINCT b.id, b.sha256, b.storage_key
		FROM object_segments os
		JOIN blobs b ON b.id = os.blob_id
		WHERE os.object_id = ?
	`, objectID)
}

func selectPartBlobRefs(ctx context.Context, partID int64, directBlobID *int64) ([]blobRef, error) {
	refs, err := db.Select[blobRef](ctx, `
		SELECT DISTINCT b.id, b.sha256, b.storage_key
		FROM multipart_part_segments mps
		JOIN blobs b ON b.id = mps.blob_id
		WHERE mps.multipart_part_id = ?
	`, partID)
	if err != nil {
		return nil, err
	}
	if directBlobID != nil {
		directRef, err := db.SelectOne[blobRef](ctx, "SELECT id, sha256, storage_key FROM blobs WHERE id = ?", *directBlobID)
		if err != nil && !db.IsNotFound(err) {
			return nil, err
		}
		if err == nil {
			refs = append(refs, directRef)
		}
	}
	return refs, nil
}

func selectAllUploadBlobRefs(ctx context.Context, multipartUploadID int64) ([]blobRef, error) {
	return db.Select[blobRef](ctx, `
		SELECT DISTINCT b.id, b.sha256, b.storage_key
		FROM blobs b
		WHERE b.id IN (
			SELECT mp.blob_id FROM multipart_parts mp WHERE mp.multipart_upload_id = ? AND mp.blob_id IS NOT NULL
			UNION
			SELECT mps.blob_id
			FROM multipart_part_segments mps
			JOIN multipart_parts mp ON mp.id = mps.multipart_part_id
			WHERE mp.multipart_upload_id = ?
		)
	`, multipartUploadID, multipartUploadID)
}

func selectUploadBlobRefsForUnusedParts(ctx context.Context, multipartUploadID int64, requestedPartIDs map[int64]struct{}, droppedZeroBlobIDs []int64) ([]blobRef, error) {
	parts, err := selectAllMultipartParts(ctx, multipartUploadID)
	if err != nil {
		return nil, err
	}
	unusedPartIDs := make([]int64, 0, len(parts))
	for _, p := range parts {
		if _, used := requestedPartIDs[p.ID]; !used {
			unusedPartIDs = append(unusedPartIDs, p.ID)
		}
	}

	var refs []blobRef
	if len(unusedPartIDs) > 0 {
		for _, p := range parts {
			if _, used := requestedPartIDs[p.ID]; used {
				continue
			}
			partRefs, err := selectPartBlobRefs(ctx, p.ID, p.BlobID)
			if err != nil {
				return nil, err
			}
			refs = append(refs, partRefs...)
		}
	}

	if len(droppedZeroBlobIDs) > 0 {
		extra, err := db.Select[blobRef](ctx, "SELECT id, sha256, storage_key FROM blobs WHERE id IN (?)", db.In(droppedZeroBlobIDs))
		if err != nil {
			return nil, err
		}
		refs = append(refs, extra...)
	}

	return refs, nil
}

func filterBlobRefsExcludingSHA(refs []blobRef, sha256Hex string) []blobRef {
	if len(refs) == 0 {
		return nil
	}
	out := make([]blobRef, 0, len(refs))
	for _, r := range refs {
		if r.SHA256 == sha256Hex {
			continue
		}
		out = append(out, r)
	}
	return out
}

func filterBlobRefsExcludingIDs(refs []blobRef, keepIDs map[int64]struct{}) []blobRef {
	if len(refs) == 0 {
		return nil
	}
	out := make([]blobRef, 0, len(refs))
	for _, r := range refs {
		if _, keep := keepIDs[r.ID]; keep {
			continue
		}
		out = append(out, r)
	}
	return out
}

func insertObjectSegmentsBatched(ctx context.Context, rows []db.Values) error {
	for start := 0; start < len(rows); start += segmentInsertBatch {
		end := min(start+segmentInsertBatch, len(rows))
		if err := db.Table("object_segments").Insert(ctx, rows[start:end]...); err != nil {
			return err
		}
	}
	return nil
}

func insertMultipartPartSegmentsBatched(ctx context.Context, rows []db.Values) error {
	for start := 0; start < len(rows); start += segmentInsertBatch {
		end := min(start+segmentInsertBatch, len(rows))
		if err := db.Table("multipart_part_segments").Insert(ctx, rows[start:end]...); err != nil {
			return err
		}
	}
	return nil
}

type objectPartRow struct {
	PartNumber    int     `db:"part_number"`
	ByteOffset    int64   `db:"byte_offset"`
	Size          int64   `db:"size"`
	ETag          string  `db:"etag"`
	ChecksumValue *string `db:"checksum_value"`
}

func (r objectPartRow) toStorageObjectPart() storage.ObjectPart {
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
		ORDER BY part_number ASC
	`, objectID)
	if err != nil {
		return nil, err
	}
	out := make([]storage.ObjectPart, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.toStorageObjectPart())
	}
	return out, nil
}

func selectObjectPartsPage(ctx context.Context, objectID int64, marker, limit int) ([]storage.ObjectPart, error) {
	rows, err := db.Select[objectPartRow](ctx, `
		SELECT part_number, byte_offset, size, etag, checksum_value
		FROM object_parts
		WHERE object_id = ? AND part_number > ?
		ORDER BY part_number ASC
		LIMIT ?
	`, objectID, marker, limit)
	if err != nil {
		return nil, err
	}
	out := make([]storage.ObjectPart, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.toStorageObjectPart())
	}
	return out, nil
}

func countObjectParts(ctx context.Context, objectID int64) (int, error) {
	return db.SelectOne[int](ctx, "SELECT COUNT(*) FROM object_parts WHERE object_id = ?", objectID)
}

func insertObjectPartsBatched(ctx context.Context, rows []db.Values) error {
	for start := 0; start < len(rows); start += segmentInsertBatch {
		end := min(start+segmentInsertBatch, len(rows))
		if err := db.Table("object_parts").Insert(ctx, rows[start:end]...); err != nil {
			return err
		}
	}
	return nil
}

func insertObjectPartsFromSlice(ctx context.Context, objectID int64, parts []storage.ObjectPart) error {
	if len(parts) == 0 {
		return nil
	}
	rows := make([]db.Values, 0, len(parts))
	for _, p := range parts {
		rows = append(rows, db.Values{
			"object_id":      objectID,
			"part_number":    p.PartNumber,
			"byte_offset":    p.ByteOffset,
			"size":           p.Size,
			"etag":           p.ETag,
			"checksum_value": optionalStringPtr(p.ChecksumValue),
		})
	}
	return insertObjectPartsBatched(ctx, rows)
}
