package memory

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

const defaultMultipartTTL = 7 * 24 * time.Hour

// Backend implements storage.Backend purely in RAM, optionally persisting only bucket
// definitions to SQLite when constructed with a non-nil WriterGate.
type Backend struct {
	gate         *sqlitex.WriterGate
	qm           *quota.Manager
	keyRing      *sse.KeyRing
	multipartTTL time.Duration

	mu            sync.Mutex
	nextBucketID  int64
	nextObjID     int64
	nextUploadID  int64
	nextPartID    int64
	buckets       map[string]*memBucket
	blobs         map[string]*memBlob
	globalMemUsed int64
}

type memBucket struct {
	bucket   storage.Bucket
	deleting bool
	tags     map[string]string
	objects  map[string][]*memObject // ordered newest-first; index 0 is always IsLatest=true
	uploads  map[string]*memUpload
}

type memBlob struct {
	sha256            string
	data              []byte
	size              int64
	storedSize        int64
	encoding          string
	wrappedDEK        string
	chunkSize         int
	noncePrefix       []byte
	sseCustomerKeyMD5 string
	refCount          int64
}

type memSegment struct {
	blob       *memBlob
	blobOffset int64
	size       int64
}

type memObject struct {
	obj      storage.Object
	tags     map[string]string
	segments []memSegment
	parts    []storage.ObjectPart
}

type memUpload struct {
	upload storage.MultipartUpload
	parts  map[int]*memPart
}

type memPart struct {
	part     storage.MultipartPart
	segments []memSegment
}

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

// New constructs a MemoryBackend. If gate is nil, buckets are kept solely in RAM;
// if qm is nil, a default unlimited quota.Manager is used.
func New(gate *sqlitex.WriterGate, qm *quota.Manager) *Backend {
	return NewWithTTL(gate, qm, defaultMultipartTTL)
}

// NewWithTTL constructs a MemoryBackend with an explicit multipart upload TTL
// and an ephemeral in-memory SSE KeyRing.
func NewWithTTL(gate *sqlitex.WriterGate, qm *quota.Manager, multipartTTL time.Duration) *Backend {
	kr, _ := sse.NewEphemeralKeyRing()
	return NewWithOptions(gate, qm, multipartTTL, kr)
}

// NewWithOptions constructs a MemoryBackend with explicit multipart TTL and SSE KeyRing.
func NewWithOptions(gate *sqlitex.WriterGate, qm *quota.Manager, multipartTTL time.Duration, keyRing *sse.KeyRing) *Backend {
	if qm == nil {
		qm = quota.NewManager(quota.Config{})
	}
	if multipartTTL <= 0 {
		multipartTTL = defaultMultipartTTL
	}
	if keyRing == nil {
		keyRing, _ = sse.NewKeyRing(false, "")
	}
	return &Backend{
		gate:         gate,
		qm:           qm,
		keyRing:      keyRing,
		multipartTTL: multipartTTL,
		buckets:      make(map[string]*memBucket),
		blobs:        make(map[string]*memBlob),
	}
}

// Kind returns storage.StorageMemory.
func (b *Backend) Kind() storage.StorageType {
	return storage.StorageMemory
}

// CreateBucket creates a memory bucket, persisting the buckets row to SQLite when gate != nil.
func (b *Backend) CreateBucket(ctx context.Context, in storage.CreateBucketInput) (storage.Bucket, error) {
	if err := ctx.Err(); err != nil {
		return storage.Bucket{}, err
	}
	if !naming.ValidBucketName(in.Name) {
		return storage.Bucket{}, storage.ErrInvalidBucketName
	}

	kind := in.StorageType
	if kind == "" {
		kind = storage.StorageMemory
	}
	if !kind.Valid() {
		return storage.Bucket{}, fmt.Errorf("%w: %q", storage.ErrInvalidStorageType, in.StorageType)
	}
	if kind != storage.StorageMemory {
		return storage.Bucket{}, fmt.Errorf("%w: memory backend cannot create %s bucket", storage.ErrConflict, kind)
	}

	access := in.AnonymousAccess
	if access == "" {
		access = storage.AccessPrivate
	}
	if !access.Valid() {
		return storage.Bucket{}, fmt.Errorf("%w: invalid anonymous access %q", storage.ErrInvalidArgument, in.AnonymousAccess)
	}
	if in.MaxBytes < 0 || in.MaxObjects < 0 {
		return storage.Bucket{}, fmt.Errorf("%w: bucket limits must be non-negative", storage.ErrInvalidArgument)
	}
	if access != storage.AccessPrivate && in.PublicAccessBlock.BlocksPublicPolicy() {
		return storage.Bucket{}, storage.ErrPublicPolicyBlocked
	}
	pabJSON, err := storage.EncodePublicAccessBlockJSON(in.PublicAccessBlock)
	if err != nil {
		return storage.Bucket{}, err
	}

	now := nowUTC(ctx)
	versioningStatus := storage.VersioningUnversioned
	if in.ObjectLockEnabled {
		versioningStatus = storage.VersioningEnabled
	}
	var bucketID int64

	if b.gate != nil {
		var corsPtr *string
		if in.CORSRules != "" {
			cors := in.CORSRules
			corsPtr = &cors
		}
		id, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (int64, error) {
			return db.Table("buckets").InsertGetID(txCtx, db.Values{
				"name":                       in.Name,
				"storage_type":               string(storage.StorageMemory),
				"owner_id":                   in.OwnerID,
				"anonymous_access":           string(access),
				"cors_rules":                 corsPtr,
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
		})
		if err != nil {
			if db.IsUniqueViolation(err) {
				return storage.Bucket{}, storage.ErrBucketAlreadyExists
			}
			return storage.Bucket{}, fmt.Errorf("create memory bucket in sqlite: %w", err)
		}
		bucketID = id
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if existing, exists := b.buckets[in.Name]; exists {
		if b.gate == nil {
			return storage.Bucket{}, storage.ErrBucketAlreadyExists
		}
		if !existing.deleting {
			return cloneBucket(existing.bucket), nil
		}
	}
	if b.gate == nil {
		b.nextBucketID++
		bucketID = b.nextBucketID
	}

	bkt := storage.Bucket{
		ID:                bucketID,
		Name:              in.Name,
		StorageType:       storage.StorageMemory,
		OwnerID:           cloneInt64Ptr(in.OwnerID),
		AnonymousAccess:   access,
		CORSRules:         in.CORSRules,
		VersioningStatus:  versioningStatus,
		ObjectLockEnabled: in.ObjectLockEnabled,
		PublicAccessBlock: in.PublicAccessBlock.Clone(),
		MaxBytes:          in.MaxBytes,
		MaxObjects:        in.MaxObjects,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	b.buckets[in.Name] = &memBucket{
		bucket:  bkt,
		tags:    map[string]string{},
		objects: make(map[string][]*memObject),
		uploads: make(map[string]*memUpload),
	}
	return cloneBucket(bkt), nil
}

// GetBucket returns bucket metadata, hydrating from SQLite if missing from RAM and overlaying live RAM counters.
func (b *Backend) GetBucket(ctx context.Context, name string) (storage.Bucket, error) {
	if err := ctx.Err(); err != nil {
		return storage.Bucket{}, err
	}
	if name == "" {
		return storage.Bucket{}, storage.ErrInvalidBucketName
	}

	if b.gate != nil {
		row, err := b.selectBucketRow(ctx, name)
		if err != nil {
			return storage.Bucket{}, err
		}
		tags, err := storage.DecodeTagsJSON(row.TagsJSON)
		if err != nil {
			return storage.Bucket{}, err
		}

		hydrated, err := bucketFromRow(row)
		if err != nil {
			return storage.Bucket{}, err
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if mb, exists := b.buckets[name]; exists {
			if mb.deleting {
				if mb.bucket.ID == hydrated.ID {
					return storage.Bucket{}, storage.ErrNoSuchBucket
				}
			} else {
				hydrated.LogicalBytes = mb.bucket.LogicalBytes
				hydrated.ObjectCount = mb.bucket.ObjectCount
				mb.bucket = hydrated
				mb.tags = tags
				return cloneBucket(mb.bucket), nil
			}
		}

		mb := &memBucket{
			bucket:  hydrated,
			tags:    tags,
			objects: make(map[string][]*memObject),
			uploads: make(map[string]*memUpload),
		}
		b.buckets[name] = mb
		return cloneBucket(mb.bucket), nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[name]
	if !exists || mb.deleting {
		return storage.Bucket{}, storage.ErrNoSuchBucket
	}
	return cloneBucket(mb.bucket), nil
}

// ListBuckets returns all `memory` buckets ordered by name ASC with live RAM counters.
func (b *Backend) ListBuckets(ctx context.Context) ([]storage.Bucket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.gate != nil {
		rows, err := db.Select[bucketRow](ctx, `
			SELECT id, name, storage_type, owner_id, anonymous_access, cors_rules,
			       versioning_status, object_lock_enabled, object_lock_default_mode,
			       object_lock_default_days, object_lock_default_years, default_sse_algorithm,
			       public_access_block_config, website_config, notification_config, tags_json, lifecycle_json, max_bytes, max_objects, logical_bytes,
			       object_count, dirty_scan, created_at, updated_at
			FROM buckets
			WHERE storage_type = ?
			ORDER BY name COLLATE BINARY ASC
		`, string(storage.StorageMemory))
		if err != nil {
			return nil, err
		}
		out := make([]storage.Bucket, 0, len(rows))
		for _, r := range rows {
			bkt, err := b.GetBucket(ctx, r.Name)
			if err != nil {
				if errors.Is(err, storage.ErrNoSuchBucket) {
					continue
				}
				return nil, err
			}
			out = append(out, bkt)
		}
		return out, nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	out := make([]storage.Bucket, 0, len(b.buckets))
	for _, mb := range b.buckets {
		if mb.deleting {
			continue
		}
		out = append(out, cloneBucket(mb.bucket))
	}
	slices.SortFunc(out, func(a, c storage.Bucket) int {
		return strings.Compare(a.Name, c.Name)
	})
	return out, nil
}

// UpdateBucket applies mutable bucket metadata and quota updates to SQLite (if attached) and RAM.
func (b *Backend) UpdateBucket(ctx context.Context, in storage.UpdateBucketInput) (storage.Bucket, error) {
	if err := ctx.Err(); err != nil {
		return storage.Bucket{}, err
	}
	if err := storage.ValidateUpdateBucketInput(in); err != nil {
		return storage.Bucket{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Name); err != nil {
		return storage.Bucket{}, err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.persistBucketUpdate(ctx, in, now); err != nil {
			return storage.Bucket{}, err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Name]
	if !exists || mb.deleting {
		return storage.Bucket{}, storage.ErrNoSuchBucket
	}
	if b.gate == nil && in.AnonymousAccess != nil && *in.AnonymousAccess != storage.AccessPrivate && mb.bucket.PublicAccessBlock.BlocksPublicPolicy() {
		return storage.Bucket{}, storage.ErrPublicPolicyBlocked
	}
	applyBucketUpdateLocked(mb, in, now)
	return cloneBucket(mb.bucket), nil
}

func (b *Backend) persistBucketUpdate(ctx context.Context, in storage.UpdateBucketInput, now time.Time) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		if in.AnonymousAccess != nil && *in.AnonymousAccess != storage.AccessPrivate {
			rawPAB, err := db.SelectOne[string](txCtx, `
				SELECT public_access_block_config
				FROM buckets
				WHERE name = ? AND storage_type = ?
			`, in.Name, string(storage.StorageMemory))
			if err != nil {
				if db.IsNotFound(err) {
					return storage.ErrNoSuchBucket
				}
				return err
			}
			pab, err := storage.DecodePublicAccessBlockJSON(rawPAB)
			if err != nil {
				return err
			}
			if pab.BlocksPublicPolicy() {
				return storage.ErrPublicPolicyBlocked
			}
		}
		n, err := db.Table("buckets").
			WhereEq("name", in.Name).
			WhereEq("storage_type", string(storage.StorageMemory)).
			Update(txCtx, buildBucketUpdateValues(in, now))
		if err != nil {
			return err
		}
		if n == 0 {
			return storage.ErrNoSuchBucket
		}
		return nil
	})
}

func buildBucketUpdateValues(in storage.UpdateBucketInput, now time.Time) db.Values {
	vals := db.Values{"updated_at": now}
	if in.AnonymousAccess != nil {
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
	return vals
}

func applyBucketUpdateLocked(mb *memBucket, in storage.UpdateBucketInput, now time.Time) {
	if in.AnonymousAccess != nil {
		mb.bucket.AnonymousAccess = *in.AnonymousAccess
	}
	if in.CORSRules != nil {
		mb.bucket.CORSRules = *in.CORSRules
	}
	if in.MaxBytes != nil {
		mb.bucket.MaxBytes = *in.MaxBytes
	}
	if in.MaxObjects != nil {
		mb.bucket.MaxObjects = *in.MaxObjects
	}
	if in.SetOwnerID {
		mb.bucket.OwnerID = cloneInt64Ptr(in.OwnerID)
	}
	mb.bucket.UpdatedAt = now
}

// DeleteBucket rejects non-empty buckets with ErrBucketNotEmpty and deletes empty buckets.
func (b *Backend) DeleteBucket(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if name == "" {
		return storage.ErrInvalidBucketName
	}

	if _, err := b.ensureBucket(ctx, name); err != nil {
		return err
	}

	b.mu.Lock()
	mb, exists := b.buckets[name]
	if !exists || mb.deleting {
		b.mu.Unlock()
		return storage.ErrNoSuchBucket
	}
	if len(mb.objects) > 0 || len(mb.uploads) > 0 {
		b.mu.Unlock()
		return storage.ErrBucketNotEmpty
	}
	mb.deleting = true
	b.mu.Unlock()

	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			_, delErr := db.Table("buckets").WhereEq("name", name).Delete(txCtx)
			return delErr
		}); err != nil {
			b.mu.Lock()
			mb.deleting = false
			b.mu.Unlock()
			return fmt.Errorf("delete memory bucket in sqlite: %w", err)
		}
	}

	b.mu.Lock()
	if cur, ok := b.buckets[name]; ok && cur == mb {
		delete(b.buckets, name)
	}
	b.mu.Unlock()
	return nil
}

// PurgeBucket atomically validates Object Lock immutability across all versions in a
// `memory` bucket and removes all objects, multipart uploads, and the bucket itself
// while preserving strict WriterGate -> b.mu lock ordering.
func (b *Backend) PurgeBucket(ctx context.Context, name string, bypassGovernance bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if name == "" {
		return storage.ErrInvalidBucketName
	}
	if _, err := b.ensureBucket(ctx, name); err != nil {
		return err
	}

	purgeLocked := func(now time.Time, onBeforeEvict func() error) error {
		b.mu.Lock()
		defer b.mu.Unlock()

		mb, exists := b.buckets[name]
		if !exists || mb.deleting {
			return storage.ErrNoSuchBucket
		}
		for _, versions := range mb.objects {
			for _, mo := range versions {
				if err := storage.CheckObjectDeletable(mo.obj, bypassGovernance, now); err != nil {
					return err
				}
			}
		}
		if onBeforeEvict != nil {
			if err := onBeforeEvict(); err != nil {
				return err
			}
		}
		for _, versions := range mb.objects {
			for _, mo := range versions {
				b.releaseSegmentsLocked(mo.segments)
			}
		}
		for _, up := range mb.uploads {
			for _, part := range up.parts {
				b.releaseSegmentsLocked(part.segments)
			}
		}
		delete(b.buckets, name)
		return nil
	}

	if b.gate != nil {
		return b.gate.Write(ctx, func(txCtx context.Context) error {
			return purgeLocked(date.Now(txCtx).UTC(), func() error {
				_, delErr := db.Table("buckets").WhereEq("name", name).WhereEq("storage_type", string(storage.StorageMemory)).Delete(txCtx)
				return delErr
			})
		})
	}
	return purgeLocked(nowUTC(ctx), nil)
}

// SetBucketVersioning transitions a `memory` bucket's versioning status to "enabled" or "suspended",
// persisting the updated status to SQLite when attached.
func (b *Backend) SetBucketVersioning(ctx context.Context, bucket string, status string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateVersioningStatus(status); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	updateMem := func() error {
		b.mu.Lock()
		defer b.mu.Unlock()

		mb, exists := b.buckets[bucket]
		if !exists || mb.deleting {
			return storage.ErrNoSuchBucket
		}
		if mb.bucket.ObjectLockEnabled && status == storage.VersioningSuspended {
			return storage.NewConflictBucketStateError("A bucket with Object Lock enabled cannot have versioning suspended")
		}
		mb.bucket.VersioningStatus = status
		mb.bucket.UpdatedAt = now
		return nil
	}

	if b.gate != nil {
		return b.gate.Write(ctx, func(txCtx context.Context) error {
			locked, err := db.SelectOne[bool](txCtx, `
				SELECT object_lock_enabled FROM buckets WHERE name = ? AND storage_type = ?
			`, bucket, string(storage.StorageMemory))
			if err != nil {
				if db.IsNotFound(err) {
					return storage.ErrNoSuchBucket
				}
				return err
			}
			if locked && status == storage.VersioningSuspended {
				return storage.NewConflictBucketStateError("A bucket with Object Lock enabled cannot have versioning suspended")
			}
			n, err := db.Table("buckets").
				WhereEq("name", bucket).
				WhereEq("storage_type", string(storage.StorageMemory)).
				Update(txCtx, db.Values{
					"versioning_status": status,
					"updated_at":        now,
				})
			if err != nil {
				return err
			}
			if n == 0 {
				return storage.ErrNoSuchBucket
			}
			return updateMem()
		})
	}

	return updateMem()
}

type preparedMemPutInput struct {
	validator   *storage.ChecksumValidator
	contentType string
	userMeta    map[string]string
	tags        map[string]string
}

func prepareMemPutInput(in storage.PutObjectInput) (preparedMemPutInput, error) {
	if err := validateKey(in.Key); err != nil {
		return preparedMemPutInput{}, err
	}
	if in.ContentLength > 0 && in.Body == nil {
		return preparedMemPutInput{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}
	validator, err := storage.NewChecksumValidator(in.Checksum)
	if err != nil {
		return preparedMemPutInput{}, err
	}
	userMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
	if err != nil {
		return preparedMemPutInput{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return preparedMemPutInput{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return preparedMemPutInput{}, err
	}
	return preparedMemPutInput{
		validator:   validator,
		contentType: storage.NormalizeContentType(in.ContentType),
		userMeta:    userMeta,
		tags:        cloneMap(in.Tags),
	}, nil
}

// PutObject streams and commits an immutable object into RAM under QuotaManager reservations.
func (b *Backend) PutObject(ctx context.Context, in storage.PutObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	prep, err := prepareMemPutInput(in)
	if err != nil {
		return storage.Object{}, err
	}
	validator := prep.validator
	contentType := prep.contentType
	userMeta := prep.userMeta
	tags := prep.tags

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.Object{}, err
	}

	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.Object{}, err
	}

	b.mu.Lock()
	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		b.mu.Unlock()
		return storage.Object{}, storage.ErrNoSuchBucket
	}
	if lockErr := storage.ValidateWriteObjectLock(mb.bucket.ObjectLockEnabled, in.Retention, in.LegalHold, nowUTC(ctx)); lockErr != nil {
		b.mu.Unlock()
		return storage.Object{}, lockErr
	}
	resolvedSSE, sseErr := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, mb.bucket.DefaultSSEAlgorithm)
	if sseErr != nil {
		b.mu.Unlock()
		return storage.Object{}, sseErr
	}
	if resolvedSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
		b.mu.Unlock()
		return storage.Object{}, storage.ErrSSENotConfigured
	}
	bucketID := mb.bucket.ID
	existingMeta := liveLatestMemMetaLocked(mb, in.Key)
	existingBytes, isNewObj := preflightMemWriteQuotaLocked(mb, in.Key)
	precondErr := storage.EvaluatePreconditions(existingMeta, in.Preconditions, true)
	b.mu.Unlock()

	if precondErr != nil {
		return storage.Object{}, precondErr
	}

	res, err := b.qm.Reserve(ctx, quota.ReserveRequest{
		BucketID:              bucketID,
		StorageType:           storage.StorageMemory,
		ContentLength:         in.ContentLength,
		PhysicalContentLength: encryptedMemPhysicalLength(in.ContentLength, resolvedSSE),
		ExistingBytes:         existingBytes,
		IsNewObject:           isNewObj,
	}, b.snapshotFn(in.Bucket))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	body := in.Body
	if body == nil {
		body = bytes.NewReader(nil)
	}
	data, err := io.ReadAll(res.BoundedReader(body))
	if err != nil {
		return storage.Object{}, err
	}
	if in.ContentLength >= 0 && int64(len(data)) != in.ContentLength {
		clear(data)
		return storage.Object{}, fmt.Errorf("%w: content length mismatch (got %d, want %d)", storage.ErrInvalidArgument, len(data), in.ContentLength)
	}
	if len(data) == 0 {
		data = nil
	}

	sum256 := sha256.Sum256(data)
	sumMD5 := md5.Sum(data) // #nosec G401 -- S3 ETag requires MD5
	etag := hex.EncodeToString(sumMD5[:])
	checksumVals, err := verifyMemoryChecksum(validator, data, sumMD5[:], sum256[:], true)
	if err != nil {
		clear(data)
		return storage.Object{}, err
	}
	newSize := int64(len(data))
	if err := reserveMemEncryptedOverhead(res, in.ContentLength, newSize, resolvedSSE); err != nil {
		clear(data)
		return storage.Object{}, err
	}

	prepared, err := b.buildPreparedMemBlob(data, sum256[:], resolvedSSE)
	if err != nil {
		clear(data)
		return storage.Object{}, err
	}

	var committed storage.Object
	err = b.qm.Commit(ctx, res, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, txErr = b.commitMemPutLocked(ctx, in, contentType, userMeta, tags, resolvedSSE, prepared, etag, checksumVals, newSize)
		return txErr
	})
	if err != nil {
		return storage.Object{}, err
	}
	return committed, nil
}

func (b *Backend) commitMemPutLocked(
	ctx context.Context,
	in storage.PutObjectInput,
	contentType string,
	userMeta, tags map[string]string,
	resolvedSSE storage.ResolvedSSE,
	prepared preparedMemBlob,
	etag string,
	checksumVals storage.ChecksumValues,
	newSize int64,
) (storage.Object, error) {
	bkt, ok := b.buckets[in.Bucket]
	if !ok || bkt.deleting {
		return storage.Object{}, storage.ErrNoSuchBucket
	}

	if err := storage.EvaluatePreconditions(liveLatestMemMetaLocked(bkt, in.Key), in.Preconditions, true); err != nil {
		return storage.Object{}, err
	}

	plan, err := planMemWriteLocked(bkt, in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if plan.deltaObjects > 0 && bkt.bucket.MaxObjects > 0 && bkt.bucket.ObjectCount+plan.deltaObjects > bkt.bucket.MaxObjects {
		return storage.Object{}, storage.ErrQuotaExceeded
	}
	if bkt.bucket.MaxBytes > 0 && bkt.bucket.LogicalBytes-plan.oldSize+newSize > bkt.bucket.MaxBytes {
		return storage.Object{}, storage.ErrQuotaExceeded
	}

	now := nowUTC(ctx)
	if err := validateMemPutLockLocked(bkt, in, now); err != nil {
		return storage.Object{}, err
	}
	blob := b.acquirePreparedBlobLocked(prepared)
	b.nextObjID++
	var objSHA *string
	if resolvedSSE.Mode == storage.SSEModeNone {
		shaCopy := prepared.sha256
		objSHA = &shaCopy
	}
	createdAt := now
	if plan.preserveCreatedAt && plan.replacedObj != nil {
		createdAt = plan.replacedObj.obj.CreatedAt
	}
	resolvedRetention := storage.ResolveWriteRetention(bkt.bucket.ObjectLockDefault, in.Retention, now)
	obj := storage.Object{
		ID:                      b.nextObjID,
		BucketID:                bkt.bucket.ID,
		Key:                     in.Key,
		VersionID:               plan.versionID,
		IsLatest:                true,
		Size:                    newSize,
		ETag:                    etag,
		SHA256:                  objSHA,
		ContentType:             contentType,
		CacheControl:            in.CacheControl,
		ContentDisposition:      in.ContentDisposition,
		ContentEncoding:         in.ContentEncoding,
		ContentLanguage:         in.ContentLanguage,
		Expires:                 in.Expires,
		UserMetadata:            cloneMap(userMeta),
		TagCount:                len(tags),
		Checksum:                checksumVals,
		Retention:               resolvedRetention,
		LegalHold:               in.LegalHold,
		SSEAlgorithm:            prepared.sseAlg,
		SSECustomerAlgorithm:    prepared.sseCustomerAlg,
		SSECustomerKeyMD5:       prepared.sseCustomerKeyMD5,
		WebsiteRedirectLocation: in.WebsiteRedirectLocation,
		CreatedAt:               createdAt,
		UpdatedAt:               now,
	}
	b.applyMemWriteLocked(bkt, in.Key, plan, &memObject{
		obj:      obj,
		tags:     cloneMap(tags),
		segments: []memSegment{{blob: blob, blobOffset: 0, size: newSize}},
	}, now)
	bkt.bucket.LogicalBytes = max(bkt.bucket.LogicalBytes-plan.oldSize+newSize, 0)
	bkt.bucket.ObjectCount = max(bkt.bucket.ObjectCount+plan.deltaObjects, 0)
	return cloneObject(obj), nil
}

func validateMemPutLockLocked(bkt *memBucket, in storage.PutObjectInput, now time.Time) error {
	if err := storage.ValidateWriteObjectLock(bkt.bucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
		return err
	}
	if in.RequireIntegrityHeaderForDefaultRetention && bkt.bucket.ObjectLockDefault != nil {
		return storage.NewS3Error(storage.ErrInvalidRequest, "Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters")
	}
	return nil
}

// GetObject retrieves object metadata and a zero-copy range reader without locking during reads.
func (b *Backend) GetObject(ctx context.Context, in storage.GetObjectInput) (storage.GetObjectOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, in.Range != nil); err != nil {
		return storage.GetObjectOutput{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.GetObjectOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.GetObjectOutput{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupMemObjectForReadLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := b.validateObjectReadSSE(mo, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.EvaluatePreconditions(&mo.obj, in.Preconditions, false); err != nil {
		return storage.GetObjectOutput{}, err
	}

	obj := cloneObject(mo.obj)
	obj.PartsCount = len(mo.parts)

	if in.PartNumber > 0 {
		sc, pr, partCS, pErr := storage.ResolveObjectPartSlice(obj, mo.parts, in.PartNumber)
		if pErr != nil {
			return storage.GetObjectOutput{}, pErr
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		if pr == nil {
			return storage.GetObjectOutput{
				Object:     obj,
				Body:       b.newMemReader(nil, nil),
				StatusCode: sc,
			}, nil
		}
		segs := sliceSegments(mo.segments, pr.Start, pr.Length)
		return storage.GetObjectOutput{
			Object:       obj,
			Body:         b.newMemReader(segs, in.SSECustomerKey),
			ContentRange: pr,
			StatusCode:   sc,
		}, nil
	}

	if in.Range != nil {
		resolved, err := in.Range.Resolve(mo.obj.Size)
		if err != nil {
			return storage.GetObjectOutput{}, err
		}
		segs := sliceSegments(mo.segments, resolved.Start, resolved.Length)
		return storage.GetObjectOutput{
			Object:       obj,
			Body:         b.newMemReader(segs, in.SSECustomerKey),
			ContentRange: &resolved,
			StatusCode:   http.StatusPartialContent,
		}, nil
	}

	return storage.GetObjectOutput{
		Object:     obj,
		Body:       b.newMemReader(slices.Clone(mo.segments), in.SSECustomerKey),
		StatusCode: http.StatusOK,
	}, nil
}

// HeadObject returns object metadata after evaluating read preconditions.
func (b *Backend) HeadObject(ctx context.Context, in storage.HeadObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, false); err != nil {
		return storage.Object{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.Object{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.Object{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupMemObjectForReadLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.Object{}, err
	}
	if !in.SkipSSEValidation {
		if err := b.validateObjectReadSSE(mo, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
			return storage.Object{}, err
		}
	}
	if err := storage.EvaluatePreconditions(&mo.obj, in.Preconditions, false); err != nil {
		return storage.Object{}, err
	}
	obj := cloneObject(mo.obj)
	obj.PartsCount = len(mo.parts)
	if in.PartNumber > 0 {
		_, pr, partCS, pErr := storage.ResolveObjectPartSlice(obj, mo.parts, in.PartNumber)
		if pErr != nil {
			return storage.Object{}, pErr
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
	}
	return obj, nil
}

// ListObjectParts returns paginated completed-object part metadata for GetObjectAttributes.
func (b *Backend) ListObjectParts(ctx context.Context, in storage.ListObjectPartsInput) (storage.ListObjectPartsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	maxParts, marker, err := storage.NormalizeListObjectPartsInput(in)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListObjectPartsOutput{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupMemObjectForReadLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if err := b.validateObjectReadSSE(mo, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	obj := cloneObject(mo.obj)
	obj.PartsCount = len(mo.parts)
	out := storage.ListObjectPartsOutput{
		Object:           obj,
		TotalPartsCount:  len(mo.parts),
		PartNumberMarker: marker,
		MaxParts:         maxParts,
	}
	if len(mo.parts) == 0 {
		return out, nil
	}

	page := make([]storage.ObjectPart, 0, min(maxParts, len(mo.parts)))
	for _, p := range mo.parts {
		if p.PartNumber <= marker {
			continue
		}
		if len(page) == maxParts {
			out.IsTruncated = true
			out.NextPartNumberMarker = page[len(page)-1].PartNumber
			break
		}
		page = append(page, p)
	}
	out.Parts = page
	return out, nil
}

// DeleteObject handles unversioned permanent deletion, delete-marker insertion on enabled/suspended
// buckets, and version-specific permanent deletion with automatic promotion of the next newest version.
func (b *Backend) DeleteObject(ctx context.Context, in storage.DeleteObjectInput) (storage.DeleteObjectOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.DeleteObjectOutput{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.DeleteObjectOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.DeleteObjectOutput{}, storage.ErrNoSuchBucket
	}

	now := nowUTC(ctx)
	if in.VersionID != "" {
		return b.deleteMemObjectByVersionLocked(mb, in.Key, in.VersionID, in.BypassGovernanceRetention, now)
	}
	if in.IfCurrentMatch != nil {
		versions := mb.objects[in.Key]
		if len(versions) == 0 || versions[0].obj.IsDeleteMarker || !in.IfCurrentMatch.Matches(versions[0].obj.VersionID, versions[0].obj.CreatedAt, versions[0].obj.UpdatedAt, versions[0].obj.ETag) {
			return storage.DeleteObjectOutput{}, nil
		}
	}

	switch mb.bucket.VersioningStatus {
	case storage.VersioningEnabled:
		return b.insertMemEnabledDeleteMarkerLocked(mb, in.Key, now)
	case storage.VersioningSuspended:
		return b.insertMemSuspendedDeleteMarkerLocked(mb, in.Key, now), nil
	default:
		return b.deleteMemUnversionedObjectLocked(mb, in.Key), nil
	}
}

// ListObjectsV2 lists objects in strict UTF-8 byte order with delimiter grouping and pagination.
func (b *Backend) ListObjectsV2(ctx context.Context, in storage.ListObjectsInput) (storage.ListObjectsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListObjectsOutput{}, err
	}

	maxKeys := 1000
	if in.MaxKeys != nil {
		if *in.MaxKeys < 0 {
			return storage.ListObjectsOutput{}, fmt.Errorf("%w: max-keys cannot be negative", storage.ErrInvalidArgument)
		}
		maxKeys = min(*in.MaxKeys, 1000)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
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

	marker := in.StartAfter
	if in.ContinuationToken != "" {
		marker = in.ContinuationToken
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListObjectsOutput{}, storage.ErrNoSuchBucket
	}

	keys := collectSortedKeysAfter(mb.objects, in.Prefix, marker)

	seenPrefixes := make(map[string]struct{})
	var lastEmittedKey string
	var activeCP string
	var activeCPLastKey string

	for _, k := range keys {
		if activeCP != "" && strings.HasPrefix(k, activeCP) {
			activeCPLastKey = k
			continue
		}
		activeCP = ""

		if out.KeyCount >= maxKeys {
			out.IsTruncated = true
			out.NextContinuationToken = firstNonEmpty(activeCPLastKey, lastEmittedKey)
			break
		}

		if in.Delimiter != "" {
			if cp, matched := matchCommonPrefix(k, in.Prefix, in.Delimiter); matched {
				if cp <= marker {
					continue
				}
				if _, seen := seenPrefixes[cp]; seen {
					activeCPLastKey = k
					continue
				}
				seenPrefixes[cp] = struct{}{}
				out.CommonPrefixes = append(out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
				out.KeyCount++
				lastEmittedKey = k
				activeCP = cp
				activeCPLastKey = k
				continue
			}
		}

		activeCPLastKey = ""
		out.Contents = append(out.Contents, cloneObject(mb.objects[k][0].obj))
		out.KeyCount++
		lastEmittedKey = k
	}

	return out, nil
}

// ListObjectVersions lists object versions and delete markers ordered by key ASC
// and newest-first within each key, with delimiter grouping and cursor pagination.
func (b *Backend) ListObjectVersions(ctx context.Context, in storage.ListObjectVersionsInput) (storage.ListObjectVersionsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}
	if in.VersionIDMarker != "" && in.KeyMarker == "" {
		return storage.ListObjectVersionsOutput{}, fmt.Errorf("%w: version-id-marker requires key-marker", storage.ErrInvalidArgument)
	}

	maxKeys := 1000
	if in.MaxKeys != nil {
		if *in.MaxKeys < 0 {
			return storage.ListObjectVersionsOutput{}, fmt.Errorf("%w: max-keys cannot be negative", storage.ErrInvalidArgument)
		}
		maxKeys = min(*in.MaxKeys, 1000)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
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

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListObjectVersionsOutput{}, storage.ErrNoSuchBucket
	}

	keys := collectSortedVersionKeys(mb.objects, in.Prefix, in.KeyMarker, in.VersionIDMarker)
	acc := &memVersionListAcc{
		in:      in,
		maxKeys: maxKeys,
		out:     &out,
	}

	for _, k := range keys {
		versions := mb.objects[k]
		startIdx := versionStartIndex(k, versions, in.KeyMarker, in.VersionIDMarker)
		if startIdx < 0 {
			continue
		}
		for _, v := range versions[startIdx:] {
			if acc.add(k, v) {
				return out, nil
			}
		}
	}

	return out, nil
}

type memVersionListAcc struct {
	in            storage.ListObjectVersionsInput
	maxKeys       int
	out           *storage.ListObjectVersionsOutput
	slotCount     int
	activeCP      string
	lastKey       string
	lastVersionID string
	lastWasPrefix bool
}

func (a *memVersionListAcc) truncate() bool {
	a.out.IsTruncated = true
	a.out.NextKeyMarker = a.lastKey
	if !a.lastWasPrefix {
		a.out.NextVersionIDMarker = a.lastVersionID
	}
	return true
}

func (a *memVersionListAcc) add(key string, v *memObject) bool {
	if a.in.Delimiter != "" {
		if cp, matched := matchCommonPrefix(key, a.in.Prefix, a.in.Delimiter); matched {
			if (a.in.KeyMarker != "" && cp <= a.in.KeyMarker) || cp == a.activeCP {
				a.lastKey = key
				a.lastVersionID = v.obj.VersionID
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
			a.lastKey = key
			a.lastVersionID = v.obj.VersionID
			a.lastWasPrefix = true
			return false
		}
	}

	a.activeCP = ""
	if a.slotCount >= a.maxKeys {
		return a.truncate()
	}
	if v.obj.IsDeleteMarker {
		dm := storage.DeleteMarkerEntry{
			Key:          v.obj.Key,
			VersionID:    v.obj.VersionID,
			IsLatest:     v.obj.IsLatest,
			LastModified: v.obj.UpdatedAt,
		}
		a.out.DeleteMarkers = append(a.out.DeleteMarkers, dm)
		a.out.Entries = append(a.out.Entries, storage.ListVersionEntry{
			IsDeleteMarker: true,
			DeleteMarker:   dm,
		})
	} else {
		ver := storage.ObjectVersion{
			Key:          v.obj.Key,
			VersionID:    v.obj.VersionID,
			IsLatest:     v.obj.IsLatest,
			Size:         v.obj.Size,
			ETag:         v.obj.ETag,
			LastModified: v.obj.UpdatedAt,
			Retention:    storage.CloneObjectRetention(v.obj.Retention),
			LegalHold:    v.obj.LegalHold,
		}
		a.out.Versions = append(a.out.Versions, ver)
		a.out.Entries = append(a.out.Entries, storage.ListVersionEntry{
			Version: ver,
		})
	}
	a.slotCount++
	a.lastKey = key
	a.lastVersionID = v.obj.VersionID
	a.lastWasPrefix = false
	return false
}

func versionStartIndex(key string, versions []*memObject, keyMarker, versionIDMarker string) int {
	if keyMarker == "" || key != keyMarker || versionIDMarker == "" {
		return 0
	}
	idx := findMemVersionIdxLocked(versions, versionIDMarker)
	if idx < 0 {
		return -1
	}
	return idx + 1
}

func collectSortedKeysAfter(objs map[string][]*memObject, prefix, marker string) []string {
	keys := make([]string, 0, len(objs))
	for k, versions := range objs {
		if len(versions) == 0 || versions[0].obj.IsDeleteMarker {
			continue
		}
		if strings.HasPrefix(k, prefix) && k > marker {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

func collectSortedVersionKeys(objs map[string][]*memObject, prefix, keyMarker, versionIDMarker string) []string {
	keys := make([]string, 0, len(objs))
	for k, versions := range objs {
		if len(versions) == 0 || !strings.HasPrefix(k, prefix) {
			continue
		}
		if keyMarker != "" {
			if versionIDMarker == "" {
				if k <= keyMarker {
					continue
				}
			} else if k < keyMarker {
				continue
			}
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func matchCommonPrefix(key, prefix, delimiter string) (string, bool) {
	rest := key[len(prefix):]
	idx := strings.Index(rest, delimiter)
	if idx < 0 {
		return "", false
	}
	return prefix + rest[:idx+len(delimiter)], true
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// CopyObject performs zero-copy cloning of segment references between memory buckets.
func (b *Backend) CopyObject(ctx context.Context, in storage.CopyObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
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
	var replaceTagMap map[string]string
	if replaceTags {
		if err := storage.ValidateObjectTags(in.Tags); err != nil {
			return storage.Object{}, err
		}
		replaceTagMap = cloneMap(in.Tags)
	}
	if err := validateKey(in.SourceKey); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.DestKey); err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.Object{}, err
	}

	var contentType string
	var userMeta map[string]string
	if in.ReplaceMetadata {
		contentType = storage.NormalizeContentType(in.ContentType)
		var err error
		userMeta, err = storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
		if err != nil {
			return storage.Object{}, err
		}
	}

	if _, err := b.ensureBucket(ctx, in.SourceBucket); err != nil {
		return storage.Object{}, err
	}
	if in.DestBucket != in.SourceBucket {
		if _, err := b.ensureBucket(ctx, in.DestBucket); err != nil {
			return storage.Object{}, err
		}
	}

	var (
		committed  storage.Object
		mustStream bool
	)
	err = b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, mustStream, txErr = b.copyObjectZeroCopyLocked(ctx, in, contentType, userMeta, replaceTags, replaceTagMap)
		return txErr
	})
	if err != nil {
		return storage.Object{}, err
	}
	if mustStream {
		return b.copyObjectStreaming(ctx, in, replaceTags)
	}
	return committed, nil
}

func (b *Backend) copyObjectZeroCopyLocked(
	ctx context.Context,
	in storage.CopyObjectInput,
	contentType string,
	userMeta map[string]string,
	replaceTags bool,
	replaceTagMap map[string]string,
) (storage.Object, bool, error) {
	srcBucket, srcOK := b.buckets[in.SourceBucket]
	if !srcOK || srcBucket.deleting {
		return storage.Object{}, false, storage.ErrNoSuchBucket
	}
	dstBucket, dstOK := b.buckets[in.DestBucket]
	if !dstOK || dstBucket.deleting {
		return storage.Object{}, false, storage.ErrNoSuchBucket
	}

	dstSSE, sseErr := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, dstBucket.bucket.DefaultSSEAlgorithm)
	if sseErr != nil {
		return storage.Object{}, false, sseErr
	}
	if dstSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
		return storage.Object{}, false, storage.ErrSSENotConfigured
	}

	srcObj, err := lookupMemObjectForReadLocked(srcBucket, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return storage.Object{}, false, err
	}
	if err := b.validateObjectReadSSE(srcObj, in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.Object{}, false, err
	}
	if !canMemZeroCopySSE(memObjectSSEMode(srcObj.obj), dstSSE.Mode) {
		return storage.Object{}, true, nil
	}
	if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
		return storage.Object{}, false, err
	}
	if err := storage.EvaluatePreconditions(liveLatestMemMetaLocked(dstBucket, in.DestKey), in.DestPreconditions, true); err != nil {
		return storage.Object{}, false, err
	}

	plan, err := planMemWriteLocked(dstBucket, in.DestKey)
	if err != nil {
		return storage.Object{}, false, err
	}
	if plan.deltaObjects > 0 && dstBucket.bucket.MaxObjects > 0 && dstBucket.bucket.ObjectCount+plan.deltaObjects > dstBucket.bucket.MaxObjects {
		return storage.Object{}, false, storage.ErrQuotaExceeded
	}
	if dstBucket.bucket.MaxBytes > 0 && dstBucket.bucket.LogicalBytes-plan.oldSize+srcObj.obj.Size > dstBucket.bucket.MaxBytes {
		return storage.Object{}, false, storage.ErrQuotaExceeded
	}

	now := nowUTC(ctx)
	if err := storage.ValidateWriteObjectLock(dstBucket.bucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
		return storage.Object{}, false, err
	}

	dstChecksum, dstParts, err := b.resolveMemCopyChecksumAndParts(srcObj, in.ChecksumAlgorithm)
	if err != nil {
		return storage.Object{}, false, err
	}

	newSegs := slices.Clone(srcObj.segments)
	for _, seg := range newSegs {
		seg.blob.refCount++
	}

	b.nextObjID++
	ct, cc, cd, ce, cl, exp, um, wrl := resolveMemCopyMetadata(srcObj.obj, in, contentType, userMeta)
	if err := storage.ValidateWebsiteRedirectLocation(wrl); err != nil {
		b.releaseSegmentsLocked(newSegs)
		return storage.Object{}, false, err
	}
	newTags := cloneMap(srcObj.tags)
	if replaceTags {
		newTags = cloneMap(replaceTagMap)
	}

	resolvedRetention := storage.ResolveWriteRetention(dstBucket.bucket.ObjectLockDefault, in.Retention, now)
	newObj := storage.Object{
		ID:                      b.nextObjID,
		BucketID:                dstBucket.bucket.ID,
		Key:                     in.DestKey,
		VersionID:               plan.versionID,
		IsLatest:                true,
		Size:                    srcObj.obj.Size,
		ETag:                    srcObj.obj.ETag,
		SHA256:                  cloneStringPtr(srcObj.obj.SHA256),
		ContentType:             ct,
		CacheControl:            cc,
		ContentDisposition:      cd,
		ContentEncoding:         ce,
		ContentLanguage:         cl,
		Expires:                 exp,
		UserMetadata:            um,
		TagCount:                len(newTags),
		Checksum:                dstChecksum,
		PartsCount:              len(dstParts),
		Retention:               resolvedRetention,
		LegalHold:               in.LegalHold,
		SSEAlgorithm:            dstSSE.Algorithm,
		WebsiteRedirectLocation: wrl,
		CreatedAt:               now,
		UpdatedAt:               now,
	}
	b.applyMemWriteLocked(dstBucket, in.DestKey, plan, &memObject{
		obj:      newObj,
		tags:     newTags,
		segments: newSegs,
		parts:    dstParts,
	}, now)
	dstBucket.bucket.LogicalBytes = max(dstBucket.bucket.LogicalBytes-plan.oldSize+srcObj.obj.Size, 0)
	dstBucket.bucket.ObjectCount = max(dstBucket.bucket.ObjectCount+plan.deltaObjects, 0)
	committed := cloneObject(newObj)
	if srcBucket.bucket.VersioningStatus != storage.VersioningUnversioned {
		committed.CopySourceVersionID = srcObj.obj.VersionID
	}
	return committed, false, nil
}

func resolveMemCopyMetadata(
	src storage.Object,
	in storage.CopyObjectInput,
	contentType string,
	userMeta map[string]string,
) (ct, cc, cd, ce, cl, exp string, um map[string]string, wrl string) {
	if in.ReplaceMetadata {
		redirect := ""
		if in.HasWebsiteRedirectLocation {
			redirect = in.WebsiteRedirectLocation
		}
		return contentType, in.CacheControl, in.ContentDisposition, in.ContentEncoding, in.ContentLanguage, in.Expires, cloneMap(userMeta), redirect
	}
	redirect := src.WebsiteRedirectLocation
	if in.HasWebsiteRedirectLocation {
		redirect = in.WebsiteRedirectLocation
	}
	return src.ContentType, src.CacheControl, src.ContentDisposition, src.ContentEncoding, src.ContentLanguage, src.Expires, cloneMap(src.UserMetadata), redirect
}

func (b *Backend) copyObjectStreaming(ctx context.Context, in storage.CopyObjectInput, replaceTags bool) (storage.Object, error) {
	srcBucket, err := b.GetBucket(ctx, in.SourceBucket)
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

// RenameObject atomically renames a key within a single memory bucket without copying payload bytes.
func (b *Backend) RenameObject(ctx context.Context, in storage.RenameObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	bucketName := in.Bucket
	if bucketName == "" {
		bucketName = in.SourceBucket
	}
	if in.SourceBucket != "" && in.SourceBucket != bucketName {
		return storage.Object{}, fmt.Errorf("%w: rename is only supported within the same bucket", storage.ErrInvalidArgument)
	}
	if in.SourceVersionID != "" {
		return storage.Object{}, fmt.Errorf("%w: rename does not support versionId", storage.ErrInvalidArgument)
	}
	if err := validateKey(in.SourceKey); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.DestKey); err != nil {
		return storage.Object{}, err
	}

	if _, err := b.ensureBucket(ctx, bucketName); err != nil {
		return storage.Object{}, err
	}

	var result storage.Object
	err := b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()

		mb, exists := b.buckets[bucketName]
		if !exists || mb.deleting {
			return storage.ErrNoSuchBucket
		}
		if mb.bucket.VersioningStatus != storage.VersioningUnversioned {
			return storage.NewS3Error(storage.ErrInvalidBucketState, "renameObject is not supported on versioned or suspended buckets")
		}

		srcVersions := mb.objects[in.SourceKey]
		if len(srcVersions) == 0 || srcVersions[0].obj.IsDeleteMarker {
			return storage.ErrNoSuchKey
		}
		srcObj := srcVersions[0]
		if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
			return err
		}

		dstVersions := mb.objects[in.DestKey]
		var dstObj *memObject
		var dstMeta *storage.Object
		if len(dstVersions) > 0 && !dstVersions[0].obj.IsDeleteMarker {
			dstObj = dstVersions[0]
			dstMeta = &dstObj.obj
		}
		if err := storage.EvaluatePreconditions(dstMeta, in.DestPreconditions, true); err != nil {
			return err
		}

		if in.SourceKey == in.DestKey {
			result = cloneObject(srcObj.obj)
			return nil
		}

		if dstObj != nil {
			b.releaseSegmentsLocked(dstObj.segments)
			mb.bucket.LogicalBytes -= dstObj.obj.Size
			mb.bucket.ObjectCount--
		}

		delete(mb.objects, in.SourceKey)
		srcObj.obj.Key = in.DestKey
		srcObj.obj.UpdatedAt = nowUTC(ctx)
		mb.objects[in.DestKey] = []*memObject{srcObj}
		result = cloneObject(srcObj.obj)
		return nil
	})
	if err != nil {
		return storage.Object{}, err
	}
	return result, nil
}

// CreateMultipartUpload initializes an in-RAM multipart upload session.
func (b *Backend) CreateMultipartUpload(ctx context.Context, in storage.CreateMultipartUploadInput) (storage.MultipartUpload, error) {
	if err := ctx.Err(); err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := validateKey(in.Key); err != nil {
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
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.MultipartUpload{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.MultipartUpload{}, err
	}

	uploadID, err := generateUploadID()
	if err != nil {
		return storage.MultipartUpload{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.MultipartUpload{}, storage.ErrNoSuchBucket
	}

	now := nowUTC(ctx)
	if err := storage.ValidateWriteObjectLock(mb.bucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
		return storage.MultipartUpload{}, err
	}
	resolvedSSE, sseErr := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, mb.bucket.DefaultSSEAlgorithm)
	if sseErr != nil {
		return storage.MultipartUpload{}, sseErr
	}
	if resolvedSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
		return storage.MultipartUpload{}, storage.ErrSSENotConfigured
	}
	var sseAlg, sseCustAlg, sseCustMD5 string
	switch resolvedSSE.Mode {
	case storage.SSEModeSSES3:
		sseAlg = resolvedSSE.Algorithm
	case storage.SSEModeSSEC:
		sseCustAlg = resolvedSSE.Algorithm
		sseCustMD5 = resolvedSSE.CustomerKeyMD5
	}
	b.nextUploadID++
	up := &memUpload{
		upload: storage.MultipartUpload{
			ID:                      b.nextUploadID,
			UploadID:                uploadID,
			BucketID:                mb.bucket.ID,
			Bucket:                  in.Bucket,
			Key:                     in.Key,
			ContentType:             contentType,
			CacheControl:            in.CacheControl,
			ContentDisposition:      in.ContentDisposition,
			ContentEncoding:         in.ContentEncoding,
			ContentLanguage:         in.ContentLanguage,
			Expires:                 in.Expires,
			UserMetadata:            cloneMap(userMeta),
			Tags:                    cloneMap(in.Tags),
			ChecksumAlgorithm:       checksumAlg,
			ChecksumType:            checksumType,
			Retention:               storage.CloneObjectRetention(in.Retention),
			LegalHold:               in.LegalHold,
			SSEAlgorithm:            sseAlg,
			SSECustomerAlgorithm:    sseCustAlg,
			SSECustomerKeyMD5:       sseCustMD5,
			WebsiteRedirectLocation: in.WebsiteRedirectLocation,
			ExpiresAt:               now.Add(b.multipartTTL),
			CreatedAt:               now,
			UpdatedAt:               now,
		},
		parts: make(map[int]*memPart),
	}
	mb.uploads[uploadID] = up
	return cloneMultipartUpload(up.upload), nil
}

// UploadPart streams and stages one multipart upload part into RAM.
func (b *Backend) UploadPart(ctx context.Context, in storage.UploadPartInput) (storage.MultipartPart, error) {
	if err := ctx.Err(); err != nil {
		return storage.MultipartPart{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d must be between 1 and %d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.ContentLength > 0 && in.Body == nil {
		return storage.MultipartPart{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.MultipartPart{}, err
	}

	b.mu.Lock()
	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		b.mu.Unlock()
		return storage.MultipartPart{}, storage.ErrNoSuchBucket
	}
	up, upErr := lookupActiveUploadLocked(mb, in.UploadID, in.Key, nowUTC(ctx))
	if upErr != nil {
		b.mu.Unlock()
		return storage.MultipartPart{}, upErr
	}
	bucketID := mb.bucket.ID
	uploadChecksumAlg := up.upload.ChecksumAlgorithm
	uploadSSEAlg := up.upload.SSEAlgorithm
	uploadSSECustAlg := up.upload.SSECustomerAlgorithm
	uploadSSECustMD5 := up.upload.SSECustomerKeyMD5
	var existingPartBytes int64
	if oldPart, ok := up.parts[in.PartNumber]; ok {
		existingPartBytes = oldPart.part.Size
	}
	b.mu.Unlock()

	partSSE, err := b.resolveMemUploadPartSSE(uploadSSEAlg, uploadSSECustAlg, uploadSSECustMD5, in)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	effectiveSpec, err := storage.PrepareUploadPartChecksum(uploadChecksumAlg, in.Checksum)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	validator, err := storage.NewChecksumValidator(effectiveSpec)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	res, err := b.qm.Reserve(ctx, quota.ReserveRequest{
		BucketID:              bucketID,
		StorageType:           storage.StorageMemory,
		ContentLength:         in.ContentLength,
		PhysicalContentLength: encryptedMemPhysicalLength(in.ContentLength, partSSE),
		ExistingBytes:         existingPartBytes,
		IsNewObject:           false,
	}, b.snapshotFn(in.Bucket))
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer res.Release()

	body := in.Body
	if body == nil {
		body = bytes.NewReader(nil)
	}
	data, err := io.ReadAll(res.BoundedReader(body))
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if in.ContentLength >= 0 && int64(len(data)) != in.ContentLength {
		clear(data)
		return storage.MultipartPart{}, fmt.Errorf("%w: part size mismatch (got %d, want %d)", storage.ErrInvalidArgument, len(data), in.ContentLength)
	}
	if len(data) == 0 {
		data = nil
	}

	sum256 := sha256.Sum256(data)
	sumMD5 := md5.Sum(data) // #nosec G401 -- S3 part ETag requires MD5
	etag := hex.EncodeToString(sumMD5[:])
	checksumVals, err := verifyMemoryChecksum(validator, data, sumMD5[:], sum256[:], false)
	if err != nil {
		clear(data)
		return storage.MultipartPart{}, err
	}
	newSize := int64(len(data))
	if err := reserveMemEncryptedOverhead(res, in.ContentLength, newSize, partSSE); err != nil {
		clear(data)
		return storage.MultipartPart{}, err
	}

	prepared, err := b.buildPreparedMemBlob(data, sum256[:], partSSE)
	if err != nil {
		clear(data)
		return storage.MultipartPart{}, err
	}

	var committed storage.MultipartPart
	err = b.qm.Commit(ctx, res, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, txErr = b.commitMemUploadPartLocked(ctx, in, prepared, etag, checksumVals, newSize)
		return txErr
	})
	if err != nil {
		return storage.MultipartPart{}, err
	}
	committed.Checksum = checksumVals
	return committed, nil
}

func (b *Backend) resolveMemUploadPartSSE(uploadSSEAlg, uploadSSECustAlg, uploadSSECustMD5 string, in storage.UploadPartInput) (storage.ResolvedSSE, error) {
	if err := storage.ValidateUploadPartSSECustomer(uploadSSECustAlg, uploadSSECustMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.ResolvedSSE{}, err
	}
	if uploadSSECustAlg != "" {
		return storage.ResolvedSSE{
			Mode:           storage.SSEModeSSEC,
			Algorithm:      uploadSSECustAlg,
			CustomerKey:    in.SSECustomerKey,
			CustomerKeyMD5: uploadSSECustMD5,
		}, nil
	}
	if uploadSSEAlg != "" {
		if !b.keyRing.CanEncrypt() {
			return storage.ResolvedSSE{}, storage.ErrSSENotConfigured
		}
		return storage.ResolvedSSE{
			Mode:      storage.SSEModeSSES3,
			Algorithm: uploadSSEAlg,
		}, nil
	}
	return storage.ResolvedSSE{}, nil
}

func (b *Backend) commitMemUploadPartLocked(
	ctx context.Context,
	in storage.UploadPartInput,
	prepared preparedMemBlob,
	etag string,
	checksumVals storage.ChecksumValues,
	newSize int64,
) (storage.MultipartPart, error) {
	bkt, ok := b.buckets[in.Bucket]
	if !ok || bkt.deleting {
		return storage.MultipartPart{}, storage.ErrNoSuchBucket
	}
	curUp, upErr := lookupActiveUploadLocked(bkt, in.UploadID, in.Key, nowUTC(ctx))
	if upErr != nil {
		return storage.MultipartPart{}, upErr
	}

	oldPart, hadPart := curUp.parts[in.PartNumber]
	var oldPartSize int64
	if hadPart {
		oldPartSize = oldPart.part.Size
	}
	if bkt.bucket.MaxBytes > 0 && bkt.bucket.LogicalBytes-oldPartSize+newSize > bkt.bucket.MaxBytes {
		return storage.MultipartPart{}, storage.ErrQuotaExceeded
	}

	blob := b.acquirePreparedBlobLocked(prepared)
	if hadPart {
		b.releaseSegmentsLocked(oldPart.segments)
	}

	persistedPartCS := filterPersistedPartChecksum(curUp.upload.ChecksumAlgorithm, checksumVals)

	now := time.Now().UTC()
	b.nextPartID++
	part := storage.MultipartPart{
		ID:                   b.nextPartID,
		MultipartUploadID:    curUp.upload.ID,
		PartNumber:           in.PartNumber,
		Size:                 newSize,
		ETag:                 etag,
		Checksum:             persistedPartCS,
		SSEAlgorithm:         curUp.upload.SSEAlgorithm,
		SSECustomerAlgorithm: curUp.upload.SSECustomerAlgorithm,
		SSECustomerKeyMD5:    curUp.upload.SSECustomerKeyMD5,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	curUp.parts[in.PartNumber] = &memPart{
		part:     part,
		segments: []memSegment{{blob: blob, blobOffset: 0, size: newSize}},
	}
	curUp.upload.StagedBytes = curUp.upload.StagedBytes - oldPartSize + newSize
	curUp.upload.UpdatedAt = now
	bkt.bucket.LogicalBytes = bkt.bucket.LogicalBytes - oldPartSize + newSize
	return part, nil
}

// UploadPartCopy creates a multipart part by slicing and refcounting existing memSegments zero-copy.
func (b *Backend) UploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	if err := ctx.Err(); err != nil {
		return storage.MultipartPart{}, err
	}
	if err := validateKey(in.SourceKey); err != nil {
		return storage.MultipartPart{}, err
	}
	if err := validateKey(in.DestKey); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d must be between 1 and %d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.CopySourceRange != nil && (in.CopySourceRange.Suffix != 0 || in.CopySourceRange.End < 0) {
		return storage.MultipartPart{}, storage.ErrInvalidRange
	}

	if _, err := b.ensureBucket(ctx, in.SourceBucket); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.DestBucket != in.SourceBucket {
		if _, err := b.ensureBucket(ctx, in.DestBucket); err != nil {
			return storage.MultipartPart{}, err
		}
	}

	var (
		committed  storage.MultipartPart
		mustStream bool
	)
	err := b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, mustStream, txErr = b.uploadPartCopyZeroCopyLocked(ctx, in)
		return txErr
	})
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if mustStream {
		return b.uploadPartCopyStreaming(ctx, in)
	}
	return committed, nil
}

func (b *Backend) uploadPartCopyZeroCopyLocked(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, bool, error) {
	srcBucket, srcOK := b.buckets[in.SourceBucket]
	if !srcOK || srcBucket.deleting {
		return storage.MultipartPart{}, false, storage.ErrNoSuchBucket
	}
	dstBucket, dstOK := b.buckets[in.DestBucket]
	if !dstOK || dstBucket.deleting {
		return storage.MultipartPart{}, false, storage.ErrNoSuchBucket
	}

	up, upErr := lookupActiveUploadLocked(dstBucket, in.UploadID, in.DestKey, nowUTC(ctx))
	if upErr != nil {
		return storage.MultipartPart{}, false, upErr
	}
	if err := storage.ValidateUploadPartSSECustomer(up.upload.SSECustomerAlgorithm, up.upload.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, false, err
	}

	srcObj, err := lookupMemObjectForReadLocked(srcBucket, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return storage.MultipartPart{}, false, err
	}
	if err := b.validateObjectReadSSE(srcObj, in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, false, err
	}
	if !canMemZeroCopySSE(memObjectSSEMode(srcObj.obj), memUploadSSEMode(up.upload)) {
		return storage.MultipartPart{}, true, nil
	}
	if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
		return storage.MultipartPart{}, false, err
	}

	rangeStart, rangeLen, err := resolveMemCopyPartRange(in.CopySourceRange, srcObj.obj.Size)
	if err != nil {
		return storage.MultipartPart{}, false, err
	}

	oldPart, hadPart := up.parts[in.PartNumber]
	var oldPartSize int64
	if hadPart {
		oldPartSize = oldPart.part.Size
	}
	if dstBucket.bucket.MaxBytes > 0 && dstBucket.bucket.LogicalBytes-oldPartSize+rangeLen > dstBucket.bucket.MaxBytes {
		return storage.MultipartPart{}, false, storage.ErrQuotaExceeded
	}

	partSegs := b.cloneCopyPartSegmentsLocked(srcObj, rangeStart, rangeLen)

	etag, etagErr := b.computeCopyPartETag(srcObj.obj.ETag, in.CopySourceRange != nil, partSegs)
	if etagErr != nil {
		b.releaseSegmentsLocked(partSegs)
		return storage.MultipartPart{}, false, etagErr
	}
	partCS, csErr := b.resolveMemCopyPartChecksum(up.upload.ChecksumAlgorithm, srcObj, in.CopySourceRange != nil, partSegs)
	if csErr != nil {
		b.releaseSegmentsLocked(partSegs)
		return storage.MultipartPart{}, false, csErr
	}

	if hadPart {
		b.releaseSegmentsLocked(oldPart.segments)
	}

	now := time.Now().UTC()
	b.nextPartID++
	part := storage.MultipartPart{
		ID:                   b.nextPartID,
		MultipartUploadID:    up.upload.ID,
		PartNumber:           in.PartNumber,
		Size:                 rangeLen,
		ETag:                 etag,
		Checksum:             partCS,
		SSEAlgorithm:         up.upload.SSEAlgorithm,
		SSECustomerAlgorithm: up.upload.SSECustomerAlgorithm,
		SSECustomerKeyMD5:    up.upload.SSECustomerKeyMD5,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	up.parts[in.PartNumber] = &memPart{
		part:     part,
		segments: partSegs,
	}
	up.upload.StagedBytes = up.upload.StagedBytes - oldPartSize + rangeLen
	up.upload.UpdatedAt = now
	dstBucket.bucket.LogicalBytes = dstBucket.bucket.LogicalBytes - oldPartSize + rangeLen
	if srcBucket.bucket.VersioningStatus != storage.VersioningUnversioned {
		part.CopySourceVersionID = srcObj.obj.VersionID
	}
	return part, false, nil
}

func resolveMemCopyPartRange(r *storage.ByteRange, srcSize int64) (int64, int64, error) {
	if r == nil {
		return 0, srcSize, nil
	}
	resolved, err := r.ResolveCopyRange(srcSize)
	if err != nil {
		return 0, 0, err
	}
	return resolved.Start, resolved.Length, nil
}

func (b *Backend) cloneCopyPartSegmentsLocked(srcObj *memObject, rangeStart, rangeLen int64) []memSegment {
	if srcObj.obj.Size == 0 {
		emptyBlob := b.acquireBlobLocked(storage.EmptySHA256, nil, 0)
		return []memSegment{{blob: emptyBlob, blobOffset: 0, size: 0}}
	}
	partSegs := sliceSegments(srcObj.segments, rangeStart, rangeLen)
	for _, seg := range partSegs {
		seg.blob.refCount++
	}
	return partSegs
}

func (b *Backend) uploadPartCopyStreaming(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	srcBucket, err := b.GetBucket(ctx, in.SourceBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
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

// CompleteMultipartUpload validates part order/ETags/sizes and commits a flattened zero-copy segment list.
func (b *Backend) CompleteMultipartUpload(ctx context.Context, in storage.CompleteMultipartUploadInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.Object{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.Object{}, err
	}

	var committed storage.Object
	err := b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()

		mb, exists := b.buckets[in.Bucket]
		if !exists || mb.deleting {
			return storage.ErrNoSuchBucket
		}
		up, upErr := lookupActiveUploadLocked(mb, in.UploadID, in.Key, nowUTC(ctx))
		if upErr != nil {
			return upErr
		}
		if err := storage.ValidateCompleteMultipartSSECustomer(up.upload.SSECustomerAlgorithm, up.upload.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
			return err
		}
		if (up.upload.Retention != nil || up.upload.LegalHold != "") && !mb.bucket.ObjectLockEnabled {
			return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
		}

		chosen, newSize, totalSegs, etag, finalChecksum, err := validateMemCompletePartsLocked(up, in)
		if err != nil {
			return err
		}

		if err := storage.EvaluatePreconditions(liveLatestMemMetaLocked(mb, in.Key), in.DestinationPreconditions, true); err != nil {
			return err
		}

		plan, err := planMemWriteLocked(mb, in.Key)
		if err != nil {
			return err
		}
		if plan.deltaObjects > 0 && mb.bucket.MaxObjects > 0 && mb.bucket.ObjectCount+plan.deltaObjects > mb.bucket.MaxObjects {
			return storage.ErrQuotaExceeded
		}
		newLogical := max(mb.bucket.LogicalBytes-up.upload.StagedBytes-plan.oldSize+newSize, 0)
		if mb.bucket.MaxBytes > 0 && newLogical > mb.bucket.MaxBytes {
			return storage.ErrQuotaExceeded
		}

		newSegs := make([]memSegment, 0, totalSegs)
		for _, mp := range chosen {
			for _, seg := range mp.segments {
				seg.blob.refCount++
				newSegs = append(newSegs, seg)
			}
		}

		for _, mp := range up.parts {
			b.releaseSegmentsLocked(mp.segments)
		}
		delete(mb.uploads, in.UploadID)

		now := nowUTC(ctx)
		b.nextObjID++
		createdAt := now
		if plan.preserveCreatedAt && plan.replacedObj != nil {
			createdAt = plan.replacedObj.obj.CreatedAt
		}
		objParts := buildMemObjectParts(chosen, up.upload.ChecksumAlgorithm)

		upTags := cloneMap(up.upload.Tags)
		resolvedRetention := storage.ResolveWriteRetention(mb.bucket.ObjectLockDefault, up.upload.Retention, now)
		obj := storage.Object{
			ID:                      b.nextObjID,
			BucketID:                mb.bucket.ID,
			Key:                     in.Key,
			VersionID:               plan.versionID,
			IsLatest:                true,
			Size:                    newSize,
			ETag:                    etag,
			SHA256:                  nil,
			ContentType:             up.upload.ContentType,
			CacheControl:            up.upload.CacheControl,
			ContentDisposition:      up.upload.ContentDisposition,
			ContentEncoding:         up.upload.ContentEncoding,
			ContentLanguage:         up.upload.ContentLanguage,
			Expires:                 up.upload.Expires,
			UserMetadata:            cloneMap(up.upload.UserMetadata),
			TagCount:                len(upTags),
			Checksum:                finalChecksum,
			PartsCount:              len(objParts),
			Retention:               resolvedRetention,
			LegalHold:               up.upload.LegalHold,
			SSEAlgorithm:            up.upload.SSEAlgorithm,
			SSECustomerAlgorithm:    up.upload.SSECustomerAlgorithm,
			SSECustomerKeyMD5:       up.upload.SSECustomerKeyMD5,
			WebsiteRedirectLocation: up.upload.WebsiteRedirectLocation,
			CreatedAt:               createdAt,
			UpdatedAt:               now,
		}
		b.applyMemWriteLocked(mb, in.Key, plan, &memObject{
			obj:      obj,
			tags:     upTags,
			segments: newSegs,
			parts:    objParts,
		}, now)
		mb.bucket.LogicalBytes = newLogical
		mb.bucket.ObjectCount = max(mb.bucket.ObjectCount+plan.deltaObjects, 0)
		committed = cloneObject(obj)
		return nil
	})
	if err != nil {
		return storage.Object{}, err
	}
	return committed, nil
}

// AbortMultipartUpload discards an active multipart upload and releases all staged part blobs.
func (b *Backend) AbortMultipartUpload(ctx context.Context, in storage.AbortMultipartUploadInput) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateKey(in.Key); err != nil {
		return err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	up, upOK := mb.uploads[in.UploadID]
	if !upOK || up.upload.Key != in.Key {
		return storage.ErrNoSuchUpload
	}

	for _, mp := range up.parts {
		b.releaseSegmentsLocked(mp.segments)
	}
	mb.bucket.LogicalBytes -= up.upload.StagedBytes
	if mb.bucket.LogicalBytes < 0 {
		mb.bucket.LogicalBytes = 0
	}
	delete(mb.uploads, in.UploadID)
	return nil
}

// ReapExpiredMultipartUploads aborts expired in-memory multipart uploads and releases their RAM blobs.
func (b *Backend) ReapExpiredMultipartUploads(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := nowUTC(ctx)
	type expiredTarget struct {
		bucket   string
		key      string
		uploadID string
	}

	b.mu.Lock()
	var expired []expiredTarget
	for _, mb := range b.buckets {
		if mb.deleting {
			continue
		}
		for _, up := range mb.uploads {
			if !up.upload.ExpiresAt.IsZero() && !now.Before(up.upload.ExpiresAt) {
				expired = append(expired, expiredTarget{
					bucket:   mb.bucket.Name,
					key:      up.upload.Key,
					uploadID: up.upload.UploadID,
				})
			}
		}
	}
	b.mu.Unlock()

	reaped := 0
	for _, target := range expired {
		if err := b.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
			Bucket:   target.bucket,
			Key:      target.key,
			UploadID: target.uploadID,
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

// ListMultipartUploads lists active multipart uploads ordered by (key, upload_id) with delimiter grouping.
func (b *Backend) ListMultipartUploads(ctx context.Context, in storage.ListMultipartUploadsInput) (storage.ListMultipartUploadsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}

	maxUploads := 1000
	if in.MaxUploads != nil {
		if *in.MaxUploads < 0 {
			return storage.ListMultipartUploadsOutput{}, fmt.Errorf("%w: max-uploads cannot be negative", storage.ErrInvalidArgument)
		}
		maxUploads = min(*in.MaxUploads, 1000)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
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

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListMultipartUploadsOutput{}, storage.ErrNoSuchBucket
	}

	now := nowUTC(ctx)
	items := make([]storage.MultipartUpload, 0, len(mb.uploads))
	for _, up := range mb.uploads {
		u := up.upload
		if !in.IncludeExpired && !u.ExpiresAt.IsZero() && !now.Before(u.ExpiresAt) {
			continue
		}
		if !strings.HasPrefix(u.Key, in.Prefix) {
			continue
		}
		if in.KeyMarker != "" {
			if in.UploadIDMarker == "" {
				if u.Key <= in.KeyMarker {
					continue
				}
			} else if u.Key < in.KeyMarker || (u.Key == in.KeyMarker && u.UploadID <= in.UploadIDMarker) {
				continue
			}
		}
		items = append(items, cloneMultipartUpload(u))
	}

	slices.SortFunc(items, func(a, b storage.MultipartUpload) int {
		if c := strings.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		return strings.Compare(a.UploadID, b.UploadID)
	})

	seenPrefixes := make(map[string]struct{})
	emitted := 0
	var lastKey, lastUploadID string
	var activeCP, activeCPLastKey, activeCPLastUploadID string

	for _, u := range items {
		if activeCP != "" && strings.HasPrefix(u.Key, activeCP) {
			activeCPLastKey = u.Key
			activeCPLastUploadID = u.UploadID
			continue
		}
		activeCP = ""

		if emitted >= maxUploads {
			out.IsTruncated = true
			if activeCPLastKey != "" {
				out.NextKeyMarker = activeCPLastKey
				out.NextUploadIDMarker = activeCPLastUploadID
			} else {
				out.NextKeyMarker = lastKey
				out.NextUploadIDMarker = lastUploadID
			}
			break
		}

		if in.Delimiter != "" {
			rest := u.Key[len(in.Prefix):]
			if idx := strings.Index(rest, in.Delimiter); idx >= 0 {
				cp := in.Prefix + rest[:idx+len(in.Delimiter)]
				if _, seen := seenPrefixes[cp]; seen {
					activeCPLastKey = u.Key
					activeCPLastUploadID = u.UploadID
					continue
				}
				seenPrefixes[cp] = struct{}{}
				out.CommonPrefixes = append(out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
				emitted++
				lastKey = u.Key
				lastUploadID = u.UploadID
				activeCP = cp
				activeCPLastKey = u.Key
				activeCPLastUploadID = u.UploadID
				continue
			}
		}

		activeCPLastKey = ""
		activeCPLastUploadID = ""
		out.Uploads = append(out.Uploads, u)
		emitted++
		lastKey = u.Key
		lastUploadID = u.UploadID
	}

	return out, nil
}

// ListParts lists staged parts for a multipart upload ordered by part_number ASC.
func (b *Backend) ListParts(ctx context.Context, in storage.ListPartsInput) (storage.ListPartsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListPartsOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ListPartsOutput{}, err
	}

	maxParts := 1000
	if in.MaxParts != nil {
		if *in.MaxParts < 0 {
			return storage.ListPartsOutput{}, fmt.Errorf("%w: max-parts cannot be negative", storage.ErrInvalidArgument)
		}
		maxParts = min(*in.MaxParts, 1000)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ListPartsOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListPartsOutput{}, storage.ErrNoSuchBucket
	}
	up, upErr := lookupActiveUploadLocked(mb, in.UploadID, in.Key, nowUTC(ctx))
	if upErr != nil {
		return storage.ListPartsOutput{}, upErr
	}

	out := storage.ListPartsOutput{
		Bucket:            in.Bucket,
		Key:               in.Key,
		UploadID:          in.UploadID,
		ChecksumAlgorithm: up.upload.ChecksumAlgorithm,
		ChecksumType:      up.upload.ChecksumType,
		PartNumberMarker:  in.PartNumberMarker,
		MaxParts:          maxParts,
	}
	if maxParts == 0 {
		return out, nil
	}

	parts := make([]storage.MultipartPart, 0, len(up.parts))
	for _, mp := range up.parts {
		if mp.part.PartNumber > in.PartNumberMarker {
			parts = append(parts, mp.part)
		}
	}
	slices.SortFunc(parts, func(a, b storage.MultipartPart) int {
		return a.PartNumber - b.PartNumber
	})

	if len(parts) > maxParts {
		out.IsTruncated = true
		parts = parts[:maxParts]
		out.NextPartNumberMarker = parts[len(parts)-1].PartNumber
	}
	out.Parts = parts
	return out, nil
}

// GetObjectTagging returns the tag set and version ID for an object in a `memory` bucket.
func (b *Backend) GetObjectTagging(ctx context.Context, in storage.GetObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ObjectTaggingOutput{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupObjectForTaggingLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return storage.ObjectTaggingOutput{
		VersionID: mo.obj.VersionID,
		Tags:      cloneMap(mo.tags),
	}, nil
}

// PutObjectTagging replaces the tag set of an object in a `memory` bucket without modifying LastModified.
func (b *Backend) PutObjectTagging(ctx context.Context, in storage.PutObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ObjectTaggingOutput{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupObjectForTaggingLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	mo.tags = cloneMap(in.Tags)
	mo.obj.TagCount = len(mo.tags)
	return storage.ObjectTaggingOutput{
		VersionID: mo.obj.VersionID,
		Tags:      cloneMap(mo.tags),
	}, nil
}

// DeleteObjectTagging clears all tags on an object in a `memory` bucket without modifying LastModified.
func (b *Backend) DeleteObjectTagging(ctx context.Context, in storage.DeleteObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ObjectTaggingOutput{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupObjectForTaggingLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	mo.tags = map[string]string{}
	mo.obj.TagCount = 0
	return storage.ObjectTaggingOutput{
		VersionID: mo.obj.VersionID,
		Tags:      map[string]string{},
	}, nil
}

func lookupObjectForTaggingLocked(mb *memBucket, key, versionID string) (*memObject, error) {
	versions := mb.objects[key]
	if versionID == "" {
		if len(versions) == 0 {
			return nil, storage.ErrNoSuchKey
		}
		latest := versions[0]
		if latest.obj.IsDeleteMarker {
			return nil, &storage.DeleteMarkerError{
				VersionID:        latest.obj.VersionID,
				LastModified:     latest.obj.UpdatedAt,
				IsLatest:         true,
				MethodNotAllowed: true,
			}
		}
		return latest, nil
	}
	for _, v := range versions {
		if v.obj.VersionID == versionID {
			if v.obj.IsDeleteMarker {
				return nil, &storage.DeleteMarkerError{
					VersionID:        v.obj.VersionID,
					LastModified:     v.obj.UpdatedAt,
					IsLatest:         v.obj.IsLatest,
					MethodNotAllowed: true,
				}
			}
			return v, nil
		}
	}
	return nil, storage.ErrNoSuchVersion
}

// GetBucketTagging returns the tag set for a `memory` bucket, or ErrNoSuchTagSet if empty.
func (b *Backend) GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if bucket == "" {
		return nil, storage.ErrInvalidBucketName
	}

	if b.gate != nil {
		row, err := b.selectBucketRow(ctx, bucket)
		if err != nil {
			return nil, err
		}
		tags, err := storage.DecodeTagsJSON(row.TagsJSON)
		if err != nil {
			return nil, err
		}

		b.mu.Lock()
		if mb, exists := b.buckets[bucket]; exists {
			if mb.deleting && mb.bucket.ID == row.ID {
				b.mu.Unlock()
				return nil, storage.ErrNoSuchBucket
			}
			if !mb.deleting {
				mb.tags = cloneMap(tags)
			}
		}
		b.mu.Unlock()

		if len(tags) == 0 {
			return nil, storage.ErrNoSuchTagSet
		}
		return tags, nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return nil, storage.ErrNoSuchBucket
	}
	if len(mb.tags) == 0 {
		return nil, storage.ErrNoSuchTagSet
	}
	return cloneMap(mb.tags), nil
}

// PutBucketTagging validates and replaces the tag set for a `memory` bucket, persisting to SQLite if attached.
func (b *Backend) PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateBucketTags(tags); err != nil {
		return err
	}
	tagsJSON, err := storage.EncodeTagsJSON(tags)
	if err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			n, err := db.Table("buckets").
				WhereEq("name", bucket).
				WhereEq("storage_type", string(storage.StorageMemory)).
				Update(txCtx, db.Values{
					"tags_json":  tagsJSON,
					"updated_at": now,
				})
			if err != nil {
				return err
			}
			if n == 0 {
				return storage.ErrNoSuchBucket
			}
			return nil
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.tags = cloneMap(tags)
	mb.bucket.UpdatedAt = now
	return nil
}

// DeleteBucketTagging clears all tags on a `memory` bucket, persisting to SQLite if attached.
func (b *Backend) DeleteBucketTagging(ctx context.Context, bucket string) error {
	return b.PutBucketTagging(ctx, bucket, nil)
}

// GetBucketLifecycle returns the stored lifecycle JSON for a `memory` bucket,
// or ErrNoSuchLifecycleConfiguration if unset.
func (b *Backend) GetBucketLifecycle(ctx context.Context, bucket string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if bucket == "" {
		return "", storage.ErrInvalidBucketName
	}

	if b.gate != nil {
		row, err := b.selectBucketRow(ctx, bucket)
		if err != nil {
			return "", err
		}
		var lifecycle string
		if row.LifecycleJSON != nil {
			lifecycle = *row.LifecycleJSON
		}

		b.mu.Lock()
		if mb, exists := b.buckets[bucket]; exists {
			if mb.deleting && mb.bucket.ID == row.ID {
				b.mu.Unlock()
				return "", storage.ErrNoSuchBucket
			}
			if !mb.deleting {
				mb.bucket.LifecycleJSON = lifecycle
			}
		}
		b.mu.Unlock()

		if strings.TrimSpace(lifecycle) == "" {
			return "", storage.ErrNoSuchLifecycleConfiguration
		}
		return lifecycle, nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return "", storage.ErrNoSuchBucket
	}
	if strings.TrimSpace(mb.bucket.LifecycleJSON) == "" {
		return "", storage.ErrNoSuchLifecycleConfiguration
	}
	return mb.bucket.LifecycleJSON, nil
}

// PutBucketLifecycle persists a validated lifecycle JSON configuration on a `memory` bucket,
// writing to SQLite when attached and updating RAM state.
func (b *Backend) PutBucketLifecycle(ctx context.Context, bucket string, lifecycleJSON string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateLifecycleJSON(lifecycleJSON); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		return b.gate.Write(ctx, func(txCtx context.Context) error {
			n, err := db.Table("buckets").
				WhereEq("name", bucket).
				WhereEq("storage_type", string(storage.StorageMemory)).
				Update(txCtx, db.Values{
					"lifecycle_json": lifecycleJSON,
					"updated_at":     now,
				})
			if err != nil {
				return err
			}
			if n == 0 {
				return storage.ErrNoSuchBucket
			}

			b.mu.Lock()
			defer b.mu.Unlock()

			mb, exists := b.buckets[bucket]
			if !exists || mb.deleting {
				return storage.ErrNoSuchBucket
			}
			mb.bucket.LifecycleJSON = lifecycleJSON
			mb.bucket.UpdatedAt = now
			return nil
		})
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.LifecycleJSON = lifecycleJSON
	mb.bucket.UpdatedAt = now
	return nil
}

// DeleteBucketLifecycle clears the lifecycle configuration on a `memory` bucket,
// persisting NULL to SQLite when attached. It is idempotent if already unset.
func (b *Backend) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		return b.gate.Write(ctx, func(txCtx context.Context) error {
			n, err := db.Table("buckets").
				WhereEq("name", bucket).
				WhereEq("storage_type", string(storage.StorageMemory)).
				Update(txCtx, db.Values{
					"lifecycle_json": nil,
					"updated_at":     now,
				})
			if err != nil {
				return err
			}
			if n == 0 {
				return storage.ErrNoSuchBucket
			}

			b.mu.Lock()
			defer b.mu.Unlock()

			mb, exists := b.buckets[bucket]
			if !exists || mb.deleting {
				return storage.ErrNoSuchBucket
			}
			mb.bucket.LifecycleJSON = ""
			mb.bucket.UpdatedAt = now
			return nil
		})
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.LifecycleJSON = ""
	mb.bucket.UpdatedAt = now
	return nil
}

// ListLifecycleObjectPage returns a bounded page of distinct object keys strictly
// greater than in.AfterKey with deep-cloned version histories ordered newest-first.
func (b *Backend) ListLifecycleObjectPage(ctx context.Context, in storage.ListLifecycleObjectPageInput) (storage.ListLifecycleObjectPageOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}

	limit := storage.NormalizeLifecyclePageLimit(in.Limit)

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListLifecycleObjectPageOutput{}, storage.ErrNoSuchBucket
	}

	keys := make([]string, 0, len(mb.objects))
	for k, versions := range mb.objects {
		if len(versions) == 0 {
			continue
		}
		if in.AfterKey != "" && k <= in.AfterKey {
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return storage.ListLifecycleObjectPageOutput{}, nil
	}
	slices.Sort(keys)

	hasMore := len(keys) > limit
	if hasMore {
		keys = keys[:limit]
	}

	groups := make([]storage.LifecycleKeyGroup, 0, len(keys))
	for _, k := range keys {
		srcVersions := mb.objects[k]
		versions := make([]storage.LifecycleObjectVersion, 0, len(srcVersions))
		for _, mo := range srcVersions {
			var (
				retMode     string
				retainUntil *time.Time
			)
			if mo.obj.Retention != nil {
				retMode = mo.obj.Retention.Mode
				t := mo.obj.Retention.RetainUntilDate.UTC()
				retainUntil = &t
			}
			versions = append(versions, storage.LifecycleObjectVersion{
				Key:             mo.obj.Key,
				VersionID:       mo.obj.VersionID,
				IsLatest:        mo.obj.IsLatest,
				IsDeleteMarker:  mo.obj.IsDeleteMarker,
				Size:            mo.obj.Size,
				ETag:            mo.obj.ETag,
				CreatedAt:       mo.obj.CreatedAt,
				UpdatedAt:       mo.obj.UpdatedAt,
				NoncurrentSince: cloneTimePtr(mo.obj.NoncurrentSince),
				Tags:            cloneMap(mo.tags),
				RetentionMode:   retMode,
				RetainUntilDate: retainUntil,
				LegalHoldStatus: mo.obj.LegalHold,
			})
		}
		groups = append(groups, storage.LifecycleKeyGroup{
			Key:      k,
			Versions: versions,
		})
	}

	out := storage.ListLifecycleObjectPageOutput{
		Keys:    groups,
		HasMore: hasMore,
	}
	if hasMore {
		out.NextAfterKey = keys[len(keys)-1]
	}
	return out, nil
}

// GetObjectLockConfiguration returns the Object Lock configuration for a `memory` bucket,
// or ErrObjectLockConfigurationNotFound if Object Lock is not enabled.
func (b *Backend) GetObjectLockConfiguration(ctx context.Context, bucket string) (storage.ObjectLockConfig, error) {
	bkt, err := b.GetBucket(ctx, bucket)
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
// persists optional DefaultRetention on a `memory` bucket (and SQLite when attached).
func (b *Backend) PutObjectLockConfiguration(ctx context.Context, bucket string, cfg storage.ObjectLockConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateObjectLockConfig(cfg); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	updateMem := func() error {
		b.mu.Lock()
		defer b.mu.Unlock()

		mb, exists := b.buckets[bucket]
		if !exists || mb.deleting {
			return storage.ErrNoSuchBucket
		}
		if mb.bucket.VersioningStatus != storage.VersioningEnabled {
			return storage.NewConflictBucketStateError("Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration")
		}
		mb.bucket.ObjectLockEnabled = true
		mb.bucket.ObjectLockDefault = storage.CloneObjectLockDefault(cfg.DefaultRetention)
		mb.bucket.UpdatedAt = now
		return nil
	}

	if b.gate != nil {
		mode, days, years := storage.DefaultRetentionColumns(cfg.DefaultRetention)
		return b.gate.Write(ctx, func(txCtx context.Context) error {
			verStatus, err := db.SelectOne[string](txCtx, `
				SELECT versioning_status FROM buckets WHERE name = ? AND storage_type = ?
			`, bucket, string(storage.StorageMemory))
			if err != nil {
				if db.IsNotFound(err) {
					return storage.ErrNoSuchBucket
				}
				return err
			}
			if verStatus != storage.VersioningEnabled {
				return storage.NewConflictBucketStateError("Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration")
			}
			n, err := db.Table("buckets").
				WhereEq("name", bucket).
				WhereEq("storage_type", string(storage.StorageMemory)).
				Update(txCtx, db.Values{
					"object_lock_enabled":       true,
					"object_lock_default_mode":  mode,
					"object_lock_default_days":  days,
					"object_lock_default_years": years,
					"updated_at":                now,
				})
			if err != nil {
				return err
			}
			if n == 0 {
				return storage.ErrNoSuchBucket
			}
			return updateMem()
		})
	}

	return updateMem()
}

// GetObjectRetention returns the retention configuration of an object version in a `memory` bucket.
func (b *Backend) GetObjectRetention(ctx context.Context, in storage.GetObjectRetentionInput) (storage.ObjectRetention, error) {
	if err := ctx.Err(); err != nil {
		return storage.ObjectRetention{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ObjectRetention{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ObjectRetention{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ObjectRetention{}, storage.ErrNoSuchBucket
	}
	if !mb.bucket.ObjectLockEnabled {
		return storage.ObjectRetention{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	mo, err := lookupObjectForTaggingLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectRetention{}, err
	}
	if mo.obj.Retention == nil {
		return storage.ObjectRetention{}, storage.ErrNoSuchObjectLockConfiguration
	}
	return *storage.CloneObjectRetention(mo.obj.Retention), nil
}

// PutObjectRetention atomically validates WORM transitions and updates retention on an object version
// in a `memory` bucket without modifying LastModified.
func (b *Backend) PutObjectRetention(ctx context.Context, in storage.PutObjectRetentionInput) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateKey(in.Key); err != nil {
		return err
	}
	if in.Retention != nil {
		if err := storage.ValidateWriteObjectLockSyntax(in.Retention, ""); err != nil {
			return err
		}
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	if !mb.bucket.ObjectLockEnabled {
		return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	mo, err := lookupObjectForTaggingLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return err
	}
	nextRet, err := storage.ValidateRetentionTransition(mo.obj.Retention, in.Retention, in.BypassGovernanceRetention, nowUTC(ctx))
	if err != nil {
		return err
	}
	mo.obj.Retention = nextRet
	return nil
}

// GetObjectLegalHold returns the legal hold status of an object version in a `memory` bucket.
func (b *Backend) GetObjectLegalHold(ctx context.Context, in storage.GetObjectLegalHoldInput) (storage.ObjectLegalHold, error) {
	if err := ctx.Err(); err != nil {
		return storage.ObjectLegalHold{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ObjectLegalHold{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ObjectLegalHold{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ObjectLegalHold{}, storage.ErrNoSuchBucket
	}
	if !mb.bucket.ObjectLockEnabled {
		return storage.ObjectLegalHold{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	mo, err := lookupObjectForTaggingLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectLegalHold{}, err
	}
	if mo.obj.LegalHold == "" {
		return storage.ObjectLegalHold{}, storage.ErrNoSuchObjectLockConfiguration
	}
	return storage.ObjectLegalHold{Status: mo.obj.LegalHold}, nil
}

// PutObjectLegalHold sets the legal hold status ("ON" or "OFF") on an object version
// in a `memory` bucket without modifying LastModified.
func (b *Backend) PutObjectLegalHold(ctx context.Context, in storage.PutObjectLegalHoldInput) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateKey(in.Key); err != nil {
		return err
	}
	if err := storage.ValidateLegalHoldStatus(in.Status); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	if !mb.bucket.ObjectLockEnabled {
		return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	mo, err := lookupObjectForTaggingLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return err
	}
	mo.obj.LegalHold = in.Status
	return nil
}

// GetBucketEncryption returns the default SSE algorithm ("AES256") for a memory bucket
// or storage.ErrServerSideEncryptionConfigurationNotFound when unset.
func (b *Backend) GetBucketEncryption(ctx context.Context, bucket string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return "", storage.ErrNoSuchBucket
	}
	if mb.bucket.DefaultSSEAlgorithm == "" {
		return "", storage.ErrServerSideEncryptionConfigurationNotFound
	}
	return mb.bucket.DefaultSSEAlgorithm, nil
}

// PutBucketEncryption configures default server-side encryption ("AES256") on a memory bucket.
func (b *Backend) PutBucketEncryption(ctx context.Context, bucket string, algorithm string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateBucketEncryptionAlgorithm(algorithm); err != nil {
		return err
	}
	if !b.keyRing.CanEncrypt() {
		return storage.ErrSSENotConfigured
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			res, err := db.Exec(txCtx, `
				UPDATE buckets
				SET default_sse_algorithm = ?, updated_at = ?
				WHERE name = ? AND storage_type = ?
			`, algorithm, now, bucket, string(storage.StorageMemory))
			if err != nil {
				return err
			}
			affected, _ := res.RowsAffected()
			if affected == 0 {
				return storage.ErrNoSuchBucket
			}
			return nil
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.DefaultSSEAlgorithm = algorithm
	mb.bucket.UpdatedAt = now
	return nil
}

// DeleteBucketEncryption clears default server-side encryption on a memory bucket.
func (b *Backend) DeleteBucketEncryption(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			res, err := db.Exec(txCtx, `
				UPDATE buckets
				SET default_sse_algorithm = NULL, updated_at = ?
				WHERE name = ? AND storage_type = ?
			`, now, bucket, string(storage.StorageMemory))
			if err != nil {
				return err
			}
			affected, _ := res.RowsAffected()
			if affected == 0 {
				return storage.ErrNoSuchBucket
			}
			return nil
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.DefaultSSEAlgorithm = ""
	mb.bucket.UpdatedAt = now
	return nil
}

// GetPublicAccessBlock returns the bucket's Public Access Block configuration
// or storage.ErrNoSuchPublicAccessBlockConfiguration when unset.
func (b *Backend) GetPublicAccessBlock(ctx context.Context, bucket string) (storage.PublicAccessBlock, error) {
	if err := ctx.Err(); err != nil {
		return storage.PublicAccessBlock{}, err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return storage.PublicAccessBlock{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.PublicAccessBlock{}, storage.ErrNoSuchBucket
	}
	if mb.bucket.PublicAccessBlock == nil {
		return storage.PublicAccessBlock{}, storage.ErrNoSuchPublicAccessBlockConfiguration
	}
	return *mb.bucket.PublicAccessBlock, nil
}

// PutPublicAccessBlock persists the bucket's Public Access Block configuration to SQLite (if attached) and RAM.
func (b *Backend) PutPublicAccessBlock(ctx context.Context, bucket string, cfg storage.PublicAccessBlock) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}
	encoded, err := storage.EncodePublicAccessBlockJSON(&cfg)
	if err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			res, err := db.Exec(txCtx, `
				UPDATE buckets
				SET public_access_block_config = ?, updated_at = ?
				WHERE name = ? AND storage_type = ?
			`, encoded, now, bucket, string(storage.StorageMemory))
			if err != nil {
				return err
			}
			affected, _ := res.RowsAffected()
			if affected == 0 {
				return storage.ErrNoSuchBucket
			}
			return nil
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.PublicAccessBlock = cfg.Clone()
	mb.bucket.UpdatedAt = now
	return nil
}

// DeletePublicAccessBlock clears the bucket's Public Access Block configuration idempotently.
func (b *Backend) DeletePublicAccessBlock(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			res, err := db.Exec(txCtx, `
				UPDATE buckets
				SET public_access_block_config = '', updated_at = ?
				WHERE name = ? AND storage_type = ?
			`, now, bucket, string(storage.StorageMemory))
			if err != nil {
				return err
			}
			affected, _ := res.RowsAffected()
			if affected == 0 {
				return storage.ErrNoSuchBucket
			}
			return nil
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.PublicAccessBlock = nil
	mb.bucket.UpdatedAt = now
	return nil
}

// GetBucketWebsite returns the bucket's Static Website Hosting configuration
// or storage.ErrNoSuchWebsiteConfiguration when unset.
func (b *Backend) GetBucketWebsite(ctx context.Context, bucket string) (storage.WebsiteConfig, error) {
	if err := ctx.Err(); err != nil {
		return storage.WebsiteConfig{}, err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return storage.WebsiteConfig{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.WebsiteConfig{}, storage.ErrNoSuchBucket
	}
	if mb.bucket.WebsiteConfig == nil {
		return storage.WebsiteConfig{}, storage.ErrNoSuchWebsiteConfiguration
	}
	return *mb.bucket.WebsiteConfig.Clone(), nil
}

// PutBucketWebsite validates and persists the bucket's Static Website Hosting configuration to SQLite (if attached) and RAM.
func (b *Backend) PutBucketWebsite(ctx context.Context, bucket string, cfg storage.WebsiteConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateWebsiteConfig(cfg); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}
	encoded, err := storage.EncodeWebsiteConfigJSON(&cfg)
	if err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			res, err := db.Exec(txCtx, `
				UPDATE buckets
				SET website_config = ?, updated_at = ?
				WHERE name = ? AND storage_type = ?
			`, encoded, now, bucket, string(storage.StorageMemory))
			if err != nil {
				return err
			}
			affected, _ := res.RowsAffected()
			if affected == 0 {
				return storage.ErrNoSuchBucket
			}
			return nil
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.WebsiteConfig = cfg.Clone()
	mb.bucket.UpdatedAt = now
	return nil
}

// DeleteBucketWebsite clears the bucket's Static Website Hosting configuration idempotently.
func (b *Backend) DeleteBucketWebsite(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			res, err := db.Exec(txCtx, `
				UPDATE buckets
				SET website_config = '', updated_at = ?
				WHERE name = ? AND storage_type = ?
			`, now, bucket, string(storage.StorageMemory))
			if err != nil {
				return err
			}
			affected, _ := res.RowsAffected()
			if affected == 0 {
				return storage.ErrNoSuchBucket
			}
			return nil
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.WebsiteConfig = nil
	mb.bucket.UpdatedAt = now
	return nil
}

// GetBucketNotification returns the bucket's event notification configuration
// (returning an empty rule slice when unset).
func (b *Backend) GetBucketNotification(ctx context.Context, bucket string) (storage.NotificationConfig, error) {
	if err := ctx.Err(); err != nil {
		return storage.NotificationConfig{}, err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return storage.NotificationConfig{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.NotificationConfig{}, storage.ErrNoSuchBucket
	}
	return storage.DecodeNotificationConfigJSON(mb.bucket.NotificationConfig)
}

// PutBucketNotification validates and persists the bucket's event notification configuration to SQLite (if attached) and RAM.
func (b *Backend) PutBucketNotification(ctx context.Context, bucket string, cfg storage.NotificationConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	norm, err := storage.NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return err
	}
	encoded, err := storage.EncodeNotificationConfigJSON(norm)
	if err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			type bucketIDRow struct {
				ID int64 `db:"id"`
			}
			row, err := db.SelectOne[bucketIDRow](txCtx, `
				SELECT id
				FROM buckets
				WHERE name = ? AND storage_type = ?
			`, bucket, string(storage.StorageMemory))
			if err != nil {
				if db.IsNotFound(err) {
					return storage.ErrNoSuchBucket
				}
				return err
			}
			if err := storage.ValidateEnabledWebhookTargets(txCtx, norm); err != nil {
				return err
			}
			_, err = db.Exec(txCtx, `
				UPDATE buckets
				SET notification_config = ?, updated_at = ?
				WHERE id = ?
			`, encoded, now, row.ID)
			return err
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.NotificationConfig = encoded
	mb.bucket.UpdatedAt = now
	return nil
}

// DeleteBucketNotification clears the bucket's event notification configuration idempotently.
func (b *Backend) DeleteBucketNotification(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := b.ensureBucket(ctx, bucket); err != nil {
		return err
	}

	now := nowUTC(ctx)
	if b.gate != nil {
		if err := b.gate.Write(ctx, func(txCtx context.Context) error {
			res, err := db.Exec(txCtx, `
				UPDATE buckets
				SET notification_config = '', updated_at = ?
				WHERE name = ? AND storage_type = ?
			`, now, bucket, string(storage.StorageMemory))
			if err != nil {
				return err
			}
			affected, _ := res.RowsAffected()
			if affected == 0 {
				return storage.ErrNoSuchBucket
			}
			return nil
		}); err != nil {
			return err
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	mb.bucket.NotificationConfig = ""
	mb.bucket.UpdatedAt = now
	return nil
}

func memObjectSSEMode(obj storage.Object) string {
	if obj.SSECustomerAlgorithm != "" {
		return storage.SSEModeSSEC
	}
	if obj.SSEAlgorithm != "" {
		return storage.SSEModeSSES3
	}
	return storage.SSEModeNone
}

func memUploadSSEMode(u storage.MultipartUpload) string {
	if u.SSECustomerAlgorithm != "" {
		return storage.SSEModeSSEC
	}
	if u.SSEAlgorithm != "" {
		return storage.SSEModeSSES3
	}
	return storage.SSEModeNone
}

func canMemZeroCopySSE(srcMode, dstMode string) bool {
	return (srcMode == storage.SSEModeNone && dstMode == storage.SSEModeNone) ||
		(srcMode == storage.SSEModeSSES3 && dstMode == storage.SSEModeSSES3)
}

func (b *Backend) validateObjectReadSSE(mo *memObject, custAlg string, custKey []byte, custKeyMD5 string) error {
	if err := storage.ValidateReadSSECustomer(mo.obj.SSECustomerAlgorithm, mo.obj.SSECustomerKeyMD5, custAlg, custKey, custKeyMD5); err != nil {
		return err
	}
	if mo.obj.SSEAlgorithm != "" && !b.keyRing.CanEncrypt() {
		// Only canonical 0-byte SSE-S3 objects (which reference the unencrypted 0-byte
		// raw blob with no wrappedDEK) remain readable without the master keyring.
		// Non-empty SSE-S3 objects must fail closed even if blob metadata is corrupt.
		if mo.obj.Size != 0 {
			return fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
		for _, seg := range mo.segments {
			if seg.size != 0 || (seg.blob != nil && (seg.blob.wrappedDEK != "" || seg.blob.encoding != sse.EncodingRaw || seg.blob.size != 0)) {
				return fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
			}
		}
	}
	return nil
}

type preparedMemBlob struct {
	sha256            string
	data              []byte
	size              int64
	storedSize        int64
	encoding          string
	wrappedDEK        string
	chunkSize         int
	noncePrefix       []byte
	blobCustomerMD5   string
	sseAlg            string
	sseCustomerAlg    string
	sseCustomerKeyMD5 string
}

func (b *Backend) buildPreparedMemBlob(plain []byte, plainSHA256 []byte, resolvedSSE storage.ResolvedSSE) (preparedMemBlob, error) {
	plainSize := int64(len(plain))
	out := preparedMemBlob{
		sha256:     hex.EncodeToString(plainSHA256),
		data:       plain,
		size:       plainSize,
		storedSize: plainSize,
		encoding:   sse.EncodingRaw,
	}
	if resolvedSSE.Mode == storage.SSEModeNone {
		return out, nil
	}

	isSSES3 := resolvedSSE.Mode == storage.SSEModeSSES3
	if isSSES3 {
		out.sseAlg = resolvedSSE.Algorithm
	} else {
		out.sseCustomerAlg = resolvedSSE.Algorithm
		out.sseCustomerKeyMD5 = resolvedSSE.CustomerKeyMD5
	}
	if plainSize == 0 {
		return out, nil
	}

	var encKey []byte
	if isSSES3 {
		if !b.keyRing.CanEncrypt() {
			return preparedMemBlob{}, storage.ErrSSENotConfigured
		}
		dek, err := sse.GenerateDEK()
		if err != nil {
			return preparedMemBlob{}, err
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
		return preparedMemBlob{}, err
	}

	var cipherBuf bytes.Buffer
	cipherBuf.Grow(int(sse.EncryptedSize(plainSize, sse.DefaultChunkSize)))
	_, cipherSize, err := sse.EncryptStream(&cipherBuf, bytes.NewReader(plain), encKey, noncePrefix, sse.DefaultChunkSize)
	clear(plain)
	if err != nil {
		return preparedMemBlob{}, err
	}
	cipherBytes := cipherBuf.Bytes()
	cipherSHA := sha256.Sum256(cipherBytes)

	out.sha256 = hex.EncodeToString(cipherSHA[:])
	out.data = cipherBytes
	out.storedSize = cipherSize
	out.encoding = sse.EncodingAES256GCMv1
	out.chunkSize = sse.DefaultChunkSize
	out.noncePrefix = noncePrefix
	if isSSES3 {
		wrapped, wrapErr := b.keyRing.WrapDEK(encKey, noncePrefix)
		if wrapErr != nil {
			return preparedMemBlob{}, wrapErr
		}
		out.wrappedDEK = wrapped
	} else {
		out.blobCustomerMD5 = resolvedSSE.CustomerKeyMD5
	}
	return out, nil
}

func (b *Backend) acquirePreparedBlobLocked(p preparedMemBlob) *memBlob {
	if existing, ok := b.blobs[p.sha256]; ok {
		existing.refCount++
		return existing
	}
	nb := &memBlob{
		sha256:            p.sha256,
		data:              p.data,
		size:              p.size,
		storedSize:        p.storedSize,
		encoding:          p.encoding,
		wrappedDEK:        p.wrappedDEK,
		chunkSize:         p.chunkSize,
		noncePrefix:       p.noncePrefix,
		sseCustomerKeyMD5: p.blobCustomerMD5,
		refCount:          1,
	}
	b.blobs[p.sha256] = nb
	b.globalMemUsed += p.storedSize
	return nb
}

func encryptedMemPhysicalLength(contentLength int64, resolvedSSE storage.ResolvedSSE) int64 {
	if resolvedSSE.Mode == storage.SSEModeNone || contentLength <= 0 {
		return contentLength
	}
	enc := sse.EncryptedSize(contentLength, sse.DefaultChunkSize)
	if enc < contentLength {
		return math.MaxInt64
	}
	return enc
}

func reserveMemEncryptedOverhead(res *quota.Reservation, declaredLen, plainLen int64, resolvedSSE storage.ResolvedSSE) error {
	if declaredLen >= 0 || resolvedSSE.Mode == storage.SSEModeNone || plainLen <= 0 {
		return nil
	}
	cipherLen := encryptedMemPhysicalLength(plainLen, resolvedSSE)
	if excess := cipherLen - res.ReservedBytes(); excess > 0 {
		return res.ConsumePhysical(excess)
	}
	return nil
}

func (b *Backend) ensureBucket(ctx context.Context, name string) (*memBucket, error) {
	if name == "" {
		return nil, storage.ErrInvalidBucketName
	}

	b.mu.Lock()
	if mb, exists := b.buckets[name]; exists {
		deleting := mb.deleting
		b.mu.Unlock()
		if deleting {
			return nil, storage.ErrNoSuchBucket
		}
		return mb, nil
	}
	b.mu.Unlock()

	if b.gate == nil {
		return nil, storage.ErrNoSuchBucket
	}

	row, err := b.selectBucketRow(ctx, name)
	if err != nil {
		return nil, err
	}
	tags, err := storage.DecodeTagsJSON(row.TagsJSON)
	if err != nil {
		return nil, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if mb, exists := b.buckets[name]; exists {
		if mb.deleting {
			return nil, storage.ErrNoSuchBucket
		}
		return mb, nil
	}

	hydrated, err := bucketFromRow(row)
	if err != nil {
		return nil, err
	}
	mb := &memBucket{
		bucket:  hydrated,
		tags:    tags,
		objects: make(map[string][]*memObject),
		uploads: make(map[string]*memUpload),
	}
	b.buckets[name] = mb
	return mb, nil
}

func (b *Backend) selectBucketRow(ctx context.Context, name string) (bucketRow, error) {
	row, err := db.SelectOne[bucketRow](
		ctx,
		`SELECT id, name, storage_type, owner_id, anonymous_access, cors_rules,
		        versioning_status, object_lock_enabled, object_lock_default_mode,
		        object_lock_default_days, object_lock_default_years, default_sse_algorithm,
		        public_access_block_config, website_config, notification_config, tags_json, lifecycle_json, max_bytes, max_objects, logical_bytes,
		        object_count, dirty_scan, created_at, updated_at
		 FROM buckets WHERE name = ?`,
		name,
	)
	if err != nil {
		if db.IsNotFound(err) {
			return bucketRow{}, storage.ErrNoSuchBucket
		}
		return bucketRow{}, fmt.Errorf("select bucket %q from sqlite: %w", name, err)
	}
	if storage.StorageType(row.StorageType) != storage.StorageMemory {
		return bucketRow{}, fmt.Errorf("%w: bucket %q has storage type %s", storage.ErrConflict, name, row.StorageType)
	}
	return row, nil
}

func (b *Backend) snapshotFn(bucketName string) func(context.Context) (quota.Snapshot, error) {
	return func(context.Context) (quota.Snapshot, error) {
		b.mu.Lock()
		defer b.mu.Unlock()

		mb, exists := b.buckets[bucketName]
		if !exists || mb.deleting {
			return quota.Snapshot{}, storage.ErrNoSuchBucket
		}
		return quota.Snapshot{
			BucketMaxBytes:   mb.bucket.MaxBytes,
			BucketMaxObjects: mb.bucket.MaxObjects,
			CommittedBytes:   mb.bucket.LogicalBytes,
			CommittedObjects: mb.bucket.ObjectCount,
			GlobalMemUsed:    b.globalMemUsed,
		}, nil
	}
}

func (b *Backend) acquireBlobLocked(shaHex string, data []byte, size int64) *memBlob {
	if existing, ok := b.blobs[shaHex]; ok {
		existing.refCount++
		return existing
	}
	nb := &memBlob{
		sha256:     shaHex,
		data:       data,
		size:       size,
		storedSize: size,
		refCount:   1,
	}
	b.blobs[shaHex] = nb
	b.globalMemUsed += size
	return nb
}

func (b *Backend) releaseSegmentsLocked(segs []memSegment) {
	for _, seg := range segs {
		seg.blob.refCount--
		if seg.blob.refCount == 0 {
			delete(b.blobs, seg.blob.sha256)
			b.globalMemUsed -= seg.blob.storedSize
		}
	}
}

type memWritePlan struct {
	versionID         string
	replacedIdx       int // -1 if none
	replacedObj       *memObject
	preserveCreatedAt bool
	oldSize           int64
	deltaObjects      int64
}

func liveLatestMemMetaLocked(mb *memBucket, key string) *storage.Object {
	versions := mb.objects[key]
	if len(versions) == 0 || versions[0].obj.IsDeleteMarker {
		return nil
	}
	cp := versions[0].obj
	return &cp
}

func findMemVersionIdxLocked(versions []*memObject, versionID string) int {
	for idx, v := range versions {
		if v.obj.VersionID == versionID {
			return idx
		}
	}
	return -1
}

func preflightMemWriteQuotaLocked(mb *memBucket, key string) (existingBytes int64, isNewObject bool) {
	versions := mb.objects[key]
	switch mb.bucket.VersioningStatus {
	case storage.VersioningEnabled:
		return 0, true
	case storage.VersioningSuspended:
		if idx := findMemVersionIdxLocked(versions, storage.NullVersionID); idx >= 0 {
			return versions[idx].obj.Size, false
		}
		return 0, true
	default:
		if len(versions) > 0 {
			return versions[0].obj.Size, false
		}
		return 0, true
	}
}

func planMemWriteLocked(mb *memBucket, key string) (memWritePlan, error) {
	versions := mb.objects[key]
	switch mb.bucket.VersioningStatus {
	case storage.VersioningEnabled:
		vid, err := storage.GenerateVersionID()
		if err != nil {
			return memWritePlan{}, err
		}
		return memWritePlan{
			versionID:    vid,
			replacedIdx:  -1,
			deltaObjects: 1,
		}, nil
	case storage.VersioningSuspended:
		if idx := findMemVersionIdxLocked(versions, storage.NullVersionID); idx >= 0 {
			return memWritePlan{
				versionID:    storage.NullVersionID,
				replacedIdx:  idx,
				replacedObj:  versions[idx],
				oldSize:      versions[idx].obj.Size,
				deltaObjects: 0,
			}, nil
		}
		return memWritePlan{
			versionID:    storage.NullVersionID,
			replacedIdx:  -1,
			deltaObjects: 1,
		}, nil
	default:
		if len(versions) > 0 {
			return memWritePlan{
				versionID:         storage.NullVersionID,
				replacedIdx:       0,
				replacedObj:       versions[0],
				preserveCreatedAt: true,
				oldSize:           versions[0].obj.Size,
				deltaObjects:      0,
			}, nil
		}
		return memWritePlan{
			versionID:    storage.NullVersionID,
			replacedIdx:  -1,
			deltaObjects: 1,
		}, nil
	}
}

func (b *Backend) applyMemWriteLocked(mb *memBucket, key string, plan memWritePlan, newEntry *memObject, now time.Time) {
	versions := mb.objects[key]
	if plan.replacedIdx >= 0 && plan.replacedIdx < len(versions) {
		b.releaseSegmentsLocked(versions[plan.replacedIdx].segments)
		versions = slices.Delete(versions, plan.replacedIdx, plan.replacedIdx+1)
	}
	if len(versions) > 0 && versions[0].obj.IsLatest {
		versions[0].obj.IsLatest = false
		ts := now
		versions[0].obj.NoncurrentSince = &ts
	}
	updated := make([]*memObject, 0, len(versions)+1)
	updated = append(updated, newEntry)
	updated = append(updated, versions...)
	mb.objects[key] = updated
}

func lookupMemObjectForReadLocked(mb *memBucket, key, versionID string) (*memObject, error) {
	versions := mb.objects[key]
	if versionID == "" {
		if len(versions) == 0 {
			return nil, storage.ErrNoSuchKey
		}
		latest := versions[0]
		if latest.obj.IsDeleteMarker {
			return nil, &storage.DeleteMarkerError{
				VersionID:        latest.obj.VersionID,
				LastModified:     latest.obj.UpdatedAt,
				IsLatest:         true,
				MethodNotAllowed: false,
			}
		}
		return latest, nil
	}
	idx := findMemVersionIdxLocked(versions, versionID)
	if idx < 0 {
		return nil, storage.ErrNoSuchVersion
	}
	target := versions[idx]
	if target.obj.IsDeleteMarker {
		return nil, &storage.DeleteMarkerError{
			VersionID:        target.obj.VersionID,
			LastModified:     target.obj.UpdatedAt,
			IsLatest:         target.obj.IsLatest,
			MethodNotAllowed: true,
		}
	}
	return target, nil
}

func (b *Backend) deleteMemUnversionedObjectLocked(mb *memBucket, key string) storage.DeleteObjectOutput {
	versions := mb.objects[key]
	if len(versions) == 0 {
		return storage.DeleteObjectOutput{}
	}
	target := versions[0]
	b.releaseSegmentsLocked(target.segments)
	delete(mb.objects, key)
	mb.bucket.LogicalBytes = max(mb.bucket.LogicalBytes-target.obj.Size, 0)
	mb.bucket.ObjectCount = max(mb.bucket.ObjectCount-1, 0)
	return storage.DeleteObjectOutput{Deleted: true}
}

func (b *Backend) insertMemEnabledDeleteMarkerLocked(mb *memBucket, key string, now time.Time) (storage.DeleteObjectOutput, error) {
	markerID, err := storage.GenerateVersionID()
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	versions := mb.objects[key]
	if len(versions) > 0 && versions[0].obj.IsLatest {
		versions[0].obj.IsLatest = false
		ts := now
		versions[0].obj.NoncurrentSince = &ts
	}
	b.nextObjID++
	marker := &memObject{
		obj: storage.Object{
			ID:             b.nextObjID,
			BucketID:       mb.bucket.ID,
			Key:            key,
			VersionID:      markerID,
			IsLatest:       true,
			IsDeleteMarker: true,
			Size:           0,
			ContentType:    storage.DefaultContentType,
			UserMetadata:   map[string]string{},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		tags: map[string]string{},
	}
	updated := make([]*memObject, 0, len(versions)+1)
	updated = append(updated, marker)
	updated = append(updated, versions...)
	mb.objects[key] = updated
	mb.bucket.ObjectCount++
	return storage.DeleteObjectOutput{
		VersionID:    markerID,
		DeleteMarker: true,
		Deleted:      true,
	}, nil
}

func (b *Backend) insertMemSuspendedDeleteMarkerLocked(mb *memBucket, key string, now time.Time) storage.DeleteObjectOutput {
	versions := mb.objects[key]
	var (
		replacedBytes int64
		deltaObjects  int64 = 1
	)
	if idx := findMemVersionIdxLocked(versions, storage.NullVersionID); idx >= 0 {
		old := versions[idx]
		b.releaseSegmentsLocked(old.segments)
		replacedBytes = old.obj.Size
		deltaObjects = 0
		versions = slices.Delete(versions, idx, idx+1)
	}
	if len(versions) > 0 && versions[0].obj.IsLatest {
		versions[0].obj.IsLatest = false
		ts := now
		versions[0].obj.NoncurrentSince = &ts
	}
	b.nextObjID++
	marker := &memObject{
		obj: storage.Object{
			ID:             b.nextObjID,
			BucketID:       mb.bucket.ID,
			Key:            key,
			VersionID:      storage.NullVersionID,
			IsLatest:       true,
			IsDeleteMarker: true,
			Size:           0,
			ContentType:    storage.DefaultContentType,
			UserMetadata:   map[string]string{},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		tags: map[string]string{},
	}
	updated := make([]*memObject, 0, len(versions)+1)
	updated = append(updated, marker)
	updated = append(updated, versions...)
	mb.objects[key] = updated
	mb.bucket.LogicalBytes = max(mb.bucket.LogicalBytes-replacedBytes, 0)
	mb.bucket.ObjectCount = max(mb.bucket.ObjectCount+deltaObjects, 0)
	return storage.DeleteObjectOutput{
		VersionID:    storage.NullVersionID,
		DeleteMarker: true,
		Deleted:      true,
	}
}

func (b *Backend) deleteMemObjectByVersionLocked(mb *memBucket, key, versionID string, bypassGovernance bool, now time.Time) (storage.DeleteObjectOutput, error) {
	versions := mb.objects[key]
	idx := findMemVersionIdxLocked(versions, versionID)
	if idx < 0 {
		return storage.DeleteObjectOutput{}, nil
	}
	target := versions[idx]
	if err := storage.CheckObjectDeletable(target.obj, bypassGovernance, now); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	b.releaseSegmentsLocked(target.segments)
	mb.bucket.LogicalBytes = max(mb.bucket.LogicalBytes-target.obj.Size, 0)
	mb.bucket.ObjectCount = max(mb.bucket.ObjectCount-1, 0)
	versions = slices.Delete(versions, idx, idx+1)
	if len(versions) == 0 {
		delete(mb.objects, key)
	} else {
		if idx == 0 {
			versions[0].obj.IsLatest = true
			versions[0].obj.NoncurrentSince = nil
		}
		mb.objects[key] = versions
	}
	return storage.DeleteObjectOutput{
		VersionID:    target.obj.VersionID,
		DeleteMarker: target.obj.IsDeleteMarker,
		Deleted:      true,
	}, nil
}

func validateKey(key string) error {
	if key == "" || !utf8.ValidString(key) || strings.ContainsRune(key, '\x00') {
		return storage.ErrInvalidKey
	}
	return nil
}

func bucketFromRow(row bucketRow) (storage.Bucket, error) {
	var cors string
	if row.CORSRules != nil {
		cors = *row.CORSRules
	}
	var lifecycle string
	if row.LifecycleJSON != nil {
		lifecycle = *row.LifecycleJSON
	}
	versioning := row.VersioningStatus
	if versioning == "" {
		versioning = storage.VersioningUnversioned
	}
	var defaultSSE string
	if row.DefaultSSEAlgorithm != nil {
		defaultSSE = *row.DefaultSSEAlgorithm
	}
	pab, err := storage.DecodePublicAccessBlockJSON(row.PublicAccessBlockConfig)
	if err != nil {
		return storage.Bucket{}, fmt.Errorf("decode public_access_block_config for bucket %q: %w", row.Name, err)
	}
	websiteCfg, err := storage.DecodeWebsiteConfigJSON(row.WebsiteConfig)
	if err != nil {
		return storage.Bucket{}, fmt.Errorf("decode website_config for bucket %q: %w", row.Name, err)
	}
	return storage.Bucket{
		ID:                  row.ID,
		Name:                row.Name,
		StorageType:         storage.StorageType(row.StorageType),
		OwnerID:             cloneInt64Ptr(row.OwnerID),
		AnonymousAccess:     storage.AnonymousAccess(row.AnonymousAccess),
		CORSRules:           cors,
		VersioningStatus:    versioning,
		ObjectLockEnabled:   row.ObjectLockEnabled,
		ObjectLockDefault:   storage.ObjectLockDefaultFromColumns(row.ObjectLockDefaultMode, row.ObjectLockDefaultDays, row.ObjectLockDefaultYears),
		DefaultSSEAlgorithm: defaultSSE,
		PublicAccessBlock:   pab,
		WebsiteConfig:       websiteCfg,
		NotificationConfig:  row.NotificationConfig,
		LifecycleJSON:       lifecycle,
		MaxBytes:            row.MaxBytes,
		MaxObjects:          row.MaxObjects,
		LogicalBytes:        0,
		ObjectCount:         0,
		DirtyScan:           row.DirtyScan,
		CreatedAt:           row.CreatedAt,
		UpdatedAt:           row.UpdatedAt,
	}, nil
}

func sliceSegments(segs []memSegment, rangeStart, rangeLen int64) []memSegment {
	if rangeLen <= 0 {
		return nil
	}
	rangeEnd := rangeStart + rangeLen
	var out []memSegment
	var curOffset int64

	for _, seg := range segs {
		segEnd := curOffset + seg.size
		if seg.size > 0 && segEnd > rangeStart && curOffset < rangeEnd {
			ovStart := max(rangeStart, curOffset)
			ovEnd := min(rangeEnd, segEnd)
			out = append(out, memSegment{
				blob:       seg.blob,
				blobOffset: seg.blobOffset + (ovStart - curOffset),
				size:       ovEnd - ovStart,
			})
		}
		curOffset = segEnd
		if curOffset >= rangeEnd {
			break
		}
	}
	return out
}

func (b *Backend) computeCopyPartETag(srcETag string, hasRange bool, segs []memSegment) (string, error) {
	if !hasRange && !strings.Contains(srcETag, "-") {
		return storage.NormalizeETag(srcETag), nil
	}
	h := md5.New() // #nosec G401 -- S3 UploadPartCopy ETag requires MD5 of copied payload
	rc := b.newMemReader(segs, nil)
	defer func() { _ = rc.Close() }()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (b *Backend) computeSegmentsChecksum(alg storage.ChecksumAlgorithm, segs []memSegment) (string, error) {
	h, err := storage.NewChecksumHash(alg)
	if err != nil {
		return "", err
	}
	rc := b.newMemReader(segs, nil)
	defer func() { _ = rc.Close() }()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

func (b *Backend) resolveMemCopyChecksumAndParts(srcObj *memObject, reqAlg storage.ChecksumAlgorithm) (storage.ChecksumValues, []storage.ObjectPart, error) {
	if !reqAlg.Valid() {
		return srcObj.obj.Checksum, slices.Clone(srcObj.parts), nil
	}
	if srcObj.obj.Checksum.Algorithm == reqAlg && srcObj.obj.Checksum.Type == storage.ChecksumTypeFullObject && srcObj.obj.Checksum.Value != "" {
		return srcObj.obj.Checksum, slices.Clone(srcObj.parts), nil
	}
	csVal, err := b.computeSegmentsChecksum(reqAlg, srcObj.segments)
	if err != nil {
		return storage.ChecksumValues{}, nil, err
	}
	var dstParts []storage.ObjectPart
	if srcObj.obj.Checksum.Algorithm == reqAlg {
		dstParts = slices.Clone(srcObj.parts)
	}
	return storage.ChecksumValues{
		Algorithm: reqAlg,
		Type:      storage.ChecksumTypeFullObject,
		Value:     csVal,
	}, dstParts, nil
}

func validateMemCompletePartsLocked(
	up *memUpload,
	in storage.CompleteMultipartUploadInput,
) ([]*memPart, int64, int, string, storage.ChecksumValues, error) {
	if len(in.Parts) == 0 {
		return nil, 0, 0, "", storage.ChecksumValues{}, fmt.Errorf("%w: at least one part is required", storage.ErrInvalidPart)
	}

	prevNum := 0
	partETags := make([]string, 0, len(in.Parts))
	chosen := make([]*memPart, 0, len(in.Parts))
	var newSize int64
	totalSegs := 0

	for _, cp := range in.Parts {
		if cp.PartNumber < 1 || cp.PartNumber > storage.MaxMultipartPartNumber {
			return nil, 0, 0, "", storage.ChecksumValues{}, fmt.Errorf("%w: part number %d out of range", storage.ErrInvalidPart, cp.PartNumber)
		}
		if cp.PartNumber <= prevNum {
			return nil, 0, 0, "", storage.ChecksumValues{}, storage.ErrInvalidPartOrder
		}
		prevNum = cp.PartNumber

		mp, ok := up.parts[cp.PartNumber]
		if !ok {
			return nil, 0, 0, "", storage.ChecksumValues{}, fmt.Errorf("%w: part %d not uploaded", storage.ErrInvalidPart, cp.PartNumber)
		}
		if storage.NormalizeETag(cp.ETag) != storage.NormalizeETag(mp.part.ETag) {
			return nil, 0, 0, "", storage.ChecksumValues{}, fmt.Errorf("%w: part %d ETag mismatch", storage.ErrInvalidPart, cp.PartNumber)
		}

		partETags = append(partETags, mp.part.ETag)
		chosen = append(chosen, mp)
		newSize += mp.part.Size
		totalSegs += len(mp.segments)
	}
	for i := range len(chosen) - 1 {
		if chosen[i].part.Size < storage.MinMultipartPartSize {
			return nil, 0, 0, "", storage.ChecksumValues{}, storage.ErrEntityTooSmall
		}
	}

	etag, err := storage.ComputeMultipartETag(partETags)
	if err != nil {
		return nil, 0, 0, "", storage.ChecksumValues{}, err
	}

	storedSummaries := make([]storage.StoredPartSummary, len(chosen))
	for i, mp := range chosen {
		storedSummaries[i] = storage.StoredPartSummary{
			PartNumber:    mp.part.PartNumber,
			Size:          mp.part.Size,
			ChecksumValue: mp.part.Checksum.Value,
		}
	}
	finalChecksum, err := storage.ResolveCompleteMultipartChecksum(
		up.upload.ChecksumAlgorithm,
		up.upload.ChecksumType,
		in.Parts,
		storedSummaries,
		in,
	)
	if err != nil {
		return nil, 0, 0, "", storage.ChecksumValues{}, err
	}
	return chosen, newSize, totalSegs, etag, finalChecksum, nil
}

func filterPersistedPartChecksum(uploadAlg storage.ChecksumAlgorithm, computed storage.ChecksumValues) storage.ChecksumValues {
	if uploadAlg.Valid() && computed.Algorithm == uploadAlg {
		return storage.ChecksumValues{
			Algorithm: uploadAlg,
			Value:     computed.Value,
		}
	}
	return storage.ChecksumValues{}
}

func (b *Backend) resolveMemCopyPartChecksum(
	uploadAlg storage.ChecksumAlgorithm,
	srcObj *memObject,
	hasRange bool,
	partSegs []memSegment,
) (storage.ChecksumValues, error) {
	if !uploadAlg.Valid() {
		return storage.ChecksumValues{}, nil
	}
	if !hasRange &&
		srcObj.obj.Checksum.Algorithm == uploadAlg &&
		srcObj.obj.Checksum.Type == storage.ChecksumTypeFullObject &&
		srcObj.obj.Checksum.Value != "" {
		return storage.ChecksumValues{
			Algorithm: uploadAlg,
			Value:     srcObj.obj.Checksum.Value,
		}, nil
	}
	csVal, err := b.computeSegmentsChecksum(uploadAlg, partSegs)
	if err != nil {
		return storage.ChecksumValues{}, err
	}
	return storage.ChecksumValues{
		Algorithm: uploadAlg,
		Value:     csVal,
	}, nil
}

func buildMemObjectParts(chosen []*memPart, uploadAlg storage.ChecksumAlgorithm) []storage.ObjectPart {
	objParts := make([]storage.ObjectPart, len(chosen))
	var partOffset int64
	for i, mp := range chosen {
		var csVal string
		if uploadAlg.Valid() {
			csVal = mp.part.Checksum.Value
		}
		objParts[i] = storage.ObjectPart{
			PartNumber:    i + 1,
			ByteOffset:    partOffset,
			Size:          mp.part.Size,
			ETag:          mp.part.ETag,
			ChecksumValue: csVal,
		}
		partOffset += mp.part.Size
	}
	return objParts
}

func generateUploadID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate upload id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func cloneBucket(bkt storage.Bucket) storage.Bucket {
	bkt.OwnerID = cloneInt64Ptr(bkt.OwnerID)
	bkt.ObjectLockDefault = storage.CloneObjectLockDefault(bkt.ObjectLockDefault)
	bkt.PublicAccessBlock = bkt.PublicAccessBlock.Clone()
	bkt.WebsiteConfig = bkt.WebsiteConfig.Clone()
	return bkt
}

func cloneObject(obj storage.Object) storage.Object {
	obj.NoncurrentSince = cloneTimePtr(obj.NoncurrentSince)
	obj.SHA256 = cloneStringPtr(obj.SHA256)
	obj.FileMtimeNs = cloneInt64Ptr(obj.FileMtimeNs)
	obj.CorruptedAt = cloneTimePtr(obj.CorruptedAt)
	obj.LastVerifiedAt = cloneTimePtr(obj.LastVerifiedAt)
	obj.UserMetadata = cloneMap(obj.UserMetadata)
	obj.Retention = storage.CloneObjectRetention(obj.Retention)
	if obj.PartRange != nil {
		pr := *obj.PartRange
		obj.PartRange = &pr
	}
	return obj
}

func cloneMultipartUpload(up storage.MultipartUpload) storage.MultipartUpload {
	up.UserMetadata = cloneMap(up.UserMetadata)
	up.Tags = cloneMap(up.Tags)
	up.Retention = storage.CloneObjectRetention(up.Retention)
	return up
}

func cloneMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return map[string]string{}
	}
	return maps.Clone(m)
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

type memReader struct {
	b           *Backend
	segs        []memSegment
	customerKey []byte
	idx         int
	cur         io.ReadCloser
	closed      bool
}

func (b *Backend) newMemReader(segs []memSegment, customerKey []byte) *memReader {
	var keyCopy []byte
	if len(customerKey) > 0 {
		keyCopy = make([]byte, len(customerKey))
		copy(keyCopy, customerKey)
	}
	return &memReader{
		b:           b,
		segs:        segs,
		customerKey: keyCopy,
	}
}

func (b *Backend) openMemSegmentRange(seg memSegment, customerKey []byte) (io.ReadCloser, error) {
	if seg.size <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if seg.blob.encoding != sse.EncodingAES256GCMv1 {
		return io.NopCloser(bytes.NewReader(seg.blob.data[seg.blobOffset : seg.blobOffset+seg.size])), nil
	}

	hasWrappedDEK := strings.TrimSpace(seg.blob.wrappedDEK) != ""
	hasCustomerMD5 := strings.TrimSpace(seg.blob.sseCustomerKeyMD5) != ""
	if hasWrappedDEK == hasCustomerMD5 {
		if hasWrappedDEK {
			return nil, fmt.Errorf("%w: encrypted memory blob has conflicting SSE-S3 and SSE-C metadata", storage.ErrCorruptedObject)
		}
		return nil, fmt.Errorf("%w: encrypted memory blob missing wrapped_dek and sse_customer_key_md5", storage.ErrCorruptedObject)
	}

	var key []byte
	if hasWrappedDEK {
		if b.keyRing == nil || !b.keyRing.CanEncrypt() {
			return nil, fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
		dek, _, err := b.keyRing.UnwrapDEK(seg.blob.wrappedDEK, seg.blob.noncePrefix)
		if err != nil {
			return nil, fmt.Errorf("%w: unwrap DEK: %w", storage.ErrCorruptedObject, err)
		}
		defer clear(dek)
		key = dek
	} else {
		if len(customerKey) == 0 {
			return nil, storage.ErrSSECustomerKeyMissing
		}
		canonicalMD5, err := storage.ValidateCustomerKeyMaterial(sse.AlgorithmAES256, customerKey, "")
		if err != nil || !sse.VerifyCustomerKeyMD5(seg.blob.sseCustomerKeyMD5, canonicalMD5) {
			return nil, storage.ErrSSECustomerKeyMismatch
		}
		key = make([]byte, len(customerKey))
		copy(key, customerKey)
		defer clear(key)
	}

	rr, err := sse.NewRangeReader(
		bytes.NewReader(seg.blob.data),
		seg.blob.size,
		seg.blob.storedSize,
		key,
		seg.blob.noncePrefix,
		seg.blob.chunkSize,
		seg.blobOffset,
		seg.size,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: open encrypted memory blob: %w", storage.ErrCorruptedObject, err)
	}
	return rr, nil
}

func (r *memReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}

	for {
		if r.cur == nil {
			for r.idx < len(r.segs) && r.segs[r.idx].size == 0 {
				r.idx++
			}
			if r.idx >= len(r.segs) {
				clear(r.customerKey)
				r.customerKey = nil
				return 0, io.EOF
			}
			rc, err := r.b.openMemSegmentRange(r.segs[r.idx], r.customerKey)
			if err != nil {
				return 0, err
			}
			r.cur = rc
		}

		n, err := r.cur.Read(p)
		if err == io.EOF {
			closeErr := r.cur.Close()
			r.cur = nil
			r.idx++
			if closeErr != nil {
				return n, closeErr
			}
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (r *memReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	var err error
	if r.cur != nil {
		err = r.cur.Close()
		r.cur = nil
	}
	clear(r.customerKey)
	r.customerKey = nil
	r.segs = nil
	return err
}

func nowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}

func lookupActiveUploadLocked(mb *memBucket, uploadID, key string, now time.Time) (*memUpload, error) {
	up, ok := mb.uploads[uploadID]
	if !ok || up.upload.Key != key {
		return nil, storage.ErrNoSuchUpload
	}
	if !up.upload.ExpiresAt.IsZero() && !now.Before(up.upload.ExpiresAt) {
		return nil, storage.ErrNoSuchUpload
	}
	return up, nil
}

func verifyMemoryChecksum(validator *storage.ChecksumValidator, data, md5Sum, sha256Sum []byte, fullObject bool) (storage.ChecksumValues, error) {
	if w := validator.Writer(); w != nil {
		_, _ = w.Write(data)
	}
	vals, err := validator.Verify(md5Sum, sha256Sum)
	if err != nil {
		return storage.ChecksumValues{}, err
	}
	if fullObject && vals.Algorithm.Valid() {
		vals.Type = storage.ChecksumTypeFullObject
	}
	return vals, nil
}
