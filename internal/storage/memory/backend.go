package memory

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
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
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

const defaultMultipartTTL = 7 * 24 * time.Hour

// Backend implements storage.Backend purely in RAM, optionally persisting only bucket
// definitions to SQLite when constructed with a non-nil WriterGate.
type Backend struct {
	gate         *sqlitex.WriterGate
	qm           *quota.Manager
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
	objects  map[string]*memObject
	uploads  map[string]*memUpload
}

type memBlob struct {
	sha256   string
	data     []byte
	size     int64
	refCount int64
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
	ID               int64     `db:"id"`
	Name             string    `db:"name"`
	StorageType      string    `db:"storage_type"`
	OwnerID          *int64    `db:"owner_id"`
	AnonymousAccess  string    `db:"anonymous_access"`
	CORSRules        *string   `db:"cors_rules"`
	VersioningStatus string    `db:"versioning_status"`
	TagsJSON         string    `db:"tags_json"`
	LifecycleJSON    *string   `db:"lifecycle_json"`
	MaxBytes         int64     `db:"max_bytes"`
	MaxObjects       int64     `db:"max_objects"`
	LogicalBytes     int64     `db:"logical_bytes"`
	ObjectCount      int64     `db:"object_count"`
	DirtyScan        bool      `db:"dirty_scan"`
	CreatedAt        time.Time `db:"created_at"`
	UpdatedAt        time.Time `db:"updated_at"`
}

// New constructs a MemoryBackend. If gate is nil, buckets are kept solely in RAM;
// if qm is nil, a default unlimited quota.Manager is used.
func New(gate *sqlitex.WriterGate, qm *quota.Manager) *Backend {
	return NewWithTTL(gate, qm, defaultMultipartTTL)
}

// NewWithTTL constructs a MemoryBackend with an explicit multipart upload TTL.
func NewWithTTL(gate *sqlitex.WriterGate, qm *quota.Manager, multipartTTL time.Duration) *Backend {
	if qm == nil {
		qm = quota.NewManager(quota.Config{})
	}
	if multipartTTL <= 0 {
		multipartTTL = defaultMultipartTTL
	}
	return &Backend{
		gate:         gate,
		qm:           qm,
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

	now := time.Now().UTC()
	var bucketID int64

	if b.gate != nil {
		var corsPtr *string
		if in.CORSRules != "" {
			cors := in.CORSRules
			corsPtr = &cors
		}
		id, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (int64, error) {
			return db.Table("buckets").InsertGetID(txCtx, db.Values{
				"name":             in.Name,
				"storage_type":     string(storage.StorageMemory),
				"owner_id":         in.OwnerID,
				"anonymous_access": string(access),
				"cors_rules":       corsPtr,
				"max_bytes":        in.MaxBytes,
				"max_objects":      in.MaxObjects,
				"logical_bytes":    int64(0),
				"object_count":     int64(0),
				"dirty_scan":       false,
				"created_at":       now,
				"updated_at":       now,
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
		ID:               bucketID,
		Name:             in.Name,
		StorageType:      storage.StorageMemory,
		OwnerID:          cloneInt64Ptr(in.OwnerID),
		AnonymousAccess:  access,
		CORSRules:        in.CORSRules,
		VersioningStatus: storage.VersioningUnversioned,
		MaxBytes:         in.MaxBytes,
		MaxObjects:       in.MaxObjects,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	b.buckets[in.Name] = &memBucket{
		bucket:  bkt,
		tags:    map[string]string{},
		objects: make(map[string]*memObject),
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

		b.mu.Lock()
		defer b.mu.Unlock()

		hydrated := bucketFromRow(row)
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
			objects: make(map[string]*memObject),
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
			       versioning_status, tags_json, lifecycle_json,
			       max_bytes, max_objects, logical_bytes, object_count, dirty_scan,
			       created_at, updated_at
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
	applyBucketUpdateLocked(mb, in, now)
	return cloneBucket(mb.bucket), nil
}

func (b *Backend) persistBucketUpdate(ctx context.Context, in storage.UpdateBucketInput, now time.Time) error {
	return b.gate.Write(ctx, func(txCtx context.Context) error {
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

// PutObject streams and commits an immutable object into RAM under QuotaManager reservations.
func (b *Backend) PutObject(ctx context.Context, in storage.PutObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.Key); err != nil {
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
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.Object{}, err
	}
	tags := cloneMap(in.Tags)

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.Object{}, err
	}

	b.mu.Lock()
	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		b.mu.Unlock()
		return storage.Object{}, storage.ErrNoSuchBucket
	}
	bucketID := mb.bucket.ID
	existingObj, objExists := mb.objects[in.Key]
	var existingMeta *storage.Object
	var existingBytes int64
	if objExists {
		cp := existingObj.obj
		existingMeta = &cp
		existingBytes = existingObj.obj.Size
	}
	precondErr := storage.EvaluatePreconditions(existingMeta, in.Preconditions, true)
	b.mu.Unlock()

	if precondErr != nil {
		return storage.Object{}, precondErr
	}

	res, err := b.qm.Reserve(ctx, quota.ReserveRequest{
		BucketID:      bucketID,
		StorageType:   storage.StorageMemory,
		ContentLength: in.ContentLength,
		ExistingBytes: existingBytes,
		IsNewObject:   !objExists,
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
		return storage.Object{}, fmt.Errorf("%w: content length mismatch (got %d, want %d)", storage.ErrInvalidArgument, len(data), in.ContentLength)
	}
	if len(data) == 0 {
		data = nil
	}

	sum256 := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum256[:])
	sumMD5 := md5.Sum(data) // #nosec G401 -- S3 ETag requires MD5
	etag := hex.EncodeToString(sumMD5[:])
	checksumVals, err := verifyMemoryChecksum(validator, data, sumMD5[:], sum256[:])
	if err != nil {
		return storage.Object{}, err
	}
	newSize := int64(len(data))

	var committed storage.Object
	err = b.qm.Commit(ctx, res, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()

		bkt, ok := b.buckets[in.Bucket]
		if !ok || bkt.deleting {
			return storage.ErrNoSuchBucket
		}

		cur, curExists := bkt.objects[in.Key]
		var curMeta *storage.Object
		if curExists {
			curMeta = &cur.obj
		}
		if err := storage.EvaluatePreconditions(curMeta, in.Preconditions, true); err != nil {
			return err
		}

		if !curExists && bkt.bucket.MaxObjects > 0 && bkt.bucket.ObjectCount+1 > bkt.bucket.MaxObjects {
			return storage.ErrQuotaExceeded
		}

		var oldSize int64
		if curExists {
			oldSize = cur.obj.Size
		}
		if bkt.bucket.MaxBytes > 0 && bkt.bucket.LogicalBytes-oldSize+newSize > bkt.bucket.MaxBytes {
			return storage.ErrQuotaExceeded
		}

		blob := b.acquireBlobLocked(shaHex, data, newSize)
		if curExists {
			b.releaseSegmentsLocked(cur.segments)
		}

		now := time.Now().UTC()
		b.nextObjID++
		shaCopy := shaHex
		createdAt := now
		if curExists {
			createdAt = cur.obj.CreatedAt
		}
		obj := storage.Object{
			ID:                 b.nextObjID,
			BucketID:           bkt.bucket.ID,
			Key:                in.Key,
			VersionID:          "null",
			IsLatest:           true,
			Size:               newSize,
			ETag:               etag,
			SHA256:             &shaCopy,
			ContentType:        contentType,
			CacheControl:       in.CacheControl,
			ContentDisposition: in.ContentDisposition,
			ContentEncoding:    in.ContentEncoding,
			ContentLanguage:    in.ContentLanguage,
			Expires:            in.Expires,
			UserMetadata:       cloneMap(userMeta),
			TagCount:           len(tags),
			CreatedAt:          createdAt,
			UpdatedAt:          now,
		}
		bkt.objects[in.Key] = &memObject{
			obj:      obj,
			tags:     cloneMap(tags),
			segments: []memSegment{{blob: blob, blobOffset: 0, size: newSize}},
		}
		bkt.bucket.LogicalBytes = bkt.bucket.LogicalBytes - oldSize + newSize
		if !curExists {
			bkt.bucket.ObjectCount++
		}
		committed = cloneObject(obj)
		return nil
	})
	if err != nil {
		return storage.Object{}, err
	}
	committed.Checksum = checksumVals
	return committed, nil
}

// GetObject retrieves object metadata and a zero-copy range reader without locking during reads.
func (b *Backend) GetObject(ctx context.Context, in storage.GetObjectInput) (storage.GetObjectOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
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
	mo, objExists := mb.objects[in.Key]
	if !objExists {
		return storage.GetObjectOutput{}, storage.ErrNoSuchKey
	}
	if err := storage.EvaluatePreconditions(&mo.obj, in.Preconditions, false); err != nil {
		return storage.GetObjectOutput{}, err
	}

	if in.Range != nil {
		resolved, err := in.Range.Resolve(mo.obj.Size)
		if err != nil {
			return storage.GetObjectOutput{}, err
		}
		segs := sliceSegments(mo.segments, resolved.Start, resolved.Length)
		return storage.GetObjectOutput{
			Object:       cloneObject(mo.obj),
			Body:         newMemReader(segs),
			ContentRange: &resolved,
			StatusCode:   http.StatusPartialContent,
		}, nil
	}

	return storage.GetObjectOutput{
		Object:     cloneObject(mo.obj),
		Body:       newMemReader(slices.Clone(mo.segments)),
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

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.Object{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.Object{}, storage.ErrNoSuchBucket
	}
	mo, objExists := mb.objects[in.Key]
	if !objExists {
		return storage.Object{}, storage.ErrNoSuchKey
	}
	if err := storage.EvaluatePreconditions(&mo.obj, in.Preconditions, false); err != nil {
		return storage.Object{}, err
	}
	return cloneObject(mo.obj), nil
}

// DeleteObject removes a key idempotently and releases unreferenced blobs.
func (b *Backend) DeleteObject(ctx context.Context, in storage.DeleteObjectInput) error {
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
	mo, objExists := mb.objects[in.Key]
	if !objExists {
		return nil
	}

	b.releaseSegmentsLocked(mo.segments)
	delete(mb.objects, in.Key)
	mb.bucket.LogicalBytes -= mo.obj.Size
	mb.bucket.ObjectCount--
	return nil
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
		out.Contents = append(out.Contents, cloneObject(mb.objects[k].obj))
		out.KeyCount++
		lastEmittedKey = k
	}

	return out, nil
}

func collectSortedKeysAfter(objs map[string]*memObject, prefix, marker string) []string {
	keys := make([]string, 0, len(objs))
	for k := range objs {
		if strings.HasPrefix(k, prefix) && k > marker {
			keys = append(keys, k)
		}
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
	if in.SourceVersionID != "" && in.SourceVersionID != "null" {
		return storage.Object{}, fmt.Errorf("%w: versioning is not supported", storage.ErrInvalidArgument)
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

	var committed storage.Object
	err = b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()

		srcBucket, srcOK := b.buckets[in.SourceBucket]
		if !srcOK || srcBucket.deleting {
			return storage.ErrNoSuchBucket
		}
		dstBucket, dstOK := b.buckets[in.DestBucket]
		if !dstOK || dstBucket.deleting {
			return storage.ErrNoSuchBucket
		}

		srcObj, srcExists := srcBucket.objects[in.SourceKey]
		if !srcExists {
			return storage.ErrNoSuchKey
		}
		if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
			return err
		}

		dstObj, dstExists := dstBucket.objects[in.DestKey]
		var dstMeta *storage.Object
		if dstExists {
			dstMeta = &dstObj.obj
		}
		if err := storage.EvaluatePreconditions(dstMeta, in.DestPreconditions, true); err != nil {
			return err
		}

		if !dstExists && dstBucket.bucket.MaxObjects > 0 && dstBucket.bucket.ObjectCount+1 > dstBucket.bucket.MaxObjects {
			return storage.ErrQuotaExceeded
		}

		var oldDstSize int64
		if dstExists {
			oldDstSize = dstObj.obj.Size
		}
		if dstBucket.bucket.MaxBytes > 0 && dstBucket.bucket.LogicalBytes-oldDstSize+srcObj.obj.Size > dstBucket.bucket.MaxBytes {
			return storage.ErrQuotaExceeded
		}

		newSegs := slices.Clone(srcObj.segments)
		for _, seg := range newSegs {
			seg.blob.refCount++
		}
		if dstExists {
			b.releaseSegmentsLocked(dstObj.segments)
		}

		now := time.Now().UTC()
		b.nextObjID++
		ct := srcObj.obj.ContentType
		cc := srcObj.obj.CacheControl
		cd := srcObj.obj.ContentDisposition
		ce := srcObj.obj.ContentEncoding
		cl := srcObj.obj.ContentLanguage
		exp := srcObj.obj.Expires
		um := cloneMap(srcObj.obj.UserMetadata)
		if in.ReplaceMetadata {
			ct = contentType
			cc = in.CacheControl
			cd = in.ContentDisposition
			ce = in.ContentEncoding
			cl = in.ContentLanguage
			exp = in.Expires
			um = cloneMap(userMeta)
		}
		newTags := cloneMap(srcObj.tags)
		if replaceTags {
			newTags = cloneMap(replaceTagMap)
		}

		newObj := storage.Object{
			ID:                 b.nextObjID,
			BucketID:           dstBucket.bucket.ID,
			Key:                in.DestKey,
			VersionID:          "null",
			IsLatest:           true,
			Size:               srcObj.obj.Size,
			ETag:               srcObj.obj.ETag,
			SHA256:             cloneStringPtr(srcObj.obj.SHA256),
			ContentType:        ct,
			CacheControl:       cc,
			ContentDisposition: cd,
			ContentEncoding:    ce,
			ContentLanguage:    cl,
			Expires:            exp,
			UserMetadata:       um,
			TagCount:           len(newTags),
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		dstBucket.objects[in.DestKey] = &memObject{
			obj:      newObj,
			tags:     newTags,
			segments: newSegs,
		}
		dstBucket.bucket.LogicalBytes = dstBucket.bucket.LogicalBytes - oldDstSize + srcObj.obj.Size
		if !dstExists {
			dstBucket.bucket.ObjectCount++
		}
		committed = cloneObject(newObj)
		return nil
	})
	if err != nil {
		return storage.Object{}, err
	}
	return committed, nil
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

		srcObj, srcExists := mb.objects[in.SourceKey]
		if !srcExists {
			return storage.ErrNoSuchKey
		}
		if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
			return err
		}

		dstObj, dstExists := mb.objects[in.DestKey]
		var dstMeta *storage.Object
		if dstExists {
			dstMeta = &dstObj.obj
		}
		if err := storage.EvaluatePreconditions(dstMeta, in.DestPreconditions, true); err != nil {
			return err
		}

		if in.SourceKey == in.DestKey {
			result = cloneObject(srcObj.obj)
			return nil
		}

		if dstExists {
			b.releaseSegmentsLocked(dstObj.segments)
			mb.bucket.LogicalBytes -= dstObj.obj.Size
			mb.bucket.ObjectCount--
		}

		delete(mb.objects, in.SourceKey)
		srcObj.obj.Key = in.DestKey
		srcObj.obj.UpdatedAt = time.Now().UTC()
		mb.objects[in.DestKey] = srcObj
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

	contentType := storage.NormalizeContentType(in.ContentType)
	userMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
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
	b.nextUploadID++
	up := &memUpload{
		upload: storage.MultipartUpload{
			ID:                 b.nextUploadID,
			UploadID:           uploadID,
			BucketID:           mb.bucket.ID,
			Bucket:             in.Bucket,
			Key:                in.Key,
			ContentType:        contentType,
			CacheControl:       in.CacheControl,
			ContentDisposition: in.ContentDisposition,
			ContentEncoding:    in.ContentEncoding,
			ContentLanguage:    in.ContentLanguage,
			Expires:            in.Expires,
			UserMetadata:       cloneMap(userMeta),
			Tags:               cloneMap(in.Tags),
			ExpiresAt:          now.Add(b.multipartTTL),
			CreatedAt:          now,
			UpdatedAt:          now,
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
	validator, err := storage.NewChecksumValidator(in.Checksum)
	if err != nil {
		return storage.MultipartPart{}, err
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
	var existingPartBytes int64
	if oldPart, ok := up.parts[in.PartNumber]; ok {
		existingPartBytes = oldPart.part.Size
	}
	b.mu.Unlock()

	res, err := b.qm.Reserve(ctx, quota.ReserveRequest{
		BucketID:      bucketID,
		StorageType:   storage.StorageMemory,
		ContentLength: in.ContentLength,
		ExistingBytes: existingPartBytes,
		IsNewObject:   false,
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
		return storage.MultipartPart{}, fmt.Errorf("%w: part size mismatch (got %d, want %d)", storage.ErrInvalidArgument, len(data), in.ContentLength)
	}
	if len(data) == 0 {
		data = nil
	}

	sum256 := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum256[:])
	sumMD5 := md5.Sum(data) // #nosec G401 -- S3 part ETag requires MD5
	etag := hex.EncodeToString(sumMD5[:])
	checksumVals, err := verifyMemoryChecksum(validator, data, sumMD5[:], sum256[:])
	if err != nil {
		return storage.MultipartPart{}, err
	}
	newSize := int64(len(data))

	var committed storage.MultipartPart
	err = b.qm.Commit(ctx, res, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()

		bkt, ok := b.buckets[in.Bucket]
		if !ok || bkt.deleting {
			return storage.ErrNoSuchBucket
		}
		curUp, upErr := lookupActiveUploadLocked(bkt, in.UploadID, in.Key, nowUTC(ctx))
		if upErr != nil {
			return upErr
		}

		oldPart, hadPart := curUp.parts[in.PartNumber]
		var oldPartSize int64
		if hadPart {
			oldPartSize = oldPart.part.Size
		}
		if bkt.bucket.MaxBytes > 0 && bkt.bucket.LogicalBytes-oldPartSize+newSize > bkt.bucket.MaxBytes {
			return storage.ErrQuotaExceeded
		}

		blob := b.acquireBlobLocked(shaHex, data, newSize)
		if hadPart {
			b.releaseSegmentsLocked(oldPart.segments)
		}

		now := time.Now().UTC()
		b.nextPartID++
		part := storage.MultipartPart{
			ID:                b.nextPartID,
			MultipartUploadID: curUp.upload.ID,
			PartNumber:        in.PartNumber,
			Size:              newSize,
			ETag:              etag,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		curUp.parts[in.PartNumber] = &memPart{
			part:     part,
			segments: []memSegment{{blob: blob, blobOffset: 0, size: newSize}},
		}
		curUp.upload.StagedBytes = curUp.upload.StagedBytes - oldPartSize + newSize
		curUp.upload.UpdatedAt = now
		bkt.bucket.LogicalBytes = bkt.bucket.LogicalBytes - oldPartSize + newSize
		committed = part
		return nil
	})
	if err != nil {
		return storage.MultipartPart{}, err
	}
	committed.Checksum = checksumVals
	return committed, nil
}

// UploadPartCopy creates a multipart part by slicing and refcounting existing memSegments zero-copy.
func (b *Backend) UploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	if err := ctx.Err(); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.SourceVersionID != "" && in.SourceVersionID != "null" {
		return storage.MultipartPart{}, fmt.Errorf("%w: versioning is not supported", storage.ErrInvalidArgument)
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

	var committed storage.MultipartPart
	err := b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()

		srcBucket, srcOK := b.buckets[in.SourceBucket]
		if !srcOK || srcBucket.deleting {
			return storage.ErrNoSuchBucket
		}
		dstBucket, dstOK := b.buckets[in.DestBucket]
		if !dstOK || dstBucket.deleting {
			return storage.ErrNoSuchBucket
		}

		up, upErr := lookupActiveUploadLocked(dstBucket, in.UploadID, in.DestKey, nowUTC(ctx))
		if upErr != nil {
			return upErr
		}

		srcObj, srcExists := srcBucket.objects[in.SourceKey]
		if !srcExists {
			return storage.ErrNoSuchKey
		}
		if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
			return err
		}

		var rangeStart, rangeLen int64
		if in.CopySourceRange != nil {
			resolved, err := in.CopySourceRange.ResolveCopyRange(srcObj.obj.Size)
			if err != nil {
				return err
			}
			rangeStart = resolved.Start
			rangeLen = resolved.Length
		} else {
			rangeStart = 0
			rangeLen = srcObj.obj.Size
		}

		oldPart, hadPart := up.parts[in.PartNumber]
		var oldPartSize int64
		if hadPart {
			oldPartSize = oldPart.part.Size
		}
		if dstBucket.bucket.MaxBytes > 0 && dstBucket.bucket.LogicalBytes-oldPartSize+rangeLen > dstBucket.bucket.MaxBytes {
			return storage.ErrQuotaExceeded
		}

		var partSegs []memSegment
		if srcObj.obj.Size == 0 {
			emptyBlob := b.acquireBlobLocked(storage.EmptySHA256, nil, 0)
			partSegs = []memSegment{{blob: emptyBlob, blobOffset: 0, size: 0}}
		} else {
			partSegs = sliceSegments(srcObj.segments, rangeStart, rangeLen)
			for _, seg := range partSegs {
				seg.blob.refCount++
			}
		}

		if hadPart {
			b.releaseSegmentsLocked(oldPart.segments)
		}

		etag := computeCopyPartETag(srcObj.obj.ETag, in.CopySourceRange != nil, partSegs)

		now := time.Now().UTC()
		b.nextPartID++
		part := storage.MultipartPart{
			ID:                b.nextPartID,
			MultipartUploadID: up.upload.ID,
			PartNumber:        in.PartNumber,
			Size:              rangeLen,
			ETag:              etag,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		up.parts[in.PartNumber] = &memPart{
			part:     part,
			segments: partSegs,
		}
		up.upload.StagedBytes = up.upload.StagedBytes - oldPartSize + rangeLen
		up.upload.UpdatedAt = now
		dstBucket.bucket.LogicalBytes = dstBucket.bucket.LogicalBytes - oldPartSize + rangeLen
		committed = part
		return nil
	})
	if err != nil {
		return storage.MultipartPart{}, err
	}
	return committed, nil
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

		if len(in.Parts) == 0 {
			return fmt.Errorf("%w: at least one part is required", storage.ErrInvalidPart)
		}

		prevNum := 0
		partETags := make([]string, 0, len(in.Parts))
		chosen := make([]*memPart, 0, len(in.Parts))
		var newSize int64
		totalSegs := 0

		for _, cp := range in.Parts {
			if cp.PartNumber < 1 || cp.PartNumber > storage.MaxMultipartPartNumber {
				return fmt.Errorf("%w: part number %d out of range", storage.ErrInvalidPart, cp.PartNumber)
			}
			if cp.PartNumber <= prevNum {
				return storage.ErrInvalidPartOrder
			}
			prevNum = cp.PartNumber

			mp, ok := up.parts[cp.PartNumber]
			if !ok {
				return fmt.Errorf("%w: part %d not uploaded", storage.ErrInvalidPart, cp.PartNumber)
			}
			if storage.NormalizeETag(cp.ETag) != storage.NormalizeETag(mp.part.ETag) {
				return fmt.Errorf("%w: part %d ETag mismatch", storage.ErrInvalidPart, cp.PartNumber)
			}

			partETags = append(partETags, mp.part.ETag)
			chosen = append(chosen, mp)
			newSize += mp.part.Size
			totalSegs += len(mp.segments)
		}
		for i := 0; i < len(chosen)-1; i++ {
			if chosen[i].part.Size < storage.MinMultipartPartSize {
				return storage.ErrEntityTooSmall
			}
		}

		etag, err := storage.ComputeMultipartETag(partETags)
		if err != nil {
			return err
		}

		cur, curExists := mb.objects[in.Key]
		var curMeta *storage.Object
		if curExists {
			curMeta = &cur.obj
		}
		if err := storage.EvaluatePreconditions(curMeta, in.DestinationPreconditions, true); err != nil {
			return err
		}

		if !curExists && mb.bucket.MaxObjects > 0 && mb.bucket.ObjectCount+1 > mb.bucket.MaxObjects {
			return storage.ErrQuotaExceeded
		}

		var oldObjSize int64
		if curExists {
			oldObjSize = cur.obj.Size
		}
		if mb.bucket.MaxBytes > 0 && mb.bucket.LogicalBytes-up.upload.StagedBytes-oldObjSize+newSize > mb.bucket.MaxBytes {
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
		if curExists {
			b.releaseSegmentsLocked(cur.segments)
		}
		delete(mb.uploads, in.UploadID)

		now := time.Now().UTC()
		b.nextObjID++
		createdAt := now
		if curExists {
			createdAt = cur.obj.CreatedAt
		}
		upTags := cloneMap(up.upload.Tags)
		obj := storage.Object{
			ID:                 b.nextObjID,
			BucketID:           mb.bucket.ID,
			Key:                in.Key,
			VersionID:          "null",
			IsLatest:           true,
			Size:               newSize,
			ETag:               etag,
			SHA256:             nil,
			ContentType:        up.upload.ContentType,
			CacheControl:       up.upload.CacheControl,
			ContentDisposition: up.upload.ContentDisposition,
			ContentEncoding:    up.upload.ContentEncoding,
			ContentLanguage:    up.upload.ContentLanguage,
			Expires:            up.upload.Expires,
			UserMetadata:       cloneMap(up.upload.UserMetadata),
			TagCount:           len(upTags),
			CreatedAt:          createdAt,
			UpdatedAt:          now,
		}
		mb.objects[in.Key] = &memObject{
			obj:      obj,
			tags:     upTags,
			segments: newSegs,
		}
		mb.bucket.LogicalBytes = mb.bucket.LogicalBytes - up.upload.StagedBytes - oldObjSize + newSize
		if !curExists {
			mb.bucket.ObjectCount++
		}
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
		if !u.ExpiresAt.IsZero() && !now.Before(u.ExpiresAt) {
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
		Bucket:           in.Bucket,
		Key:              in.Key,
		UploadID:         in.UploadID,
		PartNumberMarker: in.PartNumberMarker,
		MaxParts:         maxParts,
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
	mo, exists := mb.objects[key]
	if !exists {
		if versionID != "" {
			return nil, storage.ErrNoSuchVersion
		}
		return nil, storage.ErrNoSuchKey
	}
	if versionID != "" && versionID != mo.obj.VersionID {
		return nil, storage.ErrNoSuchVersion
	}
	if mo.obj.IsDeleteMarker {
		return nil, storage.ErrMethodNotAllowed
	}
	return mo, nil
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

	mb := &memBucket{
		bucket:  bucketFromRow(row),
		tags:    tags,
		objects: make(map[string]*memObject),
		uploads: make(map[string]*memUpload),
	}
	b.buckets[name] = mb
	return mb, nil
}

func (b *Backend) selectBucketRow(ctx context.Context, name string) (bucketRow, error) {
	row, err := db.SelectOne[bucketRow](
		ctx,
		`SELECT id, name, storage_type, owner_id, anonymous_access, cors_rules,
		        versioning_status, tags_json, lifecycle_json,
		        max_bytes, max_objects, logical_bytes, object_count, dirty_scan,
		        created_at, updated_at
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
		sha256:   shaHex,
		data:     data,
		size:     size,
		refCount: 1,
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
			b.globalMemUsed -= seg.blob.size
		}
	}
}

func validateKey(key string) error {
	if key == "" || !utf8.ValidString(key) || strings.ContainsRune(key, '\x00') {
		return storage.ErrInvalidKey
	}
	return nil
}

func bucketFromRow(row bucketRow) storage.Bucket {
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
	return storage.Bucket{
		ID:               row.ID,
		Name:             row.Name,
		StorageType:      storage.StorageType(row.StorageType),
		OwnerID:          cloneInt64Ptr(row.OwnerID),
		AnonymousAccess:  storage.AnonymousAccess(row.AnonymousAccess),
		CORSRules:        cors,
		VersioningStatus: versioning,
		LifecycleJSON:    lifecycle,
		MaxBytes:         row.MaxBytes,
		MaxObjects:       row.MaxObjects,
		LogicalBytes:     0,
		ObjectCount:      0,
		DirtyScan:        row.DirtyScan,
		CreatedAt:        row.CreatedAt,
		UpdatedAt:        row.UpdatedAt,
	}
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

func computeCopyPartETag(srcETag string, hasRange bool, segs []memSegment) string {
	if !hasRange && !strings.Contains(srcETag, "-") {
		return storage.NormalizeETag(srcETag)
	}
	h := md5.New() // #nosec G401 -- S3 UploadPartCopy ETag requires MD5 of copied payload
	for _, seg := range segs {
		if seg.size > 0 {
			_, _ = h.Write(seg.blob.data[seg.blobOffset : seg.blobOffset+seg.size])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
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
	return bkt
}

func cloneObject(obj storage.Object) storage.Object {
	obj.NoncurrentSince = cloneTimePtr(obj.NoncurrentSince)
	obj.SHA256 = cloneStringPtr(obj.SHA256)
	obj.FileMtimeNs = cloneInt64Ptr(obj.FileMtimeNs)
	obj.CorruptedAt = cloneTimePtr(obj.CorruptedAt)
	obj.LastVerifiedAt = cloneTimePtr(obj.LastVerifiedAt)
	obj.UserMetadata = cloneMap(obj.UserMetadata)
	return obj
}

func cloneMultipartUpload(up storage.MultipartUpload) storage.MultipartUpload {
	up.UserMetadata = cloneMap(up.UserMetadata)
	up.Tags = cloneMap(up.Tags)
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
	segs   []memSegment
	idx    int
	off    int64
	closed bool
}

func newMemReader(segs []memSegment) *memReader {
	return &memReader{segs: segs}
}

func (r *memReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}

	for r.idx < len(r.segs) {
		seg := r.segs[r.idx]
		if seg.size == 0 || r.off >= seg.size {
			r.idx++
			r.off = 0
			continue
		}
		start := seg.blobOffset + r.off
		end := seg.blobOffset + seg.size
		n := copy(p, seg.blob.data[start:end])
		r.off += int64(n)
		if r.off >= seg.size {
			r.idx++
			r.off = 0
		}
		return n, nil
	}
	return 0, io.EOF
}

func (r *memReader) Close() error {
	r.closed = true
	r.segs = nil
	return nil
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

func verifyMemoryChecksum(validator *storage.ChecksumValidator, data, md5Sum, sha256Sum []byte) (storage.ChecksumValues, error) {
	if w := validator.Writer(); w != nil {
		_, _ = w.Write(data)
	}
	return validator.Verify(md5Sum, sha256Sum)
}
