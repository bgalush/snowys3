package memory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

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

	buildBucket := func(id int64) storage.Bucket {
		return storage.Bucket{
			ID:                id,
			Name:              in.Name,
			StorageType:       storage.StorageMemory,
			OwnerID:           cloneInt64Ptr(in.OwnerID),
			AnonymousAccess:   access,
			CORSRules:         in.CORSRules,
			VersioningStatus:  versioningStatus,
			ObjectLockEnabled: in.ObjectLockEnabled,
			PublicAccessBlock: in.PublicAccessBlock.Clone(),
			OwnershipControls: storage.ObjectOwnershipBucketOwnerEnforced,
			MaxBytes:          in.MaxBytes,
			MaxObjects:        in.MaxObjects,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
	}

	if b.gate != nil {
		var corsPtr *string
		if in.CORSRules != "" {
			cors := in.CORSRules
			corsPtr = &cors
		}
		var (
			bucketID int64
			created  storage.Bucket
		)
		if err := b.gate.WriteWithPostCommit(ctx, func(txCtx context.Context) error {
			id, insertErr := db.Table("buckets").InsertGetID(txCtx, db.Values{
				"name":                       in.Name,
				"storage_type":               string(storage.StorageMemory),
				"owner_id":                   in.OwnerID,
				"anonymous_access":           string(access),
				"cors_rules":                 corsPtr,
				"versioning_status":          string(versioningStatus),
				"object_lock_enabled":        in.ObjectLockEnabled,
				"public_access_block_config": pabJSON,
				"ownership_controls":         storage.ObjectOwnershipBucketOwnerEnforced,
				"max_bytes":                  in.MaxBytes,
				"max_objects":                in.MaxObjects,
				"logical_bytes":              int64(0),
				"object_count":               int64(0),
				"dirty_scan":                 false,
				"created_at":                 now,
				"updated_at":                 now,
			})
			if insertErr != nil {
				return insertErr
			}
			bucketID = id
			return nil
		}, func() {
			// Insert into the RAM map before releasing WriterGate so a concurrent
			// bucket-config observer update cannot interleave between SQLite commit
			// and RAM mirror creation.
			b.mu.Lock()
			defer b.mu.Unlock()
			if existing, exists := b.buckets[in.Name]; exists && !existing.deleting {
				created = cloneBucket(existing.bucket)
				return
			}
			bkt := buildBucket(bucketID)
			b.buckets[in.Name] = &memBucket{
				bucket:  bkt,
				tags:    map[string]string{},
				objects: make(map[string][]*memObject),
				uploads: make(map[string]*memUpload),
			}
			created = cloneBucket(bkt)
		}); err != nil {
			if db.IsUniqueViolation(err) {
				return storage.Bucket{}, storage.ErrBucketAlreadyExists
			}
			return storage.Bucket{}, fmt.Errorf("create memory bucket in sqlite: %w", err)
		}
		return created, nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if existing, exists := b.buckets[in.Name]; exists && !existing.deleting {
		return storage.Bucket{}, storage.ErrBucketAlreadyExists
	}
	b.nextBucketID++
	bkt := buildBucket(b.nextBucketID)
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

		hydrated, err := hydrateBucketFromRow(row)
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
		rows, err := sqlitecommon.ListBucketsByKind(ctx, storage.StorageMemory)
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

	hydrated, err := hydrateBucketFromRow(row)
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

func (b *Backend) selectBucketRow(ctx context.Context, name string) (sqlitecommon.BucketRow, error) {
	return sqlitecommon.SelectBucketRowByNameAndKind(ctx, name, storage.StorageMemory)
}

func hydrateBucketFromRow(row sqlitecommon.BucketRow) (storage.Bucket, error) {
	bkt, err := row.ToBucket()
	if err != nil {
		return storage.Bucket{}, err
	}
	if bkt.VersioningStatus == "" {
		bkt.VersioningStatus = storage.VersioningUnversioned
	}
	bkt.OwnerID = cloneInt64Ptr(bkt.OwnerID)
	bkt.LogicalBytes = 0
	bkt.ObjectCount = 0
	return bkt, nil
}
