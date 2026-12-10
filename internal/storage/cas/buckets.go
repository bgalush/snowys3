package cas

import (
	"context"
	"fmt"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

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
		if err != nil {
			if db.IsUniqueViolation(err) {
				return storage.Bucket{}, storage.ErrBucketAlreadyExists
			}
			return storage.Bucket{}, err
		}

		return sqlitecommon.SelectBucketByID(txCtx, id)
	})
}

// GetBucket returns the metadata for a `cas` bucket.
func (b *Backend) GetBucket(ctx context.Context, name string) (storage.Bucket, error) {
	return selectCASBucketByName(ctx, name)
}

// ListBuckets returns all `cas` buckets ordered by name ASC.
func (b *Backend) ListBuckets(ctx context.Context) ([]storage.Bucket, error) {
	return sqlitecommon.ListBucketsByKind(ctx, storage.StorageCAS)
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
		return sqlitecommon.SelectBucketByID(txCtx, cur.ID)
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
				LegalHold:      storage.LegalHoldStatus(sqlitecommon.DerefString(r.LegalHoldStatus)),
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
