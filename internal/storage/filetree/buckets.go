package filetree

import (
	"context"
	"errors"
	"fmt"
	"os"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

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
		err := db.Table("buckets").Insert(txCtx, db.Values{
			"name":                       in.Name,
			"storage_type":               string(storage.StorageFiletree),
			"owner_id":                   in.OwnerID,
			"anonymous_access":           string(access),
			"cors_rules":                 sqlitecommon.OptionalStringPtr(in.CORSRules),
			"public_access_block_config": pabJSON,
			"ownership_controls":         storage.ObjectOwnershipBucketOwnerEnforced,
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
		return sqlitecommon.SelectBucketByNameAndKind(txCtx, in.Name, storage.StorageFiletree)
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
	return sqlitecommon.ListBucketsByKind(ctx, storage.StorageFiletree)
}

func (fb *FiletreeBackend) UpdateBucket(ctx context.Context, in storage.UpdateBucketInput) (storage.Bucket, error) {
	if err := storage.ValidateUpdateBucketInput(in); err != nil {
		return storage.Bucket{}, err
	}
	return sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.Bucket, error) {
		cur, err := sqlitecommon.SelectBucketByNameAndKind(txCtx, in.Name, storage.StorageFiletree)
		if err != nil {
			return storage.Bucket{}, err
		}
		vals := db.Values{"updated_at": nowUTC(txCtx)}
		if in.AnonymousAccess != nil {
			if *in.AnonymousAccess != storage.AccessPrivate && cur.PublicAccessBlock.BlocksPublicPolicy() {
				return storage.Bucket{}, storage.ErrPublicPolicyBlocked
			}
			vals["anonymous_access"] = string(*in.AnonymousAccess)
		}
		if in.CORSRules != nil {
			vals["cors_rules"] = sqlitecommon.OptionalStringPtr(*in.CORSRules)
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
		cur, err := sqlitecommon.SelectBucketByNameAndKind(txCtx, name, storage.StorageFiletree)
		if err != nil {
			return err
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

func (fb *FiletreeBackend) getBucket(ctx context.Context, name string) (storage.Bucket, error) {
	if !naming.ValidBucketName(name) {
		return storage.Bucket{}, storage.ErrNoSuchBucket
	}
	return sqlitecommon.SelectBucketByNameAndKind(ctx, name, storage.StorageFiletree)
}
