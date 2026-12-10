package storage

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
)

// sqliteBucketConfigStore centralizes all 20 SQLite `buckets` table configuration
// CRUD operations in one place so cas, filetree, and SQLite-attached memory share
// a single implementation instead of duplicating SQLite queries 3x.
type sqliteBucketConfigStore struct {
	gate *sqlitex.WriterGate
}

func newSQLiteBucketConfigStore(gate *sqlitex.WriterGate) *sqliteBucketConfigStore {
	if gate == nil {
		return nil
	}
	return &sqliteBucketConfigStore{gate: gate}
}

func sqliteNowUTC(ctx context.Context) time.Time {
	return date.Now(ctx).UTC()
}

func notifyBucketConfigObserver(b CoreBackend, bkt Bucket, tags map[string]string, tagsChanged bool) {
	if obs, ok := b.(BucketConfigObserver); ok {
		obs.OnBucketConfigChanged(bkt, tags, tagsChanged)
	}
}

func (c *sqliteBucketConfigStore) writeAndReload(
	ctx context.Context,
	bucket string,
	target CoreBackend,
	mutate func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error,
	tags map[string]string,
	tagsChanged bool,
) error {
	var updated Bucket
	return c.gate.WriteWithPostCommit(ctx, func(txCtx context.Context) error {
		row, err := SelectSQLiteBucketRowByName(txCtx, bucket)
		if err != nil {
			return err
		}
		if err := mutate(txCtx, row, sqliteNowUTC(txCtx)); err != nil {
			return err
		}
		if _, isObs := target.(BucketConfigObserver); isObs {
			freshRow, err := SelectSQLiteBucketRowByName(txCtx, bucket)
			if err != nil {
				return err
			}
			updated, err = freshRow.ToBucket()
			if err != nil {
				return err
			}
		}
		return nil
	}, func() {
		notifyBucketConfigObserver(target, updated, tags, tagsChanged)
	})
}

func (c *sqliteBucketConfigStore) setBucketVersioning(ctx context.Context, bucket string, target CoreBackend, status VersioningStatus) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		if err := ValidateVersioningTransition(row.ObjectLockEnabled, status); err != nil {
			return err
		}
		_, err := db.Exec(txCtx, "UPDATE buckets SET versioning_status = ?, updated_at = ? WHERE id = ?", string(status), now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) getBucketTagging(ctx context.Context, bucket string) (map[string]string, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, bucket)
	if err != nil {
		return nil, err
	}
	tags, err := DecodeTagsJSON(row.TagsJSON)
	if err != nil {
		return nil, err
	}
	if len(tags) == 0 {
		return nil, ErrNoSuchTagSet
	}
	return tags, nil
}

func (c *sqliteBucketConfigStore) putBucketTagging(ctx context.Context, bucket string, target CoreBackend, tags map[string]string) error {
	if err := ValidateBucketTags(tags); err != nil {
		return err
	}
	tagsJSON, err := EncodeTagsJSON(tags)
	if err != nil {
		return err
	}
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET tags_json = ?, updated_at = ? WHERE id = ?", tagsJSON, now, row.ID)
		return err
	}, tags, true)
}

func (c *sqliteBucketConfigStore) deleteBucketTagging(ctx context.Context, bucket string, target CoreBackend) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET tags_json = '{}', updated_at = ? WHERE id = ?", now, row.ID)
		return err
	}, map[string]string{}, true)
}

func (c *sqliteBucketConfigStore) getBucketLifecycle(ctx context.Context, bucket string) (string, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, bucket)
	if err != nil {
		return "", err
	}
	if row.LifecycleJSON == nil || strings.TrimSpace(*row.LifecycleJSON) == "" {
		return "", ErrNoSuchLifecycleConfiguration
	}
	return *row.LifecycleJSON, nil
}

func (c *sqliteBucketConfigStore) putBucketLifecycle(ctx context.Context, bucket string, target CoreBackend, lifecycleJSON string) error {
	if err := ValidateLifecycleJSON(lifecycleJSON); err != nil {
		return err
	}
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET lifecycle_json = ?, updated_at = ? WHERE id = ?", lifecycleJSON, now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) deleteBucketLifecycle(ctx context.Context, bucket string, target CoreBackend) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET lifecycle_json = NULL, updated_at = ? WHERE id = ?", now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) getObjectLockConfiguration(ctx context.Context, bucket string) (ObjectLockConfig, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, bucket)
	if err != nil {
		return ObjectLockConfig{}, err
	}
	if !row.ObjectLockEnabled {
		return ObjectLockConfig{}, ErrObjectLockConfigurationNotFound
	}
	return ObjectLockConfig{
		Enabled:          true,
		DefaultRetention: CloneObjectLockDefault(ObjectLockDefaultFromColumns(row.ObjectLockDefaultMode, row.ObjectLockDefaultDays, row.ObjectLockDefaultYears)),
	}, nil
}

func (c *sqliteBucketConfigStore) putObjectLockConfiguration(ctx context.Context, bucket string, target CoreBackend, cfg ObjectLockConfig) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		if VersioningStatus(row.VersioningStatus) != VersioningEnabled {
			return NewConflictBucketStateError("Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration")
		}
		mode, days, years := DefaultRetentionColumns(cfg.DefaultRetention)
		_, err := db.Exec(txCtx, `
			UPDATE buckets
			SET object_lock_enabled = 1,
			    object_lock_default_mode = ?,
			    object_lock_default_days = ?,
			    object_lock_default_years = ?,
			    updated_at = ?
			WHERE id = ?
		`, mode, days, years, now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) getBucketEncryption(ctx context.Context, bucket string) (SSEAlgorithm, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, bucket)
	if err != nil {
		return SSEAlgorithmNone, err
	}
	if row.DefaultSSEAlgorithm == nil || *row.DefaultSSEAlgorithm == "" {
		return SSEAlgorithmNone, ErrServerSideEncryptionConfigurationNotFound
	}
	return SSEAlgorithm(*row.DefaultSSEAlgorithm), nil
}

func (c *sqliteBucketConfigStore) putBucketEncryption(ctx context.Context, bucket string, target CoreBackend, algorithm SSEAlgorithm) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET default_sse_algorithm = ?, updated_at = ? WHERE id = ?", string(algorithm), now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) deleteBucketEncryption(ctx context.Context, bucket string, target CoreBackend) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET default_sse_algorithm = NULL, updated_at = ? WHERE id = ?", now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) getPublicAccessBlock(ctx context.Context, bucket string) (PublicAccessBlock, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, bucket)
	if err != nil {
		return PublicAccessBlock{}, err
	}
	bkt, err := row.ToBucket()
	if err != nil {
		return PublicAccessBlock{}, err
	}
	if bkt.PublicAccessBlock == nil {
		return PublicAccessBlock{}, ErrNoSuchPublicAccessBlockConfiguration
	}
	return *bkt.PublicAccessBlock, nil
}

func (c *sqliteBucketConfigStore) putPublicAccessBlock(ctx context.Context, bucket string, target CoreBackend, cfg PublicAccessBlock) error {
	encoded, err := EncodePublicAccessBlockJSON(&cfg)
	if err != nil {
		return err
	}
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET public_access_block_config = ?, updated_at = ? WHERE id = ?", encoded, now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) deletePublicAccessBlock(ctx context.Context, bucket string, target CoreBackend) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET public_access_block_config = '', updated_at = ? WHERE id = ?", now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) getBucketWebsite(ctx context.Context, bucket string) (WebsiteConfig, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, bucket)
	if err != nil {
		return WebsiteConfig{}, err
	}
	bkt, err := row.ToBucket()
	if err != nil {
		return WebsiteConfig{}, err
	}
	if bkt.WebsiteConfig == nil {
		return WebsiteConfig{}, ErrNoSuchWebsiteConfiguration
	}
	return *bkt.WebsiteConfig.Clone(), nil
}

func (c *sqliteBucketConfigStore) putBucketWebsite(ctx context.Context, bucket string, target CoreBackend, cfg WebsiteConfig) error {
	if err := ValidateWebsiteConfig(cfg); err != nil {
		return err
	}
	encoded, err := EncodeWebsiteConfigJSON(&cfg)
	if err != nil {
		return err
	}
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET website_config = ?, updated_at = ? WHERE id = ?", encoded, now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) deleteBucketWebsite(ctx context.Context, bucket string, target CoreBackend) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET website_config = '', updated_at = ? WHERE id = ?", now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) getBucketNotification(ctx context.Context, bucket string) (NotificationConfig, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, bucket)
	if err != nil {
		return NotificationConfig{}, err
	}
	return DecodeNotificationConfigJSON(row.NotificationConfig)
}

func (c *sqliteBucketConfigStore) putBucketNotification(ctx context.Context, bucket string, target CoreBackend, cfg NotificationConfig) error {
	norm, err := NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return err
	}
	encoded, err := EncodeNotificationConfigJSON(norm)
	if err != nil {
		return err
	}
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		if err := ValidateEnabledWebhookTargets(txCtx, norm); err != nil {
			return err
		}
		_, err := db.Exec(txCtx, "UPDATE buckets SET notification_config = ?, updated_at = ? WHERE id = ?", encoded, now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) deleteBucketNotification(ctx context.Context, bucket string, target CoreBackend) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET notification_config = '', updated_at = ? WHERE id = ?", now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) getBucketOwnershipControls(ctx context.Context, bucket string) (string, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, bucket)
	if err != nil {
		return "", err
	}
	if row.OwnershipControls == nil || *row.OwnershipControls == "" {
		return "", ErrOwnershipControlsNotFound
	}
	return *row.OwnershipControls, nil
}

func (c *sqliteBucketConfigStore) putBucketOwnershipControls(ctx context.Context, bucket string, target CoreBackend, ownership string) error {
	if ownership != ObjectOwnershipBucketOwnerEnforced {
		return fmt.Errorf("%w: unsupported object ownership %q", ErrInvalidArgument, ownership)
	}
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET ownership_controls = ?, updated_at = ? WHERE id = ?", ownership, now, row.ID)
		return err
	}, nil, false)
}

func (c *sqliteBucketConfigStore) deleteBucketOwnershipControls(ctx context.Context, bucket string, target CoreBackend) error {
	return c.writeAndReload(ctx, bucket, target, func(txCtx context.Context, row SQLiteBucketRow, now time.Time) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET ownership_controls = NULL, updated_at = ? WHERE id = ?", now, row.ID)
		return err
	}, nil, false)
}
