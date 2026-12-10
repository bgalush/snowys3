package memory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

// OnBucketConfigChanged refreshes mirrored RAM bucket configuration fields and tags
// after storage.Store's centralized SQLite bucket-config store mutates a memory bucket row.
func (b *Backend) OnBucketConfigChanged(bkt storage.Bucket, tags map[string]string, tagsChanged bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[bkt.Name]
	if !exists || mb.deleting {
		return
	}
	if bkt.VersioningStatus != "" {
		mb.bucket.VersioningStatus = bkt.VersioningStatus
	}
	mb.bucket.ObjectLockEnabled = bkt.ObjectLockEnabled
	mb.bucket.ObjectLockDefault = storage.CloneObjectLockDefault(bkt.ObjectLockDefault)
	mb.bucket.DefaultSSEAlgorithm = bkt.DefaultSSEAlgorithm
	mb.bucket.PublicAccessBlock = bkt.PublicAccessBlock.Clone()
	mb.bucket.WebsiteConfig = bkt.WebsiteConfig.Clone()
	mb.bucket.NotificationConfig = bkt.NotificationConfig
	mb.bucket.OwnershipControls = bkt.OwnershipControls
	mb.bucket.LifecycleJSON = bkt.LifecycleJSON
	mb.bucket.UpdatedAt = bkt.UpdatedAt
	if tagsChanged {
		mb.tags = cloneMap(tags)
	}
}

func (b *Backend) sqliteConfigStore() *storage.Store {
	if b.gate == nil {
		return nil
	}
	return storage.NewStore(nil, nil, b)
}

func (b *Backend) mutateRAMBucketConfig(ctx context.Context, bucket string, fn func(mb *memBucket, now time.Time) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bucket == "" {
		return storage.ErrInvalidBucketName
	}

	now := nowUTC(ctx)
	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	if err := fn(mb, now); err != nil {
		return err
	}
	mb.bucket.UpdatedAt = now
	return nil
}

func (b *Backend) withRAMBucket(ctx context.Context, bucket string, fn func(mb *memBucket) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bucket == "" {
		return storage.ErrInvalidBucketName
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	return fn(mb)
}

// SetBucketVersioning transitions a `memory` bucket's versioning status to "enabled" or "suspended".
func (b *Backend) SetBucketVersioning(ctx context.Context, bucket string, status storage.VersioningStatus) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.SetBucketVersioning(ctx, bucket, status)
	}
	if err := storage.ValidateVersioningStatus(status); err != nil {
		return err
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		if err := storage.ValidateVersioningTransition(mb.bucket.ObjectLockEnabled, status); err != nil {
			return err
		}
		mb.bucket.VersioningStatus = status
		return nil
	})
}

// GetBucketTagging returns the tag set for a `memory` bucket, or ErrNoSuchTagSet if empty.
func (b *Backend) GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error) {
	if store := b.sqliteConfigStore(); store != nil {
		return store.GetBucketTagging(ctx, bucket)
	}
	var out map[string]string
	err := b.withRAMBucket(ctx, bucket, func(mb *memBucket) error {
		if len(mb.tags) == 0 {
			return storage.ErrNoSuchTagSet
		}
		out = cloneMap(mb.tags)
		return nil
	})
	return out, err
}

// PutBucketTagging validates and replaces the tag set for a `memory` bucket.
func (b *Backend) PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.PutBucketTagging(ctx, bucket, tags)
	}
	if err := storage.ValidateBucketTags(tags); err != nil {
		return err
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.tags = cloneMap(tags)
		return nil
	})
}

// DeleteBucketTagging clears all tags on a `memory` bucket.
func (b *Backend) DeleteBucketTagging(ctx context.Context, bucket string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.DeleteBucketTagging(ctx, bucket)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.tags = map[string]string{}
		return nil
	})
}

// GetBucketLifecycle returns the stored lifecycle JSON for a `memory` bucket,
// or ErrNoSuchLifecycleConfiguration if unset.
func (b *Backend) GetBucketLifecycle(ctx context.Context, bucket string) (string, error) {
	if store := b.sqliteConfigStore(); store != nil {
		return store.GetBucketLifecycle(ctx, bucket)
	}
	var out string
	err := b.withRAMBucket(ctx, bucket, func(mb *memBucket) error {
		if strings.TrimSpace(mb.bucket.LifecycleJSON) == "" {
			return storage.ErrNoSuchLifecycleConfiguration
		}
		out = mb.bucket.LifecycleJSON
		return nil
	})
	return out, err
}

// PutBucketLifecycle validates and sets the lifecycle JSON configuration on a `memory` bucket.
func (b *Backend) PutBucketLifecycle(ctx context.Context, bucket string, lifecycleJSON string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.PutBucketLifecycle(ctx, bucket, lifecycleJSON)
	}
	if err := storage.ValidateLifecycleJSON(lifecycleJSON); err != nil {
		return err
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.LifecycleJSON = lifecycleJSON
		return nil
	})
}

// DeleteBucketLifecycle clears the lifecycle configuration on a `memory` bucket idempotently.
func (b *Backend) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.DeleteBucketLifecycle(ctx, bucket)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.LifecycleJSON = ""
		return nil
	})
}

// GetObjectLockConfiguration returns the Object Lock configuration for a `memory` bucket,
// or ErrObjectLockConfigurationNotFound if Object Lock is not enabled.
func (b *Backend) GetObjectLockConfiguration(ctx context.Context, bucket string) (storage.ObjectLockConfig, error) {
	if store := b.sqliteConfigStore(); store != nil {
		return store.GetObjectLockConfiguration(ctx, bucket)
	}
	var out storage.ObjectLockConfig
	err := b.withRAMBucket(ctx, bucket, func(mb *memBucket) error {
		if !mb.bucket.ObjectLockEnabled {
			return storage.ErrObjectLockConfigurationNotFound
		}
		out = storage.ObjectLockConfig{
			Enabled:          true,
			DefaultRetention: storage.CloneObjectLockDefault(mb.bucket.ObjectLockDefault),
		}
		return nil
	})
	return out, err
}

// PutObjectLockConfiguration enables Object Lock (requiring VersioningEnabled) and
// stores optional DefaultRetention on a `memory` bucket.
func (b *Backend) PutObjectLockConfiguration(ctx context.Context, bucket string, cfg storage.ObjectLockConfig) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.PutObjectLockConfiguration(ctx, bucket, cfg)
	}
	if err := storage.ValidateObjectLockConfig(cfg); err != nil {
		return err
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		if mb.bucket.VersioningStatus != storage.VersioningEnabled {
			return storage.NewConflictBucketStateError("Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration")
		}
		mb.bucket.ObjectLockEnabled = true
		mb.bucket.ObjectLockDefault = storage.CloneObjectLockDefault(cfg.DefaultRetention)
		return nil
	})
}

// GetBucketEncryption returns the default SSE algorithm ("AES256") for a memory bucket
// or storage.ErrServerSideEncryptionConfigurationNotFound when unset.
func (b *Backend) GetBucketEncryption(ctx context.Context, bucket string) (storage.SSEAlgorithm, error) {
	if store := b.sqliteConfigStore(); store != nil {
		return store.GetBucketEncryption(ctx, bucket)
	}
	var out storage.SSEAlgorithm
	err := b.withRAMBucket(ctx, bucket, func(mb *memBucket) error {
		if mb.bucket.DefaultSSEAlgorithm == storage.SSEAlgorithmNone {
			return storage.ErrServerSideEncryptionConfigurationNotFound
		}
		out = mb.bucket.DefaultSSEAlgorithm
		return nil
	})
	return out, err
}

// PutBucketEncryption configures default server-side encryption ("AES256") on a memory bucket.
func (b *Backend) PutBucketEncryption(ctx context.Context, bucket string, algorithm storage.SSEAlgorithm) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.PutBucketEncryption(ctx, bucket, algorithm)
	}
	if err := storage.ValidateBucketEncryptionAlgorithm(algorithm); err != nil {
		return err
	}
	if !b.CanEncrypt() {
		return storage.ErrSSENotConfigured
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.DefaultSSEAlgorithm = algorithm
		return nil
	})
}

// DeleteBucketEncryption clears default server-side encryption on a memory bucket.
func (b *Backend) DeleteBucketEncryption(ctx context.Context, bucket string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.DeleteBucketEncryption(ctx, bucket)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.DefaultSSEAlgorithm = storage.SSEAlgorithmNone
		return nil
	})
}

// GetPublicAccessBlock returns the bucket's Public Access Block configuration
// or storage.ErrNoSuchPublicAccessBlockConfiguration when unset.
func (b *Backend) GetPublicAccessBlock(ctx context.Context, bucket string) (storage.PublicAccessBlock, error) {
	if store := b.sqliteConfigStore(); store != nil {
		return store.GetPublicAccessBlock(ctx, bucket)
	}
	var out storage.PublicAccessBlock
	err := b.withRAMBucket(ctx, bucket, func(mb *memBucket) error {
		if mb.bucket.PublicAccessBlock == nil {
			return storage.ErrNoSuchPublicAccessBlockConfiguration
		}
		out = *mb.bucket.PublicAccessBlock
		return nil
	})
	return out, err
}

// PutPublicAccessBlock stores the bucket's Public Access Block configuration.
func (b *Backend) PutPublicAccessBlock(ctx context.Context, bucket string, cfg storage.PublicAccessBlock) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.PutPublicAccessBlock(ctx, bucket, cfg)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.PublicAccessBlock = cfg.Clone()
		return nil
	})
}

// DeletePublicAccessBlock clears the bucket's Public Access Block configuration idempotently.
func (b *Backend) DeletePublicAccessBlock(ctx context.Context, bucket string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.DeletePublicAccessBlock(ctx, bucket)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.PublicAccessBlock = nil
		return nil
	})
}

// GetBucketWebsite returns the bucket's Static Website Hosting configuration
// or storage.ErrNoSuchWebsiteConfiguration when unset.
func (b *Backend) GetBucketWebsite(ctx context.Context, bucket string) (storage.WebsiteConfig, error) {
	if store := b.sqliteConfigStore(); store != nil {
		return store.GetBucketWebsite(ctx, bucket)
	}
	var out storage.WebsiteConfig
	err := b.withRAMBucket(ctx, bucket, func(mb *memBucket) error {
		if mb.bucket.WebsiteConfig == nil {
			return storage.ErrNoSuchWebsiteConfiguration
		}
		out = *mb.bucket.WebsiteConfig.Clone()
		return nil
	})
	return out, err
}

// PutBucketWebsite validates and stores the bucket's Static Website Hosting configuration.
func (b *Backend) PutBucketWebsite(ctx context.Context, bucket string, cfg storage.WebsiteConfig) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.PutBucketWebsite(ctx, bucket, cfg)
	}
	if err := storage.ValidateWebsiteConfig(cfg); err != nil {
		return err
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.WebsiteConfig = cfg.Clone()
		return nil
	})
}

// DeleteBucketWebsite clears the bucket's Static Website Hosting configuration idempotently.
func (b *Backend) DeleteBucketWebsite(ctx context.Context, bucket string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.DeleteBucketWebsite(ctx, bucket)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.WebsiteConfig = nil
		return nil
	})
}

// GetBucketNotification returns the bucket's event notification configuration
// (returning an empty rule slice when unset).
func (b *Backend) GetBucketNotification(ctx context.Context, bucket string) (storage.NotificationConfig, error) {
	if store := b.sqliteConfigStore(); store != nil {
		return store.GetBucketNotification(ctx, bucket)
	}
	var out storage.NotificationConfig
	err := b.withRAMBucket(ctx, bucket, func(mb *memBucket) error {
		var decErr error
		out, decErr = storage.DecodeNotificationConfigJSON(mb.bucket.NotificationConfig)
		return decErr
	})
	return out, err
}

// PutBucketNotification validates and stores the bucket's event notification configuration.
func (b *Backend) PutBucketNotification(ctx context.Context, bucket string, cfg storage.NotificationConfig) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.PutBucketNotification(ctx, bucket, cfg)
	}
	norm, err := storage.NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return err
	}
	encoded, err := storage.EncodeNotificationConfigJSON(norm)
	if err != nil {
		return err
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.NotificationConfig = encoded
		return nil
	})
}

// DeleteBucketNotification clears the bucket's event notification configuration idempotently.
func (b *Backend) DeleteBucketNotification(ctx context.Context, bucket string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.DeleteBucketNotification(ctx, bucket)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.NotificationConfig = ""
		return nil
	})
}

// GetBucketOwnershipControls returns the bucket's Object Ownership controls
// or storage.ErrOwnershipControlsNotFound when deleted/unset.
func (b *Backend) GetBucketOwnershipControls(ctx context.Context, bucket string) (string, error) {
	if store := b.sqliteConfigStore(); store != nil {
		return store.GetBucketOwnershipControls(ctx, bucket)
	}
	var out string
	err := b.withRAMBucket(ctx, bucket, func(mb *memBucket) error {
		if mb.bucket.OwnershipControls == "" {
			return storage.ErrOwnershipControlsNotFound
		}
		out = mb.bucket.OwnershipControls
		return nil
	})
	return out, err
}

// PutBucketOwnershipControls stores the bucket's Object Ownership controls.
func (b *Backend) PutBucketOwnershipControls(ctx context.Context, bucket string, ownership string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.PutBucketOwnershipControls(ctx, bucket, ownership)
	}
	if ownership != storage.ObjectOwnershipBucketOwnerEnforced {
		return fmt.Errorf("%w: unsupported object ownership %q", storage.ErrInvalidArgument, ownership)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.OwnershipControls = ownership
		return nil
	})
}

// DeleteBucketOwnershipControls clears the bucket's Object Ownership controls idempotently.
func (b *Backend) DeleteBucketOwnershipControls(ctx context.Context, bucket string) error {
	if store := b.sqliteConfigStore(); store != nil {
		return store.DeleteBucketOwnershipControls(ctx, bucket)
	}
	return b.mutateRAMBucketConfig(ctx, bucket, func(mb *memBucket, _ time.Time) error {
		mb.bucket.OwnershipControls = ""
		return nil
	})
}
