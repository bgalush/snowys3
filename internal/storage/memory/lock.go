package memory

import (
	"context"

	"github.com/bgalush/snowys3/internal/storage"
)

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
