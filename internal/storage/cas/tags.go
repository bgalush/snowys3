package cas

import (
	"context"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

// GetObjectTagging returns the tag set and version ID for an object in a `cas` bucket.
func (b *Backend) GetObjectTagging(ctx context.Context, in storage.GetObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return sqlitecommon.GetObjectTagging(ctx, storage.StorageCAS, in.Bucket, in.Key, in.VersionID)
}

// PutObjectTagging replaces the tag set of an object in a `cas` bucket without modifying LastModified.
func (b *Backend) PutObjectTagging(ctx context.Context, in storage.PutObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return sqlitecommon.PutObjectTagging(ctx, b.gate, storage.StorageCAS, in.Bucket, in.Key, in.VersionID, in.Tags)
}

// DeleteObjectTagging clears all tags on an object in a `cas` bucket without modifying LastModified.
func (b *Backend) DeleteObjectTagging(ctx context.Context, in storage.DeleteObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return sqlitecommon.DeleteObjectTagging(ctx, b.gate, storage.StorageCAS, in.Bucket, in.Key, in.VersionID)
}
