package filetree

import (
	"context"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

func (fb *FiletreeBackend) GetObjectTagging(ctx context.Context, in storage.GetObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return sqlitecommon.GetObjectTagging(ctx, storage.StorageFiletree, in.Bucket, key, in.VersionID)
}

func (fb *FiletreeBackend) PutObjectTagging(ctx context.Context, in storage.PutObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return sqlitecommon.PutObjectTagging(ctx, fb.gate, storage.StorageFiletree, in.Bucket, key, in.VersionID, in.Tags)
}

func (fb *FiletreeBackend) DeleteObjectTagging(ctx context.Context, in storage.DeleteObjectTaggingInput) (storage.ObjectTaggingOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return sqlitecommon.DeleteObjectTagging(ctx, fb.gate, storage.StorageFiletree, in.Bucket, key, in.VersionID)
}
