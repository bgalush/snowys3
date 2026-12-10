package memory

import (
	"context"

	"github.com/bgalush/snowys3/internal/storage"
)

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
