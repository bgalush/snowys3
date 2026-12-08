package actions

import (
	"context"
	"errors"
	"fmt"

	"go.laravel.com/auth"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

// BucketPublicAccessBlock is the Control-Plane JSON representation of a bucket's
// Public Access Block configuration.
type BucketPublicAccessBlock struct {
	Bucket                string `json:"bucket"`
	BlockPublicAcls       bool   `json:"block_public_acls"`
	IgnorePublicAcls      bool   `json:"ignore_public_acls"`
	BlockPublicPolicy     bool   `json:"block_public_policy"`
	RestrictPublicBuckets bool   `json:"restrict_public_buckets"`
}

// GetBucketPublicAccessBlock returns the Public Access Block configuration for bucketName.
// Admins, auditors, and the bucket owner may read it; returns 404 when the bucket or
// configuration does not exist.
func GetBucketPublicAccessBlock(ctx context.Context, bucketName string) (BucketPublicAccessBlock, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketPublicAccessBlock{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketPublicAccessBlock{}, err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketPublicAccessBlock{}, err
	}
	if err := auth.Authorize(ctx, models.ViewBucketPublicAccessBlock(&bkt)); err != nil {
		return BucketPublicAccessBlock{}, err
	}

	cfg, err := svc.Store.GetPublicAccessBlock(ctx, bkt.Name)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchPublicAccessBlockConfiguration) {
			return BucketPublicAccessBlock{}, notFoundErr("Public access block configuration not found.")
		}
		return BucketPublicAccessBlock{}, mapBucketStorageError(err)
	}
	return publicAccessBlockToView(bkt.Name, cfg), nil
}

// PutBucketPublicAccessBlock creates or replaces the Public Access Block configuration
// for bucketName (admin or bucket owner only).
func PutBucketPublicAccessBlock(ctx context.Context, bucketName string, cfg storage.PublicAccessBlock) (BucketPublicAccessBlock, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketPublicAccessBlock{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketPublicAccessBlock{}, err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketPublicAccessBlock{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketPublicAccessBlock(&bkt)); err != nil {
		return BucketPublicAccessBlock{}, err
	}

	if err := svc.Store.PutPublicAccessBlock(ctx, bkt.Name, cfg); err != nil {
		return BucketPublicAccessBlock{}, fmt.Errorf("put public access block for %q: %w", bkt.Name, mapBucketStorageError(err))
	}
	return publicAccessBlockToView(bkt.Name, cfg), nil
}

// DeleteBucketPublicAccessBlock clears the Public Access Block configuration for
// bucketName idempotently (admin or bucket owner only).
func DeleteBucketPublicAccessBlock(ctx context.Context, bucketName string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	if err := auth.Authorize(ctx, models.ManageBucketPublicAccessBlock(&bkt)); err != nil {
		return err
	}

	if err := svc.Store.DeletePublicAccessBlock(ctx, bkt.Name); err != nil {
		return mapBucketStorageError(err)
	}
	return nil
}

func publicAccessBlockToView(bucket string, cfg storage.PublicAccessBlock) BucketPublicAccessBlock {
	return BucketPublicAccessBlock{
		Bucket:                bucket,
		BlockPublicAcls:       cfg.BlockPublicAcls,
		IgnorePublicAcls:      cfg.IgnorePublicAcls,
		BlockPublicPolicy:     cfg.BlockPublicPolicy,
		RestrictPublicBuckets: cfg.RestrictPublicBuckets,
	}
}
