package actions

import (
	"context"
	"fmt"

	"go.laravel.com/auth"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

// BucketVersioning is the Control-Plane JSON representation of a bucket's versioning status.
type BucketVersioning struct {
	Bucket string                   `json:"bucket"`
	Status storage.VersioningStatus `json:"status"`
}

// AuthorizeBucketVersioningManage checks authentication, bucket existence (404), and
// admin-or-owner RBAC (403) before request body decoding.
func AuthorizeBucketVersioningManage(ctx context.Context, bucketName string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	return auth.Authorize(ctx, models.ManageBucketVersioning(&bkt))
}

// GetBucketVersioning returns the current versioning status ("unversioned", "enabled", or
// "suspended") for bucketName. Always returns 200 OK for existing authorized buckets.
func GetBucketVersioning(ctx context.Context, bucketName string) (BucketVersioning, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketVersioning{}, auth.ErrUnauthenticated
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketVersioning{}, err
	}
	if err := auth.Authorize(ctx, models.ViewBucketVersioning(&bkt)); err != nil {
		return BucketVersioning{}, err
	}
	status := bkt.VersioningStatus
	if status == "" {
		status = storage.VersioningUnversioned
	}
	return BucketVersioning{
		Bucket: bkt.Name,
		Status: status,
	}, nil
}

// PutBucketVersioning updates a bucket's versioning status to "enabled" or "suspended",
// respecting Object Lock and filetree storage invariants.
func PutBucketVersioning(ctx context.Context, bucketName string, status storage.VersioningStatus) (BucketVersioning, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketVersioning{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketVersioning{}, err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketVersioning{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketVersioning(&bkt)); err != nil {
		return BucketVersioning{}, err
	}
	if status != storage.VersioningEnabled && status != storage.VersioningSuspended {
		return BucketVersioning{}, invalidField("status", "The status field must be enabled or suspended.")
	}
	if err := svc.Store.SetBucketVersioning(ctx, bkt.Name, status); err != nil {
		return BucketVersioning{}, fmt.Errorf("set bucket versioning for %q: %w", bkt.Name, mapBucketStorageError(err))
	}
	return BucketVersioning{
		Bucket: bkt.Name,
		Status: status,
	}, nil
}
