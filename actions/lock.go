package actions

import (
	"context"
	"errors"
	"fmt"

	"go.laravel.com/auth"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

// BucketLockDefaultRetention is the Control-Plane JSON representation of a bucket's
// Object Lock default retention rule.
type BucketLockDefaultRetention struct {
	Mode  storage.LockMode `json:"mode"`
	Days  int              `json:"days,omitempty"`
	Years int              `json:"years,omitempty"`
}

// BucketObjectLock is the Control-Plane JSON representation of a bucket's Object Lock state.
type BucketObjectLock struct {
	Bucket           string                      `json:"bucket"`
	Enabled          bool                        `json:"enabled"`
	DefaultRetention *BucketLockDefaultRetention `json:"default_retention,omitempty"`
}

// PutBucketLockInput carries the Control-Plane JSON payload for PUT /buckets/{bucket}/lock.
type PutBucketLockInput struct {
	Enabled          bool                        `json:"enabled"`
	DefaultRetention *BucketLockDefaultRetention `json:"default_retention"`
}

// AuthorizeBucketLockManage checks authentication, bucket existence (404), and
// admin-or-owner RBAC (403) before request body decoding.
func AuthorizeBucketLockManage(ctx context.Context, bucketName string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	return auth.Authorize(ctx, models.ManageBucketLock(&bkt))
}

// GetBucketLock returns the Object Lock state and optional default retention for bucketName.
// Always returns 200 OK for existing authorized buckets (enabled=false when disabled).
func GetBucketLock(ctx context.Context, bucketName string) (BucketObjectLock, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketObjectLock{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketObjectLock{}, err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketObjectLock{}, err
	}
	if err := auth.Authorize(ctx, models.ViewBucketLock(&bkt)); err != nil {
		return BucketObjectLock{}, err
	}

	cfg, err := svc.Store.GetObjectLockConfiguration(ctx, bkt.Name)
	if err != nil {
		if errors.Is(err, storage.ErrObjectLockConfigurationNotFound) {
			return BucketObjectLock{Bucket: bkt.Name, Enabled: false}, nil
		}
		return BucketObjectLock{}, mapBucketStorageError(err)
	}
	return bucketObjectLockToView(bkt.Name, cfg), nil
}

// PutBucketLock enables Object Lock on bucketName and sets or clears default retention,
// enforcing storage.ValidateObjectLockConfig and versioning/filetree invariants.
func PutBucketLock(ctx context.Context, bucketName string, in PutBucketLockInput) (BucketObjectLock, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketObjectLock{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketObjectLock{}, err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketObjectLock{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketLock(&bkt)); err != nil {
		return BucketObjectLock{}, err
	}

	cfg, err := buildObjectLockConfig(in)
	if err != nil {
		return BucketObjectLock{}, err
	}
	if err := svc.Store.PutObjectLockConfiguration(ctx, bkt.Name, cfg); err != nil {
		return BucketObjectLock{}, fmt.Errorf("put object lock config for %q: %w", bkt.Name, mapBucketStorageError(err))
	}
	return bucketObjectLockToView(bkt.Name, cfg), nil
}

func buildObjectLockConfig(in PutBucketLockInput) (storage.ObjectLockConfig, error) {
	if !in.Enabled {
		return storage.ObjectLockConfig{}, invalidField("enabled", "The enabled field must be true; Object Lock cannot be disabled.")
	}
	cfg := storage.ObjectLockConfig{Enabled: true}
	if in.DefaultRetention == nil {
		return cfg, nil
	}
	if !in.DefaultRetention.Mode.Valid() {
		return storage.ObjectLockConfig{}, invalidField("default_retention.mode", "The default_retention.mode field must be GOVERNANCE or COMPLIANCE.")
	}
	cfg.DefaultRetention = &storage.ObjectLockDefaultRetention{
		Mode:  in.DefaultRetention.Mode,
		Days:  in.DefaultRetention.Days,
		Years: in.DefaultRetention.Years,
	}
	if err := storage.ValidateObjectLockConfig(cfg); err != nil {
		msg := err.Error()
		var s3Err *storage.S3Error
		if errors.As(err, &s3Err) && s3Err.Message != "" {
			msg = s3Err.Message
		}
		return storage.ObjectLockConfig{}, invalidField("default_retention", msg)
	}
	return cfg, nil
}

func bucketObjectLockToView(bucket string, cfg storage.ObjectLockConfig) BucketObjectLock {
	view := BucketObjectLock{
		Bucket:  bucket,
		Enabled: cfg.Enabled,
	}
	if cfg.DefaultRetention != nil {
		view.DefaultRetention = &BucketLockDefaultRetention{
			Mode:  cfg.DefaultRetention.Mode,
			Days:  cfg.DefaultRetention.Days,
			Years: cfg.DefaultRetention.Years,
		}
	}
	return view
}
