package actions

import (
	"context"
	"errors"
	"fmt"

	"go.laravel.com/auth"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

// BucketLifecycle is the Control-Plane JSON representation of a bucket's lifecycle rules.
type BucketLifecycle struct {
	Bucket string           `json:"bucket"`
	Rules  []lifecycle.Rule `json:"rules"`
}

// AuthorizeBucketLifecycleManage checks authentication, bucket existence (404), and
// admin-or-owner RBAC (403) before request body decoding.
func AuthorizeBucketLifecycleManage(ctx context.Context, bucketName string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	return auth.Authorize(ctx, models.ManageBucketLifecycle(&bkt))
}

// GetBucketLifecycle returns the lifecycle configuration for bucketName.
// Returns 404 Not Found when no lifecycle configuration exists on the bucket.
func GetBucketLifecycle(ctx context.Context, bucketName string) (BucketLifecycle, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketLifecycle{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketLifecycle{}, err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketLifecycle{}, err
	}
	if err := auth.Authorize(ctx, models.ViewBucketLifecycle(&bkt)); err != nil {
		return BucketLifecycle{}, err
	}

	raw, err := svc.Store.GetBucketLifecycle(ctx, bkt.Name)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchLifecycleConfiguration) {
			return BucketLifecycle{}, notFoundErr("Lifecycle configuration not found.")
		}
		return BucketLifecycle{}, mapBucketStorageError(err)
	}
	cfg, err := lifecycle.DecodeConfigurationJSON(raw)
	if err != nil {
		return BucketLifecycle{}, fmt.Errorf("decode bucket lifecycle for %q: %w", bkt.Name, err)
	}
	return BucketLifecycle{
		Bucket: bkt.Name,
		Rules:  cfg.Rules,
	}, nil
}

// PutBucketLifecycle validates, normalizes, and replaces the lifecycle rules for bucketName.
func PutBucketLifecycle(ctx context.Context, bucketName string, cfg lifecycle.Configuration) (BucketLifecycle, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketLifecycle{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketLifecycle{}, err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketLifecycle{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketLifecycle(&bkt)); err != nil {
		return BucketLifecycle{}, err
	}

	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return BucketLifecycle{}, invalidField("rules", err.Error())
	}
	encoded, err := lifecycle.EncodeConfigurationJSON(norm)
	if err != nil {
		return BucketLifecycle{}, invalidField("rules", err.Error())
	}
	if err := svc.Store.PutBucketLifecycle(ctx, bkt.Name, encoded); err != nil {
		if errors.Is(err, storage.ErrInvalidArgument) {
			return BucketLifecycle{}, invalidField("rules", err.Error())
		}
		return BucketLifecycle{}, fmt.Errorf("put bucket lifecycle for %q: %w", bkt.Name, mapBucketStorageError(err))
	}
	return BucketLifecycle{
		Bucket: bkt.Name,
		Rules:  norm.Rules,
	}, nil
}

// DeleteBucketLifecycle removes the lifecycle configuration for bucketName idempotently.
func DeleteBucketLifecycle(ctx context.Context, bucketName string) error {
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
	if err := auth.Authorize(ctx, models.ManageBucketLifecycle(&bkt)); err != nil {
		return err
	}
	if err := svc.Store.DeleteBucketLifecycle(ctx, bkt.Name); err != nil {
		return mapBucketStorageError(err)
	}
	return nil
}

// RunBucketLifecycle executes an on-demand lifecycle evaluation pass against a
// single bucket, restricted to administrators and the bucket owner.
// When dryRun is true, candidate expirations and aborts are counted without
// mutating objects, versions, multipart uploads, or Prometheus counters.
func RunBucketLifecycle(ctx context.Context, bucketName string, dryRun bool) (lifecycle.BucketRunResult, error) {
	if models.CurrentUser(ctx) == nil {
		return lifecycle.BucketRunResult{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return lifecycle.BucketRunResult{}, err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return lifecycle.BucketRunResult{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketLifecycle(&bkt)); err != nil {
		return lifecycle.BucketRunResult{}, err
	}

	engine := &lifecycle.Engine{
		Store:         svc.Store,
		Audit:         svc.Audit,
		Notifications: svc.Notifications,
		VectorCleaner: svc.VectorCleaner,
		Logger:        svc.Logger,
	}
	res, runErr := engine.RunBucket(ctx, bkt.Name, lifecycle.RunOptions{DryRun: dryRun})
	if !dryRun && svc.Metrics != nil {
		if runErr != nil {
			svc.Metrics.RecordLifecycleRun(metrics.LifecycleOutcomeError)
		} else {
			svc.Metrics.RecordLifecycleRun(metrics.LifecycleOutcomeSuccess)
		}
		svc.Metrics.RecordLifecycleBucketResult(
			res.Bucket,
			res.ExpiredObjects+res.ExpiredDeleteMarkers,
			res.ExpiredNoncurrentVersions,
			res.AbortedMultiparts,
		)
	}
	if runErr != nil {
		return lifecycle.BucketRunResult{}, mapBucketStorageError(runErr)
	}
	return res, nil
}
