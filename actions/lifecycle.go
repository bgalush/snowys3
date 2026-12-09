package actions

import (
	"context"

	"go.laravel.com/auth"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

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
	if err := authorizeBucketLifecycleUser(ctx, &bkt); err != nil {
		return lifecycle.BucketRunResult{}, err
	}

	engine := &lifecycle.Engine{
		Store:         svc.Store,
		Audit:         svc.Audit,
		Notifications: svc.Notifications,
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

func authorizeBucketLifecycleUser(ctx context.Context, bkt *storage.Bucket) error {
	return auth.Authorize(ctx, func(_ context.Context, user *models.User) error {
		switch user.Role {
		case models.RoleAdmin:
			return nil
		case models.RoleMember:
			if bkt != nil && bkt.OwnerID != nil && *bkt.OwnerID == user.ID {
				return nil
			}
			return auth.Deny("Only bucket owners and administrators may run bucket lifecycle evaluation.")
		case models.RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	})
}
