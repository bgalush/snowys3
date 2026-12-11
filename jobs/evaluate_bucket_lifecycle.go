package jobs

import (
	"context"
	"fmt"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/services"
)

// EvaluateBucketLifecycle runs enabled S3 lifecycle rules across all configured
// buckets in bounded batches and records bounded Prometheus lifecycle metrics.
type EvaluateBucketLifecycle struct{}

func (EvaluateBucketLifecycle) Handle(ctx context.Context) error {
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		return nil
	}

	engine := &lifecycle.Engine{
		Store:         svc.Store,
		Audit:         svc.Audit,
		Notifications: svc.Notifications,
		VectorCleaner: svc.VectorCleaner,
		Logger:        svc.Logger,
	}
	results, runErr := engine.RunAll(ctx, lifecycle.RunOptions{DryRun: false})

	if svc.Metrics != nil {
		for _, r := range results {
			svc.Metrics.RecordLifecycleBucketResult(
				r.Bucket,
				r.ExpiredObjects+r.ExpiredDeleteMarkers,
				r.ExpiredNoncurrentVersions,
				r.AbortedMultiparts,
			)
		}
		if runErr != nil {
			svc.Metrics.RecordLifecycleRun(metrics.LifecycleOutcomeError)
		} else {
			svc.Metrics.RecordLifecycleRun(metrics.LifecycleOutcomeSuccess)
		}
	}

	if runErr != nil {
		return fmt.Errorf("evaluate bucket lifecycle: %w", runErr)
	}
	return nil
}
