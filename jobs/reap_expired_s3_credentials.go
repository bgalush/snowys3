package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/services"
)

// ReapExpiredS3Credentials deletes expired S3 credentials from the metadata database.
type ReapExpiredS3Credentials struct{}

func (ReapExpiredS3Credentials) Handle(ctx context.Context) error {
	svc := services.From(ctx)
	logger := jobLogger(svc)
	runID := newJobRunID("reap-cred")
	start := time.Now()

	if svc != nil && svc.Audit != nil && svc.Audit.ShouldAudit(audit.CategorySystemMutation) {
		if err := svc.Audit.EmitIntent(ctx, audit.Event{
			RunID:    runID,
			Category: audit.CategorySystemMutation,
			Action:   "Auth.ReapExpiredCredentials",
			Actor:    audit.Actor{AuthType: audit.AuthTypeSystem},
		}); err != nil {
			logger.ErrorContext(ctx, "reap expired s3 credentials aborted: strict audit intent failed", "run_id", runID, "error", err)
			return fmt.Errorf("reap expired s3 credentials: audit intent failed: %w", err)
		}
	}

	reaped, err := actions.ReapExpiredS3Credentials(ctx)
	durationMS := time.Since(start).Milliseconds()

	var errCode string
	if err != nil {
		errCode = "ReapError"
		logger.ErrorContext(ctx, "reap expired s3 credentials failed", "run_id", runID, "duration_ms", durationMS, "error", err)
	} else if reaped > 0 {
		logger.InfoContext(ctx, "reaped expired s3 credentials", "run_id", runID, "reaped", reaped, "duration_ms", durationMS)
	}

	if svc != nil && svc.Audit != nil && svc.Audit.ShouldAudit(audit.CategorySystemMutation) && (reaped > 0 || err != nil || svc.Audit.IsStrict()) {
		if outErr := svc.Audit.EmitOutcome(ctx, audit.Event{
			RunID:      runID,
			Category:   audit.CategorySystemMutation,
			Action:     "Auth.ReapExpiredCredentials",
			Actor:      audit.Actor{AuthType: audit.AuthTypeSystem},
			DurationMS: durationMS,
			ErrorCode:  errCode,
		}); outErr != nil {
			logger.WarnContext(ctx, "reap expired s3 credentials audit outcome failed", "run_id", runID, "error", outErr)
		}
	}

	if err != nil {
		return fmt.Errorf("reap expired s3 credentials: %w", err)
	}
	return nil
}
