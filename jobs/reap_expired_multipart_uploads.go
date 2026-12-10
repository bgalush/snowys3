package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"time"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/services"
)

// ReapExpiredMultipartUploads aborts expired multipart uploads across all configured
// storage backends, reclaiming bucket quota and unreferenced part blobs.
type ReapExpiredMultipartUploads struct{}

func (ReapExpiredMultipartUploads) Handle(ctx context.Context) error {
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		return nil
	}
	logger := jobLogger(svc)
	runID := newJobRunID("reap-mp")
	start := time.Now()

	if svc.Audit != nil && svc.Audit.ShouldAudit(audit.CategorySystemMutation) {
		if err := svc.Audit.EmitIntent(ctx, audit.Event{
			RunID:    runID,
			Category: audit.CategorySystemMutation,
			Action:   "Storage.ReapMultipartUploads",
			Actor:    audit.Actor{AuthType: audit.AuthTypeSystem},
		}); err != nil {
			logger.ErrorContext(ctx, "reap expired multipart uploads aborted: strict audit intent failed", "run_id", runID, "error", err)
			return fmt.Errorf("reap expired multipart uploads: audit intent failed: %w", err)
		}
	}

	reaped, err := svc.Store.ReapExpiredMultipartUploads(ctx)
	durationMS := time.Since(start).Milliseconds()

	var errCode string
	if err != nil {
		errCode = "ReapError"
		logger.ErrorContext(ctx, "reap expired multipart uploads failed", "run_id", runID, "duration_ms", durationMS, "error", err)
	} else if reaped > 0 {
		logger.InfoContext(ctx, "reaped expired multipart uploads", "run_id", runID, "reaped", reaped, "duration_ms", durationMS)
	}

	if svc.Audit != nil && svc.Audit.ShouldAudit(audit.CategorySystemMutation) && (reaped > 0 || err != nil || svc.Audit.IsStrict()) {
		if outErr := svc.Audit.EmitOutcome(ctx, audit.Event{
			RunID:      runID,
			Category:   audit.CategorySystemMutation,
			Action:     "Storage.ReapMultipartUploads",
			Actor:      audit.Actor{AuthType: audit.AuthTypeSystem},
			DurationMS: durationMS,
			ErrorCode:  errCode,
		}); outErr != nil {
			logger.WarnContext(ctx, "reap expired multipart uploads audit outcome failed", "run_id", runID, "error", outErr)
		}
	}

	if err != nil {
		return fmt.Errorf("reap expired multipart uploads: %w", err)
	}
	return nil
}

func jobLogger(svc *services.Services) *slog.Logger {
	if svc != nil && svc.Logger != nil {
		return svc.Logger
	}
	return slog.Default()
}

func newJobRunID(prefix string) string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return prefix + "-" + hex.EncodeToString(raw[:])
}
