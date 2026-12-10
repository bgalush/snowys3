package workflows

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"go.laravel.com/workflow"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/filetreescan"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
)

const (
	// ScanBucketWorkflowName is the stable registered name for ScanBucketWorkflow.
	ScanBucketWorkflowName = "filetree.scan_bucket"

	// DefaultScanBatchSize is the default number of keys processed per durable step.
	DefaultScanBatchSize = filetreescan.DefaultBatchSize
)

// ScanBucketStartKey returns the workflow.StartOnce deduplication key scoped
// to a specific bucket identity so recreating a deleted bucket name cannot
// collide with an older bucket's active/pending scan run.
func ScanBucketStartKey(bucketID int64, bucketName string) string {
	return fmt.Sprintf("filetree-scan:%d:%s", bucketID, bucketName)
}

// ScanBucketWorkflow durably scans a filetree bucket in bounded cursor-paginated
// batches, optionally pruning missing rows and reconciling bucket quota counters.
type ScanBucketWorkflow struct {
	BucketID   int64  `json:"bucket_id"`
	BucketName string `json:"bucket_name"`
	Prune      bool   `json:"prune"`
	BatchSize  int    `json:"batch_size,omitempty"`
}

// WorkflowName returns a stable identifier independent of Go package or struct renames.
func (ScanBucketWorkflow) WorkflowName() string {
	return ScanBucketWorkflowName
}

type scanPageResult struct {
	Batch      filetreescan.BatchResult `json:"batch"`
	KeysCount  int                      `json:"keys_count"`
	NextCursor string                   `json:"next_cursor,omitempty"`
	HasMore    bool                     `json:"has_more"`
}

// Handle executes the durable bounded-memory filetree bucket scan workflow.
func (w ScanBucketWorkflow) Handle(run *workflow.Run) (filetreescan.ScanResult, error) {
	batchSize := w.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultScanBatchSize
	}

	run.SetAttribute("bucket", w.BucketName)
	if w.BucketID > 0 {
		run.SetAttribute("bucket_id", strconv.FormatInt(w.BucketID, 10))
	}
	run.SetAttribute("prune", strconv.FormatBool(w.Prune))
	run.SetAttribute("phase", "listing")

	start := time.Now()
	bucketID, err := run.Step("resolve-bucket", w.resolveBucket)
	if err != nil {
		return filetreescan.ScanResult{}, err
	}
	if bucketID > 0 {
		run.SetAttribute("bucket_id", strconv.FormatInt(bucketID, 10))
	}

	if _, err := run.Step("audit-intent", w.emitAuditIntent(string(run.ID()))); err != nil {
		return filetreescan.ScanResult{}, err
	}

	run.SetAttribute("keys_total", "0")
	run.SetAttribute("batches_total", "0")
	run.SetAttribute("batches_completed", "0")
	run.SetAttribute("phase", "scanning")

	result := filetreescan.ScanResult{
		Bucket: w.BucketName,
		Prune:  w.Prune,
	}

	var (
		cursor           string
		batchesCompleted int
	)
	for pageIdx := 0; ; pageIdx++ {
		pageRes, err := run.Step(fmt.Sprintf("scan-page-%d", pageIdx), w.scanPage(bucketID, cursor, batchSize))
		if err != nil {
			w.recordFailureOutcome(run, start, err)
			return filetreescan.ScanResult{}, err
		}
		result.TotalDiskFiles += int64(pageRes.KeysCount)
		result.Added += pageRes.Batch.Added
		result.Modified += pageRes.Batch.Modified
		result.Unchanged += pageRes.Batch.Unchanged
		result.Skipped += pageRes.Batch.Skipped
		result.BytesRead += pageRes.Batch.BytesRead

		if pageRes.KeysCount > 0 {
			batchesCompleted++
		}
		batchesTotal := batchesCompleted
		if pageRes.HasMore {
			batchesTotal = batchesCompleted + 1
		}
		run.SetAttribute("keys_total", strconv.FormatInt(result.TotalDiskFiles, 10))
		run.SetAttribute("batches_completed", strconv.Itoa(batchesCompleted))
		run.SetAttribute("batches_total", strconv.Itoa(batchesTotal))

		cursor = pageRes.NextCursor
		if !pageRes.HasMore {
			break
		}
	}

	if w.Prune {
		run.SetAttribute("phase", "pruning")
		pruned, err := run.Step("prune-missing", w.pruneMissing(bucketID))
		if err != nil {
			w.recordFailureOutcome(run, start, err)
			return filetreescan.ScanResult{}, err
		}
		result.Pruned = pruned
	}

	run.SetAttribute("phase", "reconciling")
	counters, err := run.Step("reconcile-counters", w.reconcileCounters(bucketID))
	if err != nil {
		w.recordFailureOutcome(run, start, err)
		return filetreescan.ScanResult{}, err
	}
	result.LogicalBytes = counters.LogicalBytes
	result.ObjectCount = counters.ObjectCount
	run.SetAttribute("phase", "completed")

	_, _ = run.Step("audit-outcome", w.emitAuditOutcome(string(run.ID()), result, time.Since(start).Milliseconds()))

	return result, nil
}

func (w ScanBucketWorkflow) emitAuditIntent(runID string) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		svc := services.From(ctx)
		if svc == nil || svc.Audit == nil || !svc.Audit.ShouldAudit(audit.CategorySystemMutation) {
			return true, nil
		}
		if err := svc.Audit.EmitIntent(ctx, audit.Event{
			RunID:        runID,
			Category:     audit.CategorySystemMutation,
			Action:       "Filetree.ScanBucket",
			Actor:        audit.Actor{AuthType: audit.AuthTypeSystem},
			ResourceType: "bucket",
			ResourceID:   w.BucketName,
			Bucket:       w.BucketName,
		}); err != nil {
			scanLogger(svc).ErrorContext(ctx, "filetree scan aborted: strict audit intent failed",
				"run_id", runID,
				"bucket", w.BucketName,
				"error", err,
			)
			return false, workflow.Fatal(fmt.Errorf("scan bucket audit intent failed: %w", err))
		}
		return true, nil
	}
}

func (w ScanBucketWorkflow) emitAuditOutcome(runID string, res filetreescan.ScanResult, durationMS int64) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		svc := services.From(ctx)
		logger := scanLogger(svc)
		logger.InfoContext(ctx, "filetree bucket scan completed",
			"run_id", runID,
			"bucket", w.BucketName,
			"prune", w.Prune,
			"added", res.Added,
			"modified", res.Modified,
			"pruned", res.Pruned,
			"bytes_read", res.BytesRead,
			"duration_ms", durationMS,
		)
		if svc != nil && svc.Audit != nil && svc.Audit.ShouldAudit(audit.CategorySystemMutation) {
			if err := svc.Audit.EmitOutcome(ctx, audit.Event{
				RunID:        runID,
				Category:     audit.CategorySystemMutation,
				Action:       "Filetree.ScanBucket",
				Actor:        audit.Actor{AuthType: audit.AuthTypeSystem},
				ResourceType: "bucket",
				ResourceID:   w.BucketName,
				Bucket:       w.BucketName,
				BytesOut:     res.BytesRead,
				DurationMS:   durationMS,
			}); err != nil {
				logger.WarnContext(ctx, "filetree bucket scan audit outcome failed", "run_id", runID, "bucket", w.BucketName, "error", err)
			}
		}
		return true, nil
	}
}

func (w ScanBucketWorkflow) recordFailureOutcome(run *workflow.Run, start time.Time, scanErr error) {
	runID := string(run.ID())
	durationMS := time.Since(start).Milliseconds()
	errMsg := ""
	if scanErr != nil {
		errMsg = scanErr.Error()
	}
	_, _ = run.Step("audit-failure-outcome", func(ctx context.Context) (bool, error) {
		svc := services.From(ctx)
		logger := scanLogger(svc)
		logger.ErrorContext(ctx, "filetree bucket scan failed",
			"run_id", runID,
			"bucket", w.BucketName,
			"duration_ms", durationMS,
			"error", errMsg,
		)
		if svc != nil && svc.Audit != nil && svc.Audit.ShouldAudit(audit.CategorySystemMutation) {
			if err := svc.Audit.EmitOutcome(ctx, audit.Event{
				RunID:        runID,
				Category:     audit.CategorySystemMutation,
				Action:       "Filetree.ScanBucket",
				Actor:        audit.Actor{AuthType: audit.AuthTypeSystem},
				ResourceType: "bucket",
				ResourceID:   w.BucketName,
				Bucket:       w.BucketName,
				DurationMS:   durationMS,
				ErrorCode:    "ScanFailed",
			}); err != nil {
				logger.WarnContext(ctx, "filetree bucket scan failure audit outcome failed", "run_id", runID, "bucket", w.BucketName, "error", err)
			}
		}
		return true, nil
	})
}

func scanLogger(svc *services.Services) *slog.Logger {
	if svc != nil && svc.Logger != nil {
		return svc.Logger
	}
	return slog.Default()
}

func (w ScanBucketWorkflow) resolveBucket(ctx context.Context) (int64, error) {
	svc, err := requireScanServices(ctx)
	if err != nil {
		return 0, workflow.Fatal(err)
	}

	bkt, err := svc.Store.GetBucket(ctx, w.BucketName)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchBucket) || errors.Is(err, storage.ErrInvalidBucketName) {
			return 0, workflow.Fatal(fmt.Errorf("bucket %q not found: %w", w.BucketName, err))
		}
		return 0, err
	}
	if bkt.StorageType != storage.StorageFiletree {
		return 0, workflow.Fatal(fmt.Errorf("bucket %q has storage type %q, not filetree", w.BucketName, bkt.StorageType))
	}
	if w.BucketID > 0 && bkt.ID != w.BucketID {
		return 0, workflow.Fatal(fmt.Errorf("bucket %q identity changed (expected id %d, got %d)", w.BucketName, w.BucketID, bkt.ID))
	}
	return bkt.ID, nil
}

func (w ScanBucketWorkflow) scanPage(bucketID int64, afterKey string, batchSize int) func(context.Context) (scanPageResult, error) {
	return func(ctx context.Context) (scanPageResult, error) {
		svc, err := requireScanServices(ctx)
		if err != nil {
			return scanPageResult{}, workflow.Fatal(err)
		}

		keys, hasMore, err := filetreescan.ListCandidateKeysPage(ctx, svc.Dirs, w.BucketName, afterKey, batchSize)
		if err != nil {
			if isFatalScanError(err) {
				return scanPageResult{}, workflow.Fatal(err)
			}
			return scanPageResult{}, err
		}
		if len(keys) == 0 {
			return scanPageResult{HasMore: false}, nil
		}

		batchRes, err := filetreescan.ProcessBatch(ctx, svc.Dirs, svc.WriterGate, bucketID, w.BucketName, keys)
		if err != nil {
			if isFatalScanError(err) {
				return scanPageResult{}, workflow.Fatal(err)
			}
			return scanPageResult{}, err
		}
		return scanPageResult{
			Batch:      batchRes,
			KeysCount:  len(keys),
			NextCursor: keys[len(keys)-1],
			HasMore:    hasMore,
		}, nil
	}
}

func (w ScanBucketWorkflow) pruneMissing(bucketID int64) func(context.Context) (int64, error) {
	return func(ctx context.Context) (int64, error) {
		svc, err := requireScanServices(ctx)
		if err != nil {
			return 0, workflow.Fatal(err)
		}
		pruned, err := filetreescan.PruneMissing(ctx, svc.Dirs, svc.WriterGate, bucketID, w.BucketName)
		if err != nil {
			if isFatalScanError(err) {
				return 0, workflow.Fatal(err)
			}
			return 0, err
		}
		return pruned, nil
	}
}

func (w ScanBucketWorkflow) reconcileCounters(bucketID int64) func(context.Context) (filetreescan.BucketCounters, error) {
	return func(ctx context.Context) (filetreescan.BucketCounters, error) {
		svc, err := requireScanServices(ctx)
		if err != nil {
			return filetreescan.BucketCounters{}, workflow.Fatal(err)
		}
		counters, err := filetreescan.ReconcileBucketCounters(ctx, svc.WriterGate, bucketID)
		if err != nil {
			if isFatalScanError(err) {
				return filetreescan.BucketCounters{}, workflow.Fatal(err)
			}
			return filetreescan.BucketCounters{}, err
		}
		return counters, nil
	}
}

func isFatalScanError(err error) bool {
	return errors.Is(err, storage.ErrNoSuchBucket) ||
		errors.Is(err, storage.ErrInvalidBucketName) ||
		errors.Is(err, storage.ErrConflict)
}

func requireScanServices(ctx context.Context) (*services.Services, error) {
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		return nil, errors.New("storage services are not configured")
	}
	return svc, nil
}
