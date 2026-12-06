package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/workflow"

	"github.com/bgalush/snowys3/internal/filetreescan"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/workflows"
)

// ScanConflictError is returned by StartBucketScan when an unfinished scan run
// already holds the per-bucket StartOnce deduplication key.
type ScanConflictError struct {
	Bucket string
	RunID  string
}

func (e *ScanConflictError) Error() string {
	return "A scan is already running for this bucket."
}

// ScanConflictResponse is the 409 Conflict JSON body returned when a scan is already running.
type ScanConflictResponse struct {
	Message string `json:"message"`
	RunID   string `json:"run_id"`
}

// ScanResponse is returned by POST /snowy/api/v1/buckets/{bucket}/scan when dry_run is true (200 OK).
type ScanResponse struct {
	Bucket string                    `json:"bucket"`
	DryRun bool                      `json:"dry_run"`
	Prune  bool                      `json:"prune"`
	Status string                    `json:"status"`
	Result filetreescan.DryRunResult `json:"result"`
}

// ScanProgress summarizes chunked batch progress for a ScanBucketWorkflow run.
type ScanProgress struct {
	KeysTotal        int `json:"keys_total"`
	BatchesTotal     int `json:"batches_total"`
	BatchesCompleted int `json:"batches_completed"`
}

// ScanRunResponse is returned by POST /snowy/api/v1/buckets/{bucket}/scan (202 Accepted)
// and GET /snowy/api/v1/buckets/{bucket}/scan/{run_id} (200 OK).
type ScanRunResponse struct {
	RunID     string                   `json:"run_id"`
	Bucket    string                   `json:"bucket"`
	DryRun    bool                     `json:"dry_run"`
	Prune     bool                     `json:"prune"`
	Status    workflow.Status          `json:"status"`
	Phase     string                   `json:"phase,omitempty"`
	Progress  *ScanProgress            `json:"progress,omitempty"`
	Result    *filetreescan.ScanResult `json:"result,omitempty"`
	Error     string                   `json:"error,omitempty"`
	CreatedAt time.Time                `json:"created_at"`
	UpdatedAt time.Time                `json:"updated_at"`
}

// AuthorizeBucketScan enforces authentication, bucket existence (404), and
// admin-or-bucket-owner RBAC (403 for auditors, non-owner members, and
// collaborators including those holding manage grants).
func AuthorizeBucketScan(ctx context.Context, bucketName string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	return authorizeBucketScanUser(ctx, &bkt)
}

// DryRunBucketScan executes a synchronous stat-only preview diff for a filetree bucket.
func DryRunBucketScan(ctx context.Context, bucketName string, prune bool) (ScanResponse, error) {
	bkt, svc, err := requireFiletreeBucketForScan(ctx, bucketName)
	if err != nil {
		return ScanResponse{}, err
	}

	dryRes, err := filetreescan.DryRun(ctx, svc.Dirs, bkt.Name, prune)
	if err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return ScanResponse{}, conflictErr("Bucket root is not a regular directory.")
		}
		return ScanResponse{}, fmt.Errorf("dry-run bucket scan %q: %w", bkt.Name, err)
	}

	return ScanResponse{
		Bucket: bkt.Name,
		DryRun: true,
		Prune:  prune,
		Status: string(workflow.Completed),
		Result: dryRes,
	}, nil
}

// StartBucketScan starts a durable ScanBucketWorkflow via workflow.StartOnce,
// returning *ScanConflictError carrying the active run_id when a scan is already in progress.
func StartBucketScan(ctx context.Context, bucketName string, prune bool) (ScanRunResponse, error) {
	bkt, _, err := requireFiletreeBucketForScan(ctx, bucketName)
	if err != nil {
		return ScanRunResponse{}, err
	}

	started, err := workflow.
		Attribute("bucket", bkt.Name).
		Attribute("bucket_id", strconv.FormatInt(bkt.ID, 10)).
		Attribute("prune", strconv.FormatBool(prune)).
		StartOnce(ctx, workflows.ScanBucketStartKey(bkt.ID, bkt.Name), workflows.ScanBucketWorkflow{
			BucketID:   bkt.ID,
			BucketName: bkt.Name,
			Prune:      prune,
		})
	if err != nil {
		return ScanRunResponse{}, fmt.Errorf("start bucket scan workflow %q: %w", bkt.Name, err)
	}
	if started.Outcome == workflow.StartedExisting {
		return ScanRunResponse{}, &ScanConflictError{
			Bucket: bkt.Name,
			RunID:  string(started.ID),
		}
	}

	if info, found, findErr := workflow.Find(ctx, started.ID); findErr == nil && found {
		return scanRunResponseFromInfo(bkt.Name, prune, info), nil
	}

	now := date.Now(ctx).UTC()
	return ScanRunResponse{
		RunID:     string(started.ID),
		Bucket:    bkt.Name,
		DryRun:    false,
		Prune:     prune,
		Status:    workflow.Pending,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

// GetBucketScan inspects the durable ScanBucketWorkflow status and summary for runID
// scoped strictly to bucketName (returning 404 if missing or belonging to another bucket).
func GetBucketScan(ctx context.Context, bucketName, runID string) (ScanRunResponse, error) {
	bkt, _, err := requireFiletreeBucketForScan(ctx, bucketName)
	if err != nil {
		return ScanRunResponse{}, err
	}
	if strings.TrimSpace(runID) == "" {
		return ScanRunResponse{}, notFoundErr("Bucket scan run not found.")
	}

	info, found, err := workflow.Find(ctx, workflow.RunID(runID))
	if err != nil {
		return ScanRunResponse{}, fmt.Errorf("lookup bucket scan run %q: %w", runID, err)
	}
	if !found ||
		info.Workflow != workflows.ScanBucketWorkflowName ||
		info.Attributes["bucket"] != bkt.Name ||
		info.Attributes["bucket_id"] != strconv.FormatInt(bkt.ID, 10) {
		return ScanRunResponse{}, notFoundErr("Bucket scan run not found.")
	}

	prune := info.Attributes["prune"] == "true"
	return scanRunResponseFromInfo(bkt.Name, prune, info), nil
}

func requireFiletreeBucketForScan(ctx context.Context, bucketName string) (storage.Bucket, *services.Services, error) {
	if models.CurrentUser(ctx) == nil {
		return storage.Bucket{}, nil, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return storage.Bucket{}, nil, err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return storage.Bucket{}, nil, err
	}
	if err := authorizeBucketScanUser(ctx, &bkt); err != nil {
		return storage.Bucket{}, nil, err
	}
	if bkt.StorageType != storage.StorageFiletree {
		return storage.Bucket{}, nil, invalidField("storage_type", "Bucket scanning is only supported for filetree buckets.")
	}
	return bkt, svc, nil
}

func authorizeBucketScanUser(ctx context.Context, bkt *storage.Bucket) error {
	return auth.Authorize(ctx, func(_ context.Context, user *models.User) error {
		switch user.Role {
		case models.RoleAdmin:
			return nil
		case models.RoleMember:
			if bkt != nil && bkt.OwnerID != nil && *bkt.OwnerID == user.ID {
				return nil
			}
			return auth.Deny("Only bucket owners and administrators may scan buckets.")
		case models.RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	})
}

func scanRunResponseFromInfo(bucketName string, prune bool, info workflow.RunInfo) ScanRunResponse {
	resp := ScanRunResponse{
		RunID:     string(info.ID),
		Bucket:    bucketName,
		DryRun:    false,
		Prune:     prune,
		Status:    info.Status,
		Phase:     info.Attributes["phase"],
		Error:     info.Error,
		CreatedAt: info.CreatedAt.UTC(),
		UpdatedAt: latestRunTimestamp(info).UTC(),
	}

	if keysTotal, ok := parseIntAttr(info.Attributes, "keys_total"); ok {
		batchesTotal, _ := parseIntAttr(info.Attributes, "batches_total")
		batchesCompleted, _ := parseIntAttr(info.Attributes, "batches_completed")
		resp.Progress = &ScanProgress{
			KeysTotal:        keysTotal,
			BatchesTotal:     batchesTotal,
			BatchesCompleted: batchesCompleted,
		}
	}

	if info.Status == workflow.Completed && len(info.Output) > 0 && string(info.Output) != "null" {
		var res filetreescan.ScanResult
		if err := json.Unmarshal(info.Output, &res); err == nil {
			resp.Result = &res
		}
	}

	return resp
}

func parseIntAttr(attrs map[string]string, key string) (int, bool) {
	raw, ok := attrs[key]
	if !ok || raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return n, true
}

func latestRunTimestamp(info workflow.RunInfo) time.Time {
	ts := info.CreatedAt
	if info.FinishedAt.After(ts) {
		ts = info.FinishedAt
	}
	for _, step := range info.Steps {
		if step.StartedAt.After(ts) {
			ts = step.StartedAt
		}
		if step.FinishedAt.After(ts) {
			ts = step.FinishedAt
		}
	}
	return ts
}
