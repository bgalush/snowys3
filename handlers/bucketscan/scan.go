package bucketscan

import (
	"errors"
	"net/http"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/apireq"
	"github.com/bgalush/snowys3/middleware"
)

// ScanBucket validates POST /snowy/api/v1/buckets/{bucket}/scan input.
type ScanBucket struct {
	DryRun bool `json:"dry_run"`
	Prune  bool `json:"prune"`
}

// Store handles POST /snowy/api/v1/buckets/{bucket}/scan.
func Store(r *web.Request) *web.Response {
	bucketName := r.PathValue("bucket")
	if err := actions.AuthorizeBucketScan(r, bucketName); err != nil {
		return web.Fail(err)
	}
	if err := actions.EnforceBucketScanRateLimit(r); err != nil {
		return web.Fail(err)
	}

	form, err := apireq.DecodeStrictJSON[ScanBucket](r, apireq.DefaultMaxJSONBytes, true)
	if err != nil {
		return web.Fail(err)
	}

	if form.DryRun {
		res, err := actions.DryRunBucketScan(r, bucketName, form.Prune)
		if err != nil {
			return web.Fail(err)
		}
		return web.JSON(res)
	}

	res, err := actions.StartBucketScan(r, bucketName, form.Prune)
	if err != nil {
		var conflict *actions.ScanConflictError
		if errors.As(err, &conflict) {
			return web.JSON(actions.ScanConflictResponse{
				Message: conflict.Error(),
				RunID:   conflict.RunID,
			}).WithStatus(http.StatusConflict)
		}
		return web.Fail(err)
	}
	middleware.SetAuditResource(r, "bucket_scan", res.RunID)
	middleware.SetAuditRunID(r, res.RunID)

	return web.JSON(res).WithStatus(http.StatusAccepted)
}

// Show handles GET /snowy/api/v1/buckets/{bucket}/scan/{run_id}.
func Show(r *web.Request) *web.Response {
	res, err := actions.GetBucketScan(r, r.PathValue("bucket"), r.PathValue("run_id"))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(res)
}
