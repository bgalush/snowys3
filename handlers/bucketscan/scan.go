package bucketscan

import (
	"errors"
	"net/http"

	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
)

// ScanBucket validates POST /snowy/api/v1/buckets/{bucket}/scan input.
type ScanBucket struct {
	DryRun bool `json:"dry_run"`
	Prune  bool `json:"prune"`
}

// Authorize ensures the caller is authenticated and authorized to scan the target bucket.
func (ScanBucket) Authorize(r *web.Request) error {
	return actions.AuthorizeBucketScan(r, r.PathValue("bucket"))
}

// Rules returns validation rules for ScanBucket.
func (f *ScanBucket) Rules() validation.Rules {
	return validation.For(f)
}

// Store handles POST /snowy/api/v1/buckets/{bucket}/scan.
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[ScanBucket]()
	if err != nil {
		return web.Fail(err)
	}

	bucketName := r.PathValue("bucket")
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
