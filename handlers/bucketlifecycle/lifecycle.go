package bucketlifecycle

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/apireq"
	"github.com/bgalush/snowys3/internal/lifecycle"
)

type runLifecycleRequest struct {
	DryRun bool `json:"dry_run"`
}

// Show handles GET /snowy/api/v1/buckets/{bucket}/lifecycle.
func Show(r *web.Request) *web.Response {
	res, err := actions.GetBucketLifecycle(r, r.PathValue("bucket"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Update handles PUT /snowy/api/v1/buckets/{bucket}/lifecycle.
func Update(r *web.Request) *web.Response {
	bucketName := r.PathValue("bucket")
	if err := actions.AuthorizeBucketLifecycleManage(r, bucketName); err != nil {
		return web.Fail(err)
	}

	cfg, err := apireq.DecodeStrictJSON[lifecycle.Configuration](r, lifecycle.MaxLifecycleJSONBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.PutBucketLifecycle(r, bucketName, cfg)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Destroy handles DELETE /snowy/api/v1/buckets/{bucket}/lifecycle.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteBucketLifecycle(r, r.PathValue("bucket")); err != nil {
		return web.Fail(err)
	}
	return web.NoContent()
}

// Store handles POST /snowy/api/v1/buckets/{bucket}/lifecycle/run with optional JSON body {"dry_run": bool}.
func Store(r *web.Request) *web.Response {
	bucketName := r.PathValue("bucket")
	if err := actions.AuthorizeBucketLifecycleManage(r, bucketName); err != nil {
		return web.Fail(err)
	}
	if err := actions.EnforceBucketLifecycleRunRateLimit(r); err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[runLifecycleRequest](r, apireq.DefaultMaxJSONBytes, true)
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.RunBucketLifecycle(r, bucketName, req.DryRun)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(res)
}
