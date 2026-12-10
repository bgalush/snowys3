package bucketlock

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/apireq"
)

// Show handles GET /snowy/api/v1/buckets/{bucket}/lock.
func Show(r *web.Request) *web.Response {
	res, err := actions.GetBucketLock(r, r.PathValue("bucket"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Update handles PUT /snowy/api/v1/buckets/{bucket}/lock.
func Update(r *web.Request) *web.Response {
	bucketName := r.PathValue("bucket")
	if err := actions.AuthorizeBucketLockManage(r, bucketName); err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[actions.PutBucketLockInput](r, apireq.DefaultMaxJSONBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.PutBucketLock(r, bucketName, req)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}
