package bucketversioning

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/apireq"
	"github.com/bgalush/snowys3/internal/storage"
)

type updateVersioningRequest struct {
	Status storage.VersioningStatus `json:"status"`
}

// Show handles GET /snowy/api/v1/buckets/{bucket}/versioning.
func Show(r *web.Request) *web.Response {
	res, err := actions.GetBucketVersioning(r, r.PathValue("bucket"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Update handles PUT /snowy/api/v1/buckets/{bucket}/versioning.
func Update(r *web.Request) *web.Response {
	bucketName := r.PathValue("bucket")
	if err := actions.AuthorizeBucketVersioningManage(r, bucketName); err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[updateVersioningRequest](r, apireq.DefaultMaxJSONBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.PutBucketVersioning(r, bucketName, req.Status)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}
