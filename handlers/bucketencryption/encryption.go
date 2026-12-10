package bucketencryption

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/apireq"
	"github.com/bgalush/snowys3/internal/storage"
)

type updateEncryptionRequest struct {
	SSEAlgorithm storage.SSEAlgorithm `json:"sse_algorithm"`
}

// Show handles GET /snowy/api/v1/buckets/{bucket}/encryption.
func Show(r *web.Request) *web.Response {
	res, err := actions.GetBucketEncryption(r, r.PathValue("bucket"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Update handles PUT /snowy/api/v1/buckets/{bucket}/encryption.
func Update(r *web.Request) *web.Response {
	bucketName := r.PathValue("bucket")
	if err := actions.AuthorizeBucketEncryptionManage(r, bucketName); err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[updateEncryptionRequest](r, apireq.DefaultMaxJSONBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.PutBucketEncryption(r, bucketName, req.SSEAlgorithm)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Destroy handles DELETE /snowy/api/v1/buckets/{bucket}/encryption.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteBucketEncryption(r, r.PathValue("bucket")); err != nil {
		return web.Fail(err)
	}
	return web.NoContent()
}
