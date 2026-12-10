package bucketpab

import (
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/apireq"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

// UpdatePublicAccessBlock validates PUT /snowy/api/v1/buckets/{bucket}/public-access-block input.
type UpdatePublicAccessBlock struct {
	BlockPublicAcls       bool `json:"block_public_acls"`
	IgnorePublicAcls      bool `json:"ignore_public_acls"`
	BlockPublicPolicy     bool `json:"block_public_policy"`
	RestrictPublicBuckets bool `json:"restrict_public_buckets"`
}

// Show handles GET /snowy/api/v1/buckets/{bucket}/public-access-block.
func Show(r *web.Request) *web.Response {
	pab, err := actions.GetBucketPublicAccessBlock(r, r.PathValue("bucket"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(pab)
}

// Update handles PUT /snowy/api/v1/buckets/{bucket}/public-access-block.
func Update(r *web.Request) *web.Response {
	if err := authorizeManagePublicAccessBlock(r); err != nil {
		return web.Fail(err)
	}

	form, err := apireq.DecodeStrictJSON[UpdatePublicAccessBlock](r, apireq.DefaultMaxJSONBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	pab, err := actions.PutBucketPublicAccessBlock(r, r.PathValue("bucket"), storage.PublicAccessBlock{
		BlockPublicAcls:       form.BlockPublicAcls,
		IgnorePublicAcls:      form.IgnorePublicAcls,
		BlockPublicPolicy:     form.BlockPublicPolicy,
		RestrictPublicBuckets: form.RestrictPublicBuckets,
	})
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(pab)
}

// Destroy handles DELETE /snowy/api/v1/buckets/{bucket}/public-access-block.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteBucketPublicAccessBlock(r, r.PathValue("bucket")); err != nil {
		return web.Fail(err)
	}
	return web.NoContent()
}

func authorizeManagePublicAccessBlock(r *web.Request) error {
	if err := auth.Authenticated(r); err != nil {
		return err
	}
	svc := services.From(r)
	if svc == nil || svc.Store == nil {
		return errors.New("storage store is not configured")
	}

	bkt, err := svc.Store.GetBucket(r, r.PathValue("bucket"))
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchBucket) || errors.Is(err, storage.ErrInvalidBucketName) {
			return web.Errorf(http.StatusNotFound, "Bucket not found.")
		}
		return err
	}
	return auth.Authorize(r, models.ManageBucketPublicAccessBlock(&bkt))
}
