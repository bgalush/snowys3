package bucketwebsite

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

// Show handles GET /snowy/api/v1/buckets/{bucket}/website.
func Show(r *web.Request) *web.Response {
	res, err := actions.GetBucketWebsite(r, r.PathValue("bucket"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Update handles PUT /snowy/api/v1/buckets/{bucket}/website.
func Update(r *web.Request) *web.Response {
	if err := authorizeManageWebsite(r); err != nil {
		return web.Fail(err)
	}

	cfg, err := apireq.DecodeStrictJSON[storage.WebsiteConfig](r, apireq.DefaultMaxJSONBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.PutBucketWebsite(r, r.PathValue("bucket"), cfg)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Destroy handles DELETE /snowy/api/v1/buckets/{bucket}/website.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteBucketWebsite(r, r.PathValue("bucket")); err != nil {
		return web.Fail(err)
	}
	return web.NoContent()
}

func authorizeManageWebsite(r *web.Request) error {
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
	return auth.Authorize(r, models.ManageBucketWebsite(&bkt))
}
