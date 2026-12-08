package bucketwebsite

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const maxWebsiteJSONBytes = 64 * 1024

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

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxWebsiteJSONBytes+1))
	if err != nil {
		return web.Fail(web.Errorf(http.StatusBadRequest, "Failed to read request body."))
	}
	if len(raw) > maxWebsiteJSONBytes {
		return web.Fail(web.Errorf(http.StatusUnprocessableEntity, "Website configuration exceeds maximum size of 64 KiB."))
	}

	var cfg storage.WebsiteConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return web.Fail(web.Errorf(http.StatusUnprocessableEntity, "Invalid website configuration JSON: %v", err))
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return web.Fail(web.Errorf(http.StatusUnprocessableEntity, "Unexpected trailing JSON content."))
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
