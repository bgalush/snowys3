package bucketgrants

import (
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

// UpsertGrant validates PUT /snowy/api/v1/buckets/{bucket}/grants/{user} input.
type UpsertGrant struct {
	Permissions []models.GrantPermission `json:"permissions"`
}

func (UpsertGrant) Authorize(r *web.Request) error {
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
	return auth.Authorize(r, models.ManageBucketGrants(&bkt))
}

func (f *UpsertGrant) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Permissions, rule.Required, rule.Min(1), rule.In(models.AllGrantPermissions()...)),
	)
}

// Index handles GET /snowy/api/v1/buckets/{bucket}/grants.
func Index(r *web.Request) *web.Response {
	page, err := actions.ListBucketGrantsPage(r, r.PathValue("bucket"), actions.ExtractPageQuery(r.URL.Query()))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(page)
}

// Upsert handles PUT /snowy/api/v1/buckets/{bucket}/grants/{user}.
func Upsert(r *web.Request) *web.Response {
	form, err := r.Validate[UpsertGrant]()
	if err != nil {
		return web.Fail(err)
	}

	grant, err := actions.UpsertBucketGrant(
		r,
		r.PathValue("bucket"),
		r.PathValue("user"),
		actions.UpsertBucketGrantInput{Permissions: form.Permissions},
	)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(grant)
}

// Destroy handles DELETE /snowy/api/v1/buckets/{bucket}/grants/{user}.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteBucketGrant(r, r.PathValue("bucket"), r.PathValue("user")); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}
