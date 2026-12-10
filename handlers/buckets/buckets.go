package buckets

import (
	"context"
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

// StoreBucket validates POST /snowy/api/v1/buckets input.
type StoreBucket struct {
	Name              string                      `json:"name"`
	StorageType       *storage.StorageType        `json:"storage_type"`
	AnonymousAccess   *storage.AnonymousAccess    `json:"anonymous_access"`
	CORSRules         []storage.CORSRule          `json:"cors_rules"`
	ObjectLockEnabled bool                        `json:"object_lock_enabled"`
	MaxBytes          validation.Sometimes[int64] `json:"max_bytes"`
	MaxObjects        validation.Sometimes[int64] `json:"max_objects"`
	Owner             string                      `json:"owner"`
}

func (StoreBucket) Authorize(r *web.Request) error {
	if err := auth.Authenticated(r); err != nil {
		return err
	}
	svc := services.From(r)
	allowMember := svc != nil && svc.Security.AllowMemberBucketCreate
	return auth.Authorize(r, models.CreateBucket(allowMember))
}

func (f *StoreBucket) Rules(r *web.Request) (validation.Rules, error) {
	if err := auth.Authorize(r, models.AssignBucketOwner(f.Owner)); err != nil {
		return validation.Rules{}, err
	}

	return validation.For(f,
		rule.Field(&f.Name, rule.Required, validBucketName()),
		rule.Field(&f.StorageType, rule.In(storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory)),
		rule.Field(&f.AnonymousAccess, rule.In(storage.AccessPrivate, storage.AccessDownload, storage.AccessPublic)),
		rule.Field(&f.CORSRules, validCORSRules(f.CORSRules)),
		rule.Field(&f.MaxBytes, rule.Required, rule.Min(0)),
		rule.Field(&f.MaxObjects, rule.Required, rule.Min(0)),
		rule.Field(&f.Owner, rule.Max(63)),
	), nil
}

// UpdateBucket validates PATCH /snowy/api/v1/buckets/{bucket} input.
type UpdateBucket struct {
	StorageType     validation.Sometimes[any]                     `json:"storage_type"`
	AnonymousAccess validation.Sometimes[storage.AnonymousAccess] `json:"anonymous_access"`
	CORSRules       validation.Sometimes[[]storage.CORSRule]      `json:"cors_rules"`
	MaxBytes        validation.Sometimes[int64]                   `json:"max_bytes"`
	MaxObjects      validation.Sometimes[int64]                   `json:"max_objects"`
	Owner           validation.Sometimes[*string]                 `json:"owner"`
}

func (UpdateBucket) Authorize(r *web.Request) error {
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
	return auth.Authorize(r, models.UpdateBucket(&bkt))
}

func (f *UpdateBucket) Rules(r *web.Request) (validation.Rules, error) {
	if f.Owner.Present {
		if err := auth.Authorize(r, models.TransferBucketOwner()); err != nil {
			return validation.Rules{}, err
		}
	}

	return validation.For(f,
		rule.Field(&f.StorageType, rule.Missing.Message("The storage_type field cannot be changed after creation.")),
		rule.Field(&f.AnonymousAccess, rule.Required, rule.In(storage.AccessPrivate, storage.AccessDownload, storage.AccessPublic)),
		rule.Field(&f.CORSRules, validCORSRules(f.CORSRules.Value)),
		rule.Field(&f.MaxBytes, rule.Required, rule.Min(0)),
		rule.Field(&f.MaxObjects, rule.Required, rule.Min(0)),
		rule.Field(&f.Owner, rule.Max(63)),
	), nil
}

func validBucketName() validation.Rule {
	return rule.Func(func(_ context.Context, field validation.Field) error {
		if !naming.ValidBucketName(field.String()) {
			return field.Fail("The bucket name is invalid or reserved.")
		}
		return nil
	})
}

func validCORSRules(rules []storage.CORSRule) validation.Rule {
	return rule.Func(func(_ context.Context, field validation.Field) error {
		if len(rules) == 0 {
			return nil
		}
		if err := actions.ValidateCORSRules(rules); err != nil {
			return field.Fail(err.Error())
		}
		return nil
	})
}

// Index handles GET /snowy/api/v1/buckets.
func Index(r *web.Request) *web.Response {
	page, err := actions.ListBucketsPage(r, actions.ExtractPageQuery(r.URL.Query()))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(page)
}

// Store handles POST /snowy/api/v1/buckets.
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[StoreBucket]()
	if err != nil {
		return web.Fail(err)
	}
	middleware.SetAuditBucket(r, form.Name)

	bucket, err := actions.CreateBucket(r, actions.CreateBucketInput{
		Name:              form.Name,
		StorageType:       form.StorageType,
		AnonymousAccess:   form.AnonymousAccess,
		CORSRules:         form.CORSRules,
		ObjectLockEnabled: form.ObjectLockEnabled,
		SetMaxBytes:       form.MaxBytes.Present,
		MaxBytes:          form.MaxBytes.Value,
		SetMaxObjects:     form.MaxObjects.Present,
		MaxObjects:        form.MaxObjects.Value,
		Owner:             form.Owner,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.Created(bucket)
}

// Show handles GET /snowy/api/v1/buckets/{bucket}.
func Show(r *web.Request) *web.Response {
	bucket, err := actions.GetBucket(r, r.PathValue("bucket"))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(bucket)
}

// Update handles PATCH /snowy/api/v1/buckets/{bucket}.
func Update(r *web.Request) *web.Response {
	form, err := r.Validate[UpdateBucket]()
	if err != nil {
		return web.Fail(err)
	}

	bucket, err := actions.UpdateBucket(r, r.PathValue("bucket"), actions.UpdateBucketInput{
		SetStorageType:     form.StorageType.Present,
		SetAnonymousAccess: form.AnonymousAccess.Present,
		AnonymousAccess:    form.AnonymousAccess.Value,
		SetCORSRules:       form.CORSRules.Present,
		CORSRules:          form.CORSRules.Value,
		SetMaxBytes:        form.MaxBytes.Present,
		MaxBytes:           form.MaxBytes.Value,
		SetMaxObjects:      form.MaxObjects.Present,
		MaxObjects:         form.MaxObjects.Value,
		SetOwner:           form.Owner.Present,
		Owner:              form.Owner.Value,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(bucket)
}

// Destroy handles DELETE /snowy/api/v1/buckets/{bucket} (with optional ?force=true&bypass_governance=true).
func Destroy(r *web.Request) *web.Response {
	force, err := parseDestroyBoolParam(r, "force", "The force query parameter must be true or false.")
	if err != nil {
		return web.Fail(err)
	}
	bypassGovernance, err := parseDestroyBoolParam(r, "bypass_governance", "The bypass_governance query parameter must be true or false.")
	if err != nil {
		return web.Fail(err)
	}
	if bypassGovernance && !force {
		return web.Fail(&web.InputError{
			Fields: validation.Errors{{
				Field:    "bypass_governance",
				Messages: []string{"The bypass_governance query parameter requires force=true."},
			}},
		})
	}

	if err := actions.DeleteBucketWithOptions(r, r.PathValue("bucket"), actions.DeleteBucketOptions{
		Force:            force,
		BypassGovernance: bypassGovernance,
	}); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}

func parseDestroyBoolParam(r *web.Request, name, errMsg string) (bool, error) {
	vals, ok := r.URL.Query()[name]
	if !ok {
		return false, nil
	}
	if len(vals) != 1 {
		return false, invalidDestroyQueryError(name, errMsg)
	}
	switch vals[0] {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, invalidDestroyQueryError(name, errMsg)
	}
}

func invalidDestroyQueryError(field, msg string) error {
	return &web.InputError{
		Fields: validation.Errors{{
			Field:    field,
			Messages: []string{msg},
		}},
	}
}
