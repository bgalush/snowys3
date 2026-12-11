package keys

import (
	"context"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/models"
)

type userFilterQuery struct {
	User string `json:"user"`
}

func queryTargetUser(r *web.Request) (string, error) {
	q, err := r.Query[userFilterQuery]()
	if err != nil {
		return "", err
	}
	return q.User, nil
}

func parseBoolQueryParam(r *web.Request, name, errMsg string) (bool, error) {
	vals, ok := r.URL.Query()[name]
	if !ok {
		return false, nil
	}
	if len(vals) != 1 {
		return false, &web.InputError{
			Fields: validation.Errors{{Field: name, Messages: []string{errMsg}}},
		}
	}
	switch vals[0] {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, &web.InputError{
			Fields: validation.Errors{{Field: name, Messages: []string{errMsg}}},
		}
	}
}

type StoreKey struct {
	Name              string               `json:"name"`
	User              string               `json:"user"`
	Grants            any                  `json:"grants"`
	DefaultBucketType *storage.StorageType `json:"default_bucket_type"`
	ExpiresAt         *time.Time           `json:"expires_at"`
}

func (StoreKey) Authorize(r *web.Request) error {
	currentUser := models.CurrentUser(r)
	if currentUser == nil {
		return auth.ErrUnauthenticated
	}
	return auth.Authorize(r, models.CreateKeyForUser(currentUser.ID))
}

func (f *StoreKey) Rules(r *web.Request) (validation.Rules, error) {
	currentUser := models.CurrentUser(r)
	if currentUser != nil && currentUser.Role != models.RoleAdmin && f.User != "" && f.User != currentUser.Username {
		return validation.Rules{}, auth.Authorize(r, models.CreateKeyForUser(0))
	}

	return validation.For(f,
		rule.Field(&f.Name, rule.Required, validResourceSlug()),
		rule.Field(&f.User, rule.Max(63)),
		rule.Field(&f.Grants, rule.Required, validCredentialGrants()),
		rule.Field(&f.DefaultBucketType, rule.In(storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory)),
		rule.Field(&f.ExpiresAt, rule.After(date.Now(r))),
	), nil
}

type UpdateKey struct {
	Name              validation.Sometimes[string]               `json:"name"`
	Grants            validation.Sometimes[any]                  `json:"grants"`
	DefaultBucketType validation.Sometimes[*storage.StorageType] `json:"default_bucket_type"`
	ExpiresAt         validation.Sometimes[*time.Time]           `json:"expires_at"`
}

func (UpdateKey) Authorize(r *web.Request) error {
	targetUser, err := queryTargetUser(r)
	if err != nil {
		return err
	}
	return actions.AuthorizeKeyManage(r, r.PathValue("key"), targetUser)
}

func (f *UpdateKey) Rules(r *web.Request) (validation.Rules, error) {
	return validation.For(f,
		rule.Field(&f.Name, rule.Required, validResourceSlug()),
		rule.Field(&f.Grants, rule.Required, validCredentialGrants()),
		rule.Field(&f.DefaultBucketType, rule.In(storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory)),
		rule.Field(&f.ExpiresAt, rule.After(date.Now(r))),
	), nil
}

func validResourceSlug() validation.Rule {
	return rule.Func(func(_ context.Context, field validation.Field) error {
		if !naming.ValidResourceSlug(field.String()) {
			return field.Fail("The :attribute format is invalid.")
		}
		return nil
	})
}

func validCredentialGrants() validation.Rule {
	return rule.Func(func(_ context.Context, field validation.Field) error {
		if _, err := models.ParseCredentialGrants(field.Value); err != nil {
			return field.Fail(err.Error())
		}
		return nil
	})
}

// Index handles GET /snowy/api/v1/keys.
func Index(r *web.Request) *web.Response {
	targetUser, err := queryTargetUser(r)
	if err != nil {
		return web.Fail(err)
	}
	all, err := parseBoolQueryParam(r, "all", "The all query parameter must be true or false.")
	if err != nil {
		return web.Fail(err)
	}

	page, err := actions.ListKeysPage(r, targetUser, all, actions.ExtractPageQuery(r.URL.Query()))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(page)
}

// Store handles POST /snowy/api/v1/keys.
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[StoreKey]()
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.CreateKey(r, actions.CreateKeyInput{
		Name:              form.Name,
		User:              form.User,
		Grants:            form.Grants,
		DefaultBucketType: form.DefaultBucketType,
		ExpiresAt:         form.ExpiresAt,
	})
	if err != nil {
		return web.Fail(err)
	}
	middleware.SetAuditResource(r, "key", res.Credential.AccessKeyID)

	return web.Created(res)
}

// Show handles GET /snowy/api/v1/keys/{key}.
func Show(r *web.Request) *web.Response {
	targetUser, err := queryTargetUser(r)
	if err != nil {
		return web.Fail(err)
	}

	cred, err := actions.GetKey(r, r.PathValue("key"), targetUser)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(cred)
}

// Update handles PATCH /snowy/api/v1/keys/{key}.
func Update(r *web.Request) *web.Response {
	form, err := r.Validate[UpdateKey]()
	if err != nil {
		return web.Fail(err)
	}

	targetUser, err := queryTargetUser(r)
	if err != nil {
		return web.Fail(err)
	}

	cred, err := actions.UpdateKey(r, r.PathValue("key"), targetUser, actions.UpdateKeyInput{
		SetName:              form.Name.Present,
		Name:                 form.Name.Value,
		SetGrants:            form.Grants.Present,
		Grants:               form.Grants.Value,
		SetDefaultBucketType: form.DefaultBucketType.Present,
		DefaultBucketType:    form.DefaultBucketType.Value,
		SetExpiresAt:         form.ExpiresAt.Present,
		ExpiresAt:            form.ExpiresAt.Value,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(cred)
}

// Destroy handles DELETE /snowy/api/v1/keys/{key}.
func Destroy(r *web.Request) *web.Response {
	targetUser, err := queryTargetUser(r)
	if err != nil {
		return web.Fail(err)
	}

	if err := actions.DeleteKey(r, r.PathValue("key"), targetUser); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}
