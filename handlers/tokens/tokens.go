package tokens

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

type StoreToken struct {
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expires_at"`
	User      string     `json:"user"`
}

func (StoreToken) Authorize(r *web.Request) error {
	currentUser := models.CurrentUser(r)
	if currentUser == nil {
		return auth.ErrUnauthenticated
	}
	return auth.Authorize(r, models.CreateTokenForUser(currentUser.ID))
}

func (f *StoreToken) Rules(r *web.Request) (validation.Rules, error) {
	currentUser := models.CurrentUser(r)
	if currentUser != nil && currentUser.Role != models.RoleAdmin && f.User != "" && f.User != currentUser.Username {
		return validation.Rules{}, auth.Authorize(r, models.CreateTokenForUser(0))
	}
	return validation.For(f,
		rule.Field(&f.Name, rule.Required, validResourceSlug()),
		rule.Field(&f.ExpiresAt, rule.After(date.Now(r))),
		rule.Field(&f.User, rule.Max(63)),
	), nil
}

type UpdateToken struct {
	Name      validation.Sometimes[string]     `json:"name"`
	ExpiresAt validation.Sometimes[*time.Time] `json:"expires_at"`
}

func (UpdateToken) Authorize(r *web.Request) error {
	targetUser, err := queryTargetUser(r)
	if err != nil {
		return err
	}
	return actions.AuthorizeTokenManage(r, r.PathValue("token"), targetUser)
}

func (f *UpdateToken) Rules(r *web.Request) (validation.Rules, error) {
	return validation.For(f,
		rule.Field(&f.Name, rule.Required, validResourceSlug()),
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

// Index handles GET /snowy/api/v1/auth/tokens.
func Index(r *web.Request) *web.Response {
	targetUser, err := queryTargetUser(r)
	if err != nil {
		return web.Fail(err)
	}

	page, err := actions.ListTokensPage(r, targetUser, actions.ExtractPageQuery(r.URL.Query()))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(page)
}

// Show handles GET /snowy/api/v1/auth/tokens/{token}.
func Show(r *web.Request) *web.Response {
	targetUser, err := queryTargetUser(r)
	if err != nil {
		return web.Fail(err)
	}

	tok, err := actions.GetToken(r, r.PathValue("token"), targetUser)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(tok)
}

// Store handles POST /snowy/api/v1/auth/tokens.
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[StoreToken]()
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.CreateToken(r, actions.CreateTokenInput{
		Name:      form.Name,
		ExpiresAt: form.ExpiresAt,
		User:      form.User,
	})
	if err != nil {
		return web.Fail(err)
	}
	middleware.SetAuditResource(r, "token", res.TokenInfo.TokenID)

	return web.Created(res)
}

// Update handles PATCH /snowy/api/v1/auth/tokens/{token}.
func Update(r *web.Request) *web.Response {
	form, err := r.Validate[UpdateToken]()
	if err != nil {
		return web.Fail(err)
	}

	targetUser, err := queryTargetUser(r)
	if err != nil {
		return web.Fail(err)
	}

	tok, err := actions.UpdateToken(r, r.PathValue("token"), targetUser, actions.UpdateTokenInput{
		SetName:      form.Name.Present,
		Name:         form.Name.Value,
		SetExpiresAt: form.ExpiresAt.Present,
		ExpiresAt:    form.ExpiresAt.Value,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(tok)
}

// Destroy handles DELETE /snowy/api/v1/auth/tokens/{token}.
func Destroy(r *web.Request) *web.Response {
	targetUser, err := queryTargetUser(r)
	if err != nil {
		return web.Fail(err)
	}

	if err := actions.DeleteToken(r, r.PathValue("token"), targetUser); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}
