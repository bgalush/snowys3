package users

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/models"
)

type StoreUser struct {
	Username string               `json:"username"`
	Kind     models.PrincipalKind `json:"kind"`
	Role     models.Role          `json:"role"`
	Password string               `json:"password"`
}

func (StoreUser) Authorize(r *web.Request) error {
	return auth.Authorize(r, models.CreateUser())
}

func (f *StoreUser) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Username, rule.Required, validResourceSlug()),
		rule.Field(&f.Kind, rule.Required, rule.In(models.KindHuman, models.KindService)),
		rule.Field(&f.Role, rule.Required, rule.In(models.RoleAdmin, models.RoleMember, models.RoleAuditor)),
		rule.Field(&f.Password,
			rule.When(f.Kind == models.KindHuman, rule.Required, rule.Min(8), hash.Password),
			rule.When(f.Kind == models.KindService, rule.Prohibited.Message("Service principals cannot have a password.")),
		),
	)
}

type UpdateUser struct {
	Role     validation.Sometimes[models.Role] `json:"role"`
	Password validation.Sometimes[string]      `json:"password"`
	Disabled validation.Sometimes[bool]        `json:"disabled"`
}

func (UpdateUser) Authorize(r *web.Request) error {
	currentUser := models.CurrentUser(r)
	if currentUser == nil {
		return auth.ErrUnauthenticated
	}
	if currentUser.Role != models.RoleAdmin && currentUser.Username != r.PathValue("user") {
		return auth.Authorize(r, models.UpdateUser(nil))
	}
	return nil
}

func (f *UpdateUser) Rules(r *web.Request) (validation.Rules, error) {
	currentUser := models.CurrentUser(r)
	if currentUser != nil && currentUser.Role != models.RoleAdmin && (f.Role.Present || f.Disabled.Present) {
		return validation.Rules{}, auth.Authorize(r, models.UpdateUserRoleOrDisabled())
	}

	return validation.For(f,
		rule.Field(&f.Role, rule.Required, rule.In(models.RoleAdmin, models.RoleMember, models.RoleAuditor)),
		rule.Field(&f.Password, rule.Required, rule.Min(8), hash.Password),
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

// Index handles GET /snowy/api/v1/users.
func Index(r *web.Request) *web.Response {
	page, err := actions.ListUsersPage(r, actions.ExtractPageQuery(r.URL.Query()))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(page)
}

// Store handles POST /snowy/api/v1/users.
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[StoreUser]()
	if err != nil {
		return web.Fail(err)
	}

	user, err := actions.CreateUser(r, actions.CreateUserInput{
		Username: form.Username,
		Kind:     form.Kind,
		Role:     form.Role,
		Password: form.Password,
	})
	if err != nil {
		return web.Fail(err)
	}
	middleware.SetAuditResource(r, "user", user.Username)

	return web.Created(user)
}

// Show handles GET /snowy/api/v1/users/{user}.
func Show(r *web.Request) *web.Response {
	user, err := actions.GetUser(r, r.PathValue("user"))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(user)
}

// Update handles PATCH /snowy/api/v1/users/{user}.
func Update(r *web.Request) *web.Response {
	form, err := r.Validate[UpdateUser]()
	if err != nil {
		return web.Fail(err)
	}

	user, err := actions.UpdateUser(r, r.PathValue("user"), actions.UpdateUserInput{
		SetRole:     form.Role.Present,
		Role:        form.Role.Value,
		SetPassword: form.Password.Present,
		Password:    form.Password.Value,
		SetDisabled: form.Disabled.Present,
		Disabled:    form.Disabled.Value,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(user)
}

// Destroy handles DELETE /snowy/api/v1/users/{user}.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteUser(r, r.PathValue("user")); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}
