package sessions

import (
	"context"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/middleware"
)

type LoginForm struct {
	Username  string     `json:"username"`
	Password  string     `json:"password"`
	TokenName string     `json:"token_name"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (f *LoginForm) Rules(r *web.Request) (validation.Rules, error) {
	return validation.For(f,
		rule.Field(&f.Username, rule.Required, rule.Max(63)),
		rule.Field(&f.Password, rule.Required, rule.Max(255)),
		rule.Field(&f.TokenName, validResourceSlug()),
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

// Store handles POST /snowy/api/v1/login.
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[LoginForm]()
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.AttemptLogin(r, r.IP(), actions.LoginInput{
		Username:  form.Username,
		Password:  form.Password,
		TokenName: form.TokenName,
		ExpiresAt: form.ExpiresAt,
	})
	if err != nil {
		return web.Fail(err)
	}
	middleware.SetAuditActor(r, res.User.ID, audit.AuthTypeBearer)
	middleware.SetAuditResource(r, "token", res.TokenInfo.TokenID)

	return web.JSON(res)
}

// Destroy handles POST /snowy/api/v1/logout.
func Destroy(r *web.Request) *web.Response {
	if err := actions.RevokePresentingBearerToken(r, r.BearerToken()); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}

// Show handles GET /snowy/api/v1/whoami.
func Show(r *web.Request) *web.Response {
	res, err := actions.GetWhoami(r, r.BearerToken())
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(res)
}
