package bootstrap

import (
	"context"

	"go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/middleware"
)

type StoreBootstrap struct {
	SetupToken string `json:"setup_token"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

func (f *StoreBootstrap) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.SetupToken, rule.Required),
		rule.Field(&f.Username, rule.Required, validResourceSlug()),
		rule.Field(&f.Password, rule.Required, rule.Min(8), hash.Password),
	)
}

func validResourceSlug() validation.Rule {
	return rule.Func(func(_ context.Context, field validation.Field) error {
		if !naming.ValidResourceSlug(field.String()) {
			return field.Fail("The :attribute format is invalid.")
		}
		return nil
	})
}

// Store handles POST /snowy/api/v1/bootstrap.
func Store(r *web.Request) *web.Response {
	if err := actions.EnforceBootstrapRateLimit(r, r.IP()); err != nil {
		return web.Fail(err)
	}

	form, err := r.Validate[StoreBootstrap]()
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.RedeemBootstrapToken(r, actions.BootstrapRedeemInput{
		SetupToken: form.SetupToken,
		Username:   form.Username,
		Password:   form.Password,
	})
	if err != nil {
		return web.Fail(err)
	}
	middleware.SetAuditActor(r, res.User.ID, audit.AuthTypeBearer)
	middleware.SetAuditResource(r, "user", res.User.Username)

	return web.Created(res)
}
