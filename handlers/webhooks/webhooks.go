package webhooks

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/models"
)

type StoreWebhook struct {
	Name      string                     `json:"name"`
	URL       string                     `json:"url"`
	Secret    string                     `json:"secret"`
	AuthToken string                     `json:"auth_token"`
	Enabled   validation.Sometimes[bool] `json:"enabled"`
}

func (StoreWebhook) Authorize(r *web.Request) error {
	return auth.Authorize(r, models.ManageWebhooks())
}

func (f *StoreWebhook) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Name, rule.Required, validWebhookName()),
		rule.Field(&f.URL, rule.Required),
	)
}

type UpdateWebhook struct {
	URL            validation.Sometimes[string] `json:"url"`
	Enabled        validation.Sometimes[bool]   `json:"enabled"`
	Secret         validation.Sometimes[string] `json:"secret"`
	ClearSecret    validation.Sometimes[bool]   `json:"clear_secret"`
	AuthToken      validation.Sometimes[string] `json:"auth_token"`
	ClearAuthToken validation.Sometimes[bool]   `json:"clear_auth_token"`
}

func (UpdateWebhook) Authorize(r *web.Request) error {
	return auth.Authorize(r, models.ManageWebhooks())
}

func (f *UpdateWebhook) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.URL, rule.Required),
	)
}

func validWebhookName() validation.Rule {
	return rule.Func(func(_ context.Context, field validation.Field) error {
		if !webhook.ValidTargetName(field.String()) {
			return field.Fail("The :attribute must be 1-63 lowercase letters, digits, or hyphens, starting and ending with a letter or digit.")
		}
		return nil
	})
}

// Index handles GET /snowy/api/v1/webhooks.
func Index(r *web.Request) *web.Response {
	page, err := actions.ListWebhooksPage(r, actions.ExtractPageQuery(r.URL.Query()))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(page)
}

// Store handles POST /snowy/api/v1/webhooks.
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[StoreWebhook]()
	if err != nil {
		return web.Fail(err)
	}

	view, err := actions.CreateWebhook(r, actions.CreateWebhookInput{
		Name:       form.Name,
		URL:        form.URL,
		Secret:     form.Secret,
		AuthToken:  form.AuthToken,
		SetEnabled: form.Enabled.Present,
		Enabled:    form.Enabled.Value,
	})
	if err != nil {
		return web.Fail(err)
	}
	middleware.SetAuditResource(r, "webhook", view.Name)
	return web.Created(view)
}

// Show handles GET /snowy/api/v1/webhooks/{webhook}.
func Show(r *web.Request) *web.Response {
	view, err := actions.GetWebhook(r, r.PathValue("webhook"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(view)
}

// Update handles PATCH /snowy/api/v1/webhooks/{webhook}.
func Update(r *web.Request) *web.Response {
	form, err := r.Validate[UpdateWebhook]()
	if err != nil {
		return web.Fail(err)
	}

	view, err := actions.UpdateWebhook(r, r.PathValue("webhook"), actions.UpdateWebhookInput{
		SetURL:         form.URL.Present,
		URL:            form.URL.Value,
		SetEnabled:     form.Enabled.Present,
		Enabled:        form.Enabled.Value,
		SetSecret:      form.Secret.Present,
		Secret:         form.Secret.Value,
		ClearSecret:    form.ClearSecret.Present && form.ClearSecret.Value,
		SetAuthToken:   form.AuthToken.Present,
		AuthToken:      form.AuthToken.Value,
		ClearAuthToken: form.ClearAuthToken.Present && form.ClearAuthToken.Value,
	})
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(view)
}

// Destroy handles DELETE /snowy/api/v1/webhooks/{webhook}.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteWebhook(r, r.PathValue("webhook")); err != nil {
		return web.Fail(err)
	}
	return web.NoContent()
}
