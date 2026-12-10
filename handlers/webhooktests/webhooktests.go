package webhooktests

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
)

// Store handles POST /snowy/api/v1/webhooks/{webhook}/test.
func Store(r *web.Request) *web.Response {
	res, err := actions.TestWebhook(r, r.PathValue("webhook"), r.ID())
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}
