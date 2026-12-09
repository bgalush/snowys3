package webhookdeliveries

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
)

// Index handles GET /snowy/api/v1/webhooks/{name}/deliveries.
func Index(r *web.Request) *web.Response {
	items, err := actions.ListWebhookDeliveries(r, r.PathValue("name"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(items)
}
