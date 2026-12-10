package webhookdeliveries

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
)

// Index handles GET /snowy/api/v1/webhooks/{webhook}/deliveries.
func Index(r *web.Request) *web.Response {
	page, err := actions.ListWebhookDeliveriesPage(r, r.PathValue("webhook"), actions.ExtractPageQuery(r.URL.Query()))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(page)
}
