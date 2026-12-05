package routes

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"

	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/openapi"
	"github.com/bgalush/snowys3/services"
)

func Web(route *routing.Router, _ *config.Config) {
	route.Get("/snowy", landing)
	route.Get("/snowy/openapi.json", openAPISpec)

	route.Fallback(func(*web.Request) *web.Response {
		return web.Abort(http.StatusNotFound)
	})
}

func landing(r *web.Request) *web.Response {
	svc := services.From(r)
	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SnowyS3</title>
</head>
<body>
  <main>
    <h1>SnowyS3</h1>
    <p>Single-node S3-compatible object storage server.</p>
    <p>Version: <code>%s</code> | <a href="/snowy/openapi.json">OpenAPI 3.1 Spec</a></p>
  </main>
</body>
</html>`, html.EscapeString(svc.Version))

	return web.HTML(page)
}

func openAPISpec(*web.Request) *web.Response {
	return web.JSON(json.RawMessage(openapi.Spec))
}
