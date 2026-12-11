package routes

import (
	"net/http"

	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/handlers/weblogin"
)

const landingPageHTML = `<!doctype html>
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
    <p><a href="/snowy/api/v1/openapi.json">OpenAPI 3.1 Spec</a></p>
  </main>
</body>
</html>`

func Web(route *routing.Router, _ *config.Config) {
	route.Get("/snowy", landing)

	route.Get("/snowy/login", weblogin.ShowLogin).Name("login")
	route.Post("/snowy/login", weblogin.Login)
	route.Post("/snowy/logout", weblogin.Logout)
	route.Get("/snowy/login/device", weblogin.ShowDevice)
	route.Post("/snowy/login/device", weblogin.DecideDevice)

	route.Fallback(func(*web.Request) *web.Response {
		return web.Abort(http.StatusNotFound)
	})
}

func landing(_ *web.Request) *web.Response {
	return web.HTML(landingPageHTML)
}
