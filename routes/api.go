package routes

import (
	"encoding/json"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/openapi"
	"github.com/bgalush/snowys3/services"
)

func API(route *routing.Router, _ *config.Config) {
	route.Get("/status", status)
	route.Get("/openapi.json", openAPISpec)
}

func status(r *web.Request) *web.Response {
	svc := services.From(r)

	return web.JSON(map[string]any{
		"status":          "ok",
		"version":         svc.Version,
		"laravel_version": laravel.Version,
	})
}

func openAPISpec(*web.Request) *web.Response {
	return web.JSON(json.RawMessage(openapi.Spec))
}
