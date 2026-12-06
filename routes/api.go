package routes

import (
	"encoding/json"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/handlers/bootstrap"
	"github.com/bgalush/snowys3/handlers/keys"
	"github.com/bgalush/snowys3/handlers/sessions"
	"github.com/bgalush/snowys3/handlers/tokens"
	"github.com/bgalush/snowys3/handlers/users"
	"github.com/bgalush/snowys3/internal/openapi"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/services"
)

func API(route *routing.Router, _ *config.Config) {
	route.Get("/status", status)
	route.Get("/openapi.json", openAPISpec)

	route.Post("/bootstrap", bootstrap.Store)
	route.Post("/login", sessions.Store)

	route.Middleware(auth.Via(middleware.BearerUser)).Group(func(route *routing.Router) {
		route.Post("/logout", sessions.Destroy)
		route.Get("/whoami", sessions.Show)

		route.Get("/auth/tokens", tokens.Index)
		route.Post("/auth/tokens", tokens.Store)
		route.Patch("/auth/tokens/{token}", tokens.Update)
		route.Delete("/auth/tokens/{token}", tokens.Destroy)

		route.Get("/users", users.Index)
		route.Post("/users", users.Store)
		route.Get("/users/{user}", users.Show)
		route.Patch("/users/{user}", users.Update)
		route.Delete("/users/{user}", users.Destroy)

		route.Get("/keys", keys.Index)
		route.Post("/keys", keys.Store)
		route.Get("/keys/{key}", keys.Show)
		route.Patch("/keys/{key}", keys.Update)
		route.Delete("/keys/{key}", keys.Destroy)
	})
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
