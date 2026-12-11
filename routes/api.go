package routes

import (
	"encoding/json"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/handlers/backups"
	"github.com/bgalush/snowys3/handlers/bootstrap"
	"github.com/bgalush/snowys3/handlers/bucketencryption"
	"github.com/bgalush/snowys3/handlers/bucketgrants"
	"github.com/bgalush/snowys3/handlers/bucketlifecycle"
	"github.com/bgalush/snowys3/handlers/bucketlock"
	"github.com/bgalush/snowys3/handlers/bucketnotifications"
	"github.com/bgalush/snowys3/handlers/bucketpab"
	"github.com/bgalush/snowys3/handlers/buckets"
	"github.com/bgalush/snowys3/handlers/bucketscan"
	"github.com/bgalush/snowys3/handlers/bucketvectors"
	"github.com/bgalush/snowys3/handlers/bucketversioning"
	"github.com/bgalush/snowys3/handlers/bucketwebsite"
	"github.com/bgalush/snowys3/handlers/deviceauth"
	"github.com/bgalush/snowys3/handlers/encryption"
	"github.com/bgalush/snowys3/handlers/keys"
	"github.com/bgalush/snowys3/handlers/sessions"
	"github.com/bgalush/snowys3/handlers/status"
	"github.com/bgalush/snowys3/handlers/tokens"
	"github.com/bgalush/snowys3/handlers/users"
	"github.com/bgalush/snowys3/handlers/webhookdeliveries"
	"github.com/bgalush/snowys3/handlers/webhooks"
	"github.com/bgalush/snowys3/handlers/webhooktests"
	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/openapi"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/services"
)

// Pre-handler JSON field caps derived from vector endpoint spec bounds:
//   - /put:   <= 500 items * 4096 dims (~2.05M floats) + item/metadata headroom
//   - /query: <= 4096 dims + <= 100 filter predicates + envelope headroom
const (
	vectorPutMaxFields   = 2_600_000
	vectorQueryMaxFields = 8_192
)

func API(route *routing.Router, _ *config.Config) {
	route.Get("/status", status.Show)
	route.Get("/openapi.json", openAPISpec)

	route.Post("/bootstrap", bootstrap.Store)
	route.Post("/login", sessions.Store)
	route.Post("/auth/device", deviceauth.Start)
	route.Post("/auth/device/token", deviceauth.Token)

	route.Middleware(auth.Via(middleware.BearerUser)).Group(func(route *routing.Router) {
		route.Post("/logout", sessions.Destroy)
		route.Get("/whoami", sessions.Show)

		route.Get("/auth/tokens", tokens.Index)
		route.Post("/auth/tokens", tokens.Store)
		route.Get("/auth/tokens/{token}", tokens.Show)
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

		route.Get("/buckets", buckets.Index)
		route.Post("/buckets", buckets.Store)
		route.Get("/buckets/{bucket}", buckets.Show)
		route.Patch("/buckets/{bucket}", buckets.Update)
		route.Delete("/buckets/{bucket}", buckets.Destroy)

		route.Get("/buckets/{bucket}/grants", bucketgrants.Index)
		route.Put("/buckets/{bucket}/grants/{user}", bucketgrants.Upsert)
		route.Delete("/buckets/{bucket}/grants/{user}", bucketgrants.Destroy)
		route.Get("/buckets/{bucket}/versioning", bucketversioning.Show)
		route.Put("/buckets/{bucket}/versioning", bucketversioning.Update)
		route.Get("/buckets/{bucket}/lifecycle", bucketlifecycle.Show)
		route.Put("/buckets/{bucket}/lifecycle", bucketlifecycle.Update)
		route.Delete("/buckets/{bucket}/lifecycle", bucketlifecycle.Destroy)
		route.Post("/buckets/{bucket}/lifecycle/run", bucketlifecycle.Store)
		route.Get("/buckets/{bucket}/lock", bucketlock.Show)
		route.Put("/buckets/{bucket}/lock", bucketlock.Update)
		route.Get("/buckets/{bucket}/encryption", bucketencryption.Show)
		route.Put("/buckets/{bucket}/encryption", bucketencryption.Update)
		route.Delete("/buckets/{bucket}/encryption", bucketencryption.Destroy)
		route.Get("/buckets/{bucket}/public-access-block", bucketpab.Show)
		route.Put("/buckets/{bucket}/public-access-block", bucketpab.Update)
		route.Delete("/buckets/{bucket}/public-access-block", bucketpab.Destroy)
		route.Get("/buckets/{bucket}/website", bucketwebsite.Show)
		route.Put("/buckets/{bucket}/website", bucketwebsite.Update)
		route.Delete("/buckets/{bucket}/website", bucketwebsite.Destroy)
		route.Get("/buckets/{bucket}/notifications", bucketnotifications.Show)
		route.Put("/buckets/{bucket}/notifications", bucketnotifications.Update)
		route.Delete("/buckets/{bucket}/notifications", bucketnotifications.Destroy)
		route.Get("/buckets/{bucket}/vectors/indexes", bucketvectors.ListIndexes)
		route.Post("/buckets/{bucket}/vectors/indexes", bucketvectors.CreateIndex)
		route.Get("/buckets/{bucket}/vectors/indexes/{index}", bucketvectors.ShowIndex)
		route.Delete("/buckets/{bucket}/vectors/indexes/{index}", bucketvectors.DestroyIndex)
		route.Post("/buckets/{bucket}/vectors/indexes/{index}/put", bucketvectors.Put).Limits(web.Limits{Body: 32 << 20, Fields: vectorPutMaxFields})
		route.Post("/buckets/{bucket}/vectors/indexes/{index}/get", bucketvectors.Get)
		route.Get("/buckets/{bucket}/vectors/indexes/{index}/items", bucketvectors.ListItems)
		route.Post("/buckets/{bucket}/vectors/indexes/{index}/delete", bucketvectors.Delete)
		route.Post("/buckets/{bucket}/vectors/indexes/{index}/query", bucketvectors.Query).Limits(web.Limits{Body: 1 << 20, Fields: vectorQueryMaxFields})
		route.Post("/buckets/{bucket}/scan", bucketscan.Store)
		route.Get("/buckets/{bucket}/scan/{run_id}", bucketscan.Show)

		route.Get("/backups", backups.Index)
		route.Post("/backups", backups.Store)
		route.Get("/backups/{backup}", backups.Show)
		route.Delete("/backups/{backup}", backups.Destroy)

		route.Get("/webhooks", webhooks.Index)
		route.Post("/webhooks", webhooks.Store)
		route.Get("/webhooks/{webhook}", webhooks.Show)
		route.Patch("/webhooks/{webhook}", webhooks.Update)
		route.Delete("/webhooks/{webhook}", webhooks.Destroy)
		route.Post("/webhooks/{webhook}/test", webhooktests.Store)
		route.Get("/webhooks/{webhook}/deliveries", webhookdeliveries.Index)

		route.Post("/encryption/rotate", encryption.Rotate)
	})
}

func openAPISpec(r *web.Request) *web.Response {
	version := build.Version
	if svc := services.From(r); svc != nil && svc.Version != "" {
		version = svc.Version
	}
	return web.JSON(json.RawMessage(openapi.Render(version)))
}
