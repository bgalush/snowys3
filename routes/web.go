package routes

import (
	"fmt"
	"html"
	"net/http"

	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/services"
)

func Web(route *routing.Router, _ *config.Config) {
	route.Get("/snowy", landing)

	route.Fallback(func(*web.Request) *web.Response {
		return web.Abort(http.StatusNotFound)
	})
}

func landing(r *web.Request) *web.Response {
	var version string
	var unverifiableBlobs int64
	if svc := services.From(r); svc != nil {
		version = svc.Version
		if svc.Metrics != nil {
			unverifiableBlobs = svc.Metrics.ScrubberUnverifiableBlobs()
		}
	}

	statusLine := ""
	if summary, err := metrics.QueryIntegritySummary(r); err == nil {
		switch {
		case summary.CorruptedObjects > 0 || summary.CorruptedBlobs > 0:
			statusLine = fmt.Sprintf(
				"\n    <p role=\"alert\"><strong>Status: Degraded</strong> — Integrity check detected %d corrupted object(s) and %d corrupted blob(s).</p>",
				summary.CorruptedObjects,
				summary.CorruptedBlobs,
			)
		case unverifiableBlobs > 0:
			statusLine = fmt.Sprintf(
				"\n    <p role=\"alert\"><strong>Status: Degraded</strong> — Scrubber could not verify %d SSE-S3 blob(s) with configured master keys.</p>",
				unverifiableBlobs,
			)
		default:
			statusLine = "\n    <p>Status: OK</p>"
		}
	}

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
    <p>Single-node S3-compatible object storage server.</p>%s
    <p>Version: <code>%s</code> | <a href="/snowy/api/v1/openapi.json">OpenAPI 3.1 Spec</a></p>
  </main>
</body>
</html>`, statusLine, html.EscapeString(version))

	return web.HTML(page)
}
