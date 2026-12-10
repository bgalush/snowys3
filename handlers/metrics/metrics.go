package metrics

import (
	"bytes"
	"context"
	"net/http"

	imetrics "github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/services"
)

// Handler returns an http.Handler serving Prometheus 0.0.4 metrics for GET/HEAD /snowy/metrics.
//
// Callers must attach the embedded *laravel.App context to r via
// r.WithContext(app.Context(r.Context())) so Bearer authentication, bucket listing,
// and SQLite integrity summary queries can resolve services and the database.
//
// When metricsPublic is false, unauthenticated callers receive 401 Unauthorized,
// member tokens receive 403 Forbidden, and auditor/admin tokens receive 200 OK.
func Handler(metricsPublic bool, reg *imetrics.Registry) http.Handler {
	return HandlerWithClientIP(metricsPublic, reg, nil)
}

// HandlerWithClientIP returns an http.Handler serving Prometheus 0.0.4 metrics for
// GET/HEAD /snowy/metrics while sharing Control-Plane Bearer auth, request-ID propagation,
// and failure audit middleware with the Control Plane.
func HandlerWithClientIP(metricsPublic bool, reg *imetrics.Registry, clientIP func(*http.Request) string) http.Handler {
	scrape := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		activeReg := resolveRegistry(ctx, reg)

		if svc := services.From(ctx); svc != nil && svc.Store != nil {
			if err := activeReg.RefreshBucketsCached(ctx, svc.Store); err != nil {
				logMetricsError(ctx, "refresh bucket metrics failed", err)
				middleware.WriteControlJSONError(w, r, http.StatusInternalServerError, "Internal Server Error.")
				return
			}
		}
		if _, err := activeReg.RefreshIntegrityCached(ctx); err != nil {
			logMetricsError(ctx, "refresh integrity metrics failed", err)
			middleware.WriteControlJSONError(w, r, http.StatusInternalServerError, "Internal Server Error.")
			return
		}

		var buf bytes.Buffer
		if err := activeReg.WritePrometheus(&buf); err != nil {
			logMetricsError(ctx, "encode prometheus metrics failed", err)
			middleware.WriteControlJSONError(w, r, http.StatusInternalServerError, "Internal Server Error.")
			return
		}

		w.Header().Set("Content-Type", imetrics.ContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(buf.Bytes())
		}
	})

	return middleware.MetricsAuth(metricsPublic, reg, clientIP, scrape)
}

func resolveRegistry(ctx context.Context, reg *imetrics.Registry) *imetrics.Registry {
	if reg != nil {
		return reg
	}
	if svc := services.From(ctx); svc != nil {
		if provider, ok := any(svc).(imetrics.Provider); ok {
			if provided := provider.MetricsRegistry(); provided != nil {
				return provided
			}
		}
	}
	return imetrics.NewRegistry()
}

func logMetricsError(ctx context.Context, msg string, err error) {
	if svc := services.From(ctx); svc != nil && svc.Logger != nil {
		svc.Logger.ErrorContext(ctx, msg, "error", err)
	}
}
