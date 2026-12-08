package status

import (
	"context"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/services"
)

const (
	StatusOK       = "ok"
	StatusDegraded = "degraded"

	ScrubberStateIdle     = "idle"
	ScrubberStateHealthy  = "healthy"
	ScrubberStateDegraded = "degraded"
)

// ScrubberSummary reports bit-rot scrubber health and latest verification timestamps.
type ScrubberSummary struct {
	State             string     `json:"state"`
	LastRunAt         *time.Time `json:"last_run_at"`
	LastVerifiedAt    *time.Time `json:"last_verified_at"`
	UnverifiableBlobs int64      `json:"unverifiable_blobs,omitempty"`
}

// Response is the JSON payload returned by GET /snowy/api/v1/status.
type Response struct {
	Status           string               `json:"status"`
	Version          string               `json:"version"`
	LaravelVersion   string               `json:"laravel_version"`
	BucketsCount     int64                `json:"buckets_count"`
	CorruptedObjects int64                `json:"corrupted_objects"`
	CorruptedBlobs   int64                `json:"corrupted_blobs"`
	Scrubber         ScrubberSummary      `json:"scrubber"`
	Audit            audit.StatusSnapshot `json:"audit"`
}

// Show handles GET /snowy/api/v1/status.
func Show(r *web.Request) *web.Response {
	svc := services.From(r)

	var version string
	var reg *metrics.Registry
	if svc != nil {
		version = svc.Version
		if provider, ok := any(svc).(metrics.Provider); ok {
			reg = provider.MetricsRegistry()
		}
	}

	res, err := Build(r, version, reg)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Build assembles the /snowy/api/v1/status health summary from SQLite and optional metrics state.
func Build(ctx context.Context, version string, reg *metrics.Registry) (Response, error) {
	integrity, err := metrics.QueryIntegritySummary(ctx)
	if err != nil {
		return Response{}, err
	}

	var lastRunAt *time.Time
	var unverifiableBlobs int64
	if reg != nil {
		lastRunAt = reg.ScrubberLastRun()
		unverifiableBlobs = reg.ScrubberUnverifiableBlobs()
	}

	var auditStatus audit.StatusSnapshot
	if svc := services.From(ctx); svc != nil && svc.Audit != nil {
		auditStatus = svc.Audit.Status()
	} else {
		auditStatus = (*audit.Dispatcher)(nil).Status()
	}

	overallStatus := StatusOK
	scrubberState := ScrubberStateIdle
	if integrity.CorruptedObjects > 0 || integrity.CorruptedBlobs > 0 || unverifiableBlobs > 0 {
		overallStatus = StatusDegraded
		scrubberState = ScrubberStateDegraded
	} else if lastRunAt != nil {
		scrubberState = ScrubberStateHealthy
	}
	if auditStatus.Enabled && !auditStatus.Healthy {
		overallStatus = StatusDegraded
	}

	return Response{
		Status:           overallStatus,
		Version:          version,
		LaravelVersion:   laravel.Version,
		BucketsCount:     integrity.BucketsCount,
		CorruptedObjects: integrity.CorruptedObjects,
		CorruptedBlobs:   integrity.CorruptedBlobs,
		Scrubber: ScrubberSummary{
			State:             scrubberState,
			LastRunAt:         lastRunAt,
			LastVerifiedAt:    integrity.LastVerifiedAt,
			UnverifiableBlobs: unverifiableBlobs,
		},
		Audit: auditStatus,
	}, nil
}
