package jobs

import (
	"context"
	"fmt"

	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/services"
)

// ScrubStorageIntegrity verifies stored CAS blobs and filetree objects in oldest-verified
// order within the configured I/O budget and updates integrity gauges and status state.
type ScrubStorageIntegrity struct{}

func (ScrubStorageIntegrity) Handle(ctx context.Context) error {
	svc := services.From(ctx)
	if svc == nil {
		return nil
	}

	var scrubber *maintenance.Scrubber
	if provider, ok := any(svc).(maintenance.ScrubberProvider); ok {
		scrubber = provider.StorageScrubber()
	}
	if scrubber == nil && (svc.CAS != nil || svc.Filetree != nil) {
		scrubber = maintenance.NewScrubber(maintenance.ScrubberConfig{
			CAS:      svc.CAS,
			Filetree: svc.Filetree,
			Metrics:  svc.Metrics,
			Audit:    svc.Audit,
			Logger:   svc.Logger,
		})
	}
	if scrubber == nil {
		return nil
	}

	if _, err := scrubber.Run(ctx); err != nil {
		return fmt.Errorf("scrub storage integrity: %w", err)
	}
	return nil
}
