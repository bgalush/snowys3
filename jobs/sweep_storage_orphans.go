package jobs

import (
	"context"
	"fmt"

	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/services"
)

// SweepStorageOrphans removes pre-boot staging temp files across CAS and filetree
// buckets as well as unreferenced CAS blob rows and disk files left by unclean crashes.
type SweepStorageOrphans struct{}

func (SweepStorageOrphans) Handle(ctx context.Context) error {
	svc := services.From(ctx)
	if svc == nil {
		return nil
	}

	var sweeper *maintenance.Sweeper
	if provider, ok := any(svc).(maintenance.SweeperProvider); ok {
		sweeper = provider.StorageSweeper()
	}
	if sweeper == nil && (svc.CAS != nil || svc.Filetree != nil) {
		sweeper = maintenance.NewSweeper(maintenance.SweeperConfig{
			CAS:      svc.CAS,
			Filetree: svc.Filetree,
			Audit:    svc.Audit,
			Logger:   svc.Logger,
		})
	}
	if sweeper == nil {
		return nil
	}

	if _, err := sweeper.Run(ctx); err != nil {
		return fmt.Errorf("sweep storage orphans: %w", err)
	}
	return nil
}
