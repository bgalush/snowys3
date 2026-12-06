package jobs

import (
	"context"
	"fmt"

	"github.com/bgalush/snowys3/services"
)

// ReapExpiredMultipartUploads aborts expired multipart uploads across all configured
// storage backends, reclaiming bucket quota and unreferenced part blobs.
type ReapExpiredMultipartUploads struct{}

func (ReapExpiredMultipartUploads) Handle(ctx context.Context) error {
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		return nil
	}
	if _, err := svc.Store.ReapExpiredMultipartUploads(ctx); err != nil {
		return fmt.Errorf("reap expired multipart uploads: %w", err)
	}
	return nil
}
