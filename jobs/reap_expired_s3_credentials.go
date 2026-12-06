package jobs

import (
	"context"
	"fmt"

	"github.com/bgalush/snowys3/actions"
)

// ReapExpiredS3Credentials deletes expired S3 credentials from the metadata database.
type ReapExpiredS3Credentials struct{}

func (ReapExpiredS3Credentials) Handle(ctx context.Context) error {
	if _, err := actions.ReapExpiredS3Credentials(ctx); err != nil {
		return fmt.Errorf("reap expired s3 credentials: %w", err)
	}
	return nil
}
