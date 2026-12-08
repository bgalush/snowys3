package migrations

import (
	"context"

	"go.laravel.com/db"
)

func addPublicAccessBlock(ctx context.Context) error {
	_, err := db.Exec(ctx, `ALTER TABLE buckets ADD COLUMN public_access_block_config TEXT NOT NULL DEFAULT ''`)
	return err
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropPublicAccessBlock(ctx context.Context) error {
	_, err := db.Exec(ctx, `ALTER TABLE buckets DROP COLUMN public_access_block_config`)
	return err
}
