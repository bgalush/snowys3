package migrations

import (
	"context"

	"go.laravel.com/db"
)

func addBucketNotifications(ctx context.Context) error {
	_, err := db.Exec(ctx, `ALTER TABLE buckets ADD COLUMN notification_config TEXT NOT NULL DEFAULT ''`)
	return err
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropBucketNotifications(ctx context.Context) error {
	_, err := db.Exec(ctx, `ALTER TABLE buckets DROP COLUMN notification_config`)
	return err
}
