package migrations

import (
	"context"

	"go.laravel.com/db"
)

func addWebhookTargets(ctx context.Context) error {
	_, err := db.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS webhooks (
			name TEXT PRIMARY KEY,
			url TEXT NOT NULL,
			encrypted_secret TEXT NOT NULL DEFAULT '',
			encrypted_auth_token TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)
	`)
	return err
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropWebhookTargets(ctx context.Context) error {
	_, err := db.Exec(ctx, `DROP TABLE IF EXISTS webhooks`)
	return err
}
