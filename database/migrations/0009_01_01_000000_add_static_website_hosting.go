package migrations

import (
	"context"

	"go.laravel.com/db"
)

func addStaticWebsiteHosting(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE buckets ADD COLUMN website_config TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE objects ADD COLUMN website_redirect_location TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE multipart_uploads ADD COLUMN website_redirect_location TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropStaticWebsiteHosting(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE multipart_uploads DROP COLUMN website_redirect_location`,
		`ALTER TABLE objects DROP COLUMN website_redirect_location`,
		`ALTER TABLE buckets DROP COLUMN website_config`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
