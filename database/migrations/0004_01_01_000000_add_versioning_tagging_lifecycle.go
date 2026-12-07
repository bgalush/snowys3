package migrations

import (
	"context"

	"go.laravel.com/db"
)

func addVersioningTaggingLifecycle(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE buckets ADD COLUMN versioning_status TEXT NOT NULL DEFAULT 'unversioned' CHECK (versioning_status IN ('unversioned', 'enabled', 'suspended'))`,
		`ALTER TABLE buckets ADD COLUMN tags_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE buckets ADD COLUMN lifecycle_json TEXT`,

		`ALTER TABLE objects ADD COLUMN is_delete_marker BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE objects ADD COLUMN noncurrent_since DATETIME`,
		`ALTER TABLE objects ADD COLUMN tags_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE objects ADD COLUMN cache_control TEXT`,
		`ALTER TABLE objects ADD COLUMN content_disposition TEXT`,
		`ALTER TABLE objects ADD COLUMN content_encoding TEXT`,
		`ALTER TABLE objects ADD COLUMN content_language TEXT`,
		`ALTER TABLE objects ADD COLUMN expires_at_http TEXT`,
		`CREATE INDEX objects_bucket_key_versions_index ON objects (bucket_id, key, created_at DESC, id DESC)`,

		`ALTER TABLE multipart_uploads ADD COLUMN tags_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE multipart_uploads ADD COLUMN cache_control TEXT`,
		`ALTER TABLE multipart_uploads ADD COLUMN content_disposition TEXT`,
		`ALTER TABLE multipart_uploads ADD COLUMN content_encoding TEXT`,
		`ALTER TABLE multipart_uploads ADD COLUMN content_language TEXT`,
		`ALTER TABLE multipart_uploads ADD COLUMN expires_at_http TEXT`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropVersioningTaggingLifecycle(ctx context.Context) error {
	stmts := []string{
		`DROP INDEX IF EXISTS objects_bucket_key_versions_index`,

		`ALTER TABLE multipart_uploads DROP COLUMN expires_at_http`,
		`ALTER TABLE multipart_uploads DROP COLUMN content_language`,
		`ALTER TABLE multipart_uploads DROP COLUMN content_encoding`,
		`ALTER TABLE multipart_uploads DROP COLUMN content_disposition`,
		`ALTER TABLE multipart_uploads DROP COLUMN cache_control`,
		`ALTER TABLE multipart_uploads DROP COLUMN tags_json`,

		`ALTER TABLE objects DROP COLUMN expires_at_http`,
		`ALTER TABLE objects DROP COLUMN content_language`,
		`ALTER TABLE objects DROP COLUMN content_encoding`,
		`ALTER TABLE objects DROP COLUMN content_disposition`,
		`ALTER TABLE objects DROP COLUMN cache_control`,
		`ALTER TABLE objects DROP COLUMN tags_json`,
		`ALTER TABLE objects DROP COLUMN noncurrent_since`,
		`ALTER TABLE objects DROP COLUMN is_delete_marker`,

		`ALTER TABLE buckets DROP COLUMN lifecycle_json`,
		`ALTER TABLE buckets DROP COLUMN tags_json`,
		`ALTER TABLE buckets DROP COLUMN versioning_status`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
