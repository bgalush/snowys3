package migrations

import (
	"context"

	"go.laravel.com/db"
)

func addAtRestEncryption(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE buckets ADD COLUMN default_sse_algorithm TEXT CHECK (default_sse_algorithm IS NULL OR default_sse_algorithm IN ('AES256'))`,

		`ALTER TABLE blobs ADD COLUMN wrapped_dek TEXT`,
		`ALTER TABLE blobs ADD COLUMN chunk_size INTEGER NOT NULL DEFAULT 0 CHECK (chunk_size >= 0)`,
		`ALTER TABLE blobs ADD COLUMN nonce_prefix TEXT`,
		`ALTER TABLE blobs ADD COLUMN sse_customer_key_md5 TEXT`,

		`ALTER TABLE objects ADD COLUMN sse_algorithm TEXT CHECK (sse_algorithm IS NULL OR sse_algorithm IN ('AES256'))`,
		`ALTER TABLE objects ADD COLUMN sse_customer_algorithm TEXT CHECK (sse_customer_algorithm IS NULL OR sse_customer_algorithm IN ('AES256'))`,
		`ALTER TABLE objects ADD COLUMN sse_customer_key_md5 TEXT`,

		`ALTER TABLE multipart_uploads ADD COLUMN sse_algorithm TEXT CHECK (sse_algorithm IS NULL OR sse_algorithm IN ('AES256'))`,
		`ALTER TABLE multipart_uploads ADD COLUMN sse_customer_algorithm TEXT CHECK (sse_customer_algorithm IS NULL OR sse_customer_algorithm IN ('AES256'))`,
		`ALTER TABLE multipart_uploads ADD COLUMN sse_customer_key_md5 TEXT`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropAtRestEncryption(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE multipart_uploads DROP COLUMN sse_customer_key_md5`,
		`ALTER TABLE multipart_uploads DROP COLUMN sse_customer_algorithm`,
		`ALTER TABLE multipart_uploads DROP COLUMN sse_algorithm`,

		`ALTER TABLE objects DROP COLUMN sse_customer_key_md5`,
		`ALTER TABLE objects DROP COLUMN sse_customer_algorithm`,
		`ALTER TABLE objects DROP COLUMN sse_algorithm`,

		`ALTER TABLE blobs DROP COLUMN sse_customer_key_md5`,
		`ALTER TABLE blobs DROP COLUMN nonce_prefix`,
		`ALTER TABLE blobs DROP COLUMN chunk_size`,
		`ALTER TABLE blobs DROP COLUMN wrapped_dek`,

		`ALTER TABLE buckets DROP COLUMN default_sse_algorithm`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
