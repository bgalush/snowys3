package migrations

import (
	"context"

	"go.laravel.com/db"
)

func addObjectLock(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE buckets ADD COLUMN object_lock_enabled BOOLEAN NOT NULL DEFAULT 0`,
		`ALTER TABLE buckets ADD COLUMN object_lock_default_mode TEXT CHECK (object_lock_default_mode IS NULL OR object_lock_default_mode IN ('GOVERNANCE', 'COMPLIANCE'))`,
		`ALTER TABLE buckets ADD COLUMN object_lock_default_days INTEGER CHECK (object_lock_default_days IS NULL OR object_lock_default_days > 0)`,
		`ALTER TABLE buckets ADD COLUMN object_lock_default_years INTEGER CHECK (object_lock_default_years IS NULL OR object_lock_default_years > 0)`,

		`ALTER TABLE objects ADD COLUMN retention_mode TEXT CHECK (retention_mode IS NULL OR retention_mode IN ('GOVERNANCE', 'COMPLIANCE'))`,
		`ALTER TABLE objects ADD COLUMN retain_until_date TIMESTAMP`,
		`ALTER TABLE objects ADD COLUMN legal_hold_status TEXT CHECK (legal_hold_status IS NULL OR legal_hold_status IN ('ON', 'OFF'))`,

		`ALTER TABLE multipart_uploads ADD COLUMN retention_mode TEXT CHECK (retention_mode IS NULL OR retention_mode IN ('GOVERNANCE', 'COMPLIANCE'))`,
		`ALTER TABLE multipart_uploads ADD COLUMN retain_until_date TIMESTAMP`,
		`ALTER TABLE multipart_uploads ADD COLUMN legal_hold_status TEXT CHECK (legal_hold_status IS NULL OR legal_hold_status IN ('ON', 'OFF'))`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropObjectLock(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE multipart_uploads DROP COLUMN legal_hold_status`,
		`ALTER TABLE multipart_uploads DROP COLUMN retain_until_date`,
		`ALTER TABLE multipart_uploads DROP COLUMN retention_mode`,

		`ALTER TABLE objects DROP COLUMN legal_hold_status`,
		`ALTER TABLE objects DROP COLUMN retain_until_date`,
		`ALTER TABLE objects DROP COLUMN retention_mode`,

		`ALTER TABLE buckets DROP COLUMN object_lock_default_years`,
		`ALTER TABLE buckets DROP COLUMN object_lock_default_days`,
		`ALTER TABLE buckets DROP COLUMN object_lock_default_mode`,
		`ALTER TABLE buckets DROP COLUMN object_lock_enabled`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
