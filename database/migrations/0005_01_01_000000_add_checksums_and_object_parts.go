package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

func addChecksumsAndObjectParts(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE objects ADD COLUMN checksum_algorithm TEXT`,
		`ALTER TABLE objects ADD COLUMN checksum_type TEXT`,
		`ALTER TABLE objects ADD COLUMN checksum_value TEXT`,

		`ALTER TABLE multipart_uploads ADD COLUMN checksum_algorithm TEXT`,
		`ALTER TABLE multipart_uploads ADD COLUMN checksum_type TEXT`,

		`ALTER TABLE multipart_parts ADD COLUMN checksum_value TEXT`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}

	return schema.Create(ctx, "object_parts", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("object_id").Constrained().CascadeOnDelete()
		table.Integer("part_number")
		table.BigInteger("byte_offset")
		table.BigInteger("size")
		table.Text("etag")
		table.Text("checksum_value").Nullable()

		table.Unique("object_id", "part_number").Name("object_parts_object_part_unique")
		table.Check("object_parts_bounds_check", "part_number >= 1 AND part_number <= 10000 AND byte_offset >= 0 AND size >= 0")
	})
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropChecksumsAndObjectParts(ctx context.Context) error {
	if err := schema.DropIfExists(ctx, "object_parts"); err != nil {
		return err
	}

	stmts := []string{
		`ALTER TABLE multipart_parts DROP COLUMN checksum_value`,

		`ALTER TABLE multipart_uploads DROP COLUMN checksum_type`,
		`ALTER TABLE multipart_uploads DROP COLUMN checksum_algorithm`,

		`ALTER TABLE objects DROP COLUMN checksum_value`,
		`ALTER TABLE objects DROP COLUMN checksum_type`,
		`ALTER TABLE objects DROP COLUMN checksum_algorithm`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
