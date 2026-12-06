package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createStorageTables(ctx context.Context) error {
	if err := schema.Create(ctx, "buckets", func(table *schema.Blueprint) {
		table.ID()
		table.String("name").Length(63).Unique()
		table.Enum("storage_type", "cas", "filetree", "memory")
		table.ForeignID("owner_id").Nullable().Index()
		table.Enum("anonymous_access", "private", "download", "public").Default("private")
		table.Text("cors_rules").Nullable()
		table.BigInteger("max_bytes").Default(0)
		table.BigInteger("max_objects").Default(0)
		table.BigInteger("logical_bytes").Default(0)
		table.BigInteger("object_count").Default(0)
		table.Boolean("dirty_scan").Default(false)
		table.Timestamp("last_scanned_at").Nullable()
		table.Timestamps()

		table.Check("buckets_max_bytes_check", "max_bytes >= 0")
		table.Check("buckets_max_objects_check", "max_objects >= 0")
		table.Check("buckets_logical_bytes_check", "logical_bytes >= 0")
		table.Check("buckets_object_count_check", "object_count >= 0")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "blobs", func(table *schema.Blueprint) {
		table.ID()
		table.Char("sha256").Length(64).Unique()
		table.BigInteger("size")
		table.BigInteger("stored_size")
		table.String("encoding").Length(32).Default("raw")
		table.String("storage_key").Length(128)
		table.Timestamp("corrupted_at").Nullable()
		table.Timestamp("last_verified_at").Nullable().Index()
		table.Timestamps()

		table.Check("blobs_size_check", "size >= 0")
		table.Check("blobs_stored_size_check", "stored_size >= 0")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "objects", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("bucket_id").Constrained().RestrictOnDelete()
		table.Text("key")
		table.String("version_id").Length(64).Default("null")
		table.Boolean("is_latest").Default(true)
		table.BigInteger("size")
		table.String("etag").Length(128)
		table.Char("sha256").Length(64).Nullable()
		table.String("content_type").Length(255).Default("application/octet-stream")
		table.Text("user_metadata").Default("{}")
		table.BigInteger("file_mtime_ns").Nullable()
		table.Timestamp("corrupted_at").Nullable()
		table.Timestamp("last_verified_at").Nullable().Index()
		table.Timestamps()

		table.Unique("bucket_id", "key", "version_id").Name("objects_bucket_key_version_unique")
		table.Index("bucket_id", "is_latest", "key").Name("objects_bucket_latest_key_index")
		table.Check("objects_size_check", "size >= 0")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "object_segments", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("object_id").Constrained().CascadeOnDelete()
		table.Integer("seq")
		table.BigInteger("byte_offset")
		table.BigInteger("blob_offset").Default(0)
		table.BigInteger("size")
		table.ForeignID("blob_id").Constrained().RestrictOnDelete()

		table.Unique("object_id", "seq").Name("object_segments_object_seq_unique")
		table.Index("object_id", "byte_offset").Name("object_segments_object_offset_index")
		table.Index("blob_id").Name("object_segments_blob_id_index")
		table.Check("object_segments_seq_check", "seq >= 0")
		table.Check("object_segments_offsets_check", "byte_offset >= 0 and blob_offset >= 0 and size >= 0")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "multipart_uploads", func(table *schema.Blueprint) {
		table.ID()
		table.String("upload_id").Length(64).Unique()
		table.ForeignID("bucket_id").Constrained().RestrictOnDelete()
		table.Text("key")
		table.String("content_type").Length(255).Default("application/octet-stream")
		table.Text("user_metadata").Default("{}")
		table.BigInteger("staged_bytes").Default(0)
		table.Timestamp("expires_at").Index()
		table.Timestamps()

		table.Index("bucket_id", "key", "upload_id").Name("multipart_uploads_bucket_key_upload_index")
		table.Check("multipart_uploads_staged_bytes_check", "staged_bytes >= 0")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "multipart_parts", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("multipart_upload_id").Constrained().CascadeOnDelete()
		table.Integer("part_number")
		table.BigInteger("size")
		table.String("etag").Length(128)
		table.ForeignID("blob_id").Nullable().Constrained().RestrictOnDelete()
		table.BigInteger("blob_offset").Default(0)
		table.Timestamps()

		table.Unique("multipart_upload_id", "part_number").Name("multipart_parts_upload_part_unique")
		table.Index("blob_id").Name("multipart_parts_blob_id_index")
		table.Check("multipart_parts_part_number_check", "part_number >= 1 and part_number <= 10000")
		table.Check("multipart_parts_size_check", "size >= 0 and blob_offset >= 0")
	}); err != nil {
		return err
	}

	return schema.Create(ctx, "multipart_part_segments", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("multipart_part_id").Constrained().CascadeOnDelete()
		table.Integer("seq")
		table.BigInteger("blob_offset").Default(0)
		table.BigInteger("size")
		table.ForeignID("blob_id").Constrained().RestrictOnDelete()

		table.Unique("multipart_part_id", "seq").Name("multipart_part_segments_part_seq_unique")
		table.Index("blob_id").Name("multipart_part_segments_blob_id_index")
		table.Check("multipart_part_segments_check", "seq >= 0 and blob_offset >= 0 and size >= 0")
	})
}

//nolint:unused // invoked by migration round-trip tests in database/migrations
func dropStorageTables(ctx context.Context) error {
	for _, table := range []string{
		"multipart_part_segments",
		"multipart_parts",
		"multipart_uploads",
		"object_segments",
		"objects",
		"blobs",
		"buckets",
	} {
		if err := schema.DropIfExists(ctx, table); err != nil {
			return err
		}
	}
	return nil
}
