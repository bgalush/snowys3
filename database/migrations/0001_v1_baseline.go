package migrations

import (
	"context"
	"fmt"

	"go.laravel.com/db"
	"go.laravel.com/queue"
	"go.laravel.com/schema"
	"go.laravel.com/workflow"
)

func v1Baseline(ctx context.Context) error {
	if err := createFrameworkTablesV1(ctx); err != nil {
		return err
	}
	if err := createAuthTablesV1(ctx); err != nil {
		return err
	}
	if err := createStorageTablesV1(ctx); err != nil {
		return err
	}
	if err := createOperationalIndexesV1(ctx); err != nil {
		return err
	}
	_, err := db.Exec(ctx, fmt.Sprintf("PRAGMA user_version = %d", SchemaVersion))
	return err
}

func createFrameworkTablesV1(ctx context.Context) error {
	if err := queue.CreateTables(ctx); err != nil {
		return err
	}
	return workflow.CreateTables(ctx)
}

func createAuthTablesV1(ctx context.Context) error {
	if err := schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("username").Length(63).Unique()
		table.Enum("kind", "human", "service")
		table.Enum("role", "admin", "member", "auditor")
		table.String("password").Length(255).Nullable()
		table.Timestamp("disabled_at").Nullable().Index()
		table.ForeignID("created_by_id").Nullable().References("users").NullOnDelete()
		table.Timestamps()

		table.Check("users_service_no_password_check", "kind <> 'service' OR password IS NULL")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "user_identities", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("user_id").Constrained().CascadeOnDelete()
		table.String("issuer").Length(255)
		table.String("subject").Length(255)
		table.Timestamps()

		table.Unique("issuer", "subject").Name("user_identities_issuer_subject_unique")
		table.Index("user_id").Name("user_identities_user_id_index")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "api_tokens", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("user_id").Constrained().CascadeOnDelete()
		table.String("token_id").Length(64).Unique()
		table.String("name").Length(63)
		table.Char("token_hash").Length(64).Unique()
		table.Timestamp("last_used_at").Nullable()
		table.Timestamp("expires_at").Nullable().Index()
		table.Timestamps()

		table.Unique("user_id", "name").Name("api_tokens_user_name_unique")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "server_bootstrap", func(table *schema.Blueprint) {
		table.ID()
		table.Char("setup_token_hash").Length(64)
		table.Timestamp("consumed_at").Nullable()
		table.Timestamps()
	}); err != nil {
		return err
	}

	return schema.Create(ctx, "s3_credentials", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("user_id").Constrained().CascadeOnDelete()
		table.String("name").Length(63)
		table.String("access_key_id").Length(64).Unique()
		table.Text("secret_access_key")
		table.Text("session_token").Nullable()
		table.Text("grants")
		table.Enum("default_bucket_type", "cas", "filetree", "memory").Nullable()
		table.Timestamp("expires_at").Nullable().Index()
		table.Timestamp("last_used_at").Nullable()
		table.Timestamps()

		table.Unique("user_id", "name").Name("s3_credentials_user_name_unique")
	})
}

func createStorageTablesV1(ctx context.Context) error {
	if err := createBucketsAndGrantsV1(ctx); err != nil {
		return err
	}
	if err := createBlobsAndObjectsV1(ctx); err != nil {
		return err
	}
	if err := createMultipartTablesV1(ctx); err != nil {
		return err
	}
	_, err := db.Exec(ctx, `
		CREATE TABLE webhooks (
			name TEXT PRIMARY KEY,
			url TEXT NOT NULL,
			encrypted_secret TEXT NOT NULL DEFAULT '',
			encrypted_auth_token TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)
	`)
	return err
}

func createBucketsAndGrantsV1(ctx context.Context) error {
	if err := schema.Create(ctx, "buckets", func(table *schema.Blueprint) {
		table.ID()
		table.String("name").Length(63).Unique()
		table.Enum("storage_type", "cas", "filetree", "memory")
		table.ForeignID("owner_id").Nullable().Index().References("users").RestrictOnDelete()
		table.Enum("anonymous_access", "private", "download", "public").Default("private")
		table.Text("cors_rules").Nullable()
		table.BigInteger("max_bytes").Default(0)
		table.BigInteger("max_objects").Default(0)
		table.BigInteger("logical_bytes").Default(0)
		table.BigInteger("object_count").Default(0)
		table.Boolean("dirty_scan").Default(false)
		table.Timestamp("last_scanned_at").Nullable()
		table.Enum("versioning_status", "unversioned", "enabled", "suspended").Default("unversioned")
		table.Text("tags_json").Default("{}")
		table.Text("lifecycle_json").Nullable()
		table.Boolean("object_lock_enabled").Default(false)
		table.Text("object_lock_default_mode").Nullable()
		table.Integer("object_lock_default_days").Nullable()
		table.Integer("object_lock_default_years").Nullable()
		table.Text("default_sse_algorithm").Nullable()
		table.Text("public_access_block_config").Default("")
		table.Text("website_config").Default("")
		table.Text("notification_config").Default("")
		table.Text("ownership_controls").Nullable().Default("BucketOwnerEnforced")
		table.Timestamps()

		table.Check("buckets_max_bytes_check", "max_bytes >= 0")
		table.Check("buckets_max_objects_check", "max_objects >= 0")
		table.Check("buckets_logical_bytes_check", "logical_bytes >= 0")
		table.Check("buckets_object_count_check", "object_count >= 0")
		table.Check("buckets_object_lock_default_mode_check", "object_lock_default_mode IS NULL OR object_lock_default_mode IN ('GOVERNANCE', 'COMPLIANCE')")
		table.Check("buckets_object_lock_default_days_check", "object_lock_default_days IS NULL OR object_lock_default_days > 0")
		table.Check("buckets_object_lock_default_years_check", "object_lock_default_years IS NULL OR object_lock_default_years > 0")
		table.Check("buckets_default_sse_algorithm_check", "default_sse_algorithm IS NULL OR default_sse_algorithm IN ('AES256')")
		table.Check("buckets_ownership_controls_check", "ownership_controls IS NULL OR ownership_controls IN ('BucketOwnerEnforced')")
	}); err != nil {
		return err
	}

	return schema.Create(ctx, "bucket_grants", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("bucket_id").Constrained().CascadeOnDelete()
		table.ForeignID("user_id").Constrained().CascadeOnDelete()
		table.Text("permissions")
		table.ForeignID("created_by_id").Nullable().References("users").NullOnDelete()
		table.Timestamps()

		table.Unique("bucket_id", "user_id").Name("bucket_grants_bucket_user_unique")
		table.Index("user_id").Name("bucket_grants_user_id_index")
	})
}

func createBlobsAndObjectsV1(ctx context.Context) error {
	if err := schema.Create(ctx, "blobs", func(table *schema.Blueprint) {
		table.ID()
		table.Char("sha256").Length(64).Unique()
		table.BigInteger("size")
		table.BigInteger("stored_size")
		table.String("encoding").Length(32).Default("raw")
		table.String("storage_key").Length(128)
		table.Text("wrapped_dek").Nullable()
		table.Integer("chunk_size").Default(0)
		table.Text("nonce_prefix").Nullable()
		table.Text("sse_customer_key_md5").Nullable()
		table.Timestamp("corrupted_at").Nullable()
		table.Timestamp("last_verified_at").Nullable().Index()
		table.Timestamps()

		table.Check("blobs_size_check", "size >= 0")
		table.Check("blobs_stored_size_check", "stored_size >= 0")
		table.Check("blobs_chunk_size_check", "chunk_size >= 0")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "objects", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("bucket_id").Constrained().RestrictOnDelete()
		table.Text("key")
		table.String("version_id").Length(64).Default("null")
		table.Boolean("is_latest").Default(true)
		table.Boolean("is_delete_marker").Default(false)
		table.Timestamp("noncurrent_since").Nullable()
		table.BigInteger("size")
		table.String("etag").Length(128)
		table.Char("sha256").Length(64).Nullable()
		table.String("content_type").Length(255).Default("application/octet-stream")
		table.Text("user_metadata").Default("{}")
		table.Text("tags_json").Default("{}")
		table.Text("cache_control").Nullable()
		table.Text("content_disposition").Nullable()
		table.Text("content_encoding").Nullable()
		table.Text("content_language").Nullable()
		table.Text("expires_at_http").Nullable()
		table.Text("website_redirect_location").Default("")
		table.Text("checksum_algorithm").Nullable()
		table.Text("checksum_type").Nullable()
		table.Text("checksum_value").Nullable()
		table.Text("retention_mode").Nullable()
		table.Timestamp("retain_until_date").Nullable()
		table.Text("legal_hold_status").Nullable()
		table.Text("sse_algorithm").Nullable()
		table.Text("sse_customer_algorithm").Nullable()
		table.Text("sse_customer_key_md5").Nullable()
		table.BigInteger("file_mtime_ns").Nullable()
		table.Timestamp("corrupted_at").Nullable()
		table.Timestamp("last_verified_at").Nullable().Index()
		table.Timestamps()

		table.Unique("bucket_id", "key", "version_id").Name("objects_bucket_key_version_unique")
		table.Index("bucket_id", "is_latest", "key").Name("objects_bucket_latest_key_index")
		table.Check("objects_size_check", "size >= 0")
		table.Check("objects_retention_mode_check", "retention_mode IS NULL OR retention_mode IN ('GOVERNANCE', 'COMPLIANCE')")
		table.Check("objects_legal_hold_status_check", "legal_hold_status IS NULL OR legal_hold_status IN ('ON', 'OFF')")
		table.Check("objects_sse_algorithm_check", "sse_algorithm IS NULL OR sse_algorithm IN ('AES256')")
		table.Check("objects_sse_customer_algorithm_check", "sse_customer_algorithm IS NULL OR sse_customer_algorithm IN ('AES256')")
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

func createMultipartTablesV1(ctx context.Context) error {
	if err := schema.Create(ctx, "multipart_uploads", func(table *schema.Blueprint) {
		table.ID()
		table.String("upload_id").Length(64).Unique()
		table.ForeignID("bucket_id").Constrained().RestrictOnDelete()
		table.Text("key")
		table.String("content_type").Length(255).Default("application/octet-stream")
		table.Text("user_metadata").Default("{}")
		table.Text("tags_json").Default("{}")
		table.Text("cache_control").Nullable()
		table.Text("content_disposition").Nullable()
		table.Text("content_encoding").Nullable()
		table.Text("content_language").Nullable()
		table.Text("expires_at_http").Nullable()
		table.Text("website_redirect_location").Default("")
		table.Text("checksum_algorithm").Nullable()
		table.Text("checksum_type").Nullable()
		table.Text("retention_mode").Nullable()
		table.Timestamp("retain_until_date").Nullable()
		table.Text("legal_hold_status").Nullable()
		table.Text("sse_algorithm").Nullable()
		table.Text("sse_customer_algorithm").Nullable()
		table.Text("sse_customer_key_md5").Nullable()
		table.BigInteger("staged_bytes").Default(0)
		table.Timestamp("expires_at").Index()
		table.Timestamps()

		table.Index("bucket_id", "key", "upload_id").Name("multipart_uploads_bucket_key_upload_index")
		table.Check("multipart_uploads_staged_bytes_check", "staged_bytes >= 0")
		table.Check("multipart_uploads_retention_mode_check", "retention_mode IS NULL OR retention_mode IN ('GOVERNANCE', 'COMPLIANCE')")
		table.Check("multipart_uploads_legal_hold_status_check", "legal_hold_status IS NULL OR legal_hold_status IN ('ON', 'OFF')")
		table.Check("multipart_uploads_sse_algorithm_check", "sse_algorithm IS NULL OR sse_algorithm IN ('AES256')")
		table.Check("multipart_uploads_sse_customer_algorithm_check", "sse_customer_algorithm IS NULL OR sse_customer_algorithm IN ('AES256')")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "multipart_parts", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("multipart_upload_id").Constrained().CascadeOnDelete()
		table.Integer("part_number")
		table.BigInteger("size")
		table.String("etag").Length(128)
		table.Text("checksum_value").Nullable()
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

func createOperationalIndexesV1(ctx context.Context) error {
	stmts := []string{
		`CREATE UNIQUE INDEX idx_objects_bucket_key_latest ON objects(bucket_id, key) WHERE is_latest = 1`,
		`CREATE INDEX objects_bucket_key_versions_index ON objects (bucket_id, key, created_at DESC, id DESC)`,
		`CREATE INDEX idx_objects_noncurrent_since ON objects(noncurrent_since)`,
		`CREATE INDEX idx_objects_corrupted_at ON objects(corrupted_at)`,
		`CREATE INDEX idx_objects_retain_until_date ON objects(retain_until_date)`,
		`CREATE INDEX idx_blobs_corrupted_at ON blobs(corrupted_at)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
