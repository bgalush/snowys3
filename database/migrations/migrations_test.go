package migrations

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
)

func assertForeignKeyBlocked(t *testing.T, err error, desc string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected foreign key constraint error, got nil", desc)
	}
	// SQLite returns 787 (SQLITE_CONSTRAINT_FOREIGNKEY) for missing parent inserts and
	// 1811 (SQLITE_CONSTRAINT_TRIGGER) for ON DELETE RESTRICT, which go.laravel.com@v0.2.0
	// leaves as OtherFailure; verify both the failure message and error presence.
	if db.FailureOf(err) != db.ForeignKeyViolation && !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		t.Fatalf("%s: err = %v (failure=%v), want foreign key constraint error", desc, err, db.FailureOf(err))
	}
}

func openMigrationTestDB(t *testing.T) (*db.DB, context.Context) {
	t.Helper()

	dbPath := filepath.ToSlash(filepath.Join(t.TempDir(), "migrations.sqlite"))
	conn, err := db.Open(db.Config{URL: "sqlite://" + dbPath + "?_pragma=synchronous(0)"}, sqlite.Driver)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	return conn, conn.Context(context.Background())
}

func TestStorageMigrationsSchemaConstraintsAndForeignKeys(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	fkEnabled, err := db.SelectOne[int](ctx, "PRAGMA foreign_keys")
	if err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if fkEnabled != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, want 1", fkEnabled)
	}

	migrator := db.Migrator{DB: conn, Migrations: All}
	ran, err := migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if ran != len(All) {
		t.Fatalf("Migrate ran = %d, want %d", ran, len(All))
	}

	// Re-running Migrate must be idempotent.
	ranAgain, err := migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if ranAgain != 0 {
		t.Fatalf("second Migrate ran = %d, want 0", ranAgain)
	}

	tables, err := conn.Schema().Tables(ctx)
	if err != nil {
		t.Fatalf("Schema.Tables: %v", err)
	}
	tableNames := make([]string, 0, len(tables))
	for _, tbl := range tables {
		tableNames = append(tableNames, tbl.Name)
	}

	expectedTables := []string{
		"buckets",
		"blobs",
		"objects",
		"object_segments",
		"object_parts",
		"multipart_uploads",
		"multipart_parts",
		"multipart_part_segments",
	}
	for _, name := range expectedTables {
		if !slices.Contains(tableNames, name) {
			t.Fatalf("missing table %q in %v", name, tableNames)
		}
	}

	expectedColumns := map[string][]string{
		"buckets": {
			"id", "name", "storage_type", "owner_id", "anonymous_access",
			"cors_rules", "max_bytes", "max_objects", "logical_bytes",
			"object_count", "dirty_scan", "last_scanned_at", "created_at", "updated_at",
			"versioning_status", "tags_json", "lifecycle_json",
			"object_lock_enabled", "object_lock_default_mode",
			"object_lock_default_days", "object_lock_default_years",
			"default_sse_algorithm", "public_access_block_config", "website_config", "notification_config",
		},
		"blobs": {
			"id", "sha256", "size", "stored_size", "encoding", "storage_key",
			"corrupted_at", "last_verified_at", "created_at", "updated_at",
			"wrapped_dek", "chunk_size", "nonce_prefix", "sse_customer_key_md5",
		},
		"objects": {
			"id", "bucket_id", "key", "version_id", "is_latest", "size", "etag",
			"sha256", "content_type", "user_metadata", "file_mtime_ns",
			"corrupted_at", "last_verified_at", "created_at", "updated_at",
			"is_delete_marker", "noncurrent_since", "tags_json",
			"cache_control", "content_disposition", "content_encoding",
			"content_language", "expires_at_http",
			"checksum_algorithm", "checksum_type", "checksum_value",
			"retention_mode", "retain_until_date", "legal_hold_status",
			"sse_algorithm", "sse_customer_algorithm", "sse_customer_key_md5",
			"website_redirect_location",
		},
		"object_segments": {
			"id", "object_id", "seq", "byte_offset", "blob_offset", "size", "blob_id",
		},
		"object_parts": {
			"id", "object_id", "part_number", "byte_offset", "size", "etag", "checksum_value",
		},
		"multipart_uploads": {
			"id", "upload_id", "bucket_id", "key", "content_type",
			"user_metadata", "staged_bytes", "expires_at", "created_at", "updated_at",
			"tags_json", "cache_control", "content_disposition",
			"content_encoding", "content_language", "expires_at_http",
			"checksum_algorithm", "checksum_type",
			"retention_mode", "retain_until_date", "legal_hold_status",
			"sse_algorithm", "sse_customer_algorithm", "sse_customer_key_md5",
			"website_redirect_location",
		},
		"multipart_parts": {
			"id", "multipart_upload_id", "part_number", "size", "etag",
			"blob_id", "blob_offset", "created_at", "updated_at",
			"checksum_value",
		},
		"multipart_part_segments": {
			"id", "multipart_part_id", "seq", "blob_offset", "size", "blob_id",
		},
	}

	for tbl, wantCols := range expectedColumns {
		cols, colErr := conn.Schema().Columns(ctx, tbl)
		if colErr != nil {
			t.Fatalf("Schema.Columns(%s): %v", tbl, colErr)
		}
		gotCols := make([]string, 0, len(cols))
		for _, c := range cols {
			gotCols = append(gotCols, c.Name)
		}
		for _, wantCol := range wantCols {
			if !slices.Contains(gotCols, wantCol) {
				t.Fatalf("table %s missing column %q (got %v)", tbl, wantCol, gotCols)
			}
		}
	}

	uniqueChecks := []struct {
		table string
		cols  []string
	}{
		{table: "buckets", cols: []string{"name"}},
		{table: "blobs", cols: []string{"sha256"}},
		{table: "objects", cols: []string{"bucket_id", "key", "version_id"}},
		{table: "object_segments", cols: []string{"object_id", "seq"}},
		{table: "object_parts", cols: []string{"object_id", "part_number"}},
		{table: "multipart_uploads", cols: []string{"upload_id"}},
		{table: "multipart_parts", cols: []string{"multipart_upload_id", "part_number"}},
		{table: "multipart_part_segments", cols: []string{"multipart_part_id", "seq"}},
	}
	for _, uc := range uniqueChecks {
		ok, uErr := conn.Schema().HasUnique(ctx, uc.table, uc.cols...)
		if uErr != nil {
			t.Fatalf("HasUnique(%s, %v): %v", uc.table, uc.cols, uErr)
		}
		if !ok {
			t.Fatalf("table %s missing unique constraint on %v", uc.table, uc.cols)
		}
	}

	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	sha1 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sha2 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":             "test-bucket",
		"storage_type":     "cas",
		"anonymous_access": "private",
		"created_at":       now,
		"updated_at":       now,
	}); err != nil {
		t.Fatalf("insert bucket: %v", err)
	}
	bucketID, err := db.SelectOne[int64](ctx, "SELECT id FROM buckets WHERE name = ?", "test-bucket")
	if err != nil {
		t.Fatalf("select bucket id: %v", err)
	}

	if err := db.Table("blobs").Insert(ctx, db.Values{
		"sha256":      sha1,
		"size":        100,
		"stored_size": 100,
		"encoding":    "raw",
		"storage_key": "aa/" + sha1,
		"created_at":  now,
		"updated_at":  now,
	}); err != nil {
		t.Fatalf("insert blob1: %v", err)
	}
	blob1ID, err := db.SelectOne[int64](ctx, "SELECT id FROM blobs WHERE sha256 = ?", sha1)
	if err != nil {
		t.Fatalf("select blob1 id: %v", err)
	}

	if err := db.Table("blobs").Insert(ctx, db.Values{
		"sha256":      sha2,
		"size":        50,
		"stored_size": 50,
		"encoding":    "raw",
		"storage_key": "bb/" + sha2,
		"created_at":  now,
		"updated_at":  now,
	}); err != nil {
		t.Fatalf("insert blob2: %v", err)
	}
	blob2ID, err := db.SelectOne[int64](ctx, "SELECT id FROM blobs WHERE sha256 = ?", sha2)
	if err != nil {
		t.Fatalf("select blob2 id: %v", err)
	}

	if err := db.Table("objects").Insert(ctx, db.Values{
		"bucket_id":  bucketID,
		"key":        "hello.txt",
		"size":       100,
		"etag":       "0123456789abcdef0123456789abcdef",
		"sha256":     sha1,
		"created_at": now,
		"updated_at": now,
	}); err != nil {
		t.Fatalf("insert object: %v", err)
	}
	objectID, err := db.SelectOne[int64](ctx, "SELECT id FROM objects WHERE bucket_id = ? AND key = ?", bucketID, "hello.txt")
	if err != nil {
		t.Fatalf("select object id: %v", err)
	}

	if err := db.Table("object_segments").Insert(ctx, db.Values{
		"object_id":   objectID,
		"seq":         0,
		"byte_offset": 0,
		"blob_offset": 10,
		"size":        90,
		"blob_id":     blob1ID,
	}); err != nil {
		t.Fatalf("insert object_segment: %v", err)
	}

	if err := db.Table("object_parts").Insert(ctx, db.Values{
		"object_id":      objectID,
		"part_number":    1,
		"byte_offset":    0,
		"size":           90,
		"etag":           "0123456789abcdef0123456789abcdef",
		"checksum_value": "4waSgw==",
	}); err != nil {
		t.Fatalf("insert object_part: %v", err)
	}

	if err := db.Table("multipart_uploads").Insert(ctx, db.Values{
		"upload_id":    "upload-1",
		"bucket_id":    bucketID,
		"key":          "mp.bin",
		"staged_bytes": 50,
		"expires_at":   expires,
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert multipart_upload: %v", err)
	}
	uploadID, err := db.SelectOne[int64](ctx, "SELECT id FROM multipart_uploads WHERE upload_id = ?", "upload-1")
	if err != nil {
		t.Fatalf("select upload id: %v", err)
	}

	if err := db.Table("multipart_parts").Insert(ctx, db.Values{
		"multipart_upload_id": uploadID,
		"part_number":         1,
		"size":                50,
		"etag":                "fedcba9876543210fedcba9876543210",
		"blob_id":             blob2ID,
		"blob_offset":         0,
		"created_at":          now,
		"updated_at":          now,
	}); err != nil {
		t.Fatalf("insert multipart_part: %v", err)
	}
	partID, err := db.SelectOne[int64](ctx, "SELECT id FROM multipart_parts WHERE multipart_upload_id = ? AND part_number = 1", uploadID)
	if err != nil {
		t.Fatalf("select part id: %v", err)
	}

	if err := db.Table("multipart_part_segments").Insert(ctx, db.Values{
		"multipart_part_id": partID,
		"seq":               0,
		"blob_offset":       0,
		"size":              50,
		"blob_id":           blob2ID,
	}); err != nil {
		t.Fatalf("insert multipart_part_segment: %v", err)
	}

	// Unique constraint checks.
	uniqueViolations := []struct {
		name string
		fn   func() error
	}{
		{
			name: "duplicate bucket name",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "test-bucket", "storage_type": "memory", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate blob sha256",
			fn: func() error {
				return db.Table("blobs").Insert(ctx, db.Values{
					"sha256": sha1, "size": 1, "stored_size": 1, "storage_key": "aa/dup", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate object bucket/key/version",
			fn: func() error {
				return db.Table("objects").Insert(ctx, db.Values{
					"bucket_id": bucketID, "key": "hello.txt", "size": 1, "etag": "e", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate object_segments object/seq",
			fn: func() error {
				return db.Table("object_segments").Insert(ctx, db.Values{
					"object_id": objectID, "seq": 0, "byte_offset": 0, "blob_offset": 0, "size": 1, "blob_id": blob1ID,
				})
			},
		},
		{
			name: "duplicate object_parts object/part_number",
			fn: func() error {
				return db.Table("object_parts").Insert(ctx, db.Values{
					"object_id": objectID, "part_number": 1, "byte_offset": 0, "size": 1, "etag": "e",
				})
			},
		},
		{
			name: "duplicate multipart_uploads upload_id",
			fn: func() error {
				return db.Table("multipart_uploads").Insert(ctx, db.Values{
					"upload_id": "upload-1", "bucket_id": bucketID, "key": "other", "expires_at": expires, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate multipart_parts upload/part_number",
			fn: func() error {
				return db.Table("multipart_parts").Insert(ctx, db.Values{
					"multipart_upload_id": uploadID, "part_number": 1, "size": 1, "etag": "e", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate multipart_part_segments part/seq",
			fn: func() error {
				return db.Table("multipart_part_segments").Insert(ctx, db.Values{
					"multipart_part_id": partID, "seq": 0, "blob_offset": 0, "size": 1, "blob_id": blob2ID,
				})
			},
		},
	}
	for _, uv := range uniqueViolations {
		if err := uv.fn(); db.FailureOf(err) != db.UniqueViolation {
			t.Fatalf("%s: err = %v (failure=%v), want UniqueViolation", uv.name, err, db.FailureOf(err))
		}
	}

	// CHECK constraint checks.
	checkViolations := []struct {
		name string
		fn   func() error
	}{
		{
			name: "buckets negative max_bytes",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b1", "storage_type": "cas", "max_bytes": -1, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "buckets negative logical_bytes",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b2", "storage_type": "cas", "logical_bytes": -1, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "buckets invalid storage_type",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b3", "storage_type": "tape", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "buckets invalid anonymous_access",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b4", "storage_type": "cas", "anonymous_access": "world", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "buckets invalid versioning_status",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b5", "storage_type": "cas", "versioning_status": "paused", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "buckets invalid object_lock_default_mode",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b6", "storage_type": "cas", "object_lock_default_mode": "STRICT", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "buckets non-positive object_lock_default_days",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b7", "storage_type": "cas", "object_lock_default_days": 0, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "buckets non-positive object_lock_default_years",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b8", "storage_type": "cas", "object_lock_default_years": -1, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "buckets invalid default_sse_algorithm",
			fn: func() error {
				return db.Table("buckets").Insert(ctx, db.Values{
					"name": "bad-b9", "storage_type": "cas", "default_sse_algorithm": "aws:kms", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "blobs negative size",
			fn: func() error {
				return db.Table("blobs").Insert(ctx, db.Values{
					"sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
					"size":   -1, "stored_size": 0, "storage_key": "cc/bad", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "blobs negative chunk_size",
			fn: func() error {
				return db.Table("blobs").Insert(ctx, db.Values{
					"sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
					"size":   0, "stored_size": 0, "chunk_size": -1, "storage_key": "dd/bad", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "objects negative size",
			fn: func() error {
				return db.Table("objects").Insert(ctx, db.Values{
					"bucket_id": bucketID, "key": "neg", "size": -1, "etag": "e", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "objects invalid retention_mode",
			fn: func() error {
				return db.Table("objects").Insert(ctx, db.Values{
					"bucket_id": bucketID, "key": "bad-ret", "size": 0, "etag": "e", "retention_mode": "IMMUTABLE", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "objects invalid legal_hold_status",
			fn: func() error {
				return db.Table("objects").Insert(ctx, db.Values{
					"bucket_id": bucketID, "key": "bad-lh", "size": 0, "etag": "e", "legal_hold_status": "YES", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "objects invalid sse_algorithm",
			fn: func() error {
				return db.Table("objects").Insert(ctx, db.Values{
					"bucket_id": bucketID, "key": "bad-sse", "size": 0, "etag": "e", "sse_algorithm": "aws:kms", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "objects invalid sse_customer_algorithm",
			fn: func() error {
				return db.Table("objects").Insert(ctx, db.Values{
					"bucket_id": bucketID, "key": "bad-ssec", "size": 0, "etag": "e", "sse_customer_algorithm": "aws:kms", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "object_segments negative blob_offset",
			fn: func() error {
				return db.Table("object_segments").Insert(ctx, db.Values{
					"object_id": objectID, "seq": 1, "byte_offset": 0, "blob_offset": -1, "size": 1, "blob_id": blob1ID,
				})
			},
		},
		{
			name: "object_parts part_number 0",
			fn: func() error {
				return db.Table("object_parts").Insert(ctx, db.Values{
					"object_id": objectID, "part_number": 0, "byte_offset": 0, "size": 1, "etag": "e",
				})
			},
		},
		{
			name: "object_parts part_number 10001",
			fn: func() error {
				return db.Table("object_parts").Insert(ctx, db.Values{
					"object_id": objectID, "part_number": 10001, "byte_offset": 0, "size": 1, "etag": "e",
				})
			},
		},
		{
			name: "object_parts negative byte_offset",
			fn: func() error {
				return db.Table("object_parts").Insert(ctx, db.Values{
					"object_id": objectID, "part_number": 2, "byte_offset": -1, "size": 1, "etag": "e",
				})
			},
		},
		{
			name: "object_parts negative size",
			fn: func() error {
				return db.Table("object_parts").Insert(ctx, db.Values{
					"object_id": objectID, "part_number": 2, "byte_offset": 0, "size": -1, "etag": "e",
				})
			},
		},
		{
			name: "multipart_uploads negative staged_bytes",
			fn: func() error {
				return db.Table("multipart_uploads").Insert(ctx, db.Values{
					"upload_id": "bad-up", "bucket_id": bucketID, "key": "k", "staged_bytes": -1, "expires_at": expires, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "multipart_uploads invalid retention_mode",
			fn: func() error {
				return db.Table("multipart_uploads").Insert(ctx, db.Values{
					"upload_id": "bad-up-ret", "bucket_id": bucketID, "key": "k", "retention_mode": "BAD", "expires_at": expires, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "multipart_uploads invalid legal_hold_status",
			fn: func() error {
				return db.Table("multipart_uploads").Insert(ctx, db.Values{
					"upload_id": "bad-up-lh", "bucket_id": bucketID, "key": "k", "legal_hold_status": "MAYBE", "expires_at": expires, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "multipart_uploads invalid sse_algorithm",
			fn: func() error {
				return db.Table("multipart_uploads").Insert(ctx, db.Values{
					"upload_id": "bad-up-sse", "bucket_id": bucketID, "key": "k", "sse_algorithm": "aws:kms", "expires_at": expires, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "multipart_uploads invalid sse_customer_algorithm",
			fn: func() error {
				return db.Table("multipart_uploads").Insert(ctx, db.Values{
					"upload_id": "bad-up-ssec", "bucket_id": bucketID, "key": "k", "sse_customer_algorithm": "aws:kms", "expires_at": expires, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "multipart_parts part_number 0",
			fn: func() error {
				return db.Table("multipart_parts").Insert(ctx, db.Values{
					"multipart_upload_id": uploadID, "part_number": 0, "size": 1, "etag": "e", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "multipart_parts part_number 10001",
			fn: func() error {
				return db.Table("multipart_parts").Insert(ctx, db.Values{
					"multipart_upload_id": uploadID, "part_number": 10001, "size": 1, "etag": "e", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "multipart_part_segments negative size",
			fn: func() error {
				return db.Table("multipart_part_segments").Insert(ctx, db.Values{
					"multipart_part_id": partID, "seq": 1, "blob_offset": 0, "size": -1, "blob_id": blob2ID,
				})
			},
		},
	}
	for _, cv := range checkViolations {
		if err := cv.fn(); db.FailureOf(err) != db.CheckViolation {
			t.Fatalf("%s: err = %v (failure=%v), want CheckViolation", cv.name, err, db.FailureOf(err))
		}
	}

	// Foreign key RESTRICT enforcement (both missing-parent INSERT and ON DELETE RESTRICT).
	if err := db.Table("objects").Insert(ctx, db.Values{
		"bucket_id":  999999,
		"key":        "orphan.txt",
		"size":       0,
		"etag":       "e",
		"created_at": now,
		"updated_at": now,
	}); db.FailureOf(err) != db.ForeignKeyViolation {
		t.Fatalf("insert object with missing bucket_id: err = %v (failure=%v), want ForeignKeyViolation", err, db.FailureOf(err))
	}

	_, err = db.Exec(ctx, "DELETE FROM blobs WHERE id = ?", blob1ID)
	assertForeignKeyBlocked(t, err, "delete referenced blob1")

	_, err = db.Exec(ctx, "DELETE FROM blobs WHERE id = ?", blob2ID)
	assertForeignKeyBlocked(t, err, "delete referenced blob2")

	_, err = db.Exec(ctx, "DELETE FROM buckets WHERE id = ?", bucketID)
	assertForeignKeyBlocked(t, err, "delete non-empty bucket")

	// CASCADE from objects -> object_segments and object_parts, then blob1 becomes deletable.
	if _, err := db.Exec(ctx, "DELETE FROM objects WHERE id = ?", objectID); err != nil {
		t.Fatalf("delete object: %v", err)
	}
	segCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM object_segments WHERE object_id = ?", objectID)
	if err != nil {
		t.Fatalf("count object_segments: %v", err)
	}
	if segCount != 0 {
		t.Fatalf("object_segments count after object delete = %d, want 0", segCount)
	}
	objPartCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM object_parts WHERE object_id = ?", objectID)
	if err != nil {
		t.Fatalf("count object_parts: %v", err)
	}
	if objPartCount != 0 {
		t.Fatalf("object_parts count after object delete = %d, want 0", objPartCount)
	}
	if _, err := db.Exec(ctx, "DELETE FROM blobs WHERE id = ?", blob1ID); err != nil {
		t.Fatalf("delete unreferenced blob1: %v", err)
	}

	// Deleting bucket still blocked by multipart_uploads (RESTRICT).
	_, err = db.Exec(ctx, "DELETE FROM buckets WHERE id = ?", bucketID)
	assertForeignKeyBlocked(t, err, "delete bucket with multipart_uploads")

	// CASCADE from multipart_uploads -> multipart_parts -> multipart_part_segments.
	if _, err := db.Exec(ctx, "DELETE FROM multipart_uploads WHERE id = ?", uploadID); err != nil {
		t.Fatalf("delete multipart_upload: %v", err)
	}
	partCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM multipart_parts WHERE multipart_upload_id = ?", uploadID)
	if err != nil {
		t.Fatalf("count multipart_parts: %v", err)
	}
	if partCount != 0 {
		t.Fatalf("multipart_parts count after upload delete = %d, want 0", partCount)
	}
	partSegCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM multipart_part_segments WHERE multipart_part_id = ?", partID)
	if err != nil {
		t.Fatalf("count multipart_part_segments: %v", err)
	}
	if partSegCount != 0 {
		t.Fatalf("multipart_part_segments count after upload delete = %d, want 0", partSegCount)
	}

	// Now blob2 and bucket are unreferenced and can be deleted cleanly.
	if _, err := db.Exec(ctx, "DELETE FROM blobs WHERE id = ?", blob2ID); err != nil {
		t.Fatalf("delete unreferenced blob2: %v", err)
	}
	if _, err := db.Exec(ctx, "DELETE FROM buckets WHERE id = ?", bucketID); err != nil {
		t.Fatalf("delete empty bucket: %v", err)
	}
}

func TestStorageMigrationsRoundTripAndFresh(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	migrator := db.Migrator{DB: conn, Migrations: All}
	if _, err := migrator.Migrate(ctx); err != nil {
		t.Fatalf("initial Migrate: %v", err)
	}

	if err := dropStaticWebsiteHosting(ctx); err != nil {
		t.Fatalf("dropStaticWebsiteHosting: %v", err)
	}
	if err := dropPublicAccessBlock(ctx); err != nil {
		t.Fatalf("dropPublicAccessBlock: %v", err)
	}
	if err := dropAtRestEncryption(ctx); err != nil {
		t.Fatalf("dropAtRestEncryption: %v", err)
	}
	if err := dropObjectLock(ctx); err != nil {
		t.Fatalf("dropObjectLock: %v", err)
	}
	if err := dropChecksumsAndObjectParts(ctx); err != nil {
		t.Fatalf("dropChecksumsAndObjectParts: %v", err)
	}
	if err := dropStorageTables(ctx); err != nil {
		t.Fatalf("dropStorageTables: %v", err)
	}
	storageTables := []string{
		"multipart_part_segments",
		"multipart_parts",
		"multipart_uploads",
		"object_segments",
		"objects",
		"blobs",
		"buckets",
	}
	for _, tbl := range storageTables {
		exists, err := conn.Schema().HasTable(ctx, tbl)
		if err != nil {
			t.Fatalf("HasTable(%s): %v", tbl, err)
		}
		if exists {
			t.Fatalf("table %s still exists after dropStorageTables", tbl)
		}
	}

	if err := createStorageTables(ctx); err != nil {
		t.Fatalf("createStorageTables (Up after Down): %v", err)
	}
	for _, tbl := range storageTables {
		exists, err := conn.Schema().HasTable(ctx, tbl)
		if err != nil {
			t.Fatalf("HasTable(%s): %v", tbl, err)
		}
		if !exists {
			t.Fatalf("table %s missing after recreate", tbl)
		}
	}

	hasBlobOffset, err := conn.Schema().HasColumn(ctx, "object_segments", "blob_offset")
	if err != nil {
		t.Fatalf("HasColumn(object_segments.blob_offset): %v", err)
	}
	if !hasBlobOffset {
		t.Fatal("object_segments.blob_offset missing after recreate")
	}

	now := time.Now().UTC()
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":         "fresh-wipe-bucket",
		"storage_type": "memory",
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert bucket before Fresh: %v", err)
	}

	ran, err := migrator.Fresh(ctx)
	if err != nil {
		t.Fatalf("Migrator.Fresh: %v", err)
	}
	if ran != len(All) {
		t.Fatalf("Fresh ran = %d, want %d", ran, len(All))
	}

	bucketCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM buckets")
	if err != nil {
		t.Fatalf("count buckets after Fresh: %v", err)
	}
	if bucketCount != 0 {
		t.Fatalf("buckets count after Fresh = %d, want 0", bucketCount)
	}
}

func TestMigration0004UpgradeFromV010AndRoundTrip(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	// Step 1: Migrate only 0001..0003 to simulate a live v0.1.0 SQLite database.
	v010Migrator := db.Migrator{DB: conn, Migrations: All[:3]}
	ran, err := v010Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("v0.1.0 Migrate: %v", err)
	}
	if ran != 3 {
		t.Fatalf("v0.1.0 Migrate ran = %d, want 3", ran)
	}

	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(24 * time.Hour)
	sha := "1111111111111111111111111111111111111111111111111111111111111111"

	bucketID, err := db.Table("buckets").InsertGetID(ctx, db.Values{
		"name":             "v010-bucket",
		"storage_type":     "cas",
		"anonymous_access": "private",
		"created_at":       now,
		"updated_at":       now,
	})
	if err != nil {
		t.Fatalf("insert v0.1.0 bucket: %v", err)
	}
	blobID, err := db.Table("blobs").InsertGetID(ctx, db.Values{
		"sha256":      sha,
		"size":        42,
		"stored_size": 42,
		"encoding":    "raw",
		"storage_key": "11/" + sha,
		"created_at":  now,
		"updated_at":  now,
	})
	if err != nil {
		t.Fatalf("insert v0.1.0 blob: %v", err)
	}
	objID, err := db.Table("objects").InsertGetID(ctx, db.Values{
		"bucket_id":  bucketID,
		"key":        "legacy.txt",
		"size":       42,
		"etag":       "0123456789abcdef0123456789abcdef",
		"sha256":     sha,
		"created_at": now,
		"updated_at": now,
	})
	if err != nil {
		t.Fatalf("insert v0.1.0 object: %v", err)
	}
	if err := db.Table("object_segments").Insert(ctx, db.Values{
		"object_id":   objID,
		"seq":         0,
		"byte_offset": 0,
		"blob_offset": 0,
		"size":        42,
		"blob_id":     blobID,
	}); err != nil {
		t.Fatalf("insert v0.1.0 object_segment: %v", err)
	}
	uploadID, err := db.Table("multipart_uploads").InsertGetID(ctx, db.Values{
		"upload_id":    "v010-upload",
		"bucket_id":    bucketID,
		"key":          "legacy-mp.bin",
		"staged_bytes": 0,
		"expires_at":   expires,
		"created_at":   now,
		"updated_at":   now,
	})
	if err != nil {
		t.Fatalf("insert v0.1.0 multipart_upload: %v", err)
	}

	// Step 2: Run 0004 migrator (applies 0004 cleanly with existing rows and active FKs).
	v020Migrator := db.Migrator{DB: conn, Migrations: All[:4]}
	ran, err = v020Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade Migrate 0004: %v", err)
	}
	if ran != 1 {
		t.Fatalf("upgrade Migrate ran = %d, want 1", ran)
	}

	// Step 3: Verify existing rows got exact defaults.
	type bktDefaults struct {
		VersioningStatus string  `db:"versioning_status"`
		TagsJSON         string  `db:"tags_json"`
		LifecycleJSON    *string `db:"lifecycle_json"`
	}
	bd, err := db.SelectOne[bktDefaults](ctx, "SELECT versioning_status, tags_json, lifecycle_json FROM buckets WHERE id = ?", bucketID)
	if err != nil {
		t.Fatalf("select upgraded bucket: %v", err)
	}
	if bd.VersioningStatus != "unversioned" || bd.TagsJSON != "{}" || bd.LifecycleJSON != nil {
		t.Fatalf("upgraded bucket defaults = %+v, want versioning_status=unversioned tags_json={} lifecycle_json=nil", bd)
	}

	type objDefaults struct {
		IsDeleteMarker     bool       `db:"is_delete_marker"`
		NoncurrentSince    *time.Time `db:"noncurrent_since"`
		TagsJSON           string     `db:"tags_json"`
		CacheControl       *string    `db:"cache_control"`
		ContentDisposition *string    `db:"content_disposition"`
		ContentEncoding    *string    `db:"content_encoding"`
		ContentLanguage    *string    `db:"content_language"`
		ExpiresAtHTTP      *string    `db:"expires_at_http"`
	}
	od, err := db.SelectOne[objDefaults](ctx, `
		SELECT is_delete_marker, noncurrent_since, tags_json,
		       cache_control, content_disposition, content_encoding,
		       content_language, expires_at_http
		FROM objects WHERE id = ?`, objID)
	if err != nil {
		t.Fatalf("select upgraded object: %v", err)
	}
	if od.IsDeleteMarker || od.NoncurrentSince != nil || od.TagsJSON != "{}" ||
		od.CacheControl != nil || od.ContentDisposition != nil || od.ContentEncoding != nil ||
		od.ContentLanguage != nil || od.ExpiresAtHTTP != nil {
		t.Fatalf("upgraded object defaults = %+v, want zero/empty defaults", od)
	}

	type mpDefaults struct {
		TagsJSON           string  `db:"tags_json"`
		CacheControl       *string `db:"cache_control"`
		ContentDisposition *string `db:"content_disposition"`
		ContentEncoding    *string `db:"content_encoding"`
		ContentLanguage    *string `db:"content_language"`
		ExpiresAtHTTP      *string `db:"expires_at_http"`
	}
	md, err := db.SelectOne[mpDefaults](ctx, `
		SELECT tags_json, cache_control, content_disposition,
		       content_encoding, content_language, expires_at_http
		FROM multipart_uploads WHERE id = ?`, uploadID)
	if err != nil {
		t.Fatalf("select upgraded multipart_upload: %v", err)
	}
	if md.TagsJSON != "{}" || md.CacheControl != nil || md.ContentDisposition != nil ||
		md.ContentEncoding != nil || md.ContentLanguage != nil || md.ExpiresAtHTTP != nil {
		t.Fatalf("upgraded multipart_upload defaults = %+v, want zero/empty defaults", md)
	}

	// Step 4: Verify versioning_status CHECK constraint allows valid values and rejects invalid values.
	for _, validStatus := range []string{"enabled", "suspended", "unversioned"} {
		if _, err := db.Exec(ctx, "UPDATE buckets SET versioning_status = ? WHERE id = ?", validStatus, bucketID); err != nil {
			t.Fatalf("update versioning_status=%q: %v", validStatus, err)
		}
	}
	if _, err := db.Exec(ctx, "UPDATE buckets SET versioning_status = ? WHERE id = ?", "bogus", bucketID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update versioning_status=bogus: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}

	// Step 5: Verify noncurrent_since timestamp and is_delete_marker boolean round-trip.
	ncTime := now.Add(5 * time.Minute)
	if _, err := db.Exec(ctx, "UPDATE objects SET is_delete_marker = 1, noncurrent_since = ? WHERE id = ?", ncTime, objID); err != nil {
		t.Fatalf("update object versioning cols: %v", err)
	}
	odUpdated, err := db.SelectOne[objDefaults](ctx, `
		SELECT is_delete_marker, noncurrent_since, tags_json,
		       cache_control, content_disposition, content_encoding,
		       content_language, expires_at_http
		FROM objects WHERE id = ?`, objID)
	if err != nil {
		t.Fatalf("select updated object: %v", err)
	}
	if !odUpdated.IsDeleteMarker || odUpdated.NoncurrentSince == nil || !odUpdated.NoncurrentSince.UTC().Equal(ncTime) {
		t.Fatalf("updated object = %+v, want is_delete_marker=true noncurrent_since=%v", odUpdated, ncTime)
	}

	// Step 6: Verify objects_bucket_key_versions_index column order & sort directions.
	type idxXInfo struct {
		Seqno int     `db:"seqno"`
		Cid   int     `db:"cid"`
		Name  *string `db:"name"`
		Desc  int     `db:"desc"`
		Coll  string  `db:"coll"`
		Key   int     `db:"key"`
	}
	xinfo, err := db.Select[idxXInfo](ctx, "PRAGMA index_xinfo('objects_bucket_key_versions_index')")
	if err != nil {
		t.Fatalf("PRAGMA index_xinfo: %v", err)
	}
	var keyCols []struct {
		name string
		desc int
	}
	for _, row := range xinfo {
		if row.Key == 1 && row.Name != nil {
			keyCols = append(keyCols, struct {
				name string
				desc int
			}{name: *row.Name, desc: row.Desc})
		}
	}
	wantCols := []struct {
		name string
		desc int
	}{
		{name: "bucket_id", desc: 0},
		{name: "key", desc: 0},
		{name: "created_at", desc: 1},
		{name: "id", desc: 1},
	}
	if len(keyCols) != len(wantCols) {
		t.Fatalf("objects_bucket_key_versions_index cols = %+v, want %+v", keyCols, wantCols)
	}
	for i := range wantCols {
		if keyCols[i] != wantCols[i] {
			t.Fatalf("objects_bucket_key_versions_index col[%d] = %+v, want %+v", i, keyCols[i], wantCols[i])
		}
	}

	// Step 7: Verify Down -> Up round-trip of migration 0004.
	if err := dropVersioningTaggingLifecycle(ctx); err != nil {
		t.Fatalf("dropVersioningTaggingLifecycle: %v", err)
	}
	for _, check := range []struct{ table, col string }{
		{"buckets", "versioning_status"},
		{"buckets", "tags_json"},
		{"buckets", "lifecycle_json"},
		{"objects", "is_delete_marker"},
		{"objects", "noncurrent_since"},
		{"objects", "tags_json"},
		{"objects", "cache_control"},
		{"objects", "expires_at_http"},
		{"multipart_uploads", "tags_json"},
		{"multipart_uploads", "cache_control"},
		{"multipart_uploads", "expires_at_http"},
	} {
		has, hErr := conn.Schema().HasColumn(ctx, check.table, check.col)
		if hErr != nil {
			t.Fatalf("HasColumn(%s.%s): %v", check.table, check.col, hErr)
		}
		if has {
			t.Fatalf("column %s.%s still exists after dropVersioningTaggingLifecycle", check.table, check.col)
		}
	}
	hasIdx, err := conn.Schema().HasIndex(ctx, "objects", "objects_bucket_key_versions_index")
	if err != nil {
		t.Fatalf("HasIndex after down: %v", err)
	}
	if hasIdx {
		t.Fatal("objects_bucket_key_versions_index still exists after dropVersioningTaggingLifecycle")
	}

	if err := addVersioningTaggingLifecycle(ctx); err != nil {
		t.Fatalf("addVersioningTaggingLifecycle (Up after Down): %v", err)
	}
	hasIdx, err = conn.Schema().HasIndex(ctx, "objects", "objects_bucket_key_versions_index")
	if err != nil {
		t.Fatalf("HasIndex after re-up: %v", err)
	}
	if !hasIdx {
		t.Fatal("objects_bucket_key_versions_index missing after re-up")
	}
	hasCol, err := conn.Schema().HasColumn(ctx, "buckets", "versioning_status")
	if err != nil || !hasCol {
		t.Fatalf("buckets.versioning_status missing after re-up: has=%v err=%v", hasCol, err)
	}
}

func TestMigration0005UpgradeFromV020AndRoundTrip(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	// Step 1: Migrate only 0001..0004 to simulate a live v0.2.0 SQLite database.
	v020Migrator := db.Migrator{DB: conn, Migrations: All[:4]}
	ran, err := v020Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("v0.2.0 Migrate: %v", err)
	}
	if ran != 4 {
		t.Fatalf("v0.2.0 Migrate ran = %d, want 4", ran)
	}

	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(24 * time.Hour)
	sha := "2222222222222222222222222222222222222222222222222222222222222222"

	bucketID, err := db.Table("buckets").InsertGetID(ctx, db.Values{
		"name":              "v020-bucket",
		"storage_type":      "cas",
		"anonymous_access":  "private",
		"versioning_status": "enabled",
		"created_at":        now,
		"updated_at":        now,
	})
	if err != nil {
		t.Fatalf("insert v0.2.0 bucket: %v", err)
	}
	blobID, err := db.Table("blobs").InsertGetID(ctx, db.Values{
		"sha256":      sha,
		"size":        128,
		"stored_size": 128,
		"encoding":    "raw",
		"storage_key": "22/" + sha,
		"created_at":  now,
		"updated_at":  now,
	})
	if err != nil {
		t.Fatalf("insert v0.2.0 blob: %v", err)
	}
	objID, err := db.Table("objects").InsertGetID(ctx, db.Values{
		"bucket_id":  bucketID,
		"key":        "v020.bin",
		"size":       128,
		"etag":       "0123456789abcdef0123456789abcdef",
		"sha256":     sha,
		"created_at": now,
		"updated_at": now,
	})
	if err != nil {
		t.Fatalf("insert v0.2.0 object: %v", err)
	}
	if err := db.Table("object_segments").Insert(ctx, db.Values{
		"object_id":   objID,
		"seq":         0,
		"byte_offset": 0,
		"blob_offset": 0,
		"size":        128,
		"blob_id":     blobID,
	}); err != nil {
		t.Fatalf("insert v0.2.0 object_segment: %v", err)
	}
	uploadID, err := db.Table("multipart_uploads").InsertGetID(ctx, db.Values{
		"upload_id":    "v020-upload",
		"bucket_id":    bucketID,
		"key":          "v020-mp.bin",
		"staged_bytes": 128,
		"expires_at":   expires,
		"created_at":   now,
		"updated_at":   now,
	})
	if err != nil {
		t.Fatalf("insert v0.2.0 multipart_upload: %v", err)
	}
	partID, err := db.Table("multipart_parts").InsertGetID(ctx, db.Values{
		"multipart_upload_id": uploadID,
		"part_number":         1,
		"size":                128,
		"etag":                "0123456789abcdef0123456789abcdef",
		"blob_id":             blobID,
		"blob_offset":         0,
		"created_at":          now,
		"updated_at":          now,
	})
	if err != nil {
		t.Fatalf("insert v0.2.0 multipart_part: %v", err)
	}

	// Step 2: Run 0005 migrator (applies 0005 cleanly with existing rows and active FKs).
	v030Migrator := db.Migrator{DB: conn, Migrations: All[:5]}
	ran, err = v030Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade Migrate 0005: %v", err)
	}
	if ran != 1 {
		t.Fatalf("upgrade Migrate 0005 ran = %d, want 1", ran)
	}

	// Step 3: Verify pre-existing rows have NULL defaults for new checksum columns.
	type objChecksumCols struct {
		Alg *string `db:"checksum_algorithm"`
		Typ *string `db:"checksum_type"`
		Val *string `db:"checksum_value"`
	}
	oc, err := db.SelectOne[objChecksumCols](ctx, `
		SELECT checksum_algorithm, checksum_type, checksum_value
		FROM objects WHERE id = ?`, objID)
	if err != nil {
		t.Fatalf("select upgraded object checksum cols: %v", err)
	}
	if oc.Alg != nil || oc.Typ != nil || oc.Val != nil {
		t.Fatalf("upgraded object checksum cols = %+v, want all nil", oc)
	}

	type mpChecksumCols struct {
		Alg *string `db:"checksum_algorithm"`
		Typ *string `db:"checksum_type"`
	}
	mc, err := db.SelectOne[mpChecksumCols](ctx, `
		SELECT checksum_algorithm, checksum_type
		FROM multipart_uploads WHERE id = ?`, uploadID)
	if err != nil {
		t.Fatalf("select upgraded multipart_upload checksum cols: %v", err)
	}
	if mc.Alg != nil || mc.Typ != nil {
		t.Fatalf("upgraded multipart_upload checksum cols = %+v, want all nil", mc)
	}

	partCS, err := db.SelectOne[*string](ctx, `SELECT checksum_value FROM multipart_parts WHERE id = ?`, partID)
	if err != nil {
		t.Fatalf("select upgraded multipart_part checksum_value: %v", err)
	}
	if partCS != nil {
		t.Fatalf("upgraded multipart_part checksum_value = %v, want nil", *partCS)
	}

	// Step 4: Verify object_parts insert, FK violation on missing object, and CASCADE delete.
	if err := db.Table("object_parts").Insert(ctx, db.Values{
		"object_id":      999999,
		"part_number":    1,
		"byte_offset":    0,
		"size":           10,
		"etag":           "e",
		"checksum_value": nil,
	}); db.FailureOf(err) != db.ForeignKeyViolation {
		t.Fatalf("insert orphan object_part: err=%v (failure=%v), want ForeignKeyViolation", err, db.FailureOf(err))
	}

	if err := db.Table("object_parts").Insert(ctx, db.Values{
		"object_id":      objID,
		"part_number":    1,
		"byte_offset":    0,
		"size":           64,
		"etag":           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"checksum_value": "4waSgw==",
	}); err != nil {
		t.Fatalf("insert object_part 1: %v", err)
	}
	if err := db.Table("object_parts").Insert(ctx, db.Values{
		"object_id":      objID,
		"part_number":    2,
		"byte_offset":    64,
		"size":           64,
		"etag":           "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"checksum_value": nil,
	}); err != nil {
		t.Fatalf("insert object_part 2: %v", err)
	}

	// Step 5: Verify Down -> Up round-trip of migration 0005.
	if err := dropChecksumsAndObjectParts(ctx); err != nil {
		t.Fatalf("dropChecksumsAndObjectParts: %v", err)
	}
	hasPartsTbl, err := conn.Schema().HasTable(ctx, "object_parts")
	if err != nil {
		t.Fatalf("HasTable(object_parts) after down: %v", err)
	}
	if hasPartsTbl {
		t.Fatal("object_parts table still exists after dropChecksumsAndObjectParts")
	}
	for _, check := range []struct{ table, col string }{
		{"objects", "checksum_algorithm"},
		{"objects", "checksum_type"},
		{"objects", "checksum_value"},
		{"multipart_uploads", "checksum_algorithm"},
		{"multipart_uploads", "checksum_type"},
		{"multipart_parts", "checksum_value"},
	} {
		has, hErr := conn.Schema().HasColumn(ctx, check.table, check.col)
		if hErr != nil {
			t.Fatalf("HasColumn(%s.%s): %v", check.table, check.col, hErr)
		}
		if has {
			t.Fatalf("column %s.%s still exists after dropChecksumsAndObjectParts", check.table, check.col)
		}
	}

	if err := addChecksumsAndObjectParts(ctx); err != nil {
		t.Fatalf("addChecksumsAndObjectParts (Up after Down): %v", err)
	}
	hasPartsTbl, err = conn.Schema().HasTable(ctx, "object_parts")
	if err != nil || !hasPartsTbl {
		t.Fatalf("object_parts missing after re-up: has=%v err=%v", hasPartsTbl, err)
	}
	hasUnique, err := conn.Schema().HasUnique(ctx, "object_parts", "object_id", "part_number")
	if err != nil || !hasUnique {
		t.Fatalf("object_parts unique constraint missing after re-up: has=%v err=%v", hasUnique, err)
	}
	hasCol, err := conn.Schema().HasColumn(ctx, "objects", "checksum_value")
	if err != nil || !hasCol {
		t.Fatalf("objects.checksum_value missing after re-up: has=%v err=%v", hasCol, err)
	}
}

func TestMigration0006UpgradeFromV030AndRoundTrip(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	// Step 1: Migrate only 0001..0005 to simulate a live v0.3.0 SQLite database.
	v030Migrator := db.Migrator{DB: conn, Migrations: All[:5]}
	ran, err := v030Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("v0.3.0 Migrate: %v", err)
	}
	if ran != 5 {
		t.Fatalf("v0.3.0 Migrate ran = %d, want 5", ran)
	}

	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(24 * time.Hour)
	sha := "3333333333333333333333333333333333333333333333333333333333333333"

	bucketID, err := db.Table("buckets").InsertGetID(ctx, db.Values{
		"name":              "v030-bucket",
		"storage_type":      "cas",
		"anonymous_access":  "private",
		"versioning_status": "enabled",
		"created_at":        now,
		"updated_at":        now,
	})
	if err != nil {
		t.Fatalf("insert v0.3.0 bucket: %v", err)
	}
	blobID, err := db.Table("blobs").InsertGetID(ctx, db.Values{
		"sha256":      sha,
		"size":        64,
		"stored_size": 64,
		"encoding":    "raw",
		"storage_key": "33/" + sha,
		"created_at":  now,
		"updated_at":  now,
	})
	if err != nil {
		t.Fatalf("insert v0.3.0 blob: %v", err)
	}
	objID, err := db.Table("objects").InsertGetID(ctx, db.Values{
		"bucket_id":  bucketID,
		"key":        "v030.bin",
		"size":       64,
		"etag":       "0123456789abcdef0123456789abcdef",
		"sha256":     sha,
		"created_at": now,
		"updated_at": now,
	})
	if err != nil {
		t.Fatalf("insert v0.3.0 object: %v", err)
	}
	if err := db.Table("object_segments").Insert(ctx, db.Values{
		"object_id":   objID,
		"seq":         0,
		"byte_offset": 0,
		"blob_offset": 0,
		"size":        64,
		"blob_id":     blobID,
	}); err != nil {
		t.Fatalf("insert v0.3.0 object_segment: %v", err)
	}
	uploadID, err := db.Table("multipart_uploads").InsertGetID(ctx, db.Values{
		"upload_id":    "v030-upload",
		"bucket_id":    bucketID,
		"key":          "v030-mp.bin",
		"staged_bytes": 0,
		"expires_at":   expires,
		"created_at":   now,
		"updated_at":   now,
	})
	if err != nil {
		t.Fatalf("insert v0.3.0 multipart_upload: %v", err)
	}

	// Step 2: Run 0006 migrator (applies 0006 cleanly with existing rows and active FKs).
	v040Migrator := db.Migrator{DB: conn, Migrations: All[:6]}
	ran, err = v040Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade Migrate 0006: %v", err)
	}
	if ran != 1 {
		t.Fatalf("upgrade Migrate 0006 ran = %d, want 1", ran)
	}

	// Step 3: Verify pre-existing rows got exact defaults.
	type bktLockCols struct {
		Enabled bool    `db:"object_lock_enabled"`
		Mode    *string `db:"object_lock_default_mode"`
		Days    *int    `db:"object_lock_default_days"`
		Years   *int    `db:"object_lock_default_years"`
	}
	bl, err := db.SelectOne[bktLockCols](ctx, `
		SELECT object_lock_enabled, object_lock_default_mode,
		       object_lock_default_days, object_lock_default_years
		FROM buckets WHERE id = ?`, bucketID)
	if err != nil {
		t.Fatalf("select upgraded bucket lock cols: %v", err)
	}
	if bl.Enabled || bl.Mode != nil || bl.Days != nil || bl.Years != nil {
		t.Fatalf("upgraded bucket lock cols = %+v, want false/nil/nil/nil", bl)
	}

	type objLockCols struct {
		Mode        *string    `db:"retention_mode"`
		RetainUntil *time.Time `db:"retain_until_date"`
		LegalHold   *string    `db:"legal_hold_status"`
	}
	ol, err := db.SelectOne[objLockCols](ctx, `
		SELECT retention_mode, retain_until_date, legal_hold_status
		FROM objects WHERE id = ?`, objID)
	if err != nil {
		t.Fatalf("select upgraded object lock cols: %v", err)
	}
	if ol.Mode != nil || ol.RetainUntil != nil || ol.LegalHold != nil {
		t.Fatalf("upgraded object lock cols = %+v, want all nil", ol)
	}

	ml, err := db.SelectOne[objLockCols](ctx, `
		SELECT retention_mode, retain_until_date, legal_hold_status
		FROM multipart_uploads WHERE id = ?`, uploadID)
	if err != nil {
		t.Fatalf("select upgraded multipart_upload lock cols: %v", err)
	}
	if ml.Mode != nil || ml.RetainUntil != nil || ml.LegalHold != nil {
		t.Fatalf("upgraded multipart_upload lock cols = %+v, want all nil", ml)
	}

	// Step 4: Verify round-trip writes and CHECK constraints on the upgraded tables.
	retainUntil := now.Add(30 * 24 * time.Hour)
	if _, err := db.Exec(ctx, `
		UPDATE buckets
		SET object_lock_enabled = 1, object_lock_default_mode = 'COMPLIANCE', object_lock_default_days = 30
		WHERE id = ?`, bucketID); err != nil {
		t.Fatalf("update bucket object lock cols: %v", err)
	}
	if _, err := db.Exec(ctx, `
		UPDATE objects
		SET retention_mode = 'GOVERNANCE', retain_until_date = ?, legal_hold_status = 'ON'
		WHERE id = ?`, retainUntil, objID); err != nil {
		t.Fatalf("update object lock cols: %v", err)
	}
	if _, err := db.Exec(ctx, `
		UPDATE multipart_uploads
		SET retention_mode = 'COMPLIANCE', retain_until_date = ?, legal_hold_status = 'OFF'
		WHERE id = ?`, retainUntil, uploadID); err != nil {
		t.Fatalf("update multipart_upload lock cols: %v", err)
	}

	blUpdated, err := db.SelectOne[bktLockCols](ctx, `
		SELECT object_lock_enabled, object_lock_default_mode,
		       object_lock_default_days, object_lock_default_years
		FROM buckets WHERE id = ?`, bucketID)
	if err != nil {
		t.Fatalf("select updated bucket lock cols: %v", err)
	}
	if !blUpdated.Enabled || blUpdated.Mode == nil || *blUpdated.Mode != "COMPLIANCE" || blUpdated.Days == nil || *blUpdated.Days != 30 || blUpdated.Years != nil {
		t.Fatalf("updated bucket lock cols = %+v, want enabled=true mode=COMPLIANCE days=30 years=nil", blUpdated)
	}

	olUpdated, err := db.SelectOne[objLockCols](ctx, `
		SELECT retention_mode, retain_until_date, legal_hold_status
		FROM objects WHERE id = ?`, objID)
	if err != nil {
		t.Fatalf("select updated object lock cols: %v", err)
	}
	if olUpdated.Mode == nil || *olUpdated.Mode != "GOVERNANCE" ||
		olUpdated.RetainUntil == nil || !olUpdated.RetainUntil.UTC().Equal(retainUntil) ||
		olUpdated.LegalHold == nil || *olUpdated.LegalHold != "ON" {
		t.Fatalf("updated object lock cols = %+v, want GOVERNANCE/%v/ON", olUpdated, retainUntil)
	}

	mlUpdated, err := db.SelectOne[objLockCols](ctx, `
		SELECT retention_mode, retain_until_date, legal_hold_status
		FROM multipart_uploads WHERE id = ?`, uploadID)
	if err != nil {
		t.Fatalf("select updated multipart_upload lock cols: %v", err)
	}
	if mlUpdated.Mode == nil || *mlUpdated.Mode != "COMPLIANCE" ||
		mlUpdated.RetainUntil == nil || !mlUpdated.RetainUntil.UTC().Equal(retainUntil) ||
		mlUpdated.LegalHold == nil || *mlUpdated.LegalHold != "OFF" {
		t.Fatalf("updated multipart_upload lock cols = %+v, want COMPLIANCE/%v/OFF", mlUpdated, retainUntil)
	}

	// Invalid enum / bounds must hit CHECK constraints.
	if _, err := db.Exec(ctx, "UPDATE buckets SET object_lock_default_days = 0 WHERE id = ?", bucketID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update object_lock_default_days=0: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}
	if _, err := db.Exec(ctx, "UPDATE objects SET retention_mode = 'INVALID' WHERE id = ?", objID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update retention_mode=INVALID: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}
	if _, err := db.Exec(ctx, "UPDATE objects SET legal_hold_status = 'TRUE' WHERE id = ?", objID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update legal_hold_status=TRUE: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}

	// Step 5: Verify Down -> Up round-trip of migration 0006.
	if err := dropObjectLock(ctx); err != nil {
		t.Fatalf("dropObjectLock: %v", err)
	}
	for _, check := range []struct{ table, col string }{
		{"buckets", "object_lock_enabled"},
		{"buckets", "object_lock_default_mode"},
		{"buckets", "object_lock_default_days"},
		{"buckets", "object_lock_default_years"},
		{"objects", "retention_mode"},
		{"objects", "retain_until_date"},
		{"objects", "legal_hold_status"},
		{"multipart_uploads", "retention_mode"},
		{"multipart_uploads", "retain_until_date"},
		{"multipart_uploads", "legal_hold_status"},
	} {
		has, hErr := conn.Schema().HasColumn(ctx, check.table, check.col)
		if hErr != nil {
			t.Fatalf("HasColumn(%s.%s): %v", check.table, check.col, hErr)
		}
		if has {
			t.Fatalf("column %s.%s still exists after dropObjectLock", check.table, check.col)
		}
	}

	if err := addObjectLock(ctx); err != nil {
		t.Fatalf("addObjectLock (Up after Down): %v", err)
	}
	for _, check := range []struct{ table, col string }{
		{"buckets", "object_lock_enabled"},
		{"buckets", "object_lock_default_mode"},
		{"objects", "retention_mode"},
		{"objects", "retain_until_date"},
		{"objects", "legal_hold_status"},
		{"multipart_uploads", "retention_mode"},
	} {
		has, hErr := conn.Schema().HasColumn(ctx, check.table, check.col)
		if hErr != nil || !has {
			t.Fatalf("column %s.%s missing after re-up: has=%v err=%v", check.table, check.col, has, hErr)
		}
	}
}

func TestMigration0007UpgradeFromV040AndRoundTrip(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	// Step 1: Migrate only 0001..0006 to simulate a live v0.4.0 SQLite database.
	v040Migrator := db.Migrator{DB: conn, Migrations: All[:6]}
	ran, err := v040Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("v0.4.0 Migrate: %v", err)
	}
	if ran != 6 {
		t.Fatalf("v0.4.0 Migrate ran = %d, want 6", ran)
	}

	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(24 * time.Hour)
	sha := "4444444444444444444444444444444444444444444444444444444444444444"

	bucketID, err := db.Table("buckets").InsertGetID(ctx, db.Values{
		"name":                "v040-bucket",
		"storage_type":        "cas",
		"anonymous_access":    "private",
		"versioning_status":   "enabled",
		"object_lock_enabled": true,
		"created_at":          now,
		"updated_at":          now,
	})
	if err != nil {
		t.Fatalf("insert v0.4.0 bucket: %v", err)
	}
	blobID, err := db.Table("blobs").InsertGetID(ctx, db.Values{
		"sha256":      sha,
		"size":        256,
		"stored_size": 256,
		"encoding":    "raw",
		"storage_key": "44/" + sha,
		"created_at":  now,
		"updated_at":  now,
	})
	if err != nil {
		t.Fatalf("insert v0.4.0 blob: %v", err)
	}
	objID, err := db.Table("objects").InsertGetID(ctx, db.Values{
		"bucket_id":         bucketID,
		"key":               "v040.bin",
		"size":              256,
		"etag":              "0123456789abcdef0123456789abcdef",
		"sha256":            sha,
		"legal_hold_status": "OFF",
		"created_at":        now,
		"updated_at":        now,
	})
	if err != nil {
		t.Fatalf("insert v0.4.0 object: %v", err)
	}
	if err := db.Table("object_segments").Insert(ctx, db.Values{
		"object_id":   objID,
		"seq":         0,
		"byte_offset": 0,
		"blob_offset": 0,
		"size":        256,
		"blob_id":     blobID,
	}); err != nil {
		t.Fatalf("insert v0.4.0 object_segment: %v", err)
	}
	if err := db.Table("object_parts").Insert(ctx, db.Values{
		"object_id":      objID,
		"part_number":    1,
		"byte_offset":    0,
		"size":           256,
		"etag":           "0123456789abcdef0123456789abcdef",
		"checksum_value": "4waSgw==",
	}); err != nil {
		t.Fatalf("insert v0.4.0 object_part: %v", err)
	}
	uploadID, err := db.Table("multipart_uploads").InsertGetID(ctx, db.Values{
		"upload_id":    "v040-upload",
		"bucket_id":    bucketID,
		"key":          "v040-mp.bin",
		"staged_bytes": 256,
		"expires_at":   expires,
		"created_at":   now,
		"updated_at":   now,
	})
	if err != nil {
		t.Fatalf("insert v0.4.0 multipart_upload: %v", err)
	}
	partID, err := db.Table("multipart_parts").InsertGetID(ctx, db.Values{
		"multipart_upload_id": uploadID,
		"part_number":         1,
		"size":                256,
		"etag":                "0123456789abcdef0123456789abcdef",
		"blob_id":             blobID,
		"blob_offset":         0,
		"created_at":          now,
		"updated_at":          now,
	})
	if err != nil {
		t.Fatalf("insert v0.4.0 multipart_part: %v", err)
	}
	if err := db.Table("multipart_part_segments").Insert(ctx, db.Values{
		"multipart_part_id": partID,
		"seq":               0,
		"blob_offset":       0,
		"size":              256,
		"blob_id":           blobID,
	}); err != nil {
		t.Fatalf("insert v0.4.0 multipart_part_segment: %v", err)
	}

	// Step 2: Run 0007 migrator (applies 0007 cleanly with existing rows and active FKs).
	fullMigrator := db.Migrator{DB: conn, Migrations: All[:7]}
	ran, err = fullMigrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade Migrate 0007: %v", err)
	}
	if ran != 1 {
		t.Fatalf("upgrade Migrate 0007 ran = %d, want 1", ran)
	}

	// Step 3: Verify pre-existing rows are preserved and got exact defaults.
	type bktSSECols struct {
		Name                string  `db:"name"`
		DefaultSSEAlgorithm *string `db:"default_sse_algorithm"`
	}
	bs, err := db.SelectOne[bktSSECols](ctx, `
		SELECT name, default_sse_algorithm
		FROM buckets WHERE id = ?`, bucketID)
	if err != nil {
		t.Fatalf("select upgraded bucket SSE cols: %v", err)
	}
	if bs.Name != "v040-bucket" || bs.DefaultSSEAlgorithm != nil {
		t.Fatalf("upgraded bucket SSE cols = %+v, want name=v040-bucket default_sse_algorithm=nil", bs)
	}

	type blobSSECols struct {
		Encoding          string  `db:"encoding"`
		WrappedDEK        *string `db:"wrapped_dek"`
		ChunkSize         int     `db:"chunk_size"`
		NoncePrefix       *string `db:"nonce_prefix"`
		SSECustomerKeyMD5 *string `db:"sse_customer_key_md5"`
	}
	bls, err := db.SelectOne[blobSSECols](ctx, `
		SELECT encoding, wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5
		FROM blobs WHERE id = ?`, blobID)
	if err != nil {
		t.Fatalf("select upgraded blob SSE cols: %v", err)
	}
	if bls.Encoding != "raw" || bls.WrappedDEK != nil || bls.ChunkSize != 0 ||
		bls.NoncePrefix != nil || bls.SSECustomerKeyMD5 != nil {
		t.Fatalf("upgraded blob SSE cols = %+v, want raw/nil/0/nil/nil", bls)
	}

	type objSSECols struct {
		SSEAlgorithm         *string `db:"sse_algorithm"`
		SSECustomerAlgorithm *string `db:"sse_customer_algorithm"`
		SSECustomerKeyMD5    *string `db:"sse_customer_key_md5"`
	}
	os, err := db.SelectOne[objSSECols](ctx, `
		SELECT sse_algorithm, sse_customer_algorithm, sse_customer_key_md5
		FROM objects WHERE id = ?`, objID)
	if err != nil {
		t.Fatalf("select upgraded object SSE cols: %v", err)
	}
	if os.SSEAlgorithm != nil || os.SSECustomerAlgorithm != nil || os.SSECustomerKeyMD5 != nil {
		t.Fatalf("upgraded object SSE cols = %+v, want all nil", os)
	}

	ms, err := db.SelectOne[objSSECols](ctx, `
		SELECT sse_algorithm, sse_customer_algorithm, sse_customer_key_md5
		FROM multipart_uploads WHERE id = ?`, uploadID)
	if err != nil {
		t.Fatalf("select upgraded multipart_upload SSE cols: %v", err)
	}
	if ms.SSEAlgorithm != nil || ms.SSECustomerAlgorithm != nil || ms.SSECustomerKeyMD5 != nil {
		t.Fatalf("upgraded multipart_upload SSE cols = %+v, want all nil", ms)
	}

	partCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM object_parts WHERE object_id = ?", objID)
	if err != nil || partCount != 1 {
		t.Fatalf("object_parts count after 0007 upgrade = %d (err=%v), want 1", partCount, err)
	}

	// Step 4: Verify round-trip writes and CHECK constraints on the upgraded tables.
	if _, err := db.Exec(ctx, `
		UPDATE buckets
		SET default_sse_algorithm = 'AES256'
		WHERE id = ?`, bucketID); err != nil {
		t.Fatalf("update bucket default_sse_algorithm: %v", err)
	}
	if _, err := db.Exec(ctx, `
		UPDATE blobs
		SET encoding = 'aes256gcm-v1', wrapped_dek = 'encv1:dGVzdA==', chunk_size = 65536,
		    nonce_prefix = 'MTIzNDU2Nzg=', sse_customer_key_md5 = 'XrY7u+Ae7tCTyyK7j1rNww=='
		WHERE id = ?`, blobID); err != nil {
		t.Fatalf("update blob SSE cols: %v", err)
	}
	if _, err := db.Exec(ctx, `
		UPDATE objects
		SET sse_algorithm = 'AES256', sse_customer_algorithm = 'AES256', sse_customer_key_md5 = 'XrY7u+Ae7tCTyyK7j1rNww=='
		WHERE id = ?`, objID); err != nil {
		t.Fatalf("update object SSE cols: %v", err)
	}
	if _, err := db.Exec(ctx, `
		UPDATE multipart_uploads
		SET sse_algorithm = 'AES256', sse_customer_algorithm = 'AES256', sse_customer_key_md5 = 'XrY7u+Ae7tCTyyK7j1rNww=='
		WHERE id = ?`, uploadID); err != nil {
		t.Fatalf("update multipart_upload SSE cols: %v", err)
	}

	bsUpdated, err := db.SelectOne[bktSSECols](ctx, `
		SELECT name, default_sse_algorithm
		FROM buckets WHERE id = ?`, bucketID)
	if err != nil {
		t.Fatalf("select updated bucket SSE cols: %v", err)
	}
	if bsUpdated.DefaultSSEAlgorithm == nil || *bsUpdated.DefaultSSEAlgorithm != "AES256" {
		t.Fatalf("updated bucket SSE cols = %+v, want AES256", bsUpdated)
	}

	blsUpdated, err := db.SelectOne[blobSSECols](ctx, `
		SELECT encoding, wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5
		FROM blobs WHERE id = ?`, blobID)
	if err != nil {
		t.Fatalf("select updated blob SSE cols: %v", err)
	}
	if blsUpdated.Encoding != "aes256gcm-v1" || blsUpdated.WrappedDEK == nil || *blsUpdated.WrappedDEK != "encv1:dGVzdA==" ||
		blsUpdated.ChunkSize != 65536 || blsUpdated.NoncePrefix == nil || *blsUpdated.NoncePrefix != "MTIzNDU2Nzg=" ||
		blsUpdated.SSECustomerKeyMD5 == nil || *blsUpdated.SSECustomerKeyMD5 != "XrY7u+Ae7tCTyyK7j1rNww==" {
		t.Fatalf("updated blob SSE cols = %+v, want updated SSE fields", blsUpdated)
	}

	osUpdated, err := db.SelectOne[objSSECols](ctx, `
		SELECT sse_algorithm, sse_customer_algorithm, sse_customer_key_md5
		FROM objects WHERE id = ?`, objID)
	if err != nil {
		t.Fatalf("select updated object SSE cols: %v", err)
	}
	if osUpdated.SSEAlgorithm == nil || *osUpdated.SSEAlgorithm != "AES256" ||
		osUpdated.SSECustomerAlgorithm == nil || *osUpdated.SSECustomerAlgorithm != "AES256" ||
		osUpdated.SSECustomerKeyMD5 == nil || *osUpdated.SSECustomerKeyMD5 != "XrY7u+Ae7tCTyyK7j1rNww==" {
		t.Fatalf("updated object SSE cols = %+v, want AES256/AES256/MD5", osUpdated)
	}

	msUpdated, err := db.SelectOne[objSSECols](ctx, `
		SELECT sse_algorithm, sse_customer_algorithm, sse_customer_key_md5
		FROM multipart_uploads WHERE id = ?`, uploadID)
	if err != nil {
		t.Fatalf("select updated multipart_upload SSE cols: %v", err)
	}
	if msUpdated.SSEAlgorithm == nil || *msUpdated.SSEAlgorithm != "AES256" ||
		msUpdated.SSECustomerAlgorithm == nil || *msUpdated.SSECustomerAlgorithm != "AES256" ||
		msUpdated.SSECustomerKeyMD5 == nil || *msUpdated.SSECustomerKeyMD5 != "XrY7u+Ae7tCTyyK7j1rNww==" {
		t.Fatalf("updated multipart_upload SSE cols = %+v, want AES256/AES256/MD5", msUpdated)
	}

	// Invalid SSE algorithms and negative chunk_size must hit CHECK constraints.
	if _, err := db.Exec(ctx, "UPDATE buckets SET default_sse_algorithm = 'aws:kms' WHERE id = ?", bucketID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update default_sse_algorithm=aws:kms: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}
	if _, err := db.Exec(ctx, "UPDATE blobs SET chunk_size = -1 WHERE id = ?", blobID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update chunk_size=-1: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}
	if _, err := db.Exec(ctx, "UPDATE objects SET sse_algorithm = 'aws:kms' WHERE id = ?", objID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update objects.sse_algorithm=aws:kms: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}
	if _, err := db.Exec(ctx, "UPDATE objects SET sse_customer_algorithm = 'aws:kms' WHERE id = ?", objID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update objects.sse_customer_algorithm=aws:kms: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}
	if _, err := db.Exec(ctx, "UPDATE multipart_uploads SET sse_algorithm = 'aws:kms' WHERE id = ?", uploadID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update multipart_uploads.sse_algorithm=aws:kms: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}
	if _, err := db.Exec(ctx, "UPDATE multipart_uploads SET sse_customer_algorithm = 'aws:kms' WHERE id = ?", uploadID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("update multipart_uploads.sse_customer_algorithm=aws:kms: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}

	// Step 5: Verify Down -> Up round-trip of migration 0007.
	if err := dropAtRestEncryption(ctx); err != nil {
		t.Fatalf("dropAtRestEncryption: %v", err)
	}
	allSSECols := []struct{ table, col string }{
		{"buckets", "default_sse_algorithm"},
		{"blobs", "wrapped_dek"},
		{"blobs", "chunk_size"},
		{"blobs", "nonce_prefix"},
		{"blobs", "sse_customer_key_md5"},
		{"objects", "sse_algorithm"},
		{"objects", "sse_customer_algorithm"},
		{"objects", "sse_customer_key_md5"},
		{"multipart_uploads", "sse_algorithm"},
		{"multipart_uploads", "sse_customer_algorithm"},
		{"multipart_uploads", "sse_customer_key_md5"},
	}
	for _, check := range allSSECols {
		has, hErr := conn.Schema().HasColumn(ctx, check.table, check.col)
		if hErr != nil {
			t.Fatalf("HasColumn(%s.%s): %v", check.table, check.col, hErr)
		}
		if has {
			t.Fatalf("column %s.%s still exists after dropAtRestEncryption", check.table, check.col)
		}
	}

	if err := addAtRestEncryption(ctx); err != nil {
		t.Fatalf("addAtRestEncryption (Up after Down): %v", err)
	}
	for _, check := range allSSECols {
		has, hErr := conn.Schema().HasColumn(ctx, check.table, check.col)
		if hErr != nil || !has {
			t.Fatalf("column %s.%s missing after re-up: has=%v err=%v", check.table, check.col, has, hErr)
		}
	}

	// Confirm defaults and CHECK constraints are active again after re-up.
	reupChunkSize, err := db.SelectOne[int](ctx, "SELECT chunk_size FROM blobs WHERE id = ?", blobID)
	if err != nil || reupChunkSize != 0 {
		t.Fatalf("blobs.chunk_size after re-up = %d (err=%v), want 0", reupChunkSize, err)
	}
	if _, err := db.Exec(ctx, "UPDATE buckets SET default_sse_algorithm = 'aws:kms' WHERE id = ?", bucketID); db.FailureOf(err) != db.CheckViolation {
		t.Fatalf("re-up check default_sse_algorithm=aws:kms: err=%v (failure=%v), want CheckViolation", err, db.FailureOf(err))
	}
}

func TestMigration0008UpgradeFrom0007AndRoundTrip(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	// Step 1: Migrate only 0001..0007 to simulate a live v0.6.0/v0.6.1 SQLite database.
	v060Migrator := db.Migrator{DB: conn, Migrations: All[:7]}
	ran, err := v060Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("v0.6.0 Migrate: %v", err)
	}
	if ran != 7 {
		t.Fatalf("v0.6.0 Migrate ran = %d, want 7", ran)
	}

	now := time.Now().UTC().Truncate(time.Second)
	bucketID, err := db.Table("buckets").InsertGetID(ctx, db.Values{
		"name":                  "v060-bucket",
		"storage_type":          "cas",
		"anonymous_access":      "public",
		"default_sse_algorithm": "AES256",
		"created_at":            now,
		"updated_at":            now,
	})
	if err != nil {
		t.Fatalf("insert v0.6.0 bucket: %v", err)
	}

	// Step 2: Run Migrator up through 0008 (applies 0008 cleanly with existing rows).
	fullMigrator := db.Migrator{DB: conn, Migrations: All[:8]}
	ran, err = fullMigrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade Migrate 0008: %v", err)
	}
	if ran != 1 {
		t.Fatalf("upgrade Migrate 0008 ran = %d, want 1", ran)
	}

	// Step 3: Verify pre-existing row is preserved and defaults to "" (unset).
	type bktPABCols struct {
		Name                    string `db:"name"`
		AnonymousAccess         string `db:"anonymous_access"`
		PublicAccessBlockConfig string `db:"public_access_block_config"`
	}
	got, err := db.SelectOne[bktPABCols](ctx, `
		SELECT name, anonymous_access, public_access_block_config
		FROM buckets WHERE id = ?`, bucketID)
	if err != nil {
		t.Fatalf("select upgraded bucket PAB cols: %v", err)
	}
	if got.Name != "v060-bucket" || got.AnonymousAccess != "public" || got.PublicAccessBlockConfig != "" {
		t.Fatalf("upgraded bucket PAB cols = %+v, want name=v060-bucket anonymous_access=public public_access_block_config=''", got)
	}

	// Step 4: Verify round-trip write of JSON config and NOT NULL enforcement.
	wantJSON := `{"block_public_acls":true,"ignore_public_acls":true,"block_public_policy":true,"restrict_public_buckets":false}`
	if _, err := db.Exec(ctx, "UPDATE buckets SET public_access_block_config = ? WHERE id = ?", wantJSON, bucketID); err != nil {
		t.Fatalf("update public_access_block_config: %v", err)
	}
	updated, err := db.SelectOne[string](ctx, "SELECT public_access_block_config FROM buckets WHERE id = ?", bucketID)
	if err != nil {
		t.Fatalf("select updated public_access_block_config: %v", err)
	}
	if updated != wantJSON {
		t.Fatalf("updated public_access_block_config = %q, want %q", updated, wantJSON)
	}
	if _, err := db.Exec(ctx, "UPDATE buckets SET public_access_block_config = NULL WHERE id = ?", bucketID); err == nil {
		t.Fatal("expected NOT NULL constraint error when setting public_access_block_config = NULL")
	}

	// Step 5: Verify Down -> Up round-trip of migration 0008.
	if err := dropPublicAccessBlock(ctx); err != nil {
		t.Fatalf("dropPublicAccessBlock: %v", err)
	}
	has, err := conn.Schema().HasColumn(ctx, "buckets", "public_access_block_config")
	if err != nil {
		t.Fatalf("HasColumn after dropPublicAccessBlock: %v", err)
	}
	if has {
		t.Fatal("buckets.public_access_block_config still exists after dropPublicAccessBlock")
	}

	if err := addPublicAccessBlock(ctx); err != nil {
		t.Fatalf("addPublicAccessBlock (Up after Down): %v", err)
	}
	has, err = conn.Schema().HasColumn(ctx, "buckets", "public_access_block_config")
	if err != nil || !has {
		t.Fatalf("buckets.public_access_block_config missing after re-up: has=%v err=%v", has, err)
	}
	reupVal, err := db.SelectOne[string](ctx, "SELECT public_access_block_config FROM buckets WHERE id = ?", bucketID)
	if err != nil || reupVal != "" {
		t.Fatalf("buckets.public_access_block_config after re-up = %q (err=%v), want ''", reupVal, err)
	}
}

func TestMigration0009UpgradeFrom0008AndRoundTrip(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	// Step 1: Migrate only 0001..0008 to simulate an existing 0008 SQLite database.
	v0008Migrator := db.Migrator{DB: conn, Migrations: All[:8]}
	ran, err := v0008Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("0008 Migrate: %v", err)
	}
	if ran != 8 {
		t.Fatalf("0008 Migrate ran = %d, want 8", ran)
	}

	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(24 * time.Hour)
	bucketID, err := db.Table("buckets").InsertGetID(ctx, db.Values{
		"name":                       "v0008-site-bucket",
		"storage_type":               "cas",
		"anonymous_access":           "download",
		"public_access_block_config": "",
		"created_at":                 now,
		"updated_at":                 now,
	})
	if err != nil {
		t.Fatalf("insert 0008 bucket: %v", err)
	}
	objectID, err := db.Table("objects").InsertGetID(ctx, db.Values{
		"bucket_id":  bucketID,
		"key":        "index.html",
		"size":       12,
		"etag":       "0123456789abcdef0123456789abcdef",
		"created_at": now,
		"updated_at": now,
	})
	if err != nil {
		t.Fatalf("insert 0008 object: %v", err)
	}
	uploadID, err := db.Table("multipart_uploads").InsertGetID(ctx, db.Values{
		"upload_id":    "upload-0008",
		"bucket_id":    bucketID,
		"key":          "redirect.html",
		"staged_bytes": 0,
		"expires_at":   expires,
		"created_at":   now,
		"updated_at":   now,
	})
	if err != nil {
		t.Fatalf("insert 0008 multipart_upload: %v", err)
	}

	// Step 2: Run Migrator up through 0009 (applies 0009 cleanly with existing rows).
	fullMigrator := db.Migrator{DB: conn, Migrations: All[:9]}
	ran, err = fullMigrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade Migrate 0009: %v", err)
	}
	if ran != 1 {
		t.Fatalf("upgrade Migrate 0009 ran = %d, want 1", ran)
	}

	// Step 3: Verify pre-existing rows are preserved and default to "".
	bktWebsite, err := db.SelectOne[string](ctx, "SELECT website_config FROM buckets WHERE id = ?", bucketID)
	if err != nil || bktWebsite != "" {
		t.Fatalf("upgraded buckets.website_config = %q (err=%v), want ''", bktWebsite, err)
	}
	objRedirect, err := db.SelectOne[string](ctx, "SELECT website_redirect_location FROM objects WHERE id = ?", objectID)
	if err != nil || objRedirect != "" {
		t.Fatalf("upgraded objects.website_redirect_location = %q (err=%v), want ''", objRedirect, err)
	}
	mpRedirect, err := db.SelectOne[string](ctx, "SELECT website_redirect_location FROM multipart_uploads WHERE id = ?", uploadID)
	if err != nil || mpRedirect != "" {
		t.Fatalf("upgraded multipart_uploads.website_redirect_location = %q (err=%v), want ''", mpRedirect, err)
	}

	// Step 4: Verify round-trip writes and NOT NULL enforcement.
	wantWebsite := `{"index_document":{"suffix":"index.html"},"error_document":{"key":"404.html"}}`
	if _, err := db.Exec(ctx, "UPDATE buckets SET website_config = ? WHERE id = ?", wantWebsite, bucketID); err != nil {
		t.Fatalf("update website_config: %v", err)
	}
	if _, err := db.Exec(ctx, "UPDATE objects SET website_redirect_location = ? WHERE id = ?", "/new-home", objectID); err != nil {
		t.Fatalf("update objects.website_redirect_location: %v", err)
	}
	if _, err := db.Exec(ctx, "UPDATE multipart_uploads SET website_redirect_location = ? WHERE id = ?", "https://example.com/dest", uploadID); err != nil {
		t.Fatalf("update multipart_uploads.website_redirect_location: %v", err)
	}

	if got, err := db.SelectOne[string](ctx, "SELECT website_config FROM buckets WHERE id = ?", bucketID); err != nil || got != wantWebsite {
		t.Fatalf("website_config = %q (err=%v), want %q", got, err, wantWebsite)
	}
	if got, err := db.SelectOne[string](ctx, "SELECT website_redirect_location FROM objects WHERE id = ?", objectID); err != nil || got != "/new-home" {
		t.Fatalf("objects.website_redirect_location = %q (err=%v), want /new-home", got, err)
	}
	if got, err := db.SelectOne[string](ctx, "SELECT website_redirect_location FROM multipart_uploads WHERE id = ?", uploadID); err != nil || got != "https://example.com/dest" {
		t.Fatalf("multipart_uploads.website_redirect_location = %q (err=%v), want https://example.com/dest", got, err)
	}

	if _, err := db.Exec(ctx, "UPDATE buckets SET website_config = NULL WHERE id = ?", bucketID); err == nil {
		t.Fatal("expected NOT NULL constraint error when setting buckets.website_config = NULL")
	}
	if _, err := db.Exec(ctx, "UPDATE objects SET website_redirect_location = NULL WHERE id = ?", objectID); err == nil {
		t.Fatal("expected NOT NULL constraint error when setting objects.website_redirect_location = NULL")
	}
	if _, err := db.Exec(ctx, "UPDATE multipart_uploads SET website_redirect_location = NULL WHERE id = ?", uploadID); err == nil {
		t.Fatal("expected NOT NULL constraint error when setting multipart_uploads.website_redirect_location = NULL")
	}

	// Step 5: Verify Down -> Up round-trip of migration 0009.
	if err := dropStaticWebsiteHosting(ctx); err != nil {
		t.Fatalf("dropStaticWebsiteHosting: %v", err)
	}
	checks := []struct{ table, col string }{
		{"buckets", "website_config"},
		{"objects", "website_redirect_location"},
		{"multipart_uploads", "website_redirect_location"},
	}
	for _, c := range checks {
		has, hErr := conn.Schema().HasColumn(ctx, c.table, c.col)
		if hErr != nil {
			t.Fatalf("HasColumn(%s.%s): %v", c.table, c.col, hErr)
		}
		if has {
			t.Fatalf("column %s.%s still exists after dropStaticWebsiteHosting", c.table, c.col)
		}
	}

	if err := addStaticWebsiteHosting(ctx); err != nil {
		t.Fatalf("addStaticWebsiteHosting (Up after Down): %v", err)
	}
	for _, c := range checks {
		has, hErr := conn.Schema().HasColumn(ctx, c.table, c.col)
		if hErr != nil || !has {
			t.Fatalf("column %s.%s missing after re-up: has=%v err=%v", c.table, c.col, has, hErr)
		}
	}
	if got, err := db.SelectOne[string](ctx, "SELECT website_config FROM buckets WHERE id = ?", bucketID); err != nil || got != "" {
		t.Fatalf("buckets.website_config after re-up = %q (err=%v), want ''", got, err)
	}
}

func TestMigration0010UpgradeFrom0009AndRoundTrip(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	// Step 1: Migrate only 0001..0009 to simulate an existing 0009 SQLite database.
	v0009Migrator := db.Migrator{DB: conn, Migrations: All[:9]}
	ran, err := v0009Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("0009 Migrate: %v", err)
	}
	if ran != 9 {
		t.Fatalf("0009 Migrate ran = %d, want 9", ran)
	}

	now := time.Now().UTC().Truncate(time.Second)
	bucketID, err := db.Table("buckets").InsertGetID(ctx, db.Values{
		"name":             "v0009-existing-bucket",
		"storage_type":     "cas",
		"anonymous_access": "private",
		"created_at":       now,
		"updated_at":       now,
	})
	if err != nil {
		t.Fatalf("insert 0009 bucket: %v", err)
	}

	// Step 2: Run Migrator up through 0010 (applies 0010 cleanly while preserving pre-existing data).
	fullMigrator := db.Migrator{DB: conn, Migrations: All[:10]}
	ran, err = fullMigrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade Migrate 0010: %v", err)
	}
	if ran != 1 {
		t.Fatalf("upgrade Migrate 0010 ran = %d, want 1", ran)
	}

	if gotName, err := db.SelectOne[string](ctx, "SELECT name FROM buckets WHERE id = ?", bucketID); err != nil || gotName != "v0009-existing-bucket" {
		t.Fatalf("pre-existing bucket after 0010 upgrade = %q (err=%v), want v0009-existing-bucket", gotName, err)
	}

	hasTable, err := conn.Schema().HasTable(ctx, "webhooks")
	if err != nil || !hasTable {
		t.Fatalf("HasTable(webhooks) = %v (err=%v), want true", hasTable, err)
	}

	// Step 3: Verify defaults (encrypted_secret='', encrypted_auth_token='', enabled=1).
	if _, err := db.Exec(ctx, `
		INSERT INTO webhooks (name, url, created_at, updated_at)
		VALUES (?, ?, ?, ?)
	`, "ops-alerts", "https://hooks.example.com/s3", now, now); err != nil {
		t.Fatalf("insert webhook with defaults: %v", err)
	}

	type webhookRow struct {
		Name               string `db:"name"`
		URL                string `db:"url"`
		EncryptedSecret    string `db:"encrypted_secret"`
		EncryptedAuthToken string `db:"encrypted_auth_token"`
		Enabled            int    `db:"enabled"`
	}
	got, err := db.SelectOne[webhookRow](ctx, `
		SELECT name, url, encrypted_secret, encrypted_auth_token, enabled
		FROM webhooks WHERE name = ?
	`, "ops-alerts")
	if err != nil {
		t.Fatalf("select webhook: %v", err)
	}
	if got.URL != "https://hooks.example.com/s3" || got.EncryptedSecret != "" || got.EncryptedAuthToken != "" || got.Enabled != 1 {
		t.Fatalf("webhook defaults = %+v, want url=https://hooks.example.com/s3 encrypted_secret='' encrypted_auth_token='' enabled=1", got)
	}

	// Step 4: Verify PRIMARY KEY uniqueness and NOT NULL constraints.
	if _, err := db.Exec(ctx, `
		INSERT INTO webhooks (name, url, created_at, updated_at)
		VALUES (?, ?, ?, ?)
	`, "ops-alerts", "https://hooks.example.com/dup", now, now); err == nil {
		t.Fatal("expected PRIMARY KEY violation on duplicate webhooks.name")
	}
	for _, stmt := range []string{
		`INSERT INTO webhooks (name, url, created_at, updated_at) VALUES ('null-url', NULL, '2026-01-01 00:00:00', '2026-01-01 00:00:00')`,
		`UPDATE webhooks SET encrypted_secret = NULL WHERE name = 'ops-alerts'`,
		`UPDATE webhooks SET encrypted_auth_token = NULL WHERE name = 'ops-alerts'`,
		`UPDATE webhooks SET enabled = NULL WHERE name = 'ops-alerts'`,
	} {
		if _, err := db.Exec(ctx, stmt); err == nil {
			t.Fatalf("expected NOT NULL constraint error for %s", stmt)
		}
	}

	// Step 5: Verify Down -> Up round-trip of migration 0010.
	if err := dropWebhookTargets(ctx); err != nil {
		t.Fatalf("dropWebhookTargets: %v", err)
	}
	hasTable, err = conn.Schema().HasTable(ctx, "webhooks")
	if err != nil {
		t.Fatalf("HasTable(webhooks) after drop: %v", err)
	}
	if hasTable {
		t.Fatal("webhooks table still exists after dropWebhookTargets")
	}

	if err := addWebhookTargets(ctx); err != nil {
		t.Fatalf("addWebhookTargets (Up after Down): %v", err)
	}
	hasTable, err = conn.Schema().HasTable(ctx, "webhooks")
	if err != nil || !hasTable {
		t.Fatalf("webhooks table missing after re-up: has=%v err=%v", hasTable, err)
	}
}

func TestMigration0011UpgradeFrom0010AndRoundTrip(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	// Step 1: Migrate only 0001..0010 to simulate an existing 0010 SQLite database.
	v0010Migrator := db.Migrator{DB: conn, Migrations: All[:10]}
	ran, err := v0010Migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("0010 Migrate: %v", err)
	}
	if ran != 10 {
		t.Fatalf("0010 Migrate ran = %d, want 10", ran)
	}

	now := time.Now().UTC().Truncate(time.Second)
	bucketID, err := db.Table("buckets").InsertGetID(ctx, db.Values{
		"name":             "v0010-existing-bucket",
		"storage_type":     "cas",
		"anonymous_access": "private",
		"created_at":       now,
		"updated_at":       now,
	})
	if err != nil {
		t.Fatalf("insert 0010 bucket: %v", err)
	}

	// Step 2: Run full Migrator (applies 0011 cleanly while preserving pre-existing rows).
	fullMigrator := db.Migrator{DB: conn, Migrations: All}
	ran, err = fullMigrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade Migrate 0011: %v", err)
	}
	if ran != 1 {
		t.Fatalf("upgrade Migrate 0011 ran = %d, want 1", ran)
	}

	// Step 3: Verify pre-existing row is preserved and defaults to "".
	gotNotif, err := db.SelectOne[string](ctx, "SELECT notification_config FROM buckets WHERE id = ?", bucketID)
	if err != nil || gotNotif != "" {
		t.Fatalf("upgraded buckets.notification_config = %q (err=%v), want ''", gotNotif, err)
	}

	// Step 4: Verify round-trip writes and NOT NULL enforcement.
	wantNotif := `{"rules":[{"id":"r1","target_name":"ops-alerts","events":["s3:ObjectCreated:*"],"prefix":"uploads/","suffix":".png"}]}`
	if _, err := db.Exec(ctx, "UPDATE buckets SET notification_config = ? WHERE id = ?", wantNotif, bucketID); err != nil {
		t.Fatalf("update notification_config: %v", err)
	}
	if got, err := db.SelectOne[string](ctx, "SELECT notification_config FROM buckets WHERE id = ?", bucketID); err != nil || got != wantNotif {
		t.Fatalf("notification_config = %q (err=%v), want %q", got, err, wantNotif)
	}
	if _, err := db.Exec(ctx, "UPDATE buckets SET notification_config = NULL WHERE id = ?", bucketID); err == nil {
		t.Fatal("expected NOT NULL constraint error when setting buckets.notification_config = NULL")
	}

	// Step 5: Verify Down -> Up round-trip of migration 0011.
	if err := dropBucketNotifications(ctx); err != nil {
		t.Fatalf("dropBucketNotifications: %v", err)
	}
	hasCol, err := conn.Schema().HasColumn(ctx, "buckets", "notification_config")
	if err != nil {
		t.Fatalf("HasColumn(buckets.notification_config) after drop: %v", err)
	}
	if hasCol {
		t.Fatal("buckets.notification_config still exists after dropBucketNotifications")
	}

	if err := addBucketNotifications(ctx); err != nil {
		t.Fatalf("addBucketNotifications (Up after Down): %v", err)
	}
	hasCol, err = conn.Schema().HasColumn(ctx, "buckets", "notification_config")
	if err != nil || !hasCol {
		t.Fatalf("buckets.notification_config missing after re-up: has=%v err=%v", hasCol, err)
	}
	if got, err := db.SelectOne[string](ctx, "SELECT notification_config FROM buckets WHERE id = ?", bucketID); err != nil || got != "" {
		t.Fatalf("buckets.notification_config after re-up = %q (err=%v), want ''", got, err)
	}
}
