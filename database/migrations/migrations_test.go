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
			"default_sse_algorithm", "public_access_block_config", "website_config", "notification_config", "ownership_controls",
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

func TestV1BaselineVersionIndexesAndConstraints(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	migrator := db.Migrator{DB: conn, Migrations: All}
	ran, err := migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if ran != 1 || len(All) != 1 {
		t.Fatalf("Migrate ran = %d (len(All)=%d), want 1 squashed v1 baseline migration", ran, len(All))
	}

	userVersion, err := db.SelectOne[int](ctx, "PRAGMA user_version")
	if err != nil {
		t.Fatalf("PRAGMA user_version: %v", err)
	}
	if userVersion != SchemaVersion {
		t.Fatalf("PRAGMA user_version = %d, want %d", userVersion, SchemaVersion)
	}

	// Verify unused cache tables are absent and queue/workflow/webhooks tables exist.
	tables, err := conn.Schema().Tables(ctx)
	if err != nil {
		t.Fatalf("Schema.Tables: %v", err)
	}
	tableNames := make([]string, 0, len(tables))
	for _, tbl := range tables {
		tableNames = append(tableNames, tbl.Name)
	}
	for _, absent := range []string{"cache", "cache_locks"} {
		if slices.Contains(tableNames, absent) {
			t.Fatalf("unexpected dropped table %q in %v", absent, tableNames)
		}
	}
	for _, required := range []string{"jobs", "failed_jobs", "workflow_runs", "workflow_steps", "webhooks"} {
		if !slices.Contains(tableNames, required) {
			t.Fatalf("missing required table %q in %v", required, tableNames)
		}
	}

	// Verify operational indexes and partial unique index exist in sqlite_master.
	type indexRow struct {
		Name string `db:"name"`
		SQL  string `db:"sql"`
	}
	indexes, err := db.Select[indexRow](ctx, `
		SELECT name, COALESCE(sql, '') AS sql
		FROM sqlite_master
		WHERE type = 'index' AND sql IS NOT NULL
	`)
	if err != nil {
		t.Fatalf("query sqlite_master indexes: %v", err)
	}
	indexMap := make(map[string]string, len(indexes))
	for _, idx := range indexes {
		indexMap[idx.Name] = idx.SQL
	}
	for _, wantIdx := range []string{
		"idx_objects_bucket_key_latest",
		"objects_bucket_key_versions_index",
		"idx_objects_noncurrent_since",
		"idx_objects_corrupted_at",
		"idx_objects_retain_until_date",
		"idx_blobs_corrupted_at",
	} {
		if _, ok := indexMap[wantIdx]; !ok {
			t.Fatalf("missing required v1 index %q (present: %v)", wantIdx, indexMap)
		}
	}

	now := time.Now().UTC()

	// Seed bucket to verify partial unique index and check constraints.
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":         "v1-baseline-bucket",
		"storage_type": "cas",
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert bucket: %v", err)
	}
	bucketID, err := db.SelectOne[int64](ctx, "SELECT id FROM buckets WHERE name = ?", "v1-baseline-bucket")
	if err != nil {
		t.Fatalf("select bucket id: %v", err)
	}

	// Verify partial unique index UNIQUE(bucket_id, key) WHERE is_latest = 1:
	// Multiple noncurrent versions (is_latest = 0) are allowed, plus one latest (is_latest = 1).
	for _, ver := range []struct {
		id       string
		isLatest bool
	}{
		{"v1", false},
		{"v2", false},
		{"v3", true},
	} {
		if err := db.Table("objects").Insert(ctx, db.Values{
			"bucket_id":  bucketID,
			"key":        "doc.txt",
			"version_id": ver.id,
			"is_latest":  ver.isLatest,
			"size":       10,
			"etag":       "etag-" + ver.id,
			"created_at": now,
			"updated_at": now,
		}); err != nil {
			t.Fatalf("insert object version %s (is_latest=%v): %v", ver.id, ver.isLatest, err)
		}
	}

	// Attempting to insert a second is_latest = 1 row for the same (bucket_id, key) MUST fail!
	if err := db.Table("objects").Insert(ctx, db.Values{
		"bucket_id":  bucketID,
		"key":        "doc.txt",
		"version_id": "v4",
		"is_latest":  true,
		"size":       10,
		"etag":       "etag-v4",
		"created_at": now,
		"updated_at": now,
	}); err == nil {
		t.Fatal("expected partial unique index violation for duplicate is_latest = 1 row")
	}

	// Verify webhooks table defaults and CHECK (enabled IN (0, 1)).
	if _, err := db.Exec(ctx, `
		INSERT INTO webhooks (name, url, created_at, updated_at)
		VALUES ('ops-hook', 'https://hooks.example.test/snowy', ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert valid webhook: %v", err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO webhooks (name, url, enabled, created_at, updated_at)
		VALUES ('disabled-hook', 'https://hooks.example.test/disabled', 0, ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert disabled webhook: %v", err)
	}
	for _, badEnabled := range []int{-1, 2} {
		if _, err := db.Exec(ctx, `
			INSERT INTO webhooks (name, url, enabled, created_at, updated_at)
			VALUES ('bad-hook', 'https://hooks.example.test/bad', ?, ?, ?)
		`, badEnabled, now, now); err == nil {
			t.Fatalf("expected CHECK violation for webhooks.enabled = %d", badEnabled)
		}
	}

	// Verify bucket/object/blob check constraints from squashed 0004..0011 columns.
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":              "bad-versioning",
		"storage_type":      "cas",
		"versioning_status": "bogus",
		"created_at":        now,
		"updated_at":        now,
	}); err == nil {
		t.Fatal("expected CHECK violation for invalid buckets.versioning_status")
	}
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":                     "bad-lock-mode",
		"storage_type":             "cas",
		"object_lock_default_mode": "INVALID",
		"created_at":               now,
		"updated_at":               now,
	}); err == nil {
		t.Fatal("expected CHECK violation for invalid buckets.object_lock_default_mode")
	}
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":                  "bad-sse",
		"storage_type":          "cas",
		"default_sse_algorithm": "AES128",
		"created_at":            now,
		"updated_at":            now,
	}); err == nil {
		t.Fatal("expected CHECK violation for invalid buckets.default_sse_algorithm")
	}
	if err := db.Table("blobs").Insert(ctx, db.Values{
		"sha256":      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		"size":        10,
		"stored_size": 10,
		"storage_key": "cc/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		"chunk_size":  -1,
		"created_at":  now,
		"updated_at":  now,
	}); err == nil {
		t.Fatal("expected CHECK violation for negative blobs.chunk_size")
	}

	// Verify Migrator.Fresh wipes state and re-stamps PRAGMA user_version = SchemaVersion.
	ranFresh, err := migrator.Fresh(ctx)
	if err != nil {
		t.Fatalf("Migrator.Fresh: %v", err)
	}
	if ranFresh != len(All) {
		t.Fatalf("Fresh ran = %d, want %d", ranFresh, len(All))
	}
	bucketCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM buckets")
	if err != nil {
		t.Fatalf("count buckets after Fresh: %v", err)
	}
	if bucketCount != 0 {
		t.Fatalf("buckets count after Fresh = %d, want 0", bucketCount)
	}
	freshVersion, err := db.SelectOne[int](ctx, "PRAGMA user_version")
	if err != nil {
		t.Fatalf("PRAGMA user_version after Fresh: %v", err)
	}
	if freshVersion != SchemaVersion {
		t.Fatalf("PRAGMA user_version after Fresh = %d, want %d", freshVersion, SchemaVersion)
	}
}
