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

func migrateTestDB(t *testing.T) (*db.DB, context.Context, db.Migrator) {
	t.Helper()
	conn, ctx := openMigrationTestDB(t)
	migrator := db.Migrator{DB: conn, Migrations: All}
	ran, err := migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if ran != len(All) {
		t.Fatalf("Migrate ran = %d, want %d", ran, len(All))
	}
	return conn, ctx, migrator
}

func mustInsert(t *testing.T, ctx context.Context, table string, vals db.Values) {
	t.Helper()
	if err := db.Table(table).Insert(ctx, vals); err != nil {
		t.Fatalf("insert %s: %v", table, err)
	}
}

func mustSelectID(t *testing.T, ctx context.Context, query string, args ...any) int64 {
	t.Helper()
	id, err := db.SelectOne[int64](ctx, query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return id
}

func assertRowCount(t *testing.T, ctx context.Context, table, where string, want int, args ...any) {
	t.Helper()
	q := "SELECT COUNT(*) FROM " + table
	if where != "" {
		q += " WHERE " + where
	}
	got, err := db.SelectOne[int](ctx, q, args...)
	if err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	if got != want {
		t.Fatalf("%s count = %d, want %d", table, got, want)
	}
}

func assertForeignKeyBlocked(t *testing.T, err error, desc string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected foreign key constraint error, got nil", desc)
	}
	// SQLite returns 787 (FOREIGNKEY) for missing parents and 1811 (TRIGGER) for ON DELETE RESTRICT.
	if db.FailureOf(err) != db.ForeignKeyViolation && !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		t.Fatalf("%s: err = %v (failure=%v), want foreign key constraint error", desc, err, db.FailureOf(err))
	}
}

func tableNamesList(t *testing.T, conn *db.DB, ctx context.Context) []string {
	t.Helper()
	tables, err := conn.Schema().Tables(ctx)
	if err != nil {
		t.Fatalf("Schema.Tables: %v", err)
	}
	names := make([]string, 0, len(tables))
	for _, tbl := range tables {
		names = append(names, tbl.Name)
	}
	return names
}

func assertTablesPresentAndExcluded(t *testing.T, conn *db.DB, ctx context.Context, required, excluded []string) {
	t.Helper()
	names := tableNamesList(t, conn, ctx)
	for _, want := range required {
		if !slices.Contains(names, want) {
			t.Fatalf("missing required table %q in %v", want, names)
		}
	}
	for _, absent := range excluded {
		if slices.Contains(names, absent) {
			t.Fatalf("unexpected unused framework table %q present", absent)
		}
	}
}

func TestMigrationsIdempotentFreshAndExcludedFrameworkTables(t *testing.T) {
	t.Parallel()
	if len(All) != 1 {
		t.Fatalf("len(All) = %d, want 1 squashed v1 baseline migration", len(All))
	}
	conn, ctx, migrator := migrateTestDB(t)

	if fk, err := db.SelectOne[int](ctx, "PRAGMA foreign_keys"); err != nil || fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = (%d, %v), want (1, nil)", fk, err)
	}
	if ver, err := db.SelectOne[int](ctx, "PRAGMA user_version"); err != nil || ver != SchemaVersion {
		t.Fatalf("PRAGMA user_version = (%d, %v), want (%d, nil)", ver, err, SchemaVersion)
	}
	if ranAgain, err := migrator.Migrate(ctx); err != nil || ranAgain != 0 {
		t.Fatalf("second Migrate = (%d, %v), want (0, nil)", ranAgain, err)
	}

	assertTablesPresentAndExcluded(t, conn, ctx,
		[]string{
			"users", "user_identities", "api_tokens", "server_bootstrap", "s3_credentials",
			"buckets", "bucket_grants", "blobs", "objects", "object_segments", "object_parts",
			"multipart_uploads", "multipart_parts", "multipart_part_segments",
			"jobs", "failed_jobs", "workflow_runs", "workflow_steps", "webhooks",
		},
		[]string{"cache", "cache_locks"},
	)

	now := time.Now().UTC()
	mustInsert(t, ctx, "buckets", db.Values{"name": "pre-fresh", "storage_type": "cas", "created_at": now, "updated_at": now})
	mustInsert(t, ctx, "users", db.Values{"username": "pre-fresh", "kind": "service", "role": "auditor", "created_at": now, "updated_at": now})

	if ranFresh, err := migrator.Fresh(ctx); err != nil || ranFresh != len(All) {
		t.Fatalf("Migrator.Fresh = (%d, %v), want (%d, nil)", ranFresh, err, len(All))
	}
	assertRowCount(t, ctx, "buckets", "", 0)
	assertRowCount(t, ctx, "users", "", 0)
	if ver, err := db.SelectOne[int](ctx, "PRAGMA user_version"); err != nil || ver != SchemaVersion {
		t.Fatalf("PRAGMA user_version after Fresh = (%d, %v), want (%d, nil)", ver, err, SchemaVersion)
	}
}

func TestMigrationsCriticalIndexesAndPartialLatestUnique(t *testing.T) {
	t.Parallel()
	conn, ctx, _ := migrateTestDB(t)

	for _, uc := range []struct {
		table string
		cols  []string
	}{
		{"users", []string{"username"}},
		{"user_identities", []string{"issuer", "subject"}},
		{"api_tokens", []string{"token_id"}},
		{"api_tokens", []string{"token_hash"}},
		{"api_tokens", []string{"user_id", "name"}},
		{"bucket_grants", []string{"bucket_id", "user_id"}},
		{"s3_credentials", []string{"access_key_id"}},
		{"s3_credentials", []string{"user_id", "name"}},
		{"buckets", []string{"name"}},
		{"blobs", []string{"sha256"}},
		{"objects", []string{"bucket_id", "key", "version_id"}},
		{"object_segments", []string{"object_id", "seq"}},
		{"object_parts", []string{"object_id", "part_number"}},
		{"multipart_uploads", []string{"upload_id"}},
		{"multipart_parts", []string{"multipart_upload_id", "part_number"}},
		{"multipart_part_segments", []string{"multipart_part_id", "seq"}},
	} {
		if ok, err := conn.Schema().HasUnique(ctx, uc.table, uc.cols...); err != nil || !ok {
			t.Fatalf("HasUnique(%s, %v) = (%v, %v), want (true, nil)", uc.table, uc.cols, ok, err)
		}
	}

	idxNames, err := db.Select[string](ctx, "SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL")
	if err != nil {
		t.Fatalf("query sqlite_master indexes: %v", err)
	}
	for _, wantIdx := range []string{
		"idx_objects_bucket_key_latest",
		"objects_bucket_key_versions_index",
		"idx_objects_noncurrent_since",
		"idx_objects_corrupted_at",
		"idx_objects_retain_until_date",
		"idx_blobs_corrupted_at",
	} {
		if !slices.Contains(idxNames, wantIdx) {
			t.Fatalf("missing required index %q in %v", wantIdx, idxNames)
		}
	}

	// Verify partial unique index UNIQUE(bucket_id, key) WHERE is_latest = 1:
	// multiple noncurrent versions (is_latest = 0) + one latest (is_latest = 1) succeed;
	// a second is_latest = 1 for the same (bucket_id, key) fails.
	now := time.Now().UTC()
	mustInsert(t, ctx, "buckets", db.Values{"name": "idx-bucket", "storage_type": "cas", "created_at": now, "updated_at": now})
	bucketID := mustSelectID(t, ctx, "SELECT id FROM buckets WHERE name = ?", "idx-bucket")

	for _, ver := range []struct {
		id       string
		isLatest bool
	}{
		{"v1", false}, {"v2", false}, {"v3", true},
	} {
		mustInsert(t, ctx, "objects", db.Values{
			"bucket_id": bucketID, "key": "doc.txt", "version_id": ver.id,
			"is_latest": ver.isLatest, "size": 10, "etag": "etag-" + ver.id,
			"created_at": now, "updated_at": now,
		})
	}
	err = db.Table("objects").Insert(ctx, db.Values{
		"bucket_id": bucketID, "key": "doc.txt", "version_id": "v4",
		"is_latest": true, "size": 10, "etag": "etag-v4",
		"created_at": now, "updated_at": now,
	})
	if db.FailureOf(err) != db.UniqueViolation {
		t.Fatalf("duplicate is_latest=1 insert err = %v (failure=%v), want UniqueViolation", err, db.FailureOf(err))
	}
}

func TestMigrationsCustomCheckConstraints(t *testing.T) {
	t.Parallel()
	_, ctx, _ := migrateTestDB(t)
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)

	// Valid baseline rows, including nullable service-user password and webhooks enabled default/0.
	mustInsert(t, ctx, "users", db.Values{
		"username": "svc-ok", "kind": "service", "role": "member", "password": nil, "created_at": now, "updated_at": now,
	})
	svcID := mustSelectID(t, ctx, "SELECT id FROM users WHERE username = ?", "svc-ok")
	mustInsert(t, ctx, "buckets", db.Values{"name": "chk-bucket", "storage_type": "cas", "created_at": now, "updated_at": now})
	bucketID := mustSelectID(t, ctx, "SELECT id FROM buckets WHERE name = ?", "chk-bucket")
	mustInsert(t, ctx, "objects", db.Values{
		"bucket_id": bucketID, "key": "k", "size": 1, "etag": "e", "created_at": now, "updated_at": now,
	})
	objectID := mustSelectID(t, ctx, "SELECT id FROM objects WHERE bucket_id = ?", bucketID)
	mustInsert(t, ctx, "multipart_uploads", db.Values{
		"upload_id": "up-chk", "bucket_id": bucketID, "key": "mp", "expires_at": expires, "created_at": now, "updated_at": now,
	})
	uploadID := mustSelectID(t, ctx, "SELECT id FROM multipart_uploads WHERE upload_id = ?", "up-chk")
	mustInsert(t, ctx, "webhooks", db.Values{"name": "ok-hook", "url": "https://hooks.example.test/ok", "enabled": 0, "created_at": now, "updated_at": now})

	cases := []struct {
		name  string
		table string
		vals  db.Values
	}{
		{"service user with non-null password", "users", db.Values{"username": "bad-svc", "kind": "service", "role": "member", "password": "secret", "created_at": now, "updated_at": now}},
		{"invalid user kind", "users", db.Values{"username": "bad-kind", "kind": "robot", "role": "member", "created_at": now, "updated_at": now}},
		{"invalid user role", "users", db.Values{"username": "bad-role", "kind": "human", "role": "superadmin", "created_at": now, "updated_at": now}},
		{"invalid credential default_bucket_type", "s3_credentials", db.Values{"user_id": svcID, "name": "k", "access_key_id": "SNOWYBADTYPE00000001", "secret_access_key": "s", "grants": `"inherit"`, "default_bucket_type": "tape", "created_at": now, "updated_at": now}},
		{"invalid bucket storage_type", "buckets", db.Values{"name": "bad-st", "storage_type": "tape", "created_at": now, "updated_at": now}},
		{"invalid bucket anonymous_access", "buckets", db.Values{"name": "bad-aa", "storage_type": "cas", "anonymous_access": "world", "created_at": now, "updated_at": now}},
		{"invalid bucket versioning_status", "buckets", db.Values{"name": "bad-vs", "storage_type": "cas", "versioning_status": "paused", "created_at": now, "updated_at": now}},
		{"negative bucket max_bytes", "buckets", db.Values{"name": "bad-mb", "storage_type": "cas", "max_bytes": -1, "created_at": now, "updated_at": now}},
		{"invalid bucket object_lock_default_mode", "buckets", db.Values{"name": "bad-ol", "storage_type": "cas", "object_lock_default_mode": "STRICT", "created_at": now, "updated_at": now}},
		{"non-positive bucket object_lock_default_days", "buckets", db.Values{"name": "bad-old", "storage_type": "cas", "object_lock_default_days": 0, "created_at": now, "updated_at": now}},
		{"invalid bucket default_sse_algorithm", "buckets", db.Values{"name": "bad-sse", "storage_type": "cas", "default_sse_algorithm": "aws:kms", "created_at": now, "updated_at": now}},
		{"negative blob chunk_size", "blobs", db.Values{"sha256": strings.Repeat("c", 64), "size": 0, "stored_size": 0, "chunk_size": -1, "storage_key": "cc/bad", "created_at": now, "updated_at": now}},
		{"negative object size", "objects", db.Values{"bucket_id": bucketID, "key": "neg", "size": -1, "etag": "e", "created_at": now, "updated_at": now}},
		{"invalid object retention_mode", "objects", db.Values{"bucket_id": bucketID, "key": "ret", "size": 0, "etag": "e", "retention_mode": "IMMUTABLE", "created_at": now, "updated_at": now}},
		{"invalid object legal_hold_status", "objects", db.Values{"bucket_id": bucketID, "key": "lh", "size": 0, "etag": "e", "legal_hold_status": "YES", "created_at": now, "updated_at": now}},
		{"invalid object sse_algorithm", "objects", db.Values{"bucket_id": bucketID, "key": "sse", "size": 0, "etag": "e", "sse_algorithm": "aws:kms", "created_at": now, "updated_at": now}},
		{"object_parts part_number out of range", "object_parts", db.Values{"object_id": objectID, "part_number": 10001, "byte_offset": 0, "size": 1, "etag": "e"}},
		{"multipart_parts part_number zero", "multipart_parts", db.Values{"multipart_upload_id": uploadID, "part_number": 0, "size": 1, "etag": "e", "created_at": now, "updated_at": now}},
		{"invalid webhooks enabled", "webhooks", db.Values{"name": "bad-hook", "url": "https://hooks.example.test/bad", "enabled": 2, "created_at": now, "updated_at": now}},
	}
	for _, tc := range cases {
		if err := db.Table(tc.table).Insert(ctx, tc.vals); db.FailureOf(err) != db.CheckViolation {
			t.Errorf("%s: err = %v (failure=%v), want CheckViolation", tc.name, err, db.FailureOf(err))
		}
	}
}

type fkFixture struct {
	adminID, ownerID, svcID, bucketID, blob1ID, blob2ID, objectID, uploadID, partID int64
}

func seedFKFixture(t *testing.T, ctx context.Context) fkFixture {
	t.Helper()
	now := time.Now().UTC()
	sha1, sha2 := strings.Repeat("a", 64), strings.Repeat("b", 64)

	mustInsert(t, ctx, "users", db.Values{"username": "admin", "kind": "human", "role": "admin", "password": "h", "created_at": now, "updated_at": now})
	adminID := mustSelectID(t, ctx, "SELECT id FROM users WHERE username = 'admin'")
	mustInsert(t, ctx, "users", db.Values{"username": "owner", "kind": "human", "role": "member", "password": "h", "created_by_id": adminID, "created_at": now, "updated_at": now})
	ownerID := mustSelectID(t, ctx, "SELECT id FROM users WHERE username = 'owner'")
	mustInsert(t, ctx, "users", db.Values{"username": "svc", "kind": "service", "role": "member", "created_by_id": adminID, "created_at": now, "updated_at": now})
	svcID := mustSelectID(t, ctx, "SELECT id FROM users WHERE username = 'svc'")

	mustInsert(t, ctx, "buckets", db.Values{"name": "owned", "storage_type": "cas", "owner_id": ownerID, "created_at": now, "updated_at": now})
	bucketID := mustSelectID(t, ctx, "SELECT id FROM buckets WHERE name = 'owned'")
	mustInsert(t, ctx, "user_identities", db.Values{"user_id": svcID, "issuer": "https://idp.test", "subject": "sub-1", "created_at": now, "updated_at": now})
	mustInsert(t, ctx, "api_tokens", db.Values{"user_id": svcID, "token_id": "tok1", "name": "cli", "token_hash": sha1, "created_at": now, "updated_at": now})
	mustInsert(t, ctx, "s3_credentials", db.Values{"user_id": svcID, "name": "key1", "access_key_id": "SNOWYKEY000000000001", "secret_access_key": "plain:s", "grants": `"inherit"`, "created_at": now, "updated_at": now})
	mustInsert(t, ctx, "bucket_grants", db.Values{"bucket_id": bucketID, "user_id": svcID, "permissions": `["read"]`, "created_by_id": adminID, "created_at": now, "updated_at": now})
	mustInsert(t, ctx, "bucket_grants", db.Values{"bucket_id": bucketID, "user_id": ownerID, "permissions": `["read","write"]`, "created_by_id": adminID, "created_at": now, "updated_at": now})

	mustInsert(t, ctx, "blobs", db.Values{"sha256": sha1, "size": 100, "stored_size": 100, "storage_key": "aa/" + sha1, "created_at": now, "updated_at": now})
	blob1ID := mustSelectID(t, ctx, "SELECT id FROM blobs WHERE sha256 = ?", sha1)
	mustInsert(t, ctx, "blobs", db.Values{"sha256": sha2, "size": 50, "stored_size": 50, "storage_key": "bb/" + sha2, "created_at": now, "updated_at": now})
	blob2ID := mustSelectID(t, ctx, "SELECT id FROM blobs WHERE sha256 = ?", sha2)

	mustInsert(t, ctx, "objects", db.Values{"bucket_id": bucketID, "key": "a.txt", "size": 100, "etag": "e1", "sha256": sha1, "created_at": now, "updated_at": now})
	objectID := mustSelectID(t, ctx, "SELECT id FROM objects WHERE bucket_id = ?", bucketID)
	mustInsert(t, ctx, "object_segments", db.Values{"object_id": objectID, "seq": 0, "byte_offset": 0, "blob_offset": 0, "size": 100, "blob_id": blob1ID})
	mustInsert(t, ctx, "object_parts", db.Values{"object_id": objectID, "part_number": 1, "byte_offset": 0, "size": 100, "etag": "e1"})

	mustInsert(t, ctx, "multipart_uploads", db.Values{"upload_id": "up1", "bucket_id": bucketID, "key": "mp.bin", "expires_at": now.Add(time.Hour), "created_at": now, "updated_at": now})
	uploadID := mustSelectID(t, ctx, "SELECT id FROM multipart_uploads WHERE upload_id = 'up1'")
	mustInsert(t, ctx, "multipart_parts", db.Values{"multipart_upload_id": uploadID, "part_number": 1, "size": 50, "etag": "e2", "blob_id": blob2ID, "created_at": now, "updated_at": now})
	partID := mustSelectID(t, ctx, "SELECT id FROM multipart_parts WHERE multipart_upload_id = ?", uploadID)
	mustInsert(t, ctx, "multipart_part_segments", db.Values{"multipart_part_id": partID, "seq": 0, "blob_offset": 0, "size": 50, "blob_id": blob2ID})

	return fkFixture{adminID, ownerID, svcID, bucketID, blob1ID, blob2ID, objectID, uploadID, partID}
}

func TestMigrationsForeignKeyCascadesAndRestrict(t *testing.T) {
	t.Parallel()
	_, ctx, _ := migrateTestDB(t)
	fx := seedFKFixture(t, ctx)

	// RESTRICT checks: owner with bucket, referenced blobs, non-empty bucket.
	_, err := db.Exec(ctx, "DELETE FROM users WHERE id = ?", fx.ownerID)
	assertForeignKeyBlocked(t, err, "delete user owning bucket")
	_, err = db.Exec(ctx, "DELETE FROM blobs WHERE id = ?", fx.blob1ID)
	assertForeignKeyBlocked(t, err, "delete blob referenced by object_segments")
	_, err = db.Exec(ctx, "DELETE FROM buckets WHERE id = ?", fx.bucketID)
	assertForeignKeyBlocked(t, err, "delete bucket with objects")

	// SET NULL on created_by_id when creator admin is deleted.
	if _, err := db.Exec(ctx, "DELETE FROM users WHERE id = ?", fx.adminID); err != nil {
		t.Fatalf("delete creator admin: %v", err)
	}
	if createdBy, err := db.SelectOne[*int64](ctx, "SELECT created_by_id FROM users WHERE id = ?", fx.ownerID); err != nil || createdBy != nil {
		t.Fatalf("owner created_by_id after creator delete = (%v, %v), want (nil, nil)", createdBy, err)
	}

	// CASCADE from users -> user_identities, api_tokens, bucket_grants, s3_credentials.
	if _, err := db.Exec(ctx, "DELETE FROM users WHERE id = ?", fx.svcID); err != nil {
		t.Fatalf("delete svc user: %v", err)
	}
	for _, tbl := range []string{"user_identities", "api_tokens", "bucket_grants", "s3_credentials"} {
		assertRowCount(t, ctx, tbl, "user_id = ?", 0, fx.svcID)
	}

	// CASCADE from objects -> object_segments/object_parts, unblocking blob1 delete.
	if _, err := db.Exec(ctx, "DELETE FROM objects WHERE id = ?", fx.objectID); err != nil {
		t.Fatalf("delete object: %v", err)
	}
	assertRowCount(t, ctx, "object_segments", "object_id = ?", 0, fx.objectID)
	assertRowCount(t, ctx, "object_parts", "object_id = ?", 0, fx.objectID)
	if _, err := db.Exec(ctx, "DELETE FROM blobs WHERE id = ?", fx.blob1ID); err != nil {
		t.Fatalf("delete unreferenced blob1: %v", err)
	}

	// Bucket still blocked by multipart_uploads; deleting upload cascades to parts/segments & unblocks blob2.
	_, err = db.Exec(ctx, "DELETE FROM buckets WHERE id = ?", fx.bucketID)
	assertForeignKeyBlocked(t, err, "delete bucket with multipart_uploads")
	if _, err := db.Exec(ctx, "DELETE FROM multipart_uploads WHERE id = ?", fx.uploadID); err != nil {
		t.Fatalf("delete multipart_upload: %v", err)
	}
	assertRowCount(t, ctx, "multipart_parts", "multipart_upload_id = ?", 0, fx.uploadID)
	assertRowCount(t, ctx, "multipart_part_segments", "multipart_part_id = ?", 0, fx.partID)
	if _, err := db.Exec(ctx, "DELETE FROM blobs WHERE id = ?", fx.blob2ID); err != nil {
		t.Fatalf("delete unreferenced blob2: %v", err)
	}

	// Deleting empty bucket cascades remaining bucket_grants and unblocks owner delete.
	if _, err := db.Exec(ctx, "DELETE FROM buckets WHERE id = ?", fx.bucketID); err != nil {
		t.Fatalf("delete empty bucket: %v", err)
	}
	assertRowCount(t, ctx, "bucket_grants", "bucket_id = ?", 0, fx.bucketID)
	if _, err := db.Exec(ctx, "DELETE FROM users WHERE id = ?", fx.ownerID); err != nil {
		t.Fatalf("delete owner after bucket delete: %v", err)
	}
}
