package migrations

import (
	"slices"
	"testing"
	"time"

	"go.laravel.com/db"
)

func TestAuthMigrationsSchemaConstraintsAndForeignKeys(t *testing.T) {
	t.Parallel()
	conn, ctx := openMigrationTestDB(t)

	migrator := db.Migrator{DB: conn, Migrations: All}
	ran, err := migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if ran != len(All) {
		t.Fatalf("Migrate ran = %d, want %d", ran, len(All))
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
		"users",
		"user_identities",
		"api_tokens",
		"server_bootstrap",
		"bucket_grants",
		"s3_credentials",
	}
	for _, name := range expectedTables {
		if !slices.Contains(tableNames, name) {
			t.Fatalf("missing table %q in %v", name, tableNames)
		}
	}

	for _, unused := range []string{"cache", "cache_locks"} {
		if slices.Contains(tableNames, unused) {
			t.Fatalf("unexpected unused framework table %q present in v1 baseline", unused)
		}
	}

	expectedColumns := map[string][]string{
		"users": {
			"id", "username", "kind", "role", "password",
			"disabled_at", "created_by_id", "created_at", "updated_at",
		},
		"user_identities": {
			"id", "user_id", "issuer", "subject", "created_at", "updated_at",
		},
		"api_tokens": {
			"id", "user_id", "token_id", "name", "token_hash",
			"last_used_at", "expires_at", "created_at", "updated_at",
		},
		"server_bootstrap": {
			"id", "setup_token_hash", "consumed_at", "created_at", "updated_at",
		},
		"bucket_grants": {
			"id", "bucket_id", "user_id", "permissions", "created_by_id", "created_at", "updated_at",
		},
		"s3_credentials": {
			"id", "user_id", "name", "access_key_id", "secret_access_key",
			"session_token", "grants", "default_bucket_type", "expires_at", "last_used_at",
			"created_at", "updated_at",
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
		if tbl == "users" && slices.Contains(gotCols, "remember_token") {
			t.Fatalf("users table unexpectedly contains dropped column remember_token")
		}
	}

	uniqueChecks := []struct {
		table string
		cols  []string
	}{
		{table: "users", cols: []string{"username"}},
		{table: "user_identities", cols: []string{"issuer", "subject"}},
		{table: "api_tokens", cols: []string{"token_id"}},
		{table: "api_tokens", cols: []string{"token_hash"}},
		{table: "api_tokens", cols: []string{"user_id", "name"}},
		{table: "bucket_grants", cols: []string{"bucket_id", "user_id"}},
		{table: "s3_credentials", cols: []string{"access_key_id"}},
		{table: "s3_credentials", cols: []string{"user_id", "name"}},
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
	hashA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	if err := db.Table("users").Insert(ctx, db.Values{
		"username":   "admin-user",
		"kind":       "human",
		"role":       "admin",
		"password":   "$2y$04$dummyhashvalue",
		"created_at": now,
		"updated_at": now,
	}); err != nil {
		t.Fatalf("insert admin user: %v", err)
	}
	adminID, err := db.SelectOne[int64](ctx, "SELECT id FROM users WHERE username = ?", "admin-user")
	if err != nil {
		t.Fatalf("select admin id: %v", err)
	}

	if err := db.Table("users").Insert(ctx, db.Values{
		"username":      "member-user",
		"kind":          "human",
		"role":          "member",
		"password":      "$2y$04$dummyhashvalue",
		"created_by_id": adminID,
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatalf("insert member user: %v", err)
	}
	memberID, err := db.SelectOne[int64](ctx, "SELECT id FROM users WHERE username = ?", "member-user")
	if err != nil {
		t.Fatalf("select member id: %v", err)
	}

	if err := db.Table("users").Insert(ctx, db.Values{
		"username":      "svc-user",
		"kind":          "service",
		"role":          "member",
		"password":      nil,
		"created_by_id": adminID,
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatalf("insert service user: %v", err)
	}
	svcID, err := db.SelectOne[int64](ctx, "SELECT id FROM users WHERE username = ?", "svc-user")
	if err != nil {
		t.Fatalf("select svc id: %v", err)
	}

	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":         "owned-bucket",
		"storage_type": "cas",
		"owner_id":     memberID,
		"created_at":   now,
		"updated_at":   now,
	}); err != nil {
		t.Fatalf("insert owned bucket: %v", err)
	}
	bucketID, err := db.SelectOne[int64](ctx, "SELECT id FROM buckets WHERE name = ?", "owned-bucket")
	if err != nil {
		t.Fatalf("select bucket id: %v", err)
	}

	if err := db.Table("user_identities").Insert(ctx, db.Values{
		"user_id":    svcID,
		"issuer":     "https://issuer.example",
		"subject":    "sub-1",
		"created_at": now,
		"updated_at": now,
	}); err != nil {
		t.Fatalf("insert user_identity: %v", err)
	}

	if err := db.Table("api_tokens").Insert(ctx, db.Values{
		"user_id":    svcID,
		"token_id":   "tokid1",
		"name":       "cli-token",
		"token_hash": hashA,
		"created_at": now,
		"updated_at": now,
	}); err != nil {
		t.Fatalf("insert api_token: %v", err)
	}

	if err := db.Table("bucket_grants").Insert(ctx, db.Values{
		"bucket_id":     bucketID,
		"user_id":       svcID,
		"permissions":   `["read","list"]`,
		"created_by_id": adminID,
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatalf("insert bucket_grant: %v", err)
	}

	if err := db.Table("s3_credentials").Insert(ctx, db.Values{
		"user_id":           svcID,
		"name":              "backup-key",
		"access_key_id":     "SNOWYKEY000000000001",
		"secret_access_key": "plain:secret",
		"grants":            `"inherit"`,
		"created_at":        now,
		"updated_at":        now,
	}); err != nil {
		t.Fatalf("insert s3_credential: %v", err)
	}

	// Unique violations.
	uniqueViolations := []struct {
		name string
		fn   func() error
	}{
		{
			name: "duplicate username",
			fn: func() error {
				return db.Table("users").Insert(ctx, db.Values{
					"username": "admin-user", "kind": "human", "role": "member", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate user_identities issuer/subject",
			fn: func() error {
				return db.Table("user_identities").Insert(ctx, db.Values{
					"user_id": memberID, "issuer": "https://issuer.example", "subject": "sub-1", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate api_tokens token_id",
			fn: func() error {
				return db.Table("api_tokens").Insert(ctx, db.Values{
					"user_id": memberID, "token_id": "tokid1", "name": "other", "token_hash": hashB, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate api_tokens token_hash",
			fn: func() error {
				return db.Table("api_tokens").Insert(ctx, db.Values{
					"user_id": memberID, "token_id": "tokid2", "name": "other", "token_hash": hashA, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate api_tokens user_id/name",
			fn: func() error {
				return db.Table("api_tokens").Insert(ctx, db.Values{
					"user_id": svcID, "token_id": "tokid2", "name": "cli-token", "token_hash": hashB, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate bucket_grants bucket_id/user_id",
			fn: func() error {
				return db.Table("bucket_grants").Insert(ctx, db.Values{
					"bucket_id": bucketID, "user_id": svcID, "permissions": `["read"]`, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate s3_credentials access_key_id",
			fn: func() error {
				return db.Table("s3_credentials").Insert(ctx, db.Values{
					"user_id": memberID, "name": "k2", "access_key_id": "SNOWYKEY000000000001", "secret_access_key": "plain:s", "grants": `"inherit"`, "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "duplicate s3_credentials user_id/name",
			fn: func() error {
				return db.Table("s3_credentials").Insert(ctx, db.Values{
					"user_id": svcID, "name": "backup-key", "access_key_id": "SNOWYKEY000000000002", "secret_access_key": "plain:s", "grants": `"inherit"`, "created_at": now, "updated_at": now,
				})
			},
		},
	}
	for _, uv := range uniqueViolations {
		if err := uv.fn(); db.FailureOf(err) != db.UniqueViolation {
			t.Fatalf("%s: err = %v (failure=%v), want UniqueViolation", uv.name, err, db.FailureOf(err))
		}
	}

	// CHECK violations.
	checkViolations := []struct {
		name string
		fn   func() error
	}{
		{
			name: "service user with non-null password",
			fn: func() error {
				return db.Table("users").Insert(ctx, db.Values{
					"username": "bad-svc", "kind": "service", "role": "member", "password": "secret", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "invalid user kind",
			fn: func() error {
				return db.Table("users").Insert(ctx, db.Values{
					"username": "bad-kind", "kind": "robot", "role": "member", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "invalid user role",
			fn: func() error {
				return db.Table("users").Insert(ctx, db.Values{
					"username": "bad-role", "kind": "human", "role": "superadmin", "created_at": now, "updated_at": now,
				})
			},
		},
		{
			name: "invalid s3_credentials default_bucket_type",
			fn: func() error {
				return db.Table("s3_credentials").Insert(ctx, db.Values{
					"user_id": memberID, "name": "bad-type", "access_key_id": "SNOWYKEY000000000003", "secret_access_key": "plain:s", "grants": `"inherit"`, "default_bucket_type": "tape", "created_at": now, "updated_at": now,
				})
			},
		},
	}
	for _, cv := range checkViolations {
		if err := cv.fn(); db.FailureOf(err) != db.CheckViolation {
			t.Fatalf("%s: err = %v (failure=%v), want CheckViolation", cv.name, err, db.FailureOf(err))
		}
	}

	// Foreign key RESTRICT on buckets.owner_id (missing parent insert + ON DELETE RESTRICT).
	if err := db.Table("buckets").Insert(ctx, db.Values{
		"name":         "orphan-bucket",
		"storage_type": "cas",
		"owner_id":     999999,
		"created_at":   now,
		"updated_at":   now,
	}); db.FailureOf(err) != db.ForeignKeyViolation {
		t.Fatalf("insert bucket with missing owner_id: err = %v (failure=%v), want ForeignKeyViolation", err, db.FailureOf(err))
	}

	_, err = db.Exec(ctx, "DELETE FROM users WHERE id = ?", memberID)
	assertForeignKeyBlocked(t, err, "delete user owning bucket (ON DELETE RESTRICT)")

	// SET NULL on created_by_id when admin user is deleted.
	if _, err := db.Exec(ctx, "DELETE FROM users WHERE id = ?", adminID); err != nil {
		t.Fatalf("delete admin user (referenced only via created_by_id): %v", err)
	}
	memberCreatedBy, err := db.SelectOne[*int64](ctx, "SELECT created_by_id FROM users WHERE id = ?", memberID)
	if err != nil {
		t.Fatalf("select member created_by_id: %v", err)
	}
	if memberCreatedBy != nil {
		t.Fatalf("member created_by_id after creator delete = %v, want nil", *memberCreatedBy)
	}
	grantCreatedBy, err := db.SelectOne[*int64](ctx, "SELECT created_by_id FROM bucket_grants WHERE user_id = ?", svcID)
	if err != nil {
		t.Fatalf("select bucket_grant created_by_id: %v", err)
	}
	if grantCreatedBy != nil {
		t.Fatalf("bucket_grant created_by_id after creator delete = %v, want nil", *grantCreatedBy)
	}

	// CASCADE on user_identities, api_tokens, bucket_grants, s3_credentials when svc user is deleted.
	if _, err := db.Exec(ctx, "DELETE FROM users WHERE id = ?", svcID); err != nil {
		t.Fatalf("delete svc user: %v", err)
	}
	for _, tbl := range []string{"user_identities", "api_tokens", "bucket_grants", "s3_credentials"} {
		cnt, cntErr := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM "+tbl+" WHERE user_id = ?", svcID)
		if cntErr != nil {
			t.Fatalf("count %s: %v", tbl, cntErr)
		}
		if cnt != 0 {
			t.Fatalf("%s count for deleted user = %d, want 0", tbl, cnt)
		}
	}

	// Deleting bucket unblocks member deletion, and Migrator.Fresh resets cleanly.
	if _, err := db.Exec(ctx, "DELETE FROM buckets WHERE id = ?", bucketID); err != nil {
		t.Fatalf("delete owned bucket: %v", err)
	}
	if _, err := db.Exec(ctx, "DELETE FROM users WHERE id = ?", memberID); err != nil {
		t.Fatalf("delete member user after bucket delete: %v", err)
	}

	if err := db.Table("users").Insert(ctx, db.Values{
		"username": "pre-fresh", "kind": "service", "role": "auditor", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatalf("insert user before Fresh: %v", err)
	}
	freshRan, err := migrator.Fresh(ctx)
	if err != nil {
		t.Fatalf("Migrator.Fresh: %v", err)
	}
	if freshRan != len(All) {
		t.Fatalf("Fresh ran = %d, want %d", freshRan, len(All))
	}
	userCount, err := db.SelectOne[int](ctx, "SELECT COUNT(*) FROM users")
	if err != nil {
		t.Fatalf("count users after Fresh: %v", err)
	}
	if userCount != 0 {
		t.Fatalf("users count after Fresh = %d, want 0", userCount)
	}
}
