package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createAuthTables(ctx context.Context) error {
	if err := schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("username").Length(63).Unique()
		table.Enum("kind", "human", "service")
		table.Enum("role", "admin", "member", "auditor")
		table.String("password").Length(255).Nullable()
		table.RememberToken()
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

	if err := schema.Create(ctx, "bucket_grants", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("bucket_id").Constrained().CascadeOnDelete()
		table.ForeignID("user_id").Constrained().CascadeOnDelete()
		table.Text("permissions")
		table.ForeignID("created_by_id").Nullable().References("users").NullOnDelete()
		table.Timestamps()

		table.Unique("bucket_id", "user_id").Name("bucket_grants_bucket_user_unique")
		table.Index("user_id").Name("bucket_grants_user_id_index")
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "s3_credentials", func(table *schema.Blueprint) {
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
	}); err != nil {
		return err
	}

	return schema.Alter(ctx, "buckets", func(table *schema.Blueprint) {
		table.Foreign("owner_id").References("users").RestrictOnDelete()
	})
}
