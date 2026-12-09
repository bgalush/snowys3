package models

import (
	"context"
	"time"

	"go.laravel.com/auth"
)

// Webhook represents a persisted admin-managed webhook target row.
// EncryptedSecret and EncryptedAuthToken are never serialized to JSON.
type Webhook struct {
	Name               string    `db:"name" json:"name"`
	URL                string    `db:"url" json:"url"`
	EncryptedSecret    string    `db:"encrypted_secret" json:"-"`
	EncryptedAuthToken string    `db:"encrypted_auth_token" json:"-"`
	Enabled            bool      `db:"enabled" json:"enabled"`
	CreatedAt          time.Time `db:"created_at" json:"created_at"`
	UpdatedAt          time.Time `db:"updated_at" json:"updated_at"`
}

// ViewAnyWebhook allows any authenticated principal (admin, member, auditor) to list webhook targets.
// Non-admins receive a redacted catalog view omitting URL and credential metadata.
func ViewAnyWebhook() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		return auth.Allow(user != nil && user.Role.Valid())
	}
}

// ViewWebhook allows any authenticated principal to inspect a webhook target.
// Non-admins receive a redacted catalog view omitting URL and credential metadata.
func ViewWebhook() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		return auth.Allow(user != nil && user.Role.Valid())
	}
}

// ManageWebhooks allows admins only to create, update, delete, or test webhook targets.
func ManageWebhooks() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		return auth.Allow(user != nil && user.Role == RoleAdmin)
	}
}

// ViewWebhookDeliveries allows admins and auditors to inspect a webhook target's
// bounded in-memory recent delivery ring; denies regular members.
func ViewWebhookDeliveries() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		return auth.Allow(user != nil && (user.Role == RoleAdmin || user.Role == RoleAuditor))
	}
}
