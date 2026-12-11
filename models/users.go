package models

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/model"
)

// Users implements go.laravel.com/auth.Users for Control-Plane browser sessions,
// restricting interactive sessions to enabled human accounts and treating
// remember-me token persistence as a no-op (SnowyS3 sessions are strictly ephemeral).
type Users struct {
	auth.ModelUsers[User]
}

// Find loads an enabled human principal by ID, returning nil, nil for missing,
// disabled, or service accounts so existing sessions are immediately invalidated.
func (Users) Find(ctx context.Context, id string) (*User, error) {
	user, err := model.Query[User]().
		WhereNull("disabled_at").
		WhereEq("kind", KindHuman).
		Find(ctx, id)

	return auth.Found(&user, err)
}

// FindForLogin loads an enabled human principal by username, returning nil, nil
// for missing, disabled, or service accounts.
func (Users) FindForLogin(ctx context.Context, username string) (*User, error) {
	user, err := model.Query[User]().
		WhereNull("disabled_at").
		WhereEq("kind", KindHuman).
		WhereEq("username", username).
		First(ctx)

	return auth.Found(&user, err)
}

// UpdateRememberToken is a no-op because SnowyS3 browser sessions are strictly
// ephemeral and models.User intentionally has no remember_token column.
func (Users) UpdateRememberToken(context.Context, *User, string) error {
	return nil
}
