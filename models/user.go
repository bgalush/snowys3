package models

import (
	"context"
	"strconv"
	"time"

	"go.laravel.com/auth"
)

type PrincipalKind string

const (
	KindHuman   PrincipalKind = "human"
	KindService PrincipalKind = "service"
)

// Valid reports whether k is a recognized principal kind.
func (k PrincipalKind) Valid() bool {
	switch k {
	case KindHuman, KindService:
		return true
	default:
		return false
	}
}

type Role string

const (
	RoleAdmin   Role = "admin"
	RoleMember  Role = "member"
	RoleAuditor Role = "auditor"
)

// Valid reports whether r is a recognized control-plane role.
func (r Role) Valid() bool {
	switch r {
	case RoleAdmin, RoleMember, RoleAuditor:
		return true
	default:
		return false
	}
}

type User struct {
	ID          int64         `json:"id"`
	Username    string        `json:"username"`
	Kind        PrincipalKind `json:"kind"`
	Role        Role          `json:"role"`
	Password    *string       `json:"-"`
	DisabledAt  *time.Time    `json:"disabled_at"`
	CreatedByID *int64        `json:"created_by_id"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

func (User) RouteKeyName() string {
	return "username"
}

var _ auth.Authenticatable = User{}

// AuthIdentifier implements auth.Authenticatable.
func (u User) AuthIdentifier() string {
	return strconv.FormatInt(u.ID, 10)
}

// AuthPassword implements auth.Authenticatable.
func (u User) AuthPassword() string {
	if u.Password == nil {
		return ""
	}
	return *u.Password
}

// AuthRememberToken implements auth.Authenticatable. SnowyS3 authenticates
// exclusively via Bearer tokens (no users.remember_token column exists), so
// enabling session remember-me in the future requires adding that column.
func (u User) AuthRememberToken() string {
	return ""
}

// IsEnabled reports whether the user account is active (not disabled).
func (u *User) IsEnabled() bool {
	return u != nil && u.DisabledAt == nil
}

// IsHumanAdmin reports whether u is an enabled human administrator.
func (u *User) IsHumanAdmin() bool {
	return u != nil && u.Kind == KindHuman && u.Role == RoleAdmin && u.DisabledAt == nil
}

// CurrentUser returns the authenticated user on ctx, or nil for guests.
func CurrentUser(ctx context.Context) *User {
	return auth.User[User](ctx)
}
