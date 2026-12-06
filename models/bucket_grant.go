package models

import (
	"time"

	"go.laravel.com/db"
)

type GrantPermission string

const (
	PermRead   GrantPermission = "read"
	PermWrite  GrantPermission = "write"
	PermDelete GrantPermission = "delete"
	PermList   GrantPermission = "list"
	PermManage GrantPermission = "manage"
)

// Valid reports whether p is a recognized bucket/credential permission.
func (p GrantPermission) Valid() bool {
	switch p {
	case PermRead, PermWrite, PermDelete, PermList, PermManage:
		return true
	default:
		return false
	}
}

// AllGrantPermissions returns a slice containing every valid GrantPermission.
func AllGrantPermissions() []GrantPermission {
	return []GrantPermission{PermRead, PermWrite, PermDelete, PermList, PermManage}
}

type BucketGrant struct {
	ID          int64                      `json:"id"`
	BucketID    int64                      `json:"bucket_id"`
	UserID      int64                      `json:"user_id"`
	Permissions db.JSON[[]GrantPermission] `json:"permissions"`
	CreatedByID *int64                     `json:"created_by_id"`
	CreatedAt   time.Time                  `json:"created_at"`
	UpdatedAt   time.Time                  `json:"updated_at"`

	User *User `json:"user,omitzero" model:"belongs_to"`
}
