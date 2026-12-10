package models

import (
	"context"

	"go.laravel.com/auth"
)

// ViewAnyUser allows admins and auditors to list principals; members are denied.
func ViewAnyUser() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewUser allows admins, auditors, or the principal itself.
func ViewUser(target *User) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(target != nil && user.ID == target.ID)
		default:
			return auth.Allow(false)
		}
	}
}

// CreateUser allows admins only.
func CreateUser() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		return auth.Allow(user.Role == RoleAdmin)
	}
}

// UpdateUser allows admins to update any principal, or a non-admin principal to
// update itself (handlers enforce that non-admins may only update password).
func UpdateUser(target *User) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember, RoleAuditor:
			return auth.Allow(target != nil && user.ID == target.ID)
		default:
			return auth.Allow(false)
		}
	}
}

// UpdateUserRoleOrDisabled allows admins only to alter role or disabled state.
func UpdateUserRoleOrDisabled() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		return auth.Allow(user.Role == RoleAdmin)
	}
}

// DeleteUser allows admins only.
func DeleteUser(_ *User) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		return auth.Allow(user.Role == RoleAdmin)
	}
}

// ViewTokensForUser allows admins or the owning user.
func ViewTokensForUser(targetUserID int64) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember, RoleAuditor:
			return auth.Allow(user.ID == targetUserID)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewToken allows admins or the owning principal to inspect a single API token.
func ViewToken(tok *APIToken) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember, RoleAuditor:
			return auth.Allow(tok != nil && user.ID == tok.UserID)
		default:
			return auth.Allow(false)
		}
	}
}

// CreateTokenForUser allows admins for any user, or members for themselves; denies auditors.
func CreateTokenForUser(targetUserID int64) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			return auth.Allow(user.ID == targetUserID)
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ManageToken allows admins or owning members to update or revoke tok; denies auditors.
func ManageToken(tok *APIToken) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			return auth.Allow(tok != nil && user.ID == tok.UserID)
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewAnyKey allows admins and auditors to list any keys, and members to list
// their own keys (targetUserID == nil or *targetUserID == user.ID).
func ViewAnyKey(targetUserID *int64) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(targetUserID == nil || *targetUserID == user.ID)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewKey allows admins, auditors, or the owning user.
func ViewKey(cred *S3Credential) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(cred != nil && user.ID == cred.UserID)
		default:
			return auth.Allow(false)
		}
	}
}

// CreateKeyForUser allows admins for any user, or members for themselves; denies auditors.
func CreateKeyForUser(targetUserID int64) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			return auth.Allow(user.ID == targetUserID)
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ManageKey allows admins or owning members to update or revoke cred; denies auditors.
func ManageKey(cred *S3Credential) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			return auth.Allow(cred != nil && user.ID == cred.UserID)
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}
