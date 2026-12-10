package models

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/storage"
)

// ViewAnyBucket allows admins, auditors, and members to list buckets (actions
// filter the result set by ownership and bucket_grants for members).
func ViewAnyBucket() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor, RoleMember:
			return nil
		default:
			return auth.Allow(false)
		}
	}
}

// ViewBucket allows admins, auditors, the bucket owner, or any member holding
// a bucket_grants row on bucket.
func ViewBucket(bucket *storage.Bucket) auth.Ability[User] {
	return func(ctx context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			if bucket == nil {
				return auth.Allow(false)
			}
			if isBucketOwner(user, bucket) {
				return nil
			}
			granted, err := model.Query[BucketGrant]().
				WhereEq("bucket_id", bucket.ID).
				WhereEq("user_id", user.ID).
				Exists(ctx)
			if err != nil {
				return err
			}
			return auth.Allow(granted)
		default:
			return auth.Allow(false)
		}
	}
}

// CreateBucket allows admins unconditionally, members only when
// allowMemberCreate is enabled, and denies auditors.
func CreateBucket(allowMemberCreate bool) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			if !allowMemberCreate {
				return auth.Deny("Member bucket creation is disabled.")
			}
			return nil
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// UpdateBucket allows admins or the owning member; denies auditors and
// non-owner collaborators.
func UpdateBucket(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			return auth.Allow(isBucketOwner(user, bucket))
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// DeleteBucket allows admins or the owning member; denies auditors and
// non-owner collaborators (even those holding manage grants).
func DeleteBucket(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			return auth.Allow(isBucketOwner(user, bucket))
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ModifyBucketQuota allows admins to set any non-negative quota (including 0
// unlimited), while restricting members to lowering or tightening finite limits
// and denying any attempt to raise a limit or set 0 (unlimited).
func ModifyBucketQuota(currentLimit, requestedLimit int64) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			if requestedLimit <= 0 {
				return auth.Deny("Only administrators may remove bucket quota limits.")
			}
			if currentLimit > 0 && requestedLimit > currentLimit {
				return auth.Deny("Only administrators may raise bucket quota limits.")
			}
			return nil
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// AssignBucketOwner allows admins to assign a newly created bucket to any
// principal, and members only to themselves (empty or matching username).
func AssignBucketOwner(targetUsername string) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			return auth.Allow(targetUsername == "" || targetUsername == user.Username)
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// TransferBucketOwner allows admins only to change or clear a bucket's owner_id.
func TransferBucketOwner() auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember, RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewBucketGrants allows admins, auditors, and the owning member to list
// bucket_grants on bucket; denies non-owner collaborators.
func ViewBucketGrants(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(isBucketOwner(user, bucket))
		default:
			return auth.Allow(false)
		}
	}
}

// ManageBucketGrants enforces the bucket_grants delegation boundary: only
// admins and the bucket owner (owner_id) may create, modify, or revoke grants.
// Collaborators holding manage grants are strictly denied.
func ManageBucketGrants(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			if !isBucketOwner(user, bucket) {
				return auth.Deny("Only bucket owners and administrators may manage bucket grants.")
			}
			return nil
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewBucketPublicAccessBlock allows admins, auditors, and the owning member to
// inspect a bucket's Public Access Block configuration; denies non-owner collaborators.
func ViewBucketPublicAccessBlock(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(isBucketOwner(user, bucket))
		default:
			return auth.Allow(false)
		}
	}
}

// ManageBucketPublicAccessBlock allows admins and the owning member to configure
// or remove a bucket's Public Access Block settings; denies auditors and non-owner collaborators.
func ManageBucketPublicAccessBlock(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			if !isBucketOwner(user, bucket) {
				return auth.Deny("Only bucket owners and administrators may manage bucket public access block configuration.")
			}
			return nil
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewBucketWebsite allows admins, auditors, and the owning member to inspect
// a bucket's Static Website Hosting configuration; denies non-owner collaborators.
func ViewBucketWebsite(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(isBucketOwner(user, bucket))
		default:
			return auth.Allow(false)
		}
	}
}

// ManageBucketWebsite allows admins and the owning member to configure or remove
// a bucket's Static Website Hosting configuration; denies auditors and non-owner collaborators.
func ManageBucketWebsite(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			if !isBucketOwner(user, bucket) {
				return auth.Deny("Only bucket owners and administrators may manage bucket website configuration.")
			}
			return nil
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewBucketNotifications allows admins, auditors, and the owning member to inspect
// a bucket's Event Notification rules; denies non-owner collaborators.
func ViewBucketNotifications(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(isBucketOwner(user, bucket))
		default:
			return auth.Allow(false)
		}
	}
}

// ManageBucketNotifications allows admins and the owning member to configure or remove
// a bucket's Event Notification rules; denies auditors and non-owner collaborators.
func ManageBucketNotifications(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			if !isBucketOwner(user, bucket) {
				return auth.Deny("Only bucket owners and administrators may manage bucket notification configuration.")
			}
			return nil
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

// ViewBucketVersioning allows admins, auditors, and the owning member to inspect
// a bucket's versioning status; denies non-owner collaborators.
func ViewBucketVersioning(bucket *storage.Bucket) auth.Ability[User] {
	return viewBucketOwnerConfig(bucket)
}

// ManageBucketVersioning allows admins and the owning member to update a bucket's
// versioning status; denies auditors and non-owner collaborators.
func ManageBucketVersioning(bucket *storage.Bucket) auth.Ability[User] {
	return manageBucketOwnerConfig(bucket, "Only bucket owners and administrators may manage bucket versioning.")
}

// ViewBucketLifecycle allows admins, auditors, and the owning member to inspect
// a bucket's lifecycle rules; denies non-owner collaborators.
func ViewBucketLifecycle(bucket *storage.Bucket) auth.Ability[User] {
	return viewBucketOwnerConfig(bucket)
}

// ManageBucketLifecycle allows admins and the owning member to configure, remove,
// or run a bucket's lifecycle rules; denies auditors and non-owner collaborators.
func ManageBucketLifecycle(bucket *storage.Bucket) auth.Ability[User] {
	return manageBucketOwnerConfig(bucket, "Only bucket owners and administrators may manage bucket lifecycle configuration.")
}

// ViewBucketLock allows admins, auditors, and the owning member to inspect
// a bucket's Object Lock configuration; denies non-owner collaborators.
func ViewBucketLock(bucket *storage.Bucket) auth.Ability[User] {
	return viewBucketOwnerConfig(bucket)
}

// ManageBucketLock allows admins and the owning member to enable Object Lock
// or update default retention; denies auditors and non-owner collaborators.
func ManageBucketLock(bucket *storage.Bucket) auth.Ability[User] {
	return manageBucketOwnerConfig(bucket, "Only bucket owners and administrators may manage bucket Object Lock configuration.")
}

// ViewBucketEncryption allows admins, auditors, and the owning member to inspect
// a bucket's default encryption configuration; denies non-owner collaborators.
func ViewBucketEncryption(bucket *storage.Bucket) auth.Ability[User] {
	return viewBucketOwnerConfig(bucket)
}

// ManageBucketEncryption allows admins and the owning member to configure or clear
// a bucket's default encryption configuration; denies auditors and non-owner collaborators.
func ManageBucketEncryption(bucket *storage.Bucket) auth.Ability[User] {
	return manageBucketOwnerConfig(bucket, "Only bucket owners and administrators may manage bucket encryption configuration.")
}

func viewBucketOwnerConfig(bucket *storage.Bucket) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin, RoleAuditor:
			return nil
		case RoleMember:
			return auth.Allow(isBucketOwner(user, bucket))
		default:
			return auth.Allow(false)
		}
	}
}

func manageBucketOwnerConfig(bucket *storage.Bucket, denyMsg string) auth.Ability[User] {
	return func(_ context.Context, user *User) error {
		switch user.Role {
		case RoleAdmin:
			return nil
		case RoleMember:
			if !isBucketOwner(user, bucket) {
				return auth.Deny(denyMsg)
			}
			return nil
		case RoleAuditor:
			return auth.Allow(false)
		default:
			return auth.Allow(false)
		}
	}
}

func isBucketOwner(user *User, bucket *storage.Bucket) bool {
	return user != nil && bucket != nil && bucket.OwnerID != nil && *bucket.OwnerID == user.ID
}
