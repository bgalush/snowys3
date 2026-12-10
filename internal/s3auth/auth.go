package s3auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

var (
	// ErrInvalidAccessKeyID maps to S3 403 InvalidAccessKeyId.
	ErrInvalidAccessKeyID = errors.New("the AWS access key id you provided does not exist in our records")
	// ErrExpiredToken maps to S3 403 ExpiredToken.
	ErrExpiredToken = errors.New("the provided token has expired")
	// ErrAccessDenied maps to S3 403 AccessDenied.
	ErrAccessDenied = errors.New("access denied")
	// ErrInvalidToken maps to S3 403 InvalidToken.
	ErrInvalidToken = errors.New("the provided token is malformed or otherwise invalid")
)

// Credential pairs an S3Credential database record with its owning principal
// and the SecretCodec required to decode its secret_access_key.
type Credential struct {
	Model models.S3Credential
	Owner models.User
	codec *SecretCodec
}

// NewCredential builds a Credential handle from an already-loaded model pair.
func NewCredential(cred models.S3Credential, owner models.User, codec *SecretCodec) *Credential {
	return &Credential{
		Model: cred,
		Owner: owner,
		codec: codec,
	}
}

// DecodeSecret returns the raw S3 secret_access_key bytes for SigV4 signing.
func (c *Credential) DecodeSecret() ([]byte, error) {
	if c == nil {
		return nil, ErrAccessDenied
	}
	return c.codec.DecodeSecret(c.Model.AccessKeyID, c.Model.UserID, c.Model.SecretAccessKey)
}

// VerifySessionToken decodes the credential's stored session_token (decrypting
// encv1: when keyed) and checks X-Amz-Security-Token against it in constant time,
// zeroing transient plaintext bytes and rejecting session tokens on long-term keys.
func (c *Credential) VerifySessionToken(presented string) error {
	if c == nil {
		return ErrAccessDenied
	}
	if c.Model.SessionToken == nil || *c.Model.SessionToken == "" {
		if presented != "" {
			return ErrInvalidToken
		}
		return nil
	}
	expected, err := c.codec.DecodeSessionToken(c.Model.AccessKeyID, c.Model.UserID, *c.Model.SessionToken)
	if err != nil {
		return err
	}
	defer clear(expected)
	if presented == "" || subtle.ConstantTimeCompare([]byte(presented), expected) != 1 {
		return ErrInvalidToken
	}
	return nil
}

// LookupCredential loads an S3Credential by access_key_id and its owning User,
// enforcing expiration and owner disabled status.
func LookupCredential(ctx context.Context, codec *SecretCodec, accessKeyID string) (*Credential, error) {
	if accessKeyID == "" {
		return nil, ErrInvalidAccessKeyID
	}

	cred, err := model.Query[models.S3Credential]().
		WhereEq("access_key_id", accessKeyID).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, ErrInvalidAccessKeyID
		}
		return nil, fmt.Errorf("s3auth: lookup credential: %w", err)
	}

	if cred.ExpiresAt != nil && !cred.ExpiresAt.After(date.Now(ctx)) {
		return nil, ErrExpiredToken
	}

	owner, err := model.Find[models.User](ctx, cred.UserID)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, ErrInvalidAccessKeyID
		}
		return nil, fmt.Errorf("s3auth: lookup credential owner: %w", err)
	}

	if !owner.IsEnabled() {
		return nil, ErrAccessDenied
	}

	return &Credential{
		Model: cred,
		Owner: owner,
		codec: codec,
	}, nil
}

// AuthzRequest describes a bucket/object capability check for an S3 operation.
type AuthzRequest struct {
	Action models.GrantPermission
	Key    string
	IsList bool
}

// EffectiveOwnerPermissions resolves the owning user's S3 permissions for
// bucket, combining role defaults, bucket ownership, and explicit bucket_grants.
func EffectiveOwnerPermissions(ctx context.Context, user *models.User, bucket *storage.Bucket) (map[models.GrantPermission]bool, error) {
	perms := make(map[models.GrantPermission]bool)
	if user == nil || !user.IsEnabled() {
		return perms, nil
	}

	switch user.Role {
	case models.RoleAdmin:
		grantAllPermissions(perms)
		return perms, nil
	case models.RoleMember:
		if bucket != nil && bucket.OwnerID != nil && *bucket.OwnerID == user.ID {
			grantAllPermissions(perms)
			return perms, nil
		}
		return loadBucketGrantPermissions(ctx, user.ID, bucket, perms)
	case models.RoleAuditor:
		return loadBucketGrantPermissions(ctx, user.ID, bucket, perms)
	default:
		return perms, nil
	}
}

func grantAllPermissions(perms map[models.GrantPermission]bool) {
	for _, p := range models.AllGrantPermissions() {
		perms[p] = true
	}
}

func loadBucketGrantPermissions(ctx context.Context, userID int64, bucket *storage.Bucket, perms map[models.GrantPermission]bool) (map[models.GrantPermission]bool, error) {
	if bucket == nil {
		return perms, nil
	}
	grant, err := model.Query[models.BucketGrant]().
		WhereEq("bucket_id", bucket.ID).
		WhereEq("user_id", userID).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return perms, nil
		}
		return nil, fmt.Errorf("s3auth: load bucket grants: %w", err)
	}
	for _, p := range grant.Permissions.V {
		if p.Valid() {
			perms[p] = true
		}
	}
	return perms, nil
}

// Authorize enforces owner_s3_access ∩ credential_grants for an authenticated S3 request.
func Authorize(ctx context.Context, cred *Credential, bucket *storage.Bucket, req AuthzRequest) error {
	if cred == nil || bucket == nil || !cred.Owner.IsEnabled() || !req.Action.Valid() {
		return ErrAccessDenied
	}

	ownerPerms, err := EffectiveOwnerPermissions(ctx, &cred.Owner, bucket)
	if err != nil {
		return fmt.Errorf("s3auth: evaluate owner permissions: %w", err)
	}
	if !ownerPerms[req.Action] {
		return ErrAccessDenied
	}

	if cred.Model.Grants.Inherit {
		return nil
	}

	for _, rule := range cred.Model.Grants.Rules {
		if rule.Bucket != "*" && rule.Bucket != bucket.Name {
			continue
		}
		if !slices.Contains(rule.Actions, req.Action) {
			continue
		}
		if req.IsList && req.Action == models.PermList {
			if strings.HasPrefix(req.Key, rule.KeyPrefix) {
				return nil
			}
			continue
		}
		if strings.HasPrefix(req.Key, rule.KeyPrefix) {
			return nil
		}
	}

	return ErrAccessDenied
}

// AuthorizeAnonymous checks whether an unauthenticated request requiring
// opAnonymousLevel is permitted by bucket.AnonymousAccess and bucket.PublicAccessBlock.
func AuthorizeAnonymous(bucket *storage.Bucket, opAnonymousLevel storage.AnonymousAccess) error {
	if bucket == nil {
		return ErrAccessDenied
	}
	if bucket.PublicAccessBlock.RestrictsPublicBuckets() {
		return ErrAccessDenied
	}

	switch bucket.AnonymousAccess {
	case storage.AccessPrivate:
		return ErrAccessDenied
	case storage.AccessDownload:
		if opAnonymousLevel == storage.AccessDownload {
			return nil
		}
		return ErrAccessDenied
	case storage.AccessPublic:
		if opAnonymousLevel == storage.AccessDownload || opAnonymousLevel == storage.AccessPublic {
			return nil
		}
		return ErrAccessDenied
	default:
		return ErrAccessDenied
	}
}

// CanCreateBucket checks whether cred is authorized to create a new bucket.
func CanCreateBucket(_ context.Context, cred *Credential, allowMemberBucketCreate bool) error {
	if cred == nil || !cred.Owner.IsEnabled() {
		return ErrAccessDenied
	}

	switch cred.Owner.Role {
	case models.RoleAdmin:
	case models.RoleMember:
		if !allowMemberBucketCreate {
			return ErrAccessDenied
		}
	case models.RoleAuditor:
		return ErrAccessDenied
	default:
		return ErrAccessDenied
	}

	if cred.Model.Grants.Inherit {
		return nil
	}
	for _, rule := range cred.Model.Grants.Rules {
		if rule.Bucket != "*" || rule.KeyPrefix != "" {
			continue
		}
		if slices.Contains(rule.Actions, models.PermManage) || slices.Contains(rule.Actions, models.PermWrite) {
			return nil
		}
	}
	return ErrAccessDenied
}

// CanDeleteBucket checks whether cred is authorized to delete bucket.
func CanDeleteBucket(_ context.Context, cred *Credential, bucket *storage.Bucket) error {
	if cred == nil || bucket == nil || !cred.Owner.IsEnabled() {
		return ErrAccessDenied
	}

	switch cred.Owner.Role {
	case models.RoleAdmin:
	case models.RoleMember:
		if bucket.OwnerID == nil || *bucket.OwnerID != cred.Owner.ID {
			return ErrAccessDenied
		}
	case models.RoleAuditor:
		return ErrAccessDenied
	default:
		return ErrAccessDenied
	}

	if cred.Model.Grants.Inherit {
		return nil
	}
	for _, rule := range cred.Model.Grants.Rules {
		if (rule.Bucket != "*" && rule.Bucket != bucket.Name) || rule.KeyPrefix != "" {
			continue
		}
		if slices.Contains(rule.Actions, models.PermManage) || slices.Contains(rule.Actions, models.PermDelete) {
			return nil
		}
	}
	return ErrAccessDenied
}

// CanManageBucketConfig checks whether cred is authorized to manage bucket-level
// administrative configurations (such as bucket tagging, versioning, and lifecycle).
// Access is strictly restricted to admin users and the bucket owner (owner_id),
// excluding non-owner collaborators even if they hold bucket_grants. When the
// credential uses explicit grants (Inherit=false), an unscoped PermManage rule
// matching the bucket is also required.
func CanManageBucketConfig(_ context.Context, cred *Credential, bucket *storage.Bucket) error {
	if cred == nil || bucket == nil || !cred.Owner.IsEnabled() {
		return ErrAccessDenied
	}

	switch cred.Owner.Role {
	case models.RoleAdmin:
	case models.RoleMember:
		if bucket.OwnerID == nil || *bucket.OwnerID != cred.Owner.ID {
			return ErrAccessDenied
		}
	case models.RoleAuditor:
		return ErrAccessDenied
	default:
		return ErrAccessDenied
	}

	if cred.Model.Grants.Inherit {
		return nil
	}
	for _, rule := range cred.Model.Grants.Rules {
		if (rule.Bucket != "*" && rule.Bucket != bucket.Name) || rule.KeyPrefix != "" {
			continue
		}
		if slices.Contains(rule.Actions, models.PermManage) {
			return nil
		}
	}
	return ErrAccessDenied
}

// FilterListBuckets returns the subset of buckets for which cred holds at least
// one effective S3 capability (owner_s3_access ∩ credential_grants).
func FilterListBuckets(ctx context.Context, cred *Credential, buckets []storage.Bucket) ([]storage.Bucket, error) {
	if cred == nil {
		return nil, ErrAccessDenied
	}
	if !cred.Owner.IsEnabled() {
		return []storage.Bucket{}, nil
	}

	var grantMap map[int64]map[models.GrantPermission]bool
	if cred.Owner.Role != models.RoleAdmin {
		grants, err := model.Query[models.BucketGrant]().
			WhereEq("user_id", cred.Owner.ID).
			Get(ctx)
		if err != nil {
			return nil, fmt.Errorf("s3auth: load user bucket grants: %w", err)
		}
		grantMap = make(map[int64]map[models.GrantPermission]bool, len(grants))
		for _, g := range grants {
			permSet := make(map[models.GrantPermission]bool, len(g.Permissions.V))
			for _, p := range g.Permissions.V {
				if p.Valid() {
					permSet[p] = true
				}
			}
			grantMap[g.BucketID] = permSet
		}
	}

	visible := make([]storage.Bucket, 0, len(buckets))
	for _, b := range buckets {
		ownerPerms := ownerPermsForBucket(&cred.Owner, &b, grantMap)
		if hasEffectiveBucketAccess(ownerPerms, cred.Model.Grants, b.Name) {
			visible = append(visible, b)
		}
	}
	return visible, nil
}

func ownerPermsForBucket(owner *models.User, bucket *storage.Bucket, grantMap map[int64]map[models.GrantPermission]bool) map[models.GrantPermission]bool {
	perms := make(map[models.GrantPermission]bool)
	switch owner.Role {
	case models.RoleAdmin:
		grantAllPermissions(perms)
	case models.RoleMember:
		if bucket.OwnerID != nil && *bucket.OwnerID == owner.ID {
			grantAllPermissions(perms)
			return perms
		}
		return grantMap[bucket.ID]
	case models.RoleAuditor:
		return grantMap[bucket.ID]
	default:
		return perms
	}
	return perms
}

func hasEffectiveBucketAccess(ownerPerms map[models.GrantPermission]bool, grants models.CredentialGrants, bucketName string) bool {
	if len(ownerPerms) == 0 {
		return false
	}
	if grants.Inherit {
		return true
	}
	for _, rule := range grants.Rules {
		if rule.Bucket != "*" && rule.Bucket != bucketName {
			continue
		}
		for _, act := range rule.Actions {
			if ownerPerms[act] {
				return true
			}
		}
	}
	return false
}
