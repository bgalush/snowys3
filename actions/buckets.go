package actions

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const maxCORSRulesBytes = 64 * 1024

// BucketMetricsPruner can be implemented by *services.Services so DeleteBucket
// prunes Prometheus bucket time series without coupling actions to internal/metrics.
type BucketMetricsPruner interface {
	PruneBucketMetrics(name string)
}

// BucketCallerAccess describes the authenticated caller's effective access to a bucket.
type BucketCallerAccess struct {
	Role          string                   `json:"role"`
	Permissions   []models.GrantPermission `json:"permissions"`
	ViewConfig    bool                     `json:"view_config"`
	ManageConfig  bool                     `json:"manage_config"`
	ManageGrants  bool                     `json:"manage_grants"`
	ManageVectors bool                     `json:"manage_vectors"`
	RaiseQuota    bool                     `json:"raise_quota"`
	TransferOwner bool                     `json:"transfer_owner"`
	Scan          bool                     `json:"scan"`
	Delete        bool                     `json:"delete"`
}

// Bucket is the Control-Plane JSON representation of a storage bucket.
type Bucket struct {
	Name              string                  `json:"name"`
	StorageType       storage.StorageType     `json:"storage_type"`
	OwnerID           *int64                  `json:"owner_id"`
	Owner             *string                 `json:"owner"`
	AnonymousAccess   storage.AnonymousAccess `json:"anonymous_access"`
	CORSRules         []storage.CORSRule      `json:"cors_rules"`
	VersioningStatus  string                  `json:"versioning_status"`
	ObjectLockEnabled bool                    `json:"object_lock_enabled"`
	MaxBytes          int64                   `json:"max_bytes"`
	MaxObjects        int64                   `json:"max_objects"`
	LogicalBytes      int64                   `json:"logical_bytes"`
	ObjectCount       int64                   `json:"object_count"`
	DirtyScan         bool                    `json:"dirty_scan"`
	CallerAccess      BucketCallerAccess      `json:"caller_access"`
	CreatedAt         time.Time               `json:"created_at"`
	UpdatedAt         time.Time               `json:"updated_at"`
}

// CreateBucketInput carries fields for POST /buckets.
type CreateBucketInput struct {
	Name              string
	StorageType       *storage.StorageType
	AnonymousAccess   *storage.AnonymousAccess
	CORSRules         []storage.CORSRule
	ObjectLockEnabled bool
	SetMaxBytes       bool
	MaxBytes          int64
	SetMaxObjects     bool
	MaxObjects        int64
	Owner             string
}

// UpdateBucketInput carries mutable fields for PATCH /buckets/{bucket}.
type UpdateBucketInput struct {
	SetStorageType     bool
	SetAnonymousAccess bool
	AnonymousAccess    storage.AnonymousAccess
	SetCORSRules       bool
	CORSRules          []storage.CORSRule
	SetMaxBytes        bool
	MaxBytes           int64
	SetMaxObjects      bool
	MaxObjects         int64
	SetOwner           bool
	Owner              *string
}

// ValidateCORSRulesJSON validates that raw is a JSON array of valid S3 CORS rule objects within 64 KiB.
func ValidateCORSRulesJSON(raw string) error {
	if len(raw) > maxCORSRulesBytes {
		return errors.New("cors_rules exceeds maximum size of 64 KiB")
	}
	if _, err := storage.DecodeCORSRulesJSON(raw); err != nil {
		return err
	}
	return nil
}

// ValidateCORSRules validates a structured slice of CORS rules (empty slice is valid; non-empty must conform to S3 rules and <= 64 KiB).
func ValidateCORSRules(rules []storage.CORSRule) error {
	_, err := storage.EncodeCORSRulesJSON(rules)
	return err
}

// ListBuckets returns buckets visible to the caller ordered by name ASC.
// Admins and auditors see all buckets; members see owned and granted buckets.
func ListBuckets(ctx context.Context) ([]Bucket, error) {
	if err := auth.Authorize(ctx, models.ViewAnyBucket()); err != nil {
		return nil, err
	}

	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return nil, auth.ErrUnauthenticated
	}

	svc, err := requireStorageServices(ctx)
	if err != nil {
		return nil, err
	}

	all, err := svc.Store.ListBuckets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list buckets: %w", err)
	}

	visible, grantMap, err := filterVisibleBuckets(ctx, currentUser, all)
	if err != nil {
		return nil, err
	}

	ownerNames, err := loadBucketOwnerUsernames(ctx, visible)
	if err != nil {
		return nil, err
	}

	out := make([]Bucket, 0, len(visible))
	for _, b := range visible {
		var ownerName *string
		if b.OwnerID != nil {
			if name, ok := ownerNames[*b.OwnerID]; ok {
				ownerName = new(name)
			}
		}
		callerAccess := computeBucketCallerAccess(currentUser, b, grantMap[b.ID])
		out = append(out, bucketToView(ctx, b, ownerName, callerAccess))
	}
	return out, nil
}

// ListBucketsPage returns a cursor-paginated page of buckets visible to the caller ordered by name ASC.
func ListBucketsPage(ctx context.Context, q PageQuery) (Page[Bucket], error) {
	if err := auth.Authorize(ctx, models.ViewAnyBucket()); err != nil {
		return Page[Bucket]{}, err
	}

	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return Page[Bucket]{}, auth.ErrUnauthenticated
	}

	page, err := parsePageQuery(q, "buckets")
	if err != nil {
		return Page[Bucket]{}, err
	}
	if page.HasCursor {
		if err := validateStringKeyCursor(page.Cursor); err != nil {
			return Page[Bucket]{}, err
		}
	}

	svc, err := requireStorageServices(ctx)
	if err != nil {
		return Page[Bucket]{}, err
	}

	all, err := svc.Store.ListBuckets(ctx)
	if err != nil {
		return Page[Bucket]{}, fmt.Errorf("list buckets: %w", err)
	}

	visible, grantMap, err := filterVisibleBuckets(ctx, currentUser, all)
	if err != nil {
		return Page[Bucket]{}, err
	}

	rawPage := paginateOrderedSlice(
		visible,
		page.Limit,
		page.HasCursor,
		func(b storage.Bucket) bool { return b.Name > page.Cursor.K },
		func(b storage.Bucket) pageCursor { return pageCursor{R: "buckets", K: b.Name} },
	)

	ownerNames, err := loadBucketOwnerUsernames(ctx, rawPage.Items)
	if err != nil {
		return Page[Bucket]{}, err
	}

	out := make([]Bucket, 0, len(rawPage.Items))
	for _, b := range rawPage.Items {
		var ownerName *string
		if b.OwnerID != nil {
			if name, ok := ownerNames[*b.OwnerID]; ok {
				ownerName = new(name)
			}
		}
		callerAccess := computeBucketCallerAccess(currentUser, b, grantMap[b.ID])
		out = append(out, bucketToView(ctx, b, ownerName, callerAccess))
	}
	return NewPage(out, rawPage.NextCursor), nil
}

// GetBucket returns a single bucket visible to the caller.
func GetBucket(ctx context.Context, name string) (Bucket, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return Bucket{}, auth.ErrUnauthenticated
	}

	bkt, err := findBucketByName(ctx, name)
	if err != nil {
		return Bucket{}, err
	}
	if err := auth.Authorize(ctx, models.ViewBucket(&bkt)); err != nil {
		return Bucket{}, err
	}

	ownerName, err := resolveOwnerUsername(ctx, bkt.OwnerID)
	if err != nil {
		return Bucket{}, err
	}
	callerAccess, err := resolveBucketCallerAccess(ctx, currentUser, bkt)
	if err != nil {
		return Bucket{}, err
	}
	return bucketToView(ctx, bkt, ownerName, callerAccess), nil
}

// CreateBucket creates a new bucket honoring AllowMemberBucketCreate, server
// default storage type, default bucket quotas, and owner assignment rules.
func CreateBucket(ctx context.Context, in CreateBucketInput) (Bucket, error) {
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return Bucket{}, err
	}
	if err := auth.Authorize(ctx, models.CreateBucket(svc.Security.AllowMemberBucketCreate)); err != nil {
		return Bucket{}, err
	}
	if err := auth.Authorize(ctx, models.AssignBucketOwner(in.Owner)); err != nil {
		return Bucket{}, err
	}

	createIn, err := buildCreateBucketInput(ctx, svc, in)
	if err != nil {
		return Bucket{}, err
	}

	ownerUser, err := resolveBucketOwnerForCreate(ctx, in.Owner)
	if err != nil {
		return Bucket{}, err
	}
	createIn.OwnerID = new(ownerUser.ID)

	created, err := svc.Store.CreateBucket(ctx, createIn)
	if err != nil {
		return Bucket{}, mapBucketStorageError(err)
	}
	if wErr := svc.NotifyBucketCreated(ctx, created); wErr != nil {
		logger := svc.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.WarnContext(ctx, "attach live watcher to created bucket failed", "bucket", created.Name, "error", wErr)
	}
	callerAccess, err := resolveBucketCallerAccess(ctx, models.CurrentUser(ctx), created)
	if err != nil {
		return Bucket{}, err
	}
	return bucketToView(ctx, created, new(ownerUser.Username), callerAccess), nil
}

// UpdateBucket applies mutable metadata and quota updates to a bucket,
// enforcing storage_type immutability, member quota-lowering-only ceilings,
// admin-only owner reassignment, and memory.Backend RAM sync via Store.UpdateBucket.
func UpdateBucket(ctx context.Context, name string, in UpdateBucketInput) (Bucket, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return Bucket{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return Bucket{}, err
	}

	current, err := findBucketByName(ctx, name)
	if err != nil {
		return Bucket{}, err
	}
	if err := auth.Authorize(ctx, models.UpdateBucket(&current)); err != nil {
		return Bucket{}, err
	}
	if in.SetOwner {
		if err := auth.Authorize(ctx, models.TransferBucketOwner()); err != nil {
			return Bucket{}, err
		}
	}
	if in.SetStorageType {
		return Bucket{}, invalidField("storage_type", "The storage_type field cannot be changed after creation.")
	}

	updateIn, changed, err := buildUpdateBucketInput(ctx, current, in)
	if err != nil {
		return Bucket{}, err
	}
	if !changed {
		ownerName, oErr := resolveOwnerUsername(ctx, current.OwnerID)
		if oErr != nil {
			return Bucket{}, oErr
		}
		callerAccess, aErr := resolveBucketCallerAccess(ctx, currentUser, current)
		if aErr != nil {
			return Bucket{}, aErr
		}
		return bucketToView(ctx, current, ownerName, callerAccess), nil
	}

	updated, err := svc.Store.UpdateBucket(ctx, updateIn)
	if err != nil {
		return Bucket{}, mapBucketStorageError(err)
	}

	ownerName, err := resolveOwnerUsername(ctx, updated.OwnerID)
	if err != nil {
		return Bucket{}, err
	}
	callerAccess, err := resolveBucketCallerAccess(ctx, currentUser, updated)
	if err != nil {
		return Bucket{}, err
	}
	return bucketToView(ctx, updated, ownerName, callerAccess), nil
}

// DeleteBucketOptions configures optional destructive behavior for DeleteBucketWithOptions.
type DeleteBucketOptions struct {
	Force            bool
	BypassGovernance bool
}

// DeleteBucket deletes an empty bucket (returning 409 Conflict when non-empty)
// and notifies any configured BucketMetricsPruner on success.
func DeleteBucket(ctx context.Context, name string) error {
	return DeleteBucketWithOptions(ctx, name, DeleteBucketOptions{})
}

// DeleteBucketWithOptions deletes a bucket. When opts.Force is true, all object
// versions are pre-checked for WORM immutability (refusing active GOVERNANCE
// unless opts.BypassGovernance is true, and always refusing active COMPLIANCE
// or LegalHold ON with 409 Conflict), then active multipart uploads are aborted
// and all objects are deleted in cursor-paginated batches before deleting the
// bucket and pruning metrics/watches.
func DeleteBucketWithOptions(ctx context.Context, name string, opts DeleteBucketOptions) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	if opts.BypassGovernance && !opts.Force {
		return invalidField("bypass_governance", "The bypass_governance query parameter requires force=true.")
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return err
	}

	bkt, err := findBucketByName(ctx, name)
	if err != nil {
		return err
	}
	if err := auth.Authorize(ctx, models.DeleteBucket(&bkt)); err != nil {
		return err
	}

	if opts.Force {
		handled, err := svc.Store.TryAtomicPurgeBucket(ctx, bkt.Name, opts.BypassGovernance)
		if err != nil {
			return mapBucketStorageError(err)
		}
		if handled {
			dropBucketVectorIndexes(ctx, svc, bkt)
			notifyBucketDeleted(svc, bkt.Name)
			return nil
		}
		if _, err := svc.Store.ReapExpiredMultipartUploads(ctx); err != nil {
			return mapBucketStorageError(err)
		}
		if err := abortAllBucketMultipartUploads(ctx, svc.Store, bkt.Name); err != nil {
			return mapBucketStorageError(err)
		}
		if err := deleteAllBucketObjects(ctx, svc.Store, bkt.Name, opts.BypassGovernance); err != nil {
			return mapBucketStorageError(err)
		}
	} else if svc.Vectors != nil {
		hasVectors, err := svc.Vectors.BucketHasVectors(ctx, bucketVectorRef(bkt))
		if err != nil {
			return fmt.Errorf("check bucket %q vector indexes: %w", bkt.Name, err)
		}
		if hasVectors {
			return mapBucketStorageError(storage.ErrBucketNotEmpty)
		}
	}

	if err := svc.Store.DeleteBucket(ctx, bkt.Name); err != nil {
		return mapBucketStorageError(err)
	}
	dropBucketVectorIndexes(ctx, svc, bkt)
	notifyBucketDeleted(svc, bkt.Name)
	return nil
}

func bucketVectorRef(bkt storage.Bucket) vectors.BucketRef {
	return vectors.BucketRef{
		ID:          bkt.ID,
		Name:        bkt.Name,
		StorageType: bkt.StorageType,
	}
}

func dropBucketVectorIndexes(ctx context.Context, svc *services.Services, bkt storage.Bucket) {
	if svc == nil || svc.Vectors == nil {
		return
	}
	if err := svc.Vectors.CleanupDeletedBucket(ctx, bucketVectorRef(bkt)); err != nil {
		logger := svc.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.ErrorContext(ctx, "drop bucket vector indexes after bucket deletion failed; orphaned persistent indexes will be pruned on restore reconciliation",
			"bucket", bkt.Name,
			"bucket_id", bkt.ID,
			"storage_type", string(bkt.StorageType),
			"error", err,
		)
	}
}

func abortAllBucketMultipartUploads(ctx context.Context, store *storage.Store, bucketName string) error {
	maxUploads := 1000
	var keyMarker, uploadIDMarker string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		page, err := store.ListMultipartUploads(ctx, storage.ListMultipartUploadsInput{
			Bucket:         bucketName,
			KeyMarker:      keyMarker,
			UploadIDMarker: uploadIDMarker,
			MaxUploads:     &maxUploads,
		})
		if err != nil {
			return err
		}
		for _, u := range page.Uploads {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := store.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
				Bucket:   bucketName,
				Key:      u.Key,
				UploadID: u.UploadID,
			}); err != nil && !errors.Is(err, storage.ErrNoSuchUpload) {
				return err
			}
		}
		if !page.IsTruncated || len(page.Uploads) == 0 {
			return nil
		}
		keyMarker = page.NextKeyMarker
		uploadIDMarker = page.NextUploadIDMarker
	}
}

func deleteAllBucketObjects(ctx context.Context, store *storage.Store, bucketName string, bypassGovernance bool) error {
	maxKeys := 1000
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Always list from the beginning: every entry returned on the page is deleted
		// below, so advancing a version-id-marker pointing to a just-deleted version
		// would skip remaining versions when a single key has > maxKeys versions.
		page, err := store.ListObjectVersions(ctx, storage.ListObjectVersionsInput{
			Bucket:  bucketName,
			MaxKeys: &maxKeys,
		})
		if err != nil {
			return err
		}
		totalEntries := len(page.Versions) + len(page.DeleteMarkers)
		if totalEntries == 0 {
			return nil
		}

		deletedAny := false
		for _, v := range page.Versions {
			if err := ctx.Err(); err != nil {
				return err
			}
			out, err := store.DeleteObject(ctx, storage.DeleteObjectInput{
				Bucket:                    bucketName,
				Key:                       v.Key,
				VersionID:                 v.VersionID,
				BypassGovernanceRetention: bypassGovernance,
			})
			if err != nil && !errors.Is(err, storage.ErrNoSuchKey) && !errors.Is(err, storage.ErrNoSuchVersion) {
				return err
			}
			if out.Deleted {
				deletedAny = true
			}
		}
		for _, dm := range page.DeleteMarkers {
			if err := ctx.Err(); err != nil {
				return err
			}
			out, err := store.DeleteObject(ctx, storage.DeleteObjectInput{
				Bucket:    bucketName,
				Key:       dm.Key,
				VersionID: dm.VersionID,
			})
			if err != nil && !errors.Is(err, storage.ErrNoSuchKey) && !errors.Is(err, storage.ErrNoSuchVersion) {
				return err
			}
			if out.Deleted {
				deletedAny = true
			}
		}
		if !deletedAny {
			return fmt.Errorf("force-delete bucket %q made no progress deleting %d remaining object versions", bucketName, totalEntries)
		}
	}
}

func loadUserBucketGrantMap(ctx context.Context, user *models.User) (map[int64]map[models.GrantPermission]bool, error) {
	if user == nil || (user.Role != models.RoleMember && user.Role != models.RoleAuditor) {
		return nil, nil
	}

	grants, err := model.Query[models.BucketGrant]().
		WhereEq("user_id", user.ID).
		Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("load user grants: %w", err)
	}

	grantMap := make(map[int64]map[models.GrantPermission]bool, len(grants))
	for _, g := range grants {
		permSet := make(map[models.GrantPermission]bool, len(g.Permissions.V))
		for _, p := range g.Permissions.V {
			if p.Valid() {
				permSet[p] = true
			}
		}
		grantMap[g.BucketID] = permSet
	}
	return grantMap, nil
}

func filterVisibleBuckets(ctx context.Context, user *models.User, all []storage.Bucket) ([]storage.Bucket, map[int64]map[models.GrantPermission]bool, error) {
	if len(all) == 0 {
		return []storage.Bucket{}, nil, nil
	}

	grantMap, err := loadUserBucketGrantMap(ctx, user)
	if err != nil {
		return nil, nil, fmt.Errorf("list buckets: %w", err)
	}

	switch user.Role {
	case models.RoleAdmin, models.RoleAuditor:
		return all, grantMap, nil
	case models.RoleMember:
		visible := make([]storage.Bucket, 0, len(all))
		for _, b := range all {
			_, granted := grantMap[b.ID]
			if (b.OwnerID != nil && *b.OwnerID == user.ID) || granted {
				visible = append(visible, b)
			}
		}
		return visible, grantMap, nil
	default:
		return []storage.Bucket{}, grantMap, nil
	}
}

func resolveBucketCallerAccess(ctx context.Context, user *models.User, b storage.Bucket) (BucketCallerAccess, error) {
	if user == nil || user.Role == models.RoleAdmin {
		return computeBucketCallerAccess(user, b, nil), nil
	}
	if user.Role == models.RoleMember && b.OwnerID != nil && *b.OwnerID == user.ID {
		return computeBucketCallerAccess(user, b, nil), nil
	}
	if user.Role != models.RoleMember && user.Role != models.RoleAuditor {
		return computeBucketCallerAccess(user, b, nil), nil
	}

	grant, err := model.Query[models.BucketGrant]().
		WhereEq("bucket_id", b.ID).
		WhereEq("user_id", user.ID).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return computeBucketCallerAccess(user, b, nil), nil
		}
		return BucketCallerAccess{}, fmt.Errorf("lookup bucket grant: %w", err)
	}

	permSet := make(map[models.GrantPermission]bool, len(grant.Permissions.V))
	for _, p := range grant.Permissions.V {
		if p.Valid() {
			permSet[p] = true
		}
	}
	return computeBucketCallerAccess(user, b, permSet), nil
}

func computeBucketCallerAccess(user *models.User, b storage.Bucket, grantedPerms map[models.GrantPermission]bool) BucketCallerAccess {
	if user == nil {
		return BucketCallerAccess{Permissions: []models.GrantPermission{}}
	}

	switch user.Role {
	case models.RoleAdmin:
		return BucketCallerAccess{
			Role:          "admin",
			Permissions:   models.AllGrantPermissions(),
			ViewConfig:    true,
			ManageConfig:  true,
			ManageGrants:  true,
			ManageVectors: true,
			RaiseQuota:    true,
			TransferOwner: true,
			Scan:          true,
			Delete:        true,
		}
	case models.RoleMember:
		if b.OwnerID != nil && *b.OwnerID == user.ID {
			return BucketCallerAccess{
				Role:          "owner",
				Permissions:   models.AllGrantPermissions(),
				ViewConfig:    true,
				ManageConfig:  true,
				ManageGrants:  true,
				ManageVectors: true,
				RaiseQuota:    false,
				TransferOwner: false,
				Scan:          true,
				Delete:        true,
			}
		}
		return BucketCallerAccess{
			Role:          "collaborator",
			Permissions:   canonicalGrantPermissions(grantedPerms),
			ViewConfig:    false,
			ManageConfig:  false,
			ManageGrants:  false,
			ManageVectors: grantedPerms[models.PermManage],
			RaiseQuota:    false,
			TransferOwner: false,
			Scan:          false,
			Delete:        false,
		}
	case models.RoleAuditor:
		return BucketCallerAccess{
			Role:          "auditor",
			Permissions:   canonicalGrantPermissions(grantedPerms),
			ViewConfig:    true,
			ManageConfig:  false,
			ManageGrants:  false,
			ManageVectors: grantedPerms[models.PermManage],
			RaiseQuota:    false,
			TransferOwner: false,
			Scan:          false,
			Delete:        false,
		}
	default:
		return BucketCallerAccess{Permissions: []models.GrantPermission{}}
	}
}

func canonicalGrantPermissions(permSet map[models.GrantPermission]bool) []models.GrantPermission {
	out := make([]models.GrantPermission, 0, len(permSet))
	for _, p := range models.AllGrantPermissions() {
		if permSet[p] {
			out = append(out, p)
		}
	}
	return out
}

func buildCreateBucketInput(ctx context.Context, svc *services.Services, in CreateBucketInput) (storage.CreateBucketInput, error) {
	if !naming.ValidBucketName(in.Name) {
		return storage.CreateBucketInput{}, invalidField("name", "The bucket name is invalid or reserved.")
	}

	storageType := svc.Storage.DefaultBucketType
	if !storageType.Valid() {
		storageType = storage.StorageCAS
	}
	if in.StorageType != nil && *in.StorageType != "" {
		if !in.StorageType.Valid() {
			return storage.CreateBucketInput{}, invalidField("storage_type", "The selected storage_type is invalid.")
		}
		storageType = *in.StorageType
	}

	if in.ObjectLockEnabled && storageType == storage.StorageFiletree {
		return storage.CreateBucketInput{}, invalidField("object_lock_enabled", "Object Lock is not supported for filetree buckets.")
	}

	anonAccess := storage.AccessPrivate
	if in.AnonymousAccess != nil && *in.AnonymousAccess != "" {
		if !in.AnonymousAccess.Valid() {
			return storage.CreateBucketInput{}, invalidField("anonymous_access", "The selected anonymous_access is invalid.")
		}
		anonAccess = *in.AnonymousAccess
	}

	var defaultPAB *storage.PublicAccessBlock
	if svc.Security.DefaultBlockPublicAccess {
		if anonAccess != storage.AccessPrivate {
			return storage.CreateBucketInput{}, auth.Deny("Public bucket access is blocked by the server's default Public Access Block policy.")
		}
		defaultPAB = storage.BlockAllPublicAccess()
	}

	var corsRules string
	if len(in.CORSRules) > 0 {
		encoded, err := storage.EncodeCORSRulesJSON(in.CORSRules)
		if err != nil {
			return storage.CreateBucketInput{}, invalidField("cors_rules", err.Error())
		}
		corsRules = encoded
	}

	maxBytes, err := resolveBucketQuotaValue(ctx, "max_bytes", svc.Storage.DefaultBucketMaxBytes, in.SetMaxBytes, in.MaxBytes)
	if err != nil {
		return storage.CreateBucketInput{}, err
	}
	maxObjects, err := resolveBucketQuotaValue(ctx, "max_objects", svc.Storage.DefaultBucketMaxObjects, in.SetMaxObjects, in.MaxObjects)
	if err != nil {
		return storage.CreateBucketInput{}, err
	}

	return storage.CreateBucketInput{
		Name:              in.Name,
		StorageType:       storageType,
		AnonymousAccess:   anonAccess,
		CORSRules:         corsRules,
		ObjectLockEnabled: in.ObjectLockEnabled,
		PublicAccessBlock: defaultPAB,
		MaxBytes:          maxBytes,
		MaxObjects:        maxObjects,
	}, nil
}

func buildUpdateBucketInput(ctx context.Context, current storage.Bucket, in UpdateBucketInput) (storage.UpdateBucketInput, bool, error) {
	out := storage.UpdateBucketInput{Name: current.Name}
	changed := false

	if in.SetAnonymousAccess {
		if !in.AnonymousAccess.Valid() {
			return storage.UpdateBucketInput{}, false, invalidField("anonymous_access", "The selected anonymous_access is invalid.")
		}
		if in.AnonymousAccess != storage.AccessPrivate && current.PublicAccessBlock.BlocksPublicPolicy() {
			return storage.UpdateBucketInput{}, false, auth.Deny("Public bucket access is blocked by the bucket's Public Access Block configuration.")
		}
		out.AnonymousAccess = new(in.AnonymousAccess)
		changed = true
	}

	if in.SetCORSRules {
		if len(in.CORSRules) == 0 {
			out.CORSRules = new("")
		} else {
			encoded, err := storage.EncodeCORSRulesJSON(in.CORSRules)
			if err != nil {
				return storage.UpdateBucketInput{}, false, invalidField("cors_rules", err.Error())
			}
			out.CORSRules = new(encoded)
		}
		changed = true
	}

	if in.SetMaxBytes {
		val, err := resolveBucketQuotaValue(ctx, "max_bytes", current.MaxBytes, true, in.MaxBytes)
		if err != nil {
			return storage.UpdateBucketInput{}, false, err
		}
		out.MaxBytes = new(val)
		changed = true
	}

	if in.SetMaxObjects {
		val, err := resolveBucketQuotaValue(ctx, "max_objects", current.MaxObjects, true, in.MaxObjects)
		if err != nil {
			return storage.UpdateBucketInput{}, false, err
		}
		out.MaxObjects = new(val)
		changed = true
	}

	if in.SetOwner {
		out.SetOwnerID = true
		if in.Owner != nil && *in.Owner != "" {
			target, err := findUserByUsername(ctx, *in.Owner)
			if err != nil {
				return storage.UpdateBucketInput{}, false, err
			}
			out.OwnerID = new(target.ID)
		}
		changed = true
	}

	return out, changed, nil
}

func resolveBucketQuotaValue(ctx context.Context, field string, currentLimit int64, set bool, requested int64) (int64, error) {
	if !set {
		return currentLimit, nil
	}
	if requested < 0 {
		return 0, invalidField(field, fmt.Sprintf("The %s field must be at least 0.", field))
	}
	if err := auth.Authorize(ctx, models.ModifyBucketQuota(currentLimit, requested)); err != nil {
		return 0, err
	}
	return requested, nil
}

func resolveBucketOwnerForCreate(ctx context.Context, targetUsername string) (models.User, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return models.User{}, auth.ErrUnauthenticated
	}
	if targetUsername == "" || targetUsername == currentUser.Username {
		return *currentUser, nil
	}
	return findUserByUsername(ctx, targetUsername)
}

func requireStorageServices(ctx context.Context) (*services.Services, error) {
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		return nil, errors.New("storage store is not configured")
	}
	return svc, nil
}

func findBucketByName(ctx context.Context, name string) (storage.Bucket, error) {
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return storage.Bucket{}, err
	}
	bkt, err := svc.Store.GetBucket(ctx, name)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchBucket) || errors.Is(err, storage.ErrInvalidBucketName) {
			return storage.Bucket{}, notFoundErr("Bucket not found.")
		}
		return storage.Bucket{}, fmt.Errorf("lookup bucket %q: %w", name, err)
	}
	return bkt, nil
}

func mapBucketStorageError(err error) error {
	switch {
	case errors.Is(err, storage.ErrBucketAlreadyExists):
		return conflictErr("Bucket already exists.")
	case errors.Is(err, storage.ErrBucketNotEmpty):
		return conflictErr("Bucket is not empty.")
	case errors.Is(err, storage.ErrObjectLocked):
		return conflictErr("Bucket contains locked object versions that cannot be deleted.")
	case errors.Is(err, storage.ErrPublicPolicyBlocked):
		return auth.Deny("Public bucket access is blocked by the bucket's Public Access Block configuration.")
	case errors.Is(err, storage.ErrInvalidBucketState):
		return conflictErr(err.Error())
	case errors.Is(err, storage.ErrNoSuchBucket):
		return notFoundErr("Bucket not found.")
	case errors.Is(err, storage.ErrInvalidBucketName):
		return invalidField("name", "The bucket name is invalid or reserved.")
	case errors.Is(err, storage.ErrInvalidStorageType):
		return invalidField("storage_type", "The selected storage_type is invalid.")
	default:
		return err
	}
}

func loadBucketOwnerUsernames(ctx context.Context, buckets []storage.Bucket) (map[int64]string, error) {
	ids := make([]int64, 0, len(buckets))
	seen := make(map[int64]bool, len(buckets))
	for _, b := range buckets {
		if b.OwnerID != nil && !seen[*b.OwnerID] {
			seen[*b.OwnerID] = true
			ids = append(ids, *b.OwnerID)
		}
	}
	return loadUsernamesByIDs(ctx, ids)
}

func loadUsernamesByIDs(ctx context.Context, ids []int64) (map[int64]string, error) {
	out := make(map[int64]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}

	users, err := model.Query[models.User]().
		WhereIn("id", ids).
		Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("lookup usernames: %w", err)
	}
	for _, u := range users {
		out[u.ID] = u.Username
	}
	return out, nil
}

func resolveOwnerUsername(ctx context.Context, ownerID *int64) (*string, error) {
	if ownerID == nil {
		return nil, nil
	}
	names, err := loadUsernamesByIDs(ctx, []int64{*ownerID})
	if err != nil {
		return nil, err
	}
	if name, ok := names[*ownerID]; ok {
		return new(name), nil
	}
	return nil, nil
}

func bucketToView(ctx context.Context, b storage.Bucket, ownerName *string, callerAccess BucketCallerAccess) Bucket {
	corsRules, err := storage.DecodeCORSRulesJSON(b.CORSRules)
	if err != nil {
		logger := slog.Default()
		if svc := services.From(ctx); svc != nil && svc.Logger != nil {
			logger = svc.Logger
		}
		logger.WarnContext(ctx, "corrupt stored bucket cors_rules JSON; returning empty rules", "bucket", b.Name, "error", err)
		corsRules = []storage.CORSRule{}
	} else if corsRules == nil {
		corsRules = []storage.CORSRule{}
	}
	versioningStatus := b.VersioningStatus
	if versioningStatus == "" {
		versioningStatus = storage.VersioningUnversioned
	}
	if callerAccess.Permissions == nil {
		callerAccess.Permissions = []models.GrantPermission{}
	}
	return Bucket{
		Name:              b.Name,
		StorageType:       b.StorageType,
		OwnerID:           b.OwnerID,
		Owner:             ownerName,
		AnonymousAccess:   b.AnonymousAccess,
		CORSRules:         corsRules,
		VersioningStatus:  string(versioningStatus),
		ObjectLockEnabled: b.ObjectLockEnabled,
		MaxBytes:          b.MaxBytes,
		MaxObjects:        b.MaxObjects,
		LogicalBytes:      b.LogicalBytes,
		ObjectCount:       b.ObjectCount,
		DirtyScan:         b.DirtyScan,
		CallerAccess:      callerAccess,
		CreatedAt:         b.CreatedAt,
		UpdatedAt:         b.UpdatedAt,
	}
}

func notifyBucketDeleted(svc any, bucketName string) {
	if s, ok := svc.(*services.Services); ok {
		s.NotifyBucketDeleted(bucketName)
		return
	}
	if pruner, ok := svc.(BucketMetricsPruner); ok {
		pruner.PruneBucketMetrics(bucketName)
	}
}
