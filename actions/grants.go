package actions

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

// BucketGrant is the Control-Plane JSON representation of a bucket_grants row.
type BucketGrant struct {
	Bucket      string                   `json:"bucket"`
	UserID      int64                    `json:"user_id"`
	Username    string                   `json:"username"`
	Permissions []models.GrantPermission `json:"permissions"`
	CreatedByID *int64                   `json:"created_by_id"`
	CreatedAt   time.Time                `json:"created_at"`
	UpdatedAt   time.Time                `json:"updated_at"`
}

// UpsertBucketGrantInput carries permissions for PUT /buckets/{bucket}/grants/{user}.
type UpsertBucketGrantInput struct {
	Permissions []models.GrantPermission
}

type bucketOwnerRow struct {
	ID      int64  `db:"id"`
	OwnerID *int64 `db:"owner_id"`
}

// ListBucketGrants returns all collaboration grants on bucketName ordered by
// username ASC for admin, auditor, and owning-member callers.
func ListBucketGrants(ctx context.Context, bucketName string) ([]BucketGrant, error) {
	if models.CurrentUser(ctx) == nil {
		return nil, auth.ErrUnauthenticated
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return nil, err
	}
	if err := auth.Authorize(ctx, models.ViewBucketGrants(&bkt)); err != nil {
		return nil, err
	}

	rows, err := model.Query[models.BucketGrant]().
		WhereEq("bucket_id", bkt.ID).
		Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("list bucket grants: %w", err)
	}
	if len(rows) == 0 {
		return []BucketGrant{}, nil
	}

	userIDs := make([]int64, 0, len(rows))
	for _, r := range rows {
		userIDs = append(userIDs, r.UserID)
	}
	usernames, err := loadUsernamesByIDs(ctx, userIDs)
	if err != nil {
		return nil, err
	}

	out := make([]BucketGrant, 0, len(rows))
	for _, r := range rows {
		out = append(out, bucketGrantToView(bkt.Name, usernames[r.UserID], r))
	}
	slices.SortFunc(out, func(a, b BucketGrant) int {
		if c := cmp.Compare(a.Username, b.Username); c != 0 {
			return c
		}
		return cmp.Compare(a.UserID, b.UserID)
	})
	return out, nil
}

// ListBucketGrantsPage returns a cursor-paginated page of grants on bucketName
// ordered by (username ASC, user_id ASC).
func ListBucketGrantsPage(ctx context.Context, bucketName string, q PageQuery) (Page[BucketGrant], error) {
	all, err := ListBucketGrants(ctx, bucketName)
	if err != nil {
		return Page[BucketGrant]{}, err
	}

	page, err := parseScopedPageQuery(q, "bucket_grants", bucketName)
	if err != nil {
		return Page[BucketGrant]{}, err
	}
	if page.HasCursor {
		if err := validateCompositeStringIDCursor(page.Cursor); err != nil {
			return Page[BucketGrant]{}, err
		}
	}

	return paginateOrderedSlice(
		all,
		page.Limit,
		page.HasCursor,
		func(g BucketGrant) bool {
			if g.Username != page.Cursor.K {
				return g.Username > page.Cursor.K
			}
			return g.UserID > page.Cursor.I
		},
		func(g BucketGrant) pageCursor {
			return pageCursor{R: "bucket_grants", S: bucketName, K: g.Username, I: g.UserID}
		},
	), nil
}

// UpsertBucketGrant creates or replaces targetUsername's grant permissions on
// bucketName under sqlitex.WriterGate. Only admins and the bucket owner may
// invoke it; collaborators holding manage grants receive 403 Forbidden.
func UpsertBucketGrant(ctx context.Context, bucketName, targetUsername string, in UpsertBucketGrantInput) (BucketGrant, error) {
	actor := models.CurrentUser(ctx)
	if actor == nil {
		return BucketGrant{}, auth.ErrUnauthenticated
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketGrant{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketGrants(&bkt)); err != nil {
		return BucketGrant{}, err
	}

	perms, err := normalizeGrantPermissions(in.Permissions)
	if err != nil {
		return BucketGrant{}, err
	}

	targetUser, err := findUserByUsername(ctx, targetUsername)
	if err != nil {
		return BucketGrant{}, err
	}

	saved, err := sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.BucketGrant, error) {
		return upsertBucketGrantTx(txCtx, bkt.Name, actor.ID, targetUser.ID, perms)
	})
	if err != nil {
		return BucketGrant{}, err
	}

	return bucketGrantToView(bkt.Name, targetUser.Username, saved), nil
}

// DeleteBucketGrant revokes targetUsername's grant on bucketName under
// sqlitex.WriterGate. Only admins and the bucket owner may invoke it.
func DeleteBucketGrant(ctx context.Context, bucketName, targetUsername string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	if err := auth.Authorize(ctx, models.ManageBucketGrants(&bkt)); err != nil {
		return err
	}

	targetUser, err := findUserByUsername(ctx, targetUsername)
	if err != nil {
		return err
	}

	return writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		ownerRow, err := authorizeBucketGrantTx(txCtx, bkt.Name)
		if err != nil {
			return err
		}

		deleted, err := db.Table("bucket_grants").
			Where("bucket_id", "=", ownerRow.ID).
			Where("user_id", "=", targetUser.ID).
			Delete(txCtx)
		if err != nil {
			return err
		}
		if deleted == 0 {
			return notFoundErr("Bucket grant not found.")
		}
		return nil
	})
}

func upsertBucketGrantTx(
	txCtx context.Context,
	bucketName string,
	actorID, targetUserID int64,
	perms []models.GrantPermission,
) (models.BucketGrant, error) {
	ownerRow, err := authorizeBucketGrantTx(txCtx, bucketName)
	if err != nil {
		return models.BucketGrant{}, err
	}

	if _, err := model.Find[models.User](txCtx, targetUserID); err != nil {
		if db.IsNotFound(err) {
			return models.BucketGrant{}, notFoundErr("User not found.")
		}
		return models.BucketGrant{}, err
	}

	existing, err := model.Query[models.BucketGrant]().
		WhereEq("bucket_id", ownerRow.ID).
		WhereEq("user_id", targetUserID).
		First(txCtx)
	if err == nil {
		if _, uErr := db.Table("bucket_grants").
			Where("id", "=", existing.ID).
			Update(txCtx, db.Values{
				"permissions": db.NewJSON(perms),
				"updated_at":  date.Now(txCtx),
			}); uErr != nil {
			return models.BucketGrant{}, uErr
		}
		return model.Find[models.BucketGrant](txCtx, existing.ID)
	}
	if !db.IsNotFound(err) {
		return models.BucketGrant{}, err
	}

	grant := models.BucketGrant{
		BucketID:    ownerRow.ID,
		UserID:      targetUserID,
		Permissions: db.NewJSON(perms),
		CreatedByID: new(actorID),
	}
	if err := model.Create(txCtx, &grant); err != nil {
		return models.BucketGrant{}, err
	}
	return grant, nil
}

func authorizeBucketGrantTx(txCtx context.Context, bucketName string) (bucketOwnerRow, error) {
	row, err := db.SelectOne[bucketOwnerRow](
		txCtx,
		"SELECT id, owner_id FROM buckets WHERE name = ?",
		bucketName,
	)
	if err != nil {
		if db.IsNotFound(err) {
			return bucketOwnerRow{}, notFoundErr("Bucket not found.")
		}
		return bucketOwnerRow{}, err
	}

	bkt := storage.Bucket{ID: row.ID, Name: bucketName, OwnerID: row.OwnerID}
	if err := auth.Authorize(txCtx, models.ManageBucketGrants(&bkt)); err != nil {
		return bucketOwnerRow{}, err
	}
	return row, nil
}

func normalizeGrantPermissions(raw []models.GrantPermission) ([]models.GrantPermission, error) {
	if len(raw) == 0 {
		return nil, invalidField("permissions", "The permissions field must contain at least one permission.")
	}
	out := make([]models.GrantPermission, 0, len(raw))
	for _, p := range raw {
		if !p.Valid() {
			return nil, invalidField("permissions", fmt.Sprintf("The permission %q is invalid.", p))
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func bucketGrantToView(bucketName, username string, g models.BucketGrant) BucketGrant {
	perms := g.Permissions.V
	if perms == nil {
		perms = []models.GrantPermission{}
	}
	return BucketGrant{
		Bucket:      bucketName,
		UserID:      g.UserID,
		Username:    username,
		Permissions: perms,
		CreatedByID: g.CreatedByID,
		CreatedAt:   g.CreatedAt,
		UpdatedAt:   g.UpdatedAt,
	}
}
