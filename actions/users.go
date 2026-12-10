package actions

import (
	"context"
	"fmt"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/models"
)

// CreateUserInput carries fields for POST /users.
type CreateUserInput struct {
	Username string
	Kind     models.PrincipalKind
	Role     models.Role
	Password string
}

// UpdateUserInput carries mutable fields for PATCH /users/{user}.
type UpdateUserInput struct {
	SetRole     bool
	Role        models.Role
	SetPassword bool
	Password    string
	SetDisabled bool
	Disabled    bool
}

// ListUsers returns all principals ordered by username ASC for admin/auditor callers.
func ListUsers(ctx context.Context) ([]models.User, error) {
	if err := auth.Authorize(ctx, models.ViewAnyUser()); err != nil {
		return nil, err
	}

	users, err := model.Query[models.User]().
		OrderBy("username").
		Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	if users == nil {
		users = []models.User{}
	}
	return users, nil
}

// ListUsersPage returns a cursor-paginated page of principals ordered by username ASC.
func ListUsersPage(ctx context.Context, q PageQuery) (Page[models.User], error) {
	if err := auth.Authorize(ctx, models.ViewAnyUser()); err != nil {
		return Page[models.User]{}, err
	}

	page, err := parsePageQuery(q, "users")
	if err != nil {
		return Page[models.User]{}, err
	}
	if page.HasCursor {
		if err := validateStringKeyCursor(page.Cursor); err != nil {
			return Page[models.User]{}, err
		}
	}

	query := model.Query[models.User]()
	if page.HasCursor {
		query = query.WhereGt("username", page.Cursor.K)
	}
	rows, err := query.OrderBy("username").Limit(page.Limit + 1).Get(ctx)
	if err != nil {
		return Page[models.User]{}, fmt.Errorf("list users: %w", err)
	}

	var nextCursor string
	if len(rows) > page.Limit {
		rows = rows[:page.Limit]
		nextCursor = encodeCursor(pageCursor{R: "users", K: rows[len(rows)-1].Username})
	}
	return NewPage(rows, nextCursor), nil
}

// GetUser retrieves a principal by username for admin, auditor, or self.
func GetUser(ctx context.Context, username string) (models.User, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return models.User{}, auth.ErrUnauthenticated
	}
	if currentUser.Role == models.RoleMember && currentUser.Username != username {
		return models.User{}, auth.Authorize(ctx, models.ViewUser(nil))
	}

	target, err := findUserByUsername(ctx, username)
	if err != nil {
		return models.User{}, err
	}
	if err := auth.Authorize(ctx, models.ViewUser(&target)); err != nil {
		return models.User{}, err
	}
	return target, nil
}

// CreateUser creates a human or service principal (admin-only).
func CreateUser(ctx context.Context, in CreateUserInput) (models.User, error) {
	if err := auth.Authorize(ctx, models.CreateUser()); err != nil {
		return models.User{}, err
	}
	if err := validateCreateUserInput(in); err != nil {
		return models.User{}, err
	}

	exists, err := model.Query[models.User]().
		WhereEq("username", in.Username).
		Exists(ctx)
	if err != nil {
		return models.User{}, fmt.Errorf("create user: check uniqueness: %w", err)
	}
	if exists {
		return models.User{}, conflictErr("The username has already been taken.")
	}

	var passwordPtr *string
	if in.Kind == models.KindHuman {
		hashed, hErr := hashPasswordOutsideGate(ctx, in.Password)
		if hErr != nil {
			return models.User{}, hErr
		}
		passwordPtr = &hashed
	}

	var createdByID *int64
	if actor := models.CurrentUser(ctx); actor != nil {
		createdByID = new(actor.ID)
	}

	return sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.User, error) {
		user := models.User{
			Username:    in.Username,
			Kind:        in.Kind,
			Role:        in.Role,
			Password:    passwordPtr,
			CreatedByID: createdByID,
		}
		if err := model.Create(txCtx, &user); err != nil {
			return models.User{}, mapUniqueConflict(err, "The username has already been taken.")
		}
		return user, nil
	})
}

func validateCreateUserInput(in CreateUserInput) error {
	if !naming.ValidResourceSlug(in.Username) {
		return invalidField("username", "The username format is invalid.")
	}
	if !in.Kind.Valid() {
		return invalidField("kind", "The selected kind is invalid.")
	}
	if !in.Role.Valid() {
		return invalidField("role", "The selected role is invalid.")
	}

	switch in.Kind {
	case models.KindHuman:
		if in.Password == "" {
			return invalidField("password", "The password field is required.")
		}
		if len(in.Password) < 8 {
			return invalidField("password", "The password field must be at least 8 characters.")
		}
	case models.KindService:
		if in.Password != "" {
			return invalidField("password", "Service principals cannot have a password.")
		}
	default:
		return invalidField("kind", "The selected kind is invalid.")
	}
	return nil
}

// UpdateUser updates role, password, and/or disabled state with atomic last-human-admin protection.
func UpdateUser(ctx context.Context, username string, in UpdateUserInput) (models.User, error) {
	if err := authorizeUpdateUserCaller(ctx, username, in); err != nil {
		return models.User{}, err
	}

	target, err := findUserByUsername(ctx, username)
	if err != nil {
		return models.User{}, err
	}
	if err := auth.Authorize(ctx, models.UpdateUser(&target)); err != nil {
		return models.User{}, err
	}

	hashedPassword, err := prepareUpdateUserPassword(ctx, &target, in)
	if err != nil {
		return models.User{}, err
	}
	if in.SetRole && !in.Role.Valid() {
		return models.User{}, invalidField("role", "The selected role is invalid.")
	}

	return sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.User, error) {
		return applyUserUpdateTx(txCtx, username, in, hashedPassword)
	})
}

func authorizeUpdateUserCaller(ctx context.Context, username string, in UpdateUserInput) error {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return auth.ErrUnauthenticated
	}
	if currentUser.Role == models.RoleAdmin {
		return nil
	}
	if in.SetRole || in.SetDisabled {
		return auth.Authorize(ctx, models.UpdateUserRoleOrDisabled())
	}
	if currentUser.Username != username {
		return auth.Authorize(ctx, models.UpdateUser(nil))
	}
	return nil
}

func prepareUpdateUserPassword(ctx context.Context, target *models.User, in UpdateUserInput) (*string, error) {
	if !in.SetPassword {
		return nil, nil
	}
	if target.Kind == models.KindService {
		return nil, invalidField("password", "Service principals cannot have a password.")
	}
	if len(in.Password) < 8 {
		return nil, invalidField("password", "The password field must be at least 8 characters.")
	}
	hashed, err := hashPasswordOutsideGate(ctx, in.Password)
	if err != nil {
		return nil, err
	}
	return &hashed, nil
}

func applyUserUpdateTx(txCtx context.Context, username string, in UpdateUserInput, hashedPassword *string) (models.User, error) {
	current, err := findUserByUsername(txCtx, username)
	if err != nil {
		return models.User{}, err
	}
	if in.SetPassword && current.Kind == models.KindService {
		return models.User{}, invalidField("password", "Service principals cannot have a password.")
	}

	newRole := current.Role
	if in.SetRole {
		newRole = in.Role
	}
	newDisabled := current.DisabledAt != nil
	if in.SetDisabled {
		newDisabled = in.Disabled
	}

	if current.IsHumanAdmin() && (newRole != models.RoleAdmin || newDisabled) {
		humanAdmins, cErr := countEnabledHumanAdmins(txCtx)
		if cErr != nil {
			return models.User{}, cErr
		}
		if humanAdmins <= 1 {
			return models.User{}, conflictErr("Cannot demote or disable the last enabled human admin.")
		}
	}

	now := date.Now(txCtx)
	values := buildUserUpdateValues(current, in, hashedPassword, now)
	if len(values) == 0 {
		return current, nil
	}

	values["updated_at"] = now
	if _, err := db.Table("users").
		Where("id", "=", current.ID).
		Update(txCtx, values); err != nil {
		return models.User{}, err
	}

	return model.Find[models.User](txCtx, current.ID)
}

func buildUserUpdateValues(current models.User, in UpdateUserInput, hashedPassword *string, now any) db.Values {
	values := db.Values{}
	if in.SetRole {
		values["role"] = string(in.Role)
	}
	if hashedPassword != nil {
		values["password"] = *hashedPassword
	}
	if in.SetDisabled {
		if in.Disabled {
			if current.DisabledAt == nil {
				values["disabled_at"] = now
			}
		} else if current.DisabledAt != nil {
			values["disabled_at"] = nil
		}
	}
	return values
}

// DeleteUser removes a principal (admin-only), enforcing atomic last-human-admin
// and bucket-ownership conflict checks.
func DeleteUser(ctx context.Context, username string) error {
	if err := auth.Authorize(ctx, models.DeleteUser(nil)); err != nil {
		return err
	}

	return writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		target, err := findUserByUsername(txCtx, username)
		if err != nil {
			return err
		}
		if err := auth.Authorize(txCtx, models.DeleteUser(&target)); err != nil {
			return err
		}

		if target.IsHumanAdmin() {
			humanAdmins, cErr := countEnabledHumanAdmins(txCtx)
			if cErr != nil {
				return cErr
			}
			if humanAdmins <= 1 {
				return conflictErr("Cannot delete the last enabled human admin.")
			}
		}

		ownedBuckets, err := db.SelectOne[int](txCtx, "SELECT COUNT(*) FROM buckets WHERE owner_id = ?", target.ID)
		if err != nil {
			return err
		}
		if ownedBuckets > 0 {
			return conflictErr("Cannot delete user who still owns buckets.")
		}

		deleted, err := db.Table("users").Where("id", "=", target.ID).Delete(txCtx)
		if err != nil {
			if db.FailureOf(err) == db.ForeignKeyViolation {
				return conflictErr("Cannot delete user who still owns buckets.")
			}
			return err
		}
		if deleted == 0 {
			return notFoundErr("User not found.")
		}
		return nil
	})
}

func countEnabledHumanAdmins(ctx context.Context) (int, error) {
	return db.SelectOne[int](
		ctx,
		"SELECT COUNT(*) FROM users WHERE kind = ? AND role = ? AND disabled_at IS NULL",
		string(models.KindHuman),
		string(models.RoleAdmin),
	)
}
