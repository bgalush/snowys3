package actions

import (
	"context"
	"fmt"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/models"
)

// CreateTokenInput describes a request to mint a new Control-Plane API token.
type CreateTokenInput struct {
	Name      string
	ExpiresAt *time.Time
	User      string
}

// CreateTokenResult returns the one-time raw token string and persisted token metadata.
type CreateTokenResult struct {
	Token     string          `json:"token"`
	TokenInfo models.APIToken `json:"token_info"`
}

// UpdateTokenInput describes mutable fields for PATCH /auth/tokens/{token}.
type UpdateTokenInput struct {
	SetName      bool
	Name         string
	SetExpiresAt bool
	ExpiresAt    *time.Time
}

// ListTokens lists API tokens for the current user or (for admins) targetUsername.
func ListTokens(ctx context.Context, targetUsername string) ([]models.APIToken, error) {
	targetUser, err := resolveTokenTargetUser(ctx, targetUsername, models.ViewTokensForUser)
	if err != nil {
		return nil, err
	}

	tokens, err := model.Query[models.APIToken]().
		WhereEq("user_id", targetUser.ID).
		OrderBy("id").
		Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	if tokens == nil {
		tokens = []models.APIToken{}
	}
	return tokens, nil
}

// ListTokensPage returns a cursor-paginated page of API tokens ordered by id ASC.
func ListTokensPage(ctx context.Context, targetUsername string, q PageQuery) (Page[models.APIToken], error) {
	targetUser, err := resolveTokenTargetUser(ctx, targetUsername, models.ViewTokensForUser)
	if err != nil {
		return Page[models.APIToken]{}, err
	}

	cursorScope := fmt.Sprintf("u:%d", targetUser.ID)
	page, err := parseScopedPageQuery(q, "tokens", cursorScope)
	if err != nil {
		return Page[models.APIToken]{}, err
	}
	if page.HasCursor {
		if err := validateIntIDCursor(page.Cursor); err != nil {
			return Page[models.APIToken]{}, err
		}
	}

	query := model.Query[models.APIToken]().WhereEq("user_id", targetUser.ID)
	if page.HasCursor {
		query = query.WhereGt("id", page.Cursor.I)
	}
	rows, err := query.OrderBy("id").Limit(page.Limit + 1).Get(ctx)
	if err != nil {
		return Page[models.APIToken]{}, fmt.Errorf("list tokens: %w", err)
	}

	var nextCursor string
	if len(rows) > page.Limit {
		rows = rows[:page.Limit]
		nextCursor = encodeCursor(pageCursor{R: "tokens", S: cursorScope, I: rows[len(rows)-1].ID})
	}
	return NewPage(rows, nextCursor), nil
}

// GetToken retrieves a single API token by token_id first, falling back to (targetUser.ID, name).
// Allowed for admins or the owning principal (never exposes raw secret or hash).
func GetToken(ctx context.Context, tokenParam, targetUsername string) (models.APIToken, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return models.APIToken{}, auth.ErrUnauthenticated
	}

	tok, err := model.Query[models.APIToken]().
		WhereEq("token_id", tokenParam).
		First(ctx)
	if err == nil {
		if authErr := auth.Authorize(ctx, models.ViewToken(&tok)); authErr != nil {
			return models.APIToken{}, authErr
		}
		if targetUsername != "" {
			owner, oErr := model.Find[models.User](ctx, tok.UserID)
			if oErr != nil {
				if db.IsNotFound(oErr) {
					return models.APIToken{}, notFoundErr("API token not found.")
				}
				return models.APIToken{}, oErr
			}
			if owner.Username != targetUsername {
				return models.APIToken{}, notFoundErr("API token not found.")
			}
		}
		return tok, nil
	}
	if !db.IsNotFound(err) {
		return models.APIToken{}, fmt.Errorf("get token: lookup token_id: %w", err)
	}

	targetUser, err := resolveTokenTargetUser(ctx, targetUsername, models.ViewTokensForUser)
	if err != nil {
		return models.APIToken{}, err
	}

	tok, err = model.Query[models.APIToken]().
		WhereEq("user_id", targetUser.ID).
		WhereEq("name", tokenParam).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return models.APIToken{}, notFoundErr("API token not found.")
		}
		return models.APIToken{}, fmt.Errorf("get token: lookup by name: %w", err)
	}
	if err := auth.Authorize(ctx, models.ViewToken(&tok)); err != nil {
		return models.APIToken{}, err
	}
	return tok, nil
}

// CreateToken creates a new Control-Plane Bearer API token for target user (or self).
func CreateToken(ctx context.Context, in CreateTokenInput) (CreateTokenResult, error) {
	targetUser, err := resolveTokenTargetUser(ctx, in.User, models.CreateTokenForUser)
	if err != nil {
		return CreateTokenResult{}, err
	}

	if !naming.ValidResourceSlug(in.Name) {
		return CreateTokenResult{}, invalidField("name", "The name format is invalid.")
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(date.Now(ctx)) {
		return CreateTokenResult{}, invalidField("expires_at", "The expires_at field must be a date after now.")
	}

	exists, err := model.Query[models.APIToken]().
		WhereEq("user_id", targetUser.ID).
		WhereEq("name", in.Name).
		Exists(ctx)
	if err != nil {
		return CreateTokenResult{}, fmt.Errorf("create token: check uniqueness: %w", err)
	}
	if exists {
		return CreateTokenResult{}, conflictErr("The token name has already been taken.")
	}

	tokenID, rawToken, tokenHash, err := generateBearerToken()
	if err != nil {
		return CreateTokenResult{}, fmt.Errorf("create token: generate token: %w", err)
	}

	tok, err := sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.APIToken, error) {
		row := models.APIToken{
			UserID:    targetUser.ID,
			TokenID:   tokenID,
			Name:      in.Name,
			TokenHash: tokenHash,
			ExpiresAt: in.ExpiresAt,
		}
		if err := model.Create(txCtx, &row); err != nil {
			return models.APIToken{}, mapUniqueConflict(err, "The token name has already been taken.")
		}
		return row, nil
	})
	if err != nil {
		return CreateTokenResult{}, err
	}

	return CreateTokenResult{
		Token:     rawToken,
		TokenInfo: tok,
	}, nil
}

// UpdateToken updates a token's name and/or expires_at, resolving by token_id first
// and falling back to (targetUser.ID, name).
func UpdateToken(ctx context.Context, tokenParam, targetUsername string, in UpdateTokenInput) (models.APIToken, error) {
	tok, err := resolveTokenForManage(ctx, tokenParam, targetUsername)
	if err != nil {
		return models.APIToken{}, err
	}

	if in.SetName && !naming.ValidResourceSlug(in.Name) {
		return models.APIToken{}, invalidField("name", "The name format is invalid.")
	}
	if in.SetExpiresAt && in.ExpiresAt != nil && !in.ExpiresAt.After(date.Now(ctx)) {
		return models.APIToken{}, invalidField("expires_at", "The expires_at field must be a date after now.")
	}

	if in.SetName {
		taken, err := model.Query[models.APIToken]().
			WhereEq("user_id", tok.UserID).
			WhereEq("name", in.Name).
			WhereNe("id", tok.ID).
			Exists(ctx)
		if err != nil {
			return models.APIToken{}, fmt.Errorf("update token: check uniqueness: %w", err)
		}
		if taken {
			return models.APIToken{}, conflictErr("The token name has already been taken.")
		}
	}

	return sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.APIToken, error) {
		current, err := model.Find[models.APIToken](txCtx, tok.ID)
		if err != nil {
			if db.IsNotFound(err) {
				return models.APIToken{}, notFoundErr("API token not found.")
			}
			return models.APIToken{}, err
		}
		if err := auth.Authorize(txCtx, models.ManageToken(&current)); err != nil {
			return models.APIToken{}, err
		}

		values := db.Values{}
		if in.SetName {
			values["name"] = in.Name
		}
		if in.SetExpiresAt {
			if in.ExpiresAt == nil {
				values["expires_at"] = nil
			} else {
				values["expires_at"] = *in.ExpiresAt
			}
		}
		if len(values) == 0 {
			return current, nil
		}

		values["updated_at"] = date.Now(txCtx)
		if _, err := db.Table("api_tokens").
			Where("id", "=", current.ID).
			Update(txCtx, values); err != nil {
			return models.APIToken{}, mapUniqueConflict(err, "The token name has already been taken.")
		}

		updated, err := model.Find[models.APIToken](txCtx, current.ID)
		if err != nil {
			return models.APIToken{}, err
		}
		return updated, nil
	})
}

// DeleteToken revokes an API token, resolving by token_id first and falling back to (targetUser.ID, name).
func DeleteToken(ctx context.Context, tokenParam, targetUsername string) error {
	tok, err := resolveTokenForManage(ctx, tokenParam, targetUsername)
	if err != nil {
		return err
	}

	return writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		deleted, err := db.Table("api_tokens").
			Where("id", "=", tok.ID).
			Delete(txCtx)
		if err != nil {
			return err
		}
		if deleted == 0 {
			return notFoundErr("API token not found.")
		}
		return nil
	})
}

func resolveTokenTargetUser(ctx context.Context, targetUsername string, ability func(int64) auth.Ability[models.User]) (models.User, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return models.User{}, auth.ErrUnauthenticated
	}

	if targetUsername == "" || targetUsername == currentUser.Username {
		if err := auth.Authorize(ctx, ability(currentUser.ID)); err != nil {
			return models.User{}, err
		}
		return *currentUser, nil
	}

	if currentUser.Role != models.RoleAdmin {
		return models.User{}, auth.Authorize(ctx, ability(0))
	}

	targetUser, err := findUserByUsername(ctx, targetUsername)
	if err != nil {
		return models.User{}, err
	}
	if err := auth.Authorize(ctx, ability(targetUser.ID)); err != nil {
		return models.User{}, err
	}
	return targetUser, nil
}

// AuthorizeTokenManage verifies that the authenticated principal is permitted to manage
// the token identified by tokenParam (matching token_id first, then (targetUsername, name))
// before request body validation runs.
func AuthorizeTokenManage(ctx context.Context, tokenParam, targetUsername string) error {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return auth.ErrUnauthenticated
	}
	if currentUser.Role != models.RoleAdmin && currentUser.Role != models.RoleMember {
		return auth.Authorize(ctx, models.ManageToken(nil))
	}
	_, err := resolveTokenForManage(ctx, tokenParam, targetUsername)
	return err
}

func resolveTokenForManage(ctx context.Context, tokenParam, targetUsername string) (models.APIToken, error) {
	tok, err := model.Query[models.APIToken]().
		WhereEq("token_id", tokenParam).
		First(ctx)
	if err == nil {
		if authErr := auth.Authorize(ctx, models.ManageToken(&tok)); authErr != nil {
			return models.APIToken{}, authErr
		}
		if targetUsername != "" {
			owner, oErr := model.Find[models.User](ctx, tok.UserID)
			if oErr != nil {
				if db.IsNotFound(oErr) {
					return models.APIToken{}, notFoundErr("API token not found.")
				}
				return models.APIToken{}, oErr
			}
			if owner.Username != targetUsername {
				return models.APIToken{}, notFoundErr("API token not found.")
			}
		}
		return tok, nil
	}
	if !db.IsNotFound(err) {
		return models.APIToken{}, fmt.Errorf("resolve token: lookup token_id: %w", err)
	}

	targetUser, err := resolveTokenTargetUser(ctx, targetUsername, models.CreateTokenForUser)
	if err != nil {
		return models.APIToken{}, err
	}

	tok, err = model.Query[models.APIToken]().
		WhereEq("user_id", targetUser.ID).
		WhereEq("name", tokenParam).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return models.APIToken{}, notFoundErr("API token not found.")
		}
		return models.APIToken{}, fmt.Errorf("resolve token: lookup by name: %w", err)
	}

	if err := auth.Authorize(ctx, models.ManageToken(&tok)); err != nil {
		return models.APIToken{}, err
	}
	return tok, nil
}
