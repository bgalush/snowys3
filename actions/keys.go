package actions

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const (
	s3AccessKeyPrefix    = "SNOWY"
	s3AccessKeyRandLen   = 15
	s3SecretAccessKeyLen = 40
)

// CreateKeyInput carries fields for POST /keys.
type CreateKeyInput struct {
	Name              string
	User              string
	Grants            any
	DefaultBucketType *storage.StorageType
	ExpiresAt         *time.Time
}

// CreateKeyResult returns the persisted credential metadata and one-time raw secret.
type CreateKeyResult struct {
	Credential      models.S3Credential `json:"credential"`
	SecretAccessKey string              `json:"secret_access_key"`
}

// UpdateKeyInput carries mutable fields for PATCH /keys/{key}.
type UpdateKeyInput struct {
	SetName              bool
	Name                 string
	SetGrants            bool
	Grants               any
	SetDefaultBucketType bool
	DefaultBucketType    *storage.StorageType
	SetExpiresAt         bool
	ExpiresAt            *time.Time
}

// ListKeys returns S3 credentials visible to the caller, optionally filtered by username.
func ListKeys(ctx context.Context, targetUsername string) ([]models.S3Credential, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return nil, auth.ErrUnauthenticated
	}

	if targetUsername == "" {
		if err := auth.Authorize(ctx, models.ViewAnyKey(nil)); err != nil {
			return nil, err
		}
		q := model.Query[models.S3Credential]()
		if currentUser.Role == models.RoleMember {
			q = q.WhereEq("user_id", currentUser.ID)
		}
		creds, err := q.OrderBy("id").Get(ctx)
		if err != nil {
			return nil, fmt.Errorf("list keys: %w", err)
		}
		if creds == nil {
			creds = []models.S3Credential{}
		}
		return creds, nil
	}

	if currentUser.Role == models.RoleMember && currentUser.Username != targetUsername {
		var otherID int64
		return nil, auth.Authorize(ctx, models.ViewAnyKey(&otherID))
	}

	targetUser, err := findUserByUsername(ctx, targetUsername)
	if err != nil {
		return nil, err
	}
	if err := auth.Authorize(ctx, models.ViewAnyKey(&targetUser.ID)); err != nil {
		return nil, err
	}

	creds, err := model.Query[models.S3Credential]().
		WhereEq("user_id", targetUser.ID).
		OrderBy("id").
		Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("list keys for user: %w", err)
	}
	if creds == nil {
		creds = []models.S3Credential{}
	}
	return creds, nil
}

// ListKeysPage returns a cursor-paginated page of S3 credentials ordered by id ASC.
func ListKeysPage(ctx context.Context, targetUsername string, q PageQuery) (Page[models.S3Credential], error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return Page[models.S3Credential]{}, auth.ErrUnauthenticated
	}

	var filterUserID *int64
	if targetUsername == "" {
		if err := auth.Authorize(ctx, models.ViewAnyKey(nil)); err != nil {
			return Page[models.S3Credential]{}, err
		}
		if currentUser.Role == models.RoleMember {
			filterUserID = new(currentUser.ID)
		}
	} else {
		if currentUser.Role == models.RoleMember && currentUser.Username != targetUsername {
			var otherID int64
			return Page[models.S3Credential]{}, auth.Authorize(ctx, models.ViewAnyKey(&otherID))
		}
		targetUser, err := findUserByUsername(ctx, targetUsername)
		if err != nil {
			return Page[models.S3Credential]{}, err
		}
		if err := auth.Authorize(ctx, models.ViewAnyKey(&targetUser.ID)); err != nil {
			return Page[models.S3Credential]{}, err
		}
		filterUserID = new(targetUser.ID)
	}

	cursorScope := "*"
	if filterUserID != nil {
		cursorScope = fmt.Sprintf("u:%d", *filterUserID)
	}
	page, err := parseScopedPageQuery(q, "keys", cursorScope)
	if err != nil {
		return Page[models.S3Credential]{}, err
	}
	if page.HasCursor {
		if err := validateIntIDCursor(page.Cursor); err != nil {
			return Page[models.S3Credential]{}, err
		}
	}

	query := model.Query[models.S3Credential]()
	if filterUserID != nil {
		query = query.WhereEq("user_id", *filterUserID)
	}
	if page.HasCursor {
		query = query.WhereGt("id", page.Cursor.I)
	}
	rows, err := query.OrderBy("id").Limit(page.Limit + 1).Get(ctx)
	if err != nil {
		return Page[models.S3Credential]{}, fmt.Errorf("list keys: %w", err)
	}

	var nextCursor string
	if len(rows) > page.Limit {
		rows = rows[:page.Limit]
		nextCursor = encodeCursor(pageCursor{R: "keys", S: cursorScope, I: rows[len(rows)-1].ID})
	}
	return NewPage(rows, nextCursor), nil
}

// GetKey retrieves an S3 credential by access_key_id for admin, auditor, or owning member.
func GetKey(ctx context.Context, accessKeyID string) (models.S3Credential, error) {
	cred, err := findKeyByAccessKeyID(ctx, accessKeyID)
	if err != nil {
		return models.S3Credential{}, err
	}
	if err := auth.Authorize(ctx, models.ViewKey(&cred)); err != nil {
		return models.S3Credential{}, err
	}
	return cred, nil
}

// CreateKey generates and stores a new S3 credential for target user (or self).
func CreateKey(ctx context.Context, in CreateKeyInput) (CreateKeyResult, error) {
	targetUser, err := resolveKeyTargetUser(ctx, in.User)
	if err != nil {
		return CreateKeyResult{}, err
	}

	grants, err := validateCreateKeyInput(ctx, in)
	if err != nil {
		return CreateKeyResult{}, err
	}

	exists, err := model.Query[models.S3Credential]().
		WhereEq("user_id", targetUser.ID).
		WhereEq("name", in.Name).
		Exists(ctx)
	if err != nil {
		return CreateKeyResult{}, fmt.Errorf("create key: check uniqueness: %w", err)
	}
	if exists {
		return CreateKeyResult{}, conflictErr("The key name has already been taken.")
	}

	svc := services.From(ctx)
	if svc == nil || svc.S3SecretCodec == nil {
		return CreateKeyResult{}, errors.New("create key: S3 secret codec is not configured")
	}

	accessKeyID, rawSecret, err := generateS3KeyPair()
	if err != nil {
		return CreateKeyResult{}, fmt.Errorf("create key: generate key pair: %w", err)
	}
	encodedSecret, err := svc.S3SecretCodec.EncodeSecret(accessKeyID, targetUser.ID, rawSecret)
	if err != nil {
		return CreateKeyResult{}, fmt.Errorf("create key: encode secret: %w", err)
	}

	cred, err := sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.S3Credential, error) {
		row := models.S3Credential{
			UserID:            targetUser.ID,
			Name:              in.Name,
			AccessKeyID:       accessKeyID,
			SecretAccessKey:   encodedSecret,
			Grants:            grants,
			DefaultBucketType: in.DefaultBucketType,
			ExpiresAt:         in.ExpiresAt,
		}
		if err := model.Create(txCtx, &row); err != nil {
			return models.S3Credential{}, mapUniqueConflict(err, "The key name has already been taken.")
		}
		return row, nil
	})
	if err != nil {
		return CreateKeyResult{}, err
	}

	return CreateKeyResult{
		Credential:      cred,
		SecretAccessKey: rawSecret,
	}, nil
}

func resolveKeyTargetUser(ctx context.Context, targetUsername string) (models.User, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return models.User{}, auth.ErrUnauthenticated
	}

	if targetUsername == "" || targetUsername == currentUser.Username {
		if err := auth.Authorize(ctx, models.CreateKeyForUser(currentUser.ID)); err != nil {
			return models.User{}, err
		}
		return *currentUser, nil
	}

	if currentUser.Role != models.RoleAdmin {
		return models.User{}, auth.Authorize(ctx, models.CreateKeyForUser(0))
	}

	targetUser, err := findUserByUsername(ctx, targetUsername)
	if err != nil {
		return models.User{}, err
	}
	if err := auth.Authorize(ctx, models.CreateKeyForUser(targetUser.ID)); err != nil {
		return models.User{}, err
	}
	return targetUser, nil
}

func validateCreateKeyInput(ctx context.Context, in CreateKeyInput) (models.CredentialGrants, error) {
	if !naming.ValidResourceSlug(in.Name) {
		return models.CredentialGrants{}, invalidField("name", "The name format is invalid.")
	}

	grants, err := models.ParseCredentialGrants(in.Grants)
	if err != nil {
		return models.CredentialGrants{}, invalidField("grants", err.Error())
	}

	if in.DefaultBucketType != nil && !in.DefaultBucketType.Valid() {
		return models.CredentialGrants{}, invalidField("default_bucket_type", "The selected default_bucket_type is invalid.")
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(date.Now(ctx)) {
		return models.CredentialGrants{}, invalidField("expires_at", "The expires_at field must be a date after now.")
	}

	return grants, nil
}

// UpdateKey updates name, grants, default_bucket_type, and/or expires_at on an S3 credential.
func UpdateKey(ctx context.Context, accessKeyID string, in UpdateKeyInput) (models.S3Credential, error) {
	cred, err := findKeyByAccessKeyID(ctx, accessKeyID)
	if err != nil {
		return models.S3Credential{}, err
	}
	if err := auth.Authorize(ctx, models.ManageKey(&cred)); err != nil {
		return models.S3Credential{}, err
	}

	parsedGrants, err := validateUpdateKeyInput(ctx, cred, in)
	if err != nil {
		return models.S3Credential{}, err
	}

	return sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.S3Credential, error) {
		current, err := model.Find[models.S3Credential](txCtx, cred.ID)
		if err != nil {
			if db.IsNotFound(err) {
				return models.S3Credential{}, notFoundErr("S3 credential not found.")
			}
			return models.S3Credential{}, err
		}
		if err := auth.Authorize(txCtx, models.ManageKey(&current)); err != nil {
			return models.S3Credential{}, err
		}

		values := buildKeyUpdateValues(in, parsedGrants)
		if len(values) == 0 {
			return current, nil
		}

		values["updated_at"] = date.Now(txCtx)
		if _, err := db.Table("s3_credentials").
			Where("id", "=", current.ID).
			Update(txCtx, values); err != nil {
			return models.S3Credential{}, mapUniqueConflict(err, "The key name has already been taken.")
		}

		return model.Find[models.S3Credential](txCtx, current.ID)
	})
}

func validateUpdateKeyInput(ctx context.Context, cred models.S3Credential, in UpdateKeyInput) (models.CredentialGrants, error) {
	if in.SetName && !naming.ValidResourceSlug(in.Name) {
		return models.CredentialGrants{}, invalidField("name", "The name format is invalid.")
	}

	var parsedGrants models.CredentialGrants
	if in.SetGrants {
		var err error
		parsedGrants, err = models.ParseCredentialGrants(in.Grants)
		if err != nil {
			return models.CredentialGrants{}, invalidField("grants", err.Error())
		}
	}

	if in.SetDefaultBucketType && in.DefaultBucketType != nil && !in.DefaultBucketType.Valid() {
		return models.CredentialGrants{}, invalidField("default_bucket_type", "The selected default_bucket_type is invalid.")
	}
	if in.SetExpiresAt && in.ExpiresAt != nil && !in.ExpiresAt.After(date.Now(ctx)) {
		return models.CredentialGrants{}, invalidField("expires_at", "The expires_at field must be a date after now.")
	}

	if in.SetName {
		taken, err := model.Query[models.S3Credential]().
			WhereEq("user_id", cred.UserID).
			WhereEq("name", in.Name).
			WhereNe("id", cred.ID).
			Exists(ctx)
		if err != nil {
			return models.CredentialGrants{}, fmt.Errorf("update key: check uniqueness: %w", err)
		}
		if taken {
			return models.CredentialGrants{}, conflictErr("The key name has already been taken.")
		}
	}

	return parsedGrants, nil
}

func buildKeyUpdateValues(in UpdateKeyInput, parsedGrants models.CredentialGrants) db.Values {
	values := db.Values{}
	if in.SetName {
		values["name"] = in.Name
	}
	if in.SetGrants {
		values["grants"] = parsedGrants
	}
	if in.SetDefaultBucketType {
		if in.DefaultBucketType == nil {
			values["default_bucket_type"] = nil
		} else {
			values["default_bucket_type"] = string(*in.DefaultBucketType)
		}
	}
	if in.SetExpiresAt {
		if in.ExpiresAt == nil {
			values["expires_at"] = nil
		} else {
			values["expires_at"] = *in.ExpiresAt
		}
	}
	return values
}

// DeleteKey revokes and deletes an S3 credential by access_key_id.
func DeleteKey(ctx context.Context, accessKeyID string) error {
	cred, err := findKeyByAccessKeyID(ctx, accessKeyID)
	if err != nil {
		return err
	}
	if err := auth.Authorize(ctx, models.ManageKey(&cred)); err != nil {
		return err
	}

	return writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		deleted, err := db.Table("s3_credentials").
			Where("id", "=", cred.ID).
			Delete(txCtx)
		if err != nil {
			return err
		}
		if deleted == 0 {
			return notFoundErr("S3 credential not found.")
		}
		return nil
	})
}

// ReapExpiredS3Credentials deletes expired S3 credential rows under WriterGate.
func ReapExpiredS3Credentials(ctx context.Context) (int64, error) {
	return sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (int64, error) {
		return db.Table("s3_credentials").
			WhereNotNull("expires_at").
			Where("expires_at", "<=", date.Now(txCtx)).
			Delete(txCtx)
	})
}

func findKeyByAccessKeyID(ctx context.Context, accessKeyID string) (models.S3Credential, error) {
	cred, err := model.Query[models.S3Credential]().
		WhereEq("access_key_id", accessKeyID).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return models.S3Credential{}, notFoundErr("S3 credential not found.")
		}
		return models.S3Credential{}, err
	}
	return cred, nil
}

func generateS3KeyPair() (accessKeyID, rawSecret string, err error) {
	randID, err := randomAlphabetString(s3AccessKeyRandLen, upperAlnum)
	if err != nil {
		return "", "", err
	}
	rawSecret, err = randomAlphabetString(s3SecretAccessKeyLen, base62Alphabet)
	if err != nil {
		return "", "", err
	}
	return s3AccessKeyPrefix + randID, rawSecret, nil
}
