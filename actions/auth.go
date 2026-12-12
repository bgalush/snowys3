package actions

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/model"
	"go.laravel.com/rate"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const (
	// BearerTokenPrefix is the required prefix for Control-Plane API bearer tokens.
	BearerTokenPrefix = "snowy_tok_"

	bearerTokenIDLen     = 24
	bearerTokenSecretLen = 44
	lastUsedDebounce     = 60 * time.Second

	base62Alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	upperAlnum     = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

var (
	loginUserIPLimit = rate.PerMinute(5)
	loginUserLimit   = rate.PerMinute(10)
	loginIPLimit     = rate.PerMinute(20)
)

// LoginInput carries credentials and optional token metadata for AttemptLogin.
type LoginInput struct {
	Username  string
	Password  string
	TokenName string
	ExpiresAt *time.Time
}

// LoginResult is returned on successful authentication by AttemptLogin.
type LoginResult struct {
	User      models.User     `json:"user"`
	Token     string          `json:"token"`
	TokenInfo models.APIToken `json:"token_info"`
}

// WhoamiAuth describes the active authentication method for GET /snowy/api/v1/whoami.
type WhoamiAuth struct {
	Type  string           `json:"type"`
	Token *models.APIToken `json:"token,omitempty"`
}

// WhoamiCapabilities carries caller-scoped global Control-Plane capability booleans.
type WhoamiCapabilities struct {
	BucketsCreate      bool `json:"buckets_create"`
	UsersList          bool `json:"users_list"`
	UsersManage        bool `json:"users_manage"`
	KeysListAll        bool `json:"keys_list_all"`
	KeysManageOwn      bool `json:"keys_manage_own"`
	KeysManageAll      bool `json:"keys_manage_all"`
	TokensManageOwn    bool `json:"tokens_manage_own"`
	TokensManageAll    bool `json:"tokens_manage_all"`
	WebhooksView       bool `json:"webhooks_view"`
	WebhooksManage     bool `json:"webhooks_manage"`
	WebhooksDeliveries bool `json:"webhooks_deliveries"`
	BackupsManage      bool `json:"backups_manage"`
	EncryptionRotate   bool `json:"encryption_rotate"`
	MetricsView        bool `json:"metrics_view"`
}

// WhoamiServerInfo carries non-secret server defaults and feature availability.
type WhoamiServerInfo struct {
	DefaultBucketType        storage.StorageType `json:"default_bucket_type"`
	DefaultBucketMaxBytes    int64               `json:"default_bucket_max_bytes"`
	DefaultBucketMaxObjects  int64               `json:"default_bucket_max_objects"`
	DefaultBlockPublicAccess bool                `json:"default_block_public_access"`
	EncryptionAvailable      bool                `json:"encryption_available"`
	DevMode                  bool                `json:"dev_mode"`
}

// WhoamiResponse is returned by GET /snowy/api/v1/whoami.
type WhoamiResponse struct {
	User         models.User        `json:"user"`
	Auth         WhoamiAuth         `json:"auth"`
	Capabilities WhoamiCapabilities `json:"capabilities"`
	Server       WhoamiServerInfo   `json:"server"`
}

// GetWhoami returns the authenticated principal, read-only active auth metadata,
// caller-scoped global Control-Plane capabilities, and non-secret server defaults.
func GetWhoami(ctx context.Context, rawBearerToken string) (WhoamiResponse, error) {
	currentUser := models.CurrentUser(ctx)
	if currentUser == nil {
		return WhoamiResponse{}, auth.ErrUnauthenticated
	}

	whoamiAuth, err := resolveWhoamiAuth(ctx, currentUser, rawBearerToken)
	if err != nil {
		return WhoamiResponse{}, err
	}

	svc := services.From(ctx)
	return WhoamiResponse{
		User:         *currentUser,
		Auth:         whoamiAuth,
		Capabilities: deriveWhoamiCapabilities(ctx, currentUser, svc),
		Server:       deriveWhoamiServerInfo(svc),
	}, nil
}

func resolveWhoamiAuth(ctx context.Context, user *models.User, rawBearerToken string) (WhoamiAuth, error) {
	tokenID, _, ok := ParseBearerToken(rawBearerToken)
	if !ok {
		return WhoamiAuth{Type: "session"}, nil
	}

	tok, err := model.Query[models.APIToken]().
		WhereEq("token_id", tokenID).
		WhereEq("user_id", user.ID).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return WhoamiAuth{Type: "bearer"}, nil
		}
		return WhoamiAuth{}, fmt.Errorf("whoami: lookup token: %w", err)
	}

	return WhoamiAuth{
		Type:  "bearer",
		Token: &tok,
	}, nil
}

func deriveWhoamiCapabilities(ctx context.Context, user *models.User, svc *services.Services) WhoamiCapabilities {
	allowMemberBucketCreate := svc != nil && svc.Security.AllowMemberBucketCreate
	metricsPublic := svc != nil && svc.Telemetry.MetricsPublic
	otherUserID := user.ID + 1

	return WhoamiCapabilities{
		BucketsCreate:      abilityAllowed(ctx, user, models.CreateBucket(allowMemberBucketCreate)),
		UsersList:          abilityAllowed(ctx, user, models.ViewAnyUser()),
		UsersManage:        abilityAllowed(ctx, user, models.CreateUser()),
		KeysListAll:        abilityAllowed(ctx, user, models.ViewAnyKey(&otherUserID)),
		KeysManageOwn:      abilityAllowed(ctx, user, models.CreateKeyForUser(user.ID)),
		KeysManageAll:      abilityAllowed(ctx, user, models.CreateKeyForUser(otherUserID)),
		TokensManageOwn:    abilityAllowed(ctx, user, models.CreateTokenForUser(user.ID)),
		TokensManageAll:    abilityAllowed(ctx, user, models.CreateTokenForUser(otherUserID)),
		WebhooksView:       abilityAllowed(ctx, user, models.ViewAnyWebhook()),
		WebhooksManage:     abilityAllowed(ctx, user, models.ManageWebhooks()),
		WebhooksDeliveries: abilityAllowed(ctx, user, models.ViewWebhookDeliveries()),
		BackupsManage:      user.Role == models.RoleAdmin,
		EncryptionRotate:   user.Role == models.RoleAdmin,
		MetricsView:        metricsPublic || user.Role == models.RoleAdmin || user.Role == models.RoleAuditor,
	}
}

func deriveWhoamiServerInfo(svc *services.Services) WhoamiServerInfo {
	info := WhoamiServerInfo{
		DefaultBucketType: storage.StorageCAS,
	}
	if svc == nil {
		return info
	}
	if svc.Storage.DefaultBucketType.Valid() {
		info.DefaultBucketType = svc.Storage.DefaultBucketType
	}
	info.DefaultBucketMaxBytes = svc.Storage.DefaultBucketMaxBytes
	info.DefaultBucketMaxObjects = svc.Storage.DefaultBucketMaxObjects
	info.DefaultBlockPublicAccess = svc.Security.DefaultBlockPublicAccess
	info.EncryptionAvailable = svc.HasPersistentSecretKey
	info.DevMode = svc.Dev
	return info
}

func abilityAllowed(ctx context.Context, user *models.User, ability auth.Ability[models.User]) bool {
	return user != nil && ability(ctx, user) == nil
}

// ParseBearerToken splits a snowy_tok_<id>_<secret> token into its public id and secret.
func ParseBearerToken(raw string) (tokenID, secret string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(raw, BearerTokenPrefix)
	if !hasPrefix {
		return "", "", false
	}
	tokenID, secret, ok = strings.Cut(rest, "_")
	if !ok || tokenID == "" || secret == "" {
		return "", "", false
	}
	return tokenID, secret, true
}

// AuthenticateBearerToken validates a raw Bearer token and returns its enabled owner.
// It debounces api_tokens.last_used_at updates to at most once every 60 seconds.
// LookupBearerUserReadOnly resolves the enabled User associated with a valid, non-expired
// Bearer token without writing last_used_at to SQLite (safe for pre-mutation strict audit intent).
func LookupBearerUserReadOnly(ctx context.Context, raw string) (*models.User, error) {
	user, _, err := verifyBearerToken(ctx, raw)
	return user, err
}

func AuthenticateBearerToken(ctx context.Context, raw string) (*models.User, error) {
	user, tok, err := verifyBearerToken(ctx, raw)
	if err != nil || user == nil {
		return user, err
	}

	now := date.Now(ctx)
	if tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) >= lastUsedDebounce {
		if err := touchTokenLastUsed(ctx, tok.ID, now); err != nil {
			return nil, fmt.Errorf("authenticate bearer token: update last_used_at: %w", err)
		}
	}

	return user, nil
}

func actionLogger(ctx context.Context) *slog.Logger {
	if svc := services.From(ctx); svc != nil && svc.Logger != nil {
		return svc.Logger
	}
	return slog.Default()
}

func verifyBearerToken(ctx context.Context, raw string) (*models.User, models.APIToken, error) {
	tokenID, _, ok := ParseBearerToken(raw)
	if !ok {
		return nil, models.APIToken{}, nil
	}

	tok, err := model.Query[models.APIToken]().
		WhereEq("token_id", tokenID).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, models.APIToken{}, nil
		}
		actionLogger(ctx).ErrorContext(ctx, "bearer token database lookup failed", "error", err)
		return nil, models.APIToken{}, fmt.Errorf("authenticate bearer token: lookup token: %w", err)
	}

	digest := sha256Hex(raw)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(tok.TokenHash)) != 1 {
		return nil, models.APIToken{}, nil
	}

	now := date.Now(ctx)
	if tok.ExpiresAt != nil && !tok.ExpiresAt.After(now) {
		return nil, models.APIToken{}, nil
	}

	user, err := model.Find[models.User](ctx, tok.UserID)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, models.APIToken{}, nil
		}
		actionLogger(ctx).ErrorContext(ctx, "bearer token user lookup failed", "user_id", tok.UserID, "error", err)
		return nil, models.APIToken{}, fmt.Errorf("authenticate bearer token: lookup user: %w", err)
	}
	if !user.IsEnabled() {
		actionLogger(ctx).WarnContext(ctx, "bearer authentication rejected: user disabled", "user_id", user.ID)
		return nil, models.APIToken{}, nil
	}

	return &user, tok, nil
}

func touchTokenLastUsed(ctx context.Context, tokenRowID int64, now time.Time) error {
	return writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		_, err := db.Table("api_tokens").
			Where("id", "=", tokenRowID).
			Update(txCtx, db.Values{"last_used_at": now})
		return err
	})
}

// VerifyHumanCredentials authenticates an enabled human principal using dual-key rate limiting
// and constant-time bcrypt verification without minting an API token. When the stored password
// hash needs rehashing for the current bcrypt cost, rehashed is returned non-nil so callers can
// persist it atomically alongside token creation or via PersistRehashedPassword.
func VerifyHumanCredentials(ctx context.Context, clientIP, username, password string) (user *models.User, rehashed *string, err error) {
	keys := newLoginThrottleKeys(username, clientIP)
	if err := checkLoginRateLimits(ctx, keys); err != nil {
		actionLogger(ctx).WarnContext(ctx, "login rate limit exceeded", "username", username, "client_ip", clientIP)
		return nil, nil, err
	}

	foundUser, err := findUserByUsernameOptional(ctx, username)
	if err != nil {
		actionLogger(ctx).ErrorContext(ctx, "login user lookup failed", "username", username, "error", err)
		return nil, nil, fmt.Errorf("login: lookup user: %w", err)
	}

	hasher := hash.From(ctx)
	hashed, eligible := loginPasswordHash(foundUser)
	passwordOK := checkLoginPassword(hasher, password, hashed)
	if !passwordOK || !eligible {
		actionLogger(ctx).WarnContext(ctx, "login authentication failed", "username", username, "client_ip", clientIP, "eligible", eligible)
		if hitErr := hitLoginRateLimits(ctx, keys); hitErr != nil {
			return nil, nil, hitErr
		}
		return nil, nil, unauthorizedErr("Invalid credentials.")
	}

	if err := clearLoginRateLimits(ctx, keys); err != nil {
		return nil, nil, err
	}

	rehashed, err = maybeRehashPassword(hasher, password, hashed)
	if err != nil {
		return nil, nil, fmt.Errorf("login: rehash password: %w", err)
	}

	return foundUser, rehashed, nil
}

// PersistRehashedPassword updates a human user's stored password hash when VerifyHumanCredentials
// detected an outdated bcrypt cost during a password-only sign-in (such as browser login).
func PersistRehashedPassword(ctx context.Context, user *models.User, newHash string) error {
	if user == nil || newHash == "" {
		return nil
	}
	err := writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		_, uErr := db.Table("users").
			Where("id", "=", user.ID).
			Update(txCtx, db.Values{
				"password":   newHash,
				"updated_at": date.Now(txCtx),
			})
		return uErr
	})
	if err != nil {
		return fmt.Errorf("login: persist rehashed password: %w", err)
	}
	copied := newHash
	user.Password = &copied
	return nil
}

// MintLoginToken validates optional token metadata, enforces per-user token_name uniqueness,
// optionally updates a rehashed password hash, and persists a freshly minted Control-Plane Bearer token.
func MintLoginToken(ctx context.Context, user *models.User, tokenName string, expiresAt *time.Time, rehashed *string) (LoginResult, error) {
	if user == nil || !user.IsEnabled() {
		return LoginResult{}, unauthorizedErr("Invalid credentials.")
	}
	if expiresAt != nil && !expiresAt.After(date.Now(ctx)) {
		return LoginResult{}, invalidField("expires_at", "The expires_at field must be a date after now.")
	}

	if tokenName != "" {
		exists, err := model.Query[models.APIToken]().
			WhereEq("user_id", user.ID).
			WhereEq("name", tokenName).
			Exists(ctx)
		if err != nil {
			return LoginResult{}, fmt.Errorf("login: check token name: %w", err)
		}
		if exists {
			return LoginResult{}, conflictErr("The token name has already been taken.")
		}
	}

	return persistLoginToken(ctx, user, tokenName, expiresAt, rehashed)
}

// AttemptLogin authenticates a human user with dual-key rate limiting and constant-time
// bcrypt verification, returning a newly minted API bearer token on success.
func AttemptLogin(ctx context.Context, clientIP string, in LoginInput) (LoginResult, error) {
	if in.ExpiresAt != nil && !in.ExpiresAt.After(date.Now(ctx)) {
		return LoginResult{}, invalidField("expires_at", "The expires_at field must be a date after now.")
	}

	foundUser, rehashed, err := VerifyHumanCredentials(ctx, clientIP, in.Username, in.Password)
	if err != nil {
		return LoginResult{}, err
	}

	return MintLoginToken(ctx, foundUser, in.TokenName, in.ExpiresAt, rehashed)
}

type loginThrottleKeys struct {
	userIP string
	user   string
	ip     string
}

func newLoginThrottleKeys(username, clientIP string) loginThrottleKeys {
	lowerUser := strings.ToLower(strings.TrimSpace(username))
	return loginThrottleKeys{
		userIP: "login:user_ip:" + lowerUser + "|" + clientIP,
		user:   "login:user:" + lowerUser,
		ip:     "login:ip:" + clientIP,
	}
}

func checkLoginRateLimits(ctx context.Context, keys loginThrottleKeys) error {
	if _, err := rate.Check(ctx, keys.userIP, loginUserIPLimit); err != nil {
		return err
	}
	if _, err := rate.Check(ctx, keys.user, loginUserLimit); err != nil {
		return err
	}
	if _, err := rate.Check(ctx, keys.ip, loginIPLimit); err != nil {
		return err
	}
	return nil
}

func hitLoginRateLimits(ctx context.Context, keys loginThrottleKeys) error {
	if err := rate.Hit(ctx, keys.userIP, loginUserIPLimit); err != nil {
		return fmt.Errorf("login: hit user_ip rate limit: %w", err)
	}
	if err := rate.Hit(ctx, keys.user, loginUserLimit); err != nil {
		return fmt.Errorf("login: hit user rate limit: %w", err)
	}
	if err := rate.Hit(ctx, keys.ip, loginIPLimit); err != nil {
		return fmt.Errorf("login: hit ip rate limit: %w", err)
	}
	return nil
}

func clearLoginRateLimits(ctx context.Context, keys loginThrottleKeys) error {
	if err := rate.Clear(ctx, keys.userIP); err != nil {
		return fmt.Errorf("login: clear user_ip rate limit: %w", err)
	}
	if err := rate.Clear(ctx, keys.user); err != nil {
		return fmt.Errorf("login: clear user rate limit: %w", err)
	}
	return nil
}

// loginPasswordHash returns the stored bcrypt hash for eligible human accounts, or
// ("", false) for missing, disabled, or service accounts so hash.Hasher.CheckLogin
// performs its built-in full-cost dummy bcrypt work to equalize response timing.
func loginPasswordHash(user *models.User) (string, bool) {
	if user == nil || user.Kind != models.KindHuman || !user.IsEnabled() || user.Password == nil {
		return "", false
	}
	return *user.Password, true
}

// checkLoginPassword delegates to go.laravel.com/hash.Hasher.CheckLogin, which runs
// bcrypt.GenerateFromPassword at the configured cost whenever hashed is empty/non-bcrypt.
func checkLoginPassword(hasher hash.Hasher, password, hashed string) bool {
	if len(password) > hash.MaxBytes {
		_ = hasher.CheckLogin("", "")
		return false
	}
	return hasher.CheckLogin(password, hashed)
}

func maybeRehashPassword(hasher hash.Hasher, password, hashed string) (*string, error) {
	if !hasher.NeedsRehash(hashed) {
		return nil, nil
	}
	newHash, err := hasher.Make(password)
	if err != nil {
		return nil, err
	}
	return &newHash, nil
}

func persistLoginToken(ctx context.Context, user *models.User, tokenName string, expiresAt *time.Time, rehashed *string) (LoginResult, error) {
	tokenID, rawToken, tokenHash, err := generateBearerToken()
	if err != nil {
		return LoginResult{}, fmt.Errorf("login: generate token: %w", err)
	}

	if tokenName == "" {
		tokenName = "login-" + strings.ToLower(tokenID[:8])
	}

	tok, err := sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.APIToken, error) {
		if rehashed != nil {
			if _, uErr := db.Table("users").
				Where("id", "=", user.ID).
				Update(txCtx, db.Values{
					"password":   *rehashed,
					"updated_at": date.Now(txCtx),
				}); uErr != nil {
				return models.APIToken{}, uErr
			}
		}

		row := models.APIToken{
			UserID:    user.ID,
			TokenID:   tokenID,
			Name:      tokenName,
			TokenHash: tokenHash,
			ExpiresAt: expiresAt,
		}
		if err := model.Create(txCtx, &row); err != nil {
			return models.APIToken{}, mapUniqueConflict(err, "The token name has already been taken.")
		}
		return row, nil
	})
	if err != nil {
		return LoginResult{}, err
	}

	return LoginResult{
		User:      *user,
		Token:     rawToken,
		TokenInfo: tok,
	}, nil
}

// RevokePresentingBearerToken revokes only the presented snowy_tok_* bearer token.
// Empty or non-bearer-token requests (such as ActingAs tests) are clean no-ops.
func RevokePresentingBearerToken(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	tokenID, _, ok := ParseBearerToken(rawToken)
	if !ok {
		return nil
	}

	currentUser := models.CurrentUser(ctx)
	return writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		q := db.Table("api_tokens").Where("token_id", "=", tokenID)
		if currentUser != nil {
			q = q.Where("user_id", "=", currentUser.ID)
		}
		_, err := q.Delete(txCtx)
		return err
	})
}

func writerGate(ctx context.Context) *sqlitex.WriterGate {
	if svc := services.From(ctx); svc != nil {
		return svc.WriterGate
	}
	return nil
}

func findUserByUsernameOptional(ctx context.Context, username string) (*models.User, error) {
	user, err := model.Query[models.User]().
		WhereEq("username", username).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &user, nil
}

func findUserByUsername(ctx context.Context, username string) (models.User, error) {
	user, err := model.Query[models.User]().
		WhereEq("username", username).
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			return models.User{}, notFoundErr("User not found.")
		}
		return models.User{}, err
	}
	return user, nil
}

func generateBearerToken() (tokenID, rawToken, tokenHash string, err error) {
	tokenID, err = randomAlphabetString(bearerTokenIDLen, base62Alphabet)
	if err != nil {
		return "", "", "", err
	}
	secret, err := randomAlphabetString(bearerTokenSecretLen, base62Alphabet)
	if err != nil {
		return "", "", "", err
	}
	rawToken = BearerTokenPrefix + tokenID + "_" + secret
	tokenHash = sha256Hex(rawToken)
	return tokenID, rawToken, tokenHash, nil
}

func randomAlphabetString(length int, alphabet string) (string, error) {
	if length <= 0 {
		return "", nil
	}
	n := len(alphabet)
	maxByte := 256 - (256 % n)
	out := make([]byte, length)
	buf := make([]byte, length*2)

	i := 0
	for i < length {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) >= maxByte {
				continue
			}
			out[i] = alphabet[int(b)%n]
			i++
			if i == length {
				break
			}
		}
	}
	return string(out), nil
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func invalidField(field, message string) error {
	return &web.InputError{
		Fields: validation.Errors{{Field: field, Messages: []string{message}}},
	}
}

func conflictErr(message string) error {
	return web.Errorf(http.StatusConflict, "%s", message)
}

func unauthorizedErr(message string) error {
	return web.Errorf(http.StatusUnauthorized, "%s", message)
}

func notFoundErr(message string) error {
	return web.Errorf(http.StatusNotFound, "%s", message)
}

func mapUniqueConflict(err error, message string) error {
	if db.FailureOf(err) == db.UniqueViolation {
		return conflictErr(message)
	}
	return err
}

func hashPasswordOutsideGate(ctx context.Context, password string) (string, error) {
	hashed, err := hash.Make(ctx, password)
	if err != nil {
		if errors.Is(err, hash.ErrTooLong) {
			return "", invalidField("password", err.Error())
		}
		return "", err
	}
	return hashed, nil
}
