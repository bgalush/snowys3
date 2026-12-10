package actions

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"
	"unicode/utf8"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const (
	setupTokenPrefix    = "snowy_setup_"
	setupTokenSecretLen = 48
	devPasswordLen      = 24
	minPasswordLen      = 8
)

var errBootstrapAlreadyInitialized = errors.New("server already initialized")

// StartupBootstrapConfig configures initial admin or setup-token seeding on startup.
type StartupBootstrapConfig struct {
	Dev                    bool
	BootstrapAdminUsername string
	BootstrapAdminPassword string
	LogFormat              string
	Stderr                 io.Writer
	Logger                 *slog.Logger
}

// BootstrapRedeemInput carries the one-time setup token and initial admin credentials.
type BootstrapRedeemInput struct {
	SetupToken string
	Username   string
	Password   string
}

// BootstrapRedeemResult is returned on successful setup token redemption.
type BootstrapRedeemResult struct {
	User      models.User     `json:"user"`
	Token     string          `json:"token"`
	TokenInfo models.APIToken `json:"token_info"`
}

// EnsureStartupBootstrap runs idempotent first-boot seeding when users is empty.
func EnsureStartupBootstrap(ctx context.Context, cfg StartupBootstrapConfig) error {
	count, err := db.Table("users").Count(ctx)
	if err != nil {
		return fmt.Errorf("startup bootstrap: count users: %w", err)
	}
	if count > 0 {
		return nil
	}

	hasUser := cfg.BootstrapAdminUsername != ""
	hasPass := cfg.BootstrapAdminPassword != ""
	if hasUser != hasPass {
		return errors.New("startup bootstrap: bootstrap-admin-username and bootstrap-admin-password must both be set")
	}

	if hasUser && hasPass {
		return ensureDeclarativeAdmin(ctx, cfg.BootstrapAdminUsername, cfg.BootstrapAdminPassword, cfg.Logger)
	}
	if cfg.Dev {
		return ensureDevAdmin(ctx, cfg.Stderr, cfg.LogFormat)
	}
	return ensureSetupToken(ctx, cfg.Stderr, cfg.LogFormat, cfg.Logger)
}

func ensureDeclarativeAdmin(ctx context.Context, username, password string, logger *slog.Logger) error {
	if !naming.ValidResourceSlug(username) {
		return fmt.Errorf("startup bootstrap: invalid bootstrap-admin-username %q", username)
	}
	if utf8.RuneCountInString(password) < minPasswordLen {
		return fmt.Errorf("startup bootstrap: bootstrap-admin-password must be at least %d characters", minPasswordLen)
	}
	if len(password) > hash.MaxBytes {
		return fmt.Errorf("startup bootstrap: bootstrap-admin-password exceeds %d bytes", hash.MaxBytes)
	}

	// Check emptiness before hashing or emitting strict audit intent so restarts never
	// emit dangling intents or fail boot when users already exist.
	count, err := db.Table("users").Count(ctx)
	if err != nil {
		return fmt.Errorf("startup bootstrap: count users: %w", err)
	}
	if count > 0 {
		return nil
	}

	hashed, err := hash.Make(ctx, password)
	if err != nil {
		return fmt.Errorf("startup bootstrap: hash password: %w", err)
	}

	var aud *audit.Dispatcher
	if svc := services.From(ctx); svc != nil {
		aud = svc.Audit
	}
	start := time.Now()
	auditEv := audit.Event{
		Category:     audit.CategorySystemMutation,
		Action:       "Bootstrap.DeclarativeAdmin",
		Actor:        audit.Actor{AuthType: audit.AuthTypeSystem},
		ResourceType: "user",
		ResourceID:   username,
	}
	if aud != nil && aud.ShouldAudit(audit.CategorySystemMutation) {
		if err := aud.EmitIntent(ctx, auditEv); err != nil {
			return fmt.Errorf("startup bootstrap: audit intent failed: %w", err)
		}
	}

	err = writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		return insertInitialAdminIfEmpty(txCtx, username, hashed)
	})
	alreadyInitialized := errors.Is(err, errBootstrapAlreadyInitialized)

	auditEv.DurationMS = time.Since(start).Milliseconds()
	if alreadyInitialized {
		auditEv.ErrorCode = "AlreadyInitialized"
	} else if err != nil {
		auditEv.ErrorCode = "BootstrapFailed"
	}
	if aud != nil && aud.ShouldAudit(audit.CategorySystemMutation) {
		if outErr := aud.EmitOutcome(ctx, auditEv); outErr != nil {
			bootstrapLogger(ctx, logger).WarnContext(ctx, "declarative bootstrap audit outcome failed", "error", outErr)
		}
	}
	if alreadyInitialized {
		return nil
	}
	if err != nil {
		return err
	}
	bootstrapLogger(ctx, logger).InfoContext(ctx, "created declarative bootstrap admin user", "username", username)
	return nil
}

func ensureDevAdmin(ctx context.Context, stderr io.Writer, logFormat string) error {
	rawPass, err := randomAlphabetString(devPasswordLen, base62Alphabet)
	if err != nil {
		return fmt.Errorf("startup bootstrap: generate dev password: %w", err)
	}

	hashed, err := hash.Make(ctx, rawPass)
	if err != nil {
		return fmt.Errorf("startup bootstrap: hash dev password: %w", err)
	}

	err = writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		return insertInitialAdminIfEmpty(txCtx, "admin", hashed)
	})
	if errors.Is(err, errBootstrapAlreadyInitialized) {
		return nil
	}
	if err != nil {
		return err
	}

	if stderr != nil {
		if logFormat == "json" {
			writeBootstrapJSONNotice(stderr, "dev admin credentials initialized", map[string]any{
				"username": "admin",
				"password": rawPass,
			})
		} else {
			_, _ = fmt.Fprintf(stderr, "Dev admin credentials: username=admin password=%s\n", rawPass)
		}
	}
	return nil
}

func ensureSetupToken(ctx context.Context, stderr io.Writer, logFormat string, logger *slog.Logger) error {
	secret, err := randomAlphabetString(setupTokenSecretLen, base62Alphabet)
	if err != nil {
		return fmt.Errorf("startup bootstrap: generate setup token: %w", err)
	}
	rawToken := setupTokenPrefix + secret
	tokenHash := sha256Hex(rawToken)

	err = writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		count, cErr := db.Table("users").Count(txCtx)
		if cErr != nil {
			return cErr
		}
		if count > 0 {
			return errBootstrapAlreadyInitialized
		}
		if _, dErr := db.Table("server_bootstrap").WhereNull("consumed_at").Delete(txCtx); dErr != nil {
			return dErr
		}
		row := models.ServerBootstrap{SetupTokenHash: tokenHash}
		return model.Create(txCtx, &row)
	})
	if errors.Is(err, errBootstrapAlreadyInitialized) {
		return nil
	}
	if err != nil {
		return err
	}

	if stderr != nil {
		if logFormat == "json" {
			writeBootstrapJSONNotice(stderr, "first-boot setup token generated", map[string]any{
				"setup_token": rawToken,
			})
		} else {
			_, _ = fmt.Fprintf(stderr, "First-boot setup token (single-use): %s\n", rawToken)
		}
	}
	bootstrapLogger(ctx, logger).InfoContext(ctx, "server awaiting initial bootstrap via POST /snowy/api/v1/bootstrap")
	return nil
}

func writeBootstrapJSONNotice(w io.Writer, msg string, fields map[string]any) {
	record := map[string]any{
		"time":  time.Now().UTC().Format(time.RFC3339Nano),
		"level": "INFO",
		"msg":   msg,
	}
	for k, v := range fields {
		record[k] = v
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(record)
}

func bootstrapLogger(ctx context.Context, explicit *slog.Logger) *slog.Logger {
	if explicit != nil {
		return explicit
	}
	if svc := services.From(ctx); svc != nil && svc.Logger != nil {
		return svc.Logger
	}
	return slog.Default()
}

func insertInitialAdminIfEmpty(txCtx context.Context, username, hashed string) error {
	count, err := db.Table("users").Count(txCtx)
	if err != nil {
		return err
	}
	if count > 0 {
		return errBootstrapAlreadyInitialized
	}

	user := models.User{
		Username: username,
		Kind:     models.KindHuman,
		Role:     models.RoleAdmin,
		Password: &hashed,
	}
	if err := model.Create(txCtx, &user); err != nil {
		return err
	}

	now := date.Now(txCtx)
	_, err = db.Table("server_bootstrap").
		WhereNull("consumed_at").
		Update(txCtx, db.Values{
			"consumed_at": now,
			"updated_at":  now,
		})
	return err
}

// RedeemBootstrapToken consumes the single-use startup setup token, creates the initial
// human administrator, and returns an initial Control-Plane Bearer API token.
func RedeemBootstrapToken(ctx context.Context, in BootstrapRedeemInput) (BootstrapRedeemResult, error) {
	count, err := db.Table("users").Count(ctx)
	if err != nil {
		return BootstrapRedeemResult{}, fmt.Errorf("bootstrap: count users: %w", err)
	}
	if count > 0 {
		return BootstrapRedeemResult{}, conflictErr("Server is already initialized.")
	}

	setupHash := sha256Hex(in.SetupToken)
	if _, err := verifyActiveBootstrapToken(ctx, setupHash); err != nil {
		return BootstrapRedeemResult{}, err
	}

	if !naming.ValidResourceSlug(in.Username) {
		return BootstrapRedeemResult{}, invalidField("username", "The username format is invalid.")
	}
	if utf8.RuneCountInString(in.Password) < minPasswordLen {
		return BootstrapRedeemResult{}, invalidField("password", "The password field must be at least 8 characters.")
	}

	hashed, err := hashPasswordOutsideGate(ctx, in.Password)
	if err != nil {
		return BootstrapRedeemResult{}, err
	}

	tokenID, rawToken, tokenHash, err := generateBearerToken()
	if err != nil {
		return BootstrapRedeemResult{}, fmt.Errorf("bootstrap: generate token: %w", err)
	}

	return sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (BootstrapRedeemResult, error) {
		return redeemBootstrapTx(txCtx, setupHash, in.Username, hashed, tokenID, rawToken, tokenHash)
	})
}

func verifyActiveBootstrapToken(ctx context.Context, setupHash string) (models.ServerBootstrap, error) {
	boot, err := model.Query[models.ServerBootstrap]().
		WhereNull("consumed_at").
		OrderByDesc("id").
		First(ctx)
	if err != nil {
		if db.IsNotFound(err) {
			count, countErr := db.Table("users").Count(ctx)
			if countErr != nil {
				return models.ServerBootstrap{}, fmt.Errorf("bootstrap: count users: %w", countErr)
			}
			if count > 0 {
				return models.ServerBootstrap{}, conflictErr("Server is already initialized.")
			}
			return models.ServerBootstrap{}, unauthorizedErr("Invalid setup token.")
		}
		return models.ServerBootstrap{}, err
	}

	if subtle.ConstantTimeCompare([]byte(setupHash), []byte(boot.SetupTokenHash)) != 1 {
		return models.ServerBootstrap{}, unauthorizedErr("Invalid setup token.")
	}
	return boot, nil
}

func redeemBootstrapTx(
	txCtx context.Context,
	setupHash, username, hashed, tokenID, rawToken, tokenHash string,
) (BootstrapRedeemResult, error) {
	count, err := db.Table("users").Count(txCtx)
	if err != nil {
		return BootstrapRedeemResult{}, err
	}
	if count > 0 {
		return BootstrapRedeemResult{}, conflictErr("Server is already initialized.")
	}

	boot, err := verifyActiveBootstrapToken(txCtx, setupHash)
	if err != nil {
		return BootstrapRedeemResult{}, err
	}

	now := date.Now(txCtx)
	if _, err := db.Table("server_bootstrap").
		Where("id", "=", boot.ID).
		Update(txCtx, db.Values{
			"consumed_at": now,
			"updated_at":  now,
		}); err != nil {
		return BootstrapRedeemResult{}, err
	}

	user := models.User{
		Username: username,
		Kind:     models.KindHuman,
		Role:     models.RoleAdmin,
		Password: &hashed,
	}
	if err := model.Create(txCtx, &user); err != nil {
		if db.FailureOf(err) == db.UniqueViolation {
			return BootstrapRedeemResult{}, conflictErr("Server is already initialized.")
		}
		return BootstrapRedeemResult{}, err
	}

	tok := models.APIToken{
		UserID:    user.ID,
		TokenID:   tokenID,
		Name:      "bootstrap",
		TokenHash: tokenHash,
	}
	if err := model.Create(txCtx, &tok); err != nil {
		return BootstrapRedeemResult{}, err
	}

	return BootstrapRedeemResult{
		User:      user,
		Token:     rawToken,
		TokenInfo: tok,
	}, nil
}
