package actions

import (
	"context"
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

// EncryptionRotateResult summarizes the outcome of an online encryption key-rotation pass.
type EncryptionRotateResult struct {
	RewrappedBlobs       int64    `json:"rewrapped_blobs"`
	RewrappedCredentials int64    `json:"rewrapped_credentials"`
	RewrappedWebhooks    int64    `json:"rewrapped_webhooks"`
	SkippedCurrent       int64    `json:"skipped_current"`
	FailedBlobs          int64    `json:"failed_blobs,omitempty"`
	FailedCredentials    int64    `json:"failed_credentials,omitempty"`
	FailedWebhooks       int64    `json:"failed_webhooks,omitempty"`
	FailedBlobIDs        []int64  `json:"failed_blob_ids,omitempty"`
	FailedCredentialIDs  []int64  `json:"failed_credential_ids,omitempty"`
	FailedWebhookNames   []string `json:"failed_webhook_names,omitempty"`
	DryRun               bool     `json:"dry_run"`
}

func newEncryptionRotateResult(raw sse.RotateResult, dryRun bool) EncryptionRotateResult {
	return EncryptionRotateResult{
		RewrappedBlobs:       raw.RewrappedBlobs,
		RewrappedCredentials: raw.RewrappedCredentials,
		RewrappedWebhooks:    raw.RewrappedWebhooks,
		SkippedCurrent:       raw.SkippedCurrent,
		FailedBlobs:          raw.FailedBlobs,
		FailedCredentials:    raw.FailedCredentials,
		FailedWebhooks:       raw.FailedWebhooks,
		FailedBlobIDs:        raw.FailedBlobIDs,
		FailedCredentialIDs:  raw.FailedCredentialIDs,
		FailedWebhookNames:   raw.FailedWebhookNames,
		DryRun:               dryRun,
	}
}

// EncryptionRotatePartialError represents an HTTP 422 rotation failure where one or
// more rows could not be decrypted, while preserving progress counts and failed IDs.
type EncryptionRotatePartialError struct {
	Message string
	Result  EncryptionRotateResult
}

func (e *EncryptionRotatePartialError) Error() string {
	return e.Message
}

// AuthorizeEncryptionRotate verifies the caller is an authenticated administrator.
func AuthorizeEncryptionRotate(ctx context.Context) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	return auth.Authorize(ctx, func(_ context.Context, user *models.User) error {
		return auth.Allow(user.Role == models.RoleAdmin)
	})
}

// EnforceEncryptionRotateRateLimit enforces per-actor and global rate limits on
// POST /snowy/api/v1/encryption/rotate (both dry_run and live runs).
func EnforceEncryptionRotateRateLimit(ctx context.Context) error {
	return enforceExpensiveActionRateLimit(ctx, "encryption_rotate", adminRotateActorLimit, adminRotateGlobalLimit)
}

// RotateEncryptionKeys re-wraps all blobs.wrapped_dek, s3_credentials, and webhooks
// encrypted under any configured --previous-master-keys onto the current persistent
// --master-key in bounded batches (admin-only).
//
// When dryRun is true, all rows are evaluated using the same decryption and re-wrapping
// checks without mutating SQLite rows.
//
// When one or more rows cannot be decrypted or have invalid metadata, rotation still
// processes all decryptable rows (committing only when dryRun is false) and returns both
// the partial EncryptionRotateResult and an *EncryptionRotatePartialError so callers can
// inspect counts and failed row IDs.
func RotateEncryptionKeys(ctx context.Context, dryRun bool) (EncryptionRotateResult, error) {
	if err := AuthorizeEncryptionRotate(ctx); err != nil {
		return EncryptionRotateResult{}, err
	}

	svc := services.From(ctx)
	if svc == nil || svc.SSEKeyRing == nil || svc.S3SecretCodec == nil || svc.WebhookSecretCodec == nil ||
		!svc.SSEKeyRing.HasPersistentKey() || !svc.S3SecretCodec.HasPersistentKey() || !svc.WebhookSecretCodec.HasPersistentKey() {
		return EncryptionRotateResult{}, web.Errorf(http.StatusUnprocessableEntity, "Encryption key rotation requires a persistent --master-key.")
	}

	if svc.RotateMu != nil {
		svc.RotateMu.Lock()
		defer svc.RotateMu.Unlock()
	}

	res, err := sse.RotateDatabaseKeysWithOptions(ctx, svc.WriterGate, svc.SSEKeyRing, svc.S3SecretCodec, sse.RotateOptions{
		BatchSize:    sse.DefaultRotateBatchSize,
		DryRun:       dryRun,
		WebhookCodec: svc.WebhookSecretCodec,
	})
	out := newEncryptionRotateResult(res, dryRun)
	if err != nil {
		switch {
		case errors.Is(err, sse.ErrRotationRequiresPersistentKey),
			errors.Is(err, sse.ErrMissingSecretKey),
			errors.Is(err, webhook.ErrMissingSecretKey):
			return out, web.Errorf(http.StatusUnprocessableEntity, "Encryption key rotation requires a persistent --master-key.")
		case errors.Is(err, sse.ErrPartialRotation),
			errors.Is(err, sse.ErrDEKDecryptFailed),
			errors.Is(err, sse.ErrInvalidWrappedDEK),
			errors.Is(err, sse.ErrInvalidNoncePrefix),
			errors.Is(err, s3auth.ErrSecretDecrypt),
			errors.Is(err, s3auth.ErrInvalidSecretFormat),
			errors.Is(err, webhook.ErrSecretDecrypt),
			errors.Is(err, webhook.ErrInvalidSecretFormat):
			actionLogger(ctx).WarnContext(ctx, "online encryption key rotation encountered undecryptable rows",
				"dry_run", dryRun,
				"rewrapped_blobs", out.RewrappedBlobs,
				"rewrapped_credentials", out.RewrappedCredentials,
				"rewrapped_webhooks", out.RewrappedWebhooks,
				"failed_blobs", out.FailedBlobs,
				"failed_credentials", out.FailedCredentials,
				"failed_webhooks", out.FailedWebhooks,
			)
			msg := "Unable to decrypt one or more stored keys with the configured current and previous secret keys."
			if res.HasProgressOrFailures() {
				return out, &EncryptionRotatePartialError{
					Message: msg,
					Result:  out,
				}
			}
			return out, web.Errorf(http.StatusUnprocessableEntity, "%s", msg)
		default:
			actionLogger(ctx).ErrorContext(ctx, "online encryption key rotation failed", "dry_run", dryRun, "error", err)
			return out, err
		}
	}
	actionLogger(ctx).InfoContext(ctx, "online encryption key rotation completed",
		"dry_run", dryRun,
		"rewrapped_blobs", out.RewrappedBlobs,
		"rewrapped_credentials", out.RewrappedCredentials,
		"rewrapped_webhooks", out.RewrappedWebhooks,
		"skipped_current", out.SkippedCurrent,
	)
	return out, nil
}
