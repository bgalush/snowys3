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

// EncryptionRotatePartialError represents an HTTP 422 rotation failure where one or
// more rows could not be decrypted, while preserving committed progress and failed IDs.
type EncryptionRotatePartialError struct {
	Message string
	Result  sse.RotateResult
}

func (e *EncryptionRotatePartialError) Error() string {
	return e.Message
}

// RotateEncryptionKeys re-wraps all blobs.wrapped_dek and encv1: s3_credentials
// encrypted under any configured --previous-master-keys onto the current persistent
// --master-key in bounded batches (admin-only).
//
// When one or more rows cannot be decrypted or have invalid metadata, rotation still
// commits all decryptable rows and returns both the partial sse.RotateResult and an
// *EncryptionRotatePartialError so callers can inspect committed progress and failed row IDs.
func RotateEncryptionKeys(ctx context.Context) (sse.RotateResult, error) {
	if models.CurrentUser(ctx) == nil {
		return sse.RotateResult{}, auth.ErrUnauthenticated
	}
	if err := auth.Authorize(ctx, func(_ context.Context, user *models.User) error {
		return auth.Allow(user.Role == models.RoleAdmin)
	}); err != nil {
		return sse.RotateResult{}, err
	}
	if err := enforceExpensiveActionRateLimit(ctx, "encryption_rotate", adminRotateActorLimit, adminRotateGlobalLimit); err != nil {
		return sse.RotateResult{}, err
	}

	svc := services.From(ctx)
	if svc == nil || svc.SSEKeyRing == nil || svc.S3SecretCodec == nil || svc.WebhookSecretCodec == nil ||
		!svc.SSEKeyRing.HasPersistentKey() || !svc.S3SecretCodec.HasPersistentKey() || !svc.WebhookSecretCodec.HasPersistentKey() {
		return sse.RotateResult{}, web.Errorf(http.StatusUnprocessableEntity, "Encryption key rotation requires a persistent --master-key.")
	}

	if svc.RotateMu != nil {
		svc.RotateMu.Lock()
		defer svc.RotateMu.Unlock()
	}

	res, err := sse.RotateDatabaseKeysWithOptions(ctx, svc.WriterGate, svc.SSEKeyRing, svc.S3SecretCodec, sse.RotateOptions{
		BatchSize:    sse.DefaultRotateBatchSize,
		WebhookCodec: svc.WebhookSecretCodec,
	})
	if err != nil {
		switch {
		case errors.Is(err, sse.ErrRotationRequiresPersistentKey),
			errors.Is(err, sse.ErrMissingSecretKey),
			errors.Is(err, webhook.ErrMissingSecretKey):
			return res, web.Errorf(http.StatusUnprocessableEntity, "Encryption key rotation requires a persistent --master-key.")
		case errors.Is(err, sse.ErrPartialRotation),
			errors.Is(err, sse.ErrDEKDecryptFailed),
			errors.Is(err, sse.ErrInvalidWrappedDEK),
			errors.Is(err, sse.ErrInvalidNoncePrefix),
			errors.Is(err, s3auth.ErrSecretDecrypt),
			errors.Is(err, s3auth.ErrInvalidSecretFormat),
			errors.Is(err, webhook.ErrSecretDecrypt),
			errors.Is(err, webhook.ErrInvalidSecretFormat):
			actionLogger(ctx).WarnContext(ctx, "online encryption key rotation encountered undecryptable rows",
				"rewrapped_blobs", res.RewrappedBlobs,
				"rewrapped_credentials", res.RewrappedCredentials,
				"rewrapped_webhooks", res.RewrappedWebhooks,
				"failed_blobs", res.FailedBlobs,
				"failed_credentials", res.FailedCredentials,
				"failed_webhooks", res.FailedWebhooks,
			)
			msg := "Unable to decrypt one or more stored keys with the configured current and previous secret keys."
			if res.HasProgressOrFailures() {
				return res, &EncryptionRotatePartialError{
					Message: msg,
					Result:  res,
				}
			}
			return res, web.Errorf(http.StatusUnprocessableEntity, "%s", msg)
		default:
			actionLogger(ctx).ErrorContext(ctx, "online encryption key rotation failed", "error", err)
			return res, err
		}
	}
	actionLogger(ctx).InfoContext(ctx, "online encryption key rotation completed",
		"rewrapped_blobs", res.RewrappedBlobs,
		"rewrapped_credentials", res.RewrappedCredentials,
		"rewrapped_webhooks", res.RewrappedWebhooks,
		"skipped_current", res.SkippedCurrent,
	)
	return res, nil
}
