package actions

import (
	"context"
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

// RotateEncryptionKeys re-wraps all blobs.wrapped_dek and encv1: s3_credentials
// encrypted under any configured --previous-secret-keys onto the current persistent
// --secret-key in bounded batches (admin-only).
func RotateEncryptionKeys(ctx context.Context) (sse.RotateResult, error) {
	if models.CurrentUser(ctx) == nil {
		return sse.RotateResult{}, auth.ErrUnauthenticated
	}
	if err := auth.Authorize(ctx, func(_ context.Context, user *models.User) error {
		return auth.Allow(user.Role == models.RoleAdmin)
	}); err != nil {
		return sse.RotateResult{}, err
	}

	svc := services.From(ctx)
	if svc == nil || svc.SSEKeyRing == nil || svc.S3SecretCodec == nil ||
		!svc.SSEKeyRing.HasPersistentKey() || !svc.S3SecretCodec.HasPersistentKey() {
		return sse.RotateResult{}, web.Errorf(http.StatusUnprocessableEntity, "Encryption key rotation requires a persistent --secret-key.")
	}

	res, err := sse.RotateDatabaseKeys(ctx, svc.WriterGate, svc.SSEKeyRing, svc.S3SecretCodec, sse.DefaultRotateBatchSize)
	if err != nil {
		switch {
		case errors.Is(err, sse.ErrRotationRequiresPersistentKey):
			return sse.RotateResult{}, web.Errorf(http.StatusUnprocessableEntity, "Encryption key rotation requires a persistent --secret-key.")
		case errors.Is(err, sse.ErrDEKDecryptFailed),
			errors.Is(err, sse.ErrInvalidWrappedDEK),
			errors.Is(err, sse.ErrInvalidNoncePrefix),
			errors.Is(err, s3auth.ErrSecretDecrypt):
			return sse.RotateResult{}, web.Errorf(http.StatusUnprocessableEntity, "Unable to decrypt one or more stored keys with the configured current and previous secret keys.")
		default:
			return sse.RotateResult{}, err
		}
	}
	return res, nil
}
