package actions

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

// BucketEncryption is the Control-Plane JSON representation of a bucket's default SSE configuration.
type BucketEncryption struct {
	Bucket       string               `json:"bucket"`
	SSEAlgorithm storage.SSEAlgorithm `json:"sse_algorithm"`
}

// AuthorizeBucketEncryptionManage checks authentication, bucket existence (404), and
// admin-or-owner RBAC (403) before request body decoding.
func AuthorizeBucketEncryptionManage(ctx context.Context, bucketName string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	return auth.Authorize(ctx, models.ManageBucketEncryption(&bkt))
}

// GetBucketEncryption returns the default SSE algorithm for bucketName.
// Returns 404 Not Found when default encryption is not configured on the bucket.
func GetBucketEncryption(ctx context.Context, bucketName string) (BucketEncryption, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketEncryption{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketEncryption{}, err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketEncryption{}, err
	}
	if err := auth.Authorize(ctx, models.ViewBucketEncryption(&bkt)); err != nil {
		return BucketEncryption{}, err
	}

	alg, err := svc.Store.GetBucketEncryption(ctx, bkt.Name)
	if err != nil {
		if errors.Is(err, storage.ErrServerSideEncryptionConfigurationNotFound) {
			return BucketEncryption{}, notFoundErr("Server-side encryption configuration not found.")
		}
		return BucketEncryption{}, mapBucketStorageError(err)
	}
	return BucketEncryption{
		Bucket:       bkt.Name,
		SSEAlgorithm: alg,
	}, nil
}

// PutBucketEncryption enables default SSE-S3 encryption on bucketName, enforcing
// algorithm validation, filetree capability checks (409), and master-key presence (422).
func PutBucketEncryption(ctx context.Context, bucketName string, alg storage.SSEAlgorithm) (BucketEncryption, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketEncryption{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketEncryption{}, err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketEncryption{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketEncryption(&bkt)); err != nil {
		return BucketEncryption{}, err
	}
	if err := storage.ValidateBucketEncryptionAlgorithm(alg); err != nil {
		return BucketEncryption{}, invalidField("sse_algorithm", "The sse_algorithm field must be AES256.")
	}
	if err := svc.Store.PutBucketEncryption(ctx, bkt.Name, alg); err != nil {
		if errors.Is(err, storage.ErrSSENotConfigured) {
			return BucketEncryption{}, web.Errorf(http.StatusUnprocessableEntity, "Server-side encryption requires a configured --secret-key in production.")
		}
		return BucketEncryption{}, fmt.Errorf("put bucket encryption for %q: %w", bkt.Name, mapBucketStorageError(err))
	}
	return BucketEncryption{
		Bucket:       bkt.Name,
		SSEAlgorithm: alg,
	}, nil
}

// DeleteBucketEncryption clears default SSE encryption on bucketName idempotently.
func DeleteBucketEncryption(ctx context.Context, bucketName string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return err
	}
	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	if err := auth.Authorize(ctx, models.ManageBucketEncryption(&bkt)); err != nil {
		return err
	}
	if err := svc.Store.DeleteBucketEncryption(ctx, bkt.Name); err != nil {
		return mapBucketStorageError(err)
	}
	return nil
}
