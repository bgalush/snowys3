package actions

import (
	"context"
	"errors"
	"fmt"

	"go.laravel.com/auth"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

// BucketNotifications is the Control-Plane JSON representation of a bucket's
// S3 Event Notification (?notification) configuration.
type BucketNotifications struct {
	Bucket string                     `json:"bucket"`
	Rules  []storage.NotificationRule `json:"rules"`
}

// GetBucketNotifications returns the event notification rules for bucketName.
// Admins, auditors, and the bucket owner may read them; returns an empty rule
// list when no notification rules are configured.
func GetBucketNotifications(ctx context.Context, bucketName string) (BucketNotifications, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketNotifications{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketNotifications{}, err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketNotifications{}, err
	}
	if err := auth.Authorize(ctx, models.ViewBucketNotifications(&bkt)); err != nil {
		return BucketNotifications{}, err
	}

	cfg, err := svc.Store.GetBucketNotification(ctx, bkt.Name)
	if err != nil {
		return BucketNotifications{}, mapBucketStorageError(err)
	}
	return bucketNotificationsView(bkt.Name, cfg), nil
}

// PutBucketNotifications validates and replaces the event notification rules
// for bucketName (admin or bucket owner only). Every referenced webhook target
// must exist and be enabled.
func PutBucketNotifications(ctx context.Context, bucketName string, cfg storage.NotificationConfig) (BucketNotifications, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketNotifications{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketNotifications{}, err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketNotifications{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketNotifications(&bkt)); err != nil {
		return BucketNotifications{}, err
	}

	norm, err := storage.NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return BucketNotifications{}, invalidField("rules", err.Error())
	}

	if err := svc.Store.PutBucketNotification(ctx, bkt.Name, norm); err != nil {
		if errors.Is(err, storage.ErrInvalidArgument) {
			msg := err.Error()
			var s3Err *storage.S3Error
			if errors.As(err, &s3Err) && s3Err.Message != "" {
				msg = s3Err.Message
			}
			return BucketNotifications{}, invalidField("rules", msg)
		}
		return BucketNotifications{}, fmt.Errorf("put notification config for %q: %w", bkt.Name, mapBucketStorageError(err))
	}
	return bucketNotificationsView(bkt.Name, norm), nil
}

// DeleteBucketNotifications clears all event notification rules on bucketName
// idempotently (admin or bucket owner only).
func DeleteBucketNotifications(ctx context.Context, bucketName string) error {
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
	if err := auth.Authorize(ctx, models.ManageBucketNotifications(&bkt)); err != nil {
		return err
	}

	if err := svc.Store.DeleteBucketNotification(ctx, bkt.Name); err != nil {
		return mapBucketStorageError(err)
	}
	return nil
}

func bucketNotificationsView(bucket string, cfg storage.NotificationConfig) BucketNotifications {
	cp := cfg.Clone()
	return BucketNotifications{
		Bucket: bucket,
		Rules:  cp.Rules,
	}
}
