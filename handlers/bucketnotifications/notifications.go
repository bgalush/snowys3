package bucketnotifications

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const maxNotificationsJSONBytes = 64 * 1024

// Show handles GET /snowy/api/v1/buckets/{bucket}/notifications.
func Show(r *web.Request) *web.Response {
	res, err := actions.GetBucketNotifications(r, r.PathValue("bucket"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Update handles PUT /snowy/api/v1/buckets/{bucket}/notifications.
func Update(r *web.Request) *web.Response {
	if err := authorizeManageNotifications(r); err != nil {
		return web.Fail(err)
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxNotificationsJSONBytes+1))
	if err != nil {
		return web.Fail(web.Errorf(http.StatusBadRequest, "Failed to read request body."))
	}
	if len(raw) > maxNotificationsJSONBytes {
		return web.Fail(web.Errorf(http.StatusUnprocessableEntity, "Notification configuration exceeds maximum size of 64 KiB."))
	}

	var cfg storage.NotificationConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return web.Fail(web.Errorf(http.StatusUnprocessableEntity, "Invalid notification configuration JSON: %v", err))
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return web.Fail(web.Errorf(http.StatusUnprocessableEntity, "Unexpected trailing JSON content."))
	}

	res, err := actions.PutBucketNotifications(r, r.PathValue("bucket"), cfg)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}

// Destroy handles DELETE /snowy/api/v1/buckets/{bucket}/notifications.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteBucketNotifications(r, r.PathValue("bucket")); err != nil {
		return web.Fail(err)
	}
	return web.NoContent()
}

func authorizeManageNotifications(r *web.Request) error {
	if err := auth.Authenticated(r); err != nil {
		return err
	}
	svc := services.From(r)
	if svc == nil || svc.Store == nil {
		return errors.New("storage store is not configured")
	}
	bkt, err := svc.Store.GetBucket(r, r.PathValue("bucket"))
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchBucket) || errors.Is(err, storage.ErrInvalidBucketName) {
			return web.Errorf(http.StatusNotFound, "Bucket not found.")
		}
		return err
	}
	return auth.Authorize(r, models.ManageBucketNotifications(&bkt))
}
