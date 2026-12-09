package s3

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strconv"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
)

func (rc *requestContext) handleGetBucketNotification() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.CanManageBucketConfig(rc.ctx(), cred, &bkt); err != nil {
		return err
	}

	cfg, err := rc.svc.Store.GetBucketNotification(rc.ctx(), bkt.Name)
	if err != nil {
		return err
	}
	body, err := MarshalNotificationConfigurationXML(cfg)
	if err != nil {
		return err
	}
	return rc.writeXMLBytes(http.StatusOK, body)
}

func (rc *requestContext) handlePutBucketNotification() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.CanManageBucketConfig(rc.ctx(), cred, &bkt); err != nil {
		return err
	}

	data, err := rc.readAndVerifyBody(MaxConfigXMLBytes, ErrMalformedXML, true)
	if err != nil {
		return err
	}
	cfg, err := ParseNotificationConfigurationXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := validateWebhookTargetsEnabled(rc.ctx(), cfg); err != nil {
		return err
	}
	if err := rc.svc.Store.PutBucketNotification(rc.ctx(), bkt.Name, cfg); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

// validateWebhookTargetsEnabled verifies every distinct webhook target referenced
// by cfg exists in the webhooks table and is currently enabled.
func validateWebhookTargetsEnabled(ctx context.Context, cfg storage.NotificationConfig) error {
	if len(cfg.Rules) == 0 {
		return nil
	}
	type webhookEnabledRow struct {
		Name    string `db:"name"`
		Enabled bool   `db:"enabled"`
	}
	checked := make(map[string]struct{}, len(cfg.Rules))
	for _, rule := range cfg.Rules {
		if _, ok := checked[rule.TargetName]; ok {
			continue
		}
		checked[rule.TargetName] = struct{}{}
		row, err := db.SelectOne[webhookEnabledRow](ctx, `SELECT name, enabled FROM webhooks WHERE name = ?`, rule.TargetName)
		if err != nil {
			if db.IsNotFound(err) {
				return invalidArgError(fmt.Sprintf("Webhook target %q does not exist.", rule.TargetName))
			}
			return err
		}
		if !row.Enabled {
			return invalidArgError(fmt.Sprintf("Webhook target %q is disabled.", rule.TargetName))
		}
	}
	return nil
}

func (rc *requestContext) principalIDForNotification() string {
	actor := rc.resolveActor()
	if actor.UserID != "" {
		return "snowy:user:" + actor.UserID
	}
	if actor.AccessKeyID != "" {
		return "snowy:key:" + actor.AccessKeyID
	}
	return "snowy:anonymous"
}

func (rc *requestContext) emitObjectCreatedNotification(bkt storage.Bucket, eventName string, obj storage.Object) {
	if bkt.NotificationConfig == "" || rc.svc == nil || rc.svc.Notifications == nil {
		return
	}
	size := obj.Size
	rc.svc.Notifications.Emit(bkt, notifications.Event{
		EventName:       eventName,
		EventTime:       rc.h.currentTime(rc.ctx()),
		Bucket:          bkt.Name,
		BucketOwnerID:   bucketOwnerPrincipal(bkt),
		ObjectKey:       obj.Key,
		ObjectSize:      &size,
		ObjectETag:      obj.ETag,
		ObjectVersionID: obj.VersionID,
		PrincipalID:     rc.principalIDForNotification(),
		SourceIPAddress: rc.sourceIP(),
		RequestID:       rc.reqID,
	})
}

func (rc *requestContext) emitObjectRemovedNotification(bkt storage.Bucket, key, reqVersionID string, out storage.DeleteObjectOutput) {
	if bkt.NotificationConfig == "" || rc.svc == nil || rc.svc.Notifications == nil {
		return
	}
	if !out.Deleted && !out.DeleteMarker {
		return
	}
	eventName := storage.EmittedObjectRemovedDelete
	if reqVersionID == "" && out.DeleteMarker {
		eventName = storage.EmittedObjectRemovedDeleteMarkerCreated
	}
	versionID := out.VersionID
	if versionID == "" {
		versionID = reqVersionID
	}
	rc.svc.Notifications.Emit(bkt, notifications.Event{
		EventName:       eventName,
		EventTime:       rc.h.currentTime(rc.ctx()),
		Bucket:          bkt.Name,
		BucketOwnerID:   bucketOwnerPrincipal(bkt),
		ObjectKey:       key,
		ObjectVersionID: versionID,
		PrincipalID:     rc.principalIDForNotification(),
		SourceIPAddress: rc.sourceIP(),
		RequestID:       rc.reqID,
	})
}

func (rc *requestContext) emitObjectTaggingNotification(bkt storage.Bucket, eventName, key, versionID string) {
	if bkt.NotificationConfig == "" || rc.svc == nil || rc.svc.Notifications == nil {
		return
	}
	rc.svc.Notifications.Emit(bkt, notifications.Event{
		EventName:       eventName,
		EventTime:       rc.h.currentTime(rc.ctx()),
		Bucket:          bkt.Name,
		BucketOwnerID:   bucketOwnerPrincipal(bkt),
		ObjectKey:       key,
		ObjectVersionID: versionID,
		PrincipalID:     rc.principalIDForNotification(),
		SourceIPAddress: rc.sourceIP(),
		RequestID:       rc.reqID,
	})
}

func (rc *requestContext) emitObjectRenameNotification(bkt storage.Bucket, srcKey string, destObj storage.Object) {
	if bkt.NotificationConfig == "" || rc.svc == nil || rc.svc.Notifications == nil || srcKey == destObj.Key {
		return
	}
	rc.emitObjectCreatedNotification(bkt, storage.EmittedObjectCreatedPut, destObj)
	rc.svc.Notifications.Emit(bkt, notifications.Event{
		EventName:       storage.EmittedObjectRemovedDelete,
		EventTime:       rc.h.currentTime(rc.ctx()),
		Bucket:          bkt.Name,
		BucketOwnerID:   bucketOwnerPrincipal(bkt),
		ObjectKey:       srcKey,
		PrincipalID:     rc.principalIDForNotification(),
		SourceIPAddress: rc.sourceIP(),
		RequestID:       rc.reqID,
	})
}

func bucketOwnerPrincipal(bkt storage.Bucket) string {
	if bkt.OwnerID != nil {
		return strconv.FormatInt(*bkt.OwnerID, 10)
	}
	return ""
}
