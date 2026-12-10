package storage_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestNormalizeAndValidateNotificationConfig(t *testing.T) {
	t.Parallel()
	// Empty rules is valid (clears configuration).
	empty, err := storage.NormalizeAndValidateNotificationConfig(storage.NotificationConfig{})
	if err != nil {
		t.Fatalf("empty config error: %v", err)
	}
	if len(empty.Rules) != 0 {
		t.Fatalf("empty config rules = %v, want empty", empty.Rules)
	}
	enc, err := storage.EncodeNotificationConfigJSON(empty)
	if err != nil || enc != "" {
		t.Fatalf("EncodeNotificationConfigJSON(empty) = (%q, %v), want ('', nil)", enc, err)
	}

	// Auto-assigns collision-free IDs and deduplicates events per rule.
	cfg := storage.NotificationConfig{
		Rules: []storage.NotificationRule{
			{
				ID:         "rule-1",
				TargetName: "ops-alerts",
				Events:     []string{storage.EventObjectCreatedPut, storage.EventObjectCreatedPut, storage.EventObjectCreatedCopy},
				Prefix:     "uploads/",
				Suffix:     ".png",
			},
			{
				TargetName: "audit-hook",
				Events:     []string{storage.EventObjectRemovedAll, storage.EventLifecycleExpirationAll},
			},
		},
	}
	norm, err := storage.NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		t.Fatalf("NormalizeAndValidateNotificationConfig: %v", err)
	}
	if norm.Rules[0].ID != "rule-1" || norm.Rules[1].ID != "rule-2" {
		t.Fatalf("normalized IDs = [%q, %q], want [rule-1, rule-2]", norm.Rules[0].ID, norm.Rules[1].ID)
	}
	if len(norm.Rules[0].Events) != 2 {
		t.Fatalf("deduped events = %v, want 2", norm.Rules[0].Events)
	}

	raw, err := storage.EncodeNotificationConfigJSON(norm)
	if err != nil || raw == "" {
		t.Fatalf("EncodeNotificationConfigJSON: (%q, %v)", raw, err)
	}
	decoded, err := storage.DecodeNotificationConfigJSON(raw)
	if err != nil {
		t.Fatalf("DecodeNotificationConfigJSON: %v", err)
	}
	if len(decoded.Rules) != 2 || decoded.Rules[0].TargetName != "ops-alerts" || decoded.Rules[1].TargetName != "audit-hook" {
		t.Fatalf("decoded = %+v", decoded)
	}
	if !storage.ReferencesWebhookTarget(raw, "ops-alerts") || !storage.ReferencesWebhookTarget(raw, "audit-hook") || storage.ReferencesWebhookTarget(raw, "other") {
		t.Fatalf("ReferencesWebhookTarget mismatch for %s", raw)
	}

	// Validation rejections.
	tooMany := make([]storage.NotificationRule, storage.MaxNotificationRules+1)
	for i := range tooMany {
		tooMany[i] = storage.NotificationRule{
			TargetName: "ops-alerts",
			Events:     []string{storage.EventObjectCreatedAll},
		}
	}
	invalidCases := []struct {
		name string
		cfg  storage.NotificationConfig
	}{
		{
			name: "too many rules",
			cfg:  storage.NotificationConfig{Rules: tooMany},
		},
		{
			name: "duplicate id",
			cfg: storage.NotificationConfig{Rules: []storage.NotificationRule{
				{ID: "dup", TargetName: "a", Events: []string{storage.EventObjectCreatedPut}},
				{ID: "dup", TargetName: "b", Events: []string{storage.EventObjectCreatedPut}},
			}},
		},
		{
			name: "control char in id",
			cfg: storage.NotificationConfig{Rules: []storage.NotificationRule{
				{ID: "bad\nid", TargetName: "a", Events: []string{storage.EventObjectCreatedPut}},
			}},
		},
		{
			name: "invalid target name",
			cfg: storage.NotificationConfig{Rules: []storage.NotificationRule{
				{TargetName: "Bad_Target!", Events: []string{storage.EventObjectCreatedPut}},
			}},
		},
		{
			name: "no events",
			cfg: storage.NotificationConfig{Rules: []storage.NotificationRule{
				{TargetName: "ops", Events: nil},
			}},
		},
		{
			name: "unsupported event",
			cfg: storage.NotificationConfig{Rules: []storage.NotificationRule{
				{TargetName: "ops", Events: []string{"s3:Replication:OperationFailedReplication"}},
			}},
		},
		{
			name: "prefix too long",
			cfg: storage.NotificationConfig{Rules: []storage.NotificationRule{
				{TargetName: "ops", Events: []string{storage.EventObjectCreatedPut}, Prefix: strings.Repeat("a", storage.MaxNotificationFilterBytes+1)},
			}},
		},
		{
			name: "suffix with NUL",
			cfg: storage.NotificationConfig{Rules: []storage.NotificationRule{
				{TargetName: "ops", Events: []string{storage.EventObjectCreatedPut}, Suffix: ".jpg\x00"},
			}},
		},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if _, err := storage.NormalizeAndValidateNotificationConfig(tc.cfg); !errors.Is(err, storage.ErrInvalidArgument) {
				t.Fatalf("got err = %v, want ErrInvalidArgument", err)
			}
		})
	}
}

func TestNotificationRuleMatching(t *testing.T) {
	t.Parallel()
	rule := storage.NotificationRule{
		ID:         "r1",
		TargetName: "ops",
		Events:     []string{storage.EventObjectCreatedAll, storage.EventObjectRemovedDelete},
		Prefix:     "uploads/",
		Suffix:     ".png",
	}

	if !rule.Matches(storage.EmittedObjectCreatedPut, "uploads/photo.png") {
		t.Fatal("expected wildcard ObjectCreated match")
	}
	if !rule.Matches("s3:ObjectCreated:CompleteMultipartUpload", "uploads/a/b.png") {
		t.Fatal("expected wildcard match with s3: prefix")
	}
	if !rule.Matches(storage.EmittedObjectRemovedDelete, "uploads/photo.png") {
		t.Fatal("expected exact ObjectRemoved:Delete match")
	}
	if rule.Matches(storage.EmittedObjectRemovedDeleteMarkerCreated, "uploads/photo.png") {
		t.Fatal("unexpected match for DeleteMarkerCreated")
	}
	if rule.Matches(storage.EmittedObjectCreatedPut, "other/photo.png") {
		t.Fatal("unexpected match when prefix does not match")
	}
	if rule.Matches(storage.EmittedObjectCreatedPut, "uploads/photo.jpg") {
		t.Fatal("unexpected match when suffix does not match")
	}
}

func TestBucketNotificationPersistenceAllBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)
	ctx := h.ctx
	store := h.store

	now := time.Now().UTC()
	if _, err := db.Exec(ctx, `
		INSERT INTO webhooks (name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at)
		VALUES (?, ?, '', '', 1, ?, ?), (?, ?, '', '', 0, ?, ?)
	`, "ops-alerts", "https://example.com/ops-alerts", now, now, "disabled-hook", "https://example.com/disabled", now, now); err != nil {
		t.Fatalf("seed webhooks: %v", err)
	}

	for _, st := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(st), func(t *testing.T) {
			bucketName := "notif-bkt-" + string(st)
			if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
				Name:        bucketName,
				StorageType: st,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// Initially empty.
			cfg, err := store.GetBucketNotification(ctx, bucketName)
			if err != nil {
				t.Fatalf("initial GetBucketNotification: %v", err)
			}
			if len(cfg.Rules) != 0 {
				t.Fatalf("initial rules = %v, want empty", cfg.Rules)
			}

			bkt, err := store.GetBucket(ctx, bucketName)
			if err != nil {
				t.Fatalf("GetBucket: %v", err)
			}
			if bkt.NotificationConfig != "" {
				t.Fatalf("initial bucket.NotificationConfig = %q, want ''", bkt.NotificationConfig)
			}

			// Missing or disabled webhook targets are rejected inside the write transaction.
			for _, badTarget := range []string{"does-not-exist", "disabled-hook"} {
				badCfg := storage.NotificationConfig{
					Rules: []storage.NotificationRule{
						{
							ID:         "bad-rule",
							TargetName: badTarget,
							Events:     []string{storage.EventObjectCreatedAll},
						},
					},
				}
				if err := store.PutBucketNotification(ctx, bucketName, badCfg); !errors.Is(err, storage.ErrInvalidArgument) {
					t.Fatalf("PutBucketNotification(target=%q) err = %v, want storage.ErrInvalidArgument", badTarget, err)
				}
			}

			want := storage.NotificationConfig{
				Rules: []storage.NotificationRule{
					{
						ID:         "img-uploads",
						TargetName: "ops-alerts",
						Events:     []string{storage.EventObjectCreatedAll},
						Prefix:     "images/",
						Suffix:     ".png",
					},
				},
			}
			if err := store.PutBucketNotification(ctx, bucketName, want); err != nil {
				t.Fatalf("PutBucketNotification: %v", err)
			}

			got, err := store.GetBucketNotification(ctx, bucketName)
			if err != nil {
				t.Fatalf("GetBucketNotification after put: %v", err)
			}
			if len(got.Rules) != 1 || got.Rules[0].ID != "img-uploads" || got.Rules[0].TargetName != "ops-alerts" || got.Rules[0].Prefix != "images/" || got.Rules[0].Suffix != ".png" {
				t.Fatalf("GetBucketNotification = %+v, want %+v", got, want)
			}

			// Verify GetBucket and ListBuckets expose NotificationConfig.
			bkt, err = store.GetBucket(ctx, bucketName)
			if err != nil || !storage.ReferencesWebhookTarget(bkt.NotificationConfig, "ops-alerts") {
				t.Fatalf("GetBucket NotificationConfig = %q (err=%v)", bkt.NotificationConfig, err)
			}
			buckets, err := store.ListBuckets(ctx)
			if err != nil {
				t.Fatalf("ListBuckets: %v", err)
			}
			found := false
			for _, item := range buckets {
				if item.Name == bucketName {
					found = true
					if !storage.ReferencesWebhookTarget(item.NotificationConfig, "ops-alerts") {
						t.Fatalf("ListBuckets NotificationConfig = %q", item.NotificationConfig)
					}
				}
			}
			if !found {
				t.Fatalf("bucket %q missing from ListBuckets", bucketName)
			}

			// Empty PutBucketNotification clears notification_config.
			if err := store.PutBucketNotification(ctx, bucketName, storage.NotificationConfig{}); err != nil {
				t.Fatalf("PutBucketNotification(empty): %v", err)
			}
			bkt, err = store.GetBucket(ctx, bucketName)
			if err != nil || bkt.NotificationConfig != "" {
				t.Fatalf("after empty put NotificationConfig = %q (err=%v), want ''", bkt.NotificationConfig, err)
			}

			// Put again, then DeleteBucketNotification clears idempotently.
			if err := store.PutBucketNotification(ctx, bucketName, want); err != nil {
				t.Fatalf("PutBucketNotification(2): %v", err)
			}
			if err := store.DeleteBucketNotification(ctx, bucketName); err != nil {
				t.Fatalf("DeleteBucketNotification: %v", err)
			}
			if err := store.DeleteBucketNotification(ctx, bucketName); err != nil {
				t.Fatalf("DeleteBucketNotification(idempotent): %v", err)
			}
			bkt, err = store.GetBucket(ctx, bucketName)
			if err != nil || bkt.NotificationConfig != "" {
				t.Fatalf("after delete NotificationConfig = %q (err=%v), want ''", bkt.NotificationConfig, err)
			}
		})
	}
}
