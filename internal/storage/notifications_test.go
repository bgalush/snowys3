package storage_test

import (
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestNormalizeAndValidateNotificationConfig(t *testing.T) {
	t.Parallel()
	empty, err := storage.NormalizeAndValidateNotificationConfig(storage.NotificationConfig{})
	if err != nil || len(empty.Rules) != 0 {
		t.Fatalf("empty config = (%+v, %v), want empty", empty, err)
	}
	if enc, err := storage.EncodeNotificationConfigJSON(empty); err != nil || enc != "" {
		t.Fatalf("EncodeNotificationConfigJSON(empty) = (%q, %v)", enc, err)
	}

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
	if err != nil || norm.Rules[0].ID != "rule-1" || norm.Rules[1].ID != "rule-2" || len(norm.Rules[0].Events) != 2 {
		t.Fatalf("Normalize = (%+v, %v)", norm, err)
	}

	raw, err := storage.EncodeNotificationConfigJSON(norm)
	if err != nil || raw == "" {
		t.Fatalf("EncodeNotificationConfigJSON: (%q, %v)", raw, err)
	}
	decoded, err := storage.DecodeNotificationConfigJSON(raw)
	if err != nil || len(decoded.Rules) != 2 || decoded.Rules[0].TargetName != "ops-alerts" || decoded.Rules[1].TargetName != "audit-hook" {
		t.Fatalf("decoded = (%+v, %v)", decoded, err)
	}
	if !storage.ReferencesWebhookTarget(raw, "ops-alerts") || !storage.ReferencesWebhookTarget(raw, "audit-hook") || storage.ReferencesWebhookTarget(raw, "other") {
		t.Fatalf("ReferencesWebhookTarget mismatch for %s", raw)
	}

	tooMany := make([]storage.NotificationRule, storage.MaxNotificationRules+1)
	for i := range tooMany {
		tooMany[i] = storage.NotificationRule{TargetName: "ops-alerts", Events: []string{storage.EventObjectCreatedAll}}
	}
	for _, tc := range []struct {
		name string
		cfg  storage.NotificationConfig
	}{
		{"too many rules", storage.NotificationConfig{Rules: tooMany}},
		{"duplicate id", storage.NotificationConfig{Rules: []storage.NotificationRule{
			{ID: "dup", TargetName: "a", Events: []string{storage.EventObjectCreatedPut}},
			{ID: "dup", TargetName: "b", Events: []string{storage.EventObjectCreatedPut}},
		}}},
		{"control char in id", storage.NotificationConfig{Rules: []storage.NotificationRule{
			{ID: "bad\nid", TargetName: "a", Events: []string{storage.EventObjectCreatedPut}},
		}}},
		{"invalid target name", storage.NotificationConfig{Rules: []storage.NotificationRule{
			{TargetName: "Bad_Target!", Events: []string{storage.EventObjectCreatedPut}},
		}}},
		{"no events", storage.NotificationConfig{Rules: []storage.NotificationRule{{TargetName: "ops"}}}},
		{"unsupported event", storage.NotificationConfig{Rules: []storage.NotificationRule{
			{TargetName: "ops", Events: []string{"s3:Replication:OperationFailedReplication"}},
		}}},
		{"prefix too long", storage.NotificationConfig{Rules: []storage.NotificationRule{
			{TargetName: "ops", Events: []string{storage.EventObjectCreatedPut}, Prefix: strings.Repeat("a", storage.MaxNotificationFilterBytes+1)},
		}}},
		{"suffix with NUL", storage.NotificationConfig{Rules: []storage.NotificationRule{
			{TargetName: "ops", Events: []string{storage.EventObjectCreatedPut}, Suffix: ".jpg\x00"},
		}}},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			_, err := storage.NormalizeAndValidateNotificationConfig(tc.cfg)
			storagetest.AssertErrIs(t, err, storage.ErrInvalidArgument, tc.name)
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

	for _, tc := range []struct {
		event, key string
		want       bool
	}{
		{storage.EmittedObjectCreatedPut, "uploads/photo.png", true},
		{"s3:ObjectCreated:CompleteMultipartUpload", "uploads/a/b.png", true},
		{storage.EmittedObjectRemovedDelete, "uploads/photo.png", true},
		{storage.EmittedObjectRemovedDeleteMarkerCreated, "uploads/photo.png", false},
		{storage.EmittedObjectCreatedPut, "other/photo.png", false},
		{storage.EmittedObjectCreatedPut, "uploads/photo.jpg", false},
	} {
		if got := rule.Matches(tc.event, tc.key); got != tc.want {
			t.Errorf("Matches(%q, %q) = %v, want %v", tc.event, tc.key, got, tc.want)
		}
	}
}
