package feature_test

import (
	"net/http"
	"testing"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestBucketNotificationsControlPlaneCRUDRBACAndDeleteGuard(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "bn-admin" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "bn-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "bn-collab" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "bn-auditor" })

	// Create owner-owned bucket and grant manage permission to collab (who still must not manage notifications).
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "notif-owned",
		"storage_type": "cas",
	}).AssertCreated()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/notif-owned/grants/bn-collab", map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	// Admin creates enabled and disabled webhook targets.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name": "enabled-hook", "url": "https://hooks.example.com/enabled", "enabled": true,
	}).AssertCreated()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name": "disabled-hook", "url": "https://hooks.example.com/disabled", "enabled": false,
	}).AssertCreated()

	const notifPath = "/snowy/api/v1/buckets/notif-owned/notifications"
	validRule := map[string]any{"rules": []map[string]any{{"target_name": "enabled-hook", "events": []string{"s3:ObjectCreated:*"}}}}

	// Unauthenticated -> 401.
	client.GetJSON(notifPath).AssertStatus(http.StatusUnauthorized)
	client.PutJSON(notifPath, map[string]any{"rules": []any{}}).AssertStatus(http.StatusUnauthorized)
	client.DeleteJSON(notifPath).AssertStatus(http.StatusUnauthorized)
	client.GetJSON("/snowy/api/v1/webhooks/enabled-hook/deliveries").AssertStatus(http.StatusUnauthorized)

	// Empty notifications -> 200 {"bucket":"notif-owned","rules":[]}.
	client.ActingAs(&owner).GetJSON(notifPath).
		AssertOK().
		AssertJSONPath("bucket", "notif-owned").
		AssertJSONPath("rules", []any{})

	// Non-owner collaborator (even with manage grant) -> 403 on GET/PUT/DELETE; auditor -> 200 GET, 403 PUT/DELETE.
	client.ActingAs(&collab).GetJSON(notifPath).AssertStatus(http.StatusForbidden)
	client.ActingAs(&auditor).GetJSON(notifPath).AssertOK()
	for _, actor := range []*models.User{&collab, &auditor} {
		client.ActingAs(actor).PutJSON(notifPath, validRule).AssertStatus(http.StatusForbidden)
		client.ActingAs(actor).DeleteJSON(notifPath).AssertStatus(http.StatusForbidden)
	}

	// Reject nonexistent target, disabled target, and unsupported event -> 422.
	for _, bad := range []map[string]any{
		{"target_name": "missing-hook", "events": []string{"s3:ObjectCreated:*"}},
		{"target_name": "disabled-hook", "events": []string{"s3:ObjectCreated:*"}},
		{"target_name": "enabled-hook", "events": []string{"s3:NotReal:Event"}},
	} {
		client.ActingAs(&owner).PutJSON(notifPath, map[string]any{"rules": []map[string]any{bad}}).
			AssertStatus(http.StatusUnprocessableEntity)
	}

	// Bucket owner binds their bucket to admin-registered enabled target.
	client.ActingAs(&owner).PutJSON(notifPath, map[string]any{
		"rules": []map[string]any{{
			"id":          "uploads",
			"target_name": "enabled-hook",
			"events":      []string{"s3:ObjectCreated:*"},
			"prefix":      "in/",
			"suffix":      ".json",
		}},
	}).AssertOK().
		AssertJSONPath("bucket", "notif-owned").
		AssertJSONPath("rules.0.id", "uploads").
		AssertJSONPath("rules.0.target_name", "enabled-hook").
		AssertJSONPath("rules.0.prefix", "in/").
		AssertJSONPath("rules.0.suffix", ".json")

	// DELETE /snowy/api/v1/webhooks/enabled-hook MUST return 409 Conflict while referenced.
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/webhooks/enabled-hook").AssertStatus(http.StatusConflict)

	// Deliveries ring endpoint RBAC: admin & auditor -> 200 {"items":[]}, member -> 403, missing -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/enabled-hook/deliveries").AssertOK().AssertExactJSON(map[string]any{"items": []any{}})
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/webhooks/enabled-hook/deliveries").AssertOK().AssertExactJSON(map[string]any{"items": []any{}})
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/webhooks/enabled-hook/deliveries").AssertStatus(http.StatusForbidden)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/no-such-target/deliveries").AssertStatus(http.StatusNotFound)

	// Clearing bucket notifications allows deleting the webhook target.
	client.ActingAs(&owner).DeleteJSON(notifPath).AssertNoContent()
	client.ActingAs(&owner).GetJSON(notifPath).AssertOK().AssertJSONPath("rules", []any{})
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/webhooks/enabled-hook").AssertNoContent()
}
