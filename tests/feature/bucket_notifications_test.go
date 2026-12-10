package feature_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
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
		"name":    "enabled-hook",
		"url":     "https://hooks.example.com/enabled",
		"enabled": true,
	}).AssertCreated()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name":    "disabled-hook",
		"url":     "https://hooks.example.com/disabled",
		"enabled": false,
	}).AssertCreated()

	// Unauthenticated -> 401.
	client.GetJSON("/snowy/api/v1/buckets/notif-owned/notifications").AssertStatus(http.StatusUnauthorized)
	client.PutJSON("/snowy/api/v1/buckets/notif-owned/notifications", map[string]any{"rules": []any{}}).AssertStatus(http.StatusUnauthorized)
	client.DeleteJSON("/snowy/api/v1/buckets/notif-owned/notifications").AssertStatus(http.StatusUnauthorized)
	client.GetJSON("/snowy/api/v1/webhooks/enabled-hook/deliveries").AssertStatus(http.StatusUnauthorized)

	// Empty notifications -> 200 {"bucket":"notif-owned","rules":[]}.
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/notif-owned/notifications").
		AssertOK().
		AssertJSONPath("bucket", "notif-owned").
		AssertJSONPath("rules", []any{})

	// Non-owner collaborator (even with manage grant) -> 403 on GET/PUT/DELETE.
	client.ActingAs(&collab).GetJSON("/snowy/api/v1/buckets/notif-owned/notifications").AssertStatus(http.StatusForbidden)
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/notif-owned/notifications", map[string]any{
		"rules": []map[string]any{{"target_name": "enabled-hook", "events": []string{"s3:ObjectCreated:*"}}},
	}).AssertStatus(http.StatusForbidden)
	client.ActingAs(&collab).DeleteJSON("/snowy/api/v1/buckets/notif-owned/notifications").AssertStatus(http.StatusForbidden)

	// Auditor -> 200 on GET, 403 on PUT/DELETE.
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/notif-owned/notifications").AssertOK()
	client.ActingAs(&auditor).PutJSON("/snowy/api/v1/buckets/notif-owned/notifications", map[string]any{
		"rules": []map[string]any{{"target_name": "enabled-hook", "events": []string{"s3:ObjectCreated:*"}}},
	}).AssertStatus(http.StatusForbidden)
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/notif-owned/notifications").AssertStatus(http.StatusForbidden)

	// Reject nonexistent target, disabled target, and unsupported event -> 422.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/notif-owned/notifications", map[string]any{
		"rules": []map[string]any{{"target_name": "missing-hook", "events": []string{"s3:ObjectCreated:*"}}},
	}).AssertStatus(http.StatusUnprocessableEntity)
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/notif-owned/notifications", map[string]any{
		"rules": []map[string]any{{"target_name": "disabled-hook", "events": []string{"s3:ObjectCreated:*"}}},
	}).AssertStatus(http.StatusUnprocessableEntity)
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/notif-owned/notifications", map[string]any{
		"rules": []map[string]any{{"target_name": "enabled-hook", "events": []string{"s3:NotReal:Event"}}},
	}).AssertStatus(http.StatusUnprocessableEntity)

	// Bucket owner binds their bucket to admin-registered enabled target.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/notif-owned/notifications", map[string]any{
		"rules": []map[string]any{
			{
				"id":          "uploads",
				"target_name": "enabled-hook",
				"events":      []string{"s3:ObjectCreated:*"},
				"prefix":      "in/",
				"suffix":      ".json",
			},
		},
	}).AssertOK().
		AssertJSONPath("bucket", "notif-owned").
		AssertJSONPath("rules.0.id", "uploads").
		AssertJSONPath("rules.0.target_name", "enabled-hook").
		AssertJSONPath("rules.0.prefix", "in/").
		AssertJSONPath("rules.0.suffix", ".json")

	// DELETE /snowy/api/v1/webhooks/enabled-hook MUST return 409 Conflict while referenced!
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/webhooks/enabled-hook").
		AssertStatus(http.StatusConflict)

	// Deliveries ring endpoint RBAC: admin & auditor -> 200 {"items":[]}, member -> 403, missing -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/enabled-hook/deliveries").AssertOK().AssertExactJSON(map[string]any{"items": []any{}})
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/webhooks/enabled-hook/deliveries").AssertOK().AssertExactJSON(map[string]any{"items": []any{}})
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/webhooks/enabled-hook/deliveries").AssertStatus(http.StatusForbidden)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/no-such-target/deliveries").AssertStatus(http.StatusNotFound)

	// Clearing bucket notifications allows deleting the webhook target.
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/notif-owned/notifications").AssertNoContent()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/notif-owned/notifications").
		AssertOK().
		AssertJSONPath("rules", []any{})

	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/webhooks/enabled-hook").AssertNoContent()
}

func TestBucketNotificationsControlAuditAndStrictMode503(t *testing.T) {
	t.Parallel()

	sink := &memoryAuditSink{}
	disp, err := audit.NewDispatcher(audit.Config{
		Level: audit.LevelControl,
		Mode:  audit.ModeStrict,
		Sinks: []audit.Sink{sink},
	})
	if err != nil {
		t.Fatalf("audit.NewDispatcher: %v", err)
	}
	defer func() { _ = disp.Close() }()

	srv, err := tests.NewServer(t, t.Context(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "admin", BootstrapAdminPassword: "audit-admin-password-123"}, Audit: snowycfg.AuditConfig{Dispatcher: disp},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	token := loginServerAdmin(t, srv, "admin", "audit-admin-password-123")

	// Create bucket + webhook target while sink is healthy.
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets", token, map[string]any{
		"name":         "audit-notif-bkt",
		"storage_type": "cas",
	}).assertStatus(t, http.StatusCreated)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks", token, map[string]any{
		"name": "audit-hook",
		"url":  "https://hooks.example.com/a",
	}).assertStatus(t, http.StatusCreated)

	// PUT & GET notifications + GET deliveries emit control audit events.
	doControlJSON(t, srv, http.MethodPut, "/snowy/api/v1/buckets/audit-notif-bkt/notifications", token, map[string]any{
		"rules": []map[string]any{{"target_name": "audit-hook", "events": []string{"s3:ObjectCreated:Put"}}},
	}).assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-notif-bkt/notifications", token, nil).
		assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/webhooks/audit-hook/deliveries", token, nil).
		assertStatus(t, http.StatusOK)

	events, _ := sink.snapshot()
	seenActions := map[string]bool{}
	for _, ev := range events {
		seenActions[ev.Action] = true
	}
	for _, want := range []string{
		"ControlPlane.PutBucketNotifications",
		"ControlPlane.GetBucketNotifications",
		"ControlPlane.ListWebhookDeliveries",
	} {
		if !seenActions[want] {
			t.Fatalf("expected audit action %q in %v", want, seenActions)
		}
	}

	// Failing audit sink in strict mode MUST fail closed with 503 BEFORE mutating state.
	sink.mu.Lock()
	sink.failErr = errors.New("audit disk full")
	sink.mu.Unlock()

	doControlJSON(t, srv, http.MethodDelete, "/snowy/api/v1/buckets/audit-notif-bkt/notifications", token, nil).
		assertStatus(t, http.StatusServiceUnavailable)

	// Restore sink and confirm notification rule was NOT deleted when strict audit returned 503.
	sink.mu.Lock()
	sink.failErr = nil
	sink.mu.Unlock()

	res := doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-notif-bkt/notifications", token, nil)
	res.assertStatus(t, http.StatusOK)
	if !res.contains("audit-hook") {
		t.Fatalf("expected notification rule preserved after strict 503, got: %s", res.body)
	}
}

type controlResp struct {
	status int
	body   string
}

func (r controlResp) assertStatus(t *testing.T, want int) {
	t.Helper()
	if r.status != want {
		t.Fatalf("status = %d, want %d (body=%s)", r.status, want, r.body)
	}
}

func (r controlResp) contains(sub string) bool {
	return len(sub) > 0 && strings.Contains(r.body, sub)
}

func doControlJSON(t *testing.T, srv *server.Server, method, path, token string, body any) controlResp {
	t.Helper()
	var bodyReader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:9000"+path, bodyReader)
	req.Host = "127.0.0.1:9000"
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return controlResp{status: rec.Code, body: rec.Body.String()}
}
