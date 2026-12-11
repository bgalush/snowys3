package feature_test

import (
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestWebhookTargetsCRUDRBACAndValidation(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "wh-admin" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "wh-member" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "wh-auditor" })

	// Unauthenticated callers -> 401 on every endpoint.
	client.GetJSON("/snowy/api/v1/webhooks").AssertStatus(http.StatusUnauthorized)
	client.PostJSON("/snowy/api/v1/webhooks", map[string]any{"name": "a", "url": "https://hooks.example.com/1"}).AssertStatus(http.StatusUnauthorized)
	client.GetJSON("/snowy/api/v1/webhooks/ops").AssertStatus(http.StatusUnauthorized)
	client.PatchJSON("/snowy/api/v1/webhooks/ops", map[string]any{"enabled": false}).AssertStatus(http.StatusUnauthorized)
	client.DeleteJSON("/snowy/api/v1/webhooks/ops").AssertStatus(http.StatusUnauthorized)
	client.PostJSON("/snowy/api/v1/webhooks/ops/test", nil).AssertStatus(http.StatusUnauthorized)

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks").AssertOK().AssertExactJSON(map[string]any{"items": []any{}})

	// Non-admin callers cannot create.
	for _, nonAdmin := range []*models.User{&member, &auditor} {
		client.ActingAs(nonAdmin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
			"name": "ops-alerts", "url": "https://hooks.example.com/s3",
		}).AssertStatus(http.StatusForbidden)
	}

	assertWebhookCreateValidation(t, client, &admin)

	rawSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("feature-test-signing-secret-32b!"))
	rawToken := "bearer-token-do-not-leak"

	createResp := client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name":       "ops-alerts",
		"url":        "https://hooks.example.com/s3?token=query-secret",
		"secret":     rawSecret,
		"auth_token": rawToken,
	})
	createResp.AssertStatus(http.StatusCreated).
		AssertJSONPath("name", "ops-alerts").
		AssertJSONPath("arn", "arn:snowy:webhook::ops-alerts").
		AssertJSONPath("url", "https://hooks.example.com/s3?token=query-secret").
		AssertJSONPath("enabled", true).
		AssertJSONPath("has_secret", true).
		AssertJSONPath("has_auth_token", true)

	assertNoSecretsLeaked(t, createResp.Body, rawSecret, rawToken)
	assertWebhookSecretsEncryptedInDB(t, client, "ops-alerts", rawSecret, rawToken)

	// Duplicate name -> 409 Conflict.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name": "ops-alerts", "url": "https://hooks.example.com/other",
	}).AssertStatus(http.StatusConflict)

	// Member and Auditor GET list + GET item: safe catalog ONLY (NO url/secret flags), and cannot mutate/test.
	for _, actor := range []struct {
		label string
		user  *models.User
	}{{"member", &member}, {"auditor", &auditor}} {
		assertRedactedWebhookView(t, client, actor.label, actor.user, "ops-alerts")
		client.ActingAs(actor.user).PatchJSON("/snowy/api/v1/webhooks/ops-alerts", map[string]any{"enabled": false}).AssertStatus(http.StatusForbidden)
		client.ActingAs(actor.user).DeleteJSON("/snowy/api/v1/webhooks/ops-alerts").AssertStatus(http.StatusForbidden)
		client.ActingAs(actor.user).PostJSON("/snowy/api/v1/webhooks/ops-alerts/test", nil).AssertStatus(http.StatusForbidden)
	}

	assertWebhookPatchValidationAndClear(t, client, &admin)

	// Missing target -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/missing").AssertStatus(http.StatusNotFound)
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/webhooks/missing", map[string]any{"enabled": true}).AssertStatus(http.StatusNotFound)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks/missing/test", nil).AssertStatus(http.StatusNotFound)
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/webhooks/missing").AssertStatus(http.StatusNotFound)

	// Admin DELETE -> 204, subsequent GET -> 404.
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/webhooks/ops-alerts").AssertStatus(http.StatusNoContent)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/ops-alerts").AssertStatus(http.StatusNotFound)
}

func assertWebhookCreateValidation(t *testing.T, client *laraveltest.Client, admin *models.User) {
	t.Helper()
	for _, bad := range []map[string]any{
		{"name": "Bad_Name!", "url": "https://hooks.example.com/s3"},
		{"name": "ssrf-meta", "url": "https://169.254.169.254/latest/meta-data"},
		{"name": "bad-secret", "url": "https://hooks.example.com/s3", "secret": "whsec_!!!not-base64!!!"},
	} {
		client.ActingAs(admin).PostJSON("/snowy/api/v1/webhooks", bad).AssertStatus(http.StatusUnprocessableEntity)
	}
	for _, badTok := range []string{
		"canary-tok-never-echo\r\nX-Inject: 1",
		"canary-tok-never-echo\nline2",
		"canary-tok-never-echo\x00nul",
		"canary-tok-never-echo\x1funitsep",
		"canary-tok-never-echo\x7fdel",
	} {
		resp := client.ActingAs(admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
			"name": "bad-token", "url": "https://hooks.example.com/s3", "auth_token": badTok,
		})
		resp.AssertStatus(http.StatusUnprocessableEntity)
		assertNoSecretsLeaked(t, resp.Body, "canary-tok-never-echo")
	}
}

func assertWebhookSecretsEncryptedInDB(t *testing.T, client *laraveltest.Client, name, rawSecret, rawToken string) {
	t.Helper()
	stored, err := db.SelectOne[struct {
		Sec string `db:"encrypted_secret"`
		Tok string `db:"encrypted_auth_token"`
	}](client.Context(), `SELECT encrypted_secret, encrypted_auth_token FROM webhooks WHERE name = ?`, name)
	if err != nil {
		t.Fatalf("select stored webhook: %v", err)
	}
	if !strings.HasPrefix(stored.Sec, "encv1:") || !strings.HasPrefix(stored.Tok, "encv1:") {
		t.Fatalf("expected encv1: encrypted columns, got sec=%q tok=%q", stored.Sec, stored.Tok)
	}
	assertNoSecretsLeaked(t, stored.Sec+"\n"+stored.Tok, rawSecret, rawToken)
}

func assertRedactedWebhookView(t *testing.T, client *laraveltest.Client, label string, actor *models.User, name string) {
	t.Helper()
	forbiddenFields := []string{"url", "has_secret", "has_auth_token", "secret", "auth_token"}

	listBody := client.ActingAs(actor).GetJSON("/snowy/api/v1/webhooks").AssertOK().Body
	var listPage struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(listBody), &listPage); err != nil || len(listPage.Items) != 1 {
		t.Fatalf("%s GET /webhooks unexpected body: %s (err=%v)", label, listBody, err)
	}
	item := listPage.Items[0]
	if item["name"] != name || item["arn"] != "arn:snowy:webhook::"+name || item["enabled"] != true {
		t.Fatalf("%s GET /webhooks item = %v", label, item)
	}

	showBody := client.ActingAs(actor).GetJSON("/snowy/api/v1/webhooks/" + name).AssertOK().Body
	var shown map[string]any
	if err := json.Unmarshal([]byte(showBody), &shown); err != nil {
		t.Fatalf("%s GET /webhooks/%s unmarshal: %v", label, name, err)
	}
	for _, field := range forbiddenFields {
		if _, exists := item[field]; exists {
			t.Fatalf("%s GET /webhooks leaked field %q: %v", label, field, item)
		}
		if _, exists := shown[field]; exists {
			t.Fatalf("%s GET /webhooks/%s leaked field %q: %v", label, name, field, shown)
		}
	}
	assertNoSecretsLeaked(t, showBody, "hooks.example.com", "query-secret")
}

func assertWebhookPatchValidationAndClear(t *testing.T, client *laraveltest.Client, admin *models.User) {
	t.Helper()
	const path = "/snowy/api/v1/webhooks/ops-alerts"

	client.ActingAs(admin).PatchJSON(path, map[string]any{"secret": "new-secret", "clear_secret": true}).AssertStatus(http.StatusUnprocessableEntity)
	client.ActingAs(admin).PatchJSON(path, map[string]any{"url": "https://127.0.0.1/blocked"}).AssertOK()
	client.ActingAs(admin).PatchJSON(path, map[string]any{"url": "https://169.254.169.254/latest"}).AssertStatus(http.StatusUnprocessableEntity)

	for _, badTok := range []string{
		"patch-canary-never-echo\r\nX-Inject: 1",
		"patch-canary-never-echo\x00nul",
		"patch-canary-never-echo\x7fdel",
	} {
		resp := client.ActingAs(admin).PatchJSON(path, map[string]any{"auth_token": badTok})
		resp.AssertStatus(http.StatusUnprocessableEntity)
		assertNoSecretsLeaked(t, resp.Body, "patch-canary-never-echo")
	}

	client.ActingAs(admin).PatchJSON(path, map[string]any{
		"url": "https://hooks.example.com/v2", "enabled": false, "clear_secret": true, "clear_auth_token": true,
	}).AssertOK().
		AssertJSONPath("url", "https://hooks.example.com/v2").
		AssertJSONPath("enabled", false).
		AssertJSONPath("has_secret", false).
		AssertJSONPath("has_auth_token", false)
}

func TestWebhookProductionUnkeyedRejectsSecretsAndHTTP(t *testing.T) {
	t.Parallel()

	srv := tests.StartServer(t, tests.WithBootstrapAdmin("prodadmin", "prodadmin-password-123"))
	token := tests.LoginAdmin(t, srv, "prodadmin", "prodadmin-password-123")

	// Production without --webhook-allow-http rejects http://; without --secret-key rejects storing secret/auth_token.
	for _, body := range []map[string]any{
		{"name": "plain-http", "url": "http://hooks.example.com/events"},
		{"name": "sec-hook", "url": "https://hooks.example.com/events", "secret": "top-secret"},
		{"name": "tok-hook", "url": "https://hooks.example.com/events", "auth_token": "tok-123"},
	} {
		tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/webhooks", token, nil, body).
			AssertStatus(t, http.StatusUnprocessableEntity)
	}

	// Unauthenticated HTTPS target succeeds without --secret-key, but PATCH adding a secret returns 422.
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/webhooks", token, nil, map[string]any{
		"name": "open-hook", "url": "https://hooks.example.com/events",
	}).AssertStatus(t, http.StatusCreated)
	tests.DoServerJSON(t, srv.Handler, http.MethodPatch, "/snowy/api/v1/webhooks/open-hook", token, nil, map[string]any{
		"secret": "top-secret",
	}).AssertStatus(t, http.StatusUnprocessableEntity)

	// Testing a webhook with pre-existing encrypted secret while unkeyed returns a clear 422.
	if _, err := db.Exec(srv.App.Context(t.Context()), `UPDATE webhooks SET encrypted_secret = 'encv1:AAAA' WHERE name = 'open-hook'`); err != nil {
		t.Fatalf("seed encrypted_secret: %v", err)
	}
	testResp := tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/webhooks/open-hook/test", token, nil, nil).
		AssertStatus(t, http.StatusUnprocessableEntity)
	assertBodyContains(t, testResp.Body.String(), "no secret key is configured")
}

func TestWebhookDeliveriesAndFailureLogsNeverDiscloseTargetURL(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_, closedPort, _ := net.SplitHostPort(closedAddr)
	_ = ln.Close()

	var logBuf testutil.SyncBuffer
	srv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithBootstrapAdmin("delivadmin", "delivadmin-password-123"),
		tests.WithLogger(slog.New(slog.NewJSONHandler(&logBuf, nil))),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.Telemetry.WebhookBackoffs = []time.Duration{0}
		}),
	)

	adminToken := tests.LoginAdmin(t, srv, "delivadmin", "delivadmin-password-123")

	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/users", adminToken, nil, map[string]any{
		"username": "deliv-auditor", "kind": "service", "role": "auditor",
	}).AssertStatus(t, http.StatusCreated)
	var tokResp struct {
		Token string `json:"token"`
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/tokens", adminToken, nil, map[string]any{
		"name": "aud-tok", "user": "deliv-auditor",
	}).AssertStatus(t, http.StatusCreated).Decode(t, &tokResp)

	targetURL := "http://" + closedAddr + "/private-webhook/v1?secret=never-expose-query"
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/webhooks", adminToken, nil, map[string]any{
		"name": "opaque-target", "url": targetURL,
	}).AssertStatus(t, http.StatusCreated)

	notifJSON, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{{
			ID: "r1", TargetName: "opaque-target", Events: []string{storage.EventObjectCreatedPut},
		}},
	})
	if err != nil {
		t.Fatalf("EncodeNotificationConfigJSON: %v", err)
	}
	srv.Notifications.Emit(storage.Bucket{Name: "audit-test-bkt", NotificationConfig: notifJSON}, notifications.Event{
		EventName: storage.EmittedObjectCreatedPut,
		ObjectKey: "trigger.txt",
	})

	var deliveries []notifications.DeliveryRecord
	var rawBody string
	pollUntil(t, 15*time.Second, "failed webhook delivery record", func() bool {
		rec := tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/webhooks/opaque-target/deliveries", tokResp.Token, nil, nil).
			AssertStatus(t, http.StatusOK)
		rawBody = rec.Body.String()
		var page struct {
			Items []notifications.DeliveryRecord `json:"items"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &page) != nil {
			return false
		}
		deliveries = page.Items
		return len(deliveries) == 1 && deliveries[0].Status == notifications.StatusFailed
	})
	if !strings.Contains(strings.ToLower(deliveries[0].LastError), "connection refused") {
		t.Fatalf("expected clean connection refused reason in last_error, got %q", deliveries[0].LastError)
	}

	pollUntil(t, 15*time.Second, "delivery failure server log", func() bool {
		return strings.Contains(logBuf.String(), "bucket event notification delivery failed")
	})

	forbidden := []string{"127.0.0.1", closedPort, "/private-webhook/v1", "never-expose-query", "http://"}
	assertNoSecretsLeaked(t, rawBody, forbidden...)
	assertNoSecretsLeaked(t, logBuf.String(), forbidden...)
}
