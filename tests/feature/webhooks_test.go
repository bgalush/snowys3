package feature_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

type memoryAuditSink struct {
	mu      sync.Mutex
	lines   [][]byte
	failErr error
}

func (s *memoryAuditSink) Name() string { return "memory" }

func (s *memoryAuditSink) Write(line []byte, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return s.failErr
	}
	cp := make([]byte, len(line))
	copy(cp, line)
	s.lines = append(s.lines, cp)
	return nil
}

func (s *memoryAuditSink) Close() error { return nil }

func (s *memoryAuditSink) Reopen() error { return nil }

func (s *memoryAuditSink) snapshot() ([]audit.Event, [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	events := make([]audit.Event, 0, len(s.lines))
	raw := make([][]byte, len(s.lines))
	for i, line := range s.lines {
		raw[i] = line
		var ev audit.Event
		if json.Unmarshal(line, &ev) == nil {
			events = append(events, ev)
		}
	}
	return events, raw
}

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

	// Empty list -> {"items":[]}
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks").AssertOK().AssertExactJSON(map[string]any{"items": []any{}})

	rawSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("feature-test-signing-secret-32b!"))
	rawToken := "bearer-token-do-not-leak"

	// Non-admin callers cannot create.
	client.ActingAs(&member).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name": "ops-alerts",
		"url":  "https://hooks.example.com/s3",
	}).AssertStatus(http.StatusForbidden)
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name": "ops-alerts",
		"url":  "https://hooks.example.com/s3",
	}).AssertStatus(http.StatusForbidden)

	// Validation rejections: bad name, SSRF literal IP, malformed whsec_ secret.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name": "Bad_Name!",
		"url":  "https://hooks.example.com/s3",
	}).AssertStatus(http.StatusUnprocessableEntity)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name": "ssrf-meta",
		"url":  "https://169.254.169.254/latest/meta-data",
	}).AssertStatus(http.StatusUnprocessableEntity)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name":   "bad-secret",
		"url":    "https://hooks.example.com/s3",
		"secret": "whsec_!!!not-base64!!!",
	}).AssertStatus(http.StatusUnprocessableEntity)
	for _, badTok := range []string{
		"canary-tok-never-echo\r\nX-Inject: 1",
		"canary-tok-never-echo\nline2",
		"canary-tok-never-echo\x00nul",
		"canary-tok-never-echo\x1funitsep",
		"canary-tok-never-echo\x7fdel",
	} {
		resp := client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
			"name":       "bad-token",
			"url":        "https://hooks.example.com/s3",
			"auth_token": badTok,
		})
		resp.AssertStatus(http.StatusUnprocessableEntity)
		if strings.Contains(resp.Body, "canary-tok-never-echo") {
			t.Fatalf("POST invalid auth_token echoed raw token in response: %s", resp.Body)
		}
	}

	// Admin creates webhook target -> 201 Created.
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

	// Raw secrets must NEVER appear in responses or raw SQLite columns.
	if strings.Contains(createResp.Body, rawSecret) || strings.Contains(createResp.Body, rawToken) {
		t.Fatalf("create response leaked raw secret/token: %s", createResp.Body)
	}
	stored, err := db.SelectOne[struct {
		Sec string `db:"encrypted_secret"`
		Tok string `db:"encrypted_auth_token"`
	}](client.Context(), `SELECT encrypted_secret, encrypted_auth_token FROM webhooks WHERE name = 'ops-alerts'`)
	if err != nil {
		t.Fatalf("select stored webhook: %v", err)
	}
	if !strings.HasPrefix(stored.Sec, "encv1:") || !strings.HasPrefix(stored.Tok, "encv1:") {
		t.Fatalf("expected encv1: encrypted columns, got sec=%q tok=%q", stored.Sec, stored.Tok)
	}
	if strings.Contains(stored.Sec, rawSecret) || strings.Contains(stored.Tok, rawToken) {
		t.Fatal("plaintext secret/token found in SQLite")
	}

	// Duplicate name -> 409 Conflict.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
		"name": "ops-alerts",
		"url":  "https://hooks.example.com/other",
	}).AssertStatus(http.StatusConflict)

	// Member and Auditor GET list + GET item: safe catalog ONLY (NO url, NO has_secret, NO has_auth_token).
	for _, actor := range []struct {
		label string
		user  *models.User
	}{
		{"member", &member},
		{"auditor", &auditor},
	} {
		listBody := client.ActingAs(actor.user).GetJSON("/snowy/api/v1/webhooks").AssertOK().Body
		var listPage struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal([]byte(listBody), &listPage); err != nil || len(listPage.Items) != 1 {
			t.Fatalf("%s GET /webhooks unexpected body: %s (err=%v)", actor.label, listBody, err)
		}
		list := listPage.Items
		for _, forbidden := range []string{"url", "has_secret", "has_auth_token", "secret", "auth_token"} {
			if _, exists := list[0][forbidden]; exists {
				t.Fatalf("%s GET /webhooks leaked field %q: %v", actor.label, forbidden, list[0])
			}
		}
		if list[0]["name"] != "ops-alerts" || list[0]["arn"] != "arn:snowy:webhook::ops-alerts" || list[0]["enabled"] != true {
			t.Fatalf("%s GET /webhooks item = %v", actor.label, list[0])
		}

		showBody := client.ActingAs(actor.user).GetJSON("/snowy/api/v1/webhooks/ops-alerts").AssertOK().Body
		var item map[string]any
		if err := json.Unmarshal([]byte(showBody), &item); err != nil {
			t.Fatalf("%s GET /webhooks/ops-alerts unmarshal: %v", actor.label, err)
		}
		for _, forbidden := range []string{"url", "has_secret", "has_auth_token", "secret", "auth_token"} {
			if _, exists := item[forbidden]; exists {
				t.Fatalf("%s GET /webhooks/ops-alerts leaked field %q: %v", actor.label, forbidden, item)
			}
		}
		if strings.Contains(showBody, "hooks.example.com") || strings.Contains(showBody, "query-secret") {
			t.Fatalf("%s GET /webhooks/ops-alerts leaked target URL: %s", actor.label, showBody)
		}

		// Non-admins cannot update, delete, or test.
		client.ActingAs(actor.user).PatchJSON("/snowy/api/v1/webhooks/ops-alerts", map[string]any{"enabled": false}).AssertStatus(http.StatusForbidden)
		client.ActingAs(actor.user).DeleteJSON("/snowy/api/v1/webhooks/ops-alerts").AssertStatus(http.StatusForbidden)
		client.ActingAs(actor.user).PostJSON("/snowy/api/v1/webhooks/ops-alerts/test", nil).AssertStatus(http.StatusForbidden)
	}

	// Admin PATCH validation + updates + credential clearing.
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/webhooks/ops-alerts", map[string]any{
		"secret":       "new-secret",
		"clear_secret": true,
	}).AssertStatus(http.StatusUnprocessableEntity)
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/webhooks/ops-alerts", map[string]any{
		"url": "https://127.0.0.1/blocked",
	}).AssertOK() // In Dev/testing mode loopback is allowed; test non-allowed SSRF range below:
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/webhooks/ops-alerts", map[string]any{
		"url": "https://169.254.169.254/latest",
	}).AssertStatus(http.StatusUnprocessableEntity)
	for _, badTok := range []string{
		"patch-canary-never-echo\r\nX-Inject: 1",
		"patch-canary-never-echo\x00nul",
		"patch-canary-never-echo\x7fdel",
	} {
		resp := client.ActingAs(&admin).PatchJSON("/snowy/api/v1/webhooks/ops-alerts", map[string]any{
			"auth_token": badTok,
		})
		resp.AssertStatus(http.StatusUnprocessableEntity)
		if strings.Contains(resp.Body, "patch-canary-never-echo") {
			t.Fatalf("PATCH invalid auth_token echoed raw token in response: %s", resp.Body)
		}
	}

	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/webhooks/ops-alerts", map[string]any{
		"url":              "https://hooks.example.com/v2",
		"enabled":          false,
		"clear_secret":     true,
		"clear_auth_token": true,
	}).AssertOK().
		AssertJSONPath("url", "https://hooks.example.com/v2").
		AssertJSONPath("enabled", false).
		AssertJSONPath("has_secret", false).
		AssertJSONPath("has_auth_token", false)

	// Missing target -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/missing").AssertStatus(http.StatusNotFound)
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/webhooks/missing", map[string]any{"enabled": true}).AssertStatus(http.StatusNotFound)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks/missing/test", nil).AssertStatus(http.StatusNotFound)
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/webhooks/missing").AssertStatus(http.StatusNotFound)

	// Admin DELETE -> 204, subsequent GET -> 404.
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/webhooks/ops-alerts").AssertStatus(http.StatusNoContent)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/ops-alerts").AssertStatus(http.StatusNotFound)
}

func TestWebhookProductionUnkeyedRejectsSecretsAndHTTP(t *testing.T) {
	t.Parallel()

	srv, err := tests.NewServer(t, t.Context(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "prodadmin", BootstrapAdminPassword: "prodadmin-password-123"},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	token := loginServerAdmin(t, srv, "prodadmin", "prodadmin-password-123")

	// Production without --webhook-allow-http rejects http:// URLs.
	rec := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks", token, `{"name":"plain-http","url":"http://hooks.example.com/events"}`)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST http:// in prod = %d %s, want 422", rec.Code, rec.Body.String())
	}

	// Production without --secret-key rejects storing secret or auth_token cleanly (422).
	rec = doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks", token, `{"name":"sec-hook","url":"https://hooks.example.com/events","secret":"top-secret"}`)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST with secret without --secret-key = %d %s, want 422", rec.Code, rec.Body.String())
	}
	rec = doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks", token, `{"name":"tok-hook","url":"https://hooks.example.com/events","auth_token":"tok-123"}`)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST with auth_token without --secret-key = %d %s, want 422", rec.Code, rec.Body.String())
	}

	// Production without --secret-key allows unauthenticated HTTPS targets (no secret/token).
	rec = doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks", token, `{"name":"open-hook","url":"https://hooks.example.com/events"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST open https target = %d %s, want 201", rec.Code, rec.Body.String())
	}

	// PATCH trying to add a secret without --secret-key also fails cleanly with 422.
	rec = doEncServerJSON(t, srv, http.MethodPatch, "/snowy/api/v1/webhooks/open-hook", token, `{"secret":"top-secret"}`)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH adding secret without --secret-key = %d %s, want 422", rec.Code, rec.Body.String())
	}

	// Testing a webhook that has a pre-existing encrypted secret while no key is configured
	// returns a clear 422 distinguishing "no secret key is configured" from a wrong key.
	if _, err := db.Exec(srv.App.Context(t.Context()), `UPDATE webhooks SET encrypted_secret = 'encv1:AAAA' WHERE name = 'open-hook'`); err != nil {
		t.Fatalf("seed encrypted_secret: %v", err)
	}
	rec = doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks/open-hook/test", token, ``)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "no secret key is configured") {
		t.Fatalf("POST /test unkeyed encrypted webhook = %d %s, want 422 mentioning no secret key is configured", rec.Code, rec.Body.String())
	}
}

func TestWebhookControlAuditAndStrictFailClosed(t *testing.T) {
	t.Parallel()

	sink := &memoryAuditSink{}
	srv, err := tests.NewServer(t, t.Context(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "auditadmin", BootstrapAdminPassword: "auditadmin-password-123"}, Audit: snowycfg.AuditConfig{Level: string(audit.LevelMutations), Mode: string(audit.ModeStrict), Sinks: []audit.Sink{sink}},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	token := loginServerAdmin(t, srv, "auditadmin", "auditadmin-password-123")

	// 1. Healthy strict audit: CRUD + Test emit ControlPlane.*Webhook events.
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	rec := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks", token, `{"name":"audited","url":"`+receiver.URL+`","secret":"my-secret"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /webhooks = %d %s", rec.Code, rec.Body.String())
	}
	rec = doEncServerJSON(t, srv, http.MethodPatch, "/snowy/api/v1/webhooks/audited", token, `{"enabled":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /webhooks/audited = %d %s", rec.Code, rec.Body.String())
	}
	rec = doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks/audited/test", token, ``)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /webhooks/audited/test = %d %s", rec.Code, rec.Body.String())
	}
	rec = doEncServerJSON(t, srv, http.MethodDelete, "/snowy/api/v1/webhooks/audited", token, ``)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /webhooks/audited = %d %s", rec.Code, rec.Body.String())
	}

	seenActions := map[string]bool{}
	events, rawLines := sink.snapshot()
	for _, ev := range events {
		if ev.Category == audit.CategoryControl && ev.Stage == audit.StageOutcome {
			seenActions[ev.Action] = true
		}
	}
	for _, rawEv := range rawLines {
		if bytes.Contains(rawEv, []byte("my-secret")) {
			t.Fatalf("audit event leaked webhook secret: %s", string(rawEv))
		}
	}
	for _, want := range []string{
		"ControlPlane.CreateWebhook",
		"ControlPlane.UpdateWebhook",
		"ControlPlane.TestWebhook",
		"ControlPlane.DeleteWebhook",
	} {
		if !seenActions[want] {
			t.Errorf("missing expected control audit outcome %q (got %v)", want, seenActions)
		}
	}

	// 2. Failing strict audit sink -> 503 Service Unavailable BEFORE mutating SQLite!
	sink.mu.Lock()
	sink.failErr = errors.New("simulated sink outage")
	sink.mu.Unlock()

	rec = doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks", token, `{"name":"blocked-by-audit","url":"`+receiver.URL+`"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict audit outage POST /webhooks = %d %s, want 503", rec.Code, rec.Body.String())
	}

	cnt, err := db.SelectOne[int](srv.App.Context(t.Context()), `SELECT COUNT(*) FROM webhooks WHERE name = 'blocked-by-audit'`)
	if err != nil {
		t.Fatalf("count webhooks: %v", err)
	}
	if cnt != 0 {
		t.Fatalf("expected 0 rows after strict audit 503, found %d", cnt)
	}
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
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

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	srv, err := tests.NewServer(t, t.Context(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "delivadmin", BootstrapAdminPassword: "delivadmin-password-123"}, Telemetry: snowycfg.TelemetryConfig{WebhookBackoffs: []time.Duration{0}, Logger: logger},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	adminToken := loginServerAdmin(t, srv, "delivadmin", "delivadmin-password-123")

	// Create an auditor service user & token to verify non-admin delivery inspection.
	rec := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/users", adminToken, `{"username":"deliv-auditor","kind":"service","role":"auditor"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /users = %d %s", rec.Code, rec.Body.String())
	}
	rec = doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/auth/tokens", adminToken, `{"name":"aud-tok","user":"deliv-auditor"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /auth/tokens = %d %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil || tokResp.Token == "" {
		t.Fatalf("decode auditor token: err=%v body=%s", err, rec.Body.String())
	}

	targetURL := "http://" + closedAddr + "/private-webhook/v1?secret=never-expose-query"
	rec = doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/webhooks", adminToken, `{"name":"opaque-target","url":"`+targetURL+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /webhooks = %d %s", rec.Code, rec.Body.String())
	}

	notifJSON, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{{
			ID:         "r1",
			TargetName: "opaque-target",
			Events:     []string{storage.EventObjectCreatedPut},
		}},
	})
	if err != nil {
		t.Fatalf("EncodeNotificationConfigJSON: %v", err)
	}
	srv.Notifications.Emit(storage.Bucket{
		Name:               "audit-test-bkt",
		NotificationConfig: notifJSON,
	}, notifications.Event{
		EventName: storage.EmittedObjectCreatedPut,
		ObjectKey: "trigger.txt",
	})

	var deliveries []notifications.DeliveryRecord
	var rawBody string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rec = doEncServerJSON(t, srv, http.MethodGet, "/snowy/api/v1/webhooks/opaque-target/deliveries", tokResp.Token, ``)
		if rec.Code != http.StatusOK {
			t.Fatalf("auditor GET /deliveries = %d %s", rec.Code, rec.Body.String())
		}
		rawBody = rec.Body.String()
		var delivPage struct {
			Items []notifications.DeliveryRecord `json:"items"`
		}
		deliveries = nil
		if err := json.Unmarshal(rec.Body.Bytes(), &delivPage); err == nil {
			deliveries = delivPage.Items
			if len(deliveries) == 1 && deliveries[0].Status == notifications.StatusFailed {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(deliveries) != 1 || deliveries[0].Status != notifications.StatusFailed {
		t.Fatalf("expected 1 failed delivery record, got %+v", deliveries)
	}
	if !strings.Contains(strings.ToLower(deliveries[0].LastError), "connection refused") {
		t.Fatalf("expected clean connection refused reason in last_error, got %q", deliveries[0].LastError)
	}

	var logs string
	logDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(logDeadline) {
		logs = logBuf.String()
		if strings.Contains(logs, "bucket event notification delivery failed") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(logs, "bucket event notification delivery failed") {
		t.Fatalf("expected failure warning in server logs, got %q", logs)
	}
	for _, forbidden := range []string{"127.0.0.1", closedPort, "/private-webhook/v1", "never-expose-query", "http://"} {
		if strings.Contains(rawBody, forbidden) {
			t.Fatalf("auditor GET /deliveries disclosed %q: %s", forbidden, rawBody)
		}
		if strings.Contains(logs, forbidden) {
			t.Fatalf("server failure logs disclosed %q: %s", forbidden, logs)
		}
	}
}

func loginServerAdmin(t *testing.T, srv *server.Server, username, password string) string {
	t.Helper()
	rec := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/login", "", `{"username":"`+username+`","password":"`+password+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /login = %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Token == "" {
		t.Fatalf("decode login response: err=%v body=%s", err, rec.Body.String())
	}
	return resp.Token
}
