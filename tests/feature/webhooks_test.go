package feature_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/server"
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

	// Empty list -> []
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks").AssertOK().AssertExactJSON([]any{})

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
		var list []map[string]any
		if err := json.Unmarshal([]byte(listBody), &list); err != nil || len(list) != 1 {
			t.Fatalf("%s GET /webhooks unexpected body: %s (err=%v)", actor.label, listBody, err)
		}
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

	srv, err := server.New(t.Context(), server.Config{
		HashingRounds:          hash.MinRounds,
		DataDir:                t.TempDir(),
		Dev:                    false,
		BootstrapAdminUsername: "prodadmin",
		BootstrapAdminPassword: "prodadmin-password-123",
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
	srv, err := server.New(t.Context(), server.Config{
		HashingRounds:          hash.MinRounds,
		DataDir:                t.TempDir(),
		Dev:                    true,
		BootstrapAdminUsername: "auditadmin",
		BootstrapAdminPassword: "auditadmin-password-123",
		AuditLevel:             string(audit.LevelMutations),
		AuditMode:              string(audit.ModeStrict),
		AuditSinks:             []audit.Sink{sink},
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
