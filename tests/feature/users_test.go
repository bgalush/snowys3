package feature_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestUsersRBACServiceConstraintsAndSelfPasswordUpdate(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "alpha-admin"
	})
	auditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "bravo-auditor"
	})
	member := client.Create(factories.User, func(u *models.User) {
		u.Username = "charlie-member"
	})

	// Unauthenticated requests return 401.
	client.GetJSON("/snowy/api/v1/users").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/users", map[string]any{}).AssertUnauthorized()
	client.GetJSON("/snowy/api/v1/users/" + member.Username).AssertUnauthorized()
	client.PatchJSON("/snowy/api/v1/users/"+member.Username, map[string]any{}).AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/users/" + member.Username).AssertUnauthorized()

	// GET /users: admin and auditor succeed (sorted username ASC, zero secrets); member receives 403.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/users").
		AssertOK().
		AssertJSONCount("items", 3).
		AssertJSONPath("items.0.username", "alpha-admin").
		AssertJSONPath("items.1.username", "bravo-auditor").
		AssertJSONPath("items.2.username", "charlie-member").
		AssertJSONMissingPath("items.0.password").
		AssertJSONMissingPath("items.0.remember_token").
		AssertJSONMissingPath("next_cursor")

	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/users").
		AssertOK().
		AssertJSONCount("items", 3).
		AssertJSONMissingPath("items.0.password")

	client.ActingAs(&member).GetJSON("/snowy/api/v1/users").AssertForbidden()

	// POST /users: member and auditor receive 403.
	client.ActingAs(&member).PostJSON("/snowy/api/v1/users", map[string]any{
		"username": "delta-user",
		"kind":     "human",
		"role":     "member",
		"password": "strong-password-123",
	}).AssertForbidden()

	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/users", map[string]any{
		"username": "delta-user",
		"kind":     "human",
		"role":     "member",
		"password": "strong-password-123",
	}).AssertForbidden()

	// POST /users: admin creates human user (201) and service user (201, no password).
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/users", map[string]any{
		"username": "delta-human",
		"kind":     "human",
		"role":     "member",
		"password": "strong-password-123",
	}).
		AssertCreated().
		AssertJSONPath("username", "delta-human").
		AssertJSONPath("kind", "human").
		AssertJSONPath("role", "member").
		AssertJSONPath("created_by_id", admin.ID).
		AssertJSONMissingPath("password")

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/users", map[string]any{
		"username": "ci-service",
		"kind":     "service",
		"role":     "member",
	}).
		AssertCreated().
		AssertJSONPath("username", "ci-service").
		AssertJSONPath("kind", "service").
		AssertJSONPath("role", "member")

	// Service account rejects password on POST and PATCH (422 on password) and cannot login (401).
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/users", map[string]any{
		"username": "bad-service",
		"kind":     "service",
		"role":     "member",
		"password": "should-not-be-allowed",
	}).AssertUnprocessable().AssertInvalid("password")

	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/users/ci-service", map[string]any{
		"password": "should-not-be-allowed",
	}).AssertUnprocessable().AssertInvalid("password")

	client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username": "ci-service",
		"password": "should-not-be-allowed",
	}).AssertUnauthorized()

	// Validation: invalid username slug returns 422; duplicate username returns 409 Conflict.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/users", map[string]any{
		"username": "Bad_User",
		"kind":     "human",
		"role":     "member",
		"password": "strong-password-123",
	}).AssertUnprocessable().AssertInvalid("username")

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/users", map[string]any{
		"username": "delta-human",
		"kind":     "human",
		"role":     "member",
		"password": "strong-password-123",
	}).AssertStatus(http.StatusConflict)

	// GET /users/{user}: admin, auditor, and self succeed; member querying another user gets 403; missing -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/users/" + member.Username).AssertOK()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/users/" + member.Username).AssertOK()
	client.ActingAs(&member).GetJSON("/snowy/api/v1/users/" + member.Username).AssertOK()
	client.ActingAs(&member).GetJSON("/snowy/api/v1/users/" + auditor.Username).AssertForbidden()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/users/no-such-user").AssertNotFound()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/users/no-such-user").AssertNotFound()

	// Self password update allowed for member and auditor, while role/disabled changes return 403.
	client.ActingAs(&member).PatchJSON("/snowy/api/v1/users/"+member.Username, map[string]any{
		"password": "member-new-password",
	}).AssertOK()
	client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username": member.Username,
		"password": "member-new-password",
	}).AssertOK()

	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/users/"+auditor.Username, map[string]any{
		"password": "auditor-new-password",
	}).AssertOK()
	client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username": auditor.Username,
		"password": "auditor-new-password",
	}).AssertOK()

	client.ActingAs(&member).PatchJSON("/snowy/api/v1/users/"+member.Username, map[string]any{
		"role": "admin",
	}).AssertForbidden()
	client.ActingAs(&member).PatchJSON("/snowy/api/v1/users/"+member.Username, map[string]any{
		"disabled": true,
	}).AssertForbidden()
	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/users/"+auditor.Username, map[string]any{
		"role": "admin",
	}).AssertForbidden()
	client.ActingAs(&member).PatchJSON("/snowy/api/v1/users/"+auditor.Username, map[string]any{
		"password": "other-user-password",
	}).AssertForbidden()

	// DELETE /users/{user}: auditor and member receive 403; admin succeeds (204) and cascades tokens.
	client.ActingAs(&member).DeleteJSON("/snowy/api/v1/users/delta-human").AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/users/delta-human").AssertForbidden()

	deltaUser, err := model.Query[models.User]().WhereEq("username", "delta-human").First(client.Context())
	if err != nil {
		t.Fatalf("find delta-human: %v", err)
	}
	client.Create(factories.APIToken, func(tok *models.APIToken) {
		tok.UserID = deltaUser.ID
	})
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/users/delta-human").AssertNoContent()
	client.AssertDatabaseMissing("users", db.Values{"username": "delta-human"})
	client.AssertDatabaseMissing("api_tokens", db.Values{"user_id": deltaUser.ID})
}

func TestLastHumanAdminConflictProtectionAndBucketOwnershipRestrict(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	soleAdmin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "sole-admin"
	})
	// Service admin and disabled human admin MUST NOT satisfy the last-enabled-human-admin invariant.
	client.Create(factories.ServiceUser, func(u *models.User) {
		u.Username = "svc-admin"
		u.Role = models.RoleAdmin
	})
	client.Create(factories.Admin, func(u *models.User) {
		u.Username = "disabled-human-admin"
		u.DisabledAt = new(client.Now())
	})

	// Demote, disable, or delete sole enabled human admin -> 409 Conflict.
	client.ActingAs(&soleAdmin).PatchJSON("/snowy/api/v1/users/"+soleAdmin.Username, map[string]any{
		"role": "member",
	}).AssertConflict()

	client.ActingAs(&soleAdmin).PatchJSON("/snowy/api/v1/users/"+soleAdmin.Username, map[string]any{
		"disabled": true,
	}).AssertConflict()

	client.ActingAs(&soleAdmin).DeleteJSON("/snowy/api/v1/users/" + soleAdmin.Username).
		AssertConflict()

	// User owning a bucket cannot be deleted (409 Conflict).
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "bucket-owner"
	})
	if _, err := services.From(client.Context()).Store.CreateBucket(client.Context(), storage.CreateBucketInput{
		Name:        "alice-owned-bucket",
		StorageType: storage.StorageCAS,
		OwnerID:     &alice.ID,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	client.ActingAs(&soleAdmin).DeleteJSON("/snowy/api/v1/users/" + alice.Username).
		AssertConflict()
	client.AssertDatabaseHas("users", db.Values{"id": alice.ID})
}

func TestConcurrentLastHumanAdminDemotionAndDeletionRace(t *testing.T) {
	t.Parallel()

	srv, err := tests.NewServer(t, context.Background(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "admin-one", BootstrapAdminPassword: "admin-password-123"}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 1}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Log in as admin-one, create service admin + second human admin, and mint a bearer token for svc-admin.
	loginRec := doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/login", "", map[string]any{
		"username": "admin-one",
		"password": "admin-password-123",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin-one login = %d, want 200 (body=%s)", loginRec.Code, loginRec.Body.String())
	}
	adminBearer := decodeJSON[actions.LoginResult](t, loginRec.Body.Bytes()).Token

	if rec := doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/users", adminBearer, map[string]any{
		"username": "svc-admin",
		"kind":     "service",
		"role":     "admin",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create svc-admin = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	if rec := doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/users", adminBearer, map[string]any{
		"username": "admin-two",
		"kind":     "human",
		"role":     "admin",
		"password": "admin-password-456",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create admin-two = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	svcTokRec := doServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/tokens", adminBearer, map[string]any{
		"name": "svc-runner",
		"user": "svc-admin",
	})
	if svcTokRec.Code != http.StatusCreated {
		t.Fatalf("create svc-admin token = %d, want 201 (body=%s)", svcTokRec.Code, svcTokRec.Body.String())
	}
	svcBearer := decodeJSON[actions.CreateTokenResult](t, svcTokRec.Body.Bytes()).Token

	// Race 1: Concurrent demotion of admin-one and admin-two leaves 1 enabled human admin.
	demoteStatuses := runTwoConcurrentRequests(t, srv.Handler,
		concurrentReq{method: http.MethodPatch, target: "/snowy/api/v1/users/admin-one", bearer: svcBearer, body: map[string]any{"role": "member"}},
		concurrentReq{method: http.MethodPatch, target: "/snowy/api/v1/users/admin-two", bearer: svcBearer, body: map[string]any{"role": "member"}},
	)
	slices.Sort(demoteStatuses)
	if len(demoteStatuses) != 2 || demoteStatuses[0] != http.StatusOK || demoteStatuses[1] != http.StatusConflict {
		t.Fatalf("concurrent demotion statuses = %v, want [200, 409]", demoteStatuses)
	}

	appCtx := srv.App.Context(context.Background())
	humanAdminCount, err := db.SelectOne[int](appCtx, "SELECT COUNT(*) FROM users WHERE kind = 'human' AND role = 'admin' AND disabled_at IS NULL")
	if err != nil || humanAdminCount != 1 {
		t.Fatalf("enabled human admins after concurrent demotion = (%d, %v), want (1, nil)", humanAdminCount, err)
	}

	// Restore both to admin so we can race concurrent deletion.
	for _, u := range []string{"admin-one", "admin-two"} {
		if rec := doServerJSON(t, srv.Handler, http.MethodPatch, "/snowy/api/v1/users/"+u, svcBearer, map[string]any{"role": "admin"}); rec.Code != http.StatusOK {
			t.Fatalf("restore %s to admin = %d, want 200 (body=%s)", u, rec.Code, rec.Body.String())
		}
	}

	// Race 2: Concurrent deletion of admin-one and admin-two leaves 1 enabled human admin.
	deleteStatuses := runTwoConcurrentRequests(t, srv.Handler,
		concurrentReq{method: http.MethodDelete, target: "/snowy/api/v1/users/admin-one", bearer: svcBearer},
		concurrentReq{method: http.MethodDelete, target: "/snowy/api/v1/users/admin-two", bearer: svcBearer},
	)
	slices.Sort(deleteStatuses)
	if len(deleteStatuses) != 2 || deleteStatuses[0] != http.StatusNoContent || deleteStatuses[1] != http.StatusConflict {
		t.Fatalf("concurrent deletion statuses = %v, want [204, 409]", deleteStatuses)
	}

	humanAdminCount, err = db.SelectOne[int](appCtx, "SELECT COUNT(*) FROM users WHERE kind = 'human' AND role = 'admin' AND disabled_at IS NULL")
	if err != nil || humanAdminCount != 1 {
		t.Fatalf("enabled human admins after concurrent deletion = (%d, %v), want (1, nil)", humanAdminCount, err)
	}
}

type concurrentReq struct {
	method string
	target string
	bearer string
	body   any
}

func runTwoConcurrentRequests(t *testing.T, handler http.Handler, r1, r2 concurrentReq) []int {
	t.Helper()
	ready := make(chan struct{})
	statuses := make(chan int, 2)
	var wg sync.WaitGroup

	for _, r := range []concurrentReq{r1, r2} {
		wg.Go(func() {
			<-ready
			rec := doServerJSON(t, handler, r.method, r.target, r.bearer, r.body)
			statuses <- rec.Code
		})
	}
	close(ready)
	wg.Wait()
	close(statuses)

	var out []int
	for code := range statuses {
		out = append(out, code)
	}
	return out
}

func decodeJSON[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("json.Unmarshal: %v (body=%s)", err, string(raw))
	}
	return v
}
