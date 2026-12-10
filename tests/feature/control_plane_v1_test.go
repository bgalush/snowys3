package feature_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/backups"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestAuthTokenShowRBACLookupAndAudit(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "tok-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "tok-auditor" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "tok-alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "tok-bob" })

	aliceTok := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "alice-deploy",
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	auditorTok := client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "auditor-readonly",
		"user": auditor.Username,
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	// Unauthenticated -> 401.
	client.GetJSON("/snowy/api/v1/auth/tokens/" + aliceTok.TokenInfo.TokenID).AssertUnauthorized()

	// Owner can fetch by token_id and by name, never exposing secret or hash.
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/auth/tokens/"+aliceTok.TokenInfo.TokenID).
		AssertOK().
		AssertJSONPath("token_id", aliceTok.TokenInfo.TokenID).
		AssertJSONPath("name", "alice-deploy").
		AssertJSONPath("user_id", alice.ID).
		AssertJSONMissingPath("token").
		AssertJSONMissingPath("token_hash")

	client.ActingAs(&alice).GetJSON("/snowy/api/v1/auth/tokens/alice-deploy").
		AssertOK().
		AssertJSONPath("token_id", aliceTok.TokenInfo.TokenID)

	// Auditor can view own token, but NOT another user's token.
	client.WithToken(auditorTok.Token).GetJSON("/snowy/api/v1/auth/tokens/"+auditorTok.TokenInfo.TokenID).
		AssertOK().
		AssertJSONPath("token_id", auditorTok.TokenInfo.TokenID)
	client.WithToken(auditorTok.Token).GetJSON("/snowy/api/v1/auth/tokens/" + aliceTok.TokenInfo.TokenID).
		AssertForbidden()

	// Member Bob cannot view Alice's token by token_id or by name+?user=.
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/auth/tokens/" + aliceTok.TokenInfo.TokenID).AssertForbidden()
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/auth/tokens/alice-deploy?user=" + alice.Username).AssertForbidden()

	// Admin can view Alice's token by token_id and by name+?user=; missing -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/auth/tokens/"+aliceTok.TokenInfo.TokenID).
		AssertOK().
		AssertJSONPath("token_id", aliceTok.TokenInfo.TokenID)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/auth/tokens/alice-deploy?user="+alice.Username).
		AssertOK().
		AssertJSONPath("token_id", aliceTok.TokenInfo.TokenID)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/auth/tokens/no-such-token").AssertNotFound()
}

func TestBucketVersioningLifecycleLockAndEncryptionEndpoints(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "cfg-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "cfg-auditor" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "cfg-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "cfg-collab" })
	other := client.Create(factories.User, func(u *models.User) { u.Username = "cfg-other" })

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "cfg-cas",
		"storage_type": "cas",
	}).AssertCreated()
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "cfg-ft",
		"storage_type": "filetree",
	}).AssertCreated()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "list", "manage"},
	}).AssertOK()

	// --- 1. Versioning (GET|PUT /buckets/{bucket}/versioning) ---
	client.GetJSON("/snowy/api/v1/buckets/cfg-cas/versioning").AssertUnauthorized()
	client.ActingAs(&other).GetJSON("/snowy/api/v1/buckets/cfg-cas/versioning").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled"}).AssertForbidden()
	client.ActingAs(&auditor).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled"}).AssertForbidden()

	// Initial state is always 200 {bucket, status: "unversioned"} for owner, admin, and auditor; collaborator -> 403.
	client.ActingAs(&collab).GetJSON("/snowy/api/v1/buckets/cfg-cas/versioning").AssertForbidden()
	for _, actor := range []*models.User{&owner, &admin, &auditor} {
		client.ActingAs(actor).GetJSON("/snowy/api/v1/buckets/cfg-cas/versioning").
			AssertOK().
			AssertJSONPath("bucket", "cfg-cas").
			AssertJSONPath("status", "unversioned")
	}

	// Strict JSON + validation errors.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled", "extra": 1}).
		AssertStatus(http.StatusBadRequest)
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "unversioned"}).
		AssertUnprocessable().AssertInvalid("status")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "bogus"}).
		AssertUnprocessable().AssertInvalid("status")
	// Filetree rejects versioning -> 409 Conflict.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-ft/versioning", map[string]any{"status": "enabled"}).
		AssertConflict()

	// Enable -> suspend -> re-enable on CAS bucket.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled"}).
		AssertOK().AssertJSONPath("status", "enabled")
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "suspended"}).
		AssertOK().AssertJSONPath("status", "suspended")

	// --- 2. Object Lock (GET|PUT /buckets/{bucket}/lock) ---
	client.GetJSON("/snowy/api/v1/buckets/cfg-cas/lock").AssertUnauthorized()
	client.ActingAs(&other).GetJSON("/snowy/api/v1/buckets/cfg-cas/lock").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": true}).AssertForbidden()
	client.ActingAs(&auditor).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": true}).AssertForbidden()

	// Always 200 when disabled.
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/lock").
		AssertOK().
		AssertJSONPath("bucket", "cfg-cas").
		AssertJSONPath("enabled", false).
		AssertJSONMissingPath("default_retention")

	// Cannot enable Object Lock while versioning is suspended -> 409; filetree -> 409.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": true}).AssertConflict()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-ft/lock", map[string]any{"enabled": true}).AssertConflict()

	// Re-enable versioning, then verify lock validation errors.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled"}).AssertOK()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": false}).
		AssertUnprocessable().AssertInvalid("enabled")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{
		"enabled":           true,
		"default_retention": map[string]any{"mode": "GOVERNANCE", "days": 5, "years": 1},
	}).AssertUnprocessable().AssertInvalid("default_retention")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{
		"enabled": true,
		"extra":   "bad",
	}).AssertStatus(http.StatusBadRequest)

	// Enable Object Lock with default retention, then clear default retention.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{
		"enabled":           true,
		"default_retention": map[string]any{"mode": "GOVERNANCE", "days": 30},
	}).
		AssertOK().
		AssertJSONPath("enabled", true).
		AssertJSONPath("default_retention.mode", "GOVERNANCE").
		AssertJSONPath("default_retention.days", 30)

	// Suspending versioning on an Object-Lock-enabled bucket MUST return 409 Conflict.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "suspended"}).
		AssertConflict()

	// Clear default retention with default_retention: null.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{
		"enabled":           true,
		"default_retention": nil,
	}).
		AssertOK().
		AssertJSONPath("enabled", true).
		AssertJSONMissingPath("default_retention")

	// --- 3. Lifecycle (GET|PUT|DELETE /buckets/{bucket}/lifecycle) ---
	client.GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertUnauthorized()
	client.ActingAs(&other).GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle", map[string]any{"rules": []any{}}).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertForbidden()

	// Unconfigured lifecycle returns 404.
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertNotFound()

	// Strict JSON + rule validation errors.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle", map[string]any{"unknown": 1}).
		AssertStatus(http.StatusBadRequest)
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle", map[string]any{"rules": []any{}}).
		AssertUnprocessable().AssertInvalid("rules")

	// PUT with omitted rule ID auto-assigns an ID and persists cleanly.
	putLC := client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle", map[string]any{
		"rules": []map[string]any{
			{
				"status":     "Enabled",
				"filter":     map[string]any{"prefix": "logs/"},
				"expiration": map[string]any{"days": 7},
			},
		},
	}).
		AssertOK().
		AssertJSONPath("bucket", "cfg-cas").
		AssertJSONCount("rules", 1).
		AssertJSONPath("rules.0.status", "Enabled").
		AssertJSONPath("rules.0.filter.prefix", "logs/").
		AssertJSONPath("rules.0.expiration.days", 7).
		JSON[actions.BucketLifecycle]()
	if putLC.Rules[0].ID == "" {
		t.Fatal("expected server to auto-assign lifecycle rule ID")
	}

	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").
		AssertOK().
		AssertJSONPath("rules.0.id", putLC.Rules[0].ID)

	// Idempotent DELETE -> 204, subsequent GET -> 404.
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertNoContent()
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertNoContent()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertNotFound()

	// --- 4. Encryption (GET|PUT|DELETE /buckets/{bucket}/encryption) ---
	client.GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertUnauthorized()
	client.ActingAs(&other).GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/cfg-cas/encryption", map[string]any{"sse_algorithm": "AES256"}).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertForbidden()

	// Unconfigured encryption returns 404.
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertNotFound()

	// Invalid algorithm -> 422; unknown JSON -> 400; filetree -> 409.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/encryption", map[string]any{"sse_algorithm": "aws:kms"}).
		AssertUnprocessable().AssertInvalid("sse_algorithm")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/encryption", map[string]any{"sse_algorithm": "AES256", "extra": true}).
		AssertStatus(http.StatusBadRequest)
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-ft/encryption", map[string]any{"sse_algorithm": "AES256"}).
		AssertConflict()

	// Keyed test server enables SSE-S3 encryption -> 200, GET -> 200, idempotent DELETE -> 204, GET -> 404.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/encryption", map[string]any{"sse_algorithm": "AES256"}).
		AssertOK().
		AssertJSONPath("bucket", "cfg-cas").
		AssertJSONPath("sse_algorithm", "AES256")
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").
		AssertOK().
		AssertJSONPath("sse_algorithm", "AES256")
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertNoContent()
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertNoContent()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertNotFound()

	// Unkeyed production server (no SSE master key) returns 422 Unprocessable Entity when enabling SSE-S3.
	unkeyedSrv, err := tests.NewServer(t, t.Context(), server.Config{
		Dev:     false,
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security: snowycfg.SecurityConfig{
			HashingRounds:          hash.MinRounds,
			BootstrapAdminUsername: "admin",
			BootstrapAdminPassword: "unkeyed-admin-password-123",
		},
	})
	if err != nil {
		t.Fatalf("tests.NewServer(unkeyed): %v", err)
	}
	defer func() { _ = unkeyedSrv.Close() }()
	unkeyedTok := loginServerAdmin(t, unkeyedSrv, "admin", "unkeyed-admin-password-123")
	doControlJSON(t, unkeyedSrv, http.MethodPost, "/snowy/api/v1/buckets", unkeyedTok, map[string]any{
		"name":         "unkeyed-cas",
		"storage_type": "cas",
	}).assertStatus(t, http.StatusCreated)
	unkeyedPut := doControlJSON(t, unkeyedSrv, http.MethodPut, "/snowy/api/v1/buckets/unkeyed-cas/encryption", unkeyedTok, map[string]any{
		"sse_algorithm": "AES256",
	})
	unkeyedPut.assertStatus(t, http.StatusUnprocessableEntity)
	if !unkeyedPut.contains(`"sse_algorithm"`) || !unkeyedPut.contains("master-key") {
		t.Fatalf("expected uniform errors.sse_algorithm with master-key message on unkeyed PUT /encryption, got: %s", unkeyedPut.body)
	}
}

func TestBucketConfigEndpointsEncryptionKeyedAndStrictAudit(t *testing.T) {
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

	// Dev: true auto-generates an ephemeral SSE master key so encryption PUT succeeds.
	srv, err := tests.NewServer(t, t.Context(), server.Config{
		Dev:     true,
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security: snowycfg.SecurityConfig{
			HashingRounds:          hash.MinRounds,
			BootstrapAdminUsername: "admin",
			BootstrapAdminPassword: "audit-admin-password-123",
		},
		Audit: snowycfg.AuditConfig{Dispatcher: disp},
	})
	if err != nil {
		t.Fatalf("tests.NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	token := loginServerAdmin(t, srv, "admin", "audit-admin-password-123")

	// Create a token and inspect it via GET /auth/tokens/{token}.
	tokRes := doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/auth/tokens", token, map[string]any{
		"name": "audit-show-tok",
	})
	tokRes.assertStatus(t, http.StatusCreated)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/auth/tokens/audit-show-tok", token, nil).
		assertStatus(t, http.StatusOK)

	// Create CAS bucket and exercise all 4 new bucket-config endpoints.
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets", token, map[string]any{
		"name":         "audit-cfg-bkt",
		"storage_type": "cas",
	}).assertStatus(t, http.StatusCreated)

	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-cfg-bkt/versioning", token, nil).
		assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodPut, "/snowy/api/v1/buckets/audit-cfg-bkt/versioning", token, map[string]any{
		"status": "enabled",
	}).assertStatus(t, http.StatusOK)

	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-cfg-bkt/lock", token, nil).
		assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodPut, "/snowy/api/v1/buckets/audit-cfg-bkt/lock", token, map[string]any{
		"enabled":           true,
		"default_retention": map[string]any{"mode": "GOVERNANCE", "days": 14},
	}).assertStatus(t, http.StatusOK)

	doControlJSON(t, srv, http.MethodPut, "/snowy/api/v1/buckets/audit-cfg-bkt/lifecycle", token, map[string]any{
		"rules": []map[string]any{{
			"id":         "r1",
			"status":     "Enabled",
			"filter":     map[string]any{"prefix": "tmp/"},
			"expiration": map[string]any{"days": 3},
		}},
	}).assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-cfg-bkt/lifecycle", token, nil).
		assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodDelete, "/snowy/api/v1/buckets/audit-cfg-bkt/lifecycle", token, nil).
		assertStatus(t, http.StatusNoContent)

	encPut := doControlJSON(t, srv, http.MethodPut, "/snowy/api/v1/buckets/audit-cfg-bkt/encryption", token, map[string]any{
		"sse_algorithm": "AES256",
	})
	encPut.assertStatus(t, http.StatusOK)
	if !encPut.contains(`"sse_algorithm":"AES256"`) {
		t.Fatalf("unexpected encryption PUT body: %s", encPut.body)
	}
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-cfg-bkt/encryption", token, nil).
		assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodDelete, "/snowy/api/v1/buckets/audit-cfg-bkt/encryption", token, nil).
		assertStatus(t, http.StatusNoContent)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-cfg-bkt/encryption", token, nil).
		assertStatus(t, http.StatusNotFound)

	events, _ := sink.snapshot()
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.Action] = true
	}
	for _, want := range []string{
		"ControlPlane.GetToken",
		"ControlPlane.GetBucketVersioning",
		"ControlPlane.PutBucketVersioning",
		"ControlPlane.GetBucketLock",
		"ControlPlane.PutBucketLock",
		"ControlPlane.GetBucketLifecycle",
		"ControlPlane.PutBucketLifecycle",
		"ControlPlane.DeleteBucketLifecycle",
		"ControlPlane.GetBucketEncryption",
		"ControlPlane.PutBucketEncryption",
		"ControlPlane.DeleteBucketEncryption",
	} {
		if !seen[want] {
			t.Fatalf("missing audit action %q in %v", want, seen)
		}
	}

	// Strict audit failure must fail closed with 503 BEFORE mutating encryption config.
	sink.mu.Lock()
	sink.failErr = errors.New("audit sink down")
	sink.mu.Unlock()
	doControlJSON(t, srv, http.MethodPut, "/snowy/api/v1/buckets/audit-cfg-bkt/encryption", token, map[string]any{
		"sse_algorithm": "AES256",
	}).assertStatus(t, http.StatusServiceUnavailable)
	sink.mu.Lock()
	sink.failErr = nil
	sink.mu.Unlock()
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-cfg-bkt/encryption", token, nil).
		assertStatus(t, http.StatusNotFound)
}

func TestControlPlaneCollectionPaginationAcrossAllEndpoints(t *testing.T) {
	t.Parallel()

	client, _, _ := newBackupsTestClient(t, nil)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "pg-admin" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "pg-member" })
	u1 := client.Create(factories.User, func(u *models.User) { u.Username = "pg-u1" })
	u2 := client.Create(factories.User, func(u *models.User) { u.Username = "pg-u2" })
	u3 := client.Create(factories.User, func(u *models.User) { u.Username = "pg-u3" })

	// Seed 5 buckets, 5 keys, 5 tokens, 3 grants, 5 webhooks, 3 backups, 5 deliveries.
	for i := 1; i <= 5; i++ {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name": fmt.Sprintf("pg-bkt-%d", i),
		}).AssertCreated()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/keys", map[string]any{
			"name":   fmt.Sprintf("pg-key-%d", i),
			"grants": "inherit",
		}).AssertCreated()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
			"name": fmt.Sprintf("pg-tok-%d", i),
		}).AssertCreated()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
			"name": fmt.Sprintf("pg-hook-%d", i),
			"url":  fmt.Sprintf("https://hooks.example.com/%d", i),
		}).AssertCreated()
	}
	for _, grantee := range []string{member.Username, u1.Username, u2.Username, u3.Username} {
		client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/pg-bkt-1/grants/"+grantee, map[string]any{
			"permissions": []string{"read"},
		}).AssertOK()
	}
	for i := 0; i < 3; i++ {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/backups", nil).AssertCreated()
		client.Travel(time.Hour)
	}
	// Seed 5 real webhook delivery records into the in-memory ring via a local httptest receiver.
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	svc := services.From(client.Context())
	if svc.Notifications != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = svc.Notifications.Close(closeCtx)
		cancel()
	}
	svc.Notifications = notifications.NewDispatcher(notifications.Config{
		Client: webhook.NewClient(webhook.ClientConfig{
			AllowHTTP:    true,
			AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
		}),
		Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
			if name == "pg-hook-1" {
				return notifications.ResolvedTarget{Name: name, URL: receiver.URL, Enabled: true}, true, nil
			}
			return notifications.ResolvedTarget{}, false, nil
		}),
	})
	notifJSON, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{{
			ID:         "r1",
			TargetName: "pg-hook-1",
			Events:     []string{storage.EventObjectCreatedPut},
		}},
	})
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	for i := 1; i <= 5; i++ {
		svc.Notifications.Emit(storage.Bucket{
			Name:               "pg-bkt-1",
			NotificationConfig: notifJSON,
		}, notifications.Event{
			EventName: storage.EmittedObjectCreatedPut,
			ObjectKey: fmt.Sprintf("obj-%d.txt", i),
		})
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(svc.Notifications.RecentDeliveries("pg-hook-1")) == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(svc.Notifications.RecentDeliveries("pg-hook-1")); got != 5 {
		t.Fatalf("expected 5 recent deliveries, got %d", got)
	}

	collectAll := func(path string, keyField string, limit int) ([]string, string) {
		t.Helper()
		var ids []string
		var firstCursor string
		cursor := ""
		for pageNum := 0; pageNum < 20; pageNum++ {
			q := url.Values{"limit": {fmt.Sprintf("%d", limit)}}
			if cursor != "" {
				q.Set("cursor", cursor)
			}
			res := client.ActingAs(&admin).GetJSON(path + "?" + q.Encode()).AssertOK()
			var page struct {
				Items      []map[string]any `json:"items"`
				NextCursor string           `json:"next_cursor"`
			}
			if err := json.Unmarshal([]byte(res.Body), &page); err != nil {
				t.Fatalf("GET %s unmarshal: %v (%s)", path, err, res.Body)
			}
			for _, item := range page.Items {
				ids = append(ids, fmt.Sprint(item[keyField]))
			}
			if firstCursor == "" && page.NextCursor != "" {
				firstCursor = page.NextCursor
			}
			if page.NextCursor == "" {
				// Final page MUST omit next_cursor cleanly.
				res.AssertJSONMissingPath("next_cursor")
				return ids, firstCursor
			}
			cursor = page.NextCursor
		}
		t.Fatalf("pagination did not terminate for %s", path)
		return nil, ""
	}

	usersIDs, usersCursor := collectAll("/snowy/api/v1/users", "username", 2)
	if len(usersIDs) != 5 || usersCursor == "" {
		t.Fatalf("users paginated = %v (cursor=%q)", usersIDs, usersCursor)
	}
	bucketsIDs, bucketsCursor := collectAll("/snowy/api/v1/buckets", "name", 2)
	if len(bucketsIDs) != 5 || bucketsCursor == "" {
		t.Fatalf("buckets paginated = %v", bucketsIDs)
	}
	keysIDs, _ := collectAll("/snowy/api/v1/keys", "name", 2)
	if len(keysIDs) != 5 {
		t.Fatalf("keys paginated = %v", keysIDs)
	}
	tokensIDs, _ := collectAll("/snowy/api/v1/auth/tokens", "name", 2)
	if len(tokensIDs) != 5 {
		t.Fatalf("tokens paginated = %v", tokensIDs)
	}
	backupsIDs, _ := collectAll("/snowy/api/v1/backups", "name", 2)
	if len(backupsIDs) != 3 {
		t.Fatalf("backups paginated = %v", backupsIDs)
	}
	webhooksIDs, _ := collectAll("/snowy/api/v1/webhooks", "name", 2)
	if len(webhooksIDs) != 5 {
		t.Fatalf("webhooks paginated = %v", webhooksIDs)
	}
	grantsIDs, grantsCursor := collectAll("/snowy/api/v1/buckets/pg-bkt-1/grants", "username", 2)
	if len(grantsIDs) != 4 || grantsCursor == "" {
		t.Fatalf("grants paginated = %v", grantsIDs)
	}
	deliveriesIDs, deliveriesCursor := collectAll("/snowy/api/v1/webhooks/pg-hook-1/deliveries", "delivery_id", 2)
	if len(deliveriesIDs) != 5 || deliveriesCursor == "" {
		t.Fatalf("deliveries paginated = %v", deliveriesIDs)
	}

	// Verify BackupInfo type is imported cleanly (sanity check).
	_ = backups.BackupInfo{}

	// Validation errors: invalid & present-but-empty limit -> 422 (errors.limit);
	// malformed, present-but-empty, cross-resource, & cross-parent cursor -> 422 (errors.cursor).
	for _, badLimit := range []string{"", "0", "-1", "1001", "abc", "1&limit=2"} {
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/users?limit=" + badLimit).
			AssertUnprocessable().AssertInvalid("limit")
	}
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/users?cursor=").
		AssertUnprocessable().AssertInvalid("cursor")
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/users?cursor=not-valid-cursor!!!").
		AssertUnprocessable().AssertInvalid("cursor")
	// Cross-resource cursor (users cursor supplied to /buckets) MUST return 422 on cursor.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets?cursor=" + url.QueryEscape(usersCursor)).
		AssertUnprocessable().AssertInvalid("cursor")
	// Cross-parent-scope cursors (bucket-1 grants cursor on bucket-2; hook-1 deliveries cursor on hook-2) -> 422.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/pg-bkt-2/grants?cursor=" + url.QueryEscape(grantsCursor)).
		AssertUnprocessable().AssertInvalid("cursor")
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/webhooks/pg-hook-2/deliveries?cursor=" + url.QueryEscape(deliveriesCursor)).
		AssertUnprocessable().AssertInvalid("cursor")

	// Authorization MUST precede pagination validation: member calling GET /users?limit=0 gets 403, not 422.
	client.ActingAs(&member).GetJSON("/snowy/api/v1/users?limit=0").AssertForbidden()
	client.ActingAs(&member).GetJSON("/snowy/api/v1/backups?limit=0").AssertForbidden()
	client.ActingAs(&member).GetJSON("/snowy/api/v1/webhooks/pg-hook-1/deliveries?limit=0").AssertForbidden()
}

func TestBucketConfigStrictJSONBodiesAndStructuredCORSInterop(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "strict-owner" })
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "strict-bkt",
		"storage_type": "cas",
	}).AssertCreated()

	// Oversized (>64 KiB) bodies return 413 Request Entity Too Large on config PUT endpoints.
	oversized := `{"block_public_acls":true,"pad":"` + strings.Repeat("a", 70*1024) + `"}`
	for _, endpoint := range []string{
		"/snowy/api/v1/buckets/strict-bkt/public-access-block",
		"/snowy/api/v1/buckets/strict-bkt/website",
		"/snowy/api/v1/buckets/strict-bkt/notifications",
		"/snowy/api/v1/buckets/strict-bkt/versioning",
		"/snowy/api/v1/buckets/strict-bkt/lock",
		"/snowy/api/v1/buckets/strict-bkt/encryption",
	} {
		client.ActingAs(&owner).PutBody(endpoint, "application/json", []byte(oversized)).
			AssertStatus(http.StatusRequestEntityTooLarge)
		// Trailing JSON token and top-level null return 400 Bad Request.
		client.ActingAs(&owner).PutBody(endpoint, "application/json", []byte(`{}{}`)).
			AssertStatus(http.StatusBadRequest)
		client.ActingAs(&owner).PutBody(endpoint, "application/json", []byte(`null`)).
			AssertStatus(http.StatusBadRequest)
	}
	// POST /lifecycle/run also rejects top-level JSON null with 400 (never silently running dry_run=false).
	client.ActingAs(&owner).PostBody("/snowy/api/v1/buckets/strict-bkt/lifecycle/run", "application/json", []byte(`null`)).
		AssertStatus(http.StatusBadRequest)

	// Structured Bucket.cors_rules interoperates with storage PutBucketCors / GetBucketCors!
	maxAge := 3600
	client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/strict-bkt", map[string]any{
		"cors_rules": []storage.CORSRule{
			{
				ID:             "web-read",
				AllowedOrigins: []string{"https://app.example.com"},
				AllowedMethods: []string{"GET", "HEAD"},
				AllowedHeaders: []string{"Authorization"},
				ExposeHeaders:  []string{"ETag"},
				MaxAgeSeconds:  &maxAge,
			},
		},
	}).
		AssertOK().
		AssertJSONCount("cors_rules", 1).
		AssertJSONPath("cors_rules.0.ID", "web-read").
		AssertJSONPath("cors_rules.0.MaxAgeSeconds", 3600)

	// Storage layer reads the exact same JSON rules.
	store := services.From(client.Context()).Store
	bkt, err := store.GetBucket(client.Context(), "strict-bkt")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	decoded, err := storage.DecodeCORSRulesJSON(bkt.CORSRules)
	if err != nil || len(decoded) != 1 || decoded[0].ID != "web-read" {
		t.Fatalf("storage decoded cors = %+v (err=%v)", decoded, err)
	}

	// Clearing via empty array [] persists unset and returns [] (never null).
	client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/strict-bkt", map[string]any{
		"cors_rules": []any{},
	}).
		AssertOK().
		AssertJSONPath("cors_rules", []any{})
}
