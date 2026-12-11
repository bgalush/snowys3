package feature_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/notifications"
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

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "cfg-cas", "storage_type": "cas"}).AssertCreated()
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "cfg-ft", "storage_type": "filetree"}).AssertCreated()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "list", "manage"},
	}).AssertOK()

	// --- 1. Versioning (GET|PUT /buckets/{bucket}/versioning) ---
	client.GetJSON("/snowy/api/v1/buckets/cfg-cas/versioning").AssertUnauthorized()
	client.ActingAs(&other).GetJSON("/snowy/api/v1/buckets/cfg-cas/versioning").AssertForbidden()
	client.ActingAs(&collab).GetJSON("/snowy/api/v1/buckets/cfg-cas/versioning").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled"}).AssertForbidden()
	client.ActingAs(&auditor).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled"}).AssertForbidden()

	for _, actor := range []*models.User{&owner, &admin, &auditor} {
		client.ActingAs(actor).GetJSON("/snowy/api/v1/buckets/cfg-cas/versioning").
			AssertOK().AssertJSONPath("bucket", "cfg-cas").AssertJSONPath("status", "unversioned")
	}

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled", "extra": 1}).AssertStatus(http.StatusBadRequest)
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "unversioned"}).AssertUnprocessable().AssertInvalid("status")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "bogus"}).AssertUnprocessable().AssertInvalid("status")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-ft/versioning", map[string]any{"status": "enabled"}).AssertConflict()

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled"}).AssertOK().AssertJSONPath("status", "enabled")
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "suspended"}).AssertOK().AssertJSONPath("status", "suspended")

	// --- 2. Object Lock (GET|PUT /buckets/{bucket}/lock) ---
	client.GetJSON("/snowy/api/v1/buckets/cfg-cas/lock").AssertUnauthorized()
	client.ActingAs(&other).GetJSON("/snowy/api/v1/buckets/cfg-cas/lock").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": true}).AssertForbidden()
	client.ActingAs(&auditor).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": true}).AssertForbidden()

	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/lock").
		AssertOK().AssertJSONPath("bucket", "cfg-cas").AssertJSONPath("enabled", false).AssertJSONMissingPath("default_retention")

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": true}).AssertConflict()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-ft/lock", map[string]any{"enabled": true}).AssertConflict()

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "enabled"}).AssertOK()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": false}).AssertUnprocessable().AssertInvalid("enabled")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{
		"enabled": true, "default_retention": map[string]any{"mode": "GOVERNANCE", "days": 5, "years": 1},
	}).AssertUnprocessable().AssertInvalid("default_retention")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": true, "extra": "bad"}).AssertStatus(http.StatusBadRequest)

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{
		"enabled": true, "default_retention": map[string]any{"mode": "GOVERNANCE", "days": 30},
	}).AssertOK().AssertJSONPath("enabled", true).AssertJSONPath("default_retention.mode", "GOVERNANCE").AssertJSONPath("default_retention.days", 30)

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/versioning", map[string]any{"status": "suspended"}).AssertConflict()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lock", map[string]any{"enabled": true, "default_retention": nil}).
		AssertOK().AssertJSONPath("enabled", true).AssertJSONMissingPath("default_retention")

	// --- 3. Lifecycle (GET|PUT|DELETE /buckets/{bucket}/lifecycle) ---
	client.GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertUnauthorized()
	client.ActingAs(&other).GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle", map[string]any{"rules": []any{}}).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertForbidden()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertNotFound()

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle", map[string]any{"unknown": 1}).AssertStatus(http.StatusBadRequest)
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle", map[string]any{"rules": []any{}}).AssertUnprocessable().AssertInvalid("rules")

	putLC := client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle", map[string]any{
		"rules": []map[string]any{{
			"status": "Enabled", "filter": map[string]any{"prefix": "logs/"}, "expiration": map[string]any{"days": 7},
		}},
	}).
		AssertOK().AssertJSONPath("bucket", "cfg-cas").AssertJSONCount("rules", 1).
		AssertJSONPath("rules.0.status", "Enabled").AssertJSONPath("rules.0.filter.prefix", "logs/").
		AssertJSONPath("rules.0.expiration.days", 7).JSON[actions.BucketLifecycle]()
	if putLC.Rules[0].ID == "" {
		t.Fatal("expected server to auto-assign lifecycle rule ID")
	}
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertOK().AssertJSONPath("rules.0.id", putLC.Rules[0].ID)
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertNoContent()
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertNoContent()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/lifecycle").AssertNotFound()

	// --- 4. Encryption (GET|PUT|DELETE /buckets/{bucket}/encryption) ---
	client.GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertUnauthorized()
	client.ActingAs(&other).GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/cfg-cas/encryption", map[string]any{"sse_algorithm": "AES256"}).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertForbidden()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertNotFound()

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/encryption", map[string]any{"sse_algorithm": "aws:kms"}).AssertUnprocessable().AssertInvalid("sse_algorithm")
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/encryption", map[string]any{"sse_algorithm": "AES256", "extra": true}).AssertStatus(http.StatusBadRequest)
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-ft/encryption", map[string]any{"sse_algorithm": "AES256"}).AssertConflict()

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/cfg-cas/encryption", map[string]any{"sse_algorithm": "AES256"}).
		AssertOK().AssertJSONPath("bucket", "cfg-cas").AssertJSONPath("sse_algorithm", "AES256")
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertOK().AssertJSONPath("sse_algorithm", "AES256")
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertNoContent()
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertNoContent()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/cfg-cas/encryption").AssertNotFound()

	// Unkeyed production server rejects enabling SSE-S3 with 422; --dev auto-generates an ephemeral key so PUT succeeds.
	assertUnkeyedAndDevEncryptionBehavior(t)
}

func assertUnkeyedAndDevEncryptionBehavior(t *testing.T) {
	t.Helper()

	unkeyedSrv := tests.StartServer(t, tests.WithBootstrapAdmin("admin", "unkeyed-admin-password-123"))
	unkeyedTok := tests.LoginAdmin(t, unkeyedSrv, "admin", "unkeyed-admin-password-123")
	tests.DoServerJSON(t, unkeyedSrv.Handler, http.MethodPost, "/snowy/api/v1/buckets", unkeyedTok, nil, map[string]any{
		"name": "unkeyed-cas", "storage_type": "cas",
	}).AssertStatus(t, http.StatusCreated)
	unkeyedPut := tests.DoServerJSON(t, unkeyedSrv.Handler, http.MethodPut, "/snowy/api/v1/buckets/unkeyed-cas/encryption", unkeyedTok, nil, map[string]any{
		"sse_algorithm": "AES256",
	}).AssertStatus(t, http.StatusUnprocessableEntity)
	assertBodyContains(t, unkeyedPut.Body.String(), `"sse_algorithm"`, "master-key")

	devSrv := tests.StartServer(t, tests.WithDev(true), tests.WithBootstrapAdmin("admin", "dev-admin-password-123"))
	devTok := tests.LoginAdmin(t, devSrv, "admin", "dev-admin-password-123")
	tests.DoServerJSON(t, devSrv.Handler, http.MethodPost, "/snowy/api/v1/buckets", devTok, nil, map[string]any{
		"name": "dev-cas", "storage_type": "cas",
	}).AssertStatus(t, http.StatusCreated)
	devPut := tests.DoServerJSON(t, devSrv.Handler, http.MethodPut, "/snowy/api/v1/buckets/dev-cas/encryption", devTok, nil, map[string]any{
		"sse_algorithm": "AES256",
	}).AssertStatus(t, http.StatusOK)
	assertBodyContains(t, devPut.Body.String(), `"sse_algorithm":"AES256"`)
}

func TestControlPlaneCollectionPaginationAcrossAllEndpoints(t *testing.T) {
	t.Parallel()

	client, _ := newBackupsTestClient(t, nil)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "pg-admin" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "pg-member" })
	u1 := client.Create(factories.User, func(u *models.User) { u.Username = "pg-u1" })
	u2 := client.Create(factories.User, func(u *models.User) { u.Username = "pg-u2" })
	u3 := client.Create(factories.User, func(u *models.User) { u.Username = "pg-u3" })

	for i := 1; i <= 5; i++ {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": fmt.Sprintf("pg-bkt-%d", i)}).AssertCreated()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/keys", map[string]any{"name": fmt.Sprintf("pg-key-%d", i), "grants": "inherit"}).AssertCreated()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": fmt.Sprintf("pg-tok-%d", i)}).AssertCreated()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{"name": fmt.Sprintf("pg-hook-%d", i), "url": fmt.Sprintf("https://hooks.example.com/%d", i)}).AssertCreated()
	}
	for _, grantee := range []string{member.Username, u1.Username, u2.Username, u3.Username} {
		client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/pg-bkt-1/grants/"+grantee, map[string]any{"permissions": []string{"read"}}).AssertOK()
	}
	for range 3 {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/backups", nil).AssertCreated()
		client.Travel(time.Hour)
	}
	seedNotificationDeliveries(t, client, "pg-bkt-1", "pg-hook-1", 5)

	cursors := make(map[string]string)
	for _, ep := range []struct {
		name, path, keyField string
		wantCount            int
	}{
		{"users", "/snowy/api/v1/users", "username", 5},
		{"buckets", "/snowy/api/v1/buckets", "name", 5},
		{"keys", "/snowy/api/v1/keys", "name", 5},
		{"tokens", "/snowy/api/v1/auth/tokens", "name", 5},
		{"backups", "/snowy/api/v1/backups", "name", 3},
		{"webhooks", "/snowy/api/v1/webhooks", "name", 5},
		{"grants", "/snowy/api/v1/buckets/pg-bkt-1/grants", "username", 4},
		{"deliveries", "/snowy/api/v1/webhooks/pg-hook-1/deliveries", "delivery_id", 5},
	} {
		ids, firstCursor := collectAllPages(t, client, &admin, ep.path, ep.keyField, 2)
		if len(ids) != ep.wantCount || firstCursor == "" {
			t.Fatalf("%s paginated = %v (len=%d want %d, cursor=%q)", ep.name, ids, len(ids), ep.wantCount, firstCursor)
		}
		cursors[ep.name] = firstCursor
	}

	// Validation errors: invalid limit -> 422; malformed/cross-resource/cross-parent cursor -> 422.
	for _, badLimit := range []string{"", "0", "-1", "1001", "abc", "1&limit=2"} {
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/users?limit=" + badLimit).AssertUnprocessable().AssertInvalid("limit")
	}
	for _, badCursorURL := range []string{
		"/snowy/api/v1/users?cursor=",
		"/snowy/api/v1/users?cursor=not-valid-cursor!!!",
		"/snowy/api/v1/buckets?cursor=" + url.QueryEscape(cursors["users"]),
		"/snowy/api/v1/buckets/pg-bkt-2/grants?cursor=" + url.QueryEscape(cursors["grants"]),
		"/snowy/api/v1/webhooks/pg-hook-2/deliveries?cursor=" + url.QueryEscape(cursors["deliveries"]),
	} {
		client.ActingAs(&admin).GetJSON(badCursorURL).AssertUnprocessable().AssertInvalid("cursor")
	}

	// Authorization MUST precede pagination validation: member calling ?limit=0 gets 403, not 422.
	for _, path := range []string{"/snowy/api/v1/users?limit=0", "/snowy/api/v1/backups?limit=0", "/snowy/api/v1/webhooks/pg-hook-1/deliveries?limit=0"} {
		client.ActingAs(&member).GetJSON(path).AssertForbidden()
	}
}

func seedNotificationDeliveries(t *testing.T, client *laraveltest.Client, bucketName, targetName string, count int) {
	t.Helper()
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)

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
			if name == targetName {
				return notifications.ResolvedTarget{Name: name, URL: receiver.URL, Enabled: true}, true, nil
			}
			return notifications.ResolvedTarget{}, false, nil
		}),
	})

	notifJSON, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{{ID: "r1", TargetName: targetName, Events: []string{storage.EventObjectCreatedPut}}},
	})
	if err != nil {
		t.Fatalf("EncodeNotificationConfigJSON: %v", err)
	}
	for i := 1; i <= count; i++ {
		svc.Notifications.Emit(storage.Bucket{Name: bucketName, NotificationConfig: notifJSON}, notifications.Event{
			EventName: storage.EmittedObjectCreatedPut,
			ObjectKey: fmt.Sprintf("obj-%d.txt", i),
		})
	}
	pollUntil(t, 5*time.Second, fmt.Sprintf("%d recent deliveries for %s", count, targetName), func() bool {
		return len(svc.Notifications.RecentDeliveries(targetName)) == count
	})
}

func collectAllPages(t *testing.T, client *laraveltest.Client, admin *models.User, path, keyField string, limit int) ([]string, string) {
	t.Helper()
	var ids []string
	var firstCursor string
	cursor := ""
	for range 20 {
		q := url.Values{"limit": {fmt.Sprintf("%d", limit)}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		res := client.ActingAs(admin).GetJSON(path + "?" + q.Encode()).AssertOK()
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
			res.AssertJSONMissingPath("next_cursor")
			return ids, firstCursor
		}
		cursor = page.NextCursor
	}
	t.Fatalf("pagination did not terminate for %s", path)
	return nil, ""
}

func TestBucketConfigStrictJSONBodiesAndStructuredCORSInterop(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "strict-owner" })
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "strict-bkt",
		"storage_type": "cas",
	}).AssertCreated()

	// Oversized (>64 KiB) bodies return 413; trailing tokens & top-level null return 400.
	oversized := `{"block_public_acls":true,"pad":"` + strings.Repeat("a", 70*1024) + `"}`
	for _, endpoint := range []string{
		"/snowy/api/v1/buckets/strict-bkt/public-access-block",
		"/snowy/api/v1/buckets/strict-bkt/website",
		"/snowy/api/v1/buckets/strict-bkt/notifications",
		"/snowy/api/v1/buckets/strict-bkt/versioning",
		"/snowy/api/v1/buckets/strict-bkt/lock",
		"/snowy/api/v1/buckets/strict-bkt/encryption",
	} {
		client.ActingAs(&owner).PutBody(endpoint, "application/json", []byte(oversized)).AssertStatus(http.StatusRequestEntityTooLarge)
		client.ActingAs(&owner).PutBody(endpoint, "application/json", []byte(`{}{}`)).AssertStatus(http.StatusBadRequest)
		client.ActingAs(&owner).PutBody(endpoint, "application/json", []byte(`null`)).AssertStatus(http.StatusBadRequest)
	}
	client.ActingAs(&owner).PostBody("/snowy/api/v1/buckets/strict-bkt/lifecycle/run", "application/json", []byte(`null`)).
		AssertStatus(http.StatusBadRequest)

	// Structured Bucket.cors_rules interoperates with storage PutBucketCors / GetBucketCors.
	maxAge := 3600
	client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/strict-bkt", map[string]any{
		"cors_rules": []storage.CORSRule{{
			ID:             "web-read",
			AllowedOrigins: []string{"https://app.example.com"},
			AllowedMethods: []string{"GET", "HEAD"},
			AllowedHeaders: []string{"Authorization"},
			ExposeHeaders:  []string{"ETag"},
			MaxAgeSeconds:  &maxAge,
		}},
	}).
		AssertOK().
		AssertJSONCount("cors_rules", 1).
		AssertJSONPath("cors_rules.0.ID", "web-read").
		AssertJSONPath("cors_rules.0.MaxAgeSeconds", 3600)

	bkt, err := services.From(client.Context()).Store.GetBucket(client.Context(), "strict-bkt")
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
	}).AssertOK().AssertJSONPath("cors_rules", []any{})
}
