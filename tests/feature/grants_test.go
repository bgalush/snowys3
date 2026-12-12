package feature_test

import (
	"context"
	"sync"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/database/factories"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestBucketGrantsCRUDAndDelegationBoundary(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "ops-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "sec-auditor" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "bob" })
	carol := client.Create(factories.User, func(u *models.User) { u.Username = "carol" })
	ciRunner := client.Create(factories.ServiceUser, func(u *models.User) { u.Username = "ci-runner" })

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "alice-bucket",
		"storage_type": "cas",
	}).AssertCreated()

	// Unauthenticated grant endpoints return 401.
	client.GetJSON("/snowy/api/v1/buckets/alice-bucket/grants").AssertUnauthorized()
	client.PutJSON("/snowy/api/v1/buckets/alice-bucket/grants/"+bob.Username, map[string]any{
		"permissions": []string{"read"},
	}).AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/buckets/alice-bucket/grants/" + bob.Username).AssertUnauthorized()

	// Empty grant list returns {"items":[]} for owner, admin, and auditor.
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/alice-bucket/grants").AssertOK().AssertJSONCount("items", 0)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/alice-bucket/grants").AssertOK().AssertJSONCount("items", 0)
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/alice-bucket/grants").AssertOK().AssertJSONCount("items", 0)

	// Owner Alice grants service principal ci-runner read,write,list.
	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/alice-bucket/grants/"+ciRunner.Username, map[string]any{
		"permissions": []string{"read", "write", "list"},
	}).
		AssertOK().
		AssertJSONPath("bucket", "alice-bucket").
		AssertJSONPath("user_id", ciRunner.ID).
		AssertJSONPath("username", ciRunner.Username).
		AssertJSONPath("created_by_id", alice.ID).
		AssertJSONCount("permissions", 3)

	// Verify ci-runner can use its own S3 credential against alice-bucket for read/write/list, not delete.
	ciCred := client.Create(factories.S3Credential, func(c *models.S3Credential) {
		c.UserID = ciRunner.ID
	})
	store := services.From(client.Context()).Store
	bkt, err := store.GetBucket(client.Context(), "alice-bucket")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	authCred := s3auth.NewCredential(ciCred, ciRunner, services.From(client.Context()).S3SecretCodec)
	for _, allowed := range []models.GrantPermission{models.PermRead, models.PermWrite, models.PermList} {
		if err := s3auth.Authorize(client.Context(), authCred, &bkt, s3auth.AuthzRequest{
			Action: allowed,
			Key:    "builds/app.tar.gz",
			IsList: allowed == models.PermList,
		}); err != nil {
			t.Fatalf("expected ci-runner to have %s on alice-bucket, got %v", allowed, err)
		}
	}
	if err := s3auth.Authorize(client.Context(), authCred, &bkt, s3auth.AuthzRequest{
		Action: models.PermDelete,
		Key:    "builds/app.tar.gz",
	}); err == nil {
		t.Fatal("expected ci-runner delete on alice-bucket to be denied")
	}

	// Owner Alice grants Bob ALL permissions including manage (duplicate entries deduplicated).
	bobGrant := client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/alice-bucket/grants/"+bob.Username, map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage", "read"},
	}).
		AssertOK().
		AssertJSONPath("username", bob.Username).
		AssertJSONCount("permissions", 5).
		JSON[actions.BucketGrant]()
	if len(bobGrant.Permissions) != 5 {
		t.Fatalf("expected 5 deduplicated permissions, got %v", bobGrant.Permissions)
	}

	// CRITICAL DELEGATION BOUNDARY: Collaborator Bob holding `manage` MUST receive 403
	// on grant listing, grant delegation, grant revocation, bucket PATCH, and bucket DELETE.
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/alice-bucket/grants").AssertForbidden()
	client.ActingAs(&bob).PutJSON("/snowy/api/v1/buckets/alice-bucket/grants/"+carol.Username, map[string]any{
		"permissions": []string{"read"},
	}).AssertForbidden()
	// Invalid payload from collaborator still returns 403 (Authorize runs before Rules).
	client.ActingAs(&bob).PutJSON("/snowy/api/v1/buckets/alice-bucket/grants/"+carol.Username, map[string]any{
		"permissions": []string{},
	}).AssertForbidden()
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/alice-bucket/grants/" + ciRunner.Username).AssertForbidden()
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/alice-bucket/grants/" + bob.Username).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/buckets/alice-bucket", map[string]any{
		"anonymous_access": "public",
	}).AssertForbidden()
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/alice-bucket").AssertForbidden()

	// Collaborator Bob CAN view the bucket metadata and his own caller_access in GET /buckets{,/bucket}
	// without relaxing GET /buckets/{bucket}/grants.
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/alice-bucket").
		AssertOK().
		AssertJSONPath("caller_access.role", "collaborator").
		AssertJSONCount("caller_access.permissions", 5).
		AssertJSONPath("caller_access.manage_vectors", true).
		AssertJSONPath("caller_access.view_config", false).
		AssertJSONPath("caller_access.manage_config", false).
		AssertJSONPath("caller_access.manage_grants", false).
		AssertJSONPath("caller_access.delete", false)
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets").
		AssertOK().
		AssertJSONCount("items", 1).
		AssertJSONPath("items.0.name", "alice-bucket").
		AssertJSONPath("items.0.caller_access.role", "collaborator").
		AssertJSONPath("items.0.caller_access.manage_vectors", true)

	// Auditor sees empty permissions array before receiving a grant, then read,list after grant.
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/alice-bucket").
		AssertOK().
		AssertJSONPath("caller_access.role", "auditor").
		AssertJSONPath("caller_access.permissions", []any{}).
		AssertJSONPath("caller_access.view_config", true).
		AssertJSONPath("caller_access.manage_config", false).
		AssertJSONPath("caller_access.manage_vectors", false)

	// Auditor can list grants (ordered by username ASC, zero secrets) but cannot PUT or DELETE grants.
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/alice-bucket/grants").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.username", bob.Username).
		AssertJSONPath("items.1.username", ciRunner.Username)

	client.ActingAs(&auditor).PutJSON("/snowy/api/v1/buckets/alice-bucket/grants/"+carol.Username, map[string]any{
		"permissions": []string{"read"},
	}).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/alice-bucket/grants/" + bob.Username).AssertForbidden()

	// Admin can grant permissions to an auditor (enabling explicit S3 read/list) and update Bob's grant idempotently.
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/alice-bucket/grants/"+auditor.Username, map[string]any{
		"permissions": []string{"read", "list"},
	}).AssertOK().AssertJSONPath("username", auditor.Username)

	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/alice-bucket").
		AssertOK().
		AssertJSONPath("caller_access.role", "auditor").
		AssertJSONCount("caller_access.permissions", 2).
		AssertJSONPath("caller_access.permissions.0", "read").
		AssertJSONPath("caller_access.permissions.1", "list").
		AssertJSONPath("caller_access.view_config", true).
		AssertJSONPath("caller_access.manage_config", false)

	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/alice-bucket/grants/"+bob.Username, map[string]any{
		"permissions": []string{"read"},
	}).
		AssertOK().
		AssertJSONCount("permissions", 1).
		AssertJSONPath("permissions.0", "read").
		AssertJSONPath("created_by_id", alice.ID)

	client.AssertDatabaseCount("bucket_grants", 3)

	// Revoking Bob's grant removes Bob's access to GET /buckets and GET /buckets/{bucket}.
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-bucket/grants/" + bob.Username).AssertNoContent()
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets").AssertOK().AssertJSONCount("items", 0)
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/alice-bucket").AssertForbidden()

	// Admin revokes auditor's grant; deleting a missing grant returns 404.
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/alice-bucket/grants/" + auditor.Username).AssertNoContent()
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/alice-bucket/grants/" + auditor.Username).AssertNotFound()
}

func TestBucketGrantsValidationNotFoundAndMemoryBuckets(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	alice := client.Create(factories.User, func(u *models.User) { u.Username = "alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "bob" })

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "ram-shared",
		"storage_type": "memory",
	}).AssertCreated()

	// Validation failures return 422 on permissions.
	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/ram-shared/grants/"+bob.Username, map[string]any{
		"permissions": []string{},
	}).AssertUnprocessable().AssertInvalid("permissions")

	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/ram-shared/grants/"+bob.Username, map[string]any{}).
		AssertUnprocessable().AssertInvalid("permissions")

	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/ram-shared/grants/"+bob.Username, map[string]any{
		"permissions": []string{"read", "superadmin"},
	}).AssertUnprocessable().AssertInvalid("permissions")

	// Missing bucket or missing target user returns 404.
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/no-such-bucket/grants").AssertNotFound()
	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/no-such-bucket/grants/"+bob.Username, map[string]any{
		"permissions": []string{"read"},
	}).AssertNotFound()
	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/ram-shared/grants/no-such-user", map[string]any{
		"permissions": []string{"read"},
	}).AssertNotFound()
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/ram-shared/grants/no-such-user").AssertNotFound()

	// Grants work on memory buckets (backed by SQLite buckets row FK) and cascade on bucket delete.
	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/ram-shared/grants/"+bob.Username, map[string]any{
		"permissions": []string{"read", "list"},
	}).AssertOK()
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/ram-shared").AssertOK()
	client.AssertDatabaseHas("bucket_grants", db.Values{"user_id": bob.ID})

	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/ram-shared").AssertNoContent()
	client.AssertDatabaseMissing("bucket_grants", db.Values{"user_id": bob.ID})
}

func TestBucketGrantsConcurrentUpsertRace(t *testing.T) {
	t.Parallel()

	app, err := bootstrap.New(bootstrap.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir(), DefaultBucketType: storage.StorageCAS, SQLiteSyncOff: true, TemplateDB: testutil.MustTemplateDBBytes(t)}, Security: snowycfg.SecurityConfig{AllowMemberBucketCreate: true},
	})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	baseCtx := app.Context(context.Background())

	owner := models.User{Username: "alice", Kind: models.KindHuman, Role: models.RoleMember}
	if err := model.Create(baseCtx, &owner); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	collab := models.User{Username: "ci-bot", Kind: models.KindService, Role: models.RoleMember}
	if err := model.Create(baseCtx, &collab); err != nil {
		t.Fatalf("create collab: %v", err)
	}

	ownerCtx := auth.WithUser(baseCtx, &owner)
	if _, err := actions.CreateBucket(ownerCtx, actions.CreateBucketInput{Name: "race-bucket"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	permSets := [][]models.GrantPermission{
		{models.PermRead, models.PermList},
		{models.PermRead, models.PermWrite, models.PermList},
	}

	ready := make(chan struct{})
	errCh := make(chan error, len(permSets))
	var wg sync.WaitGroup
	for _, perms := range permSets {
		wg.Go(func() {
			<-ready
			_, uErr := actions.UpsertBucketGrant(ownerCtx, "race-bucket", collab.Username, actions.UpsertBucketGrantInput{
				Permissions: perms,
			})
			errCh <- uErr
		})
	}
	close(ready)
	wg.Wait()
	close(errCh)

	for uErr := range errCh {
		if uErr != nil {
			t.Fatalf("concurrent UpsertBucketGrant failed: %v", uErr)
		}
	}

	grants, err := actions.ListBucketGrants(ownerCtx, "race-bucket")
	if err != nil {
		t.Fatalf("ListBucketGrants: %v", err)
	}
	if len(grants) != 1 || grants[0].Username != collab.Username {
		t.Fatalf("grants = %+v, want single grant for %s", grants, collab.Username)
	}

	// Guest context (nil user attached) is denied by ViewAnyBucket.
	guestCtx := auth.WithUser[models.User](baseCtx, nil)
	if _, err := actions.ListBuckets(guestCtx); err == nil {
		t.Fatal("ListBuckets with nil user = nil, want error")
	}
}
