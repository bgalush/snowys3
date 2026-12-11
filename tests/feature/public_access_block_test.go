package feature_test

import (
	"testing"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestBucketPublicAccessBlockControlPlaneCRUDRBACAndEnforcement(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "pab-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "pab-auditor" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "pab-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "pab-collab" })

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "owner-pab-bkt",
		"storage_type": "cas",
	}).AssertCreated()

	// Grant collab full permissions including manage — must still be denied on PAB endpoints.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-pab-bkt/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	const pabPath = "/snowy/api/v1/buckets/owner-pab-bkt/public-access-block"
	putBody := map[string]any{"block_public_policy": true}

	// Unauthenticated -> 401.
	client.GetJSON(pabPath).AssertUnauthorized()
	client.PutJSON(pabPath, putBody).AssertUnauthorized()
	client.DeleteJSON(pabPath).AssertUnauthorized()

	// Unset PAB -> GET returns 404 for owner, admin, and auditor.
	for _, actor := range []*models.User{&owner, &admin, &auditor} {
		client.ActingAs(actor).GetJSON(pabPath).AssertNotFound()
	}

	// Collaborator with manage grant is denied 403 on GET, PUT, DELETE; auditor denied on PUT, DELETE.
	client.ActingAs(&collab).GetJSON(pabPath).AssertForbidden()
	for _, actor := range []*models.User{&collab, &auditor} {
		client.ActingAs(actor).PutJSON(pabPath, putBody).AssertForbidden()
		client.ActingAs(actor).DeleteJSON(pabPath).AssertForbidden()
	}

	// Missing bucket -> 404 on GET, PUT, DELETE.
	const missingPath = "/snowy/api/v1/buckets/no-such-bucket/public-access-block"
	client.ActingAs(&admin).GetJSON(missingPath).AssertNotFound()
	client.ActingAs(&admin).PutJSON(missingPath, putBody).AssertNotFound()
	client.ActingAs(&admin).DeleteJSON(missingPath).AssertNotFound()

	// Owner sets PAB via PUT -> 200 OK.
	client.ActingAs(&owner).PutJSON(pabPath, map[string]any{
		"block_public_acls":       true,
		"ignore_public_acls":      false,
		"block_public_policy":     true,
		"restrict_public_buckets": false,
	}).
		AssertOK().
		AssertJSONPath("bucket", "owner-pab-bkt").
		AssertJSONPath("block_public_acls", true).
		AssertJSONPath("ignore_public_acls", false).
		AssertJSONPath("block_public_policy", true).
		AssertJSONPath("restrict_public_buckets", false)

	// Auditor, owner, and admin can all read the saved PAB config.
	for _, actor := range []*models.User{&owner, &admin, &auditor} {
		client.ActingAs(actor).GetJSON(pabPath).
			AssertOK().
			AssertJSONPath("bucket", "owner-pab-bkt").
			AssertJSONPath("block_public_acls", true).
			AssertJSONPath("block_public_policy", true)
	}

	// BlockPublicPolicy enforces 403 Forbidden on PATCH setting anonymous_access to download or public.
	for _, access := range []string{"download", "public"} {
		client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/owner-pab-bkt", map[string]any{"anonymous_access": access}).AssertForbidden()
		client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/owner-pab-bkt", map[string]any{"anonymous_access": access}).AssertForbidden()
	}

	// PATCH setting anonymous_access=private still succeeds.
	client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/owner-pab-bkt", map[string]any{"anonymous_access": "private"}).AssertOK()

	// Admin updates PAB to disable BlockPublicPolicy and enable RestrictPublicBuckets.
	client.ActingAs(&admin).PutJSON(pabPath, map[string]any{
		"block_public_acls":       false,
		"ignore_public_acls":      false,
		"block_public_policy":     false,
		"restrict_public_buckets": true,
	}).AssertOK().AssertJSONPath("restrict_public_buckets", true)

	// Now PATCH setting anonymous_access=public succeeds.
	client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/owner-pab-bkt", map[string]any{"anonymous_access": "public"}).
		AssertOK().AssertJSONPath("anonymous_access", "public")

	// DELETE clears PAB idempotently -> 204 No Content, followed by 404 on GET.
	client.ActingAs(&owner).DeleteJSON(pabPath).AssertNoContent()
	client.ActingAs(&admin).DeleteJSON(pabPath).AssertNoContent()
	client.ActingAs(&owner).GetJSON(pabPath).AssertNotFound()
}

func TestControlPlaneDefaultBlockPublicAccess(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	services.From(client.Context()).Security.DefaultBlockPublicAccess = true

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "defpab-admin" })

	// Creating a bucket with download or public anonymous_access is rejected with 403 Forbidden.
	for _, access := range []string{"download", "public"} {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":             "blocked-" + access,
			"storage_type":     "cas",
			"anonymous_access": access,
		}).AssertForbidden()
	}

	// Creating a default (private) bucket auto-persists all 4 PAB flags as true across all storage types.
	for _, st := range []string{"cas", "filetree", "memory"} {
		name := "defpab-" + st
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":         name,
			"storage_type": st,
		}).AssertCreated()

		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/"+name+"/public-access-block").
			AssertOK().
			AssertJSONPath("bucket", name).
			AssertJSONPath("block_public_acls", true).
			AssertJSONPath("ignore_public_acls", true).
			AssertJSONPath("block_public_policy", true).
			AssertJSONPath("restrict_public_buckets", true)

		client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/"+name, map[string]any{
			"anonymous_access": "public",
		}).AssertForbidden()
	}
}
