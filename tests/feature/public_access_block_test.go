package feature_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

func TestBucketPublicAccessBlockControlPlaneCRUDRBACAndEnforcement(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)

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

	// Unauthenticated requests -> 401.
	client.GetJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertUnauthorized()
	client.PutJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block", map[string]any{
		"block_public_policy": true,
	}).AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertUnauthorized()

	// Unset PAB -> GET returns 404 for owner, admin, and auditor.
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertNotFound()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertNotFound()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertNotFound()

	// Collaborator with manage grant is denied 403 on GET, PUT, and DELETE.
	client.ActingAs(&collab).GetJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block", map[string]any{
		"block_public_policy": true,
	}).AssertForbidden()
	client.ActingAs(&collab).DeleteJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertForbidden()

	// Auditor is read-only: PUT and DELETE return 403.
	client.ActingAs(&auditor).PutJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block", map[string]any{
		"block_public_policy": true,
	}).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertForbidden()

	// Missing bucket -> 404 on GET, PUT, DELETE.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/no-such-bucket/public-access-block").AssertNotFound()
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/no-such-bucket/public-access-block", map[string]any{
		"block_public_policy": true,
	}).AssertNotFound()
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/no-such-bucket/public-access-block").AssertNotFound()

	// Owner sets PAB via PUT -> 200 OK.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block", map[string]any{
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
		client.ActingAs(actor).GetJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").
			AssertOK().
			AssertJSONPath("bucket", "owner-pab-bkt").
			AssertJSONPath("block_public_acls", true).
			AssertJSONPath("block_public_policy", true)
	}

	// BlockPublicPolicy enforces 403 Forbidden on PATCH setting anonymous_access to download or public.
	for _, access := range []string{"download", "public"} {
		client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/owner-pab-bkt", map[string]any{
			"anonymous_access": access,
		}).AssertForbidden()
		client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/owner-pab-bkt", map[string]any{
			"anonymous_access": access,
		}).AssertForbidden()
	}

	// PATCH setting anonymous_access=private still succeeds.
	client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/owner-pab-bkt", map[string]any{
		"anonymous_access": "private",
	}).AssertOK()

	// Admin updates PAB to disable BlockPublicPolicy and enable RestrictPublicBuckets.
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block", map[string]any{
		"block_public_acls":       false,
		"ignore_public_acls":      false,
		"block_public_policy":     false,
		"restrict_public_buckets": true,
	}).AssertOK().AssertJSONPath("restrict_public_buckets", true)

	// Now PATCH setting anonymous_access=public succeeds.
	client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/owner-pab-bkt", map[string]any{
		"anonymous_access": "public",
	}).AssertOK().AssertJSONPath("anonymous_access", "public")

	// DELETE clears PAB idempotently -> 204 No Content, followed by 404 on GET.
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertNoContent()
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertNoContent()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/owner-pab-bkt/public-access-block").AssertNotFound()
}

func TestControlPlaneDefaultBlockPublicAccess(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)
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

		// Attempting to subsequently open it to public via PATCH returns 403 Forbidden.
		client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/"+name, map[string]any{
			"anonymous_access": "public",
		}).AssertForbidden()
	}
}

type failingAuditSink struct {
	fail bool
}

func (s *failingAuditSink) Name() string { return "file" }

func (s *failingAuditSink) Write(_ []byte, _ bool) error {
	if s.fail {
		return errors.New("simulated audit sink write failure")
	}
	return nil
}

func (s *failingAuditSink) Close() error { return nil }

func (s *failingAuditSink) Reopen() error { return nil }

func TestBucketPublicAccessBlockControlPlaneStrictAudit(t *testing.T) {
	t.Parallel()

	sink := &failingAuditSink{}
	disp, err := audit.NewDispatcher(audit.Config{
		Level: audit.LevelControl,
		Mode:  audit.ModeStrict,
		Sinks: []audit.Sink{sink},
	})
	if err != nil {
		t.Fatalf("audit.NewDispatcher: %v", err)
	}
	t.Cleanup(func() { _ = disp.Close() })

	client := newBucketsTestClient(t)
	services.From(client.Context()).Audit = disp

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "strict-pab-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "strict-pab-bkt",
		"storage_type": "cas",
	}).AssertCreated()

	// With failing strict audit sink, PUT /public-access-block fails closed with 503 and does not mutate state.
	sink.fail = true
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/strict-pab-bkt/public-access-block", map[string]any{
		"block_public_policy": true,
	}).AssertStatus(http.StatusServiceUnavailable)

	sink.fail = false
	if _, err := services.From(client.Context()).Store.GetPublicAccessBlock(client.Context(), "strict-pab-bkt"); !errors.Is(err, storage.ErrNoSuchPublicAccessBlockConfiguration) {
		t.Fatalf("expected PAB to remain unset after 503 strict audit failure, got err=%v", err)
	}
}
