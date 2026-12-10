package feature_test

import (
	"net/http"
	"testing"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

func TestBucketWebsiteControlPlaneCRUDRBACAndValidation(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "web-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "web-auditor" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "web-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "web-collab" })

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "owner-web-bkt",
		"storage_type": "cas",
	}).AssertCreated()

	// Collaborator with manage grant must still be denied on website endpoints.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-web-bkt/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	// Unauthenticated -> 401.
	client.GetJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertUnauthorized()
	client.PutJSON("/snowy/api/v1/buckets/owner-web-bkt/website", map[string]any{
		"index_document": map[string]any{"suffix": "index.html"},
	}).AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertUnauthorized()

	// Unset website -> 404 for owner, admin, auditor.
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertNotFound()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertNotFound()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertNotFound()

	// Collaborator denied 403 on GET, PUT, DELETE.
	client.ActingAs(&collab).GetJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertForbidden()
	client.ActingAs(&collab).PutJSON("/snowy/api/v1/buckets/owner-web-bkt/website", map[string]any{
		"index_document": map[string]any{"suffix": "index.html"},
	}).AssertForbidden()
	client.ActingAs(&collab).DeleteJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertForbidden()

	// Auditor read-only -> 403 on PUT and DELETE.
	client.ActingAs(&auditor).PutJSON("/snowy/api/v1/buckets/owner-web-bkt/website", map[string]any{
		"index_document": map[string]any{"suffix": "index.html"},
	}).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertForbidden()

	// Missing bucket -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/missing-bkt/website").AssertNotFound()
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/missing-bkt/website", map[string]any{
		"index_document": map[string]any{"suffix": "index.html"},
	}).AssertNotFound()
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/missing-bkt/website").AssertNotFound()

	// Invalid website configs -> 422; unknown JSON fields -> 400.
	for _, badBody := range []map[string]any{
		{},
		{"index_document": map[string]any{"suffix": "sub/index.html"}},
		{"index_document": map[string]any{"suffix": "index.html"}, "redirect_all_requests_to": map[string]any{"host_name": "example.com"}},
		{"redirect_all_requests_to": map[string]any{"host_name": "example.com", "protocol": "ftp"}},
	} {
		client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-web-bkt/website", badBody).AssertStatus(http.StatusUnprocessableEntity)
	}
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-web-bkt/website", map[string]any{
		"unknown_field": true,
	}).AssertStatus(http.StatusBadRequest)

	// Owner sets website config -> 200 OK.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-web-bkt/website", map[string]any{
		"index_document": map[string]any{"suffix": "index.html"},
		"error_document": map[string]any{"key": "404.html"},
		"routing_rules": []map[string]any{
			{
				"condition": map[string]any{"key_prefix_equals": "old/"},
				"redirect": map[string]any{
					"replace_key_prefix_with": "new/",
					"http_redirect_code":      "301",
				},
			},
		},
	}).
		AssertOK().
		AssertJSONPath("bucket", "owner-web-bkt").
		AssertJSONPath("index_document.suffix", "index.html").
		AssertJSONPath("error_document.key", "404.html")

	// Owner, admin, and auditor can read saved config.
	for _, actor := range []*models.User{&owner, &admin, &auditor} {
		client.ActingAs(actor).GetJSON("/snowy/api/v1/buckets/owner-web-bkt/website").
			AssertOK().
			AssertJSONPath("bucket", "owner-web-bkt").
			AssertJSONPath("index_document.suffix", "index.html").
			AssertJSONPath("error_document.key", "404.html")
	}

	// Admin updates to redirect_all_requests_to.
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/owner-web-bkt/website", map[string]any{
		"redirect_all_requests_to": map[string]any{
			"host_name": "docs.example.com",
			"protocol":  "https",
		},
	}).
		AssertOK().
		AssertJSONPath("redirect_all_requests_to.host_name", "docs.example.com").
		AssertJSONPath("redirect_all_requests_to.protocol", "https")

	// DELETE clears website config idempotently -> 204 No Content, followed by 404 on GET.
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertNoContent()
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertNoContent()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/owner-web-bkt/website").AssertNotFound()
}

func TestBucketWebsiteControlPlaneStrictAuditModeFailClosed(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "web-strict-admin" })

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "strict-web-bkt",
		"storage_type": "cas",
	}).AssertCreated()

	svc := services.From(client.Context())
	if svc == nil {
		t.Fatal("services missing from test context")
	}
	failSink := &failingAuditSink{fail: true}
	strictDisp, err := audit.NewDispatcher(audit.Config{
		Level: audit.LevelControl,
		Mode:  audit.ModeStrict,
		Sinks: []audit.Sink{failSink},
	})
	if err != nil {
		t.Fatalf("audit.NewDispatcher: %v", err)
	}
	t.Cleanup(func() { _ = strictDisp.Close() })
	svc.Audit = strictDisp

	// Strict mode must fail closed with 503 BEFORE mutating website configuration.
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/strict-web-bkt/website", map[string]any{
		"index_document": map[string]any{"suffix": "index.html"},
	}).AssertStatus(http.StatusServiceUnavailable)

	// Confirm bucket still has no website configuration.
	if _, err := svc.Store.GetBucketWebsite(client.Context(), "strict-web-bkt"); err == nil {
		t.Fatal("expected website config not to be persisted when strict audit failed")
	}
}
