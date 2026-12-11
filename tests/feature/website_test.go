package feature_test

import (
	"net/http"
	"testing"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestBucketWebsiteControlPlaneCRUDRBACAndValidation(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "web-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "web-auditor" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "web-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "web-collab" })

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "owner-web-bkt",
		"storage_type": "cas",
	}).AssertCreated()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-web-bkt/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	const webPath = "/snowy/api/v1/buckets/owner-web-bkt/website"
	simpleIndex := map[string]any{"index_document": map[string]any{"suffix": "index.html"}}

	// Unauthenticated -> 401.
	client.GetJSON(webPath).AssertUnauthorized()
	client.PutJSON(webPath, simpleIndex).AssertUnauthorized()
	client.DeleteJSON(webPath).AssertUnauthorized()

	// Unset website -> 404 for owner, admin, auditor.
	for _, actor := range []*models.User{&owner, &admin, &auditor} {
		client.ActingAs(actor).GetJSON(webPath).AssertNotFound()
	}

	// Collaborator denied 403 on GET, PUT, DELETE; auditor read-only -> 403 on PUT, DELETE.
	client.ActingAs(&collab).GetJSON(webPath).AssertForbidden()
	for _, actor := range []*models.User{&collab, &auditor} {
		client.ActingAs(actor).PutJSON(webPath, simpleIndex).AssertForbidden()
		client.ActingAs(actor).DeleteJSON(webPath).AssertForbidden()
	}

	// Missing bucket -> 404.
	const missingPath = "/snowy/api/v1/buckets/missing-bkt/website"
	client.ActingAs(&admin).GetJSON(missingPath).AssertNotFound()
	client.ActingAs(&admin).PutJSON(missingPath, simpleIndex).AssertNotFound()
	client.ActingAs(&admin).DeleteJSON(missingPath).AssertNotFound()

	// Invalid website configs -> 422; unknown JSON fields -> 400.
	for _, badBody := range []map[string]any{
		{},
		{"index_document": map[string]any{"suffix": "sub/index.html"}},
		{"index_document": map[string]any{"suffix": "index.html"}, "redirect_all_requests_to": map[string]any{"host_name": "example.com"}},
		{"redirect_all_requests_to": map[string]any{"host_name": "example.com", "protocol": "ftp"}},
	} {
		client.ActingAs(&owner).PutJSON(webPath, badBody).AssertStatus(http.StatusUnprocessableEntity)
	}
	client.ActingAs(&owner).PutJSON(webPath, map[string]any{"unknown_field": true}).AssertStatus(http.StatusBadRequest)

	// Owner sets website config -> 200 OK.
	client.ActingAs(&owner).PutJSON(webPath, map[string]any{
		"index_document": map[string]any{"suffix": "index.html"},
		"error_document": map[string]any{"key": "404.html"},
		"routing_rules": []map[string]any{{
			"condition": map[string]any{"key_prefix_equals": "old/"},
			"redirect": map[string]any{
				"replace_key_prefix_with": "new/",
				"http_redirect_code":      "301",
			},
		}},
	}).
		AssertOK().
		AssertJSONPath("bucket", "owner-web-bkt").
		AssertJSONPath("index_document.suffix", "index.html").
		AssertJSONPath("error_document.key", "404.html")

	// Owner, admin, and auditor can read saved config.
	for _, actor := range []*models.User{&owner, &admin, &auditor} {
		client.ActingAs(actor).GetJSON(webPath).
			AssertOK().
			AssertJSONPath("bucket", "owner-web-bkt").
			AssertJSONPath("index_document.suffix", "index.html").
			AssertJSONPath("error_document.key", "404.html")
	}

	// Admin updates to redirect_all_requests_to.
	client.ActingAs(&admin).PutJSON(webPath, map[string]any{
		"redirect_all_requests_to": map[string]any{
			"host_name": "docs.example.com",
			"protocol":  "https",
		},
	}).
		AssertOK().
		AssertJSONPath("redirect_all_requests_to.host_name", "docs.example.com").
		AssertJSONPath("redirect_all_requests_to.protocol", "https")

	// DELETE clears website config idempotently -> 204 No Content, followed by 404 on GET.
	client.ActingAs(&owner).DeleteJSON(webPath).AssertNoContent()
	client.ActingAs(&admin).DeleteJSON(webPath).AssertNoContent()
	client.ActingAs(&owner).GetJSON(webPath).AssertNotFound()
}
