package feature_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/openapi"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestOpenAPISpecEndpointDynamicVersionAndRouteCoverage(t *testing.T) {
	t.Parallel()

	srv := tests.StartServer(t, tests.WithDev(true))

	var liveDoc struct {
		OpenAPI string `json:"openapi"`
		Info    struct {
			Version string `json:"version"`
		} `json:"info"`
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]map[string]any `json:"paths"`
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/openapi.json", "", nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &liveDoc)

	if liveDoc.OpenAPI != "3.1.0" {
		t.Fatalf("openapi = %q, want 3.1.0", liveDoc.OpenAPI)
	}
	wantVersion := build.Version
	if wantVersion == "" {
		wantVersion = "dev"
	}
	if liveDoc.Info.Version != wantVersion || liveDoc.Info.Version == "0.1.0" {
		t.Fatalf("live info.version = %q, want dynamic %q", liveDoc.Info.Version, wantVersion)
	}
	if len(liveDoc.Servers) == 0 || liveDoc.Servers[0].URL == "" {
		t.Fatalf("openapi.json missing top-level servers entry")
	}

	// Verify landing page links to /snowy/api/v1/openapi.json.
	landReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/snowy", nil)
	landReq.Host = "127.0.0.1"
	landReq.Header.Set("Accept", "text/html")
	landRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(landRec, landReq)
	if landRec.Code != http.StatusOK || !strings.Contains(landRec.Body.String(), "/snowy/api/v1/openapi.json") {
		t.Fatalf("GET /snowy status=%d missing openapi link", landRec.Code)
	}

	// Verify openapi.Render injects arbitrary build versions cleanly.
	var customDoc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := json.Unmarshal(openapi.Render("1.0.0-rc1"), &customDoc); err != nil {
		t.Fatalf("unmarshal rendered openapi: %v", err)
	}
	if customDoc.Info.Version != "1.0.0-rc1" {
		t.Fatalf("openapi.Render version = %q, want 1.0.0-rc1", customDoc.Info.Version)
	}

	registered := collectRegisteredAPIRoutes(srv.App.Routes())
	assertOpenAPIRouteParity(t, liveDoc.Paths, registered)
}

func collectRegisteredAPIRoutes(routes []web.Route) map[string]map[string]bool {
	registered := make(map[string]map[string]bool)
	for _, rt := range routes {
		if !strings.HasPrefix(rt.URI, "/snowy/api/v1/") || strings.HasSuffix(rt.URI, "/{fallback...}") {
			continue
		}
		if registered[rt.URI] == nil {
			registered[rt.URI] = make(map[string]bool)
		}
		for _, method := range rt.Methods {
			if method != http.MethodHead {
				registered[rt.URI][strings.ToLower(method)] = true
			}
		}
	}
	return registered
}

func assertOpenAPIRouteParity(t *testing.T, docPaths map[string]map[string]any, registered map[string]map[string]bool) {
	t.Helper()
	for uri, methods := range registered {
		docMethods, ok := docPaths[uri]
		if !ok {
			t.Errorf("registered route %s missing from openapi.json paths", uri)
			continue
		}
		for m := range methods {
			if _, ok := docMethods[m]; !ok {
				t.Errorf("registered route %s %s missing from openapi.json", strings.ToUpper(m), uri)
			}
		}
	}
	for path, pathItem := range docPaths {
		if !strings.HasPrefix(path, "/snowy/api/v1/") {
			continue
		}
		regMethods, ok := registered[path]
		if !ok {
			t.Errorf("phantom path %s in openapi.json is not registered in router", path)
			continue
		}
		for key := range pathItem {
			if isHTTPMethodKey(key) && !regMethods[key] {
				t.Errorf("phantom operation %s %s in openapi.json is not registered in router", strings.ToUpper(key), path)
			}
		}
	}
}

func TestOpenAPISchemasOperationsAndRefsValid(t *testing.T) {
	t.Parallel()

	var rawDoc map[string]any
	if err := json.Unmarshal(openapi.Render("1.0.0"), &rawDoc); err != nil {
		t.Fatalf("unmarshal openapi.Render: %v", err)
	}
	paths, ok := rawDoc["paths"].(map[string]any)
	if !ok {
		t.Fatalf("openapi.json missing top-level paths object")
	}

	// Non-API server probe & metrics paths (all /snowy/api/v1/* paths are bidirectionally verified against app.Routes()).
	expectedOps := map[string][]string{
		"/snowy/healthz": {"get", "head"},
		"/snowy/readyz":  {"get", "head"},
		"/snowy/metrics": {"get", "head"},
	}
	assertExpectedOpenAPIOps(t, paths, expectedOps)

	comps, _ := rawDoc["components"].(map[string]any)
	schemas, _ := comps["schemas"].(map[string]any)
	definedSchemes := collectSecuritySchemes(comps)

	assertSchemaFieldRequired(t, schemas, "NotificationRuleInput", "id", false)
	assertSchemaFieldRequired(t, schemas, "NotificationRule", "id", true)
	assertSchemaFieldRequired(t, schemas, "LifecycleRuleInput", "id", false)
	assertSchemaFieldRequired(t, schemas, "LifecycleRule", "id", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiResponse", "user", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiResponse", "auth", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiResponse", "capabilities", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiResponse", "server", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiAuth", "type", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiAuth", "token", false)
	assertSchemaFieldRequired(t, schemas, "WhoamiCapabilities", "buckets_create", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiCapabilities", "metrics_view", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiServerInfo", "default_bucket_type", true)
	assertSchemaFieldRequired(t, schemas, "WhoamiServerInfo", "encryption_available", true)
	assertSchemaFieldRequired(t, schemas, "Bucket", "caller_access", true)
	assertSchemaFieldRequired(t, schemas, "BucketCallerAccess", "role", true)
	assertSchemaFieldRequired(t, schemas, "BucketCallerAccess", "permissions", true)
	assertSchemaFieldRequired(t, schemas, "BucketCallerAccess", "manage_vectors", true)

	for _, colPath := range []string{
		"/snowy/api/v1/users",
		"/snowy/api/v1/buckets",
		"/snowy/api/v1/keys",
		"/snowy/api/v1/auth/tokens",
		"/snowy/api/v1/backups",
		"/snowy/api/v1/webhooks",
		"/snowy/api/v1/buckets/{bucket}/grants",
		"/snowy/api/v1/buckets/{bucket}/vectors/indexes",
		"/snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/items",
		"/snowy/api/v1/webhooks/{webhook}/deliveries",
	} {
		item, _ := paths[colPath].(map[string]any)
		op, _ := item["get"].(map[string]any)
		validatePaginatedCollectionOperation(t, rawDoc, colPath, op)
	}

	seenOpIDs := map[string]string{}
	for path, rawItem := range paths {
		validateOpenAPIPathItem(t, path, rawItem, definedSchemes, seenOpIDs)
	}
	validateJSONRefs(t, rawDoc, rawDoc, "")
}

func assertExpectedOpenAPIOps(t *testing.T, paths map[string]any, expectedOps map[string][]string) {
	t.Helper()
	for path, wantMethods := range expectedOps {
		item, ok := paths[path].(map[string]any)
		if !ok {
			t.Errorf("openapi.json missing expected path %s", path)
			continue
		}
		for _, m := range wantMethods {
			if _, ok := item[m]; !ok {
				t.Errorf("openapi.json missing expected operation %s %s", strings.ToUpper(m), path)
			}
		}
	}
}

func collectSecuritySchemes(comps map[string]any) map[string]bool {
	defined := map[string]bool{}
	if schemes, ok := comps["securitySchemes"].(map[string]any); ok {
		for name := range schemes {
			defined[name] = true
		}
	}
	return defined
}

func validateOpenAPIPathItem(t *testing.T, path string, rawItem any, definedSchemes map[string]bool, seenOpIDs map[string]string) {
	t.Helper()
	item, ok := rawItem.(map[string]any)
	if !ok {
		t.Errorf("path %s is not an object", path)
		return
	}

	pathParams := collectPathParamNames(t, path, item["parameters"])
	expectedPathParams := extractTemplateParams(path)
	expectedParamSet := make(map[string]bool, len(expectedPathParams))
	for _, p := range expectedPathParams {
		expectedParamSet[p] = true
	}
	for declared := range pathParams {
		if !expectedParamSet[declared] {
			t.Errorf("path %s declares extraneous path parameter {%s}", path, declared)
		}
	}

	for key, rawOp := range item {
		if !isHTTPMethodKey(key) {
			continue
		}
		validateOpenAPIOperation(t, path, key, rawOp, pathParams, expectedPathParams, expectedParamSet, definedSchemes, seenOpIDs)
	}
}

func validateOpenAPIOperation(
	t *testing.T,
	path, method string,
	rawOp any,
	pathParams map[string]bool,
	expectedPathParams []string,
	expectedParamSet, definedSchemes map[string]bool,
	seenOpIDs map[string]string,
) {
	t.Helper()
	opLabel := strings.ToUpper(method) + " " + path
	op, ok := rawOp.(map[string]any)
	if !ok {
		t.Errorf("operation %s is not an object", opLabel)
		return
	}

	opID, _ := op["operationId"].(string)
	if strings.TrimSpace(opID) == "" {
		t.Errorf("operation %s missing operationId", opLabel)
	} else if prev, dup := seenOpIDs[opID]; dup {
		t.Errorf("duplicate operationId %q on %s and %s", opID, opLabel, prev)
	} else {
		seenOpIDs[opID] = opLabel
	}
	if summary, _ := op["summary"].(string); strings.TrimSpace(summary) == "" {
		t.Errorf("operation %s missing summary", opLabel)
	}

	responses, ok := op["responses"].(map[string]any)
	if !ok || len(responses) == 0 {
		t.Errorf("operation %s missing responses", opLabel)
	} else {
		validateOperationResponses(t, path, method, opLabel, responses)
	}
	validateOperationRequestBody(t, path, method, op)

	opParams := collectPathParamNames(t, opLabel, op["parameters"])
	for _, paramName := range expectedPathParams {
		if !pathParams[paramName] && !opParams[paramName] {
			t.Errorf("operation %s missing path parameter declaration for {%s}", opLabel, paramName)
		}
	}
	for declared := range opParams {
		if !expectedParamSet[declared] {
			t.Errorf("operation %s declares extraneous path parameter {%s}", opLabel, declared)
		}
	}
	validateOperationSecurity(t, path, opLabel, op["security"], definedSchemes)
}

func TestOpenAPILiveResponsesMatchDocumentedSchemas(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "oapi-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "oapi-auditor" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "oapi-collab" })

	var spec map[string]any
	if err := json.Unmarshal(openapi.Render("1.0.0"), &spec); err != nil {
		t.Fatalf("unmarshal openapi: %v", err)
	}

	assertMatches := func(name, path, method, status, body string) {
		t.Helper()
		var parsed any
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatalf("%s: decode response JSON: %v (body=%s)", name, err, body)
		}
		schema := lookupResponseSchema(t, spec, path, method, status)
		validateValueAgainstSchema(t, spec, schema, parsed, name)
	}

	assertMatchesStrict := func(name, path, method, status, body string) {
		t.Helper()
		var parsed any
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatalf("%s: decode response JSON: %v (body=%s)", name, err, body)
		}
		schema := lookupResponseSchema(t, spec, path, method, status)
		validateValueAgainstSchema(t, spec, schema, parsed, name)
		validateNoUndocumentedObjectKeys(t, spec, schema, parsed, name)
	}

	for _, col := range []string{"/snowy/api/v1/users", "/snowy/api/v1/buckets", "/snowy/api/v1/keys", "/snowy/api/v1/auth/tokens", "/snowy/api/v1/webhooks"} {
		assertMatches("GET "+col, col, "get", "200", client.ActingAs(&admin).GetJSON(col).AssertOK().Body)
	}

	// Token CRUD & 409.
	tokRes := client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": "oapi-tok"}).AssertCreated()
	assertMatches("POST /auth/tokens", "/snowy/api/v1/auth/tokens", "post", "201", tokRes.Body)
	createdTok := tokRes.JSON[actions.CreateTokenResult]()

	// GET /whoami parity for both bearer and session auth envelopes (exact bidirectional key match).
	assertMatchesStrict("GET /whoami (session)", "/snowy/api/v1/whoami", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/whoami").AssertOK().Body)
	assertMatchesStrict("GET /whoami (bearer)", "/snowy/api/v1/whoami", "get", "200",
		client.WithToken(createdTok.Token).GetJSON("/snowy/api/v1/whoami").AssertOK().Body)
	assertMatches("GET /auth/tokens/{token}", "/snowy/api/v1/auth/tokens/{token}", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/auth/tokens/oapi-tok").AssertOK().Body)
	assertMatches("POST /auth/tokens 409", "/snowy/api/v1/auth/tokens", "post", "409",
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": "oapi-tok"}).AssertStatus(http.StatusConflict).Body)

	// S3 key CRUD (including username & name lookup).
	assertMatches("POST /keys", "/snowy/api/v1/keys", "post", "201",
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/keys", map[string]any{"name": "oapi-key", "grants": "inherit"}).AssertCreated().Body)
	assertMatches("GET /keys?all=true", "/snowy/api/v1/keys", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys?all=true").AssertOK().Body)
	assertMatches("GET /keys/{key}", "/snowy/api/v1/keys/{key}", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/keys/oapi-key").AssertOK().Body)
	assertMatches("PATCH /keys/{key}", "/snowy/api/v1/keys/{key}", "patch", "200",
		client.ActingAs(&admin).PatchJSON("/snowy/api/v1/keys/oapi-key", map[string]any{"name": "oapi-key-renamed"}).AssertOK().Body)

	// Bucket + caller_access (strict bidirectional parity across admin, auditor, collaborator) + subresources + error envelopes.
	assertMatchesStrict("POST /buckets", "/snowy/api/v1/buckets", "post", "201",
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":       "oapi-bucket",
			"cors_rules": []map[string]any{{"AllowedOrigins": []string{"https://example.com"}, "AllowedMethods": []string{"GET"}}},
		}).AssertCreated().Body)
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/oapi-bucket/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "list"},
	}).AssertOK()
	assertMatchesStrict("GET /buckets (admin)", "/snowy/api/v1/buckets", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets").AssertOK().Body)
	assertMatchesStrict("GET /buckets (auditor)", "/snowy/api/v1/buckets", "get", "200",
		client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets").AssertOK().Body)
	assertMatchesStrict("GET /buckets/{bucket} (auditor)", "/snowy/api/v1/buckets/{bucket}", "get", "200",
		client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/oapi-bucket").AssertOK().Body)
	assertMatchesStrict("GET /buckets/{bucket} (collaborator)", "/snowy/api/v1/buckets/{bucket}", "get", "200",
		client.ActingAs(&collab).GetJSON("/snowy/api/v1/buckets/oapi-bucket").AssertOK().Body)
	assertMatchesStrict("PATCH /buckets/{bucket}", "/snowy/api/v1/buckets/{bucket}", "patch", "200",
		client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/oapi-bucket", map[string]any{"max_objects": 100}).AssertOK().Body)

	assertMatches("GET /buckets/{bucket}/versioning", "/snowy/api/v1/buckets/{bucket}/versioning", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/oapi-bucket/versioning").AssertOK().Body)
	assertMatches("PUT /buckets/{bucket}/versioning", "/snowy/api/v1/buckets/{bucket}/versioning", "put", "200",
		client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/oapi-bucket/versioning", map[string]any{"status": "enabled"}).AssertOK().Body)
	assertMatches("GET /buckets/{bucket}/lock", "/snowy/api/v1/buckets/{bucket}/lock", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/oapi-bucket/lock").AssertOK().Body)
	assertMatches("PUT /buckets/{bucket}/lock", "/snowy/api/v1/buckets/{bucket}/lock", "put", "200",
		client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/oapi-bucket/lock", map[string]any{
			"enabled": true, "default_retention": map[string]any{"mode": "GOVERNANCE", "days": 7},
		}).AssertOK().Body)
	assertMatches("GET /buckets/{bucket}/lifecycle 404", "/snowy/api/v1/buckets/{bucket}/lifecycle", "get", "404",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/oapi-bucket/lifecycle").AssertNotFound().Body)
	assertMatches("PUT /buckets/{bucket}/lifecycle", "/snowy/api/v1/buckets/{bucket}/lifecycle", "put", "200",
		client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/oapi-bucket/lifecycle", map[string]any{
			"rules": []map[string]any{{"status": "Enabled", "filter": map[string]any{"prefix": "tmp/"}, "expiration": map[string]any{"days": 3}}},
		}).AssertOK().Body)
	assertMatches("GET /buckets/{bucket}/encryption 404", "/snowy/api/v1/buckets/{bucket}/encryption", "get", "404",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/oapi-bucket/encryption").AssertNotFound().Body)
	assertMatches("PUT /buckets/{bucket}/encryption", "/snowy/api/v1/buckets/{bucket}/encryption", "put", "200",
		client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/oapi-bucket/encryption", map[string]any{"sse_algorithm": "AES256"}).AssertOK().Body)
	assertMatches("PUT /buckets/{bucket}/versioning 400", "/snowy/api/v1/buckets/{bucket}/versioning", "put", "400",
		client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/oapi-bucket/versioning", map[string]any{"unknown": true}).AssertStatus(http.StatusBadRequest).Body)
	assertMatches("GET /users 422", "/snowy/api/v1/users", "get", "422",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/users?limit=0").AssertUnprocessable().Body)

	// Bucket vector index and data endpoints.
	assertMatches("GET /buckets/{bucket}/vectors/indexes", "/snowy/api/v1/buckets/{bucket}/vectors/indexes", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/oapi-bucket/vectors/indexes").AssertOK().Body)
	assertMatches("POST /buckets/{bucket}/vectors/indexes", "/snowy/api/v1/buckets/{bucket}/vectors/indexes", "post", "201",
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/oapi-bucket/vectors/indexes", map[string]any{
			"name": "default", "dimension": 3, "distance_metric": "cosine",
		}).AssertCreated().Body)
	assertMatches("GET /buckets/{bucket}/vectors/indexes/{index}", "/snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/oapi-bucket/vectors/indexes/default").AssertOK().Body)
	assertMatches("POST /buckets/{bucket}/vectors/indexes/{index}/put", "/snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/put", "post", "200",
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/oapi-bucket/vectors/indexes/default/put", map[string]any{
			"items": []map[string]any{{"key": "doc-1", "vector": []float32{1, 0, 0}, "metadata": map[string]any{"tag": "demo"}}},
		}).AssertOK().Body)
	assertMatches("POST /buckets/{bucket}/vectors/indexes/{index}/get", "/snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/get", "post", "200",
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/oapi-bucket/vectors/indexes/default/get", map[string]any{
			"keys": []string{"doc-1"}, "return_vector": true,
		}).AssertOK().Body)
	assertMatches("GET /buckets/{bucket}/vectors/indexes/{index}/items", "/snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/items", "get", "200",
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/oapi-bucket/vectors/indexes/default/items").AssertOK().Body)
	assertMatches("POST /buckets/{bucket}/vectors/indexes/{index}/query", "/snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/query", "post", "200",
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/oapi-bucket/vectors/indexes/default/query", map[string]any{
			"vector": []float32{1, 0, 0}, "top_k": 5,
		}).AssertOK().Body)
	assertMatches("POST /buckets/{bucket}/vectors/indexes/{index}/delete", "/snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/delete", "post", "200",
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/oapi-bucket/vectors/indexes/default/delete", map[string]any{
			"keys": []string{"doc-1"},
		}).AssertOK().Body)
}

func assertSchemaFieldRequired(t *testing.T, schemas map[string]any, schemaName, field string, wantRequired bool) {
	t.Helper()
	s, ok := schemas[schemaName].(map[string]any)
	if !ok {
		t.Errorf("schema %q missing from components.schemas", schemaName)
		return
	}
	found := false
	if reqList, ok := s["required"].([]any); ok {
		for _, item := range reqList {
			if str, _ := item.(string); str == field {
				found = true
				break
			}
		}
	}
	if found != wantRequired {
		t.Errorf("schema %s required contains %q = %v, want %v", schemaName, field, found, wantRequired)
	}
}

func validatePaginatedCollectionOperation(t *testing.T, root map[string]any, path string, op map[string]any) {
	t.Helper()
	if op == nil {
		t.Errorf("collection path %s missing GET operation", path)
		return
	}
	hasLimit, hasCursor := false, false
	if params, ok := op["parameters"].([]any); ok {
		for _, raw := range params {
			p, _ := raw.(map[string]any)
			if p["in"] == "query" {
				switch p["name"] {
				case "limit":
					hasLimit = true
				case "cursor":
					hasCursor = true
				}
			}
		}
	}
	if !hasLimit || !hasCursor {
		t.Errorf("GET %s must document both limit and cursor query parameters (hasLimit=%v, hasCursor=%v)", path, hasLimit, hasCursor)
	}

	resps, _ := op["responses"].(map[string]any)
	if _, ok := resps["422"]; !ok {
		t.Errorf("GET %s must document 422 response for invalid pagination query params", path)
	}
	schema := lookupResponseSchema(t, root, path, "get", "200")
	resolved := resolveSchemaNode(t, root, schema)
	props, _ := resolved["properties"].(map[string]any)
	if _, ok := props["items"]; !ok {
		t.Errorf("GET %s 200 schema missing items property", path)
	}
	if _, ok := props["next_cursor"]; !ok {
		t.Errorf("GET %s 200 schema missing next_cursor property", path)
	}
}

func lookupResponseSchema(t *testing.T, root map[string]any, path, method, status string) map[string]any {
	t.Helper()
	paths, _ := root["paths"].(map[string]any)
	item, _ := paths[path].(map[string]any)
	op, _ := item[method].(map[string]any)
	resps, _ := op["responses"].(map[string]any)
	resp, ok := resps[status].(map[string]any)
	if !ok {
		t.Fatalf("%s %s missing documented response %s", strings.ToUpper(method), path, status)
	}
	content, _ := resp["content"].(map[string]any)
	media, _ := content["application/json"].(map[string]any)
	schema, ok := media["schema"].(map[string]any)
	if !ok {
		t.Fatalf("%s %s response %s missing application/json schema", strings.ToUpper(method), path, status)
	}
	return schema
}

func resolveSchemaNode(t *testing.T, root map[string]any, node map[string]any) map[string]any {
	t.Helper()
	if ref, ok := node["$ref"].(string); ok {
		target, ok := resolveLocalJSONPointerNode(root, ref)
		if !ok {
			t.Fatalf("unresolved $ref %q", ref)
		}
		resolved, ok := target.(map[string]any)
		if !ok {
			t.Fatalf("$ref %q did not resolve to object", ref)
		}
		return resolved
	}
	return node
}

func validateValueAgainstSchema(t *testing.T, root map[string]any, schema map[string]any, val any, path string) {
	t.Helper()
	s := resolveSchemaNode(t, root, schema)

	if oneOf, ok := s["oneOf"].([]any); ok {
		validateOneOfSchema(t, root, oneOf, val, path)
		return
	}
	if val == nil {
		if !schemaAllowsNull(s) {
			t.Errorf("%s: unexpected null value", path)
		}
		return
	}
	if enumList, ok := s["enum"].([]any); ok {
		validateEnumSchema(t, enumList, val, path)
	}
	if schemaHasType(s, "object") {
		validateObjectSchema(t, root, s, val, path)
		return
	}
	if schemaHasType(s, "array") {
		validateArraySchema(t, root, s, val, path)
		return
	}
	if !valueMatchesSchemaType(root, s, val) {
		t.Errorf("%s: value %#v (%T) does not match schema type %v", path, val, val, s["type"])
	}
}

func validateOneOfSchema(t *testing.T, root map[string]any, oneOf []any, val any, path string) {
	t.Helper()
	for _, cand := range oneOf {
		cm, _ := cand.(map[string]any)
		if valueMatchesSchemaType(root, cm, val) {
			return
		}
	}
	t.Errorf("%s: value %#v matched none of oneOf schemas", path, val)
}

func validateEnumSchema(t *testing.T, enumList []any, val any, path string) {
	t.Helper()
	for _, e := range enumList {
		if e == val {
			return
		}
	}
	t.Errorf("%s: value %#v not in enum %v", path, val, enumList)
}

func validateObjectSchema(t *testing.T, root, s map[string]any, val any, path string) {
	t.Helper()
	obj, ok := val.(map[string]any)
	if !ok {
		t.Errorf("%s: expected object, got %T", path, val)
		return
	}
	if reqList, ok := s["required"].([]any); ok {
		for _, r := range reqList {
			key, _ := r.(string)
			if _, exists := obj[key]; !exists {
				t.Errorf("%s: missing required property %q", path, key)
			}
		}
	}
	if props, ok := s["properties"].(map[string]any); ok {
		for k, propRaw := range props {
			if propVal, exists := obj[k]; exists {
				propSchema, _ := propRaw.(map[string]any)
				validateValueAgainstSchema(t, root, propSchema, propVal, path+"."+k)
			}
		}
	}
}

func validateArraySchema(t *testing.T, root, s map[string]any, val any, path string) {
	t.Helper()
	arr, ok := val.([]any)
	if !ok {
		t.Errorf("%s: expected array, got %T", path, val)
		return
	}
	if itemSchema, ok := s["items"].(map[string]any); ok {
		for i, elem := range arr {
			validateValueAgainstSchema(t, root, itemSchema, elem, path+"["+string(rune('0'+i%10))+"]")
		}
	}
}

func validateNoUndocumentedObjectKeys(t *testing.T, root, schema map[string]any, val any, path string) {
	t.Helper()
	if val == nil {
		return
	}
	s := resolveSchemaNode(t, root, schema)
	if schemaHasType(s, "object") {
		obj, ok := val.(map[string]any)
		if !ok {
			return
		}
		props, hasProps := s["properties"].(map[string]any)
		if !hasProps {
			return
		}
		for k, propVal := range obj {
			propRaw, documented := props[k]
			if !documented {
				t.Errorf("%s: live response emitted undocumented property %q", path, k)
				continue
			}
			if propSchema, ok := propRaw.(map[string]any); ok {
				validateNoUndocumentedObjectKeys(t, root, propSchema, propVal, path+"."+k)
			}
		}
		return
	}
	if schemaHasType(s, "array") {
		arr, ok := val.([]any)
		if !ok {
			return
		}
		if itemSchema, ok := s["items"].(map[string]any); ok {
			for i, elem := range arr {
				validateNoUndocumentedObjectKeys(t, root, itemSchema, elem, path+"["+string(rune('0'+i%10))+"]")
			}
		}
	}
}

func schemaAllowsNull(s map[string]any) bool {
	return schemaHasType(s, "null")
}

func schemaHasType(s map[string]any, want string) bool {
	switch tv := s["type"].(type) {
	case string:
		return tv == want
	case []any:
		for _, item := range tv {
			if str, _ := item.(string); str == want {
				return true
			}
		}
	}
	return false
}

func valueMatchesSchemaType(root map[string]any, schema map[string]any, val any) bool {
	if ref, ok := schema["$ref"].(string); ok {
		target, ok := resolveLocalJSONPointerNode(root, ref)
		if !ok {
			return false
		}
		if resolved, ok := target.(map[string]any); ok {
			schema = resolved
		}
	}
	if val == nil {
		return schemaAllowsNull(schema)
	}
	switch val.(type) {
	case string:
		return schemaHasType(schema, "string")
	case bool:
		return schemaHasType(schema, "boolean")
	case float64:
		return schemaHasType(schema, "integer") || schemaHasType(schema, "number")
	case map[string]any:
		return schemaHasType(schema, "object")
	case []any:
		return schemaHasType(schema, "array")
	default:
		return false
	}
}

func isHTTPMethodKey(key string) bool {
	switch strings.ToLower(key) {
	case "get", "put", "post", "delete", "options", "head", "patch", "trace":
		return true
	default:
		return false
	}
}

func extractTemplateParams(path string) []string {
	var params []string
	rest := path
	for {
		start := strings.IndexByte(rest, '{')
		if start < 0 {
			return params
		}
		end := strings.IndexByte(rest[start:], '}')
		if end < 0 {
			return params
		}
		name := strings.TrimSuffix(rest[start+1:start+end], "...")
		if name != "" {
			params = append(params, name)
		}
		rest = rest[start+end+1:]
	}
}

func collectPathParamNames(t *testing.T, label string, raw any) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	list, ok := raw.([]any)
	if !ok {
		return out
	}
	for _, entry := range list {
		p, ok := entry.(map[string]any)
		if !ok || p["in"] != "path" {
			continue
		}
		name, ok := p["name"].(string)
		if !ok || name == "" {
			continue
		}
		if req, _ := p["required"].(bool); !req {
			t.Errorf("%s path parameter %q must set required=true", label, name)
		}
		if schema, ok := p["schema"].(map[string]any); !ok || !hasSchemaDefinition(schema) {
			t.Errorf("%s path parameter %q missing non-empty schema", label, name)
		}
		out[name] = true
	}
	return out
}

func validateOperationRequestBody(t *testing.T, path, method string, op map[string]any) {
	t.Helper()
	opLabel := strings.ToUpper(method) + " " + path
	rawReqBody, hasReqBody := op["requestBody"]
	needsBody := strings.HasPrefix(path, "/snowy/api/v1/") &&
		(method == "post" || method == "put" || method == "patch") &&
		path != "/snowy/api/v1/logout" &&
		path != "/snowy/api/v1/backups" &&
		path != "/snowy/api/v1/webhooks/{webhook}/test"
	if needsBody && !hasReqBody {
		t.Errorf("%s missing required requestBody schema", opLabel)
		return
	}
	if !hasReqBody {
		return
	}
	reqBody, ok := rawReqBody.(map[string]any)
	if !ok {
		t.Errorf("%s requestBody is not an object", opLabel)
		return
	}
	validateMediaSchemas(t, opLabel+" requestBody", reqBody["content"], true)
}

func validateOperationResponses(t *testing.T, path, method, opLabel string, responses map[string]any) {
	t.Helper()
	isAPI := strings.HasPrefix(path, "/snowy/api/v1/")
	has2xx := false

	for status, rawResp := range responses {
		if strings.HasPrefix(status, "2") {
			has2xx = true
		}
		resp, ok := rawResp.(map[string]any)
		if !ok {
			t.Errorf("%s response %s is not an object", opLabel, status)
			continue
		}
		if _, hasRef := resp["$ref"]; hasRef {
			continue
		}
		if desc, _ := resp["description"].(string); strings.TrimSpace(desc) == "" {
			t.Errorf("%s response %s missing description", opLabel, status)
		}
		content, hasContent := resp["content"]
		if isAPI && strings.HasPrefix(status, "2") && status != "204" && !hasContent {
			t.Errorf("%s response %s missing JSON response content schema", opLabel, status)
			continue
		}
		if hasContent {
			requireJSON := isAPI && (path != "/snowy/api/v1/backups/{backup}" || status != "200")
			validateMediaSchemas(t, opLabel+" response "+status, content, requireJSON)
		}
	}
	if !has2xx {
		t.Errorf("%s missing 2xx response definition", opLabel)
	}

	// All audited /snowy/api/v1/* endpoints (everything except GET /status and GET /openapi.json)
	// MUST document 503 Service Unavailable for strict-mode audit failures (and backup routes).
	if isAPI && (method != "get" || (path != "/snowy/api/v1/status" && path != "/snowy/api/v1/openapi.json")) {
		if _, has503 := responses["503"]; !has503 {
			t.Errorf("%s missing 503 response documentation", opLabel)
		}
	}
}

func validateMediaSchemas(t *testing.T, label string, rawContent any, requireJSON bool) {
	t.Helper()
	content, ok := rawContent.(map[string]any)
	if !ok || len(content) == 0 {
		t.Errorf("%s content must be a non-empty object", label)
		return
	}
	if requireJSON {
		if _, ok := content["application/json"]; !ok {
			t.Errorf("%s content missing application/json media type", label)
		}
	}
	for mediaType, rawMedia := range content {
		media, ok := rawMedia.(map[string]any)
		if !ok {
			t.Errorf("%s %s is not an object", label, mediaType)
			continue
		}
		schema, ok := media["schema"].(map[string]any)
		if !ok || !hasSchemaDefinition(schema) {
			t.Errorf("%s %s missing non-empty schema definition", label, mediaType)
		}
	}
}

func hasSchemaDefinition(schema map[string]any) bool {
	if len(schema) == 0 {
		return false
	}
	for _, key := range []string{"$ref", "type", "oneOf", "anyOf", "allOf"} {
		if _, ok := schema[key]; ok {
			return true
		}
	}
	return false
}

func validateOperationSecurity(t *testing.T, path, opLabel string, rawSecurity any, definedSchemes map[string]bool) {
	t.Helper()
	secList, ok := rawSecurity.([]any)
	if !ok {
		return
	}
	allowEmptyAnon := path == "/snowy/metrics"
	hasEmptyAnon := false
	for _, entry := range secList {
		secObj, ok := entry.(map[string]any)
		if !ok {
			t.Errorf("operation %s security entry must be an object", opLabel)
			continue
		}
		if len(secObj) == 0 {
			if !allowEmptyAnon {
				t.Errorf("operation %s security entry must reference a defined securityScheme", opLabel)
			}
			hasEmptyAnon = true
			continue
		}
		for schemeName := range secObj {
			if !definedSchemes[schemeName] {
				t.Errorf("operation %s references undefined securityScheme %q", opLabel, schemeName)
			}
		}
	}
	if allowEmptyAnon && !hasEmptyAnon {
		t.Errorf("operation %s must document optional anonymous security ({}) alongside bearerAuth", opLabel)
	}
}

func validateJSONRefs(t *testing.T, root, node any, jsonPath string) {
	t.Helper()
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if _, ok := resolveLocalJSONPointerNode(root, ref); !ok {
				t.Errorf("unresolved $ref %q at %s", ref, jsonPath)
			}
		}
		for k, child := range v {
			validateJSONRefs(t, root, child, jsonPath+"."+k)
		}
	case []any:
		for _, child := range v {
			validateJSONRefs(t, root, child, jsonPath+"[]")
		}
	}
}

func resolveLocalJSONPointerNode(root any, ref string) (any, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	cur := root
	for part := range strings.SplitSeq(strings.TrimPrefix(ref, "#/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := obj[part]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}
