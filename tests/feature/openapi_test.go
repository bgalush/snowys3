package feature_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/openapi"
	"github.com/bgalush/snowys3/tests"
)

func TestOpenAPISpecEndpointAndRouteCoverage(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	client.GetJSON("/snowy/api/v1/openapi.json").
		AssertOK().
		AssertJSONPath("openapi", "3.1.0")

	var doc struct {
		OpenAPI string                    `json:"openapi"`
		Paths   map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(openapi.Spec, &doc); err != nil {
		t.Fatalf("unmarshal openapi.Spec: %v", err)
	}

	app, err := bootstrap.New(bootstrap.Config{Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	defer func() { _ = app.Close() }()

	registered := make(map[string]map[string]bool)
	for _, rt := range app.Routes() {
		if !strings.HasPrefix(rt.URI, "/snowy/api/v1/") || strings.HasSuffix(rt.URI, "/{fallback...}") {
			continue
		}
		methods, ok := doc.Paths[rt.URI]
		if !ok {
			t.Errorf("registered route %s missing from openapi.json paths", rt.URI)
			continue
		}
		if registered[rt.URI] == nil {
			registered[rt.URI] = make(map[string]bool)
		}
		for _, method := range rt.Methods {
			if method == http.MethodHead {
				continue
			}
			lower := strings.ToLower(method)
			registered[rt.URI][lower] = true
			if _, ok := methods[lower]; !ok {
				t.Errorf("registered route %s %s missing from openapi.json", method, rt.URI)
			}
		}
	}

	// Reverse parity: every /snowy/api/v1/* path and HTTP method in openapi.json must be registered.
	for path, pathItem := range doc.Paths {
		if !strings.HasPrefix(path, "/snowy/api/v1/") {
			continue
		}
		regMethods, ok := registered[path]
		if !ok {
			t.Errorf("phantom path %s in openapi.json is not registered in router", path)
			continue
		}
		for key := range pathItem {
			if !isHTTPMethodKey(key) {
				continue
			}
			if !regMethods[key] {
				t.Errorf("phantom operation %s %s in openapi.json is not registered in router", strings.ToUpper(key), path)
			}
		}
	}
}

func TestOpenAPISchemasOperationsAndRefsValid(t *testing.T) {
	t.Parallel()

	var rawDoc map[string]any
	if err := json.Unmarshal(openapi.Spec, &rawDoc); err != nil {
		t.Fatalf("unmarshal openapi.Spec: %v", err)
	}

	paths, ok := rawDoc["paths"].(map[string]any)
	if !ok {
		t.Fatalf("openapi.json missing top-level paths object")
	}

	// Verify all expected 2A-2 and 2A-3 endpoints exist in openapi.json.
	expectedOps := map[string][]string{
		"/snowy/healthz":                                     {"get"},
		"/snowy/readyz":                                      {"get"},
		"/snowy/metrics":                                     {"get"},
		"/snowy/api/v1/openapi.json":                         {"get"},
		"/snowy/api/v1/status":                               {"get"},
		"/snowy/api/v1/bootstrap":                            {"post"},
		"/snowy/api/v1/login":                                {"post"},
		"/snowy/api/v1/logout":                               {"post"},
		"/snowy/api/v1/whoami":                               {"get"},
		"/snowy/api/v1/auth/tokens":                          {"get", "post"},
		"/snowy/api/v1/auth/tokens/{token}":                  {"patch", "delete"},
		"/snowy/api/v1/users":                                {"get", "post"},
		"/snowy/api/v1/users/{user}":                         {"get", "patch", "delete"},
		"/snowy/api/v1/keys":                                 {"get", "post"},
		"/snowy/api/v1/keys/{key}":                           {"get", "patch", "delete"},
		"/snowy/api/v1/buckets":                              {"get", "post"},
		"/snowy/api/v1/buckets/{bucket}":                     {"get", "patch", "delete"},
		"/snowy/api/v1/buckets/{bucket}/grants":              {"get"},
		"/snowy/api/v1/buckets/{bucket}/grants/{user}":       {"put", "delete"},
		"/snowy/api/v1/buckets/{bucket}/public-access-block": {"get", "put", "delete"},
		"/snowy/api/v1/buckets/{bucket}/website":             {"get", "put", "delete"},
		"/snowy/api/v1/buckets/{bucket}/notifications":       {"get", "put", "delete"},
		"/snowy/api/v1/buckets/{bucket}/scan":                {"post"},
		"/snowy/api/v1/buckets/{bucket}/scan/{run_id}":       {"get"},
		"/snowy/api/v1/backups":                              {"get", "post"},
		"/snowy/api/v1/backups/{backup}":                     {"get", "delete"},
		"/snowy/api/v1/webhooks":                             {"get", "post"},
		"/snowy/api/v1/webhooks/{name}":                      {"get", "patch", "delete"},
		"/snowy/api/v1/webhooks/{name}/test":                 {"post"},
		"/snowy/api/v1/webhooks/{name}/deliveries":           {"get"},
		"/snowy/api/v1/encryption/rotate":                    {"post"},
	}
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

	// Collect defined security scheme names if present.
	definedSchemes := map[string]bool{}
	if comps, ok := rawDoc["components"].(map[string]any); ok {
		if schemes, ok := comps["securitySchemes"].(map[string]any); ok {
			for name := range schemes {
				definedSchemes[name] = true
			}
		}
	}

	seenOpIDs := map[string]string{}
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			t.Errorf("path %s is not an object", path)
			continue
		}

		pathParams := collectPathParamNames(t, path, item["parameters"])
		expectedPathParams := extractTemplateParams(path)

		for key, rawOp := range item {
			if !isHTTPMethodKey(key) {
				continue
			}
			op, ok := rawOp.(map[string]any)
			if !ok {
				t.Errorf("operation %s %s is not an object", strings.ToUpper(key), path)
				continue
			}

			opID, _ := op["operationId"].(string)
			if strings.TrimSpace(opID) == "" {
				t.Errorf("operation %s %s missing operationId", strings.ToUpper(key), path)
			} else if prev, dup := seenOpIDs[opID]; dup {
				t.Errorf("duplicate operationId %q on %s %s and %s", opID, strings.ToUpper(key), path, prev)
			} else {
				seenOpIDs[opID] = strings.ToUpper(key) + " " + path
			}

			if summary, _ := op["summary"].(string); strings.TrimSpace(summary) == "" {
				t.Errorf("operation %s %s missing summary", strings.ToUpper(key), path)
			}

			responses, ok := op["responses"].(map[string]any)
			if !ok || len(responses) == 0 {
				t.Errorf("operation %s %s missing responses", strings.ToUpper(key), path)
			} else {
				validateOperationResponses(t, path, strings.ToUpper(key)+" "+path, responses)
			}

			validateOperationRequestBody(t, path, key, op)

			// Verify path parameters in URI template are declared on path or operation.
			opParams := collectPathParamNames(t, strings.ToUpper(key)+" "+path, op["parameters"])
			for _, paramName := range expectedPathParams {
				if !pathParams[paramName] && !opParams[paramName] {
					t.Errorf("operation %s %s missing path parameter declaration for {%s}", strings.ToUpper(key), path, paramName)
				}
			}

			// Verify security scheme references exist in components.securitySchemes
			// and do not include empty anonymous-fallback alternatives.
			validateOperationSecurity(t, strings.ToUpper(key)+" "+path, op["security"], definedSchemes)
		}
	}

	// Verify every $ref in openapi.json resolves inside the document.
	validateJSONRefs(t, rawDoc, rawDoc, "")
}

func TestOpenAPILinkedFromLandingPage(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	client.Get("/snowy").
		AssertOK().
		AssertSee("/snowy/api/v1/openapi.json")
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
		if !ok {
			continue
		}
		if p["in"] == "path" {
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
		path != "/snowy/api/v1/buckets/{bucket}/lifecycle/run" &&
		path != "/snowy/api/v1/encryption/rotate" &&
		path != "/snowy/api/v1/webhooks/{name}/test"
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

func validateOperationResponses(t *testing.T, path, opLabel string, responses map[string]any) {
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

func validateOperationSecurity(t *testing.T, opLabel string, rawSecurity any, definedSchemes map[string]bool) {
	t.Helper()
	secList, ok := rawSecurity.([]any)
	if !ok {
		return
	}
	for _, entry := range secList {
		secObj, ok := entry.(map[string]any)
		if !ok || len(secObj) == 0 {
			t.Errorf("operation %s security entry must reference a defined securityScheme", opLabel)
			continue
		}
		for schemeName := range secObj {
			if !definedSchemes[schemeName] {
				t.Errorf("operation %s references undefined securityScheme %q", opLabel, schemeName)
			}
		}
	}
}

func validateJSONRefs(t *testing.T, root, node any, jsonPath string) {
	t.Helper()
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if !resolveLocalJSONPointer(root, ref) {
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

func resolveLocalJSONPointer(root any, ref string) bool {
	if !strings.HasPrefix(ref, "#/") {
		return false
	}
	cur := root
	for part := range strings.SplitSeq(strings.TrimPrefix(ref, "#/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		obj, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		next, exists := obj[part]
		if !exists {
			return false
		}
		cur = next
	}
	return true
}
