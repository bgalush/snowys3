package feature_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/openapi"
	"github.com/bgalush/snowys3/tests"
)

func TestOpenAPISpecEndpointAndRouteCoverage(t *testing.T) {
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

	app, err := bootstrap.New(bootstrap.Config{DataDir: t.TempDir(), Dev: true})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	defer func() { _ = app.Close() }()

	for _, rt := range app.Routes() {
		if !strings.HasPrefix(rt.URI, "/snowy/api/v1/") || strings.HasSuffix(rt.URI, "/{fallback...}") {
			continue
		}
		methods, ok := doc.Paths[rt.URI]
		if !ok {
			t.Errorf("registered route %s missing from openapi.json paths", rt.URI)
			continue
		}
		for _, method := range rt.Methods {
			if method == "HEAD" {
				continue
			}
			if _, ok := methods[strings.ToLower(method)]; !ok {
				t.Errorf("registered route %s %s missing from openapi.json", method, rt.URI)
			}
		}
	}
}

func TestOpenAPILinkedFromLandingPage(t *testing.T) {
	client := tests.New(t)

	client.Get("/snowy").
		AssertOK().
		AssertSee("/snowy/api/v1/openapi.json")
}
