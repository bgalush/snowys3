package openapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/bgalush/snowys3/internal/build"
)

// Spec contains the raw embedded OpenAPI 3.1.0 JSON template for the SnowyS3 Control Plane.
// Call Render to obtain the document with info.version injected from the active build version.
//
//go:embed openapi.json
var Spec []byte

var renderedCache sync.Map // map[string][]byte

func init() {
	var doc map[string]any
	if err := json.Unmarshal(Spec, &doc); err != nil {
		panic(fmt.Sprintf("openapi: embedded openapi.json is invalid JSON: %v", err))
	}
	if _, ok := doc["info"].(map[string]any); !ok {
		panic("openapi: embedded openapi.json is missing top-level info object")
	}
}

// Render returns the OpenAPI 3.1.0 JSON document with info.version dynamically set to
// version (falling back to build.Version when version is empty). Rendered documents are
// cached per version string to avoid re-parsing the embedded spec on every request.
func Render(version string) []byte {
	v := strings.TrimSpace(version)
	if v == "" {
		v = strings.TrimSpace(build.Version)
	}
	if v == "" {
		v = "dev"
	}

	if cached, ok := renderedCache.Load(v); ok {
		return bytes.Clone(cached.([]byte))
	}

	var doc map[string]any
	if err := json.Unmarshal(Spec, &doc); err != nil {
		panic(fmt.Sprintf("openapi: failed to unmarshal embedded spec: %v", err))
	}
	info, ok := doc["info"].(map[string]any)
	if !ok {
		panic("openapi: embedded spec missing info object")
	}
	info["version"] = v

	out, err := json.Marshal(doc)
	if err != nil {
		panic(fmt.Sprintf("openapi: failed to marshal rendered spec: %v", err))
	}
	renderedCache.Store(v, out)
	return bytes.Clone(out)
}
