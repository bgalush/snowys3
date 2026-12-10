package openapi

import (
	_ "embed"
	"encoding/json"
	"strings"

	"github.com/bgalush/snowys3/internal/build"
)

// Spec contains the raw embedded OpenAPI 3.1.0 JSON template for the SnowyS3 Control Plane.
// Call Render to obtain the document with info.version injected from the active build version.
//
//go:embed openapi.json
var Spec []byte

// Render returns the OpenAPI 3.1.0 JSON document with info.version dynamically set to
// version (falling back to build.Version when version is empty).
func Render(version string) []byte {
	v := strings.TrimSpace(version)
	if v == "" {
		v = strings.TrimSpace(build.Version)
	}
	if v == "" {
		v = "dev"
	}

	var doc map[string]any
	if err := json.Unmarshal(Spec, &doc); err != nil {
		return Spec
	}
	if info, ok := doc["info"].(map[string]any); ok {
		info["version"] = v
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return Spec
	}
	return out
}
