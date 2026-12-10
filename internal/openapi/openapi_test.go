package openapi

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRenderCachesPerVersionAndClonesSafely(t *testing.T) {
	t.Parallel()
	first := Render("1.2.3-test")
	var doc map[string]any
	if err := json.Unmarshal(first, &doc); err != nil {
		t.Fatalf("unmarshal rendered spec: %v", err)
	}
	info := doc["info"].(map[string]any)
	if info["version"] != "1.2.3-test" {
		t.Fatalf("info.version = %v, want 1.2.3-test", info["version"])
	}

	// Mutating the caller's slice must not corrupt the cached copy.
	first[0] = 'X'

	second := Render("1.2.3-test")
	if second[0] != '{' {
		t.Fatalf("cached spec corrupted by caller mutation: first byte = %q", second[0])
	}
	if bytes.Equal(first, second) {
		t.Fatal("expected defensive clone on Render")
	}

	other := Render("2.0.0-other")
	var doc2 map[string]any
	if err := json.Unmarshal(other, &doc2); err != nil {
		t.Fatalf("unmarshal other spec: %v", err)
	}
	if doc2["info"].(map[string]any)["version"] != "2.0.0-other" {
		t.Fatalf("other info.version = %v, want 2.0.0-other", doc2["info"].(map[string]any)["version"])
	}
}
