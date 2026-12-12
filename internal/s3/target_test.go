package s3

import (
	"net/url"
	"slices"
	"testing"
)

func TestAllowedSubresourcesMatchesAllowlist(t *testing.T) {
	t.Parallel()

	got := AllowedSubresources()
	if len(got) != len(allowedSubresourceParams)+1 {
		t.Fatalf("AllowedSubresources() len = %d, want %d", len(got), len(allowedSubresourceParams)+1)
	}
	if !slices.IsSorted(got) {
		t.Fatalf("AllowedSubresources() is not sorted: %v", got)
	}

	seen := make(map[string]bool, len(got))
	for _, name := range got {
		if seen[name] {
			t.Errorf("duplicate subresource %q", name)
		}
		seen[name] = true

		if _, err := validateAndResolveSubresource(url.Values{name: {""}}); err != nil {
			t.Errorf("validateAndResolveSubresource(%q) returned error: %v", name, err)
		}
	}

	for name := range allowedSubresourceParams {
		if !seen[name] {
			t.Errorf("allowedSubresourceParams key %q missing from AllowedSubresources()", name)
		}
	}
	if !seen["partNumber"] {
		t.Errorf("subresource %q missing from AllowedSubresources()", "partNumber")
	}
	if seen["versionId"] {
		t.Errorf("non-subresource query param %q must not be in AllowedSubresources()", "versionId")
	}
}
