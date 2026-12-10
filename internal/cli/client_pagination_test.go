package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListAllPagesTraversesMultiplePagesAndDetectsLoops(t *testing.T) {
	t.Parallel()
	type item struct {
		Name string `json:"name"`
	}

	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("user") != "alice" {
			t.Errorf("expected preserved query param user=alice, got %q", r.URL.RawQuery)
		}
		if r.URL.Query().Get("limit") != "1000" {
			t.Errorf("expected listAllPages default limit=1000, got %q", r.URL.RawQuery)
		}
		switch r.URL.Query().Get("cursor") {
		case "":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items":       []item{{Name: "one"}, {Name: "two"}},
				"next_cursor": "c2",
			})
		case "c2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []item{{Name: "three"}},
			})
		default:
			http.Error(w, "unexpected cursor", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	client, err := NewControlPlaneClient(ClientConfig{Addr: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatalf("NewControlPlaneClient: %v", err)
	}
	items, err := listAllPages[item](context.Background(), client, "/snowy/api/v1/keys?user=alice")
	if err != nil {
		t.Fatalf("listAllPages: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if len(items) != 3 || items[0].Name != "one" || items[2].Name != "three" {
		t.Fatalf("items = %+v", items)
	}

	// Duplicate cursor guard prevents infinite loops.
	loopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items":       []item{{Name: "x"}},
			"next_cursor": "stuck",
		})
	}))
	defer loopSrv.Close()

	loopClient, err := NewControlPlaneClient(ClientConfig{Addr: loopSrv.URL, Token: "tok"})
	if err != nil {
		t.Fatalf("NewControlPlaneClient(loop): %v", err)
	}
	if _, err := listAllPages[item](context.Background(), loopClient, "/snowy/api/v1/users"); err == nil || !strings.Contains(err.Error(), "duplicate pagination cursor") {
		t.Fatalf("expected duplicate pagination cursor error, got %v", err)
	}
}
