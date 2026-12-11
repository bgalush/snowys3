package feature_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/handlers/bucketvectors"
	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func closeTestVectors(t *testing.T, ctx context.Context) {
	t.Helper()
	t.Cleanup(func() {
		svc := services.From(ctx)
		if svc == nil {
			return
		}
		drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if svc.VectorCleaner != nil {
			_ = svc.VectorCleaner.Close(drainCtx)
		}
		if svc.Vectors != nil {
			_ = svc.Vectors.Close(drainCtx)
		}
	})
}

func TestBucketVectorsIndexCRUDPaginationAndStorageBackends(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	closeTestVectors(t, client.Context())
	svc := services.From(client.Context())

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "vec-crud-admin" })

	// Create memory, cas, and filetree buckets.
	for _, st := range []string{"memory", "cas", "filetree"} {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":         "vec-" + st,
			"storage_type": st,
		}).AssertCreated()
	}

	// Memory bucket vector index creation MUST remain purely in RAM (no vectors.sqlite created on disk).
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-memory/vectors/indexes", map[string]any{
		"name":                         "default",
		"dimension":                    3,
		"distance_metric":              "cosine",
		"non_filterable_metadata_keys": []string{"raw_text"},
	}).
		AssertCreated().
		AssertJSONPath("bucket_name", "vec-memory").
		AssertJSONPath("name", "default").
		AssertJSONPath("data_type", "float32").
		AssertJSONPath("dimension", 3).
		AssertJSONPath("distance_metric", "cosine").
		AssertJSONPath("index_mode", "standard").
		AssertJSONPath("vector_count", 0).
		AssertJSONCount("non_filterable_metadata_keys", 1)

	if _, err := os.Stat(svc.Dirs.VectorsDBPath()); !os.IsNotExist(err) {
		t.Fatalf("expected vectors.sqlite not to exist after memory-only index creation, stat err=%v", err)
	}

	// Persistent cas and filetree buckets create vectors.sqlite lazily and isolate indexes cleanly.
	for _, bkt := range []string{"vec-cas", "vec-filetree"} {
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/" + bkt + "/vectors/indexes").
			AssertOK().
			AssertExactJSON(map[string]any{"items": []any{}})

		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/"+bkt+"/vectors/indexes", map[string]any{
			"name":            "alpha",
			"dimension":       3,
			"distance_metric": "cosine",
		}).AssertCreated()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/"+bkt+"/vectors/indexes", map[string]any{
			"name":            "beta",
			"dimension":       4,
			"distance_metric": "euclidean",
		}).AssertCreated()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/"+bkt+"/vectors/indexes", map[string]any{
			"name":            "gamma",
			"dimension":       2,
			"distance_metric": "cosine",
		}).AssertCreated()
	}

	if _, err := os.Stat(svc.Dirs.VectorsDBPath()); err != nil {
		t.Fatalf("expected vectors.sqlite to exist after persistent index creation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(svc.Dirs.VectorsDir, ".snowy-layout-version")); err != nil {
		t.Fatalf("expected vectors/.snowy-layout-version to exist: %v", err)
	}

	// Duplicate index name returns 409 Conflict.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes", map[string]any{
		"name":            "alpha",
		"dimension":       3,
		"distance_metric": "cosine",
	}).AssertStatus(http.StatusConflict)

	// Paginated GET /indexes (?limit=2 + ?cursor=).
	page1 := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes?limit=2").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.name", "alpha").
		AssertJSONPath("items.1.name", "beta").
		JSON[vectors.ListIndexesResult]()
	if page1.NextCursor == "" {
		t.Fatal("expected non-empty next_cursor on page 1")
	}

	page2 := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes?limit=2&cursor="+page1.NextCursor).
		AssertOK().
		AssertJSONCount("items", 1).
		AssertJSONPath("items.0.name", "gamma").
		JSON[vectors.ListIndexesResult]()
	if page2.NextCursor != "" {
		t.Fatalf("expected empty next_cursor on final page, got %q", page2.NextCursor)
	}

	// Invalid pagination params -> 422.
	for _, badQuery := range []string{
		"?limit=0",
		"?limit=1001",
		"?limit=abc",
		"?limit=1&limit=2",
		"?cursor=",
		"?cursor=not-a-valid-cursor",
		"?cursor=a&cursor=b",
	} {
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes" + badQuery).
			AssertUnprocessable()
	}

	// Validation errors -> 422 with field errors; unknown field -> 400; oversized body -> 413.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes", map[string]any{
		"name":            "BAD_NAME",
		"data_type":       "int8",
		"dimension":       0,
		"distance_metric": "dot",
		"index_mode":      "enhanced",
	}).
		AssertUnprocessable().
		AssertInvalid("name", "data_type", "dimension", "distance_metric", "index_mode")

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes", map[string]any{
		"name":            "delta",
		"dimension":       3,
		"distance_metric": "cosine",
		"unknown_field":   true,
	}).AssertStatus(http.StatusBadRequest)

	oversizedIndexBody := `{"name":"delta","dimension":3,"distance_metric":"cosine","non_filterable_metadata_keys":["` + strings.Repeat("a", 260<<10) + `"]}`
	client.ActingAs(&admin).
		PostBody("/snowy/api/v1/buckets/vec-cas/vectors/indexes", "application/json", []byte(oversizedIndexBody)).
		AssertStatus(http.StatusRequestEntityTooLarge)

	// Upsert vectors and confirm GET /indexes/{index} reports updated vector_count.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes/alpha/put", map[string]any{
		"items": []map[string]any{
			{"key": "k1", "vector": []float32{1, 0, 0}},
			{"key": "k2", "vector": []float32{0, 1, 0}},
		},
	}).AssertOK().AssertJSONPath("upserted", 2)

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes/alpha").
		AssertOK().
		AssertJSONPath("vector_count", 2)

	// Delete index -> 204, subsequent GET/DELETE -> 404.
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes/alpha").AssertNoContent()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes/alpha").AssertNotFound()
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/vec-cas/vectors/indexes/alpha").AssertNotFound()

	// Missing bucket -> 404 across endpoints.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/no-such-bucket/vectors/indexes").AssertNotFound()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/no-such-bucket/vectors/indexes", map[string]any{
		"name": "default", "dimension": 3, "distance_metric": "cosine",
	}).AssertNotFound()
}

func TestBucketVectorsPutGetItemsDeleteAndQueryValidation(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	closeTestVectors(t, client.Context())

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "vec-ops-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "vec-ops",
		"storage_type": "cas",
	}).AssertCreated()

	// Create cosine and euclidean indexes.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes", map[string]any{
		"name":                         "docs",
		"dimension":                    3,
		"distance_metric":              "cosine",
		"non_filterable_metadata_keys": []string{"raw_text"},
	}).AssertCreated()

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes", map[string]any{
		"name":            "l2-idx",
		"dimension":       3,
		"distance_metric": "euclidean",
	}).AssertCreated()

	// Batch upsert with metadata, object_key, version_id, content_hash.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/put", map[string]any{
		"items": []map[string]any{
			{
				"key":          "2026/a",
				"vector":       []float32{1, 0, 0},
				"metadata":     map[string]any{"category": "tax", "approved": true, "path": "2026/q1", "score": 10, "raw_text": "hello world"},
				"object_key":   "reports/a.pdf",
				"version_id":   "v1",
				"content_hash": "sha256:aaa",
			},
			{
				"key":      "2026/b",
				"vector":   []float32{0.8, 0.6, 0},
				"metadata": map[string]any{"category": "tax", "approved": 1, "path": "2026/q2", "score": 20},
			},
			{
				"key":      "2026_other",
				"vector":   []float32{0.9, 0.4358899, 0},
				"metadata": map[string]any{"category": "tax", "approved": true, "path": "2026_other", "score": 30},
			},
			{
				"key":      "2026/c",
				"vector":   []float32{0, 1, 0},
				"metadata": map[string]any{"category": "legal", "approved": true, "path": "2026/q3", "score": 5},
			},
			{
				"key":      "2026/d",
				"vector":   []float32{-1, 0, 0},
				"metadata": map[string]any{"category": "tax", "approved": true, "path": "2026/q4", "score": 40},
			},
		},
	}).AssertOK().AssertJSONPath("upserted", 5)

	// Atomic upsert overwrite: replace 2026/a metadata rev without increasing vector_count.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/put", map[string]any{
		"items": []map[string]any{
			{
				"key":          "2026/a",
				"vector":       []float32{1, 0, 0},
				"metadata":     map[string]any{"category": "tax", "approved": true, "path": "2026/q1", "score": 15, "raw_text": "updated text"},
				"object_key":   "reports/a.pdf",
				"version_id":   "v2",
				"content_hash": "sha256:bbb",
			},
		},
	}).AssertOK().AssertJSONPath("upserted", 1)

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs").
		AssertOK().
		AssertJSONPath("vector_count", 5)

	// Atomic batch rejection on invalid /put payloads (422) leaves vector_count unchanged at 5.
	invalidPutBatches := []struct {
		name      string
		body      map[string]any
		wantField string
	}{
		{
			name:      "empty items",
			body:      map[string]any{"items": []any{}},
			wantField: "items",
		},
		{
			name: "wrong dimension in second item",
			body: map[string]any{"items": []map[string]any{
				{"key": "new-good", "vector": []float32{1, 0, 0}},
				{"key": "new-bad-dim", "vector": []float32{1, 0}},
			}},
			wantField: "items[1].vector",
		},
		{
			name: "duplicate key in batch",
			body: map[string]any{"items": []map[string]any{
				{"key": "dup-key", "vector": []float32{1, 0, 0}},
				{"key": "dup-key", "vector": []float32{0, 1, 0}},
			}},
			wantField: "items[1].key",
		},
		{
			name: "non-object metadata array",
			body: map[string]any{"items": []map[string]any{
				{"key": "bad-meta", "vector": []float32{1, 0, 0}, "metadata": []string{"not", "an", "object"}},
			}},
			wantField: "items[0].metadata",
		},
		{
			name: "metadata over 40 KiB",
			body: map[string]any{"items": []map[string]any{
				{"key": "big-meta", "vector": []float32{1, 0, 0}, "metadata": map[string]any{"blob": strings.Repeat("x", 41*1024)}},
			}},
			wantField: "items[0].metadata",
		},
		{
			name: "zero-norm cosine vector",
			body: map[string]any{"items": []map[string]any{
				{"key": "zero-cos", "vector": []float32{0, 0, 0}},
			}},
			wantField: "items[0].vector",
		},
	}
	for _, tc := range invalidPutBatches {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/put", tc.body).
			AssertUnprocessable().
			AssertInvalid(tc.wantField)
	}
	// Verify atomic rollback: none of the failed batches inserted any rows.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs").
		AssertOK().
		AssertJSONPath("vector_count", 5)

	// Unknown JSON field on /put -> 400.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/put", map[string]any{
		"items": []map[string]any{{"key": "k", "vector": []float32{1, 0, 0}}},
		"extra": true,
	}).AssertStatus(http.StatusBadRequest)

	// Zero vector is valid on euclidean index.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/l2-idx/put", map[string]any{
		"items": []map[string]any{
			{"key": "origin", "vector": []float32{0, 0, 0}},
			{"key": "three-four", "vector": []float32{3, 4, 0}},
		},
	}).AssertOK().AssertJSONPath("upserted", 2)

	// Euclidean query verifies exact L2 distance (0 and 5).
	l2Res := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/l2-idx/query", map[string]any{
		"vector": []float32{0, 0, 0},
		"top_k":  2,
	}).AssertOK().JSON[bucketvectors.QueryVectorsResponse]()
	if len(l2Res.Items) != 2 || l2Res.Items[0].Key != "origin" || l2Res.Items[1].Key != "three-four" {
		t.Fatalf("unexpected L2 hits: %+v", l2Res.Items)
	}
	if l2Res.Items[1].Distance == nil || math.Abs(*l2Res.Items[1].Distance-5.0) > 1e-4 {
		t.Fatalf("expected L2 distance ~5.0, got %+v", l2Res.Items[1].Distance)
	}

	// POST /get: missing keys omitted, return_vector and return_metadata honored.
	getRes := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/get", map[string]any{
		"keys":            []string{"2026/a", "does-not-exist"},
		"return_vector":   true,
		"return_metadata": true,
	}).AssertOK().JSON[bucketvectors.GetVectorsResponse]()
	if len(getRes.Items) != 1 || getRes.Items[0].Key != "2026/a" || len(getRes.Items[0].Vector) != 3 || getRes.Items[0].VersionID != "v2" {
		t.Fatalf("unexpected /get response: %+v", getRes.Items)
	}
	if !strings.Contains(string(getRes.Items[0].Metadata), `"updated text"`) {
		t.Fatalf("expected non-filterable metadata key returned on /get, got %s", string(getRes.Items[0].Metadata))
	}

	// GET /get returning empty slice serializes as {"items":[]}.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/get", map[string]any{
		"keys": []string{"missing-only"},
	}).AssertOK().AssertExactJSON(map[string]any{"items": []any{}})

	// GET /items with prefix, pagination, and return_metadata=false.
	itemsPage1 := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/items?prefix=2026/&limit=2&return_metadata=false").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.key", "2026/a").
		AssertJSONPath("items.1.key", "2026/b").
		JSON[vectors.ListItemsResult]()
	if itemsPage1.NextCursor == "" {
		t.Fatal("expected next_cursor on /items page 1")
	}
	if len(itemsPage1.Items[0].Metadata) != 0 {
		t.Fatalf("expected metadata omitted with return_metadata=false, got %s", string(itemsPage1.Items[0].Metadata))
	}

	itemsPage2 := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/items?prefix=2026/&limit=2&return_metadata=false&cursor="+itemsPage1.NextCursor).
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.key", "2026/c").
		AssertJSONPath("items.1.key", "2026/d").
		JSON[vectors.ListItemsResult]()
	if itemsPage2.NextCursor != "" {
		t.Fatalf("expected empty next_cursor on /items final page, got %q", itemsPage2.NextCursor)
	}

	// Invalid /items query params -> 422.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/items?return_metadata=yes").
		AssertUnprocessable().
		AssertInvalid("return_metadata")

	// POST /query with AWS-aligned pre-filter ($and, $or, $startsWith, strict bool vs int).
	queryRes := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/query", map[string]any{
		"vector": []float32{1, 0, 0},
		"top_k":  10,
		"filter": map[string]any{
			"$and": []map[string]any{
				{"approved": true},
				{"path": map[string]any{"$startsWith": "2026/"}},
				{"$or": []map[string]any{
					{"category": "tax"},
					{"score": map[string]any{"$lte": 5}},
				}},
			},
		},
	}).AssertOK().JSON[bucketvectors.QueryVectorsResponse]()
	// Matches: 2026/a (dist 0), 2026/c (dist 1), 2026/d (dist 2). Excludes 2026/b (approved: 1 int!) and 2026_other (path doesn't start with 2026/).
	if len(queryRes.Items) != 3 {
		t.Fatalf("expected 3 pre-filtered query hits, got %d: %+v", len(queryRes.Items), queryRes.Items)
	}
	if queryRes.Items[0].Key != "2026/a" || queryRes.Items[1].Key != "2026/c" || queryRes.Items[2].Key != "2026/d" {
		t.Fatalf("unexpected pre-filtered query order: %+v", queryRes.Items)
	}

	// max_distance cutoff + return_distance=false + return_metadata=false + return_vector=true.
	cutRes := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/query", map[string]any{
		"vector":          []float32{1, 0, 0},
		"top_k":           10,
		"max_distance":    0.5,
		"return_distance": false,
		"return_metadata": false,
		"return_vector":   true,
	}).AssertOK().JSON[bucketvectors.QueryVectorsResponse]()
	// Cosine distances to [1,0,0]: 2026/a=0, 2026_other=0.1, 2026/b=0.2, 2026/c=1.0, 2026/d=2.0 -> 3 hits <= 0.5.
	if len(cutRes.Items) != 3 {
		t.Fatalf("expected 3 hits within max_distance=0.5, got %d: %+v", len(cutRes.Items), cutRes.Items)
	}
	for _, h := range cutRes.Items {
		if h.Distance != nil {
			t.Fatalf("expected distance omitted when return_distance=false, got %v", *h.Distance)
		}
		if len(h.Metadata) != 0 {
			t.Fatalf("expected metadata omitted when return_metadata=false, got %s", string(h.Metadata))
		}
		if len(h.Vector) != 3 {
			t.Fatalf("expected vector included when return_vector=true, got len=%d", len(h.Vector))
		}
	}

	// Filtering on non_filterable_metadata_keys -> 422.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/query", map[string]any{
		"vector": []float32{1, 0, 0},
		"filter": map[string]any{"raw_text": "updated text"},
	}).AssertUnprocessable()

	// Explicit top_k=0 and cosine max_distance > 2 -> 422.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/query", map[string]any{
		"vector":       []float32{1, 0, 0},
		"top_k":        0,
		"max_distance": 2.5,
	}).AssertUnprocessable().AssertInvalid("top_k", "max_distance")

	// Oversized /query (> 1 MiB) -> 413, oversized /get & /delete (> 256 KiB) -> 413,
	// valid /put > 2 MiB succeeds (proving 32 MiB Limits.Body override), and > 32 MiB -> 413.
	oversizedGet := `{"keys":["` + strings.Repeat("k", 260<<10) + `"]}`
	client.ActingAs(&admin).
		PostBody("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/get", "application/json", []byte(oversizedGet)).
		AssertStatus(http.StatusRequestEntityTooLarge)
	client.ActingAs(&admin).
		PostBody("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/delete", "application/json", []byte(oversizedGet)).
		AssertStatus(http.StatusRequestEntityTooLarge)

	oversizedQuery := `{"vector":[1,0,0],"filter":{"pad":"` + strings.Repeat("a", (1<<20)+64) + `"}}`
	client.ActingAs(&admin).
		PostBody("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/query", "application/json", []byte(oversizedQuery)).
		AssertStatus(http.StatusRequestEntityTooLarge)

	// Valid ~2.8 MiB /put batch exceeds Laravel's default 2 MiB limit and MUST succeed under the 32 MiB route limit.
	largePad := strings.Repeat("p", 28<<10)
	largeItems := make([]map[string]any, 0, 100)
	largeKeys := make([]string, 0, 100)
	for i := range 100 {
		k := "large-batch-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		largeKeys = append(largeKeys, k)
		largeItems = append(largeItems, map[string]any{
			"key":      k,
			"vector":   []float32{1, 0, 0},
			"metadata": map[string]any{"pad": largePad},
		})
	}
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/put", map[string]any{
		"items": largeItems,
	}).AssertOK().AssertJSONPath("upserted", 100)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/delete", map[string]any{
		"keys": largeKeys,
	}).AssertOK().AssertJSONPath("deleted", 100)

	oversizedPut := `{"items":[{"key":"k","vector":[1,0,0],"metadata":{"pad":"` + strings.Repeat("a", (32<<20)+64) + `"}}]}`
	client.ActingAs(&admin).
		PostBody("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/put", "application/json", []byte(oversizedPut)).
		AssertStatus(http.StatusRequestEntityTooLarge)

	// POST /delete removes keys idempotently and updates vector_count.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/delete", map[string]any{
		"keys": []string{"2026/a", "2026/b", "missing-key"},
	}).AssertOK().AssertJSONPath("deleted", 2)

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs/delete", map[string]any{
		"keys": []string{"2026/a"},
	}).AssertOK().AssertJSONPath("deleted", 0)

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/vec-ops/vectors/indexes/docs").
		AssertOK().
		AssertJSONPath("vector_count", 3)
}

func TestBucketVectorsRBACMatrixAndAuthorizeBeforeValidate(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	closeTestVectors(t, client.Context())

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "vrbac-admin" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-owner" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "vrbac-auditor" })
	auditorGranted := client.Create(factories.Auditor, func(u *models.User) { u.Username = "vrbac-aud-rl" })
	outsider := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-outsider" })
	collabManage := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-manage" })
	collabReadList := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-rl" })
	collabWriteDel := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-wd" })

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "rbac-vec",
		"storage_type": "cas",
	}).AssertCreated()

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/rbac-vec/grants/"+collabManage.Username, map[string]any{
		"permissions": []string{"manage"},
	}).AssertOK()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/rbac-vec/grants/"+collabReadList.Username, map[string]any{
		"permissions": []string{"read", "list"},
	}).AssertOK()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/rbac-vec/grants/"+collabWriteDel.Username, map[string]any{
		"permissions": []string{"write", "delete"},
	}).AssertOK()
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/rbac-vec/grants/"+auditorGranted.Username, map[string]any{
		"permissions": []string{"read", "list"},
	}).AssertOK()

	// Seed default index + 1 vector as owner.
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes", map[string]any{
		"name":            "default",
		"dimension":       2,
		"distance_metric": "cosine",
	}).AssertCreated()
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{
		"items": []map[string]any{{"key": "seed", "vector": []float32{1, 0}}},
	}).AssertOK()

	// 1. Unauthenticated requests -> 401 on all 9 routes.
	client.GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes", map[string]any{"name": "u1", "dimension": 2, "distance_metric": "cosine"}).AssertUnauthorized()
	client.GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{"items": []map[string]any{{"key": "k", "vector": []float32{1, 0}}}}).AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/get", map[string]any{"keys": []string{"seed"}}).AssertUnauthorized()
	client.GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/items").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", map[string]any{"keys": []string{"seed"}}).AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/query", map[string]any{"vector": []float32{1, 0}}).AssertUnauthorized()

	// 2. Outsider (no grant) -> 403 on all 9 routes, INCLUDING invalid or oversized inputs (403 before 422/400/413/404!).
	client.ActingAs(&outsider).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes?limit=0").AssertForbidden()
	client.ActingAs(&outsider).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes", map[string]any{"unknown": true}).AssertForbidden()
	client.ActingAs(&outsider).PostBody("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", "application/json", []byte(`{"keys":["`+strings.Repeat("x", 260<<10)+`"]}`)).AssertForbidden()
	client.ActingAs(&outsider).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/missing").AssertForbidden()
	client.ActingAs(&outsider).DeleteJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/missing").AssertForbidden()
	client.ActingAs(&outsider).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{"items": []any{}}).AssertForbidden()
	client.ActingAs(&outsider).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/get", map[string]any{"keys": []any{}}).AssertForbidden()
	client.ActingAs(&outsider).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/items?limit=0").AssertForbidden()
	client.ActingAs(&outsider).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", map[string]any{"keys": []any{}}).AssertForbidden()
	client.ActingAs(&outsider).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/query", map[string]any{"vector": []float32{}}).AssertForbidden()

	// 3. Auditor (without grants): GET /indexes* -> 200; all mutations and vector data reads -> 403 (before 422!).
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes").AssertOK()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertOK()
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes", map[string]any{"name": "BAD"}).AssertForbidden()
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertForbidden()
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{"items": []any{}}).AssertForbidden()
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/get", map[string]any{"keys": []string{"seed"}}).AssertForbidden()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/items").AssertForbidden()
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", map[string]any{"keys": []string{"seed"}}).AssertForbidden()
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/query", map[string]any{"vector": []float32{1, 0}}).AssertForbidden()

	// 4. Auditor WITH explicit read+list grant: /get, /query, /items -> 200; mutations -> 403.
	client.ActingAs(&auditorGranted).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/get", map[string]any{"keys": []string{"seed"}}).AssertOK()
	client.ActingAs(&auditorGranted).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/query", map[string]any{"vector": []float32{1, 0}}).AssertOK()
	client.ActingAs(&auditorGranted).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/items").AssertOK()
	client.ActingAs(&auditorGranted).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{"items": []map[string]any{{"key": "x", "vector": []float32{1, 0}}}}).AssertForbidden()
	client.ActingAs(&auditorGranted).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", map[string]any{"keys": []string{"seed"}}).AssertForbidden()

	// 5. Collaborator with manage grant: index GET/POST/DELETE -> ok; data endpoints -> 403 (before 422).
	client.ActingAs(&collabManage).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes").AssertOK()
	client.ActingAs(&collabManage).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertOK()
	client.ActingAs(&collabManage).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes", map[string]any{
		"name": "managed-idx", "dimension": 2, "distance_metric": "cosine",
	}).AssertCreated()
	client.ActingAs(&collabManage).DeleteJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/managed-idx").AssertNoContent()
	client.ActingAs(&collabManage).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{"items": []any{}}).AssertForbidden()
	client.ActingAs(&collabManage).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/get", map[string]any{"keys": []any{}}).AssertForbidden()
	client.ActingAs(&collabManage).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/items?limit=0").AssertForbidden()
	client.ActingAs(&collabManage).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", map[string]any{"keys": []any{}}).AssertForbidden()
	client.ActingAs(&collabManage).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/query", map[string]any{"vector": []float32{}}).AssertForbidden()

	// 6. Collaborator with read+list grant: index GET, /get, /query, /items -> 200; index POST/DELETE, /put, /delete -> 403.
	client.ActingAs(&collabReadList).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes").AssertOK()
	client.ActingAs(&collabReadList).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertOK()
	client.ActingAs(&collabReadList).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/get", map[string]any{"keys": []string{"seed"}}).AssertOK()
	client.ActingAs(&collabReadList).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/query", map[string]any{"vector": []float32{1, 0}}).AssertOK()
	client.ActingAs(&collabReadList).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/items").AssertOK()
	client.ActingAs(&collabReadList).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes", map[string]any{"name": "BAD"}).AssertForbidden()
	client.ActingAs(&collabReadList).DeleteJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertForbidden()
	client.ActingAs(&collabReadList).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{"items": []any{}}).AssertForbidden()
	client.ActingAs(&collabReadList).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", map[string]any{"keys": []any{}}).AssertForbidden()

	// 7. Collaborator with write+delete grant: index GET, /put, /delete -> 200; index POST/DELETE, /get, /query, /items -> 403.
	client.ActingAs(&collabWriteDel).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes").AssertOK()
	client.ActingAs(&collabWriteDel).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertOK()
	client.ActingAs(&collabWriteDel).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{
		"items": []map[string]any{{"key": "wd-1", "vector": []float32{0, 1}}},
	}).AssertOK()
	client.ActingAs(&collabWriteDel).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", map[string]any{
		"keys": []string{"wd-1"},
	}).AssertOK()
	client.ActingAs(&collabWriteDel).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes", map[string]any{"name": "BAD"}).AssertForbidden()
	client.ActingAs(&collabWriteDel).DeleteJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertForbidden()
	client.ActingAs(&collabWriteDel).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/get", map[string]any{"keys": []any{}}).AssertForbidden()
	client.ActingAs(&collabWriteDel).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/query", map[string]any{"vector": []float32{}}).AssertForbidden()
	client.ActingAs(&collabWriteDel).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/items?limit=0").AssertForbidden()

	// 8. Admin succeeds on all endpoints (including delete).
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/put", map[string]any{
		"items": []map[string]any{{"key": "admin-1", "vector": []float32{0, 1}}},
	}).AssertOK()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/get", map[string]any{"keys": []string{"admin-1"}}).AssertOK()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/items").AssertOK()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/query", map[string]any{"vector": []float32{0, 1}}).AssertOK()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default/delete", map[string]any{"keys": []string{"admin-1"}}).AssertOK()
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/rbac-vec/vectors/indexes/default").AssertNoContent()
}

func TestBucketVectorsQuotaMemory403AndDiskFloor507(t *testing.T) {
	t.Parallel()

	t.Run("memory_max_bytes returns 403 without eviction and releases on delete", func(t *testing.T) {
		t.Parallel()

		srv := tests.StartServer(t,
			tests.WithDev(true),
			tests.WithBootstrapAdmin("admin", "quota-admin-password-123"),
			tests.WithConfig(func(cfg *server.Config) {
				cfg.Storage.MemoryMaxBytes = 400
			}),
		)
		token := tests.LoginAdmin(t, srv, "admin", "quota-admin-password-123")

		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets", token, map[string]any{
			"name":         "ram-vec",
			"storage_type": "memory",
		}).assertStatus(t, http.StatusCreated)
		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/ram-vec/vectors/indexes", token, map[string]any{
			"name":            "default",
			"dimension":       4,
			"distance_metric": "cosine",
		}).assertStatus(t, http.StatusCreated)

		// First small vector (~150 bytes) fits within 400 bytes.
		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/ram-vec/vectors/indexes/default/put", token, map[string]any{
			"items": []map[string]any{
				{"key": "small", "vector": []float32{1, 0, 0, 0}},
			},
		}).assertStatus(t, http.StatusOK)

		// Second larger vector pushes over 400 bytes -> 403 Forbidden without evicting "small".
		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/ram-vec/vectors/indexes/default/put", token, map[string]any{
			"items": []map[string]any{
				{"key": "too-big", "vector": []float32{0, 1, 0, 0}, "metadata": map[string]any{"pad": strings.Repeat("z", 300)}},
			},
		}).assertStatus(t, http.StatusForbidden)

		// Confirm "small" was NOT evicted.
		getResp := doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/ram-vec/vectors/indexes/default/get", token, map[string]any{
			"keys": []string{"small"},
		})
		getResp.assertStatus(t, http.StatusOK)
		if !getResp.contains(`"small"`) {
			t.Fatalf("expected existing vector preserved after 403 quota error, got %s", getResp.body)
		}

		// Delete "small" to release quota, then a ~250B vector fits cleanly.
		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/ram-vec/vectors/indexes/default/delete", token, map[string]any{
			"keys": []string{"small"},
		}).assertStatus(t, http.StatusOK)

		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/ram-vec/vectors/indexes/default/put", token, map[string]any{
			"items": []map[string]any{
				{"key": "fits-now", "vector": []float32{0, 1, 0, 0}, "metadata": map[string]any{"pad": strings.Repeat("y", 100)}},
			},
		}).assertStatus(t, http.StatusOK)
	})

	t.Run("disk_min_free_bytes floor returns 507 on persistent create and put while query and delete succeed", func(t *testing.T) {
		t.Parallel()

		dataDir := t.TempDir()
		masterKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

		// Bootstrap bucket, index, and initial vector before disk pressure hits.
		setupSrv, err := tests.TryNewServer(t,
			tests.WithDataDir(dataDir),
			tests.WithMasterKey(masterKey),
			tests.WithBootstrapAdmin("admin", "disk-admin-password-123"),
		)
		if err != nil {
			t.Fatalf("TryNewServer(setup): %v", err)
		}
		setupToken := tests.LoginAdmin(t, setupSrv, "admin", "disk-admin-password-123")
		doControlJSON(t, setupSrv, http.MethodPost, "/snowy/api/v1/buckets", setupToken, map[string]any{
			"name":         "disk-vec",
			"storage_type": "cas",
		}).assertStatus(t, http.StatusCreated)
		doControlJSON(t, setupSrv, http.MethodPost, "/snowy/api/v1/buckets/disk-vec/vectors/indexes", setupToken, map[string]any{
			"name":            "default",
			"dimension":       3,
			"distance_metric": "cosine",
		}).assertStatus(t, http.StatusCreated)
		doControlJSON(t, setupSrv, http.MethodPost, "/snowy/api/v1/buckets/disk-vec/vectors/indexes/default/put", setupToken, map[string]any{
			"items": []map[string]any{
				{"key": "k0", "vector": []float32{1, 0, 0}},
			},
		}).assertStatus(t, http.StatusOK)
		if err := setupSrv.Close(); err != nil {
			t.Fatalf("setupSrv.Close: %v", err)
		}

		// Restart on the same data directory with disk_min_free_bytes above available space.
		srv := tests.StartServer(t,
			tests.WithDataDir(dataDir),
			tests.WithMasterKey(masterKey),
			tests.WithConfig(func(cfg *server.Config) {
				cfg.Storage.DiskMinFreeBytes = math.MaxInt64 / 2
			}),
		)
		token := tests.LoginAdmin(t, srv, "admin", "disk-admin-password-123")

		// Creating a new persistent index fails with 507 Insufficient Storage.
		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/disk-vec/vectors/indexes", token, map[string]any{
			"name":            "second",
			"dimension":       3,
			"distance_metric": "cosine",
		}).assertStatus(t, http.StatusInsufficientStorage)

		// Persistent /put fails with 507 Insufficient Storage.
		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/disk-vec/vectors/indexes/default/put", token, map[string]any{
			"items": []map[string]any{
				{"key": "k1", "vector": []float32{1, 0, 0}},
			},
		}).assertStatus(t, http.StatusInsufficientStorage)

		// Queries, item deletes, and index deletes continue working under disk floor pressure.
		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/disk-vec/vectors/indexes/default/query", token, map[string]any{
			"vector": []float32{1, 0, 0},
		}).assertStatus(t, http.StatusOK)
		doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/disk-vec/vectors/indexes/default/delete", token, map[string]any{
			"keys": []string{"k0"},
		}).assertStatus(t, http.StatusOK)
		doControlJSON(t, srv, http.MethodDelete, "/snowy/api/v1/buckets/disk-vec/vectors/indexes/default", token, nil).assertStatus(t, http.StatusNoContent)
	})
}

func TestBucketVectorsAuditCategoriesStrict503AndZeroPayloadLeakage(t *testing.T) {
	t.Parallel()

	sink := &toggleSink{name: "file"}
	disp, err := audit.NewDispatcher(audit.Config{
		Level: audit.LevelAll,
		Mode:  audit.ModeStrict,
		Sinks: []audit.Sink{sink},
	})
	if err != nil {
		t.Fatalf("audit.NewDispatcher: %v", err)
	}
	defer func() { _ = disp.Close() }()

	srv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithBootstrapAdmin("admin", "vecaudit-password-123"),
		tests.WithAudit(snowycfg.AuditConfig{Dispatcher: disp}),
	)
	token := tests.LoginAdmin(t, srv, "admin", "vecaudit-password-123")

	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets", token, map[string]any{
		"name":         "audit-vec",
		"storage_type": "cas",
	}).assertStatus(t, http.StatusCreated)

	// Exercise all 9 endpoints with sentinel float values and metadata payload.
	const secretMeta = "SUPER_SENSITIVE_VECTOR_METADATA_PAYLOAD_9911"
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/audit-vec/vectors/indexes", token, map[string]any{
		"name":            "default",
		"dimension":       3,
		"distance_metric": "cosine",
	}).assertStatus(t, http.StatusCreated)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-vec/vectors/indexes", token, nil).
		assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default", token, nil).
		assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default/put", token, map[string]any{
		"items": []map[string]any{{
			"key":      "doc-1",
			"vector":   []float32{0.1234567, 0.7654321, 0.3333333},
			"metadata": map[string]any{"secret_chunk": secretMeta},
		}},
	}).assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default/get", token, map[string]any{
		"keys":          []string{"doc-1"},
		"return_vector": true,
	}).assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default/items", token, nil).
		assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default/query", token, map[string]any{
		"vector": []float32{0.1234567, 0.7654321, 0.3333333},
		"filter": map[string]any{"secret_chunk": secretMeta},
	}).assertStatus(t, http.StatusOK)

	// Failing sink in strict mode MUST abort mutating vector calls with 503 BEFORE mutating state.
	sink.fail.Store(true)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/audit-vec/vectors/indexes", token, map[string]any{
		"name": "blocked-idx", "dimension": 3, "distance_metric": "cosine",
	}).assertStatus(t, http.StatusServiceUnavailable)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default/put", token, map[string]any{
		"items": []map[string]any{{"key": "blocked-doc", "vector": []float32{1, 0, 0}}},
	}).assertStatus(t, http.StatusServiceUnavailable)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default/delete", token, map[string]any{
		"keys": []string{"doc-1"},
	}).assertStatus(t, http.StatusServiceUnavailable)
	doControlJSON(t, srv, http.MethodDelete, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default", token, nil).
		assertStatus(t, http.StatusServiceUnavailable)

	// Restore sink and verify none of the 503-aborted mutations happened.
	sink.fail.Store(false)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/blocked-idx", token, nil).
		assertStatus(t, http.StatusNotFound)
	idxResp := doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default", token, nil)
	idxResp.assertStatus(t, http.StatusOK)
	var idx vectors.Index
	if err := json.Unmarshal([]byte(idxResp.body), &idx); err != nil {
		t.Fatalf("unmarshal index: %v", err)
	}
	if idx.VectorCount != 1 {
		t.Fatalf("expected vector_count=1 preserved after strict 503 aborts, got %d", idx.VectorCount)
	}

	// Now delete vector and index cleanly with sink healthy so all 9 actions appear in outcome records.
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default/delete", token, map[string]any{
		"keys": []string{"doc-1"},
	}).assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodDelete, "/snowy/api/v1/buckets/audit-vec/vectors/indexes/default", token, nil).
		assertStatus(t, http.StatusNoContent)

	// Verify exact category, resource_type, resource_id, and bucket for all 9 actions.
	wantActions := map[string]struct {
		category   audit.Category
		resourceID string
	}{
		"ControlPlane.ListVectorIndexes": {category: audit.CategoryControl, resourceID: "audit-vec"},
		"ControlPlane.CreateVectorIndex": {category: audit.CategoryControl, resourceID: "audit-vec/default"},
		"ControlPlane.GetVectorIndex":    {category: audit.CategoryControl, resourceID: "audit-vec/default"},
		"ControlPlane.DeleteVectorIndex": {category: audit.CategoryControl, resourceID: "audit-vec/default"},
		"ControlPlane.PutVectors":        {category: audit.CategoryDataMutation, resourceID: "audit-vec/default"},
		"ControlPlane.DeleteVectors":     {category: audit.CategoryDataMutation, resourceID: "audit-vec/default"},
		"ControlPlane.GetVectors":        {category: audit.CategoryDataRead, resourceID: "audit-vec/default"},
		"ControlPlane.ListVectorItems":   {category: audit.CategoryDataRead, resourceID: "audit-vec/default"},
		"ControlPlane.QueryVectors":      {category: audit.CategoryDataRead, resourceID: "audit-vec/default"},
	}

	seen := map[string]audit.Event{}
	for _, ev := range sink.Events(t) {
		if ev.Stage != audit.StageOutcome {
			continue
		}
		if _, tracked := wantActions[ev.Action]; tracked {
			seen[ev.Action] = ev
		}
	}
	for action, want := range wantActions {
		ev, ok := seen[action]
		if !ok {
			t.Errorf("missing audit outcome event for action %q", action)
			continue
		}
		if ev.Category != want.category {
			t.Errorf("action %s: category = %q, want %q", action, ev.Category, want.category)
		}
		if ev.ResourceType != "vector_index" {
			t.Errorf("action %s: resource_type = %q, want vector_index", action, ev.ResourceType)
		}
		if ev.ResourceID != want.resourceID {
			t.Errorf("action %s: resource_id = %q, want %q", action, ev.ResourceID, want.resourceID)
		}
		if ev.Bucket != "audit-vec" {
			t.Errorf("action %s: bucket = %q, want audit-vec", action, ev.Bucket)
		}
	}

	// Verify ZERO leakage of raw vector floats or metadata bodies in the entire audit JSONL stream.
	rawAudit := sink.Raw()
	for _, forbidden := range []string{secretMeta, "secret_chunk", "0.1234567", "0.7654321"} {
		if strings.Contains(rawAudit, forbidden) {
			t.Fatalf("audit stream leaked sensitive vector/metadata token %q", forbidden)
		}
	}
}

func TestBucketVectorsAuditLevelFiltering(t *testing.T) {
	t.Parallel()

	sink := &toggleSink{name: "file"}
	disp, err := audit.NewDispatcher(audit.Config{
		Level: audit.LevelMutations,
		Mode:  audit.ModeBestEffort,
		Sinks: []audit.Sink{sink},
	})
	if err != nil {
		t.Fatalf("audit.NewDispatcher: %v", err)
	}
	defer func() { _ = disp.Close() }()

	srv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithBootstrapAdmin("admin", "veclevel-password-123"),
		tests.WithAudit(snowycfg.AuditConfig{Dispatcher: disp}),
	)
	token := tests.LoginAdmin(t, srv, "admin", "veclevel-password-123")

	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets", token, map[string]any{
		"name":         "level-vec",
		"storage_type": "memory",
	}).assertStatus(t, http.StatusCreated)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/level-vec/vectors/indexes", token, map[string]any{
		"name": "default", "dimension": 2, "distance_metric": "cosine",
	}).assertStatus(t, http.StatusCreated)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/level-vec/vectors/indexes/default/put", token, map[string]any{
		"items": []map[string]any{{"key": "k1", "vector": []float32{1, 0}}},
	}).assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodPost, "/snowy/api/v1/buckets/level-vec/vectors/indexes/default/query", token, map[string]any{
		"vector": []float32{1, 0},
	}).assertStatus(t, http.StatusOK)
	doControlJSON(t, srv, http.MethodGet, "/snowy/api/v1/buckets/level-vec/vectors/indexes/default/items", token, nil).
		assertStatus(t, http.StatusOK)

	// At LevelMutations, CreateVectorIndex (control) and PutVectors (data_mutation) MUST be emitted,
	// while QueryVectors and ListVectorItems (data_read) MUST NOT be emitted.
	seen := map[string]bool{}
	for _, ev := range sink.Events(t) {
		seen[ev.Action] = true
	}
	if !seen["ControlPlane.CreateVectorIndex"] || !seen["ControlPlane.PutVectors"] {
		t.Fatalf("expected control and data_mutation events at LevelMutations, saw %v", seen)
	}
	if seen["ControlPlane.QueryVectors"] || seen["ControlPlane.ListVectorItems"] {
		t.Fatalf("expected data_read vector events suppressed at LevelMutations, saw %v", seen)
	}

	// Ensure oversized /put via full server pipeline also returns 413 (not 400).
	bigPut := `{"items":[{"key":"k","vector":[1,0],"metadata":{"p":"` + strings.Repeat("b", (32<<20)+16) + `"}}]}`
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9000/snowy/api/v1/buckets/level-vec/vectors/indexes/default/put", bytes.NewReader([]byte(bigPut)))
	req.Host = "127.0.0.1:9000"
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /put via server.Handler = %d, want 413 (body=%s)", rec.Code, rec.Body.String())
	}
}
