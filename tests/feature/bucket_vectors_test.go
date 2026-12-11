package feature_test

import (
	"bytes"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/handlers/bucketvectors"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestBucketVectorsIndexCRUDPaginationAndStorageBackends(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	svc := services.From(client.Context())
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "vec-crud-admin" })

	for _, st := range []string{"memory", "cas", "filetree"} {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name": "vec-" + st, "storage_type": st,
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
		idxBase := "/snowy/api/v1/buckets/" + bkt + "/vectors/indexes"
		client.ActingAs(&admin).GetJSON(idxBase).AssertOK().AssertExactJSON(map[string]any{"items": []any{}})
		for _, idx := range []map[string]any{
			{"name": "alpha", "dimension": 3, "distance_metric": "cosine"},
			{"name": "beta", "dimension": 4, "distance_metric": "euclidean"},
			{"name": "gamma", "dimension": 2, "distance_metric": "cosine"},
		} {
			client.ActingAs(&admin).PostJSON(idxBase, idx).AssertCreated()
		}
	}

	if _, err := os.Stat(svc.Dirs.VectorsDBPath()); err != nil {
		t.Fatalf("expected vectors.sqlite to exist after persistent index creation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(svc.Dirs.VectorsDir, ".snowy-layout-version")); err != nil {
		t.Fatalf("expected vectors/.snowy-layout-version to exist: %v", err)
	}

	const casIdx = "/snowy/api/v1/buckets/vec-cas/vectors/indexes"
	client.ActingAs(&admin).PostJSON(casIdx, map[string]any{
		"name": "alpha", "dimension": 3, "distance_metric": "cosine",
	}).AssertStatus(http.StatusConflict)

	// Paginated GET /indexes (?limit=2 + ?cursor=).
	page1 := client.ActingAs(&admin).GetJSON(casIdx+"?limit=2").
		AssertOK().AssertJSONCount("items", 2).
		AssertJSONPath("items.0.name", "alpha").AssertJSONPath("items.1.name", "beta").
		JSON[vectors.ListIndexesResult]()
	if page1.NextCursor == "" {
		t.Fatal("expected non-empty next_cursor on page 1")
	}
	page2 := client.ActingAs(&admin).GetJSON(casIdx+"?limit=2&cursor="+page1.NextCursor).
		AssertOK().AssertJSONCount("items", 1).AssertJSONPath("items.0.name", "gamma").
		JSON[vectors.ListIndexesResult]()
	if page2.NextCursor != "" {
		t.Fatalf("expected empty next_cursor on final page, got %q", page2.NextCursor)
	}

	for _, badQuery := range []string{
		"?limit=0", "?limit=1001", "?limit=abc", "?limit=1&limit=2",
		"?cursor=", "?cursor=not-a-valid-cursor", "?cursor=a&cursor=b",
	} {
		client.ActingAs(&admin).GetJSON(casIdx + badQuery).AssertUnprocessable()
	}

	// Validation errors -> 422; unknown field -> 400; oversized body -> 413.
	client.ActingAs(&admin).PostJSON(casIdx, map[string]any{
		"name": "BAD_NAME", "data_type": "int8", "dimension": 0, "distance_metric": "dot", "index_mode": "enhanced",
	}).AssertUnprocessable().AssertInvalid("name", "data_type", "dimension", "distance_metric", "index_mode")
	client.ActingAs(&admin).PostJSON(casIdx, map[string]any{
		"name": "delta", "dimension": 3, "distance_metric": "cosine", "unknown_field": true,
	}).AssertStatus(http.StatusBadRequest)
	oversizedIndexBody := `{"name":"delta","dimension":3,"distance_metric":"cosine","non_filterable_metadata_keys":["` + strings.Repeat("a", 260<<10) + `"]}`
	client.ActingAs(&admin).PostBody(casIdx, "application/json", []byte(oversizedIndexBody)).
		AssertStatus(http.StatusRequestEntityTooLarge)

	// Upsert vectors, confirm vector_count, then delete index.
	client.ActingAs(&admin).PostJSON(casIdx+"/alpha/put", map[string]any{
		"items": []map[string]any{
			{"key": "k1", "vector": []float32{1, 0, 0}},
			{"key": "k2", "vector": []float32{0, 1, 0}},
		},
	}).AssertOK().AssertJSONPath("upserted", 2)
	client.ActingAs(&admin).GetJSON(casIdx+"/alpha").AssertOK().AssertJSONPath("vector_count", 2)

	client.ActingAs(&admin).DeleteJSON(casIdx + "/alpha").AssertNoContent()
	client.ActingAs(&admin).GetJSON(casIdx + "/alpha").AssertNotFound()
	client.ActingAs(&admin).DeleteJSON(casIdx + "/alpha").AssertNotFound()

	// Missing bucket -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/no-such-bucket/vectors/indexes").AssertNotFound()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/no-such-bucket/vectors/indexes", map[string]any{
		"name": "default", "dimension": 3, "distance_metric": "cosine",
	}).AssertNotFound()
}

func TestBucketVectorsPutGetItemsDeleteAndQueryValidation(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "vec-ops-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "vec-ops", "storage_type": "cas",
	}).AssertCreated()

	const idxBase = "/snowy/api/v1/buckets/vec-ops/vectors/indexes"
	client.ActingAs(&admin).PostJSON(idxBase, map[string]any{
		"name": "docs", "dimension": 3, "distance_metric": "cosine", "non_filterable_metadata_keys": []string{"raw_text"},
	}).AssertCreated()
	client.ActingAs(&admin).PostJSON(idxBase, map[string]any{
		"name": "l2-idx", "dimension": 3, "distance_metric": "euclidean",
	}).AssertCreated()

	seedDocsVectors(t, client, &admin, idxBase+"/docs")
	assertInvalidVectorPutBatchesAtomic(t, client, &admin, idxBase+"/docs")
	assertEuclideanVectorQuery(t, client, &admin, idxBase+"/l2-idx")
	assertVectorGetAndItemsPagination(t, client, &admin, idxBase+"/docs")
	assertVectorFilteredQueriesAndBodyLimits(t, client, &admin, idxBase+"/docs")

	// POST /delete removes keys idempotently and updates vector_count.
	client.ActingAs(&admin).PostJSON(idxBase+"/docs/delete", map[string]any{
		"keys": []string{"2026/a", "2026/b", "missing-key"},
	}).AssertOK().AssertJSONPath("deleted", 2)
	client.ActingAs(&admin).PostJSON(idxBase+"/docs/delete", map[string]any{
		"keys": []string{"2026/a"},
	}).AssertOK().AssertJSONPath("deleted", 0)
	client.ActingAs(&admin).GetJSON(idxBase+"/docs").AssertOK().AssertJSONPath("vector_count", 3)
}

func seedDocsVectors(t *testing.T, client *laraveltest.Client, admin *models.User, docsPath string) {
	t.Helper()
	client.ActingAs(admin).PostJSON(docsPath+"/put", map[string]any{
		"items": []map[string]any{
			{
				"key": "2026/a", "vector": []float32{1, 0, 0},
				"metadata":   map[string]any{"category": "tax", "approved": true, "path": "2026/q1", "score": 10, "raw_text": "hello world"},
				"object_key": "reports/a.pdf", "version_id": "v1", "content_hash": "sha256:aaa",
			},
			{"key": "2026/b", "vector": []float32{0.8, 0.6, 0}, "metadata": map[string]any{"category": "tax", "approved": 1, "path": "2026/q2", "score": 20}},
			{"key": "2026_other", "vector": []float32{0.9, 0.4358899, 0}, "metadata": map[string]any{"category": "tax", "approved": true, "path": "2026_other", "score": 30}},
			{"key": "2026/c", "vector": []float32{0, 1, 0}, "metadata": map[string]any{"category": "legal", "approved": true, "path": "2026/q3", "score": 5}},
			{"key": "2026/d", "vector": []float32{-1, 0, 0}, "metadata": map[string]any{"category": "tax", "approved": true, "path": "2026/q4", "score": 40}},
		},
	}).AssertOK().AssertJSONPath("upserted", 5)

	// Atomic upsert overwrite replaces 2026/a without increasing vector_count.
	client.ActingAs(admin).PostJSON(docsPath+"/put", map[string]any{
		"items": []map[string]any{{
			"key": "2026/a", "vector": []float32{1, 0, 0},
			"metadata":   map[string]any{"category": "tax", "approved": true, "path": "2026/q1", "score": 15, "raw_text": "updated text"},
			"object_key": "reports/a.pdf", "version_id": "v2", "content_hash": "sha256:bbb",
		}},
	}).AssertOK().AssertJSONPath("upserted", 1)
	client.ActingAs(admin).GetJSON(docsPath).AssertOK().AssertJSONPath("vector_count", 5)
}

func assertInvalidVectorPutBatchesAtomic(t *testing.T, client *laraveltest.Client, admin *models.User, docsPath string) {
	t.Helper()
	for _, tc := range []struct {
		body      map[string]any
		wantField string
	}{
		{map[string]any{"items": []any{}}, "items"},
		{map[string]any{"items": []map[string]any{{"key": "new-good", "vector": []float32{1, 0, 0}}, {"key": "new-bad-dim", "vector": []float32{1, 0}}}}, "items[1].vector"},
		{map[string]any{"items": []map[string]any{{"key": "dup-key", "vector": []float32{1, 0, 0}}, {"key": "dup-key", "vector": []float32{0, 1, 0}}}}, "items[1].key"},
		{map[string]any{"items": []map[string]any{{"key": "bad-meta", "vector": []float32{1, 0, 0}, "metadata": []string{"not", "an", "object"}}}}, "items[0].metadata"},
		{map[string]any{"items": []map[string]any{{"key": "big-meta", "vector": []float32{1, 0, 0}, "metadata": map[string]any{"blob": strings.Repeat("x", 41*1024)}}}}, "items[0].metadata"},
		{map[string]any{"items": []map[string]any{{"key": "zero-cos", "vector": []float32{0, 0, 0}}}}, "items[0].vector"},
	} {
		client.ActingAs(admin).PostJSON(docsPath+"/put", tc.body).AssertUnprocessable().AssertInvalid(tc.wantField)
	}
	client.ActingAs(admin).GetJSON(docsPath).AssertOK().AssertJSONPath("vector_count", 5)
	client.ActingAs(admin).PostJSON(docsPath+"/put", map[string]any{
		"items": []map[string]any{{"key": "k", "vector": []float32{1, 0, 0}}}, "extra": true,
	}).AssertStatus(http.StatusBadRequest)
}

func assertEuclideanVectorQuery(t *testing.T, client *laraveltest.Client, admin *models.User, l2Path string) {
	t.Helper()
	client.ActingAs(admin).PostJSON(l2Path+"/put", map[string]any{
		"items": []map[string]any{
			{"key": "origin", "vector": []float32{0, 0, 0}},
			{"key": "three-four", "vector": []float32{3, 4, 0}},
		},
	}).AssertOK().AssertJSONPath("upserted", 2)

	l2Res := client.ActingAs(admin).PostJSON(l2Path+"/query", map[string]any{
		"vector": []float32{0, 0, 0}, "top_k": 2,
	}).AssertOK().JSON[bucketvectors.QueryVectorsResponse]()
	if len(l2Res.Items) != 2 || l2Res.Items[0].Key != "origin" || l2Res.Items[1].Key != "three-four" {
		t.Fatalf("unexpected L2 hits: %+v", l2Res.Items)
	}
	if l2Res.Items[1].Distance == nil || math.Abs(*l2Res.Items[1].Distance-5.0) > 1e-4 {
		t.Fatalf("expected L2 distance ~5.0, got %+v", l2Res.Items[1].Distance)
	}
}

func assertVectorGetAndItemsPagination(t *testing.T, client *laraveltest.Client, admin *models.User, docsPath string) {
	t.Helper()
	getRes := client.ActingAs(admin).PostJSON(docsPath+"/get", map[string]any{
		"keys": []string{"2026/a", "does-not-exist"}, "return_vector": true, "return_metadata": true,
	}).AssertOK().JSON[bucketvectors.GetVectorsResponse]()
	if len(getRes.Items) != 1 || getRes.Items[0].Key != "2026/a" || len(getRes.Items[0].Vector) != 3 || getRes.Items[0].VersionID != "v2" {
		t.Fatalf("unexpected /get response: %+v", getRes.Items)
	}
	assertBodyContains(t, string(getRes.Items[0].Metadata), `"updated text"`)

	client.ActingAs(admin).PostJSON(docsPath+"/get", map[string]any{"keys": []string{"missing-only"}}).
		AssertOK().AssertExactJSON(map[string]any{"items": []any{}})

	itemsPage1 := client.ActingAs(admin).GetJSON(docsPath+"/items?prefix=2026/&limit=2&return_metadata=false").
		AssertOK().AssertJSONCount("items", 2).
		AssertJSONPath("items.0.key", "2026/a").AssertJSONPath("items.1.key", "2026/b").
		JSON[vectors.ListItemsResult]()
	if itemsPage1.NextCursor == "" || len(itemsPage1.Items[0].Metadata) != 0 {
		t.Fatalf("unexpected /items page 1: cursor=%q meta=%q", itemsPage1.NextCursor, string(itemsPage1.Items[0].Metadata))
	}

	itemsPage2 := client.ActingAs(admin).GetJSON(docsPath+"/items?prefix=2026/&limit=2&return_metadata=false&cursor="+itemsPage1.NextCursor).
		AssertOK().AssertJSONCount("items", 2).
		AssertJSONPath("items.0.key", "2026/c").AssertJSONPath("items.1.key", "2026/d").
		JSON[vectors.ListItemsResult]()
	if itemsPage2.NextCursor != "" {
		t.Fatalf("expected empty next_cursor on /items final page, got %q", itemsPage2.NextCursor)
	}
	client.ActingAs(admin).GetJSON(docsPath + "/items?return_metadata=yes").AssertUnprocessable().AssertInvalid("return_metadata")
}

func assertVectorFilteredQueriesAndBodyLimits(t *testing.T, client *laraveltest.Client, admin *models.User, docsPath string) {
	t.Helper()
	queryRes := client.ActingAs(admin).PostJSON(docsPath+"/query", map[string]any{
		"vector": []float32{1, 0, 0},
		"top_k":  10,
		"filter": map[string]any{
			"$and": []map[string]any{
				{"approved": true},
				{"path": map[string]any{"$startsWith": "2026/"}},
				{"$or": []map[string]any{{"category": "tax"}, {"score": map[string]any{"$lte": 5}}}},
			},
		},
	}).AssertOK().JSON[bucketvectors.QueryVectorsResponse]()
	if len(queryRes.Items) != 3 || queryRes.Items[0].Key != "2026/a" || queryRes.Items[1].Key != "2026/c" || queryRes.Items[2].Key != "2026/d" {
		t.Fatalf("unexpected pre-filtered query hits: %+v", queryRes.Items)
	}

	cutRes := client.ActingAs(admin).PostJSON(docsPath+"/query", map[string]any{
		"vector": []float32{1, 0, 0}, "top_k": 10, "max_distance": 0.5,
		"return_distance": false, "return_metadata": false, "return_vector": true,
	}).AssertOK().JSON[bucketvectors.QueryVectorsResponse]()
	if len(cutRes.Items) != 3 {
		t.Fatalf("expected 3 hits within max_distance=0.5, got %d: %+v", len(cutRes.Items), cutRes.Items)
	}
	for _, h := range cutRes.Items {
		if h.Distance != nil || len(h.Metadata) != 0 || len(h.Vector) != 3 {
			t.Fatalf("unexpected hit projection: %+v", h)
		}
	}

	client.ActingAs(admin).PostJSON(docsPath+"/query", map[string]any{
		"vector": []float32{1, 0, 0}, "filter": map[string]any{"raw_text": "updated text"},
	}).AssertUnprocessable()
	client.ActingAs(admin).PostJSON(docsPath+"/query", map[string]any{
		"vector": []float32{1, 0, 0}, "top_k": 0, "max_distance": 2.5,
	}).AssertUnprocessable().AssertInvalid("top_k", "max_distance")

	// Oversized /get & /delete (> 256 KiB) -> 413; oversized /query (> 1 MiB) -> 413.
	oversizedKeys := []byte(`{"keys":["` + strings.Repeat("k", 260<<10) + `"]}`)
	client.ActingAs(admin).PostBody(docsPath+"/get", "application/json", oversizedKeys).AssertStatus(http.StatusRequestEntityTooLarge)
	client.ActingAs(admin).PostBody(docsPath+"/delete", "application/json", oversizedKeys).AssertStatus(http.StatusRequestEntityTooLarge)
	oversizedQuery := []byte(`{"vector":[1,0,0],"filter":{"pad":"` + strings.Repeat("a", (1<<20)+64) + `"}}`)
	client.ActingAs(admin).PostBody(docsPath+"/query", "application/json", oversizedQuery).AssertStatus(http.StatusRequestEntityTooLarge)

	// Valid ~2.8 MiB /put batch exceeds Laravel's default 2 MiB limit and MUST succeed under the 32 MiB route limit.
	largePad := strings.Repeat("p", 28<<10)
	largeItems := make([]map[string]any, 0, 100)
	largeKeys := make([]string, 0, 100)
	for i := range 100 {
		k := "large-batch-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		largeKeys = append(largeKeys, k)
		largeItems = append(largeItems, map[string]any{
			"key": k, "vector": []float32{1, 0, 0}, "metadata": map[string]any{"pad": largePad},
		})
	}
	client.ActingAs(admin).PostJSON(docsPath+"/put", map[string]any{"items": largeItems}).AssertOK().AssertJSONPath("upserted", 100)
	client.ActingAs(admin).PostJSON(docsPath+"/delete", map[string]any{"keys": largeKeys}).AssertOK().AssertJSONPath("deleted", 100)
}

func TestBucketVectorsRBACMatrixAndAuthorizeBeforeValidate(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "vrbac-admin" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-owner" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "vrbac-auditor" })
	auditorGranted := client.Create(factories.Auditor, func(u *models.User) { u.Username = "vrbac-aud-rl" })
	outsider := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-outsider" })
	collabManage := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-manage" })
	collabReadList := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-rl" })
	collabWriteDel := client.Create(factories.User, func(u *models.User) { u.Username = "vrbac-wd" })

	const base = "/snowy/api/v1/buckets/rbac-vec/vectors/indexes"
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "rbac-vec", "storage_type": "cas"}).AssertCreated()
	for _, g := range []struct {
		granter *models.User
		user    string
		perms   []string
	}{
		{&owner, collabManage.Username, []string{"manage"}},
		{&owner, collabReadList.Username, []string{"read", "list"}},
		{&owner, collabWriteDel.Username, []string{"write", "delete"}},
		{&admin, auditorGranted.Username, []string{"read", "list"}},
	} {
		client.ActingAs(g.granter).PutJSON("/snowy/api/v1/buckets/rbac-vec/grants/"+g.user, map[string]any{"permissions": g.perms}).AssertOK()
	}

	client.ActingAs(&owner).PostJSON(base, map[string]any{"name": "default", "dimension": 2, "distance_metric": "cosine"}).AssertCreated()
	client.ActingAs(&owner).PostJSON(base+"/default/put", map[string]any{
		"items": []map[string]any{{"key": "seed", "vector": []float32{1, 0}}},
	}).AssertOK()

	type vecCall struct {
		method, path string
		body         any
		rawBody      []byte
		wantStatus   int
	}
	runCalls := func(actor *models.User, calls []vecCall) {
		t.Helper()
		for _, c := range calls {
			reqClient := client
			if actor != nil {
				reqClient = client.ActingAs(actor)
			}
			switch {
			case c.rawBody != nil:
				reqClient.PostBody(c.path, "application/json", c.rawBody).AssertStatus(c.wantStatus)
			case c.method == http.MethodGet:
				reqClient.GetJSON(c.path).AssertStatus(c.wantStatus)
			case c.method == http.MethodPost:
				reqClient.PostJSON(c.path, c.body).AssertStatus(c.wantStatus)
			case c.method == http.MethodDelete:
				reqClient.DeleteJSON(c.path).AssertStatus(c.wantStatus)
			}
		}
	}

	putItem := func(key string) map[string]any {
		return map[string]any{"items": []map[string]any{{"key": key, "vector": []float32{0, 1}}}}
	}
	getSeed := map[string]any{"keys": []string{"seed"}}
	querySeed := map[string]any{"vector": []float32{1, 0}}

	matrix := []struct {
		name  string
		actor *models.User
		calls []vecCall
	}{
		{
			name: "unauthenticated -> 401 on all 9 routes",
			calls: []vecCall{
				{http.MethodGet, base, nil, nil, http.StatusUnauthorized},
				{http.MethodPost, base, map[string]any{"name": "u1", "dimension": 2, "distance_metric": "cosine"}, nil, http.StatusUnauthorized},
				{http.MethodGet, base + "/default", nil, nil, http.StatusUnauthorized},
				{http.MethodDelete, base + "/default", nil, nil, http.StatusUnauthorized},
				{http.MethodPost, base + "/default/put", putItem("k"), nil, http.StatusUnauthorized},
				{http.MethodPost, base + "/default/get", getSeed, nil, http.StatusUnauthorized},
				{http.MethodGet, base + "/default/items", nil, nil, http.StatusUnauthorized},
				{http.MethodPost, base + "/default/delete", getSeed, nil, http.StatusUnauthorized},
				{http.MethodPost, base + "/default/query", querySeed, nil, http.StatusUnauthorized},
			},
		},
		{
			name: "outsider -> 403 before 422/400/413/404", actor: &outsider,
			calls: []vecCall{
				{http.MethodGet, base + "?limit=0", nil, nil, http.StatusForbidden},
				{http.MethodPost, base, map[string]any{"unknown": true}, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/delete", nil, []byte(`{"keys":["` + strings.Repeat("x", 260<<10) + `"]}`), http.StatusForbidden},
				{http.MethodGet, base + "/missing", nil, nil, http.StatusForbidden},
				{http.MethodDelete, base + "/missing", nil, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/put", map[string]any{"items": []any{}}, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/get", map[string]any{"keys": []any{}}, nil, http.StatusForbidden},
				{http.MethodGet, base + "/default/items?limit=0", nil, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/delete", map[string]any{"keys": []any{}}, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/query", map[string]any{"vector": []float32{}}, nil, http.StatusForbidden},
			},
		},
		{
			name: "auditor without grants", actor: &auditor,
			calls: []vecCall{
				{http.MethodGet, base, nil, nil, http.StatusOK},
				{http.MethodGet, base + "/default", nil, nil, http.StatusOK},
				{http.MethodPost, base, map[string]any{"name": "BAD"}, nil, http.StatusForbidden},
				{http.MethodDelete, base + "/default", nil, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/put", map[string]any{"items": []any{}}, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/get", getSeed, nil, http.StatusForbidden},
				{http.MethodGet, base + "/default/items", nil, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/delete", getSeed, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/query", querySeed, nil, http.StatusForbidden},
			},
		},
		{
			name: "auditor with read+list grant", actor: &auditorGranted,
			calls: []vecCall{
				{http.MethodPost, base + "/default/get", getSeed, nil, http.StatusOK},
				{http.MethodPost, base + "/default/query", querySeed, nil, http.StatusOK},
				{http.MethodGet, base + "/default/items", nil, nil, http.StatusOK},
				{http.MethodPost, base + "/default/put", putItem("x"), nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/delete", getSeed, nil, http.StatusForbidden},
			},
		},
		{
			name: "collab with manage grant", actor: &collabManage,
			calls: []vecCall{
				{http.MethodGet, base, nil, nil, http.StatusOK},
				{http.MethodGet, base + "/default", nil, nil, http.StatusOK},
				{http.MethodPost, base, map[string]any{"name": "managed-idx", "dimension": 2, "distance_metric": "cosine"}, nil, http.StatusCreated},
				{http.MethodDelete, base + "/managed-idx", nil, nil, http.StatusNoContent},
				{http.MethodPost, base + "/default/put", map[string]any{"items": []any{}}, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/get", map[string]any{"keys": []any{}}, nil, http.StatusForbidden},
				{http.MethodGet, base + "/default/items?limit=0", nil, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/delete", map[string]any{"keys": []any{}}, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/query", map[string]any{"vector": []float32{}}, nil, http.StatusForbidden},
			},
		},
		{
			name: "collab with read+list grant", actor: &collabReadList,
			calls: []vecCall{
				{http.MethodGet, base, nil, nil, http.StatusOK},
				{http.MethodGet, base + "/default", nil, nil, http.StatusOK},
				{http.MethodPost, base + "/default/get", getSeed, nil, http.StatusOK},
				{http.MethodPost, base + "/default/query", querySeed, nil, http.StatusOK},
				{http.MethodGet, base + "/default/items", nil, nil, http.StatusOK},
				{http.MethodPost, base, map[string]any{"name": "BAD"}, nil, http.StatusForbidden},
				{http.MethodDelete, base + "/default", nil, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/put", map[string]any{"items": []any{}}, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/delete", map[string]any{"keys": []any{}}, nil, http.StatusForbidden},
			},
		},
		{
			name: "collab with write+delete grant", actor: &collabWriteDel,
			calls: []vecCall{
				{http.MethodGet, base, nil, nil, http.StatusOK},
				{http.MethodGet, base + "/default", nil, nil, http.StatusOK},
				{http.MethodPost, base + "/default/put", putItem("wd-1"), nil, http.StatusOK},
				{http.MethodPost, base + "/default/delete", map[string]any{"keys": []string{"wd-1"}}, nil, http.StatusOK},
				{http.MethodPost, base, map[string]any{"name": "BAD"}, nil, http.StatusForbidden},
				{http.MethodDelete, base + "/default", nil, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/get", map[string]any{"keys": []any{}}, nil, http.StatusForbidden},
				{http.MethodPost, base + "/default/query", map[string]any{"vector": []float32{}}, nil, http.StatusForbidden},
				{http.MethodGet, base + "/default/items?limit=0", nil, nil, http.StatusForbidden},
			},
		},
		{
			name: "admin succeeds on all endpoints", actor: &admin,
			calls: []vecCall{
				{http.MethodPost, base + "/default/put", putItem("admin-1"), nil, http.StatusOK},
				{http.MethodPost, base + "/default/get", map[string]any{"keys": []string{"admin-1"}}, nil, http.StatusOK},
				{http.MethodGet, base + "/default/items", nil, nil, http.StatusOK},
				{http.MethodPost, base + "/default/query", map[string]any{"vector": []float32{0, 1}}, nil, http.StatusOK},
				{http.MethodPost, base + "/default/delete", map[string]any{"keys": []string{"admin-1"}}, nil, http.StatusOK},
				{http.MethodDelete, base + "/default", nil, nil, http.StatusNoContent},
			},
		},
	}
	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			runCalls(tc.actor, tc.calls)
		})
	}
}

func TestBucketVectorsQuotaMemory403AndDiskFloor507(t *testing.T) {
	t.Parallel()

	t.Run("memory_max_bytes returns 403 without eviction and releases on delete", func(t *testing.T) {
		t.Parallel()

		srv := tests.StartServer(t,
			tests.WithDev(true),
			tests.WithBootstrapAdmin("admin", "quota-admin-password-123"),
			tests.WithConfig(func(cfg *server.Config) { cfg.Storage.MemoryMaxBytes = 400 }),
		)
		token := tests.LoginAdmin(t, srv, "admin", "quota-admin-password-123")

		tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", token, nil, map[string]any{
			"name": "ram-vec", "storage_type": "memory",
		}).AssertStatus(t, http.StatusCreated)
		tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets/ram-vec/vectors/indexes", token, nil, map[string]any{
			"name": "default", "dimension": 4, "distance_metric": "cosine",
		}).AssertStatus(t, http.StatusCreated)

		const idxPath = "/snowy/api/v1/buckets/ram-vec/vectors/indexes/default"
		tests.DoServerJSON(t, srv.Handler, http.MethodPost, idxPath+"/put", token, nil, map[string]any{
			"items": []map[string]any{{"key": "small", "vector": []float32{1, 0, 0, 0}}},
		}).AssertStatus(t, http.StatusOK)

		tests.DoServerJSON(t, srv.Handler, http.MethodPost, idxPath+"/put", token, nil, map[string]any{
			"items": []map[string]any{{"key": "too-big", "vector": []float32{0, 1, 0, 0}, "metadata": map[string]any{"pad": strings.Repeat("z", 300)}}},
		}).AssertStatus(t, http.StatusForbidden)

		getResp := tests.DoServerJSON(t, srv.Handler, http.MethodPost, idxPath+"/get", token, nil, map[string]any{
			"keys": []string{"small"},
		}).AssertStatus(t, http.StatusOK)
		assertBodyContains(t, getResp.Body.String(), `"small"`)

		tests.DoServerJSON(t, srv.Handler, http.MethodPost, idxPath+"/delete", token, nil, map[string]any{
			"keys": []string{"small"},
		}).AssertStatus(t, http.StatusOK)
		tests.DoServerJSON(t, srv.Handler, http.MethodPost, idxPath+"/put", token, nil, map[string]any{
			"items": []map[string]any{{"key": "fits-now", "vector": []float32{0, 1, 0, 0}, "metadata": map[string]any{"pad": strings.Repeat("y", 100)}}},
		}).AssertStatus(t, http.StatusOK)
	})

	t.Run("disk_min_free_bytes floor returns 507 on persistent create and put while query and delete succeed", func(t *testing.T) {
		t.Parallel()

		dataDir := t.TempDir()
		masterKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

		setupSrv, err := tests.TryNewServer(t,
			tests.WithDataDir(dataDir),
			tests.WithMasterKey(masterKey),
			tests.WithBootstrapAdmin("admin", "disk-admin-password-123"),
		)
		if err != nil {
			t.Fatalf("TryNewServer(setup): %v", err)
		}
		setupToken := tests.LoginAdmin(t, setupSrv, "admin", "disk-admin-password-123")
		tests.DoServerJSON(t, setupSrv.Handler, http.MethodPost, "/snowy/api/v1/buckets", setupToken, nil, map[string]any{
			"name": "disk-vec", "storage_type": "cas",
		}).AssertStatus(t, http.StatusCreated)
		tests.DoServerJSON(t, setupSrv.Handler, http.MethodPost, "/snowy/api/v1/buckets/disk-vec/vectors/indexes", setupToken, nil, map[string]any{
			"name": "default", "dimension": 3, "distance_metric": "cosine",
		}).AssertStatus(t, http.StatusCreated)
		tests.DoServerJSON(t, setupSrv.Handler, http.MethodPost, "/snowy/api/v1/buckets/disk-vec/vectors/indexes/default/put", setupToken, nil, map[string]any{
			"items": []map[string]any{{"key": "k0", "vector": []float32{1, 0, 0}}},
		}).AssertStatus(t, http.StatusOK)
		if err := setupSrv.Close(); err != nil {
			t.Fatalf("setupSrv.Close: %v", err)
		}

		srv := tests.StartServer(t,
			tests.WithDataDir(dataDir),
			tests.WithMasterKey(masterKey),
			tests.WithConfig(func(cfg *server.Config) { cfg.Storage.DiskMinFreeBytes = math.MaxInt64 / 2 }),
		)
		token := tests.LoginAdmin(t, srv, "admin", "disk-admin-password-123")

		const base = "/snowy/api/v1/buckets/disk-vec/vectors/indexes"
		tests.DoServerJSON(t, srv.Handler, http.MethodPost, base, token, nil, map[string]any{
			"name": "second", "dimension": 3, "distance_metric": "cosine",
		}).AssertStatus(t, http.StatusInsufficientStorage)
		tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/put", token, nil, map[string]any{
			"items": []map[string]any{{"key": "k1", "vector": []float32{1, 0, 0}}},
		}).AssertStatus(t, http.StatusInsufficientStorage)

		tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/query", token, nil, map[string]any{
			"vector": []float32{1, 0, 0},
		}).AssertStatus(t, http.StatusOK)
		tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/delete", token, nil, map[string]any{
			"keys": []string{"k0"},
		}).AssertStatus(t, http.StatusOK)
		tests.DoServerJSON(t, srv.Handler, http.MethodDelete, base+"/default", token, nil, nil).AssertStatus(t, http.StatusNoContent)
	})
}

func TestBucketVectorsAuditCategoriesStrict503AndZeroPayloadLeakage(t *testing.T) {
	t.Parallel()

	srv, sink, token := startAuditTestServer(t, audit.LevelAll, audit.ModeStrict, tests.WithDev(true))

	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", token, nil, map[string]any{
		"name": "audit-vec", "storage_type": "cas",
	}).AssertStatus(t, http.StatusCreated)

	const base = "/snowy/api/v1/buckets/audit-vec/vectors/indexes"
	const secretMeta = "SUPER_SENSITIVE_VECTOR_METADATA_PAYLOAD_9911"

	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base, token, nil, map[string]any{
		"name": "default", "dimension": 3, "distance_metric": "cosine",
	}).AssertStatus(t, http.StatusCreated)
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, base, token, nil, nil).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, base+"/default", token, nil, nil).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/put", token, nil, map[string]any{
		"items": []map[string]any{{
			"key": "doc-1", "vector": []float32{0.1234567, 0.7654321, 0.3333333},
			"metadata": map[string]any{"secret_chunk": secretMeta},
		}},
	}).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/get", token, nil, map[string]any{
		"keys": []string{"doc-1"}, "return_vector": true,
	}).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, base+"/default/items", token, nil, nil).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/query", token, nil, map[string]any{
		"vector": []float32{0.1234567, 0.7654321, 0.3333333}, "filter": map[string]any{"secret_chunk": secretMeta},
	}).AssertStatus(t, http.StatusOK)

	// Failing sink in strict mode MUST abort mutating vector calls with 503 BEFORE mutating state.
	sink.fail.Store(true)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base, token, nil, map[string]any{
		"name": "blocked-idx", "dimension": 3, "distance_metric": "cosine",
	}).AssertStatus(t, http.StatusServiceUnavailable)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/put", token, nil, map[string]any{
		"items": []map[string]any{{"key": "blocked-doc", "vector": []float32{1, 0, 0}}},
	}).AssertStatus(t, http.StatusServiceUnavailable)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/delete", token, nil, map[string]any{
		"keys": []string{"doc-1"},
	}).AssertStatus(t, http.StatusServiceUnavailable)
	tests.DoServerJSON(t, srv.Handler, http.MethodDelete, base+"/default", token, nil, nil).AssertStatus(t, http.StatusServiceUnavailable)

	// Restore sink and verify none of the 503-aborted mutations happened.
	sink.fail.Store(false)
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, base+"/blocked-idx", token, nil, nil).AssertStatus(t, http.StatusNotFound)
	var idx vectors.Index
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, base+"/default", token, nil, nil).AssertStatus(t, http.StatusOK).Decode(t, &idx)
	if idx.VectorCount != 1 {
		t.Fatalf("expected vector_count=1 preserved after strict 503 aborts, got %d", idx.VectorCount)
	}

	// Cleanly delete vector and index so all 9 actions appear in outcome records.
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/delete", token, nil, map[string]any{
		"keys": []string{"doc-1"},
	}).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodDelete, base+"/default", token, nil, nil).AssertStatus(t, http.StatusNoContent)

	assertVectorAuditCategories(t, sink.Events(t), "audit-vec", "default")
	assertNoSecretsLeaked(t, sink.Raw(), secretMeta, "secret_chunk", "0.1234567", "0.7654321")
}

func assertVectorAuditCategories(t *testing.T, events []audit.Event, bucket, index string) {
	t.Helper()
	wantActions := map[string]struct {
		category   audit.Category
		resourceID string
	}{
		"ControlPlane.ListVectorIndexes": {audit.CategoryControl, bucket},
		"ControlPlane.CreateVectorIndex": {audit.CategoryControl, bucket + "/" + index},
		"ControlPlane.GetVectorIndex":    {audit.CategoryControl, bucket + "/" + index},
		"ControlPlane.DeleteVectorIndex": {audit.CategoryControl, bucket + "/" + index},
		"ControlPlane.PutVectors":        {audit.CategoryDataMutation, bucket + "/" + index},
		"ControlPlane.DeleteVectors":     {audit.CategoryDataMutation, bucket + "/" + index},
		"ControlPlane.GetVectors":        {audit.CategoryDataRead, bucket + "/" + index},
		"ControlPlane.ListVectorItems":   {audit.CategoryDataRead, bucket + "/" + index},
		"ControlPlane.QueryVectors":      {audit.CategoryDataRead, bucket + "/" + index},
	}
	for action, want := range wantActions {
		ev := mustFindAuditEvent(t, events, action, audit.StageOutcome)
		if ev.Category != want.category || ev.ResourceType != "vector_index" || ev.ResourceID != want.resourceID || ev.Bucket != bucket {
			t.Errorf("action %s: got (%q, %q, %q, %q), want (%q, vector_index, %q, %q)",
				action, ev.Category, ev.ResourceType, ev.ResourceID, ev.Bucket, want.category, want.resourceID, bucket)
		}
	}
}

func TestBucketVectorsAuditLevelFiltering(t *testing.T) {
	t.Parallel()

	srv, sink, token := startAuditTestServer(t, audit.LevelMutations, audit.ModeBestEffort, tests.WithDev(true))

	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", token, nil, map[string]any{
		"name": "level-vec", "storage_type": "memory",
	}).AssertStatus(t, http.StatusCreated)
	const base = "/snowy/api/v1/buckets/level-vec/vectors/indexes"
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base, token, nil, map[string]any{
		"name": "default", "dimension": 2, "distance_metric": "cosine",
	}).AssertStatus(t, http.StatusCreated)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/put", token, nil, map[string]any{
		"items": []map[string]any{{"key": "k1", "vector": []float32{1, 0}}},
	}).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, base+"/default/query", token, nil, map[string]any{
		"vector": []float32{1, 0},
	}).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, base+"/default/items", token, nil, nil).AssertStatus(t, http.StatusOK)

	// At LevelMutations, CreateVectorIndex (control) & PutVectors (data_mutation) emit; data_read actions are suppressed.
	events := sink.Events(t)
	assertAuditActions(t, events, "", "ControlPlane.CreateVectorIndex", "ControlPlane.PutVectors")
	for _, suppressed := range []string{"ControlPlane.QueryVectors", "ControlPlane.ListVectorItems"} {
		if _, found := findAuditEvent(events, suppressed, ""); found {
			t.Fatalf("expected data_read event %q suppressed at LevelMutations", suppressed)
		}
	}

	// Ensure oversized /put (> 32 MiB) via full server pipeline returns 413 (not 400).
	bigPut := `{"items":[{"key":"k","vector":[1,0],"metadata":{"p":"` + strings.Repeat("b", (32<<20)+16) + `"}}]}`
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9000"+base+"/default/put", bytes.NewReader([]byte(bigPut)))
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

func TestBucketVectorsHighDimensionPutAndQueryExceedDefaultFieldLimit(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "vec-hidim-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "hidim-vec", "storage_type": "memory",
	}).AssertCreated()

	// 1536-dimensional embeddings exceed go.laravel.com's default 1000-field JSON
	// limit on both single-vector /query and multi-vector /put payloads.
	const dim = 1536
	const base = "/snowy/api/v1/buckets/hidim-vec/vectors/indexes"
	client.ActingAs(&admin).PostJSON(base, map[string]any{
		"name": "default", "dimension": dim, "distance_metric": "cosine",
	}).AssertCreated()

	v1 := make([]float32, dim)
	v2 := make([]float32, dim)
	v1[0] = 1
	v2[dim-1] = 1

	client.ActingAs(&admin).PostJSON(base+"/default/put", map[string]any{
		"items": []map[string]any{
			{"key": "doc-a#0", "vector": v1, "metadata": map[string]any{"topic": "alpha"}},
			{"key": "doc-b#0", "vector": v2, "metadata": map[string]any{"topic": "beta"}},
		},
	}).AssertOK().AssertJSONPath("upserted", 2)

	client.ActingAs(&admin).PostJSON(base+"/default/query", map[string]any{
		"vector": v1,
		"top_k":  2,
	}).AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.key", "doc-a#0")
}
