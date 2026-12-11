package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/vectors"
)

type recordedVectorReq struct {
	Method string
	Path   string
	Query  string
	Auth   string
	Body   []byte
}

func runVectorCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Execute(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func setupVectorMockEnv(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, body []byte)) (*httptest.Server, *[]recordedVectorReq, *sync.Mutex) {
	t.Helper()
	isolateCLIEnv(t)

	var (
		mu   sync.Mutex
		reqs []recordedVectorReq
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, recordedVectorReq{
			Method: r.Method,
			Path:   r.URL.Path,
			Query:  r.URL.RawQuery,
			Auth:   r.Header.Get("Authorization"),
			Body:   body,
		})
		mu.Unlock()
		handler(w, r, body)
	}))
	t.Cleanup(srv.Close)

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "snowy_tok_vector_test")
	t.Setenv("SNOWY_OUTPUT", "")
	t.Setenv("SNOWY_PROFILE", "")
	return srv, &reqs, &mu
}

func TestBucketVectorsIndexCRUDAndOutputFormats(t *testing.T) {
	var (
		mu         sync.Mutex
		listEmpty  bool
		createCode = http.StatusCreated
	)
	_, reqs, reqMu := setupVectorMockEnv(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes":
			mu.Lock()
			status := createCode
			mu.Unlock()
			w.WriteHeader(status)
			if status == http.StatusConflict {
				_, _ = w.Write([]byte(`{"message":"vector index already exists"}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"bucket_name": "docs",
				"name": "default",
				"data_type": "float32",
				"dimension": 768,
				"distance_metric": "cosine",
				"index_mode": "standard",
				"non_filterable_metadata_keys": ["raw_text", "notes"],
				"vector_count": 0,
				"created_at": "2026-12-10T18:00:00Z"
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes":
			mu.Lock()
			empty := listEmpty
			mu.Unlock()
			if empty {
				_, _ = w.Write([]byte(`{"items":[]}`))
				return
			}
			switch r.URL.Query().Get("cursor") {
			case "":
				if r.URL.Query().Get("limit") == "1" {
					_, _ = w.Write([]byte(`{
						"items": [{"bucket_name":"docs","name":"default","data_type":"float32","dimension":768,"distance_metric":"cosine","index_mode":"standard","non_filterable_metadata_keys":[],"vector_count":42,"created_at":"2026-12-10T18:00:00Z"}],
						"next_cursor": "cur-page-2"
					}`))
					return
				}
				_, _ = w.Write([]byte(`{
					"items": [{"bucket_name":"docs","name":"default","data_type":"float32","dimension":768,"distance_metric":"cosine","index_mode":"standard","non_filterable_metadata_keys":[],"vector_count":42,"created_at":"2026-12-10T18:00:00Z"}],
					"next_cursor": "p2"
				}`))
			case "p2":
				_, _ = w.Write([]byte(`{
					"items": [{"bucket_name":"docs","name":"images","data_type":"float32","dimension":1536,"distance_metric":"euclidean","index_mode":"standard","non_filterable_metadata_keys":["raw_caption"],"vector_count":7,"created_at":"2026-12-10T19:00:00Z"}]
				}`))
			default:
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"message":"invalid cursor"}`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/default":
			_, _ = w.Write([]byte(`{
				"bucket_name": "docs",
				"name": "default",
				"data_type": "float32",
				"dimension": 768,
				"distance_metric": "cosine",
				"index_mode": "standard",
				"non_filterable_metadata_keys": ["raw_text"],
				"vector_count": 42,
				"created_at": "2026-12-10T18:00:00Z"
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/images":
			_, _ = w.Write([]byte(`{
				"bucket_name": "docs",
				"name": "images",
				"data_type": "float32",
				"dimension": 1536,
				"distance_metric": "euclidean",
				"index_mode": "standard",
				"non_filterable_metadata_keys": [],
				"vector_count": 7,
				"created_at": "2026-12-10T19:00:00Z"
			}`))
		case r.Method == http.MethodDelete && (r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/default" || r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/images"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	})

	// 1. index create with defaults (--index default, --metric cosine) + repeatable/CSV --non-filterable-key.
	code, out, errOut := runVectorCLI(t, "", "bucket", "vectors", "index", "create", "docs",
		"--dimension", "768",
		"--non-filterable-key", "raw_text,notes",
		"--non-filterable-key", "extra",
	)
	if code != ExitOK {
		t.Fatalf("index create exited %d: out=%q err=%q", code, out, errOut)
	}
	for _, want := range []string{"BUCKET", "docs", "NAME", "default", "DIMENSION", "768", "METRIC", "cosine", "NON_FILTERABLE_KEYS", "raw_text,notes"} {
		if !strings.Contains(out, want) {
			t.Fatalf("index create table missing %q:\n%s", want, out)
		}
	}
	reqMu.Lock()
	createReq := (*reqs)[len(*reqs)-1]
	reqMu.Unlock()
	if createReq.Auth != "Bearer snowy_tok_vector_test" {
		t.Fatalf("auth header = %q, want Bearer token", createReq.Auth)
	}
	var createPayload vectors.CreateIndexInput
	if err := json.Unmarshal(createReq.Body, &createPayload); err != nil {
		t.Fatalf("unmarshal create payload: %v", err)
	}
	if createPayload.Name != "default" || createPayload.Dimension != 768 || createPayload.DistanceMetric != "cosine" ||
		!slices.Equal(createPayload.NonFilterableMetadataKeys, []string{"raw_text", "notes", "extra"}) {
		t.Fatalf("create payload = %+v", createPayload)
	}

	// 2. index create -o yaml (verifies snake_case YAML tags) and -q.
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "create", "docs", "--dimension", "768", "-o", "yaml")
	if code != ExitOK {
		t.Fatalf("index create -o yaml exited %d: %s", code, errOut)
	}
	for _, want := range []string{"bucket_name: docs", "distance_metric: cosine", "non_filterable_metadata_keys:", "vector_count: 0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("index create yaml missing %q:\n%s", want, out)
		}
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "create", "docs", "--dimension", "768", "-q")
	if code != ExitOK || strings.TrimSpace(out) != "default" {
		t.Fatalf("index create -q = (%d, %q, %q), want 'default'", code, out, errOut)
	}

	// 3. index list auto-pagination (table, json, yaml, quiet, ls alias).
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "list", "docs")
	if code != ExitOK {
		t.Fatalf("index list exited %d: %s", code, errOut)
	}
	for _, want := range []string{"NAME", "DATA_TYPE", "DIMENSION", "METRIC", "VECTORS", "CREATED", "default", "images", "768", "1536", "42"} {
		if !strings.Contains(out, want) {
			t.Fatalf("index list table missing %q:\n%s", want, out)
		}
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "ls", "docs", "-q")
	if code != ExitOK || out != "default\nimages\n" {
		t.Fatalf("index ls -q = (%d, %q, %q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "list", "docs", "-o", "json")
	if code != ExitOK {
		t.Fatalf("index list -o json exited %d: %s", code, errOut)
	}
	var listed []apiVectorIndex
	if err := json.Unmarshal([]byte(out), &listed); err != nil || len(listed) != 2 || listed[0].Name != "default" || listed[1].Name != "images" {
		t.Fatalf("index list -o json = %q (err=%v)", out, err)
	}

	// Single page (--limit 1) preserves next_cursor in JSON and prints hint to stderr in table mode.
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "list", "docs", "--limit", "1")
	if code != ExitOK || !strings.Contains(out, "default") || strings.Contains(out, "images") || !strings.Contains(errOut, "Next cursor: cur-page-2") {
		t.Fatalf("index list --limit 1 = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "list", "docs", "--limit", "1", "-o", "json")
	if code != ExitOK {
		t.Fatalf("index list --limit 1 -o json exited %d: %s", code, errOut)
	}
	var page apiVectorIndexPage
	if err := json.Unmarshal([]byte(out), &page); err != nil || len(page.Items) != 1 || page.NextCursor != "cur-page-2" {
		t.Fatalf("index list --limit 1 json = %q (err=%v)", out, err)
	}

	// Empty list behavior: table writes stderr notice + empty stdout; -q is silent; -o json prints [].
	mu.Lock()
	listEmpty = true
	mu.Unlock()
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "list", "docs")
	if code != ExitOK || out != "" || errOut != "No vector indexes found.\n" {
		t.Fatalf("empty index list table = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "list", "docs", "-q")
	if code != ExitOK || out != "" || errOut != "" {
		t.Fatalf("empty index list -q = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "list", "docs", "-o", "json")
	if code != ExitOK || strings.TrimSpace(out) != "[]" || errOut != "" {
		t.Fatalf("empty index list -o json = (%d, out=%q, err=%q)", code, out, errOut)
	}

	// 4. index get: default, positional [index], --index flag, quiet, and conflict when both passed.
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "get", "docs", "-o", "json")
	if code != ExitOK || !strings.Contains(out, `"name": "default"`) || !strings.Contains(out, `"vector_count": 42`) {
		t.Fatalf("index get default = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "get", "docs", "images", "-o", "json")
	if code != ExitOK || !strings.Contains(out, `"name": "images"`) {
		t.Fatalf("index get positional = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "get", "docs", "--index", "images", "-o", "json")
	if code != ExitOK || !strings.Contains(out, `"name": "images"`) {
		t.Fatalf("index get --index = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "get", "docs", "-q")
	if code != ExitOK || out != "" || errOut != "" {
		t.Fatalf("index get -q = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, _, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "get", "docs", "images", "--index", "default")
	if code != ExitUsage || !strings.Contains(errOut, "not both") {
		t.Fatalf("index get positional+--index = (%d, err=%q), want ExitUsage", code, errOut)
	}

	// 5. index delete: non-TTY without -y fails cleanly naming -y and makes zero HTTP calls.
	reqMu.Lock()
	beforeDelReqs := len(*reqs)
	reqMu.Unlock()
	code, _, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "delete", "docs")
	if code != ExitUsage || !strings.Contains(errOut, "-y") {
		t.Fatalf("index delete without -y = (%d, err=%q), want ExitUsage mentioning -y", code, errOut)
	}
	reqMu.Lock()
	afterBlockedReqs := len(*reqs)
	reqMu.Unlock()
	if afterBlockedReqs != beforeDelReqs {
		t.Fatalf("index delete without -y unexpectedly issued %d HTTP requests", afterBlockedReqs-beforeDelReqs)
	}

	// index delete with -y (default) and rm alias with positional index + JSON output + quiet.
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "delete", "docs", "-y")
	if code != ExitOK || !strings.Contains(out, "Deleted vector index default on bucket docs.") {
		t.Fatalf("index delete -y = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "rm", "docs", "images", "-y", "-o", "json")
	if code != ExitOK || !strings.Contains(out, `"index": "images"`) || !strings.Contains(out, `"deleted": true`) {
		t.Fatalf("index rm images -y -o json = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "delete", "docs", "--index", "images", "-y", "-q")
	if code != ExitOK || out != "" || errOut != "" {
		t.Fatalf("index delete -y -q = (%d, out=%q, err=%q)", code, out, errOut)
	}
}

func TestBucketVectorsPutFormatsAndBatchChunking(t *testing.T) {
	var (
		mu          sync.Mutex
		batchCounts []int
		allBatches  [][]vectors.VectorInput
	)
	_, reqs, reqMu := setupVectorMockEnv(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/put") {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		var req struct {
			Items []vectors.VectorInput `json:"items"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"bad json"}`))
			return
		}
		mu.Lock()
		batchCounts = append(batchCounts, len(req.Items))
		allBatches = append(allBatches, req.Items)
		mu.Unlock()
		_, _ = fmt.Fprintf(w, `{"upserted":%d}`, len(req.Items))
	})

	resetBatches := func() {
		mu.Lock()
		batchCounts = nil
		allBatches = nil
		mu.Unlock()
	}

	// 1. Inline single-item mode with metadata, object_key, version_id, content_hash.
	code, out, errOut := runVectorCLI(t, "", "bucket", "vectors", "put", "docs",
		"--key", "doc-1#0",
		"--vector", "[0.1, 0.2, 0.3]",
		"--metadata", `{"category":"tax","page":2}`,
		"--object-key", "2026/tax.pdf",
		"--version-id", "v1",
		"--content-hash", "sha256:abc",
	)
	if code != ExitOK || !strings.Contains(out, "Upserted 1 vector into docs/default.") {
		t.Fatalf("put inline = (%d, out=%q, err=%q)", code, out, errOut)
	}
	mu.Lock()
	if len(allBatches) != 1 || len(allBatches[0]) != 1 {
		mu.Unlock()
		t.Fatalf("inline batches = %+v", allBatches)
	}
	gotItem := allBatches[0][0]
	mu.Unlock()
	if gotItem.Key != "doc-1#0" || len(gotItem.Vector) != 3 || gotItem.ObjectKey != "2026/tax.pdf" ||
		gotItem.VersionID != "v1" || gotItem.ContentHash != "sha256:abc" || !strings.Contains(string(gotItem.Metadata), `"category":"tax"`) {
		t.Fatalf("inline item = %+v", gotItem)
	}

	// 2. File mode: JSON wrapper {"items": [...]}.
	resetBatches()
	tmpDir := t.TempDir()
	wrapperFile := filepath.Join(tmpDir, "wrapper.json")
	if err := os.WriteFile(wrapperFile, []byte(`{
		"items": [
			{"key": "a", "vector": [1, 0], "metadata": {"tag": "alpha"}},
			{"key": "b", "vector": [0, 1], "object_key": "b.txt"}
		]
	}`), 0o600); err != nil {
		t.Fatalf("write wrapper.json: %v", err)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "put", "docs", "--index", "custom", "-f", wrapperFile, "-o", "json")
	if code != ExitOK {
		t.Fatalf("put wrapper.json exited %d: %s", code, errOut)
	}
	var putSum apiVectorPutSummary
	if err := json.Unmarshal([]byte(out), &putSum); err != nil || putSum.Upserted != 2 || putSum.Batches != 1 || putSum.Index != "custom" {
		t.Fatalf("put wrapper json = %q (err=%v)", out, err)
	}
	reqMu.Lock()
	lastPath := (*reqs)[len(*reqs)-1].Path
	reqMu.Unlock()
	if lastPath != "/snowy/api/v1/buckets/docs/vectors/indexes/custom/put" {
		t.Fatalf("put path = %q, want custom index path", lastPath)
	}

	// 3. File mode: JSON array [...].
	resetBatches()
	arrayFile := filepath.Join(tmpDir, "array.json")
	if err := os.WriteFile(arrayFile, []byte(`[{"key":"arr-1","vector":[0.5,0.5]},{"key":"arr-2","vector":[0.6,0.4]}]`), 0o600); err != nil {
		t.Fatalf("write array.json: %v", err)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "put", "docs", "-f", arrayFile, "-o", "yaml")
	if code != ExitOK || !strings.Contains(out, "upserted: 2") || !strings.Contains(out, "batches: 1") {
		t.Fatalf("put array.json yaml = (%d, out=%q, err=%q)", code, out, errOut)
	}

	// 4. File mode: single JSON object {...} via stdin (-f -) + quiet mode.
	resetBatches()
	code, out, errOut = runVectorCLI(t, `{"key":"single-1","vector":[1,0,0]}`, "bucket", "vectors", "put", "docs", "-f", "-", "-q")
	if code != ExitOK || out != "" || errOut != "" {
		t.Fatalf("put single stdin -q = (%d, out=%q, err=%q)", code, out, errOut)
	}
	mu.Lock()
	if !slices.Equal(batchCounts, []int{1}) {
		mu.Unlock()
		t.Fatalf("single stdin batchCounts = %v, want [1]", batchCounts)
	}
	mu.Unlock()

	// 5. Stdin JSONL with 1,105 lines automatically chunks into 500 + 500 + 105 batches.
	resetBatches()
	var jsonl strings.Builder
	for i := range 1105 {
		fmt.Fprintf(&jsonl, "{\"key\":\"k-%04d\",\"vector\":[1.0,0.0],\"metadata\":{\"i\":%d}}\n", i, i)
	}
	code, out, errOut = runVectorCLI(t, jsonl.String(), "bucket", "vectors", "put", "docs", "-f", "-")
	if code != ExitOK {
		t.Fatalf("put 1105 JSONL exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "Upserted 1105 vectors into docs/default (3 batches).") {
		t.Fatalf("put 1105 table output = %q", out)
	}
	mu.Lock()
	gotCounts := append([]int(nil), batchCounts...)
	mu.Unlock()
	if !slices.Equal(gotCounts, []int{500, 500, 105}) {
		t.Fatalf("JSONL batch chunk sizes = %v, want [500 500 105]", gotCounts)
	}

	// 6. Client-side validation errors return ExitUsage (2).
	for _, tc := range []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{"missing flags", "", []string{"bucket", "vectors", "put", "docs"}, "specify -f/--file or inline"},
		{"file plus inline", "", []string{"bucket", "vectors", "put", "docs", "-f", "-", "--key", "a"}, "cannot be combined"},
		{"empty stdin", "   \n ", []string{"bucket", "vectors", "put", "docs", "-f", "-"}, "no items"},
		{"unknown JSON field", `{"key":"a","vector":[1],"extra_field":true}`, []string{"bucket", "vectors", "put", "docs", "-f", "-"}, "unknown field"},
		{"empty array", `[]`, []string{"bucket", "vectors", "put", "docs", "-f", "-"}, "no items"},
		{"non-object metadata", "", []string{"bucket", "vectors", "put", "docs", "--key", "a", "--vector", "[1,2]", "--metadata", "[1,2]"}, "--metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := runVectorCLI(t, tc.stdin, tc.args...)
			if code != ExitUsage || !strings.Contains(strings.ToLower(errOut), strings.ToLower(tc.want)) {
				t.Fatalf("case %s = (%d, err=%q), want ExitUsage containing %q", tc.name, code, errOut, tc.want)
			}
		})
	}

	// Missing file path maps os.ErrNotExist -> ExitNotFound (4).
	code, _, _ = runVectorCLI(t, "", "bucket", "vectors", "put", "docs", "-f", filepath.Join(tmpDir, "does-not-exist.jsonl"))
	if code != ExitNotFound {
		t.Fatalf("missing file exit = %d, want ExitNotFound (%d)", code, ExitNotFound)
	}
}

func TestBucketVectorsGetListDeleteAndQuery(t *testing.T) {
	var (
		mu         sync.Mutex
		queryEmpty bool
		listEmpty  bool
	)
	_, reqs, reqMu := setupVectorMockEnv(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/get"):
			var in vectors.GetVectorsInput
			_ = json.Unmarshal(body, &in)
			if len(in.Keys) == 1 && in.Keys[0] == "missing" {
				_, _ = w.Write([]byte(`{"items":[]}`))
				return
			}
			item := map[string]any{
				"key":        in.Keys[0],
				"object_key": "reports/q1.pdf",
				"updated_at": "2026-12-10T20:00:00Z",
			}
			if in.ReturnVector {
				item["vector"] = []float32{0.1, 0.2, 0.3, 0.4, 0.5}
			}
			if in.ReturnMetadata == nil || *in.ReturnMetadata {
				item["metadata"] = map[string]any{"category": "tax", "page": 1}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{item}})

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/items"):
			mu.Lock()
			empty := listEmpty
			mu.Unlock()
			if empty {
				_, _ = w.Write([]byte(`{"items":[]}`))
				return
			}
			withMeta := r.URL.Query().Get("return_metadata") == "true"
			makeItem := func(k string) map[string]any {
				m := map[string]any{
					"key":        k,
					"object_key": "doc.pdf",
					"version_id": "v1",
					"updated_at": "2026-12-10T20:00:00Z",
				}
				if withMeta {
					m["metadata"] = map[string]any{"category": "tax"}
				}
				return m
			}
			if r.URL.Query().Get("limit") == "1" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"items":       []any{makeItem("doc-1#0")},
					"next_cursor": "item-cur-2",
				})
				return
			}
			switch r.URL.Query().Get("cursor") {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"items":       []any{makeItem("doc-1#0")},
					"next_cursor": "p2",
				})
			case "p2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"items": []any{makeItem("doc-1#1")},
				})
			}

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/delete"):
			var in struct {
				Keys []string `json:"keys"`
			}
			_ = json.Unmarshal(body, &in)
			_, _ = fmt.Fprintf(w, `{"deleted":%d}`, len(in.Keys))

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/query"):
			mu.Lock()
			empty := queryEmpty
			mu.Unlock()
			if empty {
				_, _ = w.Write([]byte(`{"items":[]}`))
				return
			}
			var in vectors.QueryInput
			_ = json.Unmarshal(body, &in)
			hit := map[string]any{
				"key":        "doc-1#0",
				"object_key": "2026/tax.pdf",
			}
			if in.ReturnDistance == nil || *in.ReturnDistance {
				hit["distance"] = 0.04215
			}
			if in.ReturnMetadata == nil || *in.ReturnMetadata {
				hit["metadata"] = map[string]any{"category": "tax", "approved": true}
			}
			if in.ReturnVector {
				hit["vector"] = []float32{0.1, 0.2, 0.3}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{hit}})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// 1. get with repeatable --key + positional key + --return-vector + table/json/yaml/quiet.
	code, out, errOut := runVectorCLI(t, "", "bucket", "vectors", "get", "docs", "--key", "doc-1#0", "doc-1#1", "--return-vector")
	if code != ExitOK {
		t.Fatalf("get exited %d: %s", code, errOut)
	}
	for _, want := range []string{"KEY", "OBJECT_KEY", "UPDATED", "METADATA", "VECTOR", "doc-1#0", "reports/q1.pdf", "(5d)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("get table missing %q:\n%s", want, out)
		}
	}
	reqMu.Lock()
	getReq := (*reqs)[len(*reqs)-1]
	reqMu.Unlock()
	if getReq.Path != "/snowy/api/v1/buckets/docs/vectors/indexes/default/get" {
		t.Fatalf("get path = %q", getReq.Path)
	}
	var getPayload vectors.GetVectorsInput
	if err := json.Unmarshal(getReq.Body, &getPayload); err != nil {
		t.Fatalf("unmarshal get payload: %v", err)
	}
	if !slices.Equal(getPayload.Keys, []string{"doc-1#0", "doc-1#1"}) || !getPayload.ReturnVector || getPayload.ReturnMetadata == nil || !*getPayload.ReturnMetadata {
		t.Fatalf("get payload = %+v", getPayload)
	}

	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "get", "docs", "--key", "doc-1#0", "-q")
	if code != ExitOK || out != "doc-1#0\n" {
		t.Fatalf("get -q = (%d, %q, %q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "get", "docs", "--key", "missing", "-o", "json")
	if code != ExitOK || strings.TrimSpace(out) != "[]" {
		t.Fatalf("get empty -o json = (%d, %q, %q)", code, out, errOut)
	}

	// 2. list (auto-paginated + prefix + quiet + paged yaml with metadata).
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "list", "docs", "--prefix", "doc-1#")
	if code != ExitOK {
		t.Fatalf("list exited %d: %s", code, errOut)
	}
	for _, want := range []string{"KEY", "OBJECT_KEY", "VERSION_ID", "UPDATED", "doc-1#0", "doc-1#1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("list table missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "METADATA") {
		t.Fatalf("list without --return-metadata should omit METADATA column:\n%s", out)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "ls", "docs", "-q")
	if code != ExitOK || out != "doc-1#0\ndoc-1#1\n" {
		t.Fatalf("ls -q = (%d, %q, %q)", code, out, errOut)
	}

	// Paged list with --return-metadata -o yaml verifies structured metadata map (not raw bytes).
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "list", "docs", "--limit", "1", "--return-metadata", "-o", "yaml")
	if code != ExitOK {
		t.Fatalf("list --limit 1 --return-metadata -o yaml exited %d: %s", code, errOut)
	}
	var yamlPage apiVectorItemsPage
	if err := yaml.Unmarshal([]byte(out), &yamlPage); err != nil {
		t.Fatalf("unmarshal list yaml: %v\n%s", err, out)
	}
	if yamlPage.NextCursor != "item-cur-2" || len(yamlPage.Items) != 1 || yamlPage.Items[0].Metadata == nil || (*yamlPage.Items[0].Metadata)["category"] != "tax" {
		t.Fatalf("list yaml page = %+v\nraw:\n%s", yamlPage, out)
	}

	mu.Lock()
	listEmpty = true
	mu.Unlock()
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "list", "docs")
	if code != ExitOK || out != "" || errOut != "No vectors found.\n" {
		t.Fatalf("empty list table = (%d, out=%q, err=%q)", code, out, errOut)
	}

	// 3. delete & rm alias (including >100 key chunking).
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "delete", "docs", "--key", "doc-1#0", "--key", "doc-1#1")
	if code != ExitOK || !strings.Contains(out, "Deleted 2 vectors from docs/default.") {
		t.Fatalf("delete = (%d, out=%q, err=%q)", code, out, errOut)
	}
	manyArgs := []string{"bucket", "vectors", "rm", "docs", "--index", "custom", "-o", "json"}
	for i := range 125 {
		manyArgs = append(manyArgs, fmt.Sprintf("k-%03d", i))
	}
	code, out, errOut = runVectorCLI(t, "", manyArgs...)
	if code != ExitOK || !strings.Contains(out, `"deleted": 125`) || !strings.Contains(out, `"index": "custom"`) {
		t.Fatalf("rm 125 keys = (%d, out=%q, err=%q)", code, out, errOut)
	}

	// 4. query: full flags (--vector, --top-k, --max-distance, --filter, table/json/yaml/quiet, @-, --vector-file).
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "query", "docs",
		"--vector", "[0.1, 0.2, 0.3]",
		"--top-k", "5",
		"--max-distance", "0.25",
		"--filter", `{"$and":[{"category":"tax"},{"approved":true}]}`,
	)
	if code != ExitOK {
		t.Fatalf("query exited %d: %s", code, errOut)
	}
	for _, want := range []string{"KEY", "DISTANCE", "OBJECT_KEY", "METADATA", "doc-1#0", "0.042150", "2026/tax.pdf", `"category":"tax"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("query table missing %q:\n%s", want, out)
		}
	}
	reqMu.Lock()
	qReq := (*reqs)[len(*reqs)-1]
	reqMu.Unlock()
	if qReq.Path != "/snowy/api/v1/buckets/docs/vectors/indexes/default/query" {
		t.Fatalf("query path = %q", qReq.Path)
	}
	var qIn vectors.QueryInput
	if err := json.Unmarshal(qReq.Body, &qIn); err != nil {
		t.Fatalf("unmarshal query body: %v", err)
	}
	if len(qIn.Vector) != 3 || qIn.TopK != 5 || qIn.MaxDistance == nil || *qIn.MaxDistance != 0.25 ||
		qIn.ReturnDistance == nil || !*qIn.ReturnDistance || qIn.ReturnMetadata == nil || !*qIn.ReturnMetadata ||
		!strings.Contains(string(qIn.Filter), `"$and"`) {
		t.Fatalf("query payload = %+v", qIn)
	}

	// query with @- stdin, -q, -o json, -o yaml, and --vector-file.
	code, out, errOut = runVectorCLI(t, "[0.1, 0.2, 0.3]", "bucket", "vectors", "query", "docs", "--vector", "@-", "-q")
	if code != ExitOK || out != "doc-1#0\n" {
		t.Fatalf("query @- -q = (%d, %q, %q)", code, out, errOut)
	}

	vecFile := filepath.Join(t.TempDir(), "qvec.json")
	if err := os.WriteFile(vecFile, []byte("[0.1, 0.2, 0.3]"), 0o600); err != nil {
		t.Fatalf("write qvec.json: %v", err)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "query", "docs", "--vector-file", vecFile, "--return-vector", "-o", "yaml")
	if code != ExitOK {
		t.Fatalf("query --vector-file -o yaml exited %d: %s", code, errOut)
	}
	var hits []apiVectorQueryHit
	if err := yaml.Unmarshal([]byte(out), &hits); err != nil || len(hits) != 1 || hits[0].Key != "doc-1#0" ||
		hits[0].Distance == nil || *hits[0].Distance != 0.04215 || len(hits[0].Vector) != 3 ||
		hits[0].Metadata == nil || (*hits[0].Metadata)["approved"] != true {
		t.Fatalf("query yaml hits = %+v (err=%v)\nraw:\n%s", hits, err, out)
	}

	// Empty query result.
	mu.Lock()
	queryEmpty = true
	mu.Unlock()
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "query", "docs", "--vector", "[1,0,0]")
	if code != ExitOK || out != "" || errOut != "No matching vectors found.\n" {
		t.Fatalf("empty query table = (%d, out=%q, err=%q)", code, out, errOut)
	}
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "query", "docs", "--vector", "[1,0,0]", "-o", "json")
	if code != ExitOK || strings.TrimSpace(out) != "[]" {
		t.Fatalf("empty query json = (%d, out=%q, err=%q)", code, out, errOut)
	}

	// Query flag validation errors -> ExitUsage (2).
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing vector", []string{"bucket", "vectors", "query", "docs"}},
		{"both vector and vector-file", []string{"bucket", "vectors", "query", "docs", "--vector", "[1]", "--vector-file", vecFile}},
		{"invalid top-k", []string{"bucket", "vectors", "query", "docs", "--vector", "[1]", "--top-k", "0"}},
		{"negative max-distance", []string{"bucket", "vectors", "query", "docs", "--vector", "[1]", "--max-distance", "-0.1"}},
		{"non-object filter", []string{"bucket", "vectors", "query", "docs", "--vector", "[1]", "--filter", `["bad"]`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := runVectorCLI(t, "", tc.args...)
			if code != ExitUsage {
				t.Fatalf("%s exit = %d, want ExitUsage (%d)", tc.name, code, ExitUsage)
			}
		})
	}
}

func TestBucketVectorsStructuredExitCodesAndJSONErrors(t *testing.T) {
	statusByIndex := map[string]struct {
		status int
		body   string
	}{
		"err-400": {http.StatusBadRequest, `{"message":"unknown field"}`},
		"err-401": {http.StatusUnauthorized, `{"message":"unauthenticated"}`},
		"err-403": {http.StatusForbidden, `{"message":"forbidden"}`},
		"err-404": {http.StatusNotFound, `{"message":"vector index not found"}`},
		"err-409": {http.StatusConflict, `{"message":"vector index already exists"}`},
		"err-413": {http.StatusRequestEntityTooLarge, `{"message":"payload too large"}`},
		"err-422": {http.StatusUnprocessableEntity, `{"message":"validation failed","errors":{"dimension":["must be between 1 and 4096"]}}`},
		"err-507": {http.StatusInsufficientStorage, `{"message":"insufficient storage"}`},
	}

	setupVectorMockEnv(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		idx := parts[len(parts)-1]
		if spec, ok := statusByIndex[idx]; ok {
			w.WriteHeader(spec.status)
			_, _ = w.Write([]byte(spec.body))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"internal boom"}`))
	})

	cases := []struct {
		index    string
		wantExit int
		wantCode string
		wantHTTP int
	}{
		{"err-400", ExitUsage, "bad_request", http.StatusBadRequest},
		{"err-401", ExitAuth, "unauthorized", http.StatusUnauthorized},
		{"err-403", ExitAuth, "forbidden", http.StatusForbidden},
		{"err-404", ExitNotFound, "not_found", http.StatusNotFound},
		{"err-409", ExitConflict, "conflict", http.StatusConflict},
		{"err-413", ExitUsage, "payload_too_large", http.StatusRequestEntityTooLarge},
		{"err-422", ExitUsage, "validation_error", http.StatusUnprocessableEntity},
		{"err-507", ExitGeneral, "server_error", http.StatusInsufficientStorage},
		{"err-500", ExitGeneral, "server_error", http.StatusInternalServerError},
	}

	for _, tc := range cases {
		t.Run(tc.index, func(t *testing.T) {
			code, out, errOut := runVectorCLI(t, "", "bucket", "vectors", "index", "get", "docs", tc.index, "-o", "json")
			if code != tc.wantExit {
				t.Fatalf("%s exit = %d, want %d (stderr=%q)", tc.index, code, tc.wantExit, errOut)
			}
			if out != "" {
				t.Fatalf("%s stdout = %q, want empty", tc.index, out)
			}
			var env struct {
				Error struct {
					Code    string              `json:"code"`
					Status  int                 `json:"status"`
					Message string              `json:"message"`
					Errors  map[string][]string `json:"errors"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(errOut), &env); err != nil {
				t.Fatalf("%s stderr not valid JSON error envelope: %v\n%s", tc.index, err, errOut)
			}
			if env.Error.Code != tc.wantCode || env.Error.Status != tc.wantHTTP {
				t.Fatalf("%s envelope = %+v, want code=%q status=%d", tc.index, env.Error, tc.wantCode, tc.wantHTTP)
			}
			if tc.index == "err-422" && len(env.Error.Errors["dimension"]) == 0 {
				t.Fatalf("422 error envelope missing field errors: %+v", env.Error)
			}
		})
	}
}

func TestBucketVectorsShellCompletions(t *testing.T) {
	setupVectorMockEnv(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/snowy/api/v1/buckets":
			_, _ = w.Write([]byte(`{"items":[{"name":"docs"},{"name":"media"}]}`))
		case "/snowy/api/v1/buckets/docs/vectors/indexes":
			_, _ = w.Write([]byte(`{"items":[{"name":"default"},{"name":"images"},{"name":"notes"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	cases := []struct {
		name     string
		args     []string
		want     []string
		notWant  []string
		wantNoFS bool
	}{
		{
			name:     "metric enum all",
			args:     []string{"__complete", "bucket", "vectors", "index", "create", "docs", "--metric", ""},
			want:     []string{"cosine", "euclidean"},
			wantNoFS: true,
		},
		{
			name:     "metric enum prefix",
			args:     []string{"__complete", "bucket", "vectors", "index", "create", "docs", "--metric", "eu"},
			want:     []string{"euclidean"},
			notWant:  []string{"cosine"},
			wantNoFS: true,
		},
		{
			name:     "index get bucket arg",
			args:     []string{"__complete", "bucket", "vectors", "index", "get", "do"},
			want:     []string{"docs"},
			notWant:  []string{"media"},
			wantNoFS: true,
		},
		{
			name:     "index get positional index arg",
			args:     []string{"__complete", "bucket", "vectors", "index", "get", "docs", ""},
			want:     []string{"default", "images", "notes"},
			wantNoFS: true,
		},
		{
			name:     "index delete positional index prefix",
			args:     []string{"__complete", "bucket", "vectors", "index", "delete", "docs", "im"},
			want:     []string{"images"},
			notWant:  []string{"default", "notes"},
			wantNoFS: true,
		},
		{
			name:     "query --index flag completion",
			args:     []string{"__complete", "bucket", "vectors", "query", "docs", "--index", ""},
			want:     []string{"default", "images", "notes"},
			wantNoFS: true,
		},
		{
			name:     "put --index flag prefix completion",
			args:     []string{"__complete", "bucket", "vectors", "put", "docs", "--index", "no"},
			want:     []string{"notes"},
			notWant:  []string{"default", "images"},
			wantNoFS: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runVectorCLI(t, "", tc.args...)
			if code != ExitOK {
				t.Fatalf("__complete %v exited %d: %s", tc.args, code, errOut)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Fatalf("__complete %v = %q, want %q", tc.args, out, w)
				}
			}
			for _, nw := range tc.notWant {
				if strings.Contains(out, nw) {
					t.Fatalf("__complete %v = %q, did not want %q", tc.args, out, nw)
				}
			}
			if tc.wantNoFS && !strings.Contains(out, ":4") {
				t.Fatalf("__complete %v = %q, expected ShellCompDirectiveNoFileComp (:4)", tc.args, out)
			}
		})
	}

	// Verify completion fails silently without hanging when server stalls past timeout.
	origTimeout := controlPlaneCompletionTimeout
	controlPlaneCompletionTimeout = 50 * time.Millisecond
	t.Cleanup(func() { controlPlaneCompletionTimeout = origTimeout })

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer slowSrv.Close()

	t.Setenv("SNOWY_ADDR", slowSrv.URL)
	start := time.Now()
	code, out, _ := runVectorCLI(t, "", "__complete", "bucket", "vectors", "index", "get", "docs", "")
	elapsed := time.Since(start)
	if code != ExitOK {
		t.Fatalf("slow completion exited %d, want 0", code)
	}
	if elapsed > time.Second {
		t.Fatalf("slow completion took %v, expected bounded timeout", elapsed)
	}
	if strings.Contains(out, "default") {
		t.Fatalf("slow completion unexpectedly returned candidates: %q", out)
	}
}

func TestBucketVectorsEdgeCasesAndChunking(t *testing.T) {
	var (
		mu             sync.Mutex
		putBatchSizes  []int
		getBatchSizes  []int
		listQueries    []string
		lastQueryInput vectors.QueryInput
	)
	setupVectorMockEnv(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/put"):
			var req struct {
				Items []vectors.VectorInput `json:"items"`
			}
			_ = json.Unmarshal(body, &req)
			mu.Lock()
			putBatchSizes = append(putBatchSizes, len(req.Items))
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"upserted":%d}`, len(req.Items))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/get"):
			var req vectors.GetVectorsInput
			_ = json.Unmarshal(body, &req)
			mu.Lock()
			getBatchSizes = append(getBatchSizes, len(req.Keys))
			mu.Unlock()
			items := make([]map[string]any, len(req.Keys))
			for i, k := range req.Keys {
				items[i] = map[string]any{"key": k, "updated_at": "2026-12-10T20:00:00Z"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/items"):
			mu.Lock()
			listQueries = append(listQueries, r.URL.RawQuery)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"items":[]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/query"):
			var req vectors.QueryInput
			_ = json.Unmarshal(body, &req)
			mu.Lock()
			lastQueryInput = req
			mu.Unlock()
			_, _ = w.Write([]byte(`{"items":[{"key":"k1"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// 1. index create client validation errors -> ExitUsage (2).
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing dimension", []string{"bucket", "vectors", "index", "create", "docs"}},
		{"dimension too small", []string{"bucket", "vectors", "index", "create", "docs", "--dimension", "0"}},
		{"dimension too large", []string{"bucket", "vectors", "index", "create", "docs", "--dimension", "4097"}},
		{"invalid metric", []string{"bucket", "vectors", "index", "create", "docs", "--dimension", "3", "--metric", "dot"}},
		{"empty index", []string{"bucket", "vectors", "index", "create", "docs", "--index", "", "--dimension", "3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := runVectorCLI(t, "", tc.args...)
			if code != ExitUsage {
				t.Fatalf("%s exit = %d, want ExitUsage (%d)", tc.name, code, ExitUsage)
			}
		})
	}

	// 2. JSON array > 500 items chunks into 500 + 12.
	arrItems := make([]vectors.VectorInput, 512)
	for i := range arrItems {
		arrItems[i] = vectors.VectorInput{Key: fmt.Sprintf("a-%03d", i), Vector: []float32{1, 0}}
	}
	arrBytes, _ := json.Marshal(arrItems)
	code, out, errOut := runVectorCLI(t, string(arrBytes), "bucket", "vectors", "put", "docs", "-f", "-", "-o", "json")
	if code != ExitOK || !strings.Contains(out, `"upserted": 512`) || !strings.Contains(out, `"batches": 2`) {
		t.Fatalf("put array 512 = (%d, out=%q, err=%q)", code, out, errOut)
	}
	mu.Lock()
	if !slices.Equal(putBatchSizes, []int{500, 12}) {
		mu.Unlock()
		t.Fatalf("put array batch sizes = %v, want [500 12]", putBatchSizes)
	}
	putBatchSizes = nil
	mu.Unlock()

	// 3. JSON wrapper {"items":[...]} > 500 items chunks into 500 + 12.
	wrapBytes, _ := json.Marshal(map[string]any{"items": arrItems})
	code, out, errOut = runVectorCLI(t, string(wrapBytes), "bucket", "vectors", "put", "docs", "-f", "-", "-o", "json")
	if code != ExitOK || !strings.Contains(out, `"upserted": 512`) || !strings.Contains(out, `"batches": 2`) {
		t.Fatalf("put wrapper 512 = (%d, out=%q, err=%q)", code, out, errOut)
	}
	mu.Lock()
	if !slices.Equal(putBatchSizes, []int{500, 12}) {
		mu.Unlock()
		t.Fatalf("put wrapper batch sizes = %v, want [500 12]", putBatchSizes)
	}
	mu.Unlock()

	// 4. get > 100 keys chunks into 100 + 15.
	getArgs := []string{"bucket", "vectors", "get", "docs", "-q"}
	for i := range 115 {
		getArgs = append(getArgs, fmt.Sprintf("g-%03d", i))
	}
	code, out, errOut = runVectorCLI(t, "", getArgs...)
	if code != ExitOK || len(strings.Split(strings.TrimSpace(out), "\n")) != 115 {
		t.Fatalf("get 115 keys = (%d, lines=%d, err=%q)", code, len(strings.Split(strings.TrimSpace(out), "\n")), errOut)
	}
	mu.Lock()
	if !slices.Equal(getBatchSizes, []int{100, 15}) {
		mu.Unlock()
		t.Fatalf("get batch sizes = %v, want [100 15]", getBatchSizes)
	}
	mu.Unlock()

	// 5. list sends return_metadata=false by default and prefix when given.
	code, _, errOut = runVectorCLI(t, "", "bucket", "vectors", "list", "docs", "--prefix", "2026/")
	if code != ExitOK {
		t.Fatalf("list prefix exited %d: %s", code, errOut)
	}
	mu.Lock()
	gotListQuery := listQueries[len(listQueries)-1]
	mu.Unlock()
	if !strings.Contains(gotListQuery, "return_metadata=false") || !strings.Contains(gotListQuery, "prefix=2026%2F") {
		t.Fatalf("list query = %q, want return_metadata=false and prefix=2026%%2F", gotListQuery)
	}

	// 6. query with --return-distance=false and --return-metadata=false renders '-' cleanly.
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "query", "docs",
		"--vector", "[1,0]",
		"--return-distance=false",
		"--return-metadata=false",
	)
	if code != ExitOK || !strings.Contains(out, "k1") {
		t.Fatalf("query no-dist/meta = (%d, out=%q, err=%q)", code, out, errOut)
	}
	mu.Lock()
	qi := lastQueryInput
	mu.Unlock()
	if qi.ReturnDistance == nil || *qi.ReturnDistance || qi.ReturnMetadata == nil || *qi.ReturnMetadata {
		t.Fatalf("query toggles = (%v, %v), want (false, false)", qi.ReturnDistance, qi.ReturnMetadata)
	}

	// 7. Missing Bearer token exits ExitAuth (3) with JSON error envelope.
	t.Setenv("SNOWY_TOKEN", "")
	code, out, errOut = runVectorCLI(t, "", "bucket", "vectors", "index", "list", "docs", "-o", "json")
	if code != ExitAuth || out != "" || !strings.Contains(errOut, `"code": "unauthorized"`) {
		t.Fatalf("missing token = (%d, out=%q, err=%q)", code, out, errOut)
	}
}
