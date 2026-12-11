package cli

import (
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

	"github.com/bgalush/snowys3/internal/vectors"
)

func setupVectorMockEnv(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, body []byte)) *httptest.Server {
	t.Helper()
	isolateHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		handler(w, r, body)
	}))
	t.Cleanup(srv.Close)

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "snowy_tok_vector_test")
	return srv
}

type putBatchRecorder struct {
	mu      sync.Mutex
	counts  []int
	batches [][]vectors.VectorInput
	paths   []string
}

func (r *putBatchRecorder) handler(w http.ResponseWriter, req *http.Request, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	if req.Method != http.MethodPost || !strings.HasSuffix(req.URL.Path, "/put") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var payload struct {
		Items []vectors.VectorInput `json:"items"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	r.counts = append(r.counts, len(payload.Items))
	r.batches = append(r.batches, payload.Items)
	r.paths = append(r.paths, req.URL.Path)
	r.mu.Unlock()
	_, _ = fmt.Fprintf(w, `{"upserted":%d}`, len(payload.Items))
}

func (r *putBatchRecorder) takeCounts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := slices.Clone(r.counts)
	r.counts = nil
	r.batches = nil
	r.paths = nil
	return out
}

func TestBucketVectorsPutInputFormatsAnd500BatchChunking(t *testing.T) {
	rec := &putBatchRecorder{}
	setupVectorMockEnv(t, rec.handler)

	// 1. Inline single-item mode sends full metadata & object linkage fields.
	res := execCLI(nil, "bucket", "vectors", "put", "docs",
		"--key", "doc-1#0", "--vector", "[0.1, 0.2, 0.3]",
		"--metadata", `{"category":"tax","page":2}`,
		"--object-key", "2026/tax.pdf", "--version-id", "v1", "--content-hash", "sha256:abc",
	)
	if res.Code != ExitOK || !strings.Contains(res.Stdout, "Upserted 1 vector into docs/default.") {
		t.Fatalf("put inline = %+v", res)
	}
	rec.mu.Lock()
	gotItem := rec.batches[0][0]
	rec.mu.Unlock()
	if gotItem.Key != "doc-1#0" || len(gotItem.Vector) != 3 || gotItem.ObjectKey != "2026/tax.pdf" ||
		gotItem.VersionID != "v1" || gotItem.ContentHash != "sha256:abc" || !strings.Contains(string(gotItem.Metadata), `"category":"tax"`) {
		t.Fatalf("inline item = %+v", gotItem)
	}
	_ = rec.takeCounts()

	// 2. Stdin formats: single object, 512-item JSON array, 512-item {"items":[]} wrapper, and 1105-line NDJSON.
	arr512 := make([]vectors.VectorInput, 512)
	for i := range arr512 {
		arr512[i] = vectors.VectorInput{Key: fmt.Sprintf("a-%03d", i), Vector: []float32{1, 0}}
	}
	arrBytes, _ := json.Marshal(arr512)
	wrapBytes, _ := json.Marshal(map[string]any{"items": arr512})

	var ndjson strings.Builder
	for i := range 1105 {
		fmt.Fprintf(&ndjson, "{\"key\":\"k-%04d\",\"vector\":[1.0,0.0],\"metadata\":{\"i\":%d}}\n", i, i)
	}

	for _, tc := range []struct {
		name       string
		stdin      string
		extraArgs  []string
		wantCounts []int
		wantSubstr string
	}{
		{"single object stdin", `{"key":"single-1","vector":[1,0,0]}`, []string{"-q"}, []int{1}, ""},
		{"512 JSON array chunks 500+12", string(arrBytes), []string{"-o", "json"}, []int{500, 12}, `"batches": 2`},
		{"512 wrapper chunks 500+12", string(wrapBytes), []string{"--index", "custom", "-o", "json"}, []int{500, 12}, `"index": "custom"`},
		{"1105 NDJSON chunks 500+500+105", ndjson.String(), nil, []int{500, 500, 105}, "Upserted 1105 vectors into docs/default (3 batches)."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"bucket", "vectors", "put", "docs", "-f", "-"}, tc.extraArgs...)
			res := execCLI(strings.NewReader(tc.stdin), args...)
			if res.Code != ExitOK {
				t.Fatalf("%s exited %d: %s", tc.name, res.Code, res.Stderr)
			}
			if tc.wantSubstr != "" && !strings.Contains(res.Stdout, tc.wantSubstr) {
				t.Fatalf("%s stdout = %q, want %q", tc.name, res.Stdout, tc.wantSubstr)
			}
			if got := rec.takeCounts(); !slices.Equal(got, tc.wantCounts) {
				t.Fatalf("%s batch sizes = %v, want %v", tc.name, got, tc.wantCounts)
			}
		})
	}
}

type vectorOpsMock struct {
	mu             sync.Mutex
	getBatches     []int
	deleteBatches  []int
	lastListQuery  string
	lastQueryInput vectors.QueryInput
}

func (m *vectorOpsMock) handler(w http.ResponseWriter, r *http.Request, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/get"):
		var req vectors.GetVectorsInput
		_ = json.Unmarshal(body, &req)
		m.mu.Lock()
		m.getBatches = append(m.getBatches, len(req.Keys))
		m.mu.Unlock()
		items := make([]map[string]any, len(req.Keys))
		for i, k := range req.Keys {
			items[i] = map[string]any{"key": k, "updated_at": "2026-12-10T20:00:00Z"}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/delete"):
		var req struct {
			Keys []string `json:"keys"`
		}
		_ = json.Unmarshal(body, &req)
		m.mu.Lock()
		m.deleteBatches = append(m.deleteBatches, len(req.Keys))
		m.mu.Unlock()
		_, _ = fmt.Fprintf(w, `{"deleted":%d}`, len(req.Keys))

	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/items"):
		m.mu.Lock()
		m.lastListQuery = r.URL.RawQuery
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items":       []any{map[string]any{"key": "doc-1#0", "updated_at": "2026-12-10T20:00:00Z"}},
			"next_cursor": "item-cur-2",
		})

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/query"):
		var req vectors.QueryInput
		_ = json.Unmarshal(body, &req)
		m.mu.Lock()
		m.lastQueryInput = req
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"items":[{"key":"k1"}]}`))

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func makeNumberedKeys(prefix string, count int) []string {
	out := make([]string, count)
	for i := range count {
		out[i] = fmt.Sprintf("%s-%03d", prefix, i)
	}
	return out
}

func TestBucketVectorsGetDelete100KeyChunkingAndSinglePageCursor(t *testing.T) {
	mock := &vectorOpsMock{}
	setupVectorMockEnv(t, mock.handler)

	// 1. get 115 keys chunks into 100 + 15.
	res := execCLI(nil, append([]string{"bucket", "vectors", "get", "docs", "-q"}, makeNumberedKeys("g", 115)...)...)
	if res.Code != ExitOK || len(strings.Split(strings.TrimSpace(res.Stdout), "\n")) != 115 {
		t.Fatalf("get 115 keys = %+v", res)
	}
	mock.mu.Lock()
	gotGet := slices.Clone(mock.getBatches)
	mock.mu.Unlock()
	if !slices.Equal(gotGet, []int{100, 15}) {
		t.Fatalf("get batch sizes = %v, want [100 15]", gotGet)
	}

	// 2. delete/rm without -y fails fast with ExitUsage (2) and sends no HTTP requests.
	res = execCLI(nil, "bucket", "vector", "delete", "docs", "d-001")
	if res.Code != ExitUsage || !strings.Contains(res.Stderr, "-y") {
		t.Fatalf("delete without -y = %+v, want ExitUsage naming -y", res)
	}
	mock.mu.Lock()
	if len(mock.deleteBatches) != 0 {
		mock.mu.Unlock()
		t.Fatalf("delete without -y sent unexpected HTTP batches: %v", mock.deleteBatches)
	}
	mock.mu.Unlock()

	// 3. delete/rm 125 keys with -y chunks into 100 + 25 and returns uniform delete JSON.
	res = execCLI(nil, append([]string{"bucket", "vectors", "rm", "docs", "--index", "custom", "-y", "-o", "json"}, makeNumberedKeys("d", 125)...)...)
	var delSummary apiVectorDeleteSummary
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &delSummary) != nil ||
		!delSummary.Deleted || delSummary.Bucket != "docs" || delSummary.Index != "custom" || delSummary.Count != 125 {
		t.Fatalf("rm 125 keys = (%+v, parsed=%+v)", res, delSummary)
	}
	mock.mu.Lock()
	gotDel := slices.Clone(mock.deleteBatches)
	mock.mu.Unlock()
	if !slices.Equal(gotDel, []int{100, 25}) {
		t.Fatalf("delete batch sizes = %v, want [100 25]", gotDel)
	}

	// 4. Single-page --limit prints cursor hint to stderr in table mode and preserves next_cursor in JSON.
	res = execCLI(nil, "bucket", "vector", "list", "docs", "--limit", "1", "--prefix", "2026/")
	if res.Code != ExitOK || !strings.Contains(res.Stderr, "Next cursor: item-cur-2") {
		t.Fatalf("list --limit 1 table = %+v", res)
	}
	mock.mu.Lock()
	gotQuery := mock.lastListQuery
	mock.mu.Unlock()
	if !strings.Contains(gotQuery, "return_metadata=false") || !strings.Contains(gotQuery, "prefix=2026%2F") {
		t.Fatalf("list query = %q, want return_metadata=false and prefix=2026%%2F", gotQuery)
	}

	res = execCLI(nil, "bucket", "vector", "list", "docs", "--limit", "1", "-o", "json")
	var page apiVectorItemsPage
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &page) != nil || page.NextCursor != "item-cur-2" {
		t.Fatalf("list --limit 1 json = %+v", res)
	}

	// 5. query toggles --return-distance=false and --return-metadata=false + @- stdin vector omits DISTANCE/METADATA columns.
	res = execCLI(strings.NewReader("[1, 0]"), "bucket", "vector", "query", "docs",
		"--vector", "@-", "--return-distance=false", "--return-metadata=false")
	if res.Code != ExitOK || !strings.Contains(res.Stdout, "k1") ||
		strings.Contains(res.Stdout, "DISTANCE") || strings.Contains(res.Stdout, "METADATA") {
		t.Fatalf("query @- = %+v", res)
	}
	mock.mu.Lock()
	qi := mock.lastQueryInput
	mock.mu.Unlock()
	if qi.ReturnDistance == nil || *qi.ReturnDistance || qi.ReturnMetadata == nil || *qi.ReturnMetadata {
		t.Fatalf("query toggles = (%v, %v), want (false, false)", qi.ReturnDistance, qi.ReturnMetadata)
	}
}

func TestBucketVectorsDynamicCompletionTimeoutAndSilence(t *testing.T) {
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

	for _, tc := range []struct {
		name    string
		args    []string
		want    string
		notWant string
	}{
		{"metric prefix", []string{"__complete", "bucket", "vectors", "index", "create", "docs", "--metric", "eu"}, "euclidean", "cosine"},
		{"bucket arg", []string{"__complete", "bucket", "vectors", "index", "get", "do"}, "docs", "media"},
		{"positional index", []string{"__complete", "bucket", "vectors", "index", "delete", "docs", "im"}, "images", "notes"},
		{"--index flag", []string{"__complete", "bucket", "vectors", "put", "docs", "--index", "no"}, "notes", "default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := execCLI(nil, tc.args...)
			if res.Code != ExitOK || !strings.Contains(res.Stdout, tc.want) || !strings.Contains(res.Stdout, ":4") || strings.Contains(res.Stdout, tc.notWant) {
				t.Fatalf("__complete %v = %+v, want %q and :4 without %q", tc.args, res, tc.want, tc.notWant)
			}
		})
	}

	// Stalled server must fail silently within bounded completion timeout.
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
	res := execCLI(nil, "__complete", "bucket", "vectors", "index", "get", "docs", "")
	if res.Code != ExitOK || time.Since(start) > time.Second || strings.Contains(res.Stdout, "default") {
		t.Fatalf("slow completion = (%+v, elapsed=%v), want silent exit 0 within 1s", res, time.Since(start))
	}
}

func TestBucketVectorsLocalFlagValidation(t *testing.T) {
	isolateHome(t)
	t.Setenv("SNOWY_ADDR", "http://127.0.0.1:1")
	t.Setenv("SNOWY_TOKEN", "snowy_tok_vector_test")

	vecFile := filepath.Join(t.TempDir(), "qvec.json")
	if err := os.WriteFile(vecFile, []byte("[0.1, 0.2]"), 0o600); err != nil {
		t.Fatalf("write qvec.json: %v", err)
	}

	for _, tc := range []struct {
		name     string
		stdin    string
		args     []string
		wantExit int
		wantErr  string
	}{
		{"index create missing dimension", "", []string{"bucket", "vectors", "index", "create", "docs"}, ExitUsage, "dimension"},
		{"index create dimension 0", "", []string{"bucket", "vectors", "index", "create", "docs", "--dimension", "0"}, ExitUsage, "dimension"},
		{"index create dimension >4096", "", []string{"bucket", "vectors", "index", "create", "docs", "--dimension", "4097"}, ExitUsage, "dimension"},
		{"index create invalid metric", "", []string{"bucket", "vectors", "index", "create", "docs", "--dimension", "3", "--metric", "dot"}, ExitUsage, "metric"},
		{"index create empty index", "", []string{"bucket", "vector", "index", "create", "docs", "--index", "", "--dimension", "3"}, ExitUsage, "index"},
		{"index create positional and flag", "", []string{"bucket", "vector", "index", "create", "docs", "images", "--index", "default", "--dimension", "3"}, ExitUsage, "not both"},
		{"index get positional and flag", "", []string{"bucket", "vector", "index", "get", "docs", "images", "--index", "default"}, ExitUsage, "not both"},
		{"put missing flags", "", []string{"bucket", "vectors", "put", "docs"}, ExitUsage, "specify -f/--file or inline"},
		{"put file plus inline", "", []string{"bucket", "vectors", "put", "docs", "-f", "-", "--key", "a"}, ExitUsage, "cannot be combined"},
		{"put empty stdin", "  \n ", []string{"bucket", "vectors", "put", "docs", "-f", "-"}, ExitUsage, "no items"},
		{"put unknown JSON field", `{"key":"a","vector":[1],"extra":true}`, []string{"bucket", "vectors", "put", "docs", "-f", "-"}, ExitUsage, "unknown field"},
		{"put empty array", `[]`, []string{"bucket", "vectors", "put", "docs", "-f", "-"}, ExitUsage, "no items"},
		{"put non-object metadata", "", []string{"bucket", "vectors", "put", "docs", "--key", "a", "--vector", "[1,2]", "--metadata", "[1,2]"}, ExitUsage, "--metadata"},
		{"put missing file", "", []string{"bucket", "vectors", "put", "docs", "-f", filepath.Join(t.TempDir(), "missing.jsonl")}, ExitNotFound, ""},
		{"query missing vector", "", []string{"bucket", "vectors", "query", "docs"}, ExitUsage, "vector"},
		{"query both vector and file", "", []string{"bucket", "vectors", "query", "docs", "--vector", "[1]", "--vector-file", vecFile}, ExitUsage, ""},
		{"query invalid top-k", "", []string{"bucket", "vectors", "query", "docs", "--vector", "[1]", "--top-k", "0"}, ExitUsage, ""},
		{"query negative max-distance", "", []string{"bucket", "vectors", "query", "docs", "--vector", "[1]", "--max-distance", "-0.1"}, ExitUsage, ""},
		{"query non-object filter", "", []string{"bucket", "vectors", "query", "docs", "--vector", "[1]", "--filter", `["bad"]`}, ExitUsage, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := execCLI(strings.NewReader(tc.stdin), tc.args...)
			if res.Code != tc.wantExit {
				t.Fatalf("%s exit = %d, want %d (stderr=%q)", tc.name, res.Code, tc.wantExit, res.Stderr)
			}
			if tc.wantErr != "" && !strings.Contains(strings.ToLower(res.Stderr), strings.ToLower(tc.wantErr)) {
				t.Fatalf("%s stderr = %q, want substring %q", tc.name, res.Stderr, tc.wantErr)
			}
		})
	}

	// Missing Bearer token exits ExitAuth (3) with JSON error envelope.
	t.Setenv("SNOWY_TOKEN", "")
	res := execCLI(nil, "bucket", "vector", "index", "list", "docs", "-o", "json")
	if res.Code != ExitAuth || res.Stdout != "" || !strings.Contains(res.Stderr, `"code": "unauthorized"`) {
		t.Fatalf("missing token = %+v", res)
	}
}

func TestBucketVectorSingularPositionalCreateQuietAndColumns(t *testing.T) {
	var createdName string
	setupVectorMockEnv(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes":
			var in vectors.CreateIndexInput
			_ = json.Unmarshal(body, &in)
			createdName = in.Name
			_ = json.NewEncoder(w).Encode(apiVectorIndex{
				BucketName:     "docs",
				Name:           in.Name,
				DataType:       "float32",
				Dimension:      in.Dimension,
				DistanceMetric: in.DistanceMetric,
				IndexMode:      "exact",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/images":
			_ = json.NewEncoder(w).Encode(apiVectorIndex{BucketName: "docs", Name: "images", DataType: "float32", Dimension: 4, DistanceMetric: "cosine", IndexMode: "exact"})
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/images":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/get"):
			_, _ = w.Write([]byte(`{"items":[{"key":"k1","object_key":"doc.pdf","version_id":"v9","content_hash":"sha256:abc","updated_at":"2026-12-10T20:00:00Z"}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/query"):
			_, _ = w.Write([]byte(`{"items":[{"key":"k1","distance":0.125,"object_key":"doc.pdf","content_hash":"sha256:abc","metadata":{"tag":"a"}}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/delete"):
			_, _ = w.Write([]byte(`{"deleted":1}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// Positional [index] on index create.
	res := execCLI(nil, "bucket", "vector", "index", "create", "docs", "images", "--dimension", "4", "--metric", "cosine")
	if res.Code != ExitOK || createdName != "images" || !strings.Contains(res.Stdout, "images") {
		t.Fatalf("index create positional = (%+v, name=%q)", res, createdName)
	}

	// index get -q prints index name; index delete -y -q is silent and JSON has boolean deleted: true.
	if res := execCLI(nil, "bucket", "vector", "index", "get", "docs", "images", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "images" {
		t.Fatalf("index get -q = %+v", res)
	}
	if res := execCLI(nil, "bucket", "vector", "index", "delete", "docs", "images", "-y", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("index delete -y -q = %+v", res)
	}
	var idxDel map[string]any
	if res := execCLI(nil, "bucket", "vector", "index", "delete", "docs", "images", "-y", "-o", "json"); res.Code != ExitOK ||
		json.Unmarshal([]byte(res.Stdout), &idxDel) != nil || idxDel["deleted"] != true || idxDel["bucket"] != "docs" || idxDel["index"] != "images" {
		t.Fatalf("index delete json = (%+v, %+v)", res, idxDel)
	}

	// vector get renders VERSION_ID and CONTENT_HASH when populated; vector delete -y -q is silent.
	if res := execCLI(nil, "bucket", "vector", "get", "docs", "k1"); res.Code != ExitOK ||
		!strings.Contains(res.Stdout, "VERSION_ID") || !strings.Contains(res.Stdout, "v9") ||
		!strings.Contains(res.Stdout, "CONTENT_HASH") || !strings.Contains(res.Stdout, "sha256:abc") {
		t.Fatalf("vector get table = %+v", res)
	}
	if res := execCLI(nil, "bucket", "vector", "delete", "docs", "k1", "-y", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("vector delete -y -q = %+v", res)
	}

	// vector query includes DISTANCE, CONTENT_HASH, METADATA by default.
	if res := execCLI(nil, "bucket", "vector", "query", "docs", "--vector", "[1,0,0,0]"); res.Code != ExitOK ||
		!strings.Contains(res.Stdout, "DISTANCE") || !strings.Contains(res.Stdout, "CONTENT_HASH") ||
		!strings.Contains(res.Stdout, "METADATA") || !strings.Contains(res.Stdout, "sha256:abc") {
		t.Fatalf("vector query table = %+v", res)
	}
}
