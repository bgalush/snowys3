package vectors

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func openFilterTestDB(t *testing.T, rows map[string]string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if _, err := db.Exec(`CREATE TABLE items (key TEXT PRIMARY KEY, metadata_json TEXT NOT NULL)`); err != nil {
		t.Fatalf("create items: %v", err)
	}
	for k, meta := range rows {
		if _, err := db.Exec(`INSERT INTO items (key, metadata_json) VALUES (?, ?)`, k, meta); err != nil {
			t.Fatalf("insert %s: %v", k, err)
		}
	}
	return db
}

func evalFilter(t *testing.T, db *sql.DB, raw string, nonFilterable []string) []string {
	t.Helper()
	cf, err := CompileFilter(json.RawMessage(raw), nonFilterable)
	if err != nil {
		t.Fatalf("CompileFilter(%s): %v", raw, err)
	}

	//nolint:gosec // G201: test evaluates compiled parameterized SQL
	rows, err := db.QueryContext(context.Background(), "SELECT key FROM items WHERE "+cf.SQL+" ORDER BY key ASC", cf.Args...)
	if err != nil {
		t.Fatalf("query filter %s (SQL=%s): %v", raw, cf.SQL, err)
	}
	defer func() { _ = rows.Close() }()

	var matched []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatalf("scan: %v", err)
		}
		matched = append(matched, k)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err: %v", err)
	}
	return matched
}

func TestFilterOperatorsAndStrictJSONTyping(t *testing.T) {
	t.Parallel()

	db := openFilterTestDB(t, map[string]string{
		"d1": `{"cat":"tax","year":2026,"score":0.95,"approved":true,"path":"2026/tax.pdf","tag":"alpha"}`,
		"d2": `{"cat":"tax","year":2025,"score":0.5,"approved":1,"path":"2026_other.pdf","tag":"beta"}`,
		"d3": `{"cat":"legal","year":2026,"score":0.0,"approved":false,"path":"2026%literal.pdf","tag":"gamma"}`,
		"d4": `{"cat":"legal","year":"2026","score":1,"approved":0,"path":"2026a_file.pdf","nullable":null}`,
		"d5": `{"cat":"ops","approved":"true","path":"2026/héllo/file.txt"}`,
		"d6": `{}`,
	})

	cases := []struct {
		name   string
		filter string
		want   []string
	}{
		{"implicit string eq", `{"cat": "tax"}`, []string{"d1", "d2"}},
		{"explicit $eq string", `{"cat": {"$eq": "legal"}}`, []string{"d3", "d4"}},
		{"strict bool true", `{"approved": true}`, []string{"d1"}},
		{"strict bool false", `{"approved": false}`, []string{"d3"}},
		{"strict number 1", `{"approved": 1}`, []string{"d2"}},
		{"strict number 2026", `{"year": 2026}`, []string{"d1", "d3"}},
		{"float matches int", `{"score": 1.0}`, []string{"d4"}},
		{"explicit null excludes missing", `{"nullable": null}`, []string{"d4"}},
		{"$ne bool includes missing", `{"approved": {"$ne": true}}`, []string{"d2", "d3", "d4", "d5", "d6"}},
		{"$ne string includes missing", `{"cat": {"$ne": "tax"}}`, []string{"d3", "d4", "d5", "d6"}},
		{"$gt numeric", `{"year": {"$gt": 2025}}`, []string{"d1", "d3"}},
		{"$gte+$lt range", `{"score": {"$gte": 0.5, "$lt": 1.0}}`, []string{"d1", "d2"}},
		{"$lte numeric", `{"score": {"$lte": 0.5}}`, []string{"d2", "d3"}},
		{"$gt string", `{"tag": {"$gt": "alpha"}}`, []string{"d2", "d3"}},
		{"$in mixed types", `{"approved": {"$in": [true, 0]}}`, []string{"d1", "d4"}},
		{"$in empty", `{"cat": {"$in": []}}`, nil},
		{"$nin strict typing", `{"approved": {"$nin": [true, "true"]}}`, []string{"d2", "d3", "d4", "d6"}},
		{"$nin empty", `{"cat": {"$nin": []}}`, []string{"d1", "d2", "d3", "d4", "d5", "d6"}},
		{"$startsWith prefix", `{"path": {"$startsWith": "2026/"}}`, []string{"d1", "d5"}},
		{"$startsWith literal %", `{"path": {"$startsWith": "2026%"}}`, []string{"d3"}},
		{"$startsWith literal _", `{"path": {"$startsWith": "2026_"}}`, []string{"d2"}},
		{"$startsWith case-sensitive", `{"path": {"$startsWith": "2026/TAX"}}`, nil},
		{"$startsWith multibyte UTF-8", `{"path": {"$startsWith": "2026/hé"}}`, []string{"d5"}},
		{"$and combined", `{"$and": [{"cat": "tax"}, {"approved": true}, {"path": {"$startsWith": "2026/"}}]}`, []string{"d1"}},
		{"$or nested $and", `{"$or": [{"$and": [{"cat": "tax"}, {"year": 2025}]}, {"nullable": null}]}`, []string{"d2", "d4"}},
		{"multi-key implicit AND", `{"cat": "legal", "year": 2026}`, []string{"d3"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evalFilter(t, db, tc.filter, nil); !slices.Equal(got, tc.want) {
				t.Fatalf("filter %s => %v, want %v", tc.filter, got, tc.want)
			}
		})
	}
}

func TestFilterSpecialKeysAndSQLInjectionSafety(t *testing.T) {
	t.Parallel()

	injectKey := `a') OR 1=1 --`
	injectVal := `' OR '1'='1`
	meta1, _ := json.Marshal(map[string]any{
		"a.b": "dotted", `has"quote`: "quoted", `has\slash`: "slashed",
		"has space": "spaced", "arr[0]": "bracketed", "html<tag>": "ltgt",
		injectKey: injectVal,
	})
	meta2, _ := json.Marshal(map[string]any{"a.b": "other", injectKey: "safe"})
	db := openFilterTestDB(t, map[string]string{"match": string(meta1), "other": string(meta2)})

	for _, tc := range []struct{ key, val string }{
		{"a.b", "dotted"}, {`has"quote`, "quoted"}, {`has\slash`, "slashed"},
		{"has space", "spaced"}, {"arr[0]", "bracketed"}, {"html<tag>", "ltgt"},
		{injectKey, injectVal},
	} {
		raw, err := json.Marshal(map[string]any{tc.key: tc.val})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		cf, err := CompileFilter(raw, nil)
		if err != nil {
			t.Fatalf("CompileFilter(%s): %v", raw, err)
		}
		if strings.Contains(cf.SQL, tc.key) || strings.Contains(cf.SQL, tc.val) {
			t.Fatalf("SQL contains unparameterized key or value: %s", cf.SQL)
		}
		if got := evalFilter(t, db, string(raw), nil); !slices.Equal(got, []string{"match"}) {
			t.Fatalf("key %q => %v, want [match]", tc.key, got)
		}
	}
}

func TestFilterValidationLimitsAndRejections(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		`{"raw_text": "hello"}`,
		`{"$and": [{"cat": "tax"}, {"$or": [{"raw_text": {"$startsWith": "hi"}}]}]}`,
	} {
		_, err := CompileFilter(json.RawMessage(raw), []string{"raw_text"})
		assertValidationField(t, err, "filter")
	}

	buildPreds := func(n int) string {
		clauses := make([]string, n)
		for i := range n {
			clauses[i] = fmt.Sprintf(`{"k%d": %d}`, i, i)
		}
		return `{"$and": [` + strings.Join(clauses, ",") + `]}`
	}
	if _, err := CompileFilter(json.RawMessage(buildPreds(MaxFilterPredicates)), nil); err != nil {
		t.Fatalf("%d predicates failed: %v", MaxFilterPredicates, err)
	}
	_, err := CompileFilter(json.RawMessage(buildPreds(MaxFilterPredicates+1)), nil)
	assertValidationField(t, err, "filter")

	buildDepth := func(depth int) string {
		s := `{"k": 1}`
		for i := 1; i < depth; i++ {
			s = `{"$and": [` + s + `]}`
		}
		return s
	}
	if _, err := CompileFilter(json.RawMessage(buildDepth(MaxFilterDepth)), nil); err != nil {
		t.Fatalf("depth %d failed: %v", MaxFilterDepth, err)
	}
	_, err = CompileFilter(json.RawMessage(buildDepth(MaxFilterDepth+1)), nil)
	assertValidationField(t, err, "filter")

	badFilters := []string{
		``, `null`, `[]`, `{}`, `{"a": 1} trailing`, `{"$unknown": 1}`, `{"$eq": 1}`,
		`{"$and": []}`, `{"$or": []}`, `{"$and": {"a": 1}}`, `{"$or": ["not-obj"]}`,
		`{"$and": [{}]}`, `{"a": {}}`, `{"a": {"$regex": "foo"}}`, `{"a": {"nested_key": 1}}`,
		`{"a": [1, 2]}`, `{"a": {"$in": "not-array"}}`, `{"a": {"$nin": 123}}`, `{"a": {"$in": [{}]}}`,
		`{"a": {"$startsWith": 123}}`, `{"a": {"$gt": true}}`, `{"a": {"$lte": null}}`,
		`{"a": {"$eq": [1]}}`, `{"": "empty-key"}`, "{\"bad\\u0000key\": 1}",
	}
	for _, raw := range badFilters {
		if _, err := CompileFilter(json.RawMessage(raw), nil); !errors.Is(err, ErrValidation) {
			t.Errorf("CompileFilter(%s) err = %v, want ErrValidation", raw, err)
		}
	}
}
