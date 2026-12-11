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
		{
			name:   "implicit string equality",
			filter: `{"cat": "tax"}`,
			want:   []string{"d1", "d2"},
		},
		{
			name:   "explicit $eq string",
			filter: `{"cat": {"$eq": "legal"}}`,
			want:   []string{"d3", "d4"},
		},
		{
			name:   "strict bool true excludes int 1 and string true",
			filter: `{"approved": true}`,
			want:   []string{"d1"},
		},
		{
			name:   "strict bool false excludes int 0 and missing",
			filter: `{"approved": false}`,
			want:   []string{"d3"},
		},
		{
			name:   "strict number excludes bool true and string 2026",
			filter: `{"approved": 1}`,
			want:   []string{"d2"},
		},
		{
			name:   "strict number 2026 excludes string 2026",
			filter: `{"year": 2026}`,
			want:   []string{"d1", "d3"},
		},
		{
			name:   "strict float matches int 1 as JSON number",
			filter: `{"score": 1.0}`,
			want:   []string{"d4"},
		},
		{
			name:   "explicit null equality excludes missing key",
			filter: `{"nullable": null}`,
			want:   []string{"d4"},
		},
		{
			name:   "$ne includes missing key and mismatched type",
			filter: `{"approved": {"$ne": true}}`,
			want:   []string{"d2", "d3", "d4", "d5", "d6"},
		},
		{
			name:   "$ne string includes missing key",
			filter: `{"cat": {"$ne": "tax"}}`,
			want:   []string{"d3", "d4", "d5", "d6"},
		},
		{
			name:   "$gt numeric excludes strings and missing",
			filter: `{"year": {"$gt": 2025}}`,
			want:   []string{"d1", "d3"},
		},
		{
			name:   "$gte and $lt multi-operator range",
			filter: `{"score": {"$gte": 0.5, "$lt": 1.0}}`,
			want:   []string{"d1", "d2"},
		},
		{
			name:   "$lte numeric",
			filter: `{"score": {"$lte": 0.5}}`,
			want:   []string{"d2", "d3"},
		},
		{
			name:   "$gt string comparison",
			filter: `{"tag": {"$gt": "alpha"}}`,
			want:   []string{"d2", "d3"},
		},
		{
			name:   "$in mixed types preserves strict typing",
			filter: `{"approved": {"$in": [true, 0]}}`,
			want:   []string{"d1", "d4"},
		},
		{
			name:   "$in empty matches nothing",
			filter: `{"cat": {"$in": []}}`,
			want:   nil,
		},
		{
			name:   "$nin excludes only matching JSON type and includes missing",
			filter: `{"approved": {"$nin": [true, "true"]}}`,
			want:   []string{"d2", "d3", "d4", "d6"},
		},
		{
			name:   "$nin empty matches all",
			filter: `{"cat": {"$nin": []}}`,
			want:   []string{"d1", "d2", "d3", "d4", "d5", "d6"},
		},
		{
			name:   "$startsWith exact prefix",
			filter: `{"path": {"$startsWith": "2026/"}}`,
			want:   []string{"d1", "d5"},
		},
		{
			name:   "$startsWith treats percent literally",
			filter: `{"path": {"$startsWith": "2026%"}}`,
			want:   []string{"d3"},
		},
		{
			name:   "$startsWith treats underscore literally",
			filter: `{"path": {"$startsWith": "2026_"}}`,
			want:   []string{"d2"},
		},
		{
			name:   "$startsWith is case-sensitive",
			filter: `{"path": {"$startsWith": "2026/TAX"}}`,
			want:   nil,
		},
		{
			name:   "$startsWith multibyte UTF-8",
			filter: `{"path": {"$startsWith": "2026/hé"}}`,
			want:   []string{"d5"},
		},
		{
			name:   "$and combining strict bool, string, and $startsWith",
			filter: `{"$and": [{"cat": "tax"}, {"approved": true}, {"path": {"$startsWith": "2026/"}}]}`,
			want:   []string{"d1"},
		},
		{
			name:   "$or with nested $and",
			filter: `{"$or": [{"$and": [{"cat": "tax"}, {"year": 2025}]}, {"nullable": null}]}`,
			want:   []string{"d2", "d4"},
		},
		{
			name:   "multi-key implicit AND",
			filter: `{"cat": "legal", "year": 2026}`,
			want:   []string{"d3"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalFilter(t, db, tc.filter, nil)
			if !slices.Equal(got, tc.want) {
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
		"a.b":       "dotted",
		`has"quote`: "quoted",
		`has\slash`: "slashed",
		"has space": "spaced",
		"arr[0]":    "bracketed",
		"html<tag>": "ltgt",
		injectKey:   injectVal,
	})
	meta2, _ := json.Marshal(map[string]any{
		"a.b":     "other",
		injectKey: "safe",
	})

	db := openFilterTestDB(t, map[string]string{
		"match": string(meta1),
		"other": string(meta2),
	})

	keysToCheck := []struct {
		key string
		val string
	}{
		{"a.b", "dotted"},
		{`has"quote`, "quoted"},
		{`has\slash`, "slashed"},
		{"has space", "spaced"},
		{"arr[0]", "bracketed"},
		{"html<tag>", "ltgt"},
		{injectKey, injectVal},
	}

	for _, tc := range keysToCheck {
		raw, err := json.Marshal(map[string]any{tc.key: tc.val})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		cf, err := CompileFilter(raw, nil)
		if err != nil {
			t.Fatalf("CompileFilter(%s): %v", raw, err)
		}
		// Ensure the user-supplied key/value never appear raw in the SQL text.
		if strings.Contains(cf.SQL, tc.key) || strings.Contains(cf.SQL, tc.val) {
			t.Fatalf("SQL contains unparameterized key or value: %s", cf.SQL)
		}
		got := evalFilter(t, db, string(raw), nil)
		if !slices.Equal(got, []string{"match"}) {
			t.Fatalf("key %q => %v, want [match]", tc.key, got)
		}
	}
}

func TestFilterValidationLimitsAndRejections(t *testing.T) {
	t.Parallel()

	t.Run("non_filterable_metadata_keys rejected top-level and nested", func(t *testing.T) {
		for _, raw := range []string{
			`{"raw_text": "hello"}`,
			`{"$and": [{"cat": "tax"}, {"$or": [{"raw_text": {"$startsWith": "hi"}}]}]}`,
		} {
			_, err := CompileFilter(json.RawMessage(raw), []string{"raw_text"})
			assertValidationField(t, err, "filter")
		}
	})

	t.Run("max predicates boundary 100 vs 101", func(t *testing.T) {
		build := func(n int) string {
			clauses := make([]string, n)
			for i := range n {
				clauses[i] = fmt.Sprintf(`{"k%d": %d}`, i, i)
			}
			return `{"$and": [` + strings.Join(clauses, ",") + `]}`
		}
		if _, err := CompileFilter(json.RawMessage(build(MaxFilterPredicates)), nil); err != nil {
			t.Fatalf("%d predicates should succeed, got %v", MaxFilterPredicates, err)
		}
		_, err := CompileFilter(json.RawMessage(build(MaxFilterPredicates+1)), nil)
		assertValidationField(t, err, "filter")
	})

	t.Run("max nesting depth boundary 8 vs 9", func(t *testing.T) {
		buildDepth := func(depth int) string {
			s := `{"k": 1}`
			for i := 1; i < depth; i++ {
				s = `{"$and": [` + s + `]}`
			}
			return s
		}
		if _, err := CompileFilter(json.RawMessage(buildDepth(MaxFilterDepth)), nil); err != nil {
			t.Fatalf("depth %d should succeed, got %v", MaxFilterDepth, err)
		}
		_, err := CompileFilter(json.RawMessage(buildDepth(MaxFilterDepth+1)), nil)
		assertValidationField(t, err, "filter")
	})

	t.Run("invalid syntax and unknown operators", func(t *testing.T) {
		badFilters := []string{
			``,
			`null`,
			`[]`,
			`{}`,
			`{"a": 1} trailing`,
			`{"$unknown": 1}`,
			`{"$eq": 1}`,
			`{"$and": []}`,
			`{"$or": []}`,
			`{"$and": {"a": 1}}`,
			`{"$or": ["not-obj"]}`,
			`{"$and": [{}]}`,
			`{"a": {}}`,
			`{"a": {"$regex": "foo"}}`,
			`{"a": {"nested_key": 1}}`,
			`{"a": [1, 2]}`,
			`{"a": {"$in": "not-array"}}`,
			`{"a": {"$nin": 123}}`,
			`{"a": {"$in": [{}]}}`,
			`{"a": {"$startsWith": 123}}`,
			`{"a": {"$gt": true}}`,
			`{"a": {"$lte": null}}`,
			`{"a": {"$eq": [1]}}`,
			`{"": "empty-key"}`,
			"{\"bad\\u0000key\": 1}",
		}
		for _, raw := range badFilters {
			_, err := CompileFilter(json.RawMessage(raw), nil)
			if !errors.Is(err, ErrValidation) {
				t.Errorf("CompileFilter(%s) err = %v, want ErrValidation", raw, err)
			}
		}
	})
}
