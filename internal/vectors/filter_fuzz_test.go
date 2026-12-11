package vectors

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
)

func execCompiledFilter(t *testing.T, db *sql.DB, cf *CompiledFilter) {
	t.Helper()
	if strings.ContainsAny(cf.SQL, ";") || strings.Contains(cf.SQL, "--") || strings.Contains(cf.SQL, "/*") {
		t.Fatalf("compiled SQL contains forbidden syntax: %s", cf.SQL)
	}
	//nolint:gosec // G201: fuzz target executes compiled parameterized SQL against in-memory SQLite
	rows, err := db.QueryContext(context.Background(), "SELECT key FROM items WHERE "+cf.SQL, cf.Args...)
	if err != nil {
		t.Fatalf("SQLite rejected compiled filter SQL=%q args=%v: %v", cf.SQL, cf.Args, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatalf("scan: %v", err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err: %v", err)
	}
}

func FuzzCompileFilter(f *testing.F) {
	seeds := []struct {
		rawJSON string
		key     string
		val     string
	}{
		{`{"cat":"tax"}`, "cat", "tax"},
		{`{"$and":[{"year":{"$gte":2025}},{"approved":true},{"path":{"$startsWith":"2026/"}}]}`, "a') OR 1=1 --", `' OR '1'='1`},
		{`{"$or":[{"k":{"$in":[1,"a",true,null]}},{"k":{"$nin":[]}}]}`, `has"quote`, `has\slash`},
		{`{"nested":{"$ne":false}}`, "a.b[0]", "%;DROP TABLE items;--"},
		{`{"$and":[{"$or":[{"x":{"$lt":10}},{"x":{"$gt":"abc"}}]}]}`, "html<tag>", "val\nnewline"},
		{`{}`, "", ""},
		{`{"$unknown":1}`, "bad\x00key", "x"},
	}
	for _, s := range seeds {
		f.Add([]byte(s.rawJSON), s.key, s.val)
	}

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		f.Fatalf("sql.Open: %v", err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE items (key TEXT PRIMARY KEY, metadata_json TEXT NOT NULL)`); err != nil {
		f.Fatalf("create items: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO items (key, metadata_json) VALUES ('k1', '{"cat":"tax","year":2026,"approved":true,"path":"2026/a"}')`); err != nil {
		f.Fatalf("seed item: %v", err)
	}

	f.Fuzz(func(t *testing.T, rawJSON []byte, rawKey, rawVal string) {
		if len(rawJSON) > 16*1024 {
			rawJSON = rawJSON[:16*1024]
		}
		if len(rawKey) > 256 {
			rawKey = rawKey[:256]
		}
		if len(rawVal) > 256 {
			rawVal = rawVal[:256]
		}

		// 1. Arbitrary untrusted JSON must never panic and any compiled SQL must run cleanly on SQLite.
		if cf, err := CompileFilter(json.RawMessage(rawJSON), []string{"blocked_key"}); err == nil {
			execCompiledFilter(t, db, cf)
		}

		// 2. User-controlled keys and values embedded in structured filters must NEVER appear unparameterized in cf.SQL.
		const (
			keySentinel = "snowy_fuzz_key_"
			valSentinel = "snowy_fuzz_val_"
		)
		structured, err := json.Marshal(map[string]any{
			"$or": []any{
				map[string]any{keySentinel + rawKey: map[string]any{"$eq": valSentinel + rawVal}},
				map[string]any{keySentinel + rawKey: map[string]any{"$startsWith": valSentinel + rawVal}},
			},
		})
		if err != nil {
			return
		}
		if cf, err := CompileFilter(structured, nil); err == nil {
			if strings.Contains(cf.SQL, keySentinel) || strings.Contains(cf.SQL, valSentinel) {
				t.Fatalf("user string leaked unparameterized into cf.SQL: %s", cf.SQL)
			}
			execCompiledFilter(t, db, cf)
		}
	})
}
