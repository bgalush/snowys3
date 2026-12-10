package actions

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestNewPageSerializesEmptySliceNeverNull(t *testing.T) {
	page := NewPage[string](nil, "")
	raw, err := json.Marshal(page)
	if err != nil {
		t.Fatalf("marshal empty page: %v", err)
	}
	if string(raw) != `{"items":[]}` {
		t.Fatalf("empty page JSON = %s, want {\"items\":[]}", string(raw))
	}

	pageWithCursor := NewPage([]string{"a", "b"}, "tok123")
	raw2, err := json.Marshal(pageWithCursor)
	if err != nil {
		t.Fatalf("marshal page with cursor: %v", err)
	}
	if string(raw2) != `{"items":["a","b"],"next_cursor":"tok123"}` {
		t.Fatalf("pageWithCursor JSON = %s", string(raw2))
	}
}

func TestParsePageQueryLimitsAndCursors(t *testing.T) {
	// Default limit when omitted.
	q, err := parsePageQuery(ExtractPageQuery(url.Values{}), "users")
	if err != nil {
		t.Fatalf("default parsePageQuery: %v", err)
	}
	if q.Limit != DefaultPageLimit || q.HasCursor {
		t.Fatalf("got %+v, want Limit=%d HasCursor=false", q, DefaultPageLimit)
	}

	// Valid limit + resource-matched cursor.
	cur := encodeCursor(pageCursor{R: "users", K: "alice"})
	q, err = parsePageQuery(ExtractPageQuery(url.Values{
		"limit":  {"25"},
		"cursor": {cur},
	}), "users")
	if err != nil {
		t.Fatalf("valid parsePageQuery: %v", err)
	}
	if q.Limit != 25 || !q.HasCursor || q.Cursor.K != "alice" {
		t.Fatalf("got %+v", q)
	}

	// Cross-resource cursor rejected.
	if _, err := parsePageQuery(ExtractPageQuery(url.Values{"cursor": {cur}}), "buckets"); err == nil {
		t.Fatal("expected cross-resource cursor to fail")
	}

	// Invalid limits rejected.
	for _, bad := range []url.Values{
		{"limit": {"0"}},
		{"limit": {"-5"}},
		{"limit": {"1001"}},
		{"limit": {"abc"}},
		{"limit": {"10", "20"}},
	} {
		if _, err := parsePageQuery(ExtractPageQuery(bad), "users"); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}

	// Invalid cursors rejected.
	for _, bad := range []url.Values{
		{"cursor": {"not-base64!!!"}},
		{"cursor": {strings.Repeat("a", maxCursorBytes+1)}},
		{"cursor": {cur, cur}},
	} {
		if _, err := parsePageQuery(ExtractPageQuery(bad), "users"); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}

func TestPaginateOrderedSliceTraversal(t *testing.T) {
	items := []string{"a", "b", "c", "d", "e"}
	var collected []string
	cursor := ""
	pages := 0

	for {
		pages++
		if pages > 10 {
			t.Fatal("infinite pagination loop")
		}
		pq := PageQuery{LimitVals: []string{"2"}}
		if cursor != "" {
			pq.CursorVals = []string{cursor}
		}
		parsed, err := parsePageQuery(pq, "items")
		if err != nil {
			t.Fatalf("parsePageQuery page %d: %v", pages, err)
		}
		page := paginateOrderedSlice(
			items,
			parsed.Limit,
			parsed.HasCursor,
			func(s string) bool { return s > parsed.Cursor.K },
			func(s string) pageCursor { return pageCursor{R: "items", K: s} },
		)
		collected = append(collected, page.Items...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}

	if pages != 3 {
		t.Fatalf("pages = %d, want 3", pages)
	}
	if strings.Join(collected, ",") != "a,b,c,d,e" {
		t.Fatalf("collected = %v, want [a b c d e]", collected)
	}
}
