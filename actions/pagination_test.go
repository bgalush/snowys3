package actions

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/notifications"
)

func TestNewPageSerializesEmptySliceNeverNull(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

	// Cross-scope cursor rejected (same resource, different parent scope).
	scopedCur := encodeCursor(pageCursor{R: "bucket_grants", S: "bucket-a", K: "alice", I: 1})
	if _, err := parseScopedPageQuery(ExtractPageQuery(url.Values{"cursor": {scopedCur}}), "bucket_grants", "bucket-a"); err != nil {
		t.Fatalf("matching scope cursor rejected: %v", err)
	}
	if _, err := parseScopedPageQuery(ExtractPageQuery(url.Values{"cursor": {scopedCur}}), "bucket_grants", "bucket-b"); err == nil {
		t.Fatal("expected cross-scope cursor to fail")
	}

	// Invalid limits rejected (including present-but-empty ?limit=).
	for _, bad := range []url.Values{
		{"limit": {""}},
		{"limit": {"   "}},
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

	// Invalid cursors rejected (including present-but-empty ?cursor=).
	for _, bad := range []url.Values{
		{"cursor": {""}},
		{"cursor": {"   "}},
		{"cursor": {"not-base64!!!"}},
		{"cursor": {strings.Repeat("a", maxCursorBytes+1)}},
		{"cursor": {cur, cur}},
	} {
		if _, err := parsePageQuery(ExtractPageQuery(bad), "users"); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}

func TestBackupDeletedCursorFallbackHonorsNumericSeqOrder(t *testing.T) {
	t.Parallel()
	ts := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	// Same-second backups sorted by (CreatedAt desc, seq desc, name desc): seq 10 > seq 2 > seq 1 > seq 0.
	// Note lexical order would wrongly place "-10" < "-2".
	remaining := []backups.BackupInfo{
		{Name: "snowy-20261210T040000Z-10.sqlite", CreatedAt: ts},
		// Assume snowy-20261210T040000Z-3.sqlite (seq=3) was deleted between pages!
		{Name: "snowy-20261210T040000Z-2.sqlite", CreatedAt: ts},
		{Name: "snowy-20261210T040000Z-1.sqlite", CreatedAt: ts},
		{Name: "snowy-20261210T040000Z.sqlite", CreatedAt: ts},
	}
	deletedCursor := pageCursor{
		R: "backups",
		K: "snowy-20261210T040000Z-3.sqlite",
		I: 3,
		T: ts.UnixNano(),
	}
	page := paginateByKeyOrFallback(
		remaining,
		2,
		true,
		func(b backups.BackupInfo) bool { return b.Name == deletedCursor.K },
		func(b backups.BackupInfo) bool {
			bts := b.CreatedAt.UTC().UnixNano()
			if bts != deletedCursor.T {
				return bts < deletedCursor.T
			}
			seq := int64(backups.ParseSnapshotSeq(b.Name))
			if seq != deletedCursor.I {
				return seq < deletedCursor.I
			}
			return b.Name < deletedCursor.K
		},
		func(b backups.BackupInfo) pageCursor {
			return pageCursor{R: "backups", K: b.Name, I: int64(backups.ParseSnapshotSeq(b.Name)), T: b.CreatedAt.UTC().UnixNano()}
		},
	)
	if len(page.Items) != 2 || page.Items[0].Name != "snowy-20261210T040000Z-2.sqlite" || page.Items[1].Name != "snowy-20261210T040000Z-1.sqlite" {
		t.Fatalf("unexpected fallback page: %+v", page.Items)
	}
}

func TestDeliveryEvictedCursorFallbackHonorsMonotonicSeq(t *testing.T) {
	t.Parallel()
	ts := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	// Deliveries ordered newest-first by Seq DESC (all sharing identical CreatedAt).
	ring := []notifications.DeliveryRecord{
		{DeliveryID: "d5", Seq: 5, CreatedAt: ts},
		{DeliveryID: "d4", Seq: 4, CreatedAt: ts},
		// Assume d3 (Seq=3) is gone or we resume after Seq=3:
		{DeliveryID: "d2", Seq: 2, CreatedAt: ts},
		{DeliveryID: "d1", Seq: 1, CreatedAt: ts},
	}
	evictedCursor := pageCursor{R: "webhook_deliveries", S: "hook", K: "d3", I: 3, T: ts.UnixNano()}
	page := paginateByKeyOrFallback(
		ring,
		10,
		true,
		func(d notifications.DeliveryRecord) bool { return d.DeliveryID == evictedCursor.K },
		func(d notifications.DeliveryRecord) bool { return d.Seq < evictedCursor.I },
		func(d notifications.DeliveryRecord) pageCursor {
			return pageCursor{R: "webhook_deliveries", S: "hook", K: d.DeliveryID, I: d.Seq, T: d.CreatedAt.UTC().UnixNano()}
		},
	)
	if len(page.Items) != 2 || page.Items[0].DeliveryID != "d2" || page.Items[1].DeliveryID != "d1" {
		t.Fatalf("unexpected delivery fallback page: %+v", page.Items)
	}
}

func TestPaginateOrderedSliceTraversal(t *testing.T) {
	t.Parallel()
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
