package actions

import (
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/notifications"
)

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
