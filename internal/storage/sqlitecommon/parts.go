package sqlitecommon

import (
	"context"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
)

// ObjectPartsInsertBatch is the chunk size for batched SQLite inserts into `object_parts`
// (keeping SQLite parameter counts well below the 999/32766 bind variable limit).
const ObjectPartsInsertBatch = 100

// ObjectPartRow is the canonical SQLite row projection for `object_parts`.
type ObjectPartRow struct {
	PartNumber    int     `db:"part_number"`
	ByteOffset    int64   `db:"byte_offset"`
	Size          int64   `db:"size"`
	ETag          string  `db:"etag"`
	ChecksumValue *string `db:"checksum_value"`
}

// ToStorageObjectPart converts an ObjectPartRow into a domain storage.ObjectPart.
func (r ObjectPartRow) ToStorageObjectPart() storage.ObjectPart {
	return storage.ObjectPart{
		PartNumber:    r.PartNumber,
		ByteOffset:    r.ByteOffset,
		Size:          r.Size,
		ETag:          r.ETag,
		ChecksumValue: DerefString(r.ChecksumValue),
	}
}

// SelectObjectParts returns all completed multipart parts for objectID ordered by part_number ASC.
func SelectObjectParts(ctx context.Context, objectID int64) ([]storage.ObjectPart, error) {
	rows, err := db.Select[ObjectPartRow](ctx, `
		SELECT part_number, byte_offset, size, etag, checksum_value
		FROM object_parts
		WHERE object_id = ?
		ORDER BY part_number ASC
	`, objectID)
	if err != nil {
		return nil, err
	}
	out := make([]storage.ObjectPart, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.ToStorageObjectPart())
	}
	return out, nil
}

// SelectObjectPartsPage returns up to limit parts for objectID strictly after marker.
func SelectObjectPartsPage(ctx context.Context, objectID int64, marker, limit int) ([]storage.ObjectPart, error) {
	rows, err := db.Select[ObjectPartRow](ctx, `
		SELECT part_number, byte_offset, size, etag, checksum_value
		FROM object_parts
		WHERE object_id = ? AND part_number > ?
		ORDER BY part_number ASC
		LIMIT ?
	`, objectID, marker, limit)
	if err != nil {
		return nil, err
	}
	out := make([]storage.ObjectPart, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.ToStorageObjectPart())
	}
	return out, nil
}

// CountObjectParts returns the number of rows in `object_parts` for objectID.
func CountObjectParts(ctx context.Context, objectID int64) (int, error) {
	return db.SelectOne[int](ctx, "SELECT COUNT(*) FROM object_parts WHERE object_id = ?", objectID)
}

// InsertObjectPartsBatched inserts `object_parts` rows in bounded batches.
func InsertObjectPartsBatched(ctx context.Context, rows []db.Values) error {
	for start := 0; start < len(rows); start += ObjectPartsInsertBatch {
		end := min(start+ObjectPartsInsertBatch, len(rows))
		if err := db.Table("object_parts").Insert(ctx, rows[start:end]...); err != nil {
			return err
		}
	}
	return nil
}

// InsertObjectPartsFromSlice inserts a slice of storage.ObjectPart for objectID in bounded batches.
func InsertObjectPartsFromSlice(ctx context.Context, objectID int64, parts []storage.ObjectPart) error {
	if len(parts) == 0 {
		return nil
	}
	rows := make([]db.Values, 0, len(parts))
	for _, p := range parts {
		rows = append(rows, db.Values{
			"object_id":      objectID,
			"part_number":    p.PartNumber,
			"byte_offset":    p.ByteOffset,
			"size":           p.Size,
			"etag":           p.ETag,
			"checksum_value": OptionalStringPtr(p.ChecksumValue),
		})
	}
	return InsertObjectPartsBatched(ctx, rows)
}
