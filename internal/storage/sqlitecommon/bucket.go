package sqlitecommon

import (
	"context"
	"fmt"

	"github.com/bgalush/snowys3/internal/storage"
)

// BucketRow aliases storage.SQLiteBucketRow so all SQLite-backed storage backends
// share one canonical `buckets` row projection.
type BucketRow = storage.SQLiteBucketRow

// SelectBucketByID loads a bucket by ID and converts it into a domain storage.Bucket.
func SelectBucketByID(ctx context.Context, id int64) (storage.Bucket, error) {
	row, err := storage.SelectSQLiteBucketRowByID(ctx, id)
	if err != nil {
		return storage.Bucket{}, err
	}
	return row.ToBucket()
}

// SelectBucketByIDAndKind loads a bucket by ID and verifies its StorageType matches kind.
func SelectBucketByIDAndKind(ctx context.Context, id int64, kind storage.StorageType) (storage.Bucket, error) {
	bkt, err := SelectBucketByID(ctx, id)
	if err != nil {
		return storage.Bucket{}, err
	}
	if bkt.StorageType != kind {
		return storage.Bucket{}, fmt.Errorf("%w: bucket %q is %q, expected %s", storage.ErrConflict, bkt.Name, bkt.StorageType, kind)
	}
	return bkt, nil
}

// SelectBucketRowByNameAndKind loads a bucket row by name and verifies its StorageType matches kind.
func SelectBucketRowByNameAndKind(ctx context.Context, name string, kind storage.StorageType) (BucketRow, error) {
	return storage.SelectSQLiteBucketRowByNameAndKind(ctx, name, kind)
}

// SelectBucketByNameAndKind loads a bucket by name, verifies its StorageType matches kind,
// and converts it into a domain storage.Bucket.
func SelectBucketByNameAndKind(ctx context.Context, name string, kind storage.StorageType) (storage.Bucket, error) {
	row, err := storage.SelectSQLiteBucketRowByNameAndKind(ctx, name, kind)
	if err != nil {
		return storage.Bucket{}, err
	}
	return row.ToBucket()
}

// ListBucketsByKind lists all SQLite buckets for a specific storage kind ordered by name ASC.
func ListBucketsByKind(ctx context.Context, kind storage.StorageType) ([]storage.Bucket, error) {
	rows, err := storage.ListSQLiteBucketRows(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]storage.Bucket, 0, len(rows))
	for _, r := range rows {
		if storage.StorageType(r.StorageType) != kind {
			continue
		}
		bkt, err := r.ToBucket()
		if err != nil {
			return nil, err
		}
		out = append(out, bkt)
	}
	return out, nil
}
