package sqlitecommon

import (
	"context"
	"maps"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
)

// ObjectTagRow holds the minimal SQLite columns needed for object tagging and lock checks.
type ObjectTagRow struct {
	ID              int64      `db:"id"`
	VersionID       string     `db:"version_id"`
	IsLatest        bool       `db:"is_latest"`
	IsDeleteMarker  bool       `db:"is_delete_marker"`
	TagsJSON        string     `db:"tags_json"`
	RetentionMode   *string    `db:"retention_mode"`
	RetainUntilDate *time.Time `db:"retain_until_date"`
	LegalHoldStatus *string    `db:"legal_hold_status"`
	UpdatedAt       time.Time  `db:"updated_at"`
}

// SelectObjectRowForSubresource resolves the target object version row for object subresource
// operations (tagging, retention, legal hold), returning *storage.DeleteMarkerError with
// MethodNotAllowed=true when the resolved row is a delete marker.
func SelectObjectRowForSubresource(ctx context.Context, bucketID int64, key, versionID string) (ObjectTagRow, error) {
	var (
		row ObjectTagRow
		err error
	)
	if versionID != "" {
		row, err = db.SelectOne[ObjectTagRow](ctx, `
			SELECT id, version_id, is_latest, is_delete_marker, tags_json,
			       retention_mode, retain_until_date, legal_hold_status, updated_at
			FROM objects
			WHERE bucket_id = ? AND key = ? AND version_id = ?
		`, bucketID, key, versionID)
		if err != nil {
			if db.IsNotFound(err) {
				return ObjectTagRow{}, storage.ErrNoSuchVersion
			}
			return ObjectTagRow{}, err
		}
	} else {
		row, err = db.SelectOne[ObjectTagRow](ctx, `
			SELECT id, version_id, is_latest, is_delete_marker, tags_json,
			       retention_mode, retain_until_date, legal_hold_status, updated_at
			FROM objects
			WHERE bucket_id = ? AND key = ? AND is_latest = 1
		`, bucketID, key)
		if err != nil {
			if db.IsNotFound(err) {
				return ObjectTagRow{}, storage.ErrNoSuchKey
			}
			return ObjectTagRow{}, err
		}
	}
	if row.IsDeleteMarker {
		return ObjectTagRow{}, &storage.DeleteMarkerError{
			VersionID:        row.VersionID,
			LastModified:     row.UpdatedAt,
			IsLatest:         row.IsLatest,
			MethodNotAllowed: true,
		}
	}
	return row, nil
}

// GetObjectTagging reads tags for an object version in SQLite for bucketKind.
func GetObjectTagging(ctx context.Context, bucketKind storage.StorageType, bucketName, key, versionID string) (storage.ObjectTaggingOutput, error) {
	bucket, err := SelectBucketByNameAndKind(ctx, bucketName, bucketKind)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	row, err := SelectObjectRowForSubresource(ctx, bucket.ID, key, versionID)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	tags, err := storage.DecodeTagsJSON(row.TagsJSON)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return storage.ObjectTaggingOutput{
		VersionID: row.VersionID,
		Tags:      tags,
	}, nil
}

// PutObjectTagging replaces tags for an object version in SQLite without modifying LastModified.
func PutObjectTagging(ctx context.Context, gate *sqlitex.WriterGate, bucketKind storage.StorageType, bucketName, key, versionID string, tags map[string]string) (storage.ObjectTaggingOutput, error) {
	if err := storage.ValidateObjectTags(tags); err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(tags)
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	resolvedVID, err := sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (string, error) {
		bucket, err := SelectBucketByNameAndKind(txCtx, bucketName, bucketKind)
		if err != nil {
			return "", err
		}
		row, err := SelectObjectRowForSubresource(txCtx, bucket.ID, key, versionID)
		if err != nil {
			return "", err
		}
		if _, err := db.Exec(txCtx, "UPDATE objects SET tags_json = ? WHERE id = ?", tagsJSON, row.ID); err != nil {
			return "", err
		}
		return row.VersionID, nil
	})
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	outTags := map[string]string{}
	if len(tags) > 0 {
		outTags = maps.Clone(tags)
	}
	return storage.ObjectTaggingOutput{
		VersionID: resolvedVID,
		Tags:      outTags,
	}, nil
}

// DeleteObjectTagging clears tags for an object version in SQLite without modifying LastModified.
func DeleteObjectTagging(ctx context.Context, gate *sqlitex.WriterGate, bucketKind storage.StorageType, bucketName, key, versionID string) (storage.ObjectTaggingOutput, error) {
	resolvedVID, err := sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (string, error) {
		bucket, err := SelectBucketByNameAndKind(txCtx, bucketName, bucketKind)
		if err != nil {
			return "", err
		}
		row, err := SelectObjectRowForSubresource(txCtx, bucket.ID, key, versionID)
		if err != nil {
			return "", err
		}
		if _, err := db.Exec(txCtx, "UPDATE objects SET tags_json = '{}' WHERE id = ?", row.ID); err != nil {
			return "", err
		}
		return row.VersionID, nil
	})
	if err != nil {
		return storage.ObjectTaggingOutput{}, err
	}
	return storage.ObjectTaggingOutput{
		VersionID: resolvedVID,
		Tags:      map[string]string{},
	}, nil
}
