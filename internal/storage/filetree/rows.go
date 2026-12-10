package filetree

import (
	"context"
	"errors"
	"strings"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

const bucketSelectColumns = `
	id, name, storage_type, owner_id, anonymous_access, cors_rules,
	versioning_status, object_lock_enabled, object_lock_default_mode,
	object_lock_default_days, object_lock_default_years, default_sse_algorithm,
	public_access_block_config, website_config, notification_config, ownership_controls, tags_json,
	lifecycle_json, max_bytes, max_objects, logical_bytes, object_count, dirty_scan,
	created_at, updated_at
`

func selectBucketByID(ctx context.Context, id int64) (storage.Bucket, error) {
	row, err := db.SelectOne[sqlitecommon.BucketRow](ctx, `
		SELECT `+bucketSelectColumns+`
		FROM buckets
		WHERE id = ?`, id)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.Bucket{}, storage.ErrNoSuchBucket
		}
		return storage.Bucket{}, err
	}
	return row.ToBucket()
}

type objectRow struct {
	ID                      int64      `db:"id"`
	BucketID                int64      `db:"bucket_id"`
	Key                     string     `db:"key"`
	VersionID               string     `db:"version_id"`
	IsLatest                bool       `db:"is_latest"`
	IsDeleteMarker          bool       `db:"is_delete_marker"`
	NoncurrentSince         *time.Time `db:"noncurrent_since"`
	Size                    int64      `db:"size"`
	ETag                    string     `db:"etag"`
	SHA256                  *string    `db:"sha256"`
	ContentType             string     `db:"content_type"`
	CacheControl            *string    `db:"cache_control"`
	ContentDisposition      *string    `db:"content_disposition"`
	ContentEncoding         *string    `db:"content_encoding"`
	ContentLanguage         *string    `db:"content_language"`
	ExpiresAtHTTP           *string    `db:"expires_at_http"`
	UserMetadata            string     `db:"user_metadata"`
	TagsJSON                string     `db:"tags_json"`
	FileMtimeNs             *int64     `db:"file_mtime_ns"`
	CorruptedAt             *time.Time `db:"corrupted_at"`
	LastVerifiedAt          *time.Time `db:"last_verified_at"`
	ChecksumAlgorithm       *string    `db:"checksum_algorithm"`
	ChecksumType            *string    `db:"checksum_type"`
	ChecksumValue           *string    `db:"checksum_value"`
	WebsiteRedirectLocation string     `db:"website_redirect_location"`
	CreatedAt               time.Time  `db:"created_at"`
	UpdatedAt               time.Time  `db:"updated_at"`
}

func (r objectRow) toStorage() (storage.Object, error) {
	meta, err := sqlitecommon.DecodeUserMetadata(r.UserMetadata)
	if err != nil {
		return storage.Object{}, err
	}
	tags, err := storage.DecodeTagsJSON(r.TagsJSON)
	if err != nil {
		return storage.Object{}, err
	}
	return storage.Object{
		ID:                 r.ID,
		BucketID:           r.BucketID,
		Key:                r.Key,
		VersionID:          r.VersionID,
		IsLatest:           r.IsLatest,
		IsDeleteMarker:     r.IsDeleteMarker,
		NoncurrentSince:    r.NoncurrentSince,
		Size:               r.Size,
		ETag:               r.ETag,
		SHA256:             r.SHA256,
		ContentType:        r.ContentType,
		CacheControl:       sqlitecommon.DerefString(r.CacheControl),
		ContentDisposition: sqlitecommon.DerefString(r.ContentDisposition),
		ContentEncoding:    sqlitecommon.DerefString(r.ContentEncoding),
		ContentLanguage:    sqlitecommon.DerefString(r.ContentLanguage),
		Expires:            sqlitecommon.DerefString(r.ExpiresAtHTTP),
		UserMetadata:       meta,
		TagCount:           len(tags),
		FileMtimeNs:        r.FileMtimeNs,
		CorruptedAt:        r.CorruptedAt,
		LastVerifiedAt:     r.LastVerifiedAt,
		Checksum: storage.ChecksumValues{
			Algorithm: storage.ChecksumAlgorithm(sqlitecommon.DerefString(r.ChecksumAlgorithm)),
			Type:      storage.ChecksumType(sqlitecommon.DerefString(r.ChecksumType)),
			Value:     sqlitecommon.DerefString(r.ChecksumValue),
		},
		WebsiteRedirectLocation: r.WebsiteRedirectLocation,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
	}, nil
}

const objectSelectColumns = `id, bucket_id, key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, sha256,
		       content_type, cache_control, content_disposition, content_encoding, content_language, expires_at_http,
		       user_metadata, tags_json, file_mtime_ns, corrupted_at,
		       last_verified_at, checksum_algorithm, checksum_type, checksum_value, website_redirect_location, created_at, updated_at`

func selectObject(ctx context.Context, bucketID int64, key string) (storage.Object, error) {
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = ? AND key = ? AND version_id = 'null'`, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.Object{}, storage.ErrNoSuchKey
		}
		return storage.Object{}, err
	}
	return row.toStorage()
}

func selectObjectTagsJSONByID(ctx context.Context, id int64) (string, error) {
	raw, err := db.SelectOne[string](ctx, "SELECT tags_json FROM objects WHERE id = ?", id)
	if err != nil {
		if db.IsNotFound(err) {
			return "{}", storage.ErrNoSuchKey
		}
		return "", err
	}
	return raw, nil
}

func selectObjectOptional(ctx context.Context, bucketID int64, key string) (*storage.Object, error) {
	obj, err := selectObject(ctx, bucketID, key)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchKey) {
			return nil, nil
		}
		return nil, err
	}
	return &obj, nil
}

func selectObjectPage(ctx context.Context, bucketID int64, prefix, afterKey string, limit int) ([]objectRow, error) {
	var args []any
	var sb strings.Builder
	sb.WriteString(`
		SELECT ` + objectSelectColumns + `
		FROM objects
		WHERE bucket_id = ? AND is_latest = 1 AND is_delete_marker = 0`)
	args = append(args, bucketID)

	if prefix != "" {
		sb.WriteString(" AND key >= ? COLLATE BINARY")
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			sb.WriteString(" AND key < ? COLLATE BINARY")
			args = append(args, upper)
		}
	}
	if afterKey != "" {
		sb.WriteString(" AND key > ? COLLATE BINARY")
		args = append(args, afterKey)
	}
	sb.WriteString(" ORDER BY key COLLATE BINARY ASC LIMIT ?")
	args = append(args, limit)

	return db.Select[objectRow](ctx, sb.String(), args...)
}

type uploadRow struct {
	ID                      int64     `db:"id"`
	UploadID                string    `db:"upload_id"`
	BucketID                int64     `db:"bucket_id"`
	Key                     string    `db:"key"`
	ContentType             string    `db:"content_type"`
	CacheControl            *string   `db:"cache_control"`
	ContentDisposition      *string   `db:"content_disposition"`
	ContentEncoding         *string   `db:"content_encoding"`
	ContentLanguage         *string   `db:"content_language"`
	ExpiresAtHTTP           *string   `db:"expires_at_http"`
	UserMetadata            string    `db:"user_metadata"`
	TagsJSON                string    `db:"tags_json"`
	ChecksumAlgorithm       *string   `db:"checksum_algorithm"`
	ChecksumType            *string   `db:"checksum_type"`
	WebsiteRedirectLocation string    `db:"website_redirect_location"`
	StagedBytes             int64     `db:"staged_bytes"`
	ExpiresAt               time.Time `db:"expires_at"`
	CreatedAt               time.Time `db:"created_at"`
	UpdatedAt               time.Time `db:"updated_at"`
}

func (r uploadRow) toStorage(bucketName string) (storage.MultipartUpload, error) {
	meta, err := sqlitecommon.DecodeUserMetadata(r.UserMetadata)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	tags, err := storage.DecodeTagsJSON(r.TagsJSON)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	return storage.MultipartUpload{
		ID:                      r.ID,
		UploadID:                r.UploadID,
		BucketID:                r.BucketID,
		Bucket:                  bucketName,
		Key:                     r.Key,
		ContentType:             r.ContentType,
		CacheControl:            sqlitecommon.DerefString(r.CacheControl),
		ContentDisposition:      sqlitecommon.DerefString(r.ContentDisposition),
		ContentEncoding:         sqlitecommon.DerefString(r.ContentEncoding),
		ContentLanguage:         sqlitecommon.DerefString(r.ContentLanguage),
		Expires:                 sqlitecommon.DerefString(r.ExpiresAtHTTP),
		UserMetadata:            meta,
		Tags:                    tags,
		ChecksumAlgorithm:       storage.ChecksumAlgorithm(sqlitecommon.DerefString(r.ChecksumAlgorithm)),
		ChecksumType:            storage.ChecksumType(sqlitecommon.DerefString(r.ChecksumType)),
		WebsiteRedirectLocation: r.WebsiteRedirectLocation,
		StagedBytes:             r.StagedBytes,
		ExpiresAt:               r.ExpiresAt,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
	}, nil
}

const uploadSelectColumns = `id, upload_id, bucket_id, key, content_type, cache_control, content_disposition, content_encoding, content_language, expires_at_http, user_metadata, tags_json,
		       checksum_algorithm, checksum_type, website_redirect_location, staged_bytes, expires_at, created_at, updated_at`

func selectUploadForAbort(ctx context.Context, bucketID int64, key, uploadID string) (storage.MultipartUpload, error) {
	row, err := db.SelectOne[uploadRow](ctx, `
		SELECT `+uploadSelectColumns+`
		FROM multipart_uploads
		WHERE upload_id = ? AND bucket_id = ? AND key = ?`, uploadID, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.MultipartUpload{}, storage.ErrNoSuchUpload
		}
		return storage.MultipartUpload{}, err
	}
	return row.toStorage("")
}

func selectUpload(ctx context.Context, bucketID int64, key, uploadID string) (storage.MultipartUpload, error) {
	up, err := selectUploadForAbort(ctx, bucketID, key, uploadID)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if !up.ExpiresAt.IsZero() && !nowUTC(ctx).Before(up.ExpiresAt) {
		return storage.MultipartUpload{}, storage.ErrNoSuchUpload
	}
	return up, nil
}

func selectUploadPage(ctx context.Context, bucketID int64, prefix, keyMarker, uploadIDMarker string, limit int, includeExpired bool) ([]uploadRow, error) {
	var args []any
	var sb strings.Builder
	sb.WriteString(`
		SELECT ` + uploadSelectColumns + `
		FROM multipart_uploads
		WHERE bucket_id = ?`)
	args = append(args, bucketID)
	if !includeExpired {
		sb.WriteString(" AND expires_at > ?")
		args = append(args, nowUTC(ctx))
	}

	if prefix != "" {
		sb.WriteString(" AND key >= ? COLLATE BINARY")
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			sb.WriteString(" AND key < ? COLLATE BINARY")
			args = append(args, upper)
		}
	}
	if keyMarker != "" && uploadIDMarker != "" {
		sb.WriteString(" AND (key > ? COLLATE BINARY OR (key = ? COLLATE BINARY AND upload_id > ?))")
		args = append(args, keyMarker, keyMarker, uploadIDMarker)
	} else if keyMarker != "" {
		sb.WriteString(" AND key > ? COLLATE BINARY")
		args = append(args, keyMarker)
	}
	sb.WriteString(" ORDER BY key COLLATE BINARY ASC, upload_id ASC LIMIT ?")
	args = append(args, limit)

	return db.Select[uploadRow](ctx, sb.String(), args...)
}

type partRow struct {
	ID                int64     `db:"id"`
	MultipartUploadID int64     `db:"multipart_upload_id"`
	PartNumber        int       `db:"part_number"`
	Size              int64     `db:"size"`
	ETag              string    `db:"etag"`
	BlobID            *int64    `db:"blob_id"`
	BlobOffset        int64     `db:"blob_offset"`
	ChecksumValue     *string   `db:"checksum_value"`
	CreatedAt         time.Time `db:"created_at"`
	UpdatedAt         time.Time `db:"updated_at"`
}

func (r partRow) toStorage() storage.MultipartPart {
	return storage.MultipartPart{
		ID:                r.ID,
		MultipartUploadID: r.MultipartUploadID,
		PartNumber:        r.PartNumber,
		Size:              r.Size,
		ETag:              r.ETag,
		BlobID:            r.BlobID,
		BlobOffset:        r.BlobOffset,
		Checksum: storage.ChecksumValues{
			Value: sqlitecommon.DerefString(r.ChecksumValue),
		},
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}
}

func selectPart(ctx context.Context, uploadRowID int64, partNumber int) (storage.MultipartPart, error) {
	row, err := db.SelectOne[partRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ? AND part_number = ?`, uploadRowID, partNumber)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.MultipartPart{}, storage.ErrInvalidPart
		}
		return storage.MultipartPart{}, err
	}
	return row.toStorage(), nil
}

func selectPartOptional(ctx context.Context, uploadRowID int64, partNumber int) (*storage.MultipartPart, error) {
	p, err := selectPart(ctx, uploadRowID, partNumber)
	if err != nil {
		if errors.Is(err, storage.ErrInvalidPart) {
			return nil, nil
		}
		return nil, err
	}
	return &p, nil
}

func selectAllParts(ctx context.Context, uploadRowID int64) ([]storage.MultipartPart, error) {
	rows, err := db.Select[partRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ?
		ORDER BY part_number ASC`, uploadRowID)
	if err != nil {
		return nil, err
	}
	out := make([]storage.MultipartPart, len(rows))
	for i, r := range rows {
		out[i] = r.toStorage()
	}
	return out, nil
}
