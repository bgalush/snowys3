package cas

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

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
	RetentionMode           *string    `db:"retention_mode"`
	RetainUntilDate         *time.Time `db:"retain_until_date"`
	LegalHoldStatus         *string    `db:"legal_hold_status"`
	SSEAlgorithm            *string    `db:"sse_algorithm"`
	SSECustomerAlgorithm    *string    `db:"sse_customer_algorithm"`
	SSECustomerKeyMD5       *string    `db:"sse_customer_key_md5"`
	WebsiteRedirectLocation string     `db:"website_redirect_location"`
	CreatedAt               time.Time  `db:"created_at"`
	UpdatedAt               time.Time  `db:"updated_at"`
}

func (r objectRow) toStorageObject() (storage.Object, error) {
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
		Retention:               storage.ObjectRetentionFromColumns(r.RetentionMode, r.RetainUntilDate),
		LegalHold:               storage.LegalHoldStatus(sqlitecommon.DerefString(r.LegalHoldStatus)),
		SSEAlgorithm:            storage.SSEAlgorithm(sqlitecommon.DerefString(r.SSEAlgorithm)),
		SSECustomerAlgorithm:    storage.SSEAlgorithm(sqlitecommon.DerefString(r.SSECustomerAlgorithm)),
		SSECustomerKeyMD5:       sqlitecommon.DerefString(r.SSECustomerKeyMD5),
		WebsiteRedirectLocation: r.WebsiteRedirectLocation,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
	}, nil
}

func (r objectRow) toVersionListItem() sqlitecommon.VersionListItem {
	return sqlitecommon.VersionListItem{
		Key:            r.Key,
		VersionID:      r.VersionID,
		IsLatest:       r.IsLatest,
		IsDeleteMarker: r.IsDeleteMarker,
		Size:           r.Size,
		ETag:           r.ETag,
		LastModified:   r.UpdatedAt,
		Retention:      storage.ObjectRetentionFromColumns(r.RetentionMode, r.RetainUntilDate),
		LegalHold:      storage.LegalHoldStatus(sqlitecommon.DerefString(r.LegalHoldStatus)),
	}
}

type multipartUploadRow struct {
	ID                      int64      `db:"id"`
	UploadID                string     `db:"upload_id"`
	BucketID                int64      `db:"bucket_id"`
	Key                     string     `db:"key"`
	ContentType             string     `db:"content_type"`
	CacheControl            *string    `db:"cache_control"`
	ContentDisposition      *string    `db:"content_disposition"`
	ContentEncoding         *string    `db:"content_encoding"`
	ContentLanguage         *string    `db:"content_language"`
	ExpiresAtHTTP           *string    `db:"expires_at_http"`
	UserMetadata            string     `db:"user_metadata"`
	TagsJSON                string     `db:"tags_json"`
	ChecksumAlgorithm       *string    `db:"checksum_algorithm"`
	ChecksumType            *string    `db:"checksum_type"`
	RetentionMode           *string    `db:"retention_mode"`
	RetainUntilDate         *time.Time `db:"retain_until_date"`
	LegalHoldStatus         *string    `db:"legal_hold_status"`
	SSEAlgorithm            *string    `db:"sse_algorithm"`
	SSECustomerAlgorithm    *string    `db:"sse_customer_algorithm"`
	SSECustomerKeyMD5       *string    `db:"sse_customer_key_md5"`
	WebsiteRedirectLocation string     `db:"website_redirect_location"`
	StagedBytes             int64      `db:"staged_bytes"`
	ExpiresAt               time.Time  `db:"expires_at"`
	CreatedAt               time.Time  `db:"created_at"`
	UpdatedAt               time.Time  `db:"updated_at"`
}

func (r multipartUploadRow) toStorageUpload(bucketName string) (storage.MultipartUpload, error) {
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
		Retention:               storage.ObjectRetentionFromColumns(r.RetentionMode, r.RetainUntilDate),
		LegalHold:               storage.LegalHoldStatus(sqlitecommon.DerefString(r.LegalHoldStatus)),
		SSEAlgorithm:            storage.SSEAlgorithm(sqlitecommon.DerefString(r.SSEAlgorithm)),
		SSECustomerAlgorithm:    storage.SSEAlgorithm(sqlitecommon.DerefString(r.SSECustomerAlgorithm)),
		SSECustomerKeyMD5:       sqlitecommon.DerefString(r.SSECustomerKeyMD5),
		WebsiteRedirectLocation: r.WebsiteRedirectLocation,
		StagedBytes:             r.StagedBytes,
		ExpiresAt:               r.ExpiresAt,
		CreatedAt:               r.CreatedAt,
		UpdatedAt:               r.UpdatedAt,
	}, nil
}

type multipartPartRow struct {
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

func (r multipartPartRow) toStoragePart() storage.MultipartPart {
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

type partSegmentRow struct {
	ID              int64 `db:"id"`
	MultipartPartID int64 `db:"multipart_part_id"`
	Seq             int   `db:"seq"`
	BlobOffset      int64 `db:"blob_offset"`
	Size            int64 `db:"size"`
	BlobID          int64 `db:"blob_id"`
}

type blobRef struct {
	ID         int64  `db:"id"`
	SHA256     string `db:"sha256"`
	StorageKey string `db:"storage_key"`
}

func selectCASBucketByID(ctx context.Context, id int64) (storage.Bucket, error) {
	return sqlitecommon.SelectBucketByIDAndKind(ctx, id, storage.StorageCAS)
}

func selectCASBucketByName(ctx context.Context, name string) (storage.Bucket, error) {
	return sqlitecommon.SelectBucketByNameAndKind(ctx, name, storage.StorageCAS)
}

const objectSelectColumns = `id, bucket_id, key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, sha256, content_type, cache_control, content_disposition, content_encoding, content_language, expires_at_http, user_metadata, tags_json, file_mtime_ns, corrupted_at, last_verified_at, checksum_algorithm, checksum_type, checksum_value, retention_mode, retain_until_date, legal_hold_status, sse_algorithm, sse_customer_algorithm, sse_customer_key_md5, website_redirect_location, created_at, updated_at`

func selectLatestObjectOptional(ctx context.Context, bucketID int64, key string) (*storage.Object, error) {
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = ? AND key = ? AND is_latest = 1
	`, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	obj, err := row.toStorageObject()
	if err != nil {
		return nil, err
	}
	return &obj, nil
}

func selectObjectByVersionOptional(ctx context.Context, bucketID int64, key, versionID string) (*storage.Object, error) {
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = ? AND key = ? AND version_id = ?
	`, bucketID, key, versionID)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	obj, err := row.toStorageObject()
	if err != nil {
		return nil, err
	}
	return &obj, nil
}

func selectObjectForRead(ctx context.Context, bucketID int64, key, versionID string) (storage.Object, error) {
	if versionID == "" {
		obj, err := selectLatestObjectOptional(ctx, bucketID, key)
		if err != nil {
			return storage.Object{}, err
		}
		if obj == nil {
			return storage.Object{}, storage.ErrNoSuchKey
		}
		if obj.IsDeleteMarker {
			return storage.Object{}, &storage.DeleteMarkerError{
				VersionID:        obj.VersionID,
				LastModified:     obj.UpdatedAt,
				IsLatest:         true,
				MethodNotAllowed: false,
			}
		}
		return *obj, nil
	}

	obj, err := selectObjectByVersionOptional(ctx, bucketID, key, versionID)
	if err != nil {
		return storage.Object{}, err
	}
	if obj == nil {
		return storage.Object{}, storage.ErrNoSuchVersion
	}
	if obj.IsDeleteMarker {
		return storage.Object{}, &storage.DeleteMarkerError{
			VersionID:        obj.VersionID,
			LastModified:     obj.UpdatedAt,
			IsLatest:         obj.IsLatest,
			MethodNotAllowed: true,
		}
	}
	return *obj, nil
}

func selectLatestObjectRequired(ctx context.Context, bucketID int64, key string) (storage.Object, error) {
	return selectObjectForRead(ctx, bucketID, key, "")
}

func liveLatestObject(obj *storage.Object) *storage.Object {
	if obj == nil || obj.IsDeleteMarker {
		return nil
	}
	return obj
}

func selectObjectByID(ctx context.Context, id int64) (storage.Object, error) {
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE id = ?
	`, id)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.Object{}, storage.ErrNoSuchKey
		}
		return storage.Object{}, err
	}
	return row.toStorageObject()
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

func selectObjectSegmentsWithBlobs(ctx context.Context, objectID int64) ([]segmentWithBlob, error) {
	type joinedSegmentRow struct {
		ID                int64      `db:"id"`
		ObjectID          int64      `db:"object_id"`
		Seq               int        `db:"seq"`
		ByteOffset        int64      `db:"byte_offset"`
		BlobOffset        int64      `db:"blob_offset"`
		Size              int64      `db:"size"`
		BlobID            int64      `db:"blob_id"`
		SHA256            string     `db:"sha256"`
		BlobSize          int64      `db:"blob_size"`
		StoredSize        int64      `db:"stored_size"`
		Encoding          string     `db:"encoding"`
		StorageKey        string     `db:"storage_key"`
		WrappedDEK        *string    `db:"wrapped_dek"`
		ChunkSize         int        `db:"chunk_size"`
		NoncePrefix       *string    `db:"nonce_prefix"`
		SSECustomerKeyMD5 *string    `db:"sse_customer_key_md5"`
		CorruptedAt       *time.Time `db:"corrupted_at"`
	}

	rows, err := db.Select[joinedSegmentRow](ctx, `
		SELECT
			os.id, os.object_id, os.seq, os.byte_offset, os.blob_offset, os.size, os.blob_id,
			b.sha256, b.size AS blob_size, b.stored_size, b.encoding, b.storage_key,
			b.wrapped_dek, b.chunk_size, b.nonce_prefix, b.sse_customer_key_md5, b.corrupted_at
		FROM object_segments os
		JOIN blobs b ON b.id = os.blob_id
		WHERE os.object_id = ?
		ORDER BY os.seq ASC
	`, objectID)
	if err != nil {
		return nil, err
	}

	out := make([]segmentWithBlob, 0, len(rows))
	for _, r := range rows {
		out = append(out, segmentWithBlob{
			ObjectSegment: storage.ObjectSegment{
				ID:         r.ID,
				ObjectID:   r.ObjectID,
				Seq:        r.Seq,
				ByteOffset: r.ByteOffset,
				BlobOffset: r.BlobOffset,
				Size:       r.Size,
				BlobID:     r.BlobID,
			},
			Blob: storage.Blob{
				ID:                r.BlobID,
				SHA256:            r.SHA256,
				Size:              r.BlobSize,
				StoredSize:        r.StoredSize,
				Encoding:          storage.BlobEncoding(r.Encoding),
				StorageKey:        r.StorageKey,
				WrappedDEK:        r.WrappedDEK,
				ChunkSize:         r.ChunkSize,
				NoncePrefix:       r.NoncePrefix,
				SSECustomerKeyMD5: r.SSECustomerKeyMD5,
				CorruptedAt:       r.CorruptedAt,
			},
		})
	}
	return out, nil
}

func selectObjectListBatch(ctx context.Context, bucketID int64, prefix, cursor string, limit int) ([]objectRow, error) {
	where := "bucket_id = ? AND is_latest = 1 AND is_delete_marker = 0"
	args := []any{bucketID}
	if cursor != "" {
		where += " AND key > ? COLLATE BINARY"
		args = append(args, cursor)
	}
	if prefix != "" {
		where += " AND key >= ? COLLATE BINARY"
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			where += " AND key < ? COLLATE BINARY"
			args = append(args, upper)
		}
	}
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE %s
		ORDER BY key COLLATE BINARY ASC
		LIMIT ?
	`, where)
	return db.Select[objectRow](ctx, query, args...)
}

type versionCursor struct {
	key       string
	hasSub    bool
	createdAt time.Time
	id        int64
}

func resolveVersionCursor(ctx context.Context, bucketID int64, keyMarker, versionIDMarker string) (versionCursor, error) {
	if keyMarker == "" {
		return versionCursor{}, nil
	}
	if versionIDMarker == "" {
		return versionCursor{key: keyMarker}, nil
	}
	row, err := db.SelectOne[objectRow](ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = ? AND key = ? AND version_id = ?
	`, bucketID, keyMarker, versionIDMarker)
	if err != nil {
		if db.IsNotFound(err) {
			return versionCursor{key: keyMarker}, nil
		}
		return versionCursor{}, err
	}
	return versionCursor{
		key:       row.Key,
		hasSub:    true,
		createdAt: row.CreatedAt.UTC(),
		id:        row.ID,
	}, nil
}

func selectObjectVersionBatch(ctx context.Context, bucketID int64, prefix string, cur versionCursor, limit int) ([]objectRow, error) {
	var out []objectRow
	remaining := limit

	if cur.hasSub && (prefix == "" || strings.HasPrefix(cur.key, prefix)) {
		sameKeyRows, err := db.Select[objectRow](ctx, `
			SELECT `+objectSelectColumns+`
			FROM objects
			WHERE bucket_id = ? AND key = ? COLLATE BINARY
			  AND (created_at < ? OR (created_at = ? AND id < ?))
			ORDER BY created_at DESC, id DESC
			LIMIT ?
		`, bucketID, cur.key, cur.createdAt, cur.createdAt, cur.id, remaining)
		if err != nil {
			return nil, err
		}
		out = append(out, sameKeyRows...)
		remaining -= len(sameKeyRows)
		if remaining <= 0 {
			return out, nil
		}
	}

	where := "bucket_id = ?"
	args := []any{bucketID}
	if cur.key != "" {
		where += " AND key > ? COLLATE BINARY"
		args = append(args, cur.key)
	}
	if prefix != "" {
		where += " AND key >= ? COLLATE BINARY"
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			where += " AND key < ? COLLATE BINARY"
			args = append(args, upper)
		}
	}
	args = append(args, remaining)

	query := fmt.Sprintf(`
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE %s
		ORDER BY key COLLATE BINARY ASC, created_at DESC, id DESC
		LIMIT ?
	`, where)
	nextRows, err := db.Select[objectRow](ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return append(out, nextRows...), nil
}

const multipartUploadSelectColumns = `id, upload_id, bucket_id, key, content_type, cache_control, content_disposition, content_encoding, content_language, expires_at_http, user_metadata, tags_json, checksum_algorithm, checksum_type, retention_mode, retain_until_date, legal_hold_status, sse_algorithm, sse_customer_algorithm, sse_customer_key_md5, website_redirect_location, staged_bytes, expires_at, created_at, updated_at`

func selectMultipartUploadListBatch(ctx context.Context, bucketID int64, prefix, keyMarker, uploadIDMarker string, limit int, includeExpired bool) ([]multipartUploadRow, error) {
	where := "bucket_id = ?"
	args := []any{bucketID}
	if !includeExpired {
		where += " AND expires_at > ?"
		args = append(args, date.Now(ctx).UTC())
	}

	if keyMarker != "" && uploadIDMarker != "" {
		where += " AND ((key > ? COLLATE BINARY) OR (key = ? COLLATE BINARY AND upload_id > ? COLLATE BINARY))"
		args = append(args, keyMarker, keyMarker, uploadIDMarker)
	} else if keyMarker != "" {
		where += " AND key > ? COLLATE BINARY"
		args = append(args, keyMarker)
	}

	if prefix != "" {
		where += " AND key >= ? COLLATE BINARY"
		args = append(args, prefix)
		if upper, ok := storage.PrefixUpperBound(prefix); ok {
			where += " AND key < ? COLLATE BINARY"
			args = append(args, upper)
		}
	}
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT `+multipartUploadSelectColumns+`
		FROM multipart_uploads
		WHERE %s
		ORDER BY key COLLATE BINARY ASC, upload_id COLLATE BINARY ASC
		LIMIT ?
	`, where)
	return db.Select[multipartUploadRow](ctx, query, args...)
}

func selectMultipartUploadByID(ctx context.Context, id int64, bucketName string) (storage.MultipartUpload, error) {
	row, err := db.SelectOne[multipartUploadRow](ctx, `
		SELECT `+multipartUploadSelectColumns+`
		FROM multipart_uploads
		WHERE id = ?
	`, id)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.MultipartUpload{}, storage.ErrNoSuchUpload
		}
		return storage.MultipartUpload{}, err
	}
	return row.toStorageUpload(bucketName)
}

func selectMultipartUploadForAbort(ctx context.Context, bucketID int64, key, uploadID, bucketName string) (storage.MultipartUpload, error) {
	row, err := db.SelectOne[multipartUploadRow](ctx, `
		SELECT `+multipartUploadSelectColumns+`
		FROM multipart_uploads
		WHERE upload_id = ? AND bucket_id = ? AND key = ?
	`, uploadID, bucketID, key)
	if err != nil {
		if db.IsNotFound(err) {
			return storage.MultipartUpload{}, storage.ErrNoSuchUpload
		}
		return storage.MultipartUpload{}, err
	}
	return row.toStorageUpload(bucketName)
}

func selectMultipartUploadRequired(ctx context.Context, bucketID int64, key, uploadID, bucketName string) (storage.MultipartUpload, error) {
	up, err := selectMultipartUploadForAbort(ctx, bucketID, key, uploadID, bucketName)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if !up.ExpiresAt.IsZero() && !date.Now(ctx).UTC().Before(up.ExpiresAt) {
		return storage.MultipartUpload{}, storage.ErrNoSuchUpload
	}
	return up, nil
}

func selectMultipartPartOptional(ctx context.Context, multipartUploadID int64, partNumber int) (*storage.MultipartPart, error) {
	row, err := db.SelectOne[multipartPartRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ? AND part_number = ?
	`, multipartUploadID, partNumber)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	part := row.toStoragePart()
	return &part, nil
}

func selectMultipartPartByID(ctx context.Context, id int64) (storage.MultipartPart, error) {
	row, err := db.SelectOne[multipartPartRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE id = ?
	`, id)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	return row.toStoragePart(), nil
}

func selectAllMultipartParts(ctx context.Context, multipartUploadID int64) ([]storage.MultipartPart, error) {
	rows, err := db.Select[multipartPartRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ?
		ORDER BY part_number ASC
	`, multipartUploadID)
	if err != nil {
		return nil, err
	}
	out := make([]storage.MultipartPart, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.toStoragePart())
	}
	return out, nil
}

func selectAllMultipartPartSegments(ctx context.Context, multipartUploadID int64) (map[int64][]partSegmentRow, error) {
	rows, err := db.Select[partSegmentRow](ctx, `
		SELECT mps.id, mps.multipart_part_id, mps.seq, mps.blob_offset, mps.size, mps.blob_id
		FROM multipart_part_segments mps
		JOIN multipart_parts mp ON mp.id = mps.multipart_part_id
		WHERE mp.multipart_upload_id = ?
		ORDER BY mps.multipart_part_id ASC, mps.seq ASC
	`, multipartUploadID)
	if err != nil {
		return nil, err
	}
	grouped := make(map[int64][]partSegmentRow)
	for _, r := range rows {
		grouped[r.MultipartPartID] = append(grouped[r.MultipartPartID], r)
	}
	return grouped, nil
}

func upsertBlobRow(ctx context.Context, staged *stagedBlob, now time.Time) (int64, error) {
	encoding := staged.encoding
	if encoding == "" {
		encoding = sse.EncodingRaw
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO blobs (
			sha256, size, stored_size, encoding, storage_key,
			wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5,
			corrupted_at, created_at, updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
		ON CONFLICT(sha256) DO UPDATE SET
			size = excluded.size,
			stored_size = excluded.stored_size,
			encoding = excluded.encoding,
			storage_key = excluded.storage_key,
			wrapped_dek = excluded.wrapped_dek,
			chunk_size = excluded.chunk_size,
			nonce_prefix = excluded.nonce_prefix,
			sse_customer_key_md5 = excluded.sse_customer_key_md5,
			corrupted_at = NULL,
			updated_at = excluded.updated_at
	`, staged.sha256Hex, staged.size, staged.storedSize, encoding, staged.storageKey,
		staged.wrappedDEK, staged.chunkSize, staged.noncePrefix, staged.sseCustomerKeyMD5,
		now, now); err != nil {
		return 0, err
	}
	return db.SelectOne[int64](ctx, "SELECT id FROM blobs WHERE sha256 = ?", staged.sha256Hex)
}

func selectObjectBlobRefs(ctx context.Context, objectID int64) ([]blobRef, error) {
	return db.Select[blobRef](ctx, `
		SELECT DISTINCT b.id, b.sha256, b.storage_key
		FROM object_segments os
		JOIN blobs b ON b.id = os.blob_id
		WHERE os.object_id = ?
	`, objectID)
}

func selectPartBlobRefs(ctx context.Context, partID int64, directBlobID *int64) ([]blobRef, error) {
	refs, err := db.Select[blobRef](ctx, `
		SELECT DISTINCT b.id, b.sha256, b.storage_key
		FROM multipart_part_segments mps
		JOIN blobs b ON b.id = mps.blob_id
		WHERE mps.multipart_part_id = ?
	`, partID)
	if err != nil {
		return nil, err
	}
	if directBlobID != nil {
		directRef, err := db.SelectOne[blobRef](ctx, "SELECT id, sha256, storage_key FROM blobs WHERE id = ?", *directBlobID)
		if err != nil && !db.IsNotFound(err) {
			return nil, err
		}
		if err == nil {
			refs = append(refs, directRef)
		}
	}
	return refs, nil
}

func selectAllUploadBlobRefs(ctx context.Context, multipartUploadID int64) ([]blobRef, error) {
	return db.Select[blobRef](ctx, `
		SELECT DISTINCT b.id, b.sha256, b.storage_key
		FROM blobs b
		WHERE b.id IN (
			SELECT mp.blob_id FROM multipart_parts mp WHERE mp.multipart_upload_id = ? AND mp.blob_id IS NOT NULL
			UNION
			SELECT mps.blob_id
			FROM multipart_part_segments mps
			JOIN multipart_parts mp ON mp.id = mps.multipart_part_id
			WHERE mp.multipart_upload_id = ?
		)
	`, multipartUploadID, multipartUploadID)
}

func selectUploadBlobRefsForUnusedParts(ctx context.Context, multipartUploadID int64, requestedPartIDs map[int64]struct{}, droppedZeroBlobIDs []int64) ([]blobRef, error) {
	parts, err := selectAllMultipartParts(ctx, multipartUploadID)
	if err != nil {
		return nil, err
	}
	unusedPartIDs := make([]int64, 0, len(parts))
	for _, p := range parts {
		if _, used := requestedPartIDs[p.ID]; !used {
			unusedPartIDs = append(unusedPartIDs, p.ID)
		}
	}

	var refs []blobRef
	if len(unusedPartIDs) > 0 {
		for _, p := range parts {
			if _, used := requestedPartIDs[p.ID]; used {
				continue
			}
			partRefs, err := selectPartBlobRefs(ctx, p.ID, p.BlobID)
			if err != nil {
				return nil, err
			}
			refs = append(refs, partRefs...)
		}
	}

	if len(droppedZeroBlobIDs) > 0 {
		extra, err := db.Select[blobRef](ctx, "SELECT id, sha256, storage_key FROM blobs WHERE id IN (?)", db.In(droppedZeroBlobIDs))
		if err != nil {
			return nil, err
		}
		refs = append(refs, extra...)
	}

	return refs, nil
}

func filterBlobRefsExcludingSHA(refs []blobRef, sha256Hex string) []blobRef {
	if len(refs) == 0 {
		return nil
	}
	out := make([]blobRef, 0, len(refs))
	for _, r := range refs {
		if r.SHA256 == sha256Hex {
			continue
		}
		out = append(out, r)
	}
	return out
}

func filterBlobRefsExcludingIDs(refs []blobRef, keepIDs map[int64]struct{}) []blobRef {
	if len(refs) == 0 {
		return nil
	}
	out := make([]blobRef, 0, len(refs))
	for _, r := range refs {
		if _, keep := keepIDs[r.ID]; keep {
			continue
		}
		out = append(out, r)
	}
	return out
}

func insertObjectSegmentsBatched(ctx context.Context, rows []db.Values) error {
	for start := 0; start < len(rows); start += segmentInsertBatch {
		end := min(start+segmentInsertBatch, len(rows))
		if err := db.Table("object_segments").Insert(ctx, rows[start:end]...); err != nil {
			return err
		}
	}
	return nil
}

func insertMultipartPartSegmentsBatched(ctx context.Context, rows []db.Values) error {
	for start := 0; start < len(rows); start += segmentInsertBatch {
		end := min(start+segmentInsertBatch, len(rows))
		if err := db.Table("multipart_part_segments").Insert(ctx, rows[start:end]...); err != nil {
			return err
		}
	}
	return nil
}
