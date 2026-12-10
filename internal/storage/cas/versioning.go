package cas

import (
	"context"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

type versionedWritePlan struct {
	versionID      string
	replacedObj    *storage.Object
	replaceInPlace bool
	oldSize        int64
	deltaObjects   int64
	demoteLatest   bool
}

type versionedRowPayload struct {
	size                 int64
	etag                 string
	sha256               *string
	contentType          string
	metaJSON             string
	tagsJSON             string
	hdrs                 sqlitecommon.ObjectHTTPHeaders
	checksum             storage.ChecksumValues
	retention            *storage.ObjectRetention
	legalHold            storage.LegalHoldStatus
	sseAlgorithm         storage.SSEAlgorithm
	sseCustomerAlgorithm storage.SSEAlgorithm
	sseCustomerKeyMD5    string
}

func preflightWriteQuota(ctx context.Context, bucket storage.Bucket, key string, latestObj *storage.Object) (existingBytes int64, isNewObject bool, err error) {
	switch bucket.VersioningStatus {
	case storage.VersioningEnabled:
		return 0, true, nil
	case storage.VersioningSuspended:
		nullObj, err := selectObjectByVersionOptional(ctx, bucket.ID, key, storage.NullVersionID)
		if err != nil {
			return 0, false, err
		}
		if nullObj != nil {
			return nullObj.Size, false, nil
		}
		return 0, true, nil
	case storage.VersioningUnversioned:
		if latestObj != nil {
			return latestObj.Size, false, nil
		}
		return 0, true, nil
	default:
		if latestObj != nil {
			return latestObj.Size, false, nil
		}
		return 0, true, nil
	}
}

func planVersionedWrite(txCtx context.Context, bucket storage.Bucket, key string, latestObj *storage.Object) (versionedWritePlan, error) {
	writePlan, err := storage.PlanObjectWrite(bucket.VersioningStatus)
	if err != nil {
		return versionedWritePlan{}, err
	}
	switch writePlan.Mode {
	case storage.WriteVersionEnabled:
		return versionedWritePlan{
			versionID:    writePlan.VersionID,
			deltaObjects: 1,
			demoteLatest: latestObj != nil,
		}, nil
	case storage.WriteVersionSuspended:
		nullObj, err := selectObjectByVersionOptional(txCtx, bucket.ID, key, storage.NullVersionID)
		if err != nil {
			return versionedWritePlan{}, err
		}
		if nullObj != nil {
			return versionedWritePlan{
				versionID:      storage.NullVersionID,
				replacedObj:    nullObj,
				replaceInPlace: false,
				oldSize:        nullObj.Size,
				deltaObjects:   0,
				demoteLatest:   latestObj != nil && latestObj.ID != nullObj.ID,
			}, nil
		}
		return versionedWritePlan{
			versionID:    storage.NullVersionID,
			deltaObjects: 1,
			demoteLatest: latestObj != nil,
		}, nil
	case storage.WriteVersionUnversioned:
		if latestObj != nil {
			return versionedWritePlan{
				versionID:      storage.NullVersionID,
				replacedObj:    latestObj,
				replaceInPlace: true,
				oldSize:        latestObj.Size,
				deltaObjects:   0,
				demoteLatest:   false,
			}, nil
		}
		return versionedWritePlan{
			versionID:    storage.NullVersionID,
			deltaObjects: 1,
		}, nil
	default:
		return versionedWritePlan{
			versionID:    storage.NullVersionID,
			deltaObjects: 1,
		}, nil
	}
}

func writeVersionedObjectRowTx(
	txCtx context.Context,
	bucketID int64,
	key string,
	plan versionedWritePlan,
	p versionedRowPayload,
	now time.Time,
) (int64, error) {
	retMode, retainUntil := storage.RetentionColumns(p.retention)
	if plan.replaceInPlace && plan.replacedObj != nil {
		if _, err := db.Exec(txCtx, `
			UPDATE objects
			SET is_latest = 1, is_delete_marker = 0, noncurrent_since = NULL,
			    size = ?, etag = ?, sha256 = ?, content_type = ?, user_metadata = ?,
			    tags_json = ?, cache_control = ?, content_disposition = ?, content_encoding = ?, content_language = ?, expires_at_http = ?,
			    checksum_algorithm = ?, checksum_type = ?, checksum_value = ?,
			    retention_mode = ?, retain_until_date = ?, legal_hold_status = ?,
			    sse_algorithm = ?, sse_customer_algorithm = ?, sse_customer_key_md5 = ?, website_redirect_location = ?,
			    corrupted_at = NULL, updated_at = ?
			WHERE id = ?
		`, p.size, p.etag, p.sha256, p.contentType, p.metaJSON,
			p.tagsJSON, sqlitecommon.OptionalStringPtr(p.hdrs.CacheControl), sqlitecommon.OptionalStringPtr(p.hdrs.ContentDisposition),
			sqlitecommon.OptionalStringPtr(p.hdrs.ContentEncoding), sqlitecommon.OptionalStringPtr(p.hdrs.ContentLanguage), sqlitecommon.OptionalStringPtr(p.hdrs.Expires),
			sqlitecommon.OptionalStringPtr(string(p.checksum.Algorithm)), sqlitecommon.OptionalStringPtr(string(p.checksum.Type)), sqlitecommon.OptionalStringPtr(p.checksum.Value),
			retMode, retainUntil, sqlitecommon.OptionalStringPtr(string(p.legalHold)),
			sqlitecommon.OptionalStringPtr(string(p.sseAlgorithm)), sqlitecommon.OptionalStringPtr(string(p.sseCustomerAlgorithm)), sqlitecommon.OptionalStringPtr(p.sseCustomerKeyMD5), p.hdrs.WebsiteRedirectLocation,
			now, plan.replacedObj.ID); err != nil {
			return 0, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM object_segments WHERE object_id = ?", plan.replacedObj.ID); err != nil {
			return 0, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM object_parts WHERE object_id = ?", plan.replacedObj.ID); err != nil {
			return 0, err
		}
		return plan.replacedObj.ID, nil
	}

	if plan.replacedObj != nil {
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", plan.replacedObj.ID); err != nil {
			return 0, err
		}
	}
	if plan.demoteLatest {
		if _, err := db.Exec(txCtx, `
			UPDATE objects
			SET is_latest = 0, noncurrent_since = ?
			WHERE bucket_id = ? AND key = ? AND is_latest = 1
		`, now, bucketID, key); err != nil {
			return 0, err
		}
	}

	return db.Table("objects").InsertGetID(txCtx, db.Values{
		"bucket_id":                 bucketID,
		"key":                       key,
		"version_id":                plan.versionID,
		"is_latest":                 true,
		"is_delete_marker":          false,
		"noncurrent_since":          nil,
		"size":                      p.size,
		"etag":                      p.etag,
		"sha256":                    p.sha256,
		"content_type":              p.contentType,
		"user_metadata":             p.metaJSON,
		"tags_json":                 p.tagsJSON,
		"cache_control":             sqlitecommon.OptionalStringPtr(p.hdrs.CacheControl),
		"content_disposition":       sqlitecommon.OptionalStringPtr(p.hdrs.ContentDisposition),
		"content_encoding":          sqlitecommon.OptionalStringPtr(p.hdrs.ContentEncoding),
		"content_language":          sqlitecommon.OptionalStringPtr(p.hdrs.ContentLanguage),
		"expires_at_http":           sqlitecommon.OptionalStringPtr(p.hdrs.Expires),
		"checksum_algorithm":        sqlitecommon.OptionalStringPtr(string(p.checksum.Algorithm)),
		"checksum_type":             sqlitecommon.OptionalStringPtr(string(p.checksum.Type)),
		"checksum_value":            sqlitecommon.OptionalStringPtr(p.checksum.Value),
		"retention_mode":            retMode,
		"retain_until_date":         retainUntil,
		"legal_hold_status":         sqlitecommon.OptionalStringPtr(string(p.legalHold)),
		"sse_algorithm":             sqlitecommon.OptionalStringPtr(string(p.sseAlgorithm)),
		"sse_customer_algorithm":    sqlitecommon.OptionalStringPtr(string(p.sseCustomerAlgorithm)),
		"sse_customer_key_md5":      sqlitecommon.OptionalStringPtr(p.sseCustomerKeyMD5),
		"website_redirect_location": p.hdrs.WebsiteRedirectLocation,
		"created_at":                now,
		"updated_at":                now,
	})
}

func deleteUnversionedObjectTx(txCtx context.Context, bucketID int64, key string, now time.Time) (storage.DeleteObjectOutput, []blobRef, error) {
	obj, err := selectLatestObjectOptional(txCtx, bucketID, key)
	if err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if obj == nil {
		return storage.DeleteObjectOutput{}, nil, nil
	}

	var refs []blobRef
	if !obj.IsDeleteMarker {
		refs, err = selectObjectBlobRefs(txCtx, obj.ID)
		if err != nil {
			return storage.DeleteObjectOutput{}, nil, err
		}
	}
	if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", obj.ID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = MAX(0, logical_bytes - ?), object_count = MAX(0, object_count - 1), updated_at = ?
		WHERE id = ?
	`, obj.Size, now, bucketID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	return storage.DeleteObjectOutput{Deleted: true}, refs, nil
}

func insertEnabledDeleteMarkerTx(txCtx context.Context, bucketID int64, key string, now time.Time) (storage.DeleteObjectOutput, error) {
	markerID, err := storage.GenerateVersionID()
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE objects
		SET is_latest = 0, noncurrent_since = ?
		WHERE bucket_id = ? AND key = ? AND is_latest = 1
	`, now, bucketID, key); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if _, err := db.Table("objects").InsertGetID(txCtx, db.Values{
		"bucket_id":        bucketID,
		"key":              key,
		"version_id":       markerID,
		"is_latest":        true,
		"is_delete_marker": true,
		"noncurrent_since": nil,
		"size":             int64(0),
		"etag":             "",
		"sha256":           nil,
		"content_type":     storage.DefaultContentType,
		"user_metadata":    "{}",
		"tags_json":        "{}",
		"created_at":       now,
		"updated_at":       now,
	}); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET object_count = object_count + 1, updated_at = ?
		WHERE id = ?
	`, now, bucketID); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	return storage.DeleteObjectOutput{
		VersionID:    markerID,
		DeleteMarker: true,
		Deleted:      true,
	}, nil
}

func insertSuspendedDeleteMarkerTx(txCtx context.Context, bucketID int64, key string, now time.Time) (storage.DeleteObjectOutput, []blobRef, error) {
	oldNull, err := selectObjectByVersionOptional(txCtx, bucketID, key, storage.NullVersionID)
	if err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	var (
		refs          []blobRef
		replacedBytes int64
		deltaObjects  int64 = 1
	)
	if oldNull != nil {
		if !oldNull.IsDeleteMarker {
			refs, err = selectObjectBlobRefs(txCtx, oldNull.ID)
			if err != nil {
				return storage.DeleteObjectOutput{}, nil, err
			}
		}
		replacedBytes = oldNull.Size
		deltaObjects = 0
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", oldNull.ID); err != nil {
			return storage.DeleteObjectOutput{}, nil, err
		}
	}
	if _, err := db.Exec(txCtx, `
		UPDATE objects
		SET is_latest = 0, noncurrent_since = ?
		WHERE bucket_id = ? AND key = ? AND is_latest = 1
	`, now, bucketID, key); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if _, err := db.Table("objects").InsertGetID(txCtx, db.Values{
		"bucket_id":        bucketID,
		"key":              key,
		"version_id":       storage.NullVersionID,
		"is_latest":        true,
		"is_delete_marker": true,
		"noncurrent_since": nil,
		"size":             int64(0),
		"etag":             "",
		"sha256":           nil,
		"content_type":     storage.DefaultContentType,
		"user_metadata":    "{}",
		"tags_json":        "{}",
		"created_at":       now,
		"updated_at":       now,
	}); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = MAX(0, logical_bytes - ?), object_count = MAX(0, object_count + ?), updated_at = ?
		WHERE id = ?
	`, replacedBytes, deltaObjects, now, bucketID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	return storage.DeleteObjectOutput{
		VersionID:    storage.NullVersionID,
		DeleteMarker: true,
		Deleted:      true,
	}, refs, nil
}

func deleteObjectByVersionTx(txCtx context.Context, bucketID int64, key, versionID string, bypassGovernance bool, now time.Time) (storage.DeleteObjectOutput, []blobRef, error) {
	obj, err := selectObjectByVersionOptional(txCtx, bucketID, key, versionID)
	if err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}
	if obj == nil {
		return storage.DeleteObjectOutput{}, nil, nil
	}
	if err := storage.CheckObjectDeletable(*obj, bypassGovernance, now); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}

	var refs []blobRef
	if !obj.IsDeleteMarker {
		refs, err = selectObjectBlobRefs(txCtx, obj.ID)
		if err != nil {
			return storage.DeleteObjectOutput{}, nil, err
		}
	}
	if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", obj.ID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}

	if storage.PlanVersionDeletePromotion(obj.IsLatest).PromoteNext {
		nextID, nextErr := db.SelectOne[int64](txCtx, `
			SELECT id
			FROM objects
			WHERE bucket_id = ? AND key = ?
			ORDER BY created_at DESC, id DESC
			LIMIT 1
		`, bucketID, key)
		if nextErr != nil && !db.IsNotFound(nextErr) {
			return storage.DeleteObjectOutput{}, nil, nextErr
		}
		if nextErr == nil {
			if _, err := db.Exec(txCtx, "UPDATE objects SET is_latest = 1, noncurrent_since = NULL WHERE id = ?", nextID); err != nil {
				return storage.DeleteObjectOutput{}, nil, err
			}
		}
	}

	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = MAX(0, logical_bytes - ?), object_count = MAX(0, object_count - 1), updated_at = ?
		WHERE id = ?
	`, obj.Size, now, bucketID); err != nil {
		return storage.DeleteObjectOutput{}, nil, err
	}

	return storage.DeleteObjectOutput{
		VersionID:    obj.VersionID,
		DeleteMarker: obj.IsDeleteMarker,
		Deleted:      true,
	}, refs, nil
}
