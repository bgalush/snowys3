package filetree

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"time"

	"github.com/google/uuid"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

type objectWriteMeta struct {
	contentType             string
	metaJSON                string
	tagsJSON                string
	headers                 sqlitecommon.ObjectHTTPHeaders
	websiteRedirectLocation string
}

func (fb *FiletreeBackend) PutObject(ctx context.Context, in storage.PutObjectInput) (storage.Object, error) {
	if storage.HasAnySSEWriteParams(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.Object{}, errFiletreeSSENotSupported()
	}
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if in.Body == nil && in.ContentLength > 0 {
		return storage.Object{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}
	validator, err := storage.NewChecksumValidator(in.Checksum)
	if err != nil {
		return storage.Object{}, err
	}
	contentType := storage.NormalizeContentType(in.ContentType)
	userMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
	if err != nil {
		return storage.Object{}, err
	}
	metaJSON, err := sqlitecommon.EncodeUserMetadata(userMeta)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.Object{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(in.Tags)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.Object{}, err
	}
	writeMeta := objectWriteMeta{
		contentType: contentType,
		metaJSON:    metaJSON,
		tagsJSON:    tagsJSON,
		headers: sqlitecommon.ObjectHTTPHeaders{
			CacheControl:       in.CacheControl,
			ContentDisposition: in.ContentDisposition,
			ContentEncoding:    in.ContentEncoding,
			ContentLanguage:    in.ContentLanguage,
			Expires:            in.Expires,
		},
		websiteRedirectLocation: in.WebsiteRedirectLocation,
	}

	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWriteObjectLock(false, in.Retention, in.LegalHold, nowUTC(ctx)); err != nil {
		return storage.Object{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = root.Close() }()

	if err := fb.ensureStaging(root); err != nil {
		return storage.Object{}, err
	}

	// Fast preflight precondition / collision / quota check outside keyLock so
	// concurrent PutObject streams to the same key stage in parallel without
	// deadlocking on keyLock; preconditions and dir collisions are re-verified
	// atomically under keyLock before moving the staged file into place.
	existingObj, err := selectObjectOptional(ctx, b.ID, key)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(existingObj, in.Preconditions, true); err != nil {
		return storage.Object{}, err
	}
	if err := checkTargetSlotFreeOfDir(root, key); err != nil {
		return storage.Object{}, err
	}

	body := in.Body
	contentLength := in.ContentLength
	if body == nil {
		body = bytes.NewReader(nil)
		if contentLength < 0 {
			contentLength = 0
		}
	}

	var existingBytes int64
	if existingObj != nil {
		existingBytes = existingObj.Size
	}
	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      b.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: contentLength,
		ExistingBytes: existingBytes,
		IsNewObject:   existingObj == nil,
	}, fb.snapshotFn(b.ID))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	tmpRel := path.Join(stagingDirName, "put-"+uuid.NewString()+".tmp")
	writtenSize, sha256Hex, md5Hex, checksumVals, err := fb.writeStagedFile(root, tmpRel, res.BoundedReader(body), validator)
	if err != nil {
		return storage.Object{}, err
	}
	if contentLength >= 0 && writtenSize != contentLength {
		_ = root.Remove(tmpRel)
		return storage.Object{}, fmt.Errorf("%w: content length mismatch (got %d, want %d)", storage.ErrInvalidArgument, writtenSize, contentLength)
	}
	if checksumVals.Algorithm.Valid() {
		checksumVals.Type = storage.ChecksumTypeFullObject
	}

	return fb.commitPutStagedObject(ctx, root, b.ID, key, tmpRel, writtenSize, md5Hex, sha256Hex, writeMeta, checksumVals, in.Preconditions, res)
}

func (fb *FiletreeBackend) commitPutStagedObject(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	key, tmpRel string,
	writtenSize int64,
	etag, sha256Hex string,
	meta objectWriteMeta,
	checksum storage.ChecksumValues,
	cond storage.Preconditions,
	res *quota.Reservation,
) (storage.Object, error) {
	unlockKey := fb.keyLock.Lock(keyLockID{bucketID: bucketID, key: key})
	defer unlockKey()

	existingObj, err := selectObjectOptional(ctx, bucketID, key)
	if err != nil {
		_ = root.Remove(tmpRel)
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(existingObj, cond, true); err != nil {
		_ = root.Remove(tmpRel)
		return storage.Object{}, err
	}
	if err := checkTargetSlotFreeOfDir(root, key); err != nil {
		_ = root.Remove(tmpRel)
		return storage.Object{}, err
	}

	return fb.commitStagedObjectWithRoot(ctx, root, bucketID, key, tmpRel, writtenSize, etag, sha256Hex, meta, checksum, res)
}

func (fb *FiletreeBackend) commitStagedObjectWithRoot(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	key, tmpRel string,
	writtenSize int64,
	etag, sha256Hex string,
	meta objectWriteMeta,
	checksum storage.ChecksumValues,
	res *quota.Reservation,
) (storage.Object, error) {
	backupRel, mtimeNs, err := fb.installStagedFile(ctx, root, bucketID, key, tmpRel)
	if err != nil {
		return storage.Object{}, err
	}

	var committed storage.Object
	err = fb.quota.WriteGateCommitWithInFlight(ctx, fb.gate, res, bucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		var txErr error
		committed, txErr = commitStagedObjectTx(
			txCtx, bucketID, key, writtenSize, etag, sha256Hex, meta, checksum, mtimeNs, otherInFlightBucketBytes,
		)
		return txErr
	})
	if err != nil {
		fb.rollbackMovedObject(ctx, root, bucketID, key, backupRel)
		return storage.Object{}, err
	}

	if backupRel != "" {
		_ = root.Remove(backupRel)
	}
	return committed, nil
}

func commitStagedObjectTx(
	txCtx context.Context,
	bucketID int64,
	key string,
	writtenSize int64,
	etag, sha256Hex string,
	meta objectWriteMeta,
	checksum storage.ChecksumValues,
	mtimeNs int64,
	otherInFlightBucketBytes int64,
) (storage.Object, error) {
	curBucket, err := selectBucketByID(txCtx, bucketID)
	if err != nil {
		return storage.Object{}, err
	}
	if curBucket.StorageType != storage.StorageFiletree {
		return storage.Object{}, storage.ErrConflict
	}

	existing, err := selectObjectOptional(txCtx, bucketID, key)
	if err != nil {
		return storage.Object{}, err
	}

	var oldSize int64
	if existing != nil {
		oldSize = existing.Size
	}
	if curBucket.MaxBytes > 0 && curBucket.LogicalBytes+otherInFlightBucketBytes-oldSize+writtenSize > curBucket.MaxBytes {
		return storage.Object{}, storage.ErrQuotaExceeded
	}

	now := nowUTC(txCtx)
	_, countDelta, err := upsertFiletreeObjectRowTx(txCtx, curBucket, existing, key, writtenSize, etag, sha256Hex, meta, checksum, mtimeNs, now)
	if err != nil {
		return storage.Object{}, err
	}

	byteDelta := writtenSize - oldSize
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes + ?, object_count = object_count + ?, updated_at = ?
		WHERE id = ?`,
		byteDelta, countDelta, now, bucketID,
	); err != nil {
		return storage.Object{}, err
	}

	return selectObject(txCtx, bucketID, key)
}

func upsertFiletreeObjectRowTx(
	txCtx context.Context,
	curBucket storage.Bucket,
	existing *storage.Object,
	key string,
	size int64,
	etag, sha256Hex string,
	meta objectWriteMeta,
	checksum storage.ChecksumValues,
	mtimeNs int64,
	now time.Time,
) (int64, int64, error) {
	if existing != nil {
		if _, err := db.Exec(txCtx, `
			UPDATE objects
			SET is_latest = 1, size = ?, etag = ?, sha256 = ?, content_type = ?, user_metadata = ?,
			    tags_json = ?, cache_control = ?, content_disposition = ?, content_encoding = ?, content_language = ?, expires_at_http = ?,
			    website_redirect_location = ?,
			    checksum_algorithm = ?, checksum_type = ?, checksum_value = ?,
			    file_mtime_ns = ?, corrupted_at = NULL, last_verified_at = ?, updated_at = ?
			WHERE id = ?`,
			size, etag, sha256Hex, meta.contentType, meta.metaJSON,
			meta.tagsJSON, sqlitecommon.OptionalStringPtr(meta.headers.CacheControl), sqlitecommon.OptionalStringPtr(meta.headers.ContentDisposition),
			sqlitecommon.OptionalStringPtr(meta.headers.ContentEncoding), sqlitecommon.OptionalStringPtr(meta.headers.ContentLanguage), sqlitecommon.OptionalStringPtr(meta.headers.Expires),
			meta.websiteRedirectLocation,
			sqlitecommon.OptionalStringPtr(string(checksum.Algorithm)), sqlitecommon.OptionalStringPtr(string(checksum.Type)), sqlitecommon.OptionalStringPtr(checksum.Value),
			mtimeNs, now, now, existing.ID,
		); err != nil {
			return 0, 0, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM object_parts WHERE object_id = ?", existing.ID); err != nil {
			return 0, 0, err
		}
		return existing.ID, 0, nil
	}

	if curBucket.MaxObjects > 0 && curBucket.ObjectCount+1 > curBucket.MaxObjects {
		return 0, 0, storage.ErrQuotaExceeded
	}
	objID, err := db.SelectOne[int64](txCtx, `
		INSERT INTO objects (
			bucket_id, key, version_id, is_latest, size, etag, sha256,
			content_type, user_metadata, tags_json,
			cache_control, content_disposition, content_encoding, content_language, expires_at_http,
			website_redirect_location,
			checksum_algorithm, checksum_type, checksum_value,
			file_mtime_ns, corrupted_at, last_verified_at, created_at, updated_at
		) VALUES (?, ?, 'null', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
		RETURNING id`,
		curBucket.ID, key, size, etag, sha256Hex, meta.contentType, meta.metaJSON, meta.tagsJSON,
		sqlitecommon.OptionalStringPtr(meta.headers.CacheControl), sqlitecommon.OptionalStringPtr(meta.headers.ContentDisposition),
		sqlitecommon.OptionalStringPtr(meta.headers.ContentEncoding), sqlitecommon.OptionalStringPtr(meta.headers.ContentLanguage), sqlitecommon.OptionalStringPtr(meta.headers.Expires),
		meta.websiteRedirectLocation,
		sqlitecommon.OptionalStringPtr(string(checksum.Algorithm)), sqlitecommon.OptionalStringPtr(string(checksum.Type)), sqlitecommon.OptionalStringPtr(checksum.Value),
		mtimeNs, now, now, now,
	)
	if err != nil {
		return 0, 0, err
	}
	return objID, 1, nil
}

func (fb *FiletreeBackend) GetObject(ctx context.Context, in storage.GetObjectInput) (storage.GetObjectOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, in.Range != nil); err != nil {
		return storage.GetObjectOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if in.VersionID != "" && in.VersionID != storage.NullVersionID {
		return storage.GetObjectOutput{}, storage.ErrNoSuchVersion
	}

	obj, err := selectObject(ctx, b.ID, key)
	if err != nil {
		if in.VersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return storage.GetObjectOutput{}, storage.ErrNoSuchVersion
		}
		return storage.GetObjectOutput{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.GetObjectOutput{}, storage.ErrCorruptedObject
	}
	if err := storage.ValidateReadSSECustomer(storage.SSEAlgorithmNone, "", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.EvaluatePreconditions(&obj, in.Preconditions, false); err != nil {
		return storage.GetObjectOutput{}, err
	}

	resolvedRange, statusCode, emptySlice, err := resolveFiletreeGetSlice(ctx, &obj, in)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storage.GetObjectOutput{}, storage.ErrCorruptedObject
		}
		return storage.GetObjectOutput{}, err
	}
	f, openErr := root.Open(key)
	_ = root.Close()
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return storage.GetObjectOutput{}, storage.ErrCorruptedObject
		}
		return storage.GetObjectOutput{}, mapFSError(openErr)
	}

	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return storage.GetObjectOutput{}, mapFSError(statErr)
	}
	if info.IsDir() {
		_ = f.Close()
		return storage.GetObjectOutput{}, storage.ErrConflict
	}

	if emptySlice {
		_ = f.Close()
		return storage.GetObjectOutput{
			Object:     obj,
			Body:       io.NopCloser(bytes.NewReader(nil)),
			StatusCode: statusCode,
		}, nil
	}

	if resolvedRange != nil {
		if _, err := f.Seek(resolvedRange.Start, io.SeekStart); err != nil {
			_ = f.Close()
			return storage.GetObjectOutput{}, fmt.Errorf("seek range start: %w", err)
		}
		return storage.GetObjectOutput{
			Object:       obj,
			Body:         &rangeReadCloser{r: io.LimitReader(f, resolvedRange.Length), f: f},
			ContentRange: resolvedRange,
			StatusCode:   statusCode,
		}, nil
	}

	return storage.GetObjectOutput{
		Object:     obj,
		Body:       f,
		StatusCode: http.StatusOK,
	}, nil
}

func resolveFiletreeGetSlice(ctx context.Context, obj *storage.Object, in storage.GetObjectInput) (*storage.ResolvedRange, int, bool, error) {
	if in.PartNumber > 0 {
		parts, pErr := sqlitecommon.SelectObjectParts(ctx, obj.ID)
		if pErr != nil {
			return nil, 0, false, pErr
		}
		obj.PartsCount = len(parts)
		sc, pr, partCS, rErr := storage.ResolveObjectPartSlice(*obj, parts, in.PartNumber)
		if rErr != nil {
			return nil, 0, false, rErr
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		return pr, sc, pr == nil, nil
	}
	partsCount, cErr := sqlitecommon.CountObjectParts(ctx, obj.ID)
	if cErr != nil {
		return nil, 0, false, cErr
	}
	obj.PartsCount = partsCount
	if in.Range != nil {
		rr, rErr := in.Range.Resolve(obj.Size)
		if rErr != nil {
			return nil, 0, false, rErr
		}
		return &rr, http.StatusPartialContent, false, nil
	}
	return nil, http.StatusOK, false, nil
}

type rangeReadCloser struct {
	r io.Reader
	f *os.File
}

func (rc *rangeReadCloser) Read(p []byte) (int, error) {
	return rc.r.Read(p)
}

func (rc *rangeReadCloser) Close() error {
	return rc.f.Close()
}

func (fb *FiletreeBackend) HeadObject(ctx context.Context, in storage.HeadObjectInput) (storage.Object, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, false); err != nil {
		return storage.Object{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}
	if in.VersionID != "" && in.VersionID != storage.NullVersionID {
		return storage.Object{}, storage.ErrNoSuchVersion
	}

	obj, err := selectObject(ctx, b.ID, key)
	if err != nil {
		if in.VersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return storage.Object{}, storage.ErrNoSuchVersion
		}
		return storage.Object{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.Object{}, storage.ErrCorruptedObject
	}
	if err := storage.ValidateReadSSECustomer(storage.SSEAlgorithmNone, "", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.Object{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, err
	}
	info, statErr := root.Stat(key)
	_ = root.Close()
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, mapFSError(statErr)
	}
	if info.IsDir() {
		return storage.Object{}, storage.ErrConflict
	}

	if err := storage.EvaluatePreconditions(&obj, in.Preconditions, false); err != nil {
		return storage.Object{}, err
	}

	if in.PartNumber > 0 {
		parts, pErr := sqlitecommon.SelectObjectParts(ctx, obj.ID)
		if pErr != nil {
			return storage.Object{}, pErr
		}
		obj.PartsCount = len(parts)
		_, pr, partCS, rErr := storage.ResolveObjectPartSlice(obj, parts, in.PartNumber)
		if rErr != nil {
			return storage.Object{}, rErr
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		return obj, nil
	}

	partsCount, cErr := sqlitecommon.CountObjectParts(ctx, obj.ID)
	if cErr != nil {
		return storage.Object{}, cErr
	}
	obj.PartsCount = partsCount
	return obj, nil
}

func (fb *FiletreeBackend) ListObjectParts(ctx context.Context, in storage.ListObjectPartsInput) (storage.ListObjectPartsOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	maxParts, marker, err := storage.NormalizeListObjectPartsInput(in)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if in.VersionID != "" && in.VersionID != storage.NullVersionID {
		return storage.ListObjectPartsOutput{}, storage.ErrNoSuchVersion
	}

	obj, err := selectObject(ctx, b.ID, key)
	if err != nil {
		if in.VersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return storage.ListObjectPartsOutput{}, storage.ErrNoSuchVersion
		}
		return storage.ListObjectPartsOutput{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.ListObjectPartsOutput{}, storage.ErrCorruptedObject
	}
	if err := storage.ValidateReadSSECustomer(storage.SSEAlgorithmNone, "", in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storage.ListObjectPartsOutput{}, storage.ErrCorruptedObject
		}
		return storage.ListObjectPartsOutput{}, err
	}
	info, statErr := root.Stat(key)
	_ = root.Close()
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return storage.ListObjectPartsOutput{}, storage.ErrCorruptedObject
		}
		return storage.ListObjectPartsOutput{}, mapFSError(statErr)
	}
	if info.IsDir() {
		return storage.ListObjectPartsOutput{}, storage.ErrConflict
	}

	totalParts, err := sqlitecommon.CountObjectParts(ctx, obj.ID)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	obj.PartsCount = totalParts

	out := storage.ListObjectPartsOutput{
		Object:           obj,
		TotalPartsCount:  totalParts,
		PartNumberMarker: marker,
		MaxParts:         maxParts,
	}
	if totalParts == 0 {
		return out, nil
	}

	parts, err := sqlitecommon.SelectObjectPartsPage(ctx, obj.ID, marker, maxParts+1)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if len(parts) > maxParts {
		out.IsTruncated = true
		parts = parts[:maxParts]
		out.NextPartNumberMarker = parts[len(parts)-1].PartNumber
	}
	out.Parts = parts
	return out, nil
}

func (fb *FiletreeBackend) DeleteObject(ctx context.Context, in storage.DeleteObjectInput) (storage.DeleteObjectOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if in.VersionID != "" && in.VersionID != storage.NullVersionID {
		return storage.DeleteObjectOutput{}, nil
	}

	unlockKey := fb.keyLock.Lock(keyLockID{bucketID: b.ID, key: key})
	defer unlockKey()

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return storage.DeleteObjectOutput{}, err
		}
		root = nil
	} else {
		defer func() { _ = root.Close() }()
		if info, statErr := root.Stat(key); statErr == nil {
			if info.IsDir() {
				return storage.DeleteObjectOutput{}, storage.ErrConflict
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return storage.DeleteObjectOutput{}, mapFSError(statErr)
		}
	}

	existed, err := sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (bool, error) {
		existing, err := selectObjectOptional(txCtx, b.ID, key)
		if err != nil {
			return false, err
		}
		if existing == nil {
			return false, nil
		}
		if in.VersionID == "" && in.IfCurrentMatch != nil && (existing.IsDeleteMarker || !in.IfCurrentMatch.Matches(existing.VersionID, existing.CreatedAt, existing.UpdatedAt, existing.ETag)) {
			return false, nil
		}
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", existing.ID); err != nil {
			return false, err
		}
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = MAX(0, logical_bytes - ?), object_count = MAX(0, object_count - 1), updated_at = ?
			WHERE id = ?`,
			existing.Size, nowUTC(txCtx), b.ID,
		); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if !existed {
		return storage.DeleteObjectOutput{}, nil
	}
	out := storage.DeleteObjectOutput{
		VersionID: in.VersionID,
		Deleted:   true,
	}
	if root == nil {
		return out, nil
	}

	if err := root.Remove(key); err != nil && !errors.Is(err, os.ErrNotExist) {
		fb.markDirtyScan(ctx, b.ID)
		return storage.DeleteObjectOutput{}, mapFSError(err)
	}
	fb.pruneEmptyParents(root, key)
	if !fb.devMode {
		_ = layout.SyncRootDir(root, rootParentDir(key))
	}
	return out, nil
}
