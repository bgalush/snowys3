package cas

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

// digestLock(sha256), commits metadata under QuotaManager.WriteGateCommit, and eagerly unlinks
// any overwritten unreferenced blobs.
func (b *Backend) PutObject(ctx context.Context, in storage.PutObjectInput) (storage.Object, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.Object{}, err
	}
	if in.ContentLength > 0 && in.Body == nil {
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
	tagsJSON, err := storage.EncodeTagsJSON(in.Tags)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.Object{}, err
	}
	hdrs := sqlitecommon.ObjectHTTPHeaders{
		CacheControl:            in.CacheControl,
		ContentDisposition:      in.ContentDisposition,
		ContentEncoding:         in.ContentEncoding,
		ContentLanguage:         in.ContentLanguage,
		Expires:                 in.Expires,
		WebsiteRedirectLocation: in.WebsiteRedirectLocation,
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}
	resolvedSSE, err := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, bucket.DefaultSSEAlgorithm)
	if err != nil {
		return storage.Object{}, err
	}
	if resolvedSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
		return storage.Object{}, storage.ErrSSENotConfigured
	}
	if err := storage.ValidateWriteObjectLock(bucket.ObjectLockEnabled, in.Retention, in.LegalHold, date.Now(ctx).UTC()); err != nil {
		return storage.Object{}, err
	}

	existingObj, err := selectLatestObjectOptional(ctx, bucket.ID, in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(liveLatestObject(existingObj), in.Preconditions, true); err != nil {
		return storage.Object{}, err
	}

	existingBytes, isNewObj, err := preflightWriteQuota(ctx, bucket, in.Key, existingObj)
	if err != nil {
		return storage.Object{}, err
	}
	res, err := b.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:              bucket.ID,
		StorageType:           storage.StorageCAS,
		ContentLength:         in.ContentLength,
		PhysicalContentLength: encryptedPhysicalLength(in.ContentLength, resolvedSSE),
		ExistingBytes:         existingBytes,
		IsNewObject:           isNewObj,
	}, b.quotaSnapshotFn(bucket.ID))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	staged, err := b.stagePayload(in.Body, in.ContentLength, res, validator, resolvedSSE)
	if err != nil {
		return storage.Object{}, err
	}
	defer staged.cleanup()
	if staged.checksum.Algorithm.Valid() {
		staged.checksum.Type = storage.ChecksumTypeFullObject
	}

	obj, oldBlobs, err := b.commitPutObjectUnderDigestLock(ctx, res, &staged, bucket.ID, in.Key, contentType, metaJSON, tagsJSON, hdrs, in.Preconditions, objectWriteLock{
		retention:                  in.Retention,
		legalHold:                  in.LegalHold,
		requireIntegrityForDefault: in.RequireIntegrityHeaderForDefaultRetention,
	})
	if err != nil {
		return storage.Object{}, err
	}

	if len(oldBlobs) > 0 {
		if unlinkErr := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), oldBlobs); unlinkErr != nil {
			return storage.Object{}, unlinkErr
		}
	}
	return obj, nil
}

type objectWriteLock struct {
	retention                  *storage.ObjectRetention
	legalHold                  storage.LegalHoldStatus
	requireIntegrityForDefault bool
}

func (b *Backend) commitPutObjectUnderDigestLock(
	ctx context.Context,
	res *quota.Reservation,
	staged *stagedBlob,
	bucketID int64,
	key string,
	contentType string,
	metaJSON string,
	tagsJSON string,
	hdrs sqlitecommon.ObjectHTTPHeaders,
	cond storage.Preconditions,
	lock objectWriteLock,
) (storage.Object, []blobRef, error) {
	unlock := b.digestLock.Lock(staged.sha256Hex)
	defer unlock()

	wroteNewDiskFile, err := b.ensureBlobOnDiskLocked(ctx, staged)
	if err != nil {
		if wroteNewDiskFile {
			b.cleanupUncommittedBlobLocked(context.WithoutCancel(ctx), staged.sha256Hex, staged.blobPath)
		}
		return storage.Object{}, nil, err
	}

	var (
		committed storage.Object
		oldBlobs  []blobRef
	)
	commitErr := b.quota.WriteGateCommitWithInFlight(ctx, b.gate, res, bucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		bucket, err := selectCASBucketByID(txCtx, bucketID)
		if err != nil {
			return err
		}

		now := date.Now(txCtx).UTC()
		if err := storage.ValidateWriteObjectLock(bucket.ObjectLockEnabled, lock.retention, lock.legalHold, now); err != nil {
			return err
		}
		if lock.requireIntegrityForDefault && bucket.ObjectLockDefault != nil {
			return storage.NewS3Error(storage.ErrInvalidRequest, "Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters")
		}
		blobID, err := upsertBlobRow(txCtx, staged, now)
		if err != nil {
			return err
		}

		existingObj, err := selectLatestObjectOptional(txCtx, bucket.ID, key)
		if err != nil {
			return err
		}
		if err := storage.EvaluatePreconditions(liveLatestObject(existingObj), cond, true); err != nil {
			return err
		}

		plan, err := planVersionedWrite(txCtx, bucket, key, existingObj)
		if err != nil {
			return err
		}
		if err := checkBucketWriteQuota(bucket, otherInFlightBucketBytes, plan.oldSize, staged.size, plan.deltaObjects); err != nil {
			return err
		}

		oldBlobs, err = collectReplacedObjectBlobsTx(txCtx, plan.replacedObj, staged.sha256Hex)
		if err != nil {
			return err
		}

		var objSHA *string
		if staged.sseAlg == "" && staged.sseCustomerAlg == "" {
			shaCopy := staged.sha256Hex
			objSHA = &shaCopy
		}
		resolvedRetention := storage.ResolveWriteRetention(bucket.ObjectLockDefault, lock.retention, now)
		objID, err := writeVersionedObjectRowTx(txCtx, bucket.ID, key, plan, versionedRowPayload{
			size:                 staged.size,
			etag:                 staged.md5Hex,
			sha256:               objSHA,
			contentType:          contentType,
			metaJSON:             metaJSON,
			tagsJSON:             tagsJSON,
			hdrs:                 hdrs,
			checksum:             staged.checksum,
			retention:            resolvedRetention,
			legalHold:            lock.legalHold,
			sseAlgorithm:         staged.sseAlg,
			sseCustomerAlgorithm: staged.sseCustomerAlg,
			sseCustomerKeyMD5:    staged.sseCustomerKeyMD5Val,
		}, now)
		if err != nil {
			return err
		}

		if err := db.Table("object_segments").Insert(txCtx, db.Values{
			"object_id":   objID,
			"seq":         0,
			"byte_offset": int64(0),
			"blob_offset": int64(0),
			"size":        staged.size,
			"blob_id":     blobID,
		}); err != nil {
			return err
		}

		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = MAX(0, logical_bytes + ?), object_count = MAX(0, object_count + ?), updated_at = ?
			WHERE id = ?
		`, staged.size-plan.oldSize, plan.deltaObjects, now, bucket.ID); err != nil {
			return err
		}

		committed, err = selectObjectByID(txCtx, objID)
		return err
	})
	if commitErr != nil {
		if wroteNewDiskFile {
			b.cleanupUncommittedBlobLocked(context.WithoutCancel(ctx), staged.sha256Hex, staged.blobPath)
		}
		return storage.Object{}, nil, commitErr
	}

	return committed, oldBlobs, nil
}

func checkBucketWriteQuota(bucket storage.Bucket, otherInFlightBucketBytes, oldSize, newSize, deltaObjects int64) error {
	if bucket.MaxBytes > 0 && bucket.LogicalBytes+otherInFlightBucketBytes-oldSize+newSize > bucket.MaxBytes {
		return storage.ErrQuotaExceeded
	}
	if deltaObjects > 0 && bucket.MaxObjects > 0 && bucket.ObjectCount+deltaObjects > bucket.MaxObjects {
		return storage.ErrQuotaExceeded
	}
	return nil
}

func collectReplacedObjectBlobsTx(txCtx context.Context, replacedObj *storage.Object, keepSHA string) ([]blobRef, error) {
	if replacedObj == nil || replacedObj.IsDeleteMarker {
		return nil, nil
	}
	refs, err := selectObjectBlobRefs(txCtx, replacedObj.ID)
	if err != nil {
		return nil, err
	}
	return filterBlobRefsExcludingSHA(refs, keepSHA), nil
}

// GetObject loads object and segment metadata via read-only SQLite queries, enforces corruption
// and preconditions, and returns a lock-free single- or multi-segment streaming reader.
func (b *Backend) GetObject(ctx context.Context, in storage.GetObjectInput) (storage.GetObjectOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, in.Range != nil); err != nil {
		return storage.GetObjectOutput{}, err
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}

	obj, err := selectObjectForRead(ctx, bucket.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.GetObjectOutput{}, fmt.Errorf("%w: object %q is flagged corrupted", storage.ErrCorruptedObject, in.Key)
	}
	if err := b.validateObjectReadSSE(ctx, obj, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.EvaluatePreconditions(&obj, in.Preconditions, false); err != nil {
		return storage.GetObjectOutput{}, err
	}

	segments, err := selectObjectSegmentsWithBlobs(ctx, obj.ID)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}

	slices, contentRange, statusCode, emptyBody, err := b.resolveGetObjectSlices(ctx, &obj, segments, in)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if emptyBody {
		return storage.GetObjectOutput{
			Object:     obj,
			Body:       io.NopCloser(bytes.NewReader(nil)),
			StatusCode: statusCode,
		}, nil
	}

	body, err := newMultiSegmentReader(ctx, b, slices, in.SSECustomerKey)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}

	return storage.GetObjectOutput{
		Object:       obj,
		Body:         body,
		ContentRange: contentRange,
		StatusCode:   statusCode,
	}, nil
}

func (b *Backend) resolveGetObjectSlices(
	ctx context.Context,
	obj *storage.Object,
	segments []segmentWithBlob,
	in storage.GetObjectInput,
) ([]segmentSlice, *storage.ResolvedRange, int, bool, error) {
	if in.PartNumber > 0 {
		parts, err := sqlitecommon.SelectObjectParts(ctx, obj.ID)
		if err != nil {
			return nil, nil, 0, false, err
		}
		obj.PartsCount = len(parts)
		sc, pr, partCS, err := storage.ResolveObjectPartSlice(*obj, parts, in.PartNumber)
		if err != nil {
			return nil, nil, 0, false, err
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		if pr == nil {
			if err := verifySegmentsNotCorrupted(segments); err != nil {
				return nil, nil, 0, false, err
			}
			return nil, nil, sc, true, nil
		}
		slices := sliceSegmentsForRange(segments, pr.Start, pr.Length)
		if err := verifySlicesNotCorrupted(slices); err != nil {
			return nil, nil, 0, false, err
		}
		return slices, pr, sc, false, nil
	}

	partsCount, err := sqlitecommon.CountObjectParts(ctx, obj.ID)
	if err != nil {
		return nil, nil, 0, false, err
	}
	obj.PartsCount = partsCount

	if in.Range != nil {
		resolved, err := in.Range.Resolve(obj.Size)
		if err != nil {
			return nil, nil, 0, false, err
		}
		slices := sliceSegmentsForRange(segments, resolved.Start, resolved.Length)
		if err := verifySlicesNotCorrupted(slices); err != nil {
			return nil, nil, 0, false, err
		}
		return slices, &resolved, http.StatusPartialContent, false, nil
	}

	if err := verifySegmentsNotCorrupted(segments); err != nil {
		return nil, nil, 0, false, err
	}
	if obj.Size == 0 {
		if len(segments) > 0 {
			rc, err := b.OpenRange(ctx, segments[0].Blob, 0, 0)
			if err != nil {
				return nil, nil, 0, false, err
			}
			_ = rc.Close()
		}
		return nil, nil, http.StatusOK, true, nil
	}
	return sliceSegmentsForRange(segments, 0, obj.Size), nil, http.StatusOK, false, nil
}

func verifySegmentsNotCorrupted(segments []segmentWithBlob) error {
	for _, seg := range segments {
		if seg.Blob.CorruptedAt != nil {
			return fmt.Errorf("%w: blob %s is flagged corrupted", storage.ErrCorruptedObject, seg.Blob.SHA256)
		}
	}
	return nil
}

func verifySlicesNotCorrupted(slices []segmentSlice) error {
	for _, sl := range slices {
		if sl.blob.CorruptedAt != nil {
			return fmt.Errorf("%w: blob %s is flagged corrupted", storage.ErrCorruptedObject, sl.blob.SHA256)
		}
	}
	return nil
}

// HeadObject returns object metadata after verifying integrity and HTTP/S3 preconditions.
func (b *Backend) HeadObject(ctx context.Context, in storage.HeadObjectInput) (storage.Object, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, false); err != nil {
		return storage.Object{}, err
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}

	obj, err := selectObjectForRead(ctx, bucket.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.Object{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.Object{}, fmt.Errorf("%w: object %q is flagged corrupted", storage.ErrCorruptedObject, in.Key)
	}
	if !in.SkipSSEValidation {
		if err := b.validateObjectReadSSE(ctx, obj, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
			return storage.Object{}, err
		}
	}

	hasCorruptBlob, err := db.SelectOne[int](ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM object_segments os
			JOIN blobs b ON b.id = os.blob_id
			WHERE os.object_id = ? AND b.corrupted_at IS NOT NULL
		)
	`, obj.ID)
	if err != nil {
		return storage.Object{}, err
	}
	if hasCorruptBlob != 0 {
		return storage.Object{}, fmt.Errorf("%w: object %q references corrupted blob", storage.ErrCorruptedObject, in.Key)
	}

	if err := storage.EvaluatePreconditions(&obj, in.Preconditions, false); err != nil {
		return storage.Object{}, err
	}

	if in.PartNumber > 0 {
		parts, err := sqlitecommon.SelectObjectParts(ctx, obj.ID)
		if err != nil {
			return storage.Object{}, err
		}
		obj.PartsCount = len(parts)
		_, pr, partCS, err := storage.ResolveObjectPartSlice(obj, parts, in.PartNumber)
		if err != nil {
			return storage.Object{}, err
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		return obj, nil
	}

	partsCount, err := sqlitecommon.CountObjectParts(ctx, obj.ID)
	if err != nil {
		return storage.Object{}, err
	}
	obj.PartsCount = partsCount
	return obj, nil
}

// ListObjectParts returns paginated completed-object part metadata for GetObjectAttributes.
func (b *Backend) ListObjectParts(ctx context.Context, in storage.ListObjectPartsInput) (storage.ListObjectPartsOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	maxParts, marker, err := storage.NormalizeListObjectPartsInput(in)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	obj, err := selectObjectForRead(ctx, bucket.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if obj.CorruptedAt != nil {
		return storage.ListObjectPartsOutput{}, fmt.Errorf("%w: object %q is flagged corrupted", storage.ErrCorruptedObject, in.Key)
	}
	if err := b.validateObjectReadSSE(ctx, obj, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.ListObjectPartsOutput{}, err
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

// DeleteObject handles unversioned permanent deletion, delete-marker insertion on enabled/suspended
// buckets, and version-specific permanent deletion with automatic promotion of the next newest version.
func (b *Backend) DeleteObject(ctx context.Context, in storage.DeleteObjectInput) (storage.DeleteObjectOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.DeleteObjectOutput{}, err
	}

	type deleteResult struct {
		out      storage.DeleteObjectOutput
		oldBlobs []blobRef
	}

	res, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (deleteResult, error) {
		bucket, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return deleteResult{}, err
		}

		now := date.Now(txCtx).UTC()
		if in.VersionID != "" {
			out, refs, err := deleteObjectByVersionTx(txCtx, bucket.ID, in.Key, in.VersionID, in.BypassGovernanceRetention, now)
			return deleteResult{out: out, oldBlobs: refs}, err
		}
		if in.IfCurrentMatch != nil {
			current, err := selectLatestObjectOptional(txCtx, bucket.ID, in.Key)
			if err != nil {
				return deleteResult{}, err
			}
			if current == nil || current.IsDeleteMarker || !in.IfCurrentMatch.Matches(current.VersionID, current.CreatedAt, current.UpdatedAt, current.ETag) {
				return deleteResult{}, nil
			}
		}

		switch storage.PlanUnversionedDelete(bucket.VersioningStatus) {
		case storage.DeleteObjectInsertEnabledMarker:
			out, err := insertEnabledDeleteMarkerTx(txCtx, bucket.ID, in.Key, now)
			return deleteResult{out: out}, err
		case storage.DeleteObjectInsertSuspendedMarker:
			out, refs, err := insertSuspendedDeleteMarkerTx(txCtx, bucket.ID, in.Key, now)
			return deleteResult{out: out, oldBlobs: refs}, err
		case storage.DeleteObjectUnversioned:
			out, refs, err := deleteUnversionedObjectTx(txCtx, bucket.ID, in.Key, now)
			return deleteResult{out: out, oldBlobs: refs}, err
		default:
			out, refs, err := deleteUnversionedObjectTx(txCtx, bucket.ID, in.Key, now)
			return deleteResult{out: out, oldBlobs: refs}, err
		}
	})
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.DeleteObjectOutput{}, err
		}
	}
	return res.out, nil
}
