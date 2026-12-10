package cas

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

type copyObjectResult struct {
	obj      storage.Object
	oldBlobs []blobRef
}

type preparedCopyChecksum struct {
	snapSrcID      int64
	snapSrcETag    string
	snapSrcSize    int64
	checksum       storage.ChecksumValues
	hasPrecomputed bool
}

// CopyObject performs zero-copy segment cloning between two `cas` buckets (or within one bucket).
func (b *Backend) CopyObject(ctx context.Context, in storage.CopyObjectInput) (storage.Object, error) {
	if err := validateCASKey(in.SourceKey); err != nil {
		return storage.Object{}, err
	}
	if err := validateCASKey(in.DestKey); err != nil {
		return storage.Object{}, err
	}
	if in.ChecksumAlgorithm != storage.ChecksumNone {
		parsedAlg, err := storage.ParseChecksumAlgorithm(string(in.ChecksumAlgorithm))
		if err != nil {
			return storage.Object{}, err
		}
		in.ChecksumAlgorithm = parsedAlg
	}
	replaceTags, err := storage.ParseTaggingDirective(in.TaggingDirective)
	if err != nil {
		return storage.Object{}, err
	}
	var replaceTagsJSON string
	if replaceTags {
		if err := storage.ValidateObjectTags(in.Tags); err != nil {
			return storage.Object{}, err
		}
		replaceTagsJSON, err = storage.EncodeTagsJSON(in.Tags)
		if err != nil {
			return storage.Object{}, err
		}
	}

	var replaceContentType string
	var replaceMetaJSON string
	if in.ReplaceMetadata {
		replaceContentType = storage.NormalizeContentType(in.ContentType)
		normMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
		if err != nil {
			return storage.Object{}, err
		}
		replaceMetaJSON, err = sqlitecommon.EncodeUserMetadata(normMeta)
		if err != nil {
			return storage.Object{}, err
		}
	}

	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.Object{}, err
	}
	dstBucketInit, err := selectCASBucketByName(ctx, in.DestBucket)
	if err != nil {
		return storage.Object{}, err
	}
	dstSSE, err := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, dstBucketInit.DefaultSSEAlgorithm)
	if err != nil {
		return storage.Object{}, err
	}
	if dstSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
		return storage.Object{}, storage.ErrSSENotConfigured
	}
	if err := storage.ValidateWriteObjectLock(dstBucketInit.ObjectLockEnabled, in.Retention, in.LegalHold, date.Now(ctx).UTC()); err != nil {
		return storage.Object{}, err
	}

	srcBucketInit, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return storage.Object{}, err
	}
	srcObjInit, err := selectObjectForRead(ctx, srcBucketInit.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return storage.Object{}, err
	}
	if err := b.validateObjectReadSSE(ctx, srcObjInit, in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.Object{}, err
	}

	if !canZeroCopySSE(objectSSEMode(srcObjInit), dstSSE.Mode) {
		return b.copyObjectStreaming(ctx, in, replaceTags)
	}

	const maxCopyAttempts = 3
	res, err := b.commitCopyObjectWithRetry(ctx, dstBucketInit.ID, in, replaceContentType, replaceMetaJSON, replaceTags, replaceTagsJSON, maxCopyAttempts)
	if err != nil {
		if errors.Is(err, errCopyMustStream) {
			return b.copyObjectStreaming(ctx, in, replaceTags)
		}
		return storage.Object{}, err
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.Object{}, err
		}
	}
	return res.obj, nil
}

var errCopyMustStream = errors.New("copy encryption mode requires streaming re-encryption")

func objectSSEMode(obj storage.Object) storage.SSEMode {
	if obj.SSECustomerAlgorithm != "" {
		return storage.SSEModeSSEC
	}
	if obj.SSEAlgorithm != "" {
		return storage.SSEModeSSES3
	}
	return storage.SSEModeNone
}

func uploadSSEMode(u storage.MultipartUpload) storage.SSEMode {
	if u.SSECustomerAlgorithm != "" {
		return storage.SSEModeSSEC
	}
	if u.SSEAlgorithm != "" {
		return storage.SSEModeSSES3
	}
	return storage.SSEModeNone
}

func canZeroCopySSE(srcMode, dstMode storage.SSEMode) bool {
	return (srcMode == storage.SSEModeNone && dstMode == storage.SSEModeNone) ||
		(srcMode == storage.SSEModeSSES3 && dstMode == storage.SSEModeSSES3)
}

func (b *Backend) validateObjectReadSSE(ctx context.Context, obj storage.Object, custAlg storage.SSEAlgorithm, custKey []byte, custKeyMD5 string) error {
	if err := storage.ValidateReadSSECustomer(obj.SSECustomerAlgorithm, obj.SSECustomerKeyMD5, custAlg, custKey, custKeyMD5); err != nil {
		return err
	}
	if obj.SSEAlgorithm != "" && !b.keyRing.CanEncrypt() {
		// Only canonical 0-byte SSE-S3 objects (which reference the unencrypted 0-byte
		// raw blob with no wrapped_dek) remain readable without the master keyring.
		// Non-empty SSE-S3 objects must fail closed even if blob metadata is corrupt.
		if obj.Size != 0 {
			return fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
		hasNonEmptyOrWrappedBlob, err := db.SelectOne[int](ctx, `
			SELECT EXISTS(
				SELECT 1
				FROM object_segments os
				JOIN blobs b ON b.id = os.blob_id
				WHERE os.object_id = ?
				  AND (b.wrapped_dek IS NOT NULL OR b.encoding != ? OR b.size != 0 OR os.size != 0)
			)
		`, obj.ID, sse.EncodingRaw)
		if err != nil {
			return err
		}
		if hasNonEmptyOrWrappedBlob != 0 {
			return fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
	}
	return nil
}

func (b *Backend) copyObjectStreaming(ctx context.Context, in storage.CopyObjectInput, replaceTags bool) (storage.Object, error) {
	srcBucket, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return storage.Object{}, err
	}
	getOut, err := b.GetObject(ctx, storage.GetObjectInput{
		Bucket:               in.SourceBucket,
		Key:                  in.SourceKey,
		VersionID:            in.SourceVersionID,
		Preconditions:        in.SourcePreconditions,
		SSECustomerAlgorithm: in.CopySourceSSECustomerAlgorithm,
		SSECustomerKey:       in.CopySourceSSECustomerKey,
		SSECustomerKeyMD5:    in.CopySourceSSECustomerKeyMD5,
	})
	if err != nil {
		if errors.Is(err, storage.ErrNotModified) {
			return storage.Object{}, storage.ErrPreconditionFailed
		}
		return storage.Object{}, err
	}
	if getOut.Body != nil {
		defer func() { _ = getOut.Body.Close() }()
	}

	contentType := getOut.Object.ContentType
	cacheControl := getOut.Object.CacheControl
	contentDisposition := getOut.Object.ContentDisposition
	contentEncoding := getOut.Object.ContentEncoding
	contentLanguage := getOut.Object.ContentLanguage
	expires := getOut.Object.Expires
	userMeta := getOut.Object.UserMetadata
	websiteRedirect := getOut.Object.WebsiteRedirectLocation
	if in.ReplaceMetadata {
		contentType = in.ContentType
		cacheControl = in.CacheControl
		contentDisposition = in.ContentDisposition
		contentEncoding = in.ContentEncoding
		contentLanguage = in.ContentLanguage
		expires = in.Expires
		userMeta = in.UserMetadata
		websiteRedirect = ""
	}
	if in.HasWebsiteRedirectLocation {
		websiteRedirect = in.WebsiteRedirectLocation
	}
	if err := storage.ValidateWebsiteRedirectLocation(websiteRedirect); err != nil {
		return storage.Object{}, err
	}

	var tags map[string]string
	if replaceTags {
		tags = in.Tags
	} else if getOut.Object.TagCount > 0 {
		tagOut, tagErr := b.GetObjectTagging(ctx, storage.GetObjectTaggingInput{
			Bucket:    in.SourceBucket,
			Key:       in.SourceKey,
			VersionID: getOut.Object.VersionID,
		})
		if tagErr != nil {
			return storage.Object{}, tagErr
		}
		tags = tagOut.Tags
	}

	targetChecksumAlg := in.ChecksumAlgorithm
	if targetChecksumAlg == storage.ChecksumNone && getOut.Object.Checksum.Algorithm.Valid() {
		targetChecksumAlg = getOut.Object.Checksum.Algorithm
	}

	dstObj, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:                  in.DestBucket,
		Key:                     in.DestKey,
		ContentLength:           getOut.Object.Size,
		Body:                    getOut.Body,
		ContentType:             contentType,
		CacheControl:            cacheControl,
		ContentDisposition:      contentDisposition,
		ContentEncoding:         contentEncoding,
		ContentLanguage:         contentLanguage,
		Expires:                 expires,
		UserMetadata:            userMeta,
		Tags:                    tags,
		Preconditions:           in.DestPreconditions,
		Checksum:                storage.ChecksumSpec{Algorithm: targetChecksumAlg},
		Retention:               in.Retention,
		LegalHold:               in.LegalHold,
		SSEAlgorithm:            in.SSEAlgorithm,
		SSECustomerAlgorithm:    in.SSECustomerAlgorithm,
		SSECustomerKey:          in.SSECustomerKey,
		SSECustomerKeyMD5:       in.SSECustomerKeyMD5,
		WebsiteRedirectLocation: websiteRedirect,
	})
	if err != nil {
		return storage.Object{}, err
	}
	if srcBucket.VersioningStatus != storage.VersioningUnversioned {
		dstObj.CopySourceVersionID = getOut.Object.VersionID
	}
	return dstObj, nil
}

func (b *Backend) commitCopyObjectWithRetry(
	ctx context.Context,
	dstBucketID int64,
	in storage.CopyObjectInput,
	replaceContentType, replaceMetaJSON string,
	replaceTags bool,
	replaceTagsJSON string,
	maxAttempts int,
) (copyObjectResult, error) {
	var res copyObjectResult
	for attempt := range maxAttempts {
		var prepCS preparedCopyChecksum
		if in.ChecksumAlgorithm.Valid() {
			var (
				retry bool
				err   error
			)
			prepCS, retry, err = b.prepareCopyObjectChecksum(ctx, in, attempt+1 < maxAttempts)
			if err != nil {
				return copyObjectResult{}, err
			}
			if retry {
				continue
			}
		}

		commitErr := b.quota.WriteGateCommitWithInFlight(ctx, b.gate, nil, dstBucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
			var txErr error
			res, txErr = copyObjectTx(txCtx, in, replaceContentType, replaceMetaJSON, replaceTags, replaceTagsJSON, prepCS, otherInFlightBucketBytes)
			return txErr
		})
		if errors.Is(commitErr, errCopySourceChanged) {
			if attempt+1 < maxAttempts {
				continue
			}
			return copyObjectResult{}, storage.ErrConflict
		}
		if commitErr != nil {
			return copyObjectResult{}, commitErr
		}
		return res, nil
	}
	return res, nil
}

func (b *Backend) prepareCopyObjectChecksum(ctx context.Context, in storage.CopyObjectInput, canRetry bool) (preparedCopyChecksum, bool, error) {
	srcBucket, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return preparedCopyChecksum{}, false, err
	}
	srcObj, err := selectObjectForRead(ctx, srcBucket.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return preparedCopyChecksum{}, false, err
	}
	if srcObj.CorruptedAt != nil {
		return preparedCopyChecksum{}, false, fmt.Errorf("%w: source object %q is flagged corrupted", storage.ErrCorruptedObject, in.SourceKey)
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return preparedCopyChecksum{}, false, err
	}
	if srcObj.Checksum.Algorithm == in.ChecksumAlgorithm && srcObj.Checksum.Type == storage.ChecksumTypeFullObject && srcObj.Checksum.Value != "" {
		return preparedCopyChecksum{
			snapSrcID:      srcObj.ID,
			snapSrcETag:    srcObj.ETag,
			snapSrcSize:    srcObj.Size,
			checksum:       srcObj.Checksum,
			hasPrecomputed: true,
		}, false, nil
	}

	if srcObj.Size == 0 {
		val, err := storage.ComputeChecksumBase64(in.ChecksumAlgorithm, nil)
		if err != nil {
			return preparedCopyChecksum{}, false, err
		}
		return preparedCopyChecksum{
			snapSrcID:      srcObj.ID,
			snapSrcETag:    srcObj.ETag,
			snapSrcSize:    srcObj.Size,
			checksum:       storage.ChecksumValues{Algorithm: in.ChecksumAlgorithm, Type: storage.ChecksumTypeFullObject, Value: val},
			hasPrecomputed: true,
		}, false, nil
	}

	segs, err := selectObjectSegmentsWithBlobs(ctx, srcObj.ID)
	if err != nil {
		return preparedCopyChecksum{}, false, err
	}
	slices := sliceSegmentsForRange(segs, 0, srcObj.Size)
	for _, sl := range slices {
		if sl.blob.CorruptedAt != nil {
			return preparedCopyChecksum{}, false, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, sl.blob.SHA256)
		}
	}
	_, val, err := b.computeSegmentSlicesHashes(ctx, slices, false, in.ChecksumAlgorithm)
	if err != nil {
		if canRetry && errors.Is(err, storage.ErrCorruptedObject) {
			curObj, checkErr := selectObjectForRead(ctx, srcBucket.ID, in.SourceKey, in.SourceVersionID)
			if checkErr != nil || curObj.ID != srcObj.ID {
				return preparedCopyChecksum{}, true, nil
			}
		}
		return preparedCopyChecksum{}, false, err
	}
	return preparedCopyChecksum{
		snapSrcID:      srcObj.ID,
		snapSrcETag:    srcObj.ETag,
		snapSrcSize:    srcObj.Size,
		checksum:       storage.ChecksumValues{Algorithm: in.ChecksumAlgorithm, Type: storage.ChecksumTypeFullObject, Value: val},
		hasPrecomputed: true,
	}, false, nil
}

func resolveCopyObjectMetadata(
	srcObj storage.Object,
	in storage.CopyObjectInput,
	replaceContentType, replaceMetaJSON string,
) (string, string, sqlitecommon.ObjectHTTPHeaders, error) {
	if in.ReplaceMetadata {
		websiteRedirect := ""
		if in.HasWebsiteRedirectLocation {
			websiteRedirect = in.WebsiteRedirectLocation
		}
		if err := storage.ValidateWebsiteRedirectLocation(websiteRedirect); err != nil {
			return "", "", sqlitecommon.ObjectHTTPHeaders{}, err
		}
		return replaceContentType, replaceMetaJSON, sqlitecommon.ObjectHTTPHeaders{
			CacheControl:            in.CacheControl,
			ContentDisposition:      in.ContentDisposition,
			ContentEncoding:         in.ContentEncoding,
			ContentLanguage:         in.ContentLanguage,
			Expires:                 in.Expires,
			WebsiteRedirectLocation: websiteRedirect,
		}, nil
	}
	websiteRedirect := srcObj.WebsiteRedirectLocation
	if in.HasWebsiteRedirectLocation {
		websiteRedirect = in.WebsiteRedirectLocation
	}
	if err := storage.ValidateWebsiteRedirectLocation(websiteRedirect); err != nil {
		return "", "", sqlitecommon.ObjectHTTPHeaders{}, err
	}
	metaJSON, err := sqlitecommon.EncodeUserMetadata(srcObj.UserMetadata)
	if err != nil {
		return "", "", sqlitecommon.ObjectHTTPHeaders{}, err
	}
	return srcObj.ContentType, metaJSON, sqlitecommon.ObjectHTTPHeaders{
		CacheControl:            srcObj.CacheControl,
		ContentDisposition:      srcObj.ContentDisposition,
		ContentEncoding:         srcObj.ContentEncoding,
		ContentLanguage:         srcObj.ContentLanguage,
		Expires:                 srcObj.Expires,
		WebsiteRedirectLocation: websiteRedirect,
	}, nil
}

func copyObjectTx(
	txCtx context.Context,
	in storage.CopyObjectInput,
	replaceContentType, replaceMetaJSON string,
	replaceTags bool,
	replaceTagsJSON string,
	prepCS preparedCopyChecksum,
	otherInFlightBucketBytes int64,
) (copyObjectResult, error) {
	srcBucket, err := selectCASBucketByName(txCtx, in.SourceBucket)
	if err != nil {
		return copyObjectResult{}, err
	}
	dstBucket, err := selectCASBucketByName(txCtx, in.DestBucket)
	if err != nil {
		return copyObjectResult{}, err
	}

	srcObj, err := selectObjectForRead(txCtx, srcBucket.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return copyObjectResult{}, err
	}
	if prepCS.hasPrecomputed && (srcObj.ID != prepCS.snapSrcID || srcObj.ETag != prepCS.snapSrcETag || srcObj.Size != prepCS.snapSrcSize) {
		return copyObjectResult{}, errCopySourceChanged
	}
	if srcObj.CorruptedAt != nil {
		return copyObjectResult{}, fmt.Errorf("%w: source object %q is flagged corrupted", storage.ErrCorruptedObject, in.SourceKey)
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return copyObjectResult{}, err
	}

	srcSegs, err := selectObjectSegmentsWithBlobs(txCtx, srcObj.ID)
	if err != nil {
		return copyObjectResult{}, err
	}
	keepBlobIDs := make(map[int64]struct{}, len(srcSegs))
	for _, seg := range srcSegs {
		if seg.Blob.CorruptedAt != nil {
			return copyObjectResult{}, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, seg.Blob.SHA256)
		}
		keepBlobIDs[seg.BlobID] = struct{}{}
	}

	dstObj, err := selectLatestObjectOptional(txCtx, dstBucket.ID, in.DestKey)
	if err != nil {
		return copyObjectResult{}, err
	}
	if err := storage.EvaluatePreconditions(liveLatestObject(dstObj), in.DestPreconditions, true); err != nil {
		return copyObjectResult{}, err
	}

	plan, err := planVersionedWrite(txCtx, dstBucket, in.DestKey, dstObj)
	if err != nil {
		return copyObjectResult{}, err
	}
	if err := checkBucketWriteQuota(dstBucket, otherInFlightBucketBytes, plan.oldSize, srcObj.Size, plan.deltaObjects); err != nil {
		return copyObjectResult{}, err
	}

	contentType, metaJSON, hdrs, err := resolveCopyObjectMetadata(srcObj, in, replaceContentType, replaceMetaJSON)
	if err != nil {
		return copyObjectResult{}, err
	}

	tagsJSON := replaceTagsJSON
	if !replaceTags {
		tagsJSON, err = selectObjectTagsJSONByID(txCtx, srcObj.ID)
		if err != nil {
			return copyObjectResult{}, err
		}
	}

	dstChecksum, srcParts, err := resolveCopyChecksumAndPartsTx(txCtx, srcObj, prepCS)
	if err != nil {
		return copyObjectResult{}, err
	}

	now := date.Now(txCtx).UTC()
	if err := storage.ValidateWriteObjectLock(dstBucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
		return copyObjectResult{}, err
	}
	var oldBlobs []blobRef
	if plan.replacedObj != nil && !plan.replacedObj.IsDeleteMarker {
		refs, err := selectObjectBlobRefs(txCtx, plan.replacedObj.ID)
		if err != nil {
			return copyObjectResult{}, err
		}
		oldBlobs = filterBlobRefsExcludingIDs(refs, keepBlobIDs)
	}

	dstSSE, err := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, dstBucket.DefaultSSEAlgorithm)
	if err != nil {
		return copyObjectResult{}, err
	}
	if !canZeroCopySSE(objectSSEMode(srcObj), dstSSE.Mode) {
		return copyObjectResult{}, errCopyMustStream
	}

	resolvedRetention := storage.ResolveWriteRetention(dstBucket.ObjectLockDefault, in.Retention, now)
	dstObjID, err := writeVersionedObjectRowTx(txCtx, dstBucket.ID, in.DestKey, plan, versionedRowPayload{
		size:         srcObj.Size,
		etag:         srcObj.ETag,
		sha256:       srcObj.SHA256,
		contentType:  contentType,
		metaJSON:     metaJSON,
		tagsJSON:     tagsJSON,
		hdrs:         hdrs,
		checksum:     dstChecksum,
		retention:    resolvedRetention,
		legalHold:    in.LegalHold,
		sseAlgorithm: dstSSE.Algorithm,
	}, now)
	if err != nil {
		return copyObjectResult{}, err
	}

	segRows := make([]db.Values, 0, len(srcSegs))
	for _, seg := range srcSegs {
		segRows = append(segRows, db.Values{
			"object_id":   dstObjID,
			"seq":         seg.Seq,
			"byte_offset": seg.ByteOffset,
			"blob_offset": seg.BlobOffset,
			"size":        seg.Size,
			"blob_id":     seg.BlobID,
		})
	}
	if err := insertObjectSegmentsBatched(txCtx, segRows); err != nil {
		return copyObjectResult{}, err
	}

	if err := sqlitecommon.InsertObjectPartsFromSlice(txCtx, dstObjID, srcParts); err != nil {
		return copyObjectResult{}, err
	}

	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = MAX(0, logical_bytes + ?), object_count = MAX(0, object_count + ?), updated_at = ?
		WHERE id = ?
	`, srcObj.Size-plan.oldSize, plan.deltaObjects, now, dstBucket.ID); err != nil {
		return copyObjectResult{}, err
	}

	outObj, err := selectObjectByID(txCtx, dstObjID)
	if err != nil {
		return copyObjectResult{}, err
	}
	outObj.PartsCount = len(srcParts)
	if srcBucket.VersioningStatus != storage.VersioningUnversioned {
		outObj.CopySourceVersionID = srcObj.VersionID
	}
	return copyObjectResult{obj: outObj, oldBlobs: oldBlobs}, nil
}

func resolveCopyChecksumAndPartsTx(ctx context.Context, srcObj storage.Object, prepCS preparedCopyChecksum) (storage.ChecksumValues, []storage.ObjectPart, error) {
	dstChecksum := srcObj.Checksum
	preserveParts := true
	if prepCS.hasPrecomputed {
		dstChecksum = prepCS.checksum
		if srcObj.Checksum.Algorithm != prepCS.checksum.Algorithm {
			preserveParts = false
		}
	}
	if !preserveParts {
		return dstChecksum, nil, nil
	}
	srcParts, err := sqlitecommon.SelectObjectParts(ctx, srcObj.ID)
	if err != nil {
		return storage.ChecksumValues{}, nil, err
	}
	return dstChecksum, srcParts, nil
}

type renameResult struct {
	obj      storage.Object
	oldBlobs []blobRef
}

func validateRenameInput(in storage.RenameObjectInput) (string, error) {
	bucketName := in.Bucket
	if bucketName == "" {
		bucketName = in.SourceBucket
	}
	if bucketName == "" {
		return "", storage.ErrNoSuchBucket
	}
	if in.Bucket != "" && in.SourceBucket != "" && in.Bucket != in.SourceBucket {
		return "", fmt.Errorf("%w: rename requires same source and destination bucket", storage.ErrInvalidArgument)
	}
	if in.SourceVersionID != "" {
		return "", fmt.Errorf("%w: versionId is not supported on rename", storage.ErrInvalidArgument)
	}
	if err := validateCASKey(in.SourceKey); err != nil {
		return "", err
	}
	if err := validateCASKey(in.DestKey); err != nil {
		return "", err
	}
	return bucketName, nil
}

func deleteRenameDestinationTx(txCtx context.Context, bucketID int64, srcObj, dstObj storage.Object, now time.Time) ([]blobRef, error) {
	refs, err := selectObjectBlobRefs(txCtx, dstObj.ID)
	if err != nil {
		return nil, err
	}
	srcRefs, err := selectObjectBlobRefs(txCtx, srcObj.ID)
	if err != nil {
		return nil, err
	}
	keepIDs := make(map[int64]struct{}, len(srcRefs))
	for _, r := range srcRefs {
		keepIDs[r.ID] = struct{}{}
	}
	oldBlobs := filterBlobRefsExcludingIDs(refs, keepIDs)

	// Delete destination row before updating source key to satisfy objects_bucket_key_version_unique.
	if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", dstObj.ID); err != nil {
		return nil, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes - ?, object_count = object_count - 1, updated_at = ?
		WHERE id = ?
	`, dstObj.Size, now, bucketID); err != nil {
		return nil, err
	}
	return oldBlobs, nil
}

func renameObjectTx(txCtx context.Context, bucketName string, in storage.RenameObjectInput) (renameResult, error) {
	bucket, err := selectCASBucketByName(txCtx, bucketName)
	if err != nil {
		return renameResult{}, err
	}
	if bucket.VersioningStatus != storage.VersioningUnversioned {
		return renameResult{}, storage.NewS3Error(storage.ErrInvalidBucketState, "renameObject is not supported on versioned or suspended buckets")
	}

	srcObj, err := selectLatestObjectRequired(txCtx, bucket.ID, in.SourceKey)
	if err != nil {
		return renameResult{}, err
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return renameResult{}, err
	}

	if in.SourceKey == in.DestKey {
		if err := storage.EvaluatePreconditions(&srcObj, in.DestPreconditions, true); err != nil {
			return renameResult{}, err
		}
		return renameResult{obj: srcObj}, nil
	}

	dstObj, err := selectLatestObjectOptional(txCtx, bucket.ID, in.DestKey)
	if err != nil {
		return renameResult{}, err
	}
	if err := storage.EvaluatePreconditions(dstObj, in.DestPreconditions, true); err != nil {
		return renameResult{}, err
	}

	now := date.Now(txCtx).UTC()
	var oldBlobs []blobRef
	if dstObj != nil {
		oldBlobs, err = deleteRenameDestinationTx(txCtx, bucket.ID, srcObj, *dstObj, now)
		if err != nil {
			return renameResult{}, err
		}
	}

	if _, err := db.Exec(txCtx, "UPDATE objects SET key = ?, updated_at = ? WHERE id = ?", in.DestKey, now, srcObj.ID); err != nil {
		return renameResult{}, err
	}

	outObj, err := selectObjectByID(txCtx, srcObj.ID)
	if err != nil {
		return renameResult{}, err
	}
	return renameResult{obj: outObj, oldBlobs: oldBlobs}, nil
}

// RenameObject atomically renames an object within the same `cas` bucket, overwriting any
// existing destination key (and eagerly unlinking its unreferenced blobs) while preserving
// object_count ceilings.
func (b *Backend) RenameObject(ctx context.Context, in storage.RenameObjectInput) (storage.Object, error) {
	bucketName, err := validateRenameInput(in)
	if err != nil {
		return storage.Object{}, err
	}

	res, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (renameResult, error) {
		return renameObjectTx(txCtx, bucketName, in)
	})
	if err != nil {
		return storage.Object{}, err
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.Object{}, err
		}
	}
	return res.obj, nil
}
