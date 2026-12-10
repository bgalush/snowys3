package cas

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

// CreateMultipartUpload initializes a new multipart upload record in SQLite.
func (b *Backend) CreateMultipartUpload(ctx context.Context, in storage.CreateMultipartUploadInput) (storage.MultipartUpload, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.MultipartUpload{}, err
	}

	checksumAlg, err := storage.ParseChecksumAlgorithm(string(in.ChecksumAlgorithm))
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	checksumType, err := storage.ValidateMultipartChecksumConfig(checksumAlg, in.ChecksumType)
	if err != nil {
		return storage.MultipartUpload{}, err
	}

	contentType := storage.NormalizeContentType(in.ContentType)
	userMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	metaJSON, err := sqlitecommon.EncodeUserMetadata(userMeta)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.MultipartUpload{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(in.Tags)
	if err != nil {
		return storage.MultipartUpload{}, err
	}

	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.MultipartUpload{}, err
	}

	return sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (storage.MultipartUpload, error) {
		if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
			return storage.MultipartUpload{}, err
		}
		bucket, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return storage.MultipartUpload{}, err
		}
		resolvedSSE, err := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, bucket.DefaultSSEAlgorithm)
		if err != nil {
			return storage.MultipartUpload{}, err
		}
		if resolvedSSE.Mode == storage.SSEModeSSES3 && !b.keyRing.CanEncrypt() {
			return storage.MultipartUpload{}, storage.ErrSSENotConfigured
		}

		now := date.Now(txCtx).UTC()
		if err := storage.ValidateWriteObjectLock(bucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
			return storage.MultipartUpload{}, err
		}
		expiresAt := now.Add(b.multipartTTL)
		uploadID := uuid.NewString()
		retMode, retainUntil := storage.RetentionColumns(in.Retention)

		var sseAlg, sseCustAlg storage.SSEAlgorithm
		var sseCustMD5 string
		switch resolvedSSE.Mode {
		case storage.SSEModeSSES3:
			sseAlg = resolvedSSE.Algorithm
		case storage.SSEModeSSEC:
			sseCustAlg = resolvedSSE.Algorithm
			sseCustMD5 = resolvedSSE.CustomerKeyMD5
		case storage.SSEModeNone:
		}

		id, err := db.Table("multipart_uploads").InsertGetID(txCtx, db.Values{
			"upload_id":                 uploadID,
			"bucket_id":                 bucket.ID,
			"key":                       in.Key,
			"content_type":              contentType,
			"user_metadata":             metaJSON,
			"tags_json":                 tagsJSON,
			"cache_control":             sqlitecommon.OptionalStringPtr(in.CacheControl),
			"content_disposition":       sqlitecommon.OptionalStringPtr(in.ContentDisposition),
			"content_encoding":          sqlitecommon.OptionalStringPtr(in.ContentEncoding),
			"content_language":          sqlitecommon.OptionalStringPtr(in.ContentLanguage),
			"expires_at_http":           sqlitecommon.OptionalStringPtr(in.Expires),
			"checksum_algorithm":        sqlitecommon.OptionalStringPtr(string(checksumAlg)),
			"checksum_type":             sqlitecommon.OptionalStringPtr(string(checksumType)),
			"retention_mode":            retMode,
			"retain_until_date":         retainUntil,
			"legal_hold_status":         sqlitecommon.OptionalStringPtr(string(in.LegalHold)),
			"sse_algorithm":             sqlitecommon.OptionalStringPtr(string(sseAlg)),
			"sse_customer_algorithm":    sqlitecommon.OptionalStringPtr(string(sseCustAlg)),
			"sse_customer_key_md5":      sqlitecommon.OptionalStringPtr(sseCustMD5),
			"website_redirect_location": in.WebsiteRedirectLocation,
			"staged_bytes":              int64(0),
			"expires_at":                expiresAt,
			"created_at":                now,
			"updated_at":                now,
		})
		if err != nil {
			return storage.MultipartUpload{}, err
		}

		return selectMultipartUploadByID(txCtx, id, bucket.Name)
	})
}

// UploadPart streams a multipart part to staging, promotes/deduplicates or heals the CAS blob
// under digestLock, commits multipart_parts + multipart_part_segments, and eagerly unlinks
// any replaced part blob.
func (b *Backend) UploadPart(ctx context.Context, in storage.UploadPartInput) (storage.MultipartPart, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d must be between 1 and %d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.ContentLength > 0 && in.Body == nil {
		return storage.MultipartPart{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	upload, err := selectMultipartUploadRequired(ctx, bucket.ID, in.Key, in.UploadID, bucket.Name)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if err := storage.ValidateUploadPartSSECustomer(upload.SSECustomerAlgorithm, upload.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, err
	}
	var partSSE storage.ResolvedSSE
	switch {
	case upload.SSECustomerAlgorithm != "":
		partSSE = storage.ResolvedSSE{
			Mode:           storage.SSEModeSSEC,
			Algorithm:      upload.SSECustomerAlgorithm,
			CustomerKey:    in.SSECustomerKey,
			CustomerKeyMD5: upload.SSECustomerKeyMD5,
		}
	case upload.SSEAlgorithm != "":
		if !b.keyRing.CanEncrypt() {
			return storage.MultipartPart{}, storage.ErrSSENotConfigured
		}
		partSSE = storage.ResolvedSSE{
			Mode:      storage.SSEModeSSES3,
			Algorithm: upload.SSEAlgorithm,
		}
	}

	effectiveSpec, err := storage.PrepareUploadPartChecksum(upload.ChecksumAlgorithm, in.Checksum)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	validator, err := storage.NewChecksumValidator(effectiveSpec)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	var existingPartBytes int64
	if existingPart, pErr := selectMultipartPartOptional(ctx, upload.ID, in.PartNumber); pErr != nil {
		return storage.MultipartPart{}, pErr
	} else if existingPart != nil {
		existingPartBytes = existingPart.Size
	}

	res, err := b.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:              bucket.ID,
		StorageType:           storage.StorageCAS,
		ContentLength:         in.ContentLength,
		PhysicalContentLength: encryptedPhysicalLength(in.ContentLength, partSSE),
		ExistingBytes:         existingPartBytes,
		IsNewObject:           false,
	}, b.quotaSnapshotFn(bucket.ID))
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer res.Release()

	staged, err := b.stagePayload(in.Body, in.ContentLength, res, validator, partSSE)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer staged.cleanup()

	part, oldBlobs, err := b.commitUploadPartUnderDigestLock(ctx, res, &staged, bucket.ID, bucket.Name, in.Key, in.UploadID, in.PartNumber)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	part.Checksum = staged.checksum
	part.SSEAlgorithm = upload.SSEAlgorithm
	part.SSECustomerAlgorithm = upload.SSECustomerAlgorithm
	part.SSECustomerKeyMD5 = upload.SSECustomerKeyMD5

	if len(oldBlobs) > 0 {
		if unlinkErr := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), oldBlobs); unlinkErr != nil {
			return storage.MultipartPart{}, unlinkErr
		}
	}
	return part, nil
}

func upsertMultipartPartRowTx(
	txCtx context.Context,
	uploadID int64,
	partNumber int,
	existingPart *storage.MultipartPart,
	staged *stagedBlob,
	blobID int64,
	persistedPartChecksum *string,
	now time.Time,
) (int64, []blobRef, error) {
	if existingPart == nil {
		partID, err := db.Table("multipart_parts").InsertGetID(txCtx, db.Values{
			"multipart_upload_id": uploadID,
			"part_number":         partNumber,
			"size":                staged.size,
			"etag":                staged.md5Hex,
			"blob_id":             blobID,
			"blob_offset":         int64(0),
			"checksum_value":      persistedPartChecksum,
			"created_at":          now,
			"updated_at":          now,
		})
		return partID, nil, err
	}

	refs, err := selectPartBlobRefs(txCtx, existingPart.ID, existingPart.BlobID)
	if err != nil {
		return 0, nil, err
	}
	oldBlobs := filterBlobRefsExcludingSHA(refs, staged.sha256Hex)

	if _, err := db.Exec(txCtx, `
		UPDATE multipart_parts
		SET size = ?, etag = ?, blob_id = ?, blob_offset = 0, checksum_value = ?, updated_at = ?
		WHERE id = ?
	`, staged.size, staged.md5Hex, blobID, persistedPartChecksum, now, existingPart.ID); err != nil {
		return 0, nil, err
	}
	if _, err := db.Exec(txCtx, "DELETE FROM multipart_part_segments WHERE multipart_part_id = ?", existingPart.ID); err != nil {
		return 0, nil, err
	}
	return existingPart.ID, oldBlobs, nil
}

func commitUploadPartTx(
	txCtx context.Context,
	otherInFlightBucketBytes int64,
	staged *stagedBlob,
	bucketID int64,
	bucketName, key, uploadID string,
	partNumber int,
) (storage.MultipartPart, []blobRef, error) {
	bucket, err := selectCASBucketByID(txCtx, bucketID)
	if err != nil {
		return storage.MultipartPart{}, nil, err
	}
	upload, err := selectMultipartUploadRequired(txCtx, bucket.ID, key, uploadID, bucketName)
	if err != nil {
		return storage.MultipartPart{}, nil, err
	}

	now := date.Now(txCtx).UTC()
	blobID, err := upsertBlobRow(txCtx, staged, now)
	if err != nil {
		return storage.MultipartPart{}, nil, err
	}

	existingPart, err := selectMultipartPartOptional(txCtx, upload.ID, partNumber)
	if err != nil {
		return storage.MultipartPart{}, nil, err
	}

	var oldPartSize int64
	if existingPart != nil {
		oldPartSize = existingPart.Size
	}
	if bucket.MaxBytes > 0 && bucket.LogicalBytes+otherInFlightBucketBytes-oldPartSize+staged.size > bucket.MaxBytes {
		return storage.MultipartPart{}, nil, storage.ErrQuotaExceeded
	}

	var persistedPartChecksum *string
	if upload.ChecksumAlgorithm.Valid() && staged.checksum.Algorithm == upload.ChecksumAlgorithm {
		persistedPartChecksum = sqlitecommon.OptionalStringPtr(staged.checksum.Value)
	}

	partID, oldBlobs, err := upsertMultipartPartRowTx(txCtx, upload.ID, partNumber, existingPart, staged, blobID, persistedPartChecksum, now)
	if err != nil {
		return storage.MultipartPart{}, nil, err
	}

	if err := db.Table("multipart_part_segments").Insert(txCtx, db.Values{
		"multipart_part_id": partID,
		"seq":               0,
		"blob_offset":       int64(0),
		"size":              staged.size,
		"blob_id":           blobID,
	}); err != nil {
		return storage.MultipartPart{}, nil, err
	}

	deltaBytes := staged.size - oldPartSize
	if _, err := db.Exec(txCtx, `
		UPDATE multipart_uploads
		SET staged_bytes = staged_bytes + ?, updated_at = ?
		WHERE id = ?
	`, deltaBytes, now, upload.ID); err != nil {
		return storage.MultipartPart{}, nil, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes + ?, updated_at = ?
		WHERE id = ?
	`, deltaBytes, now, bucket.ID); err != nil {
		return storage.MultipartPart{}, nil, err
	}

	part, err := selectMultipartPartByID(txCtx, partID)
	return part, oldBlobs, err
}

func (b *Backend) commitUploadPartUnderDigestLock(
	ctx context.Context,
	res *quota.Reservation,
	staged *stagedBlob,
	bucketID int64,
	bucketName string,
	key string,
	uploadID string,
	partNumber int,
) (storage.MultipartPart, []blobRef, error) {
	unlock := b.digestLock.Lock(staged.sha256Hex)
	defer unlock()

	wroteNewDiskFile, err := b.ensureBlobOnDiskLocked(ctx, staged)
	if err != nil {
		if wroteNewDiskFile {
			b.cleanupUncommittedBlobLocked(context.WithoutCancel(ctx), staged.sha256Hex, staged.blobPath)
		}
		return storage.MultipartPart{}, nil, err
	}

	var (
		part     storage.MultipartPart
		oldBlobs []blobRef
	)
	commitErr := b.quota.WriteGateCommitWithInFlight(ctx, b.gate, res, bucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		var txErr error
		part, oldBlobs, txErr = commitUploadPartTx(txCtx, otherInFlightBucketBytes, staged, bucketID, bucketName, key, uploadID, partNumber)
		return txErr
	})
	if commitErr != nil {
		if wroteNewDiskFile {
			b.cleanupUncommittedBlobLocked(context.WithoutCancel(ctx), staged.sha256Hex, staged.blobPath)
		}
		return storage.MultipartPart{}, nil, commitErr
	}

	return part, oldBlobs, nil
}

type completeMultipartResult struct {
	obj      storage.Object
	oldBlobs []blobRef
}

type validatedCompleteParts struct {
	partsByNumber    map[int]storage.MultipartPart
	requestedPartIDs map[int64]struct{}
	totalSize        int64
	multipartETag    string
}

type flatObjectSegment struct {
	blobID     int64
	blobOffset int64
	byteOffset int64
	size       int64
}

// CompleteMultipartUpload validates part ordering/ETags/sizes, flattens part segments into
// object_segments without copying payload bytes, and eagerly unlinks overwritten object blobs
// as well as any unused uploaded part blobs.
func (b *Backend) CompleteMultipartUpload(ctx context.Context, in storage.CompleteMultipartUploadInput) (storage.Object, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.Object{}, err
	}

	bucketInit, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}

	var res completeMultipartResult
	err = b.quota.WriteGateCommitWithInFlight(ctx, b.gate, nil, bucketInit.ID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		var txErr error
		res, txErr = completeMultipartTx(txCtx, in, otherInFlightBucketBytes, b.minMultipartPartSize)
		return txErr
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

func validateCompleteMultipartParts(reqParts []storage.CompletePart, uploadedParts []storage.MultipartPart, minPartSize int64) (validatedCompleteParts, error) {
	if len(reqParts) == 0 {
		return validatedCompleteParts{}, fmt.Errorf("%w: at least one part is required", storage.ErrInvalidPart)
	}

	prevPartNum := 0
	for i, cp := range reqParts {
		if cp.PartNumber < 1 || cp.PartNumber > storage.MaxMultipartPartNumber {
			return validatedCompleteParts{}, fmt.Errorf("%w: part number %d out of range", storage.ErrInvalidPart, cp.PartNumber)
		}
		if i > 0 && cp.PartNumber <= prevPartNum {
			return validatedCompleteParts{}, storage.ErrInvalidPartOrder
		}
		prevPartNum = cp.PartNumber
	}

	partsByNumber := make(map[int]storage.MultipartPart, len(uploadedParts))
	for _, p := range uploadedParts {
		partsByNumber[p.PartNumber] = p
	}

	requestedPartIDs := make(map[int64]struct{}, len(reqParts))
	partETags := make([]string, 0, len(reqParts))
	var totalSize int64

	for i, reqPart := range reqParts {
		up, ok := partsByNumber[reqPart.PartNumber]
		if !ok {
			return validatedCompleteParts{}, fmt.Errorf("%w: missing part %d", storage.ErrInvalidPart, reqPart.PartNumber)
		}
		if storage.NormalizeETag(reqPart.ETag) != storage.NormalizeETag(up.ETag) {
			return validatedCompleteParts{}, fmt.Errorf("%w: part %d ETag mismatch", storage.ErrInvalidPart, reqPart.PartNumber)
		}
		if i < len(reqParts)-1 && up.Size < minPartSize {
			return validatedCompleteParts{}, fmt.Errorf("%w: part %d size %d is below minimum %d", storage.ErrEntityTooSmall, reqPart.PartNumber, up.Size, minPartSize)
		}
		requestedPartIDs[up.ID] = struct{}{}
		partETags = append(partETags, up.ETag)
		totalSize += up.Size
	}

	multipartETag, err := storage.ComputeMultipartETag(partETags)
	if err != nil {
		return validatedCompleteParts{}, err
	}

	return validatedCompleteParts{
		partsByNumber:    partsByNumber,
		requestedPartIDs: requestedPartIDs,
		totalSize:        totalSize,
		multipartETag:    multipartETag,
	}, nil
}

func flattenMultipartSegments(
	reqParts []storage.CompletePart,
	partsByNumber map[int]storage.MultipartPart,
	segsByPartID map[int64][]partSegmentRow,
	totalSize int64,
) ([]flatObjectSegment, map[int64]struct{}, []int64) {
	flatSegs := make([]flatObjectSegment, 0, len(reqParts))
	keepBlobIDs := make(map[int64]struct{}, len(reqParts))
	var droppedZeroRefs []int64
	var byteOffset int64

	for _, reqPart := range reqParts {
		up := partsByNumber[reqPart.PartNumber]
		partSegs := segsByPartID[up.ID]
		if len(partSegs) == 0 && up.BlobID != nil {
			partSegs = []partSegmentRow{{
				MultipartPartID: up.ID,
				Seq:             0,
				BlobOffset:      up.BlobOffset,
				Size:            up.Size,
				BlobID:          *up.BlobID,
			}}
		}
		for _, ps := range partSegs {
			if totalSize > 0 && ps.Size == 0 {
				droppedZeroRefs = append(droppedZeroRefs, ps.BlobID)
				continue
			}
			flatSegs = append(flatSegs, flatObjectSegment{
				blobID:     ps.BlobID,
				blobOffset: ps.BlobOffset,
				byteOffset: byteOffset,
				size:       ps.Size,
			})
			keepBlobIDs[ps.BlobID] = struct{}{}
			byteOffset += ps.Size
			if totalSize == 0 {
				break
			}
		}
	}

	return flatSegs, keepBlobIDs, droppedZeroRefs
}

func completeMultipartTx(
	txCtx context.Context,
	in storage.CompleteMultipartUploadInput,
	otherInFlightBucketBytes int64,
	minMultipartPartSize int64,
) (completeMultipartResult, error) {
	bucket, err := selectCASBucketByName(txCtx, in.Bucket)
	if err != nil {
		return completeMultipartResult{}, err
	}

	upload, err := selectMultipartUploadRequired(txCtx, bucket.ID, in.Key, in.UploadID, bucket.Name)
	if err != nil {
		return completeMultipartResult{}, err
	}
	if err := storage.ValidateCompleteMultipartSSECustomer(upload.SSECustomerAlgorithm, upload.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return completeMultipartResult{}, err
	}
	if (upload.Retention != nil || upload.LegalHold != "") && !bucket.ObjectLockEnabled {
		return completeMultipartResult{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}

	uploadedParts, err := selectAllMultipartParts(txCtx, upload.ID)
	if err != nil {
		return completeMultipartResult{}, err
	}
	validated, err := validateCompleteMultipartParts(in.Parts, uploadedParts, minMultipartPartSize)
	if err != nil {
		return completeMultipartResult{}, err
	}

	storedSummaries := make([]storage.StoredPartSummary, len(in.Parts))
	for i, reqPart := range in.Parts {
		up := validated.partsByNumber[reqPart.PartNumber]
		storedSummaries[i] = storage.StoredPartSummary{
			PartNumber:    up.PartNumber,
			Size:          up.Size,
			ChecksumValue: up.Checksum.Value,
		}
	}
	finalChecksum, err := storage.ResolveCompleteMultipartChecksum(
		upload.ChecksumAlgorithm,
		upload.ChecksumType,
		in.Parts,
		storedSummaries,
		in,
	)
	if err != nil {
		return completeMultipartResult{}, err
	}

	segsByPartID, err := selectAllMultipartPartSegments(txCtx, upload.ID)
	if err != nil {
		return completeMultipartResult{}, err
	}

	existingObj, err := selectLatestObjectOptional(txCtx, bucket.ID, in.Key)
	if err != nil {
		return completeMultipartResult{}, err
	}
	if err := storage.EvaluatePreconditions(liveLatestObject(existingObj), in.DestinationPreconditions, true); err != nil {
		return completeMultipartResult{}, err
	}

	plan, err := planVersionedWrite(txCtx, bucket, in.Key, existingObj)
	if err != nil {
		return completeMultipartResult{}, err
	}
	if plan.deltaObjects > 0 && bucket.MaxObjects > 0 && bucket.ObjectCount+plan.deltaObjects > bucket.MaxObjects {
		return completeMultipartResult{}, storage.ErrQuotaExceeded
	}

	newLogical := max(bucket.LogicalBytes-upload.StagedBytes-plan.oldSize+validated.totalSize, 0)
	if bucket.MaxBytes > 0 && newLogical+otherInFlightBucketBytes > bucket.MaxBytes {
		return completeMultipartResult{}, storage.ErrQuotaExceeded
	}

	flatSegs, keepBlobIDs, droppedZeroRefs := flattenMultipartSegments(in.Parts, validated.partsByNumber, segsByPartID, validated.totalSize)

	// Collect old blob refs from overwritten object AND unused (or dropped 0-byte) parts before deleting upload.
	var candidateRefs []blobRef
	if plan.replacedObj != nil && !plan.replacedObj.IsDeleteMarker {
		objRefs, err := selectObjectBlobRefs(txCtx, plan.replacedObj.ID)
		if err != nil {
			return completeMultipartResult{}, err
		}
		candidateRefs = append(candidateRefs, objRefs...)
	}
	uploadBlobRefs, err := selectUploadBlobRefsForUnusedParts(txCtx, upload.ID, validated.requestedPartIDs, droppedZeroRefs)
	if err != nil {
		return completeMultipartResult{}, err
	}
	candidateRefs = append(candidateRefs, uploadBlobRefs...)
	oldBlobs := filterBlobRefsExcludingIDs(candidateRefs, keepBlobIDs)

	if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE id = ?", upload.ID); err != nil {
		return completeMultipartResult{}, err
	}

	metaJSON, err := sqlitecommon.EncodeUserMetadata(upload.UserMetadata)
	if err != nil {
		return completeMultipartResult{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(upload.Tags)
	if err != nil {
		return completeMultipartResult{}, err
	}
	now := date.Now(txCtx).UTC()
	var nilSHA *string
	resolvedRetention := storage.ResolveWriteRetention(bucket.ObjectLockDefault, upload.Retention, now)

	objID, err := writeVersionedObjectRowTx(txCtx, bucket.ID, in.Key, plan, versionedRowPayload{
		size:        validated.totalSize,
		etag:        validated.multipartETag,
		sha256:      nilSHA,
		contentType: upload.ContentType,
		metaJSON:    metaJSON,
		tagsJSON:    tagsJSON,
		hdrs: sqlitecommon.ObjectHTTPHeaders{
			CacheControl:            upload.CacheControl,
			ContentDisposition:      upload.ContentDisposition,
			ContentEncoding:         upload.ContentEncoding,
			ContentLanguage:         upload.ContentLanguage,
			Expires:                 upload.Expires,
			WebsiteRedirectLocation: upload.WebsiteRedirectLocation,
		},
		checksum:             finalChecksum,
		retention:            resolvedRetention,
		legalHold:            upload.LegalHold,
		sseAlgorithm:         upload.SSEAlgorithm,
		sseCustomerAlgorithm: upload.SSECustomerAlgorithm,
		sseCustomerKeyMD5:    upload.SSECustomerKeyMD5,
	}, now)
	if err != nil {
		return completeMultipartResult{}, err
	}

	segRows := make([]db.Values, 0, len(flatSegs))
	for seq, fs := range flatSegs {
		segRows = append(segRows, db.Values{
			"object_id":   objID,
			"seq":         seq,
			"byte_offset": fs.byteOffset,
			"blob_offset": fs.blobOffset,
			"size":        fs.size,
			"blob_id":     fs.blobID,
		})
	}
	if err := insertObjectSegmentsBatched(txCtx, segRows); err != nil {
		return completeMultipartResult{}, err
	}

	partRows := make([]db.Values, 0, len(in.Parts))
	var partOffset int64
	for idx, reqPart := range in.Parts {
		up := validated.partsByNumber[reqPart.PartNumber]
		var partCS *string
		if upload.ChecksumAlgorithm.Valid() {
			partCS = sqlitecommon.OptionalStringPtr(up.Checksum.Value)
		}
		partRows = append(partRows, db.Values{
			"object_id":      objID,
			"part_number":    idx + 1,
			"byte_offset":    partOffset,
			"size":           up.Size,
			"etag":           up.ETag,
			"checksum_value": partCS,
		})
		partOffset += up.Size
	}
	if err := sqlitecommon.InsertObjectPartsBatched(txCtx, partRows); err != nil {
		return completeMultipartResult{}, err
	}

	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = ?, object_count = MAX(0, object_count + ?), updated_at = ?
		WHERE id = ?
	`, newLogical, plan.deltaObjects, now, bucket.ID); err != nil {
		return completeMultipartResult{}, err
	}

	outObj, err := selectObjectByID(txCtx, objID)
	if err != nil {
		return completeMultipartResult{}, err
	}
	outObj.PartsCount = len(in.Parts)
	return completeMultipartResult{obj: outObj, oldBlobs: oldBlobs}, nil
}

// AbortMultipartUpload deletes the multipart upload, subtracts staged_bytes from the bucket,
// and eagerly unlinks any uploaded part blobs with zero remaining references.
func (b *Backend) AbortMultipartUpload(ctx context.Context, in storage.AbortMultipartUploadInput) error {
	if err := validateCASKey(in.Key); err != nil {
		return err
	}

	partBlobs, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) ([]blobRef, error) {
		bucket, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return nil, err
		}

		upload, err := selectMultipartUploadForAbort(txCtx, bucket.ID, in.Key, in.UploadID, bucket.Name)
		if err != nil {
			return nil, err
		}

		refs, err := selectAllUploadBlobRefs(txCtx, upload.ID)
		if err != nil {
			return nil, err
		}

		if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE id = ?", upload.ID); err != nil {
			return nil, err
		}

		now := date.Now(txCtx).UTC()
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = MAX(0, logical_bytes - ?), updated_at = ?
			WHERE id = ?
		`, upload.StagedBytes, now, bucket.ID); err != nil {
			return nil, err
		}

		return refs, nil
	})
	if err != nil {
		return err
	}

	if len(partBlobs) > 0 {
		return b.eagerUnlinkBlobs(context.WithoutCancel(ctx), partBlobs)
	}
	return nil
}

// ReapExpiredMultipartUploads aborts expired `cas` multipart uploads, releasing staged quota
// and eagerly unlinking unreferenced part blobs.
func (b *Backend) ReapExpiredMultipartUploads(ctx context.Context) (int, error) {
	type expiredUpload struct {
		BucketName string `db:"bucket_name"`
		Key        string `db:"key"`
		UploadID   string `db:"upload_id"`
	}
	now := date.Now(ctx).UTC()
	rows, err := db.Select[expiredUpload](ctx, `
		SELECT b.name AS bucket_name, u.key, u.upload_id
		FROM multipart_uploads u
		JOIN buckets b ON b.id = u.bucket_id
		WHERE b.storage_type = ? AND u.Expires_at <= ?
		ORDER BY u.Expires_at ASC
	`, string(storage.StorageCAS), now)
	if err != nil {
		return 0, err
	}
	reaped := 0
	for _, r := range rows {
		if err := b.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
			Bucket:   r.BucketName,
			Key:      r.Key,
			UploadID: r.UploadID,
		}); err != nil {
			if errors.Is(err, storage.ErrNoSuchUpload) || errors.Is(err, storage.ErrNoSuchBucket) {
				continue
			}
			return reaped, err
		}
		reaped++
	}
	return reaped, nil
}
