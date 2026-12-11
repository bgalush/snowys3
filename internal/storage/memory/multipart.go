package memory

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

// CreateMultipartUpload initializes an in-RAM multipart upload session.
func (b *Backend) CreateMultipartUpload(ctx context.Context, in storage.CreateMultipartUploadInput) (storage.MultipartUpload, error) {
	if err := ctx.Err(); err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := validateKey(in.Key); err != nil {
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
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.MultipartUpload{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.MultipartUpload{}, err
	}

	uploadID, err := generateUploadID()
	if err != nil {
		return storage.MultipartUpload{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.MultipartUpload{}, storage.ErrNoSuchBucket
	}

	now := nowUTC(ctx)
	if err := storage.ValidateWriteObjectLock(mb.bucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
		return storage.MultipartUpload{}, err
	}
	resolvedSSE, sseErr := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, mb.bucket.DefaultSSEAlgorithm)
	if sseErr != nil {
		return storage.MultipartUpload{}, sseErr
	}
	if resolvedSSE.Mode == storage.SSEModeSSES3 && !b.CanEncrypt() {
		return storage.MultipartUpload{}, storage.ErrSSENotConfigured
	}
	var sseAlg, sseCustAlg storage.SSEAlgorithm
	var sseCustMD5 string
	switch resolvedSSE.Mode {
	case storage.SSEModeNone:
	case storage.SSEModeSSES3:
		sseAlg = resolvedSSE.Algorithm
	case storage.SSEModeSSEC:
		sseCustAlg = resolvedSSE.Algorithm
		sseCustMD5 = resolvedSSE.CustomerKeyMD5
	}
	b.nextUploadID++
	up := &memUpload{
		upload: storage.MultipartUpload{
			ID:                      b.nextUploadID,
			UploadID:                uploadID,
			BucketID:                mb.bucket.ID,
			Bucket:                  in.Bucket,
			Key:                     in.Key,
			ContentType:             contentType,
			CacheControl:            in.CacheControl,
			ContentDisposition:      in.ContentDisposition,
			ContentEncoding:         in.ContentEncoding,
			ContentLanguage:         in.ContentLanguage,
			Expires:                 in.Expires,
			UserMetadata:            cloneMap(userMeta),
			Tags:                    cloneMap(in.Tags),
			ChecksumAlgorithm:       checksumAlg,
			ChecksumType:            checksumType,
			Retention:               storage.CloneObjectRetention(in.Retention),
			LegalHold:               in.LegalHold,
			SSEAlgorithm:            sseAlg,
			SSECustomerAlgorithm:    sseCustAlg,
			SSECustomerKeyMD5:       sseCustMD5,
			WebsiteRedirectLocation: in.WebsiteRedirectLocation,
			ExpiresAt:               now.Add(b.multipartTTL),
			CreatedAt:               now,
			UpdatedAt:               now,
		},
		parts: make(map[int]*memPart),
	}
	mb.uploads[uploadID] = up
	return cloneMultipartUpload(up.upload), nil
}

// UploadPart streams and stages one multipart upload part into RAM.
func (b *Backend) UploadPart(ctx context.Context, in storage.UploadPartInput) (storage.MultipartPart, error) {
	if err := ctx.Err(); err != nil {
		return storage.MultipartPart{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d must be between 1 and %d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.ContentLength > 0 && in.Body == nil {
		return storage.MultipartPart{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.MultipartPart{}, err
	}

	b.mu.Lock()
	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		b.mu.Unlock()
		return storage.MultipartPart{}, storage.ErrNoSuchBucket
	}
	up, upErr := lookupActiveUploadLocked(mb, in.UploadID, in.Key, nowUTC(ctx))
	if upErr != nil {
		b.mu.Unlock()
		return storage.MultipartPart{}, upErr
	}
	bucketID := mb.bucket.ID
	uploadChecksumAlg := up.upload.ChecksumAlgorithm
	uploadSSEAlg := up.upload.SSEAlgorithm
	uploadSSECustAlg := up.upload.SSECustomerAlgorithm
	uploadSSECustMD5 := up.upload.SSECustomerKeyMD5
	var existingPartBytes int64
	if oldPart, ok := up.parts[in.PartNumber]; ok {
		existingPartBytes = oldPart.part.Size
	}
	b.mu.Unlock()

	partSSE, err := b.resolveMemUploadPartSSE(uploadSSEAlg, uploadSSECustAlg, uploadSSECustMD5, in)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	effectiveSpec, err := storage.PrepareUploadPartChecksum(uploadChecksumAlg, in.Checksum)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	validator, err := storage.NewChecksumValidator(effectiveSpec)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	res, err := b.qm.Reserve(ctx, quota.ReserveRequest{
		BucketID:              bucketID,
		StorageType:           storage.StorageMemory,
		ContentLength:         in.ContentLength,
		PhysicalContentLength: encryptedMemPhysicalLength(in.ContentLength, partSSE),
		ExistingBytes:         existingPartBytes,
		IsNewObject:           false,
	}, b.snapshotFn(in.Bucket))
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer res.Release()

	body := in.Body
	if body == nil {
		body = bytes.NewReader(nil)
	}
	data, err := io.ReadAll(res.BoundedReader(body))
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if in.ContentLength >= 0 && int64(len(data)) != in.ContentLength {
		clear(data)
		return storage.MultipartPart{}, fmt.Errorf("%w: part size mismatch (got %d, want %d)", storage.ErrInvalidArgument, len(data), in.ContentLength)
	}
	if len(data) == 0 {
		data = nil
	}

	sum256 := sha256.Sum256(data)
	sumMD5 := md5.Sum(data) // #nosec G401 -- S3 part ETag requires MD5
	etag := hex.EncodeToString(sumMD5[:])
	checksumVals, err := verifyMemoryChecksum(validator, data, sumMD5[:], sum256[:], false)
	if err != nil {
		clear(data)
		return storage.MultipartPart{}, err
	}
	newSize := int64(len(data))
	if err := reserveMemEncryptedOverhead(res, in.ContentLength, newSize, partSSE); err != nil {
		clear(data)
		return storage.MultipartPart{}, err
	}

	prepared, err := b.buildPreparedMemBlob(data, sum256[:], partSSE)
	if err != nil {
		clear(data)
		return storage.MultipartPart{}, err
	}

	var committed storage.MultipartPart
	err = b.qm.Commit(ctx, res, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, txErr = b.commitMemUploadPartLocked(ctx, in, prepared, etag, checksumVals, newSize)
		return txErr
	})
	if err != nil {
		return storage.MultipartPart{}, err
	}
	committed.Checksum = checksumVals
	return committed, nil
}

func (b *Backend) resolveMemUploadPartSSE(uploadSSEAlg, uploadSSECustAlg storage.SSEAlgorithm, uploadSSECustMD5 string, in storage.UploadPartInput) (storage.ResolvedSSE, error) {
	if err := storage.ValidateUploadPartSSECustomer(uploadSSECustAlg, uploadSSECustMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.ResolvedSSE{}, err
	}
	if uploadSSECustAlg != storage.SSEAlgorithmNone {
		return storage.ResolvedSSE{
			Mode:           storage.SSEModeSSEC,
			Algorithm:      uploadSSECustAlg,
			CustomerKey:    in.SSECustomerKey,
			CustomerKeyMD5: uploadSSECustMD5,
		}, nil
	}
	if uploadSSEAlg != storage.SSEAlgorithmNone {
		if !b.CanEncrypt() {
			return storage.ResolvedSSE{}, storage.ErrSSENotConfigured
		}
		return storage.ResolvedSSE{
			Mode:      storage.SSEModeSSES3,
			Algorithm: uploadSSEAlg,
		}, nil
	}
	return storage.ResolvedSSE{}, nil
}

func (b *Backend) commitMemUploadPartLocked(
	ctx context.Context,
	in storage.UploadPartInput,
	prepared preparedMemBlob,
	etag string,
	checksumVals storage.ChecksumValues,
	newSize int64,
) (storage.MultipartPart, error) {
	bkt, ok := b.buckets[in.Bucket]
	if !ok || bkt.deleting {
		return storage.MultipartPart{}, storage.ErrNoSuchBucket
	}
	curUp, upErr := lookupActiveUploadLocked(bkt, in.UploadID, in.Key, nowUTC(ctx))
	if upErr != nil {
		return storage.MultipartPart{}, upErr
	}

	oldPart, hadPart := curUp.parts[in.PartNumber]
	var oldPartSize int64
	if hadPart {
		oldPartSize = oldPart.part.Size
	}
	if bkt.bucket.MaxBytes > 0 && bkt.bucket.LogicalBytes-oldPartSize+newSize > bkt.bucket.MaxBytes {
		return storage.MultipartPart{}, storage.ErrQuotaExceeded
	}

	blob := b.acquirePreparedBlobLocked(prepared)
	if hadPart {
		b.releaseSegmentsLocked(oldPart.segments)
	}

	persistedPartCS := filterPersistedPartChecksum(curUp.upload.ChecksumAlgorithm, checksumVals)

	now := time.Now().UTC()
	b.nextPartID++
	part := storage.MultipartPart{
		ID:                   b.nextPartID,
		MultipartUploadID:    curUp.upload.ID,
		PartNumber:           in.PartNumber,
		Size:                 newSize,
		ETag:                 etag,
		Checksum:             persistedPartCS,
		SSEAlgorithm:         curUp.upload.SSEAlgorithm,
		SSECustomerAlgorithm: curUp.upload.SSECustomerAlgorithm,
		SSECustomerKeyMD5:    curUp.upload.SSECustomerKeyMD5,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	curUp.parts[in.PartNumber] = &memPart{
		part:     part,
		segments: []memSegment{{blob: blob, blobOffset: 0, size: newSize}},
	}
	curUp.upload.StagedBytes = curUp.upload.StagedBytes - oldPartSize + newSize
	curUp.upload.UpdatedAt = now
	bkt.bucket.LogicalBytes = bkt.bucket.LogicalBytes - oldPartSize + newSize
	return part, nil
}

// CompleteMultipartUpload validates part order/ETags/sizes and commits a flattened zero-copy segment list.
func (b *Backend) CompleteMultipartUpload(ctx context.Context, in storage.CompleteMultipartUploadInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.Object{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.Object{}, err
	}

	var committed storage.Object
	err := b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, txErr = b.commitCompleteMultipartLocked(ctx, in)
		return txErr
	})
	if err != nil {
		return storage.Object{}, err
	}
	return committed, nil
}

func (b *Backend) commitCompleteMultipartLocked(ctx context.Context, in storage.CompleteMultipartUploadInput) (storage.Object, error) {
	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.Object{}, storage.ErrNoSuchBucket
	}
	up, upErr := lookupActiveUploadLocked(mb, in.UploadID, in.Key, nowUTC(ctx))
	if upErr != nil {
		return storage.Object{}, upErr
	}
	if err := storage.ValidateCompleteMultipartSSECustomer(up.upload.SSECustomerAlgorithm, up.upload.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.Object{}, err
	}
	if (up.upload.Retention != nil || up.upload.LegalHold != "") && !mb.bucket.ObjectLockEnabled {
		return storage.Object{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}

	chosen, newSize, totalSegs, etag, finalChecksum, err := validateMemCompletePartsLocked(up, in, b.minMultipartPartSize)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(liveLatestMemMetaLocked(mb, in.Key), in.DestinationPreconditions, true); err != nil {
		return storage.Object{}, err
	}

	plan, err := planMemWriteLocked(mb, in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	newLogical, err := checkCompleteMultipartQuotaLocked(mb, up.upload.StagedBytes, plan, newSize)
	if err != nil {
		return storage.Object{}, err
	}

	newSegs := retainChosenPartSegmentsLocked(chosen, totalSegs)
	b.releaseUploadPartsLocked(up.parts)
	delete(mb.uploads, in.UploadID)

	now := nowUTC(ctx)
	b.nextObjID++
	createdAt := now
	if plan.preserveCreatedAt && plan.replacedObj != nil {
		createdAt = plan.replacedObj.obj.CreatedAt
	}
	objParts := buildMemObjectParts(chosen, up.upload.ChecksumAlgorithm)
	upTags := cloneMap(up.upload.Tags)
	resolvedRetention := storage.ResolveWriteRetention(mb.bucket.ObjectLockDefault, up.upload.Retention, now)
	obj := storage.Object{
		ID:                      b.nextObjID,
		BucketID:                mb.bucket.ID,
		Key:                     in.Key,
		VersionID:               plan.versionID,
		IsLatest:                true,
		Size:                    newSize,
		ETag:                    etag,
		SHA256:                  nil,
		ContentType:             up.upload.ContentType,
		CacheControl:            up.upload.CacheControl,
		ContentDisposition:      up.upload.ContentDisposition,
		ContentEncoding:         up.upload.ContentEncoding,
		ContentLanguage:         up.upload.ContentLanguage,
		Expires:                 up.upload.Expires,
		UserMetadata:            cloneMap(up.upload.UserMetadata),
		TagCount:                len(upTags),
		Checksum:                finalChecksum,
		PartsCount:              len(objParts),
		Retention:               resolvedRetention,
		LegalHold:               up.upload.LegalHold,
		SSEAlgorithm:            up.upload.SSEAlgorithm,
		SSECustomerAlgorithm:    up.upload.SSECustomerAlgorithm,
		SSECustomerKeyMD5:       up.upload.SSECustomerKeyMD5,
		WebsiteRedirectLocation: up.upload.WebsiteRedirectLocation,
		CreatedAt:               createdAt,
		UpdatedAt:               now,
	}
	b.applyMemWriteLocked(mb, in.Key, plan, &memObject{
		obj:      obj,
		tags:     upTags,
		segments: newSegs,
		parts:    objParts,
	}, now)
	mb.bucket.LogicalBytes = newLogical
	mb.bucket.ObjectCount = max(mb.bucket.ObjectCount+plan.deltaObjects, 0)
	return cloneObject(obj), nil
}

func checkCompleteMultipartQuotaLocked(mb *memBucket, stagedBytes int64, plan memWritePlan, newSize int64) (int64, error) {
	if plan.deltaObjects > 0 && mb.bucket.MaxObjects > 0 && mb.bucket.ObjectCount+plan.deltaObjects > mb.bucket.MaxObjects {
		return 0, storage.ErrQuotaExceeded
	}
	newLogical := max(mb.bucket.LogicalBytes-stagedBytes-plan.oldSize+newSize, 0)
	if mb.bucket.MaxBytes > 0 && newLogical > mb.bucket.MaxBytes {
		return 0, storage.ErrQuotaExceeded
	}
	return newLogical, nil
}

func retainChosenPartSegmentsLocked(chosen []*memPart, totalSegs int) []memSegment {
	newSegs := make([]memSegment, 0, totalSegs)
	for _, mp := range chosen {
		for _, seg := range mp.segments {
			seg.blob.refCount++
			newSegs = append(newSegs, seg)
		}
	}
	return newSegs
}

func (b *Backend) releaseUploadPartsLocked(parts map[int]*memPart) {
	for _, mp := range parts {
		b.releaseSegmentsLocked(mp.segments)
	}
}

// AbortMultipartUpload discards an active multipart upload and releases all staged part blobs.
func (b *Backend) AbortMultipartUpload(ctx context.Context, in storage.AbortMultipartUploadInput) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateKey(in.Key); err != nil {
		return err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ErrNoSuchBucket
	}
	up, upOK := mb.uploads[in.UploadID]
	if !upOK || up.upload.Key != in.Key {
		return storage.ErrNoSuchUpload
	}

	b.releaseUploadPartsLocked(up.parts)
	mb.bucket.LogicalBytes -= up.upload.StagedBytes
	if mb.bucket.LogicalBytes < 0 {
		mb.bucket.LogicalBytes = 0
	}
	delete(mb.uploads, in.UploadID)
	return nil
}

// ReapExpiredMultipartUploads aborts expired in-memory multipart uploads and releases their RAM blobs.
func (b *Backend) ReapExpiredMultipartUploads(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := nowUTC(ctx)
	type expiredTarget struct {
		bucket   string
		key      string
		uploadID string
	}

	b.mu.Lock()
	var expired []expiredTarget
	for _, mb := range b.buckets {
		if mb.deleting {
			continue
		}
		for _, up := range mb.uploads {
			if !up.upload.ExpiresAt.IsZero() && !now.Before(up.upload.ExpiresAt) {
				expired = append(expired, expiredTarget{
					bucket:   mb.bucket.Name,
					key:      up.upload.Key,
					uploadID: up.upload.UploadID,
				})
			}
		}
	}
	b.mu.Unlock()

	reaped := 0
	for _, target := range expired {
		if err := b.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
			Bucket:   target.bucket,
			Key:      target.key,
			UploadID: target.uploadID,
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

func validateMemCompletePartsLocked(
	up *memUpload,
	in storage.CompleteMultipartUploadInput,
	minPartSize int64,
) ([]*memPart, int64, int, string, storage.ChecksumValues, error) {
	if len(in.Parts) == 0 {
		return nil, 0, 0, "", storage.ChecksumValues{}, fmt.Errorf("%w: at least one part is required", storage.ErrInvalidPart)
	}

	prevNum := 0
	partETags := make([]string, 0, len(in.Parts))
	chosen := make([]*memPart, 0, len(in.Parts))
	var newSize int64
	totalSegs := 0

	for _, cp := range in.Parts {
		if cp.PartNumber < 1 || cp.PartNumber > storage.MaxMultipartPartNumber {
			return nil, 0, 0, "", storage.ChecksumValues{}, fmt.Errorf("%w: part number %d out of range", storage.ErrInvalidPart, cp.PartNumber)
		}
		if cp.PartNumber <= prevNum {
			return nil, 0, 0, "", storage.ChecksumValues{}, storage.ErrInvalidPartOrder
		}
		prevNum = cp.PartNumber

		mp, ok := up.parts[cp.PartNumber]
		if !ok {
			return nil, 0, 0, "", storage.ChecksumValues{}, fmt.Errorf("%w: part %d not uploaded", storage.ErrInvalidPart, cp.PartNumber)
		}
		if storage.NormalizeETag(cp.ETag) != storage.NormalizeETag(mp.part.ETag) {
			return nil, 0, 0, "", storage.ChecksumValues{}, fmt.Errorf("%w: part %d ETag mismatch", storage.ErrInvalidPart, cp.PartNumber)
		}

		partETags = append(partETags, mp.part.ETag)
		chosen = append(chosen, mp)
		newSize += mp.part.Size
		totalSegs += len(mp.segments)
	}
	if minPartSize <= 0 {
		minPartSize = storage.MinMultipartPartSize
	}
	for i := range len(chosen) - 1 {
		if chosen[i].part.Size < minPartSize {
			return nil, 0, 0, "", storage.ChecksumValues{}, storage.ErrEntityTooSmall
		}
	}

	etag, err := storage.ComputeMultipartETag(partETags)
	if err != nil {
		return nil, 0, 0, "", storage.ChecksumValues{}, err
	}

	storedSummaries := make([]storage.StoredPartSummary, len(chosen))
	for i, mp := range chosen {
		storedSummaries[i] = storage.StoredPartSummary{
			PartNumber:    mp.part.PartNumber,
			Size:          mp.part.Size,
			ChecksumValue: mp.part.Checksum.Value,
		}
	}
	finalChecksum, err := storage.ResolveCompleteMultipartChecksum(
		up.upload.ChecksumAlgorithm,
		up.upload.ChecksumType,
		in.Parts,
		storedSummaries,
		in,
	)
	if err != nil {
		return nil, 0, 0, "", storage.ChecksumValues{}, err
	}
	return chosen, newSize, totalSegs, etag, finalChecksum, nil
}

func filterPersistedPartChecksum(uploadAlg storage.ChecksumAlgorithm, computed storage.ChecksumValues) storage.ChecksumValues {
	if uploadAlg.Valid() && computed.Algorithm == uploadAlg {
		return storage.ChecksumValues{
			Algorithm: uploadAlg,
			Value:     computed.Value,
		}
	}
	return storage.ChecksumValues{}
}

func buildMemObjectParts(chosen []*memPart, uploadAlg storage.ChecksumAlgorithm) []storage.ObjectPart {
	objParts := make([]storage.ObjectPart, len(chosen))
	var partOffset int64
	for i, mp := range chosen {
		var csVal string
		if uploadAlg.Valid() {
			csVal = mp.part.Checksum.Value
		}
		objParts[i] = storage.ObjectPart{
			PartNumber:    i + 1,
			ByteOffset:    partOffset,
			Size:          mp.part.Size,
			ETag:          mp.part.ETag,
			ChecksumValue: csVal,
		}
		partOffset += mp.part.Size
	}
	return objParts
}

func generateUploadID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate upload id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func lookupActiveUploadLocked(mb *memBucket, uploadID, key string, now time.Time) (*memUpload, error) {
	up, ok := mb.uploads[uploadID]
	if !ok || up.upload.Key != key {
		return nil, storage.ErrNoSuchUpload
	}
	if !up.upload.ExpiresAt.IsZero() && !now.Before(up.upload.ExpiresAt) {
		return nil, storage.ErrNoSuchUpload
	}
	return up, nil
}
