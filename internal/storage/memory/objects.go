package memory

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type preparedMemPutInput struct {
	validator   *storage.ChecksumValidator
	contentType string
	userMeta    map[string]string
	tags        map[string]string
}

func prepareMemPutInput(in storage.PutObjectInput) (preparedMemPutInput, error) {
	if err := validateKey(in.Key); err != nil {
		return preparedMemPutInput{}, err
	}
	if in.ContentLength > 0 && in.Body == nil {
		return preparedMemPutInput{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}
	validator, err := storage.NewChecksumValidator(in.Checksum)
	if err != nil {
		return preparedMemPutInput{}, err
	}
	userMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
	if err != nil {
		return preparedMemPutInput{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return preparedMemPutInput{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return preparedMemPutInput{}, err
	}
	return preparedMemPutInput{
		validator:   validator,
		contentType: storage.NormalizeContentType(in.ContentType),
		userMeta:    userMeta,
		tags:        cloneMap(in.Tags),
	}, nil
}

// PutObject streams and commits an immutable object into RAM under QuotaManager reservations.
func (b *Backend) PutObject(ctx context.Context, in storage.PutObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	prep, err := prepareMemPutInput(in)
	if err != nil {
		return storage.Object{}, err
	}
	validator := prep.validator
	contentType := prep.contentType
	userMeta := prep.userMeta
	tags := prep.tags

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.Object{}, err
	}

	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.Object{}, err
	}

	b.mu.Lock()
	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		b.mu.Unlock()
		return storage.Object{}, storage.ErrNoSuchBucket
	}
	if lockErr := storage.ValidateWriteObjectLock(mb.bucket.ObjectLockEnabled, in.Retention, in.LegalHold, nowUTC(ctx)); lockErr != nil {
		b.mu.Unlock()
		return storage.Object{}, lockErr
	}
	resolvedSSE, sseErr := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, mb.bucket.DefaultSSEAlgorithm)
	if sseErr != nil {
		b.mu.Unlock()
		return storage.Object{}, sseErr
	}
	if resolvedSSE.Mode == storage.SSEModeSSES3 && !b.CanEncrypt() {
		b.mu.Unlock()
		return storage.Object{}, storage.ErrSSENotConfigured
	}
	bucketID := mb.bucket.ID
	existingMeta := liveLatestMemMetaLocked(mb, in.Key)
	existingBytes, isNewObj := preflightMemWriteQuotaLocked(mb, in.Key)
	precondErr := storage.EvaluatePreconditions(existingMeta, in.Preconditions, true)
	b.mu.Unlock()

	if precondErr != nil {
		return storage.Object{}, precondErr
	}

	res, err := b.qm.Reserve(ctx, quota.ReserveRequest{
		BucketID:              bucketID,
		StorageType:           storage.StorageMemory,
		ContentLength:         in.ContentLength,
		PhysicalContentLength: encryptedMemPhysicalLength(in.ContentLength, resolvedSSE),
		ExistingBytes:         existingBytes,
		IsNewObject:           isNewObj,
	}, b.snapshotFn(in.Bucket))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	body := in.Body
	if body == nil {
		body = bytes.NewReader(nil)
	}
	data, err := io.ReadAll(res.BoundedReader(body))
	if err != nil {
		return storage.Object{}, err
	}
	if in.ContentLength >= 0 && int64(len(data)) != in.ContentLength {
		clear(data)
		return storage.Object{}, fmt.Errorf("%w: content length mismatch (got %d, want %d)", storage.ErrInvalidArgument, len(data), in.ContentLength)
	}
	if len(data) == 0 {
		data = nil
	}

	sum256 := sha256.Sum256(data)
	sumMD5 := md5.Sum(data) // #nosec G401 -- S3 ETag requires MD5
	etag := hex.EncodeToString(sumMD5[:])
	checksumVals, err := verifyMemoryChecksum(validator, data, sumMD5[:], sum256[:], true)
	if err != nil {
		clear(data)
		return storage.Object{}, err
	}
	newSize := int64(len(data))
	if err := reserveMemEncryptedOverhead(res, in.ContentLength, newSize, resolvedSSE); err != nil {
		clear(data)
		return storage.Object{}, err
	}

	prepared, err := b.buildPreparedMemBlob(data, sum256[:], resolvedSSE)
	if err != nil {
		clear(data)
		return storage.Object{}, err
	}

	var committed storage.Object
	err = b.qm.Commit(ctx, res, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, txErr = b.commitMemPutLocked(ctx, in, contentType, userMeta, tags, resolvedSSE, prepared, etag, checksumVals, newSize)
		return txErr
	})
	if err != nil {
		return storage.Object{}, err
	}
	return committed, nil
}

func (b *Backend) commitMemPutLocked(
	ctx context.Context,
	in storage.PutObjectInput,
	contentType string,
	userMeta, tags map[string]string,
	resolvedSSE storage.ResolvedSSE,
	prepared preparedMemBlob,
	etag string,
	checksumVals storage.ChecksumValues,
	newSize int64,
) (storage.Object, error) {
	bkt, ok := b.buckets[in.Bucket]
	if !ok || bkt.deleting {
		return storage.Object{}, storage.ErrNoSuchBucket
	}

	if err := storage.EvaluatePreconditions(liveLatestMemMetaLocked(bkt, in.Key), in.Preconditions, true); err != nil {
		return storage.Object{}, err
	}

	plan, err := planMemWriteLocked(bkt, in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if plan.deltaObjects > 0 && bkt.bucket.MaxObjects > 0 && bkt.bucket.ObjectCount+plan.deltaObjects > bkt.bucket.MaxObjects {
		return storage.Object{}, storage.ErrQuotaExceeded
	}
	if bkt.bucket.MaxBytes > 0 && bkt.bucket.LogicalBytes-plan.oldSize+newSize > bkt.bucket.MaxBytes {
		return storage.Object{}, storage.ErrQuotaExceeded
	}

	now := nowUTC(ctx)
	if err := validateMemPutLockLocked(bkt, in, now); err != nil {
		return storage.Object{}, err
	}
	blob := b.acquirePreparedBlobLocked(prepared)
	b.nextObjID++
	var objSHA *string
	if resolvedSSE.Mode == storage.SSEModeNone {
		shaCopy := prepared.sha256
		objSHA = &shaCopy
	}
	createdAt := now
	if plan.preserveCreatedAt && plan.replacedObj != nil {
		createdAt = plan.replacedObj.obj.CreatedAt
	}
	resolvedRetention := storage.ResolveWriteRetention(bkt.bucket.ObjectLockDefault, in.Retention, now)
	obj := storage.Object{
		ID:                      b.nextObjID,
		BucketID:                bkt.bucket.ID,
		Key:                     in.Key,
		VersionID:               plan.versionID,
		IsLatest:                true,
		Size:                    newSize,
		ETag:                    etag,
		SHA256:                  objSHA,
		ContentType:             contentType,
		CacheControl:            in.CacheControl,
		ContentDisposition:      in.ContentDisposition,
		ContentEncoding:         in.ContentEncoding,
		ContentLanguage:         in.ContentLanguage,
		Expires:                 in.Expires,
		UserMetadata:            cloneMap(userMeta),
		TagCount:                len(tags),
		Checksum:                checksumVals,
		Retention:               resolvedRetention,
		LegalHold:               in.LegalHold,
		SSEAlgorithm:            prepared.sseAlg,
		SSECustomerAlgorithm:    prepared.sseCustomerAlg,
		SSECustomerKeyMD5:       prepared.sseCustomerKeyMD5,
		WebsiteRedirectLocation: in.WebsiteRedirectLocation,
		CreatedAt:               createdAt,
		UpdatedAt:               now,
	}
	b.applyMemWriteLocked(bkt, in.Key, plan, &memObject{
		obj:      obj,
		tags:     cloneMap(tags),
		segments: []memSegment{{blob: blob, blobOffset: 0, size: newSize}},
	}, now)
	bkt.bucket.LogicalBytes = max(bkt.bucket.LogicalBytes-plan.oldSize+newSize, 0)
	bkt.bucket.ObjectCount = max(bkt.bucket.ObjectCount+plan.deltaObjects, 0)
	return cloneObject(obj), nil
}

func validateMemPutLockLocked(bkt *memBucket, in storage.PutObjectInput, now time.Time) error {
	if err := storage.ValidateWriteObjectLock(bkt.bucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
		return err
	}
	if in.RequireIntegrityHeaderForDefaultRetention && bkt.bucket.ObjectLockDefault != nil {
		return storage.NewS3Error(storage.ErrInvalidRequest, "Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters")
	}
	return nil
}

// GetObject retrieves object metadata and a zero-copy range reader without locking during reads.
func (b *Backend) GetObject(ctx context.Context, in storage.GetObjectInput) (storage.GetObjectOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, in.Range != nil); err != nil {
		return storage.GetObjectOutput{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.GetObjectOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.GetObjectOutput{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupMemObjectForReadLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := b.validateObjectReadSSE(mo, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.GetObjectOutput{}, err
	}
	if err := storage.EvaluatePreconditions(&mo.obj, in.Preconditions, false); err != nil {
		return storage.GetObjectOutput{}, err
	}

	obj := cloneObject(mo.obj)
	obj.PartsCount = len(mo.parts)

	if in.PartNumber > 0 {
		sc, pr, partCS, pErr := storage.ResolveObjectPartSlice(obj, mo.parts, in.PartNumber)
		if pErr != nil {
			return storage.GetObjectOutput{}, pErr
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
		if pr == nil {
			return storage.GetObjectOutput{
				Object:     obj,
				Body:       b.newMemReader(nil, nil),
				StatusCode: sc,
			}, nil
		}
		segs := sliceSegments(mo.segments, pr.Start, pr.Length)
		return storage.GetObjectOutput{
			Object:       obj,
			Body:         b.newMemReader(segs, in.SSECustomerKey),
			ContentRange: pr,
			StatusCode:   sc,
		}, nil
	}

	if in.Range != nil {
		resolved, err := in.Range.Resolve(mo.obj.Size)
		if err != nil {
			return storage.GetObjectOutput{}, err
		}
		segs := sliceSegments(mo.segments, resolved.Start, resolved.Length)
		return storage.GetObjectOutput{
			Object:       obj,
			Body:         b.newMemReader(segs, in.SSECustomerKey),
			ContentRange: &resolved,
			StatusCode:   http.StatusPartialContent,
		}, nil
	}

	return storage.GetObjectOutput{
		Object:     obj,
		Body:       b.newMemReader(slices.Clone(mo.segments), in.SSECustomerKey),
		StatusCode: http.StatusOK,
	}, nil
}

// HeadObject returns object metadata after evaluating read preconditions.
func (b *Backend) HeadObject(ctx context.Context, in storage.HeadObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidatePartNumber(in.PartNumber, false); err != nil {
		return storage.Object{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.Object{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.Object{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupMemObjectForReadLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.Object{}, err
	}
	if !in.SkipSSEValidation {
		if err := b.validateObjectReadSSE(mo, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
			return storage.Object{}, err
		}
	}
	if err := storage.EvaluatePreconditions(&mo.obj, in.Preconditions, false); err != nil {
		return storage.Object{}, err
	}
	obj := cloneObject(mo.obj)
	obj.PartsCount = len(mo.parts)
	if in.PartNumber > 0 {
		_, pr, partCS, pErr := storage.ResolveObjectPartSlice(obj, mo.parts, in.PartNumber)
		if pErr != nil {
			return storage.Object{}, pErr
		}
		obj.PartChecksumValue = partCS
		obj.PartRange = pr
	}
	return obj, nil
}

// ListObjectParts returns paginated completed-object part metadata for GetObjectAttributes.
func (b *Backend) ListObjectParts(ctx context.Context, in storage.ListObjectPartsInput) (storage.ListObjectPartsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	maxParts, marker, err := storage.NormalizeListObjectPartsInput(in)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListObjectPartsOutput{}, storage.ErrNoSuchBucket
	}
	mo, err := lookupMemObjectForReadLocked(mb, in.Key, in.VersionID)
	if err != nil {
		return storage.ListObjectPartsOutput{}, err
	}
	if err := b.validateObjectReadSSE(mo, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.ListObjectPartsOutput{}, err
	}

	obj := cloneObject(mo.obj)
	obj.PartsCount = len(mo.parts)
	out := storage.ListObjectPartsOutput{
		Object:           obj,
		TotalPartsCount:  len(mo.parts),
		PartNumberMarker: marker,
		MaxParts:         maxParts,
	}
	if len(mo.parts) == 0 {
		return out, nil
	}

	page := make([]storage.ObjectPart, 0, min(maxParts, len(mo.parts)))
	for _, p := range mo.parts {
		if p.PartNumber <= marker {
			continue
		}
		if len(page) == maxParts {
			out.IsTruncated = true
			out.NextPartNumberMarker = page[len(page)-1].PartNumber
			break
		}
		page = append(page, p)
	}
	out.Parts = page
	return out, nil
}

// DeleteObject handles unversioned permanent deletion, delete-marker insertion on enabled/suspended
// buckets, and version-specific permanent deletion with automatic promotion of the next newest version.
func (b *Backend) DeleteObject(ctx context.Context, in storage.DeleteObjectInput) (storage.DeleteObjectOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.DeleteObjectOutput{}, err
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.DeleteObjectOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.DeleteObjectOutput{}, storage.ErrNoSuchBucket
	}

	now := nowUTC(ctx)
	if in.VersionID != "" {
		return b.deleteMemObjectByVersionLocked(mb, in.Key, in.VersionID, in.BypassGovernanceRetention, now)
	}
	if in.IfCurrentMatch != nil {
		versions := mb.objects[in.Key]
		if len(versions) == 0 || versions[0].obj.IsDeleteMarker || !in.IfCurrentMatch.Matches(versions[0].obj.VersionID, versions[0].obj.CreatedAt, versions[0].obj.UpdatedAt, versions[0].obj.ETag) {
			return storage.DeleteObjectOutput{}, nil
		}
	}

	switch storage.PlanUnversionedDelete(mb.bucket.VersioningStatus) {
	case storage.DeleteObjectInsertEnabledMarker:
		return b.insertMemEnabledDeleteMarkerLocked(mb, in.Key, now)
	case storage.DeleteObjectInsertSuspendedMarker:
		return b.insertMemSuspendedDeleteMarkerLocked(mb, in.Key, now), nil
	case storage.DeleteObjectUnversioned:
		return b.deleteMemUnversionedObjectLocked(mb, in.Key), nil
	}
	return b.deleteMemUnversionedObjectLocked(mb, in.Key), nil
}

func verifyMemoryChecksum(validator *storage.ChecksumValidator, data, md5Sum, sha256Sum []byte, fullObject bool) (storage.ChecksumValues, error) {
	if w := validator.Writer(); w != nil {
		_, _ = w.Write(data)
	}
	vals, err := validator.Verify(md5Sum, sha256Sum)
	if err != nil {
		return storage.ChecksumValues{}, err
	}
	if fullObject && vals.Algorithm.Valid() {
		vals.Type = storage.ChecksumTypeFullObject
	}
	return vals, nil
}
