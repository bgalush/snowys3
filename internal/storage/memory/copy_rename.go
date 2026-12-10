package memory

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/bgalush/snowys3/internal/storage"
)

// CopyObject performs zero-copy cloning of segment references between memory buckets.
func (b *Backend) CopyObject(ctx context.Context, in storage.CopyObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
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
	var replaceTagMap map[string]string
	if replaceTags {
		if err := storage.ValidateObjectTags(in.Tags); err != nil {
			return storage.Object{}, err
		}
		replaceTagMap = cloneMap(in.Tags)
	}
	if err := validateKey(in.SourceKey); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.DestKey); err != nil {
		return storage.Object{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.Object{}, err
	}

	var contentType string
	var userMeta map[string]string
	if in.ReplaceMetadata {
		contentType = storage.NormalizeContentType(in.ContentType)
		var err error
		userMeta, err = storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
		if err != nil {
			return storage.Object{}, err
		}
	}

	if _, err := b.ensureBucket(ctx, in.SourceBucket); err != nil {
		return storage.Object{}, err
	}
	if in.DestBucket != in.SourceBucket {
		if _, err := b.ensureBucket(ctx, in.DestBucket); err != nil {
			return storage.Object{}, err
		}
	}

	var (
		committed  storage.Object
		mustStream bool
	)
	err = b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, mustStream, txErr = b.copyObjectZeroCopyLocked(ctx, in, contentType, userMeta, replaceTags, replaceTagMap)
		return txErr
	})
	if err != nil {
		return storage.Object{}, err
	}
	if mustStream {
		return b.copyObjectStreaming(ctx, in, replaceTags)
	}
	return committed, nil
}

func (b *Backend) copyObjectZeroCopyLocked(
	ctx context.Context,
	in storage.CopyObjectInput,
	contentType string,
	userMeta map[string]string,
	replaceTags bool,
	replaceTagMap map[string]string,
) (storage.Object, bool, error) {
	srcBucket, srcOK := b.buckets[in.SourceBucket]
	if !srcOK || srcBucket.deleting {
		return storage.Object{}, false, storage.ErrNoSuchBucket
	}
	dstBucket, dstOK := b.buckets[in.DestBucket]
	if !dstOK || dstBucket.deleting {
		return storage.Object{}, false, storage.ErrNoSuchBucket
	}

	dstSSE, sseErr := storage.ResolveWriteSSE(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5, dstBucket.bucket.DefaultSSEAlgorithm)
	if sseErr != nil {
		return storage.Object{}, false, sseErr
	}
	if dstSSE.Mode == storage.SSEModeSSES3 && !b.CanEncrypt() {
		return storage.Object{}, false, storage.ErrSSENotConfigured
	}

	srcObj, err := lookupMemObjectForReadLocked(srcBucket, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return storage.Object{}, false, err
	}
	if err := b.validateObjectReadSSE(srcObj, in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.Object{}, false, err
	}
	if !canMemZeroCopySSE(memObjectSSEMode(srcObj.obj), dstSSE.Mode) {
		return storage.Object{}, true, nil
	}
	if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
		return storage.Object{}, false, err
	}
	if err := storage.EvaluatePreconditions(liveLatestMemMetaLocked(dstBucket, in.DestKey), in.DestPreconditions, true); err != nil {
		return storage.Object{}, false, err
	}

	plan, err := planMemWriteLocked(dstBucket, in.DestKey)
	if err != nil {
		return storage.Object{}, false, err
	}
	if plan.deltaObjects > 0 && dstBucket.bucket.MaxObjects > 0 && dstBucket.bucket.ObjectCount+plan.deltaObjects > dstBucket.bucket.MaxObjects {
		return storage.Object{}, false, storage.ErrQuotaExceeded
	}
	if dstBucket.bucket.MaxBytes > 0 && dstBucket.bucket.LogicalBytes-plan.oldSize+srcObj.obj.Size > dstBucket.bucket.MaxBytes {
		return storage.Object{}, false, storage.ErrQuotaExceeded
	}

	now := nowUTC(ctx)
	if err := storage.ValidateWriteObjectLock(dstBucket.bucket.ObjectLockEnabled, in.Retention, in.LegalHold, now); err != nil {
		return storage.Object{}, false, err
	}

	dstChecksum, dstParts, err := b.resolveMemCopyChecksumAndParts(srcObj, in.ChecksumAlgorithm)
	if err != nil {
		return storage.Object{}, false, err
	}

	newSegs := slices.Clone(srcObj.segments)
	for _, seg := range newSegs {
		seg.blob.refCount++
	}

	b.nextObjID++
	ct, cc, cd, ce, cl, exp, um, wrl := resolveMemCopyMetadata(srcObj.obj, in, contentType, userMeta)
	if err := storage.ValidateWebsiteRedirectLocation(wrl); err != nil {
		b.releaseSegmentsLocked(newSegs)
		return storage.Object{}, false, err
	}
	newTags := cloneMap(srcObj.tags)
	if replaceTags {
		newTags = cloneMap(replaceTagMap)
	}

	resolvedRetention := storage.ResolveWriteRetention(dstBucket.bucket.ObjectLockDefault, in.Retention, now)
	newObj := storage.Object{
		ID:                      b.nextObjID,
		BucketID:                dstBucket.bucket.ID,
		Key:                     in.DestKey,
		VersionID:               plan.versionID,
		IsLatest:                true,
		Size:                    srcObj.obj.Size,
		ETag:                    srcObj.obj.ETag,
		SHA256:                  cloneStringPtr(srcObj.obj.SHA256),
		ContentType:             ct,
		CacheControl:            cc,
		ContentDisposition:      cd,
		ContentEncoding:         ce,
		ContentLanguage:         cl,
		Expires:                 exp,
		UserMetadata:            um,
		TagCount:                len(newTags),
		Checksum:                dstChecksum,
		PartsCount:              len(dstParts),
		Retention:               resolvedRetention,
		LegalHold:               in.LegalHold,
		SSEAlgorithm:            dstSSE.Algorithm,
		WebsiteRedirectLocation: wrl,
		CreatedAt:               now,
		UpdatedAt:               now,
	}
	b.applyMemWriteLocked(dstBucket, in.DestKey, plan, &memObject{
		obj:      newObj,
		tags:     newTags,
		segments: newSegs,
		parts:    dstParts,
	}, now)
	dstBucket.bucket.LogicalBytes = max(dstBucket.bucket.LogicalBytes-plan.oldSize+srcObj.obj.Size, 0)
	dstBucket.bucket.ObjectCount = max(dstBucket.bucket.ObjectCount+plan.deltaObjects, 0)
	committed := cloneObject(newObj)
	if srcBucket.bucket.VersioningStatus != storage.VersioningUnversioned {
		committed.CopySourceVersionID = srcObj.obj.VersionID
	}
	return committed, false, nil
}

func resolveMemCopyMetadata(
	src storage.Object,
	in storage.CopyObjectInput,
	contentType string,
	userMeta map[string]string,
) (ct, cc, cd, ce, cl, exp string, um map[string]string, wrl string) {
	if in.ReplaceMetadata {
		redirect := ""
		if in.HasWebsiteRedirectLocation {
			redirect = in.WebsiteRedirectLocation
		}
		return contentType, in.CacheControl, in.ContentDisposition, in.ContentEncoding, in.ContentLanguage, in.Expires, cloneMap(userMeta), redirect
	}
	redirect := src.WebsiteRedirectLocation
	if in.HasWebsiteRedirectLocation {
		redirect = in.WebsiteRedirectLocation
	}
	return src.ContentType, src.CacheControl, src.ContentDisposition, src.ContentEncoding, src.ContentLanguage, src.Expires, cloneMap(src.UserMetadata), redirect
}

func (b *Backend) copyObjectStreaming(ctx context.Context, in storage.CopyObjectInput, replaceTags bool) (storage.Object, error) {
	srcBucket, err := b.GetBucket(ctx, in.SourceBucket)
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

func (b *Backend) resolveMemCopyChecksumAndParts(srcObj *memObject, reqAlg storage.ChecksumAlgorithm) (storage.ChecksumValues, []storage.ObjectPart, error) {
	if !reqAlg.Valid() {
		return srcObj.obj.Checksum, slices.Clone(srcObj.parts), nil
	}
	if srcObj.obj.Checksum.Algorithm == reqAlg && srcObj.obj.Checksum.Type == storage.ChecksumTypeFullObject && srcObj.obj.Checksum.Value != "" {
		return srcObj.obj.Checksum, slices.Clone(srcObj.parts), nil
	}
	csVal, err := b.computeSegmentsChecksum(reqAlg, srcObj.segments)
	if err != nil {
		return storage.ChecksumValues{}, nil, err
	}
	var dstParts []storage.ObjectPart
	if srcObj.obj.Checksum.Algorithm == reqAlg {
		dstParts = slices.Clone(srcObj.parts)
	}
	return storage.ChecksumValues{
		Algorithm: reqAlg,
		Type:      storage.ChecksumTypeFullObject,
		Value:     csVal,
	}, dstParts, nil
}

// RenameObject atomically renames a key within a single memory bucket without copying payload bytes.
func (b *Backend) RenameObject(ctx context.Context, in storage.RenameObjectInput) (storage.Object, error) {
	if err := ctx.Err(); err != nil {
		return storage.Object{}, err
	}
	bucketName := in.Bucket
	if bucketName == "" {
		bucketName = in.SourceBucket
	}
	if in.SourceBucket != "" && in.SourceBucket != bucketName {
		return storage.Object{}, fmt.Errorf("%w: rename is only supported within the same bucket", storage.ErrInvalidArgument)
	}
	if in.SourceVersionID != "" {
		return storage.Object{}, fmt.Errorf("%w: rename does not support versionId", storage.ErrInvalidArgument)
	}
	if err := validateKey(in.SourceKey); err != nil {
		return storage.Object{}, err
	}
	if err := validateKey(in.DestKey); err != nil {
		return storage.Object{}, err
	}

	if _, err := b.ensureBucket(ctx, bucketName); err != nil {
		return storage.Object{}, err
	}

	var result storage.Object
	err := b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()

		mb, exists := b.buckets[bucketName]
		if !exists || mb.deleting {
			return storage.ErrNoSuchBucket
		}
		if mb.bucket.VersioningStatus != storage.VersioningUnversioned {
			return storage.NewS3Error(storage.ErrInvalidBucketState, "renameObject is not supported on versioned or suspended buckets")
		}

		srcVersions := mb.objects[in.SourceKey]
		if len(srcVersions) == 0 || srcVersions[0].obj.IsDeleteMarker {
			return storage.ErrNoSuchKey
		}
		srcObj := srcVersions[0]
		if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
			return err
		}

		dstVersions := mb.objects[in.DestKey]
		var dstObj *memObject
		var dstMeta *storage.Object
		if len(dstVersions) > 0 && !dstVersions[0].obj.IsDeleteMarker {
			dstObj = dstVersions[0]
			dstMeta = &dstObj.obj
		}
		if err := storage.EvaluatePreconditions(dstMeta, in.DestPreconditions, true); err != nil {
			return err
		}

		if in.SourceKey == in.DestKey {
			result = cloneObject(srcObj.obj)
			return nil
		}

		if dstObj != nil {
			b.releaseSegmentsLocked(dstObj.segments)
			mb.bucket.LogicalBytes -= dstObj.obj.Size
			mb.bucket.ObjectCount--
		}

		delete(mb.objects, in.SourceKey)
		srcObj.obj.Key = in.DestKey
		srcObj.obj.UpdatedAt = nowUTC(ctx)
		mb.objects[in.DestKey] = []*memObject{srcObj}
		result = cloneObject(srcObj.obj)
		return nil
	})
	if err != nil {
		return storage.Object{}, err
	}
	return result, nil
}
