package s3

import (
	"net/http"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/models"
)

func (rc *requestContext) handlePutObject() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	if err := validateBucketOwnerEnforcedACL(rc.r.Header); err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermWrite,
		Key:    rc.target.Key,
	}); err != nil {
		return err
	}

	cond, err := ParsePreconditions(rc.r.Header)
	if err != nil {
		return err
	}
	userMeta, err := ExtractUserMetadata(rc.r.Header)
	if err != nil {
		return err
	}
	httpHdrs, err := ExtractObjectHTTPHeaders(rc.r.Header, true)
	if err != nil {
		return err
	}
	websiteRedirect, _, err := ParseWebsiteRedirectLocationHeader(rc.r.Header)
	if err != nil {
		return err
	}
	tags, err := ParseObjectTaggingHeader(rc.r.Header)
	if err != nil {
		return err
	}
	retention, legalHold, err := parseObjectLockWriteInput(rc.r.Header)
	if err != nil {
		return err
	}
	checksumSpec, err := ParseChecksumHeaders(rc.r.Header)
	if err != nil {
		return err
	}
	sseReq, err := rc.parseWriteSSEHeaders()
	if err != nil {
		return err
	}
	defer sseReq.Clear()
	if !bkt.ObjectLockEnabled && (retention != nil || legalHold != "") {
		return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	hasIntegrity := rc.hasIntegrityChecksum(checksumSpec)
	if (retention != nil || legalHold != "" || bkt.ObjectLockDefault != nil) && !hasIntegrity {
		return WrapError(http.StatusBadRequest, "InvalidRequest", errMsgMissingPutObjectLockChecksum, ErrInvalidRequest)
	}

	bodyReader, resolveTrailer, idleR, err := rc.wrapRequestBody()
	if err != nil {
		return err
	}
	defer func() {
		_ = bodyReader.Close()
		_ = idleR.Close()
	}()
	checksumSpec.ResolveTrailer = resolveTrailer

	custAlg, custKey, custMD5 := sseCustomerParams(sseReq.Customer)
	obj, err := rc.svc.Store.PutObject(rc.ctx(), storage.PutObjectInput{
		Bucket:             bkt.Name,
		Key:                rc.target.Key,
		ContentLength:      rc.resolvedUploadContentLength(),
		Body:               bodyReader,
		ContentType:        rc.r.Header.Get("Content-Type"),
		CacheControl:       httpHdrs.CacheControl,
		ContentDisposition: httpHdrs.ContentDisposition,
		ContentEncoding:    httpHdrs.ContentEncoding,
		ContentLanguage:    httpHdrs.ContentLanguage,
		Expires:            httpHdrs.Expires,
		UserMetadata:       userMeta,
		Tags:               tags,
		Preconditions:      cond,
		Checksum:           checksumSpec,
		Retention:          retention,
		LegalHold:          legalHold,
		RequireIntegrityHeaderForDefaultRetention: !hasIntegrity,
		SSEAlgorithm:            storage.SSEAlgorithm(sseReq.Algorithm),
		SSECustomerAlgorithm:    custAlg,
		SSECustomerKey:          custKey,
		SSECustomerKeyMD5:       custMD5,
		WebsiteRedirectLocation: websiteRedirect,
	})
	if err != nil {
		return err
	}

	rc.audit.bytesIn = obj.Size
	rc.recordAuditObject(obj)
	rc.emitObjectCreatedNotification(bkt, storage.EmittedObjectCreatedPut, obj)
	rc.w.Header().Set("ETag", QuoteETag(obj.ETag))
	setWriteVersionHeader(rc.w, bkt, obj.VersionID)
	emitComputedChecksumHeader(rc.w, obj.Checksum)
	writeObjectSSEResponseHeaders(rc.w.Header(), obj)
	rc.setExpirationHeader(bkt, obj, tags, true)
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteObject() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermDelete,
		Key:    rc.target.Key,
	}); err != nil {
		return err
	}
	bypass, err := rc.parseBypassGovernanceHeader()
	if err != nil {
		return err
	}
	rc.audit.bypassGovernance = bypass
	if bypass {
		if err := s3auth.CanManageBucketConfig(rc.ctx(), cred, &bkt); err != nil {
			return err
		}
	}

	reqVersionID := rc.target.Query.Get("versionId")
	out, err := rc.svc.Store.DeleteObject(rc.ctx(), storage.DeleteObjectInput{
		Bucket:                    bkt.Name,
		Key:                       rc.target.Key,
		VersionID:                 reqVersionID,
		BypassGovernanceRetention: bypass,
	})
	if err != nil {
		return err
	}
	rc.emitObjectRemovedNotification(bkt, rc.target.Key, reqVersionID, out)
	rc.enqueueVectorObjectDeleted(bkt, rc.target.Key, reqVersionID, out)
	if out.DeleteMarker {
		rc.w.Header().Set("x-amz-delete-marker", "true")
	}
	if out.VersionID != "" {
		rc.audit.versionID = out.VersionID
		rc.w.Header().Set("x-amz-version-id", out.VersionID)
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) enqueueVectorObjectDeleted(bkt storage.Bucket, key, reqVersionID string, out storage.DeleteObjectOutput) {
	if rc.svc == nil || rc.svc.VectorCleaner == nil || !out.Deleted || out.DeleteMarker {
		return
	}
	versionID := out.VersionID
	if versionID == "" {
		versionID = reqVersionID
	}
	rc.svc.VectorCleaner.EnqueueObjectDeleted(vectors.BucketRef{
		ID:          bkt.ID,
		Name:        bkt.Name,
		StorageType: bkt.StorageType,
	}, key, versionID)
}

func (rc *requestContext) handleCopyObject() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	if err := validateBucketOwnerEnforcedACL(rc.r.Header); err != nil {
		return err
	}

	src, err := ParseCopySource(rc.r.Header.Get("X-Amz-Copy-Source"))
	if err != nil {
		return err
	}
	replaceMeta, err := ParseMetadataDirective(rc.r.Header.Get("X-Amz-Metadata-Directive"))
	if err != nil {
		return err
	}
	replaceTags, err := ParseTaggingDirective(rc.r.Header.Get("X-Amz-Tagging-Directive"))
	if err != nil {
		return err
	}
	srcCond, err := ParseCopySourcePreconditions(rc.r.Header)
	if err != nil {
		return err
	}
	dstCond, err := ParsePreconditions(rc.r.Header)
	if err != nil {
		return err
	}
	checksumAlg, err := ParseCopyChecksumAlgorithmHeader(rc.r.Header)
	if err != nil {
		return err
	}
	retention, legalHold, err := parseObjectLockWriteInput(rc.r.Header)
	if err != nil {
		return err
	}
	sseReq, err := rc.parseWriteSSEHeaders()
	if err != nil {
		return err
	}
	defer sseReq.Clear()
	srcSSEC, err := rc.parseCopySourceSSECHeaders()
	if err != nil {
		return err
	}
	defer srcSSEC.Clear()
	websiteRedirect, hasWebsiteRedirect, err := ParseWebsiteRedirectLocationHeader(rc.r.Header)
	if err != nil {
		return err
	}

	dstBkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	srcBkt, err := rc.loadBucket(src.Bucket)
	if err != nil {
		return err
	}

	if err := s3auth.Authorize(rc.ctx(), cred, &srcBkt, s3auth.AuthzRequest{
		Action: models.PermRead,
		Key:    src.Key,
	}); err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &dstBkt, s3auth.AuthzRequest{
		Action: models.PermWrite,
		Key:    rc.target.Key,
	}); err != nil {
		return err
	}
	if srcBkt.Name == dstBkt.Name && src.Key == rc.target.Key &&
		src.VersionID == "" && dstBkt.VersioningStatus != storage.VersioningEnabled &&
		!replaceMeta && !replaceTags && !hasWebsiteRedirect && checksumAlg == storage.ChecksumNone &&
		retention == nil && legalHold == "" &&
		sseReq.Algorithm == "" && sseReq.Customer == nil && srcSSEC == nil {
		return WrapError(
			http.StatusBadRequest,
			"InvalidRequest",
			"This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata, storage class, website redirect location or encryption attributes.",
			ErrInvalidRequest,
		)
	}

	userMeta, httpHdrs, tags, err := extractCopyMetadataAndTags(rc.r.Header, replaceMeta, replaceTags)
	if err != nil {
		return err
	}

	taggingDirective := storage.TaggingDirectiveCopy
	if replaceTags {
		taggingDirective = storage.TaggingDirectiveReplace
	}

	dstCustAlg, dstCustKey, dstCustMD5 := sseCustomerParams(sseReq.Customer)
	srcCustAlg, srcCustKey, srcCustMD5 := sseCustomerParams(srcSSEC)
	obj, err := rc.svc.Store.CopyObject(rc.ctx(), storage.CopyObjectInput{
		SourceBucket:                   srcBkt.Name,
		SourceKey:                      src.Key,
		SourceVersionID:                src.VersionID,
		DestBucket:                     dstBkt.Name,
		DestKey:                        rc.target.Key,
		ContentType:                    rc.r.Header.Get("Content-Type"),
		CacheControl:                   httpHdrs.CacheControl,
		ContentDisposition:             httpHdrs.ContentDisposition,
		ContentEncoding:                httpHdrs.ContentEncoding,
		ContentLanguage:                httpHdrs.ContentLanguage,
		Expires:                        httpHdrs.Expires,
		UserMetadata:                   userMeta,
		ReplaceMetadata:                replaceMeta,
		Tags:                           tags,
		TaggingDirective:               taggingDirective,
		ChecksumAlgorithm:              checksumAlg,
		SourcePreconditions:            srcCond,
		DestPreconditions:              dstCond,
		Retention:                      retention,
		LegalHold:                      legalHold,
		SSEAlgorithm:                   storage.SSEAlgorithm(sseReq.Algorithm),
		SSECustomerAlgorithm:           dstCustAlg,
		SSECustomerKey:                 dstCustKey,
		SSECustomerKeyMD5:              dstCustMD5,
		CopySourceSSECustomerAlgorithm: srcCustAlg,
		CopySourceSSECustomerKey:       srcCustKey,
		CopySourceSSECustomerKeyMD5:    srcCustMD5,
		WebsiteRedirectLocation:        websiteRedirect,
		HasWebsiteRedirectLocation:     hasWebsiteRedirect,
	})
	if err != nil {
		return err
	}

	rc.audit.bytesIn = obj.Size
	rc.recordAuditObject(obj)
	rc.emitObjectCreatedNotification(dstBkt, storage.EmittedObjectCreatedCopy, obj)
	if obj.CopySourceVersionID != "" {
		rc.w.Header().Set("x-amz-copy-source-version-id", obj.CopySourceVersionID)
	}
	setWriteVersionHeader(rc.w, dstBkt, obj.VersionID)
	writeObjectSSEResponseHeaders(rc.w.Header(), obj)
	rc.setExpirationHeader(dstBkt, obj, tags, replaceTags)
	return rc.writeXML(http.StatusOK, BuildCopyObjectResult(obj))
}

func extractCopyMetadataAndTags(h http.Header, replaceMeta, replaceTags bool) (map[string]string, ObjectHTTPHeaders, map[string]string, error) {
	var (
		userMeta map[string]string
		httpHdrs ObjectHTTPHeaders
		tags     map[string]string
		err      error
	)
	if replaceMeta {
		if userMeta, err = ExtractUserMetadata(h); err != nil {
			return nil, ObjectHTTPHeaders{}, nil, err
		}
		if httpHdrs, err = ExtractObjectHTTPHeaders(h, false); err != nil {
			return nil, ObjectHTTPHeaders{}, nil, err
		}
	}
	if replaceTags {
		if tags, err = ParseObjectTaggingHeader(h); err != nil {
			return nil, ObjectHTTPHeaders{}, nil, err
		}
	}
	return userMeta, httpHdrs, tags, nil
}

func (rc *requestContext) handleRenameObject() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}

	srcKey, err := ParseRenameSource(rc.r.Header.Get("X-Amz-Rename-Source"), bkt.Name)
	if err != nil {
		return err
	}
	srcCond, err := ParseRenameSourcePreconditions(rc.r.Header)
	if err != nil {
		return err
	}
	dstCond, err := ParsePreconditions(rc.r.Header)
	if err != nil {
		return err
	}

	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermDelete,
		Key:    srcKey,
	}); err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermWrite,
		Key:    rc.target.Key,
	}); err != nil {
		return err
	}

	obj, err := rc.svc.Store.RenameObject(rc.ctx(), storage.RenameObjectInput{
		Bucket:              bkt.Name,
		SourceBucket:        bkt.Name,
		SourceKey:           srcKey,
		DestKey:             rc.target.Key,
		SourcePreconditions: srcCond,
		DestPreconditions:   dstCond,
	})
	if err != nil {
		return err
	}

	rc.recordAuditObject(obj)
	rc.emitObjectRenameNotification(bkt, srcKey, obj)
	rc.w.Header().Set("ETag", QuoteETag(obj.ETag))
	rc.w.WriteHeader(http.StatusOK)
	return nil
}
