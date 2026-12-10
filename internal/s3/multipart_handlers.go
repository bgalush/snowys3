package s3

import (
	"bytes"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

func parseRequiredUploadID(q url.Values) (string, error) {
	id := q.Get("uploadId")
	if id == "" {
		return "", invalidArgError("uploadId query parameter is required.")
	}
	return id, nil
}

func parseRequiredPartNumber(q url.Values) (int, error) {
	raw := q.Get("partNumber")
	if raw == "" {
		return 0, invalidArgError("partNumber query parameter is required.")
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, invalidArgError("Part number must be an integer between 1 and 10000.")
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > storage.MaxMultipartPartNumber {
		return 0, invalidArgError("Part number must be an integer between 1 and 10000.")
	}
	return n, nil
}

func (rc *requestContext) handleCreateMultipartUpload() error {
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
	checksumAlg, checksumType, err := ParseMultipartCreateChecksumHeaders(rc.r.Header)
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

	custAlg, custKey, custMD5 := sseCustomerParams(sseReq.Customer)
	u, err := rc.svc.Store.CreateMultipartUpload(rc.ctx(), storage.CreateMultipartUploadInput{
		Bucket:                  bkt.Name,
		Key:                     rc.target.Key,
		ContentType:             rc.r.Header.Get("Content-Type"),
		CacheControl:            httpHdrs.CacheControl,
		ContentDisposition:      httpHdrs.ContentDisposition,
		ContentEncoding:         httpHdrs.ContentEncoding,
		ContentLanguage:         httpHdrs.ContentLanguage,
		Expires:                 httpHdrs.Expires,
		UserMetadata:            userMeta,
		Tags:                    tags,
		ChecksumAlgorithm:       checksumAlg,
		ChecksumType:            checksumType,
		Retention:               retention,
		LegalHold:               legalHold,
		SSEAlgorithm:            storage.SSEAlgorithm(sseReq.Algorithm),
		SSECustomerAlgorithm:    custAlg,
		SSECustomerKey:          custKey,
		SSECustomerKeyMD5:       custMD5,
		WebsiteRedirectLocation: websiteRedirect,
	})
	if err != nil {
		return err
	}
	if u.ChecksumAlgorithm.Valid() {
		rc.w.Header().Set("x-amz-checksum-algorithm", string(u.ChecksumAlgorithm))
	}
	if u.ChecksumType.Valid() {
		rc.w.Header().Set("x-amz-checksum-type", string(u.ChecksumType))
	}
	writeSSEResponseHeaders(rc.w.Header(), u.SSEAlgorithm, u.SSECustomerAlgorithm, u.SSECustomerKeyMD5)
	return rc.writeXML(http.StatusOK, BuildInitiateMultipartUploadResult(u))
}

func (rc *requestContext) handleUploadPart() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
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

	uploadID, err := parseRequiredUploadID(rc.target.Query)
	if err != nil {
		return err
	}
	partNumber, err := parseRequiredPartNumber(rc.target.Query)
	if err != nil {
		return err
	}
	checksumSpec, err := ParseChecksumHeaders(rc.r.Header)
	if err != nil {
		return err
	}
	ssec, err := rc.parseReadSSECHeaders()
	if err != nil {
		return err
	}
	defer ssec.Clear()

	bodyReader, resolveTrailer, idleR, err := rc.wrapRequestBody()
	if err != nil {
		return err
	}
	defer func() {
		_ = bodyReader.Close()
		_ = idleR.Close()
	}()
	checksumSpec.ResolveTrailer = resolveTrailer

	custAlg, custKey, custMD5 := sseCustomerParams(ssec)
	part, err := rc.svc.Store.UploadPart(rc.ctx(), storage.UploadPartInput{
		Bucket:               bkt.Name,
		Key:                  rc.target.Key,
		UploadID:             uploadID,
		PartNumber:           partNumber,
		ContentLength:        rc.resolvedUploadContentLength(),
		Body:                 bodyReader,
		Checksum:             checksumSpec,
		SSECustomerAlgorithm: custAlg,
		SSECustomerKey:       custKey,
		SSECustomerKeyMD5:    custMD5,
	})
	if err != nil {
		return err
	}

	rc.audit.bytesIn = part.Size
	rc.w.Header().Set("ETag", QuoteETag(part.ETag))
	emitComputedChecksumHeader(rc.w, part.Checksum)
	writeSSEResponseHeaders(rc.w.Header(), part.SSEAlgorithm, part.SSECustomerAlgorithm, part.SSECustomerKeyMD5)
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleUploadPartCopy() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}

	uploadID, err := parseRequiredUploadID(rc.target.Query)
	if err != nil {
		return err
	}
	partNumber, err := parseRequiredPartNumber(rc.target.Query)
	if err != nil {
		return err
	}
	src, err := ParseCopySource(rc.r.Header.Get("X-Amz-Copy-Source"))
	if err != nil {
		return err
	}

	var copyRange *storage.ByteRange
	if rawRange := strings.TrimSpace(rc.r.Header.Get("X-Amz-Copy-Source-Range")); rawRange != "" {
		br, rangeErr := ParseCopySourceRange(rawRange)
		if rangeErr != nil {
			return rangeErr
		}
		copyRange = &br
	}

	srcCond, err := ParseCopySourcePreconditions(rc.r.Header)
	if err != nil {
		return err
	}
	dstSSEC, err := rc.parseReadSSECHeaders()
	if err != nil {
		return err
	}
	defer dstSSEC.Clear()
	srcSSEC, err := rc.parseCopySourceSSECHeaders()
	if err != nil {
		return err
	}
	defer srcSSEC.Clear()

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

	dstCustAlg, dstCustKey, dstCustMD5 := sseCustomerParams(dstSSEC)
	srcCustAlg, srcCustKey, srcCustMD5 := sseCustomerParams(srcSSEC)
	part, err := rc.svc.Store.UploadPartCopy(rc.ctx(), storage.UploadPartCopyInput{
		SourceBucket:                   srcBkt.Name,
		SourceKey:                      src.Key,
		SourceVersionID:                src.VersionID,
		DestBucket:                     dstBkt.Name,
		DestKey:                        rc.target.Key,
		UploadID:                       uploadID,
		PartNumber:                     partNumber,
		CopySourceRange:                copyRange,
		SourcePreconditions:            srcCond,
		SSECustomerAlgorithm:           dstCustAlg,
		SSECustomerKey:                 dstCustKey,
		SSECustomerKeyMD5:              dstCustMD5,
		CopySourceSSECustomerAlgorithm: srcCustAlg,
		CopySourceSSECustomerKey:       srcCustKey,
		CopySourceSSECustomerKeyMD5:    srcCustMD5,
	})
	if err != nil {
		return err
	}
	rc.audit.bytesIn = part.Size
	if part.CopySourceVersionID != "" {
		rc.w.Header().Set("x-amz-copy-source-version-id", part.CopySourceVersionID)
	}
	writeSSEResponseHeaders(rc.w.Header(), part.SSEAlgorithm, part.SSECustomerAlgorithm, part.SSECustomerKeyMD5)
	return rc.writeXML(http.StatusOK, BuildCopyPartResult(part))
}

func (rc *requestContext) handleCompleteMultipartUpload() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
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

	uploadID, err := parseRequiredUploadID(rc.target.Query)
	if err != nil {
		return err
	}
	dstCond, err := ParsePreconditions(rc.r.Header)
	if err != nil {
		return err
	}
	expCSAlg, expCSVal, expCSType, err := ParseCompleteMultipartChecksumHeaders(rc.r.Header)
	if err != nil {
		return err
	}
	ssec, err := rc.parseReadSSECHeaders()
	if err != nil {
		return err
	}
	defer ssec.Clear()

	data, err := rc.readAndVerifyBody(MaxBulkXMLBytes, ErrMalformedXML, false)
	if err != nil {
		return err
	}
	parts, err := DecodeCompleteMultipartUpload(bytes.NewReader(data))
	if err != nil {
		return err
	}

	custAlg, custKey, custMD5 := sseCustomerParams(ssec)
	obj, replayed, err := rc.svc.Store.CompleteMultipartUploadWithStatus(rc.ctx(), storage.CompleteMultipartUploadInput{
		Bucket:                    bkt.Name,
		Key:                       rc.target.Key,
		UploadID:                  uploadID,
		Parts:                     parts,
		ExpectedChecksumAlgorithm: expCSAlg,
		ExpectedChecksum:          expCSVal,
		ExpectedChecksumType:      expCSType,
		DestinationPreconditions:  dstCond,
		SSECustomerAlgorithm:      custAlg,
		SSECustomerKey:            custKey,
		SSECustomerKeyMD5:         custMD5,
	})
	if err != nil {
		return err
	}

	rc.audit.bytesIn = obj.Size
	rc.recordAuditObject(obj)
	if !replayed {
		rc.emitObjectCreatedNotification(bkt, storage.EmittedObjectCreatedCompleteMultipartUpload, obj)
	}
	rc.w.Header().Set("ETag", QuoteETag(obj.ETag))
	setWriteVersionHeader(rc.w, bkt, obj.VersionID)
	if obj.SSECustomerAlgorithm != "" {
		// Only echo SSE-C response headers when the caller proved possession of the
		// customer key on CompleteMultipartUpload; never leak the key MD5 otherwise.
		if ssec != nil {
			writeSSEResponseHeaders(rc.w.Header(), "", obj.SSECustomerAlgorithm, obj.SSECustomerKeyMD5)
		}
	} else {
		writeObjectSSEResponseHeaders(rc.w.Header(), obj)
	}
	rc.setExpirationHeader(bkt, obj, nil, false)
	location := rc.objectLocationForKey(rc.target.Key)
	return rc.writeXML(http.StatusOK, BuildCompleteMultipartUploadResult(location, bkt.Name, obj))
}

func (rc *requestContext) handleAbortMultipartUpload() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, rc.target.Key, false, models.PermWrite, models.PermManage); err != nil {
		return err
	}

	uploadID, err := parseRequiredUploadID(rc.target.Query)
	if err != nil {
		return err
	}
	if err := rc.svc.Store.AbortMultipartUpload(rc.ctx(), storage.AbortMultipartUploadInput{
		Bucket:   bkt.Name,
		Key:      rc.target.Key,
		UploadID: uploadID,
	}); err != nil {
		return err
	}

	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleListMultipartUploads() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}

	q := rc.target.Query
	prefix := q.Get("prefix")
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, prefix, true, models.PermList, models.PermManage); err != nil {
		return err
	}

	encodingType, err := ValidateEncodingType(q.Get("encoding-type"))
	if err != nil {
		return err
	}
	maxUploads, err := parseOptionalNonNegIntParam(q.Get("max-uploads"), "max-uploads")
	if err != nil {
		return err
	}

	out, err := rc.svc.Store.ListMultipartUploads(rc.ctx(), storage.ListMultipartUploadsInput{
		Bucket:         bkt.Name,
		Prefix:         prefix,
		Delimiter:      q.Get("delimiter"),
		KeyMarker:      q.Get("key-marker"),
		UploadIDMarker: q.Get("upload-id-marker"),
		MaxUploads:     maxUploads,
	})
	if err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, BuildListMultipartUploadsResult(out, encodingType, rc.resolveBucketOwnerXML(&bkt)))
}

func (rc *requestContext) handleListParts() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, rc.target.Key, false,
		models.PermWrite, models.PermManage, models.PermRead, models.PermList); err != nil {
		return err
	}

	q := rc.target.Query
	uploadID, err := parseRequiredUploadID(q)
	if err != nil {
		return err
	}
	if _, err := ValidateEncodingType(q.Get("encoding-type")); err != nil {
		return err
	}
	markerPtr, err := parseOptionalNonNegIntParam(q.Get("part-number-marker"), "part-number-marker")
	if err != nil {
		return err
	}
	maxParts, err := parseOptionalNonNegIntParam(q.Get("max-parts"), "max-parts")
	if err != nil {
		return err
	}

	marker := 0
	if markerPtr != nil {
		marker = *markerPtr
	}

	out, err := rc.svc.Store.ListParts(rc.ctx(), storage.ListPartsInput{
		Bucket:           bkt.Name,
		Key:              rc.target.Key,
		UploadID:         uploadID,
		PartNumberMarker: marker,
		MaxParts:         maxParts,
	})
	if err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, BuildListPartsResult(out, rc.resolveBucketOwnerXML(&bkt)))
}
