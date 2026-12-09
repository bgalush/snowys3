package s3

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

type responseHeaderOverrides struct {
	ContentType        string
	ContentLanguage    string
	Expires            string
	CacheControl       string
	ContentDisposition string
	ContentEncoding    string
}

func parseResponseHeaderOverrides(q url.Values, authenticated bool) (responseHeaderOverrides, error) {
	var ov responseHeaderOverrides
	params := []struct {
		key string
		dst *string
	}{
		{"response-content-type", &ov.ContentType},
		{"response-content-language", &ov.ContentLanguage},
		{"response-expires", &ov.Expires},
		{"response-cache-control", &ov.CacheControl},
		{"response-content-disposition", &ov.ContentDisposition},
		{"response-content-encoding", &ov.ContentEncoding},
	}

	anySet := false
	for _, p := range params {
		if !q.Has(p.key) {
			continue
		}
		anySet = true
		val := strings.TrimSpace(q.Get(p.key))
		if hasHeaderControlChar(val) {
			return responseHeaderOverrides{}, invalidArgError("Response header override contains invalid characters.")
		}
		*p.dst = val
	}

	if anySet && !authenticated {
		return responseHeaderOverrides{}, WrapError(
			http.StatusBadRequest,
			"InvalidRequest",
			"Request specific response headers cannot be used for anonymous GET requests.",
			ErrInvalidRequest,
		)
	}
	return ov, nil
}

func parseOptionalHTTPRange(h http.Header) (*storage.ByteRange, error) {
	raw := strings.TrimSpace(h.Get("Range"))
	if raw == "" {
		return nil, nil
	}
	br, err := ParseHTTPRange(raw)
	if err != nil {
		return nil, err
	}
	return &br, nil
}

func parseOptionalPartNumber(q url.Values) (int, error) {
	vals, ok := q["partNumber"]
	if !ok {
		return 0, nil
	}
	if len(vals) != 1 {
		return 0, invalidArgError("Multiple partNumber query parameters are not allowed.")
	}
	n, err := parseStrictASCIIInt(vals[0], "partNumber")
	if err != nil || n < 1 || n > storage.MaxMultipartPartNumber {
		return 0, invalidArgError("Part number must be an integer between 1 and 10000.")
	}
	return n, nil
}

func hasNonEmptyRangeHeader(h http.Header) bool {
	for _, raw := range headerValuesCI(h, "Range") {
		if strings.TrimSpace(raw) != "" {
			return true
		}
	}
	return false
}

func parseOptionalPartNumberAndRange(q url.Values, h http.Header) (int, *storage.ByteRange, error) {
	partNumber, err := parseOptionalPartNumber(q)
	if err != nil {
		return 0, nil, err
	}
	if partNumber > 0 && hasNonEmptyRangeHeader(h) {
		return 0, nil, WrapError(
			http.StatusBadRequest,
			"InvalidRequest",
			"Cannot specify both Range header and partNumber query parameter.",
			ErrInvalidRequest,
		)
	}
	byteRange, err := parseOptionalHTTPRange(h)
	if err != nil {
		return 0, nil, err
	}
	return partNumber, byteRange, nil
}

func emitReadChecksumHeader(w http.ResponseWriter, obj storage.Object, partNumber int) {
	if partNumber > 0 {
		if !obj.Checksum.Algorithm.Valid() || obj.PartChecksumValue == "" {
			return
		}
		if hdr := ChecksumHeaderName(obj.Checksum.Algorithm); hdr != "" {
			w.Header().Set(hdr, obj.PartChecksumValue)
		}
		if obj.Checksum.Type.Valid() {
			w.Header().Set("x-amz-checksum-type", string(obj.Checksum.Type))
		}
		return
	}
	emitComputedChecksumHeader(w, obj.Checksum)
}

func writeObjectHeaders(w http.ResponseWriter, obj storage.Object, resolvedRange *storage.ResolvedRange, ov responseHeaderOverrides, partNumber int, authenticated, includeChecksum bool) int {
	h := w.Header()

	contentType := storage.NormalizeContentType(obj.ContentType)
	if ov.ContentType != "" {
		contentType = ov.ContentType
	}
	h.Set("Content-Type", contentType)
	h.Set("ETag", QuoteETag(obj.ETag))
	h.Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")

	writePersistedObjectHTTPHeaders(h, obj)
	applyResponseHeaderOverrides(h, ov)
	if obj.WebsiteRedirectLocation != "" {
		h.Set(HeaderWebsiteRedirectLocation, obj.WebsiteRedirectLocation)
	}
	writeUserMetadataHeaders(h, obj.UserMetadata)
	writeObjectSSEResponseHeaders(h, obj)
	if authenticated {
		if obj.TagCount > 0 {
			h.Set("x-amz-tagging-count", strconv.Itoa(obj.TagCount))
		}
		writeObjectLockHeaders(h, obj)
	}
	if partNumber > 0 && obj.PartsCount > 0 {
		h.Set("x-amz-mp-parts-count", strconv.Itoa(obj.PartsCount))
	}
	if includeChecksum && (partNumber > 0 || resolvedRange == nil) {
		emitReadChecksumHeader(w, obj, partNumber)
	}

	if resolvedRange != nil {
		h.Set("Content-Range", resolvedRange.ContentRangeHeader())
		h.Set("Content-Length", strconv.FormatInt(resolvedRange.Length, 10))
		return http.StatusPartialContent
	}
	if partNumber > 0 {
		h.Set("Content-Length", "0")
		return http.StatusOK
	}
	h.Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	return http.StatusOK
}

func writePersistedObjectHTTPHeaders(h http.Header, obj storage.Object) {
	if obj.CacheControl != "" {
		h.Set("Cache-Control", obj.CacheControl)
	}
	if obj.ContentDisposition != "" {
		h.Set("Content-Disposition", obj.ContentDisposition)
	}
	if obj.ContentEncoding != "" {
		h.Set("Content-Encoding", obj.ContentEncoding)
	}
	if obj.ContentLanguage != "" {
		h.Set("Content-Language", obj.ContentLanguage)
	}
	if obj.Expires != "" {
		h.Set("Expires", obj.Expires)
	}
}

func applyResponseHeaderOverrides(h http.Header, ov responseHeaderOverrides) {
	if ov.ContentLanguage != "" {
		h.Set("Content-Language", ov.ContentLanguage)
	}
	if ov.Expires != "" {
		h.Set("Expires", ov.Expires)
	}
	if ov.CacheControl != "" {
		h.Set("Cache-Control", ov.CacheControl)
	}
	if ov.ContentDisposition != "" {
		h.Set("Content-Disposition", ov.ContentDisposition)
	}
	if ov.ContentEncoding != "" {
		h.Set("Content-Encoding", ov.ContentEncoding)
	}
}

func writeUserMetadataHeaders(h http.Header, meta map[string]string) {
	if len(meta) == 0 {
		return
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// Assign directly to the header map so net/http writes lowercase x-amz-meta-*
		// names verbatim on the wire (CanonicalMIMEHeaderKey capitalizes them to
		// X-Amz-Meta-Foo, breaking case-preserving S3 clients such as botocore).
		h["x-amz-meta-"+strings.ToLower(k)] = []string{meta[k]}
	}
}

func setWriteVersionHeader(w http.ResponseWriter, bkt storage.Bucket, versionID string) {
	if bkt.VersioningStatus == storage.VersioningEnabled && versionID != "" && versionID != storage.NullVersionID {
		w.Header().Set("x-amz-version-id", versionID)
	}
}

func setReadVersionHeader(w http.ResponseWriter, bkt storage.Bucket, versionID string) {
	if bkt.VersioningStatus != storage.VersioningUnversioned && versionID != "" {
		w.Header().Set("x-amz-version-id", versionID)
	}
}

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
		SSEAlgorithm:            sseReq.Algorithm,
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

func (rc *requestContext) authorizeObjectRead(bkt *storage.Bucket) error {
	req := s3auth.AuthzRequest{
		Action: models.PermRead,
		Key:    rc.target.Key,
	}
	if rc.target.Query.Has("versionId") {
		cred, err := requireAuthenticated(rc.svc, rc.verified)
		if err != nil {
			return err
		}
		return s3auth.Authorize(rc.ctx(), cred, bkt, req)
	}
	return authorizeWithAnonymous(rc.ctx(), rc.svc, rc.verified, bkt, storage.AccessDownload, req)
}

func (rc *requestContext) handleGetObject() error {
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := rc.authorizeObjectRead(&bkt); err != nil {
		return err
	}

	ov, err := parseResponseHeaderOverrides(rc.target.Query, rc.verified != nil)
	if err != nil {
		return err
	}
	cond, err := ParsePreconditions(rc.r.Header)
	if err != nil {
		return err
	}
	partNumber, byteRange, err := parseOptionalPartNumberAndRange(rc.target.Query, rc.r.Header)
	if err != nil {
		return err
	}
	includeChecksum, err := ParseChecksumModeHeader(rc.r.Header)
	if err != nil {
		return err
	}
	ssec, err := rc.parseReadSSECHeaders()
	if err != nil {
		return err
	}
	defer ssec.Clear()

	custAlg, custKey, custMD5 := sseCustomerParams(ssec)
	out, err := rc.svc.Store.GetObject(rc.ctx(), storage.GetObjectInput{
		Bucket:               bkt.Name,
		Key:                  rc.target.Key,
		VersionID:            rc.target.Query.Get("versionId"),
		Range:                byteRange,
		PartNumber:           partNumber,
		Preconditions:        cond,
		SSECustomerAlgorithm: custAlg,
		SSECustomerKey:       custKey,
		SSECustomerKeyMD5:    custMD5,
	})
	if err != nil {
		return err
	}
	if out.Body != nil {
		defer func() { _ = out.Body.Close() }()
	}

	firstChunk, bodyEOF, err := primeObjectBody(out.Body)
	if err != nil {
		return err
	}
	defer clear(firstChunk)

	rc.recordAuditObject(out.Object)
	status := writeObjectHeaders(rc.w, out.Object, out.ContentRange, ov, partNumber, rc.verified != nil, includeChecksum)
	setReadVersionHeader(rc.w, bkt, out.Object.VersionID)
	rc.setExpirationHeader(bkt, out.Object, nil, false)
	rc.w.WriteHeader(status)

	var remBody io.Reader
	if !bodyEOF {
		remBody = out.Body
	}
	readErr, writeErr := streamObjectBodyWithIdleTimeout(rc.w, firstChunk, remBody, rc.h.cfg.IdleTimeout)
	if readErr != nil {
		if rc.h.cfg.Logger != nil {
			rc.h.cfg.Logger.WarnContext(rc.ctx(), "s3 get object stream read failed",
				"request_id", rc.reqID,
				"bucket", bkt.Name,
				"error", readErr,
			)
		}
		rc.errStatusOverride = metrics.S3StatusServerError
		panic(http.ErrAbortHandler)
	}
	if writeErr != nil && rc.h.cfg.Logger != nil {
		rc.h.cfg.Logger.WarnContext(rc.ctx(), "s3 get object stream interrupted",
			"request_id", rc.reqID,
			"bucket", bkt.Name,
			"error", writeErr,
		)
	}
	return nil
}

func (rc *requestContext) handleHeadObject() error {
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := rc.authorizeObjectRead(&bkt); err != nil {
		return err
	}

	ov, err := parseResponseHeaderOverrides(rc.target.Query, rc.verified != nil)
	if err != nil {
		return err
	}
	cond, err := ParsePreconditions(rc.r.Header)
	if err != nil {
		return err
	}
	partNumber, byteRange, err := parseOptionalPartNumberAndRange(rc.target.Query, rc.r.Header)
	if err != nil {
		return err
	}
	includeChecksum, err := ParseChecksumModeHeader(rc.r.Header)
	if err != nil {
		return err
	}
	ssec, err := rc.parseReadSSECHeaders()
	if err != nil {
		return err
	}
	defer ssec.Clear()

	custAlg, custKey, custMD5 := sseCustomerParams(ssec)
	obj, err := rc.svc.Store.HeadObject(rc.ctx(), storage.HeadObjectInput{
		Bucket:               bkt.Name,
		Key:                  rc.target.Key,
		VersionID:            rc.target.Query.Get("versionId"),
		PartNumber:           partNumber,
		Preconditions:        cond,
		SSECustomerAlgorithm: custAlg,
		SSECustomerKey:       custKey,
		SSECustomerKeyMD5:    custMD5,
	})
	if err != nil {
		return err
	}

	var resolvedRange *storage.ResolvedRange
	if partNumber > 0 {
		resolvedRange = obj.PartRange
	} else if byteRange != nil {
		rr, rangeErr := byteRange.Resolve(obj.Size)
		if rangeErr != nil {
			return rangeErr
		}
		resolvedRange = &rr
	}

	rc.recordAuditObject(obj)
	status := writeObjectHeaders(rc.w, obj, resolvedRange, ov, partNumber, rc.verified != nil, includeChecksum)
	setReadVersionHeader(rc.w, bkt, obj.VersionID)
	rc.setExpirationHeader(bkt, obj, nil, false)
	rc.w.WriteHeader(status)
	return nil
}

func (rc *requestContext) handleGetObjectAttributes() error {
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := rc.authorizeObjectRead(&bkt); err != nil {
		return err
	}

	attrs, err := ParseObjectAttributesHeader(headerValuesCI(rc.r.Header, "x-amz-object-attributes"))
	if err != nil {
		return err
	}
	maxPartsRaw, err := singleOptionalHeader(rc.r.Header, "x-amz-max-parts", ErrInvalidArgument)
	if err != nil {
		return err
	}
	markerRaw, err := singleOptionalHeader(rc.r.Header, "x-amz-part-number-marker", ErrInvalidArgument)
	if err != nil {
		return err
	}
	maxParts, partMarker, err := ParseObjectAttributesPartsHeaders(maxPartsRaw, markerRaw)
	if err != nil {
		return err
	}
	ssec, err := rc.parseReadSSECHeaders()
	if err != nil {
		return err
	}
	defer ssec.Clear()

	listMax := 1
	listMarker := 0
	if attrs.ObjectParts {
		listMax = maxParts
		listMarker = partMarker
	}

	custAlg, custKey, custMD5 := sseCustomerParams(ssec)
	out, err := rc.svc.Store.ListObjectParts(rc.ctx(), storage.ListObjectPartsInput{
		Bucket:               bkt.Name,
		Key:                  rc.target.Key,
		VersionID:            rc.target.Query.Get("versionId"),
		MaxParts:             listMax,
		PartNumberMarker:     listMarker,
		SSECustomerAlgorithm: custAlg,
		SSECustomerKey:       custKey,
		SSECustomerKeyMD5:    custMD5,
	})
	if err != nil {
		return err
	}

	obj := out.Object
	rc.recordAuditObject(obj)
	var checksumXML *GetObjectAttributesChecksumXML
	if attrs.Checksum {
		checksumXML = BuildGetObjectAttributesChecksumXML(obj.Checksum.Algorithm, obj.Checksum.Value, string(obj.Checksum.Type))
	}

	var partsXML *GetObjectAttributesPartsXML
	if attrs.ObjectParts && out.TotalPartsCount > 0 {
		items := make([]ObjectAttributePartXML, 0, len(out.Parts))
		for _, p := range out.Parts {
			items = append(items, BuildObjectAttributePartXML(p.PartNumber, p.Size, obj.Checksum.Algorithm, p.ChecksumValue))
		}
		partsXML = &GetObjectAttributesPartsXML{
			TotalPartsCount:      out.TotalPartsCount,
			PartNumberMarker:     out.PartNumberMarker,
			NextPartNumberMarker: out.NextPartNumberMarker,
			MaxParts:             out.MaxParts,
			IsTruncated:          out.IsTruncated,
			Parts:                items,
		}
	}

	size := obj.Size
	doc := BuildGetObjectAttributesXML(GetObjectAttributesOutputXML{
		ETag:         obj.ETag,
		Checksum:     checksumXML,
		ObjectParts:  partsXML,
		StorageClass: DefaultStorageClass,
		ObjectSize:   &size,
	}, attrs)

	rc.w.Header().Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
	setReadVersionHeader(rc.w, bkt, obj.VersionID)
	writeObjectSSEResponseHeaders(rc.w.Header(), obj)
	return rc.writeXML(http.StatusOK, doc)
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
		SSEAlgorithm:                   sseReq.Algorithm,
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

func (rc *requestContext) handleGetObjectTagging() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermRead,
		Key:    rc.target.Key,
	}); err != nil {
		return err
	}

	out, err := rc.svc.Store.GetObjectTagging(rc.ctx(), storage.GetObjectTaggingInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
	})
	if err != nil {
		return err
	}
	if out.VersionID != "" {
		rc.audit.versionID = out.VersionID
	}
	setReadVersionHeader(rc.w, bkt, out.VersionID)
	return rc.writeXML(http.StatusOK, BuildTaggingXML(out.Tags))
}

func (rc *requestContext) handlePutObjectTagging() error {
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

	data, err := rc.readAndVerifyBody(MaxConfigXMLBytes, ErrMalformedXML, true)
	if err != nil {
		return err
	}
	tags, err := ParseTaggingXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := ValidateTagSet(tags, MaxObjectTags); err != nil {
		return err
	}

	out, err := rc.svc.Store.PutObjectTagging(rc.ctx(), storage.PutObjectTaggingInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
		Tags:      tags,
	})
	if err != nil {
		return err
	}
	if out.VersionID != "" {
		rc.audit.versionID = out.VersionID
	}
	rc.emitObjectTaggingNotification(bkt, storage.EmittedObjectTaggingPut, rc.target.Key, out.VersionID)
	setReadVersionHeader(rc.w, bkt, out.VersionID)
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteObjectTagging() error {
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

	out, err := rc.svc.Store.DeleteObjectTagging(rc.ctx(), storage.DeleteObjectTaggingInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
	})
	if err != nil {
		return err
	}
	if out.VersionID != "" {
		rc.audit.versionID = out.VersionID
	}
	rc.emitObjectTaggingNotification(bkt, storage.EmittedObjectTaggingDelete, rc.target.Key, out.VersionID)
	setReadVersionHeader(rc.w, bkt, out.VersionID)
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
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

func (rc *requestContext) handleGetObjectACL() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, rc.target.Key, false, models.PermRead, models.PermManage); err != nil {
		return err
	}
	obj, err := rc.svc.Store.HeadObject(rc.ctx(), storage.HeadObjectInput{
		Bucket:            bkt.Name,
		Key:               rc.target.Key,
		VersionID:         rc.target.Query.Get("versionId"),
		SkipSSEValidation: true,
	})
	if err != nil {
		return err
	}
	setReadVersionHeader(rc.w, bkt, obj.VersionID)
	return rc.writeXML(http.StatusOK, buildOwnerOnlyACL(rc.resolveBucketOwnerXML(&bkt)))
}

func (rc *requestContext) handlePutObjectACL() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, rc.target.Key, false, models.PermManage, models.PermWrite); err != nil {
		return err
	}
	if err := validatePutACLRequest(rc); err != nil {
		return err
	}
	obj, err := rc.svc.Store.HeadObject(rc.ctx(), storage.HeadObjectInput{
		Bucket:            bkt.Name,
		Key:               rc.target.Key,
		VersionID:         rc.target.Query.Get("versionId"),
		SkipSSEValidation: true,
	})
	if err != nil {
		return err
	}
	setReadVersionHeader(rc.w, bkt, obj.VersionID)
	rc.w.WriteHeader(http.StatusOK)
	return nil
}
