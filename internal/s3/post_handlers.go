package s3

import (
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sigv4"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/models"
)

type postResponseXML struct {
	XMLName  xml.Name `xml:"PostResponse"`
	XMLNS    string   `xml:"xmlns,attr"`
	Location string   `xml:"Location"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	ETag     string   `xml:"ETag"`
}

func (rc *requestContext) handlePostObject() error {
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}

	idleR := newIdleTimeoutReader(rc.w, rc.r.Body, rc.h.cfg.IdleTimeout)
	defer func() { _ = idleR.Close() }()

	postReq := rc.r.Clone(rc.ctx())
	postReq.Body = idleR

	remainingQuota := remainingPostBucketQuota(bkt, rc.svc.Quota)

	upload, err := sigv4.ParseAndVerifyPostStream(
		rc.ctx(),
		postReq,
		bkt.Name,
		rc.h.credentialResolver(rc.svc),
		sigv4.PostPolicyOptions{
			Now:            rc.h.currentTime(rc.ctx()),
			RemainingQuota: remainingQuota,
		},
	)
	if err != nil {
		recordAuthOutcome(rc.svc, metrics.AuthMechanismSigV4Post, authOutcomeForError(err))
		rc.writeError(err)
		rc.emitAuthFailureAudit(sigv4.AuthHeader, err)
		return nil
	}
	defer func() { _ = upload.File.Close() }()
	rc.audit.actor = actorFromCredential(upload.Credential, audit.AuthTypeSigV4)
	rc.audit.key = upload.Key

	if err := s3auth.Authorize(rc.ctx(), upload.Credential, &bkt, s3auth.AuthzRequest{
		Action: models.PermWrite,
		Key:    upload.Key,
	}); err != nil {
		recordAuthOutcome(rc.svc, metrics.AuthMechanismSigV4Post, metrics.AuthOutcomeForbidden)
		return err
	}
	recordAuthOutcome(rc.svc, metrics.AuthMechanismSigV4Post, metrics.AuthOutcomeSuccess)

	if err := validatePostUploadFields(upload); err != nil {
		return err
	}
	httpHdrs, err := extractPostObjectHTTPHeaders(upload)
	if err != nil {
		return err
	}
	tags, err := extractPostObjectTags(upload)
	if err != nil {
		return err
	}
	retention, legalHold, err := extractPostObjectLock(upload)
	if err != nil {
		return err
	}
	sseReq, err := rc.extractPostObjectSSE(upload)
	if err != nil {
		return err
	}
	defer sseReq.Clear()
	if sseReq.Customer != nil {
		rc.audit.sseMode = "SSE-C"
	} else if sseReq.Algorithm != "" {
		rc.audit.sseMode = "SSE-S3"
	}
	websiteRedirect, err := extractPostWebsiteRedirectLocation(upload)
	if err != nil {
		return err
	}

	if err := rc.emitAuditIntent(); err != nil {
		return NewError(http.StatusServiceUnavailable, "ServiceUnavailable", "Audit logging is temporarily unavailable.")
	}

	custAlg, custKey, custMD5 := sseCustomerParams(sseReq.Customer)
	obj, err := rc.svc.Store.PutObject(rc.ctx(), storage.PutObjectInput{
		Bucket:                  bkt.Name,
		Key:                     upload.Key,
		ContentLength:           -1,
		Body:                    upload.File,
		ContentType:             upload.ContentType,
		CacheControl:            httpHdrs.CacheControl,
		ContentDisposition:      httpHdrs.ContentDisposition,
		ContentEncoding:         httpHdrs.ContentEncoding,
		ContentLanguage:         httpHdrs.ContentLanguage,
		Expires:                 httpHdrs.Expires,
		UserMetadata:            upload.UserMetadata,
		Tags:                    tags,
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
	rc.audit.bytesIn = obj.Size
	rc.recordAuditObject(obj)
	rc.emitObjectCreatedNotification(bkt, storage.EmittedObjectCreatedPost, obj)

	return rc.writePostUploadResponse(bkt, upload, obj, tags)
}

func extractPostObjectHTTPHeaders(upload *sigv4.PostUpload) (ObjectHTTPHeaders, error) {
	fields := []struct {
		name string
		val  string
	}{
		{"Cache-Control", upload.CacheControl},
		{"Content-Disposition", upload.ContentDisposition},
		{"Content-Encoding", upload.ContentEncoding},
		{"Content-Language", upload.ContentLanguage},
		{"Expires", upload.Expires},
	}
	for _, f := range fields {
		if f.val != "" && (!utf8.ValidString(f.val) || hasHeaderControlChar(f.val)) {
			return ObjectHTTPHeaders{}, invalidArgError(f.name + " contains invalid characters.")
		}
	}
	return ObjectHTTPHeaders{
		CacheControl:       strings.TrimSpace(upload.CacheControl),
		ContentDisposition: strings.TrimSpace(upload.ContentDisposition),
		ContentEncoding:    strings.TrimSpace(upload.ContentEncoding),
		ContentLanguage:    strings.TrimSpace(upload.ContentLanguage),
		Expires:            strings.TrimSpace(upload.Expires),
	}, nil
}

func extractPostObjectTags(upload *sigv4.PostUpload) (map[string]string, error) {
	rawXML := strings.TrimSpace(upload.Fields["tagging"])
	rawHeader := strings.TrimSpace(upload.Fields["x-amz-tagging"])
	if rawXML != "" && rawHeader != "" {
		return nil, invalidArgError("Cannot specify both tagging and x-amz-tagging fields.")
	}
	var (
		tags map[string]string
		err  error
	)
	switch {
	case rawXML != "":
		tags, err = ParseTaggingXML(strings.NewReader(rawXML))
	case rawHeader != "":
		tags, err = ParseTaggingHeader(rawHeader)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := ValidateTagSet(tags, MaxObjectTags); err != nil {
		return nil, err
	}
	return tags, nil
}

func extractPostObjectLock(upload *sigv4.PostUpload) (*storage.ObjectRetention, storage.LegalHoldStatus, error) {
	if upload == nil || len(upload.Fields) == 0 {
		return nil, "", nil
	}
	hdrs := make(http.Header)
	for _, key := range []string{HeaderObjectLockMode, HeaderObjectLockRetainUntilDate, HeaderObjectLockLegalHold} {
		if val, ok := upload.Fields[key]; ok {
			hdrs.Add(key, val)
		}
	}
	if len(hdrs) == 0 {
		return nil, "", nil
	}
	return parseObjectLockWriteInput(hdrs)
}

func (rc *requestContext) extractPostObjectSSE(upload *sigv4.PostUpload) (SSERequest, error) {
	if upload == nil || len(upload.Fields) == 0 {
		return SSERequest{}, nil
	}
	hdrs := make(http.Header)
	for _, key := range []string{
		HeaderSSEAlgorithm,
		HeaderSSEKMSKeyID,
		HeaderSSEContext,
		HeaderSSECustomerAlgorithm,
		HeaderSSECustomerKey,
		HeaderSSECustomerKeyMD5,
	} {
		for fk, fv := range upload.Fields {
			if strings.EqualFold(fk, key) {
				hdrs.Add(key, fv)
			}
		}
	}
	if len(hdrs) == 0 {
		return SSERequest{}, nil
	}
	if hasAnyHeaderCI(hdrs, HeaderSSECustomerAlgorithm, HeaderSSECustomerKey, HeaderSSECustomerKeyMD5) {
		if err := rc.enforceSSECTransport(); err != nil {
			return SSERequest{}, err
		}
	}
	return ParseSSERequestHeaders(hdrs)
}

func extractPostWebsiteRedirectLocation(upload *sigv4.PostUpload) (string, error) {
	if upload == nil || len(upload.Fields) == 0 {
		return "", nil
	}
	var raw string
	found := false
	for fk, fv := range upload.Fields {
		if strings.EqualFold(fk, HeaderWebsiteRedirectLocation) {
			if found {
				return "", invalidArgError("Multiple x-amz-website-redirect-location fields are not allowed.")
			}
			raw = fv
			found = true
		}
	}
	if !found || raw == "" {
		return "", nil
	}
	if err := storage.ValidateWebsiteRedirectLocation(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func remainingPostBucketQuota(bkt storage.Bucket, qm *quota.Manager) int64 {
	if bkt.MaxBytes <= 0 {
		return -1
	}
	var inFlight int64
	if qm != nil {
		inFlight = qm.InFlightBucketBytes(bkt.ID)
	}
	return max(int64(0), bkt.MaxBytes-bkt.LogicalBytes-inFlight)
}

func validatePostUploadFields(upload *sigv4.PostUpload) error {
	if acl := strings.TrimSpace(upload.ACL); acl != "" && acl != "private" {
		return ErrAccessControlListNotSupported
	}
	if upload.Key == "" || !utf8.ValidString(upload.Key) || strings.ContainsRune(upload.Key, 0) {
		return WrapError(http.StatusBadRequest, "InvalidKey", "The specified key is not valid.", ErrInvalidArgument)
	}
	if len(upload.Key) > MaxObjectKeyBytes {
		return WrapError(http.StatusBadRequest, "KeyTooLongError", "Your key is too long.", ErrKeyTooLong)
	}
	return nil
}

func (rc *requestContext) writePostUploadResponse(bkt storage.Bucket, upload *sigv4.PostUpload, obj storage.Object, tags map[string]string) error {
	bucketName := bkt.Name
	quotedETag := QuoteETag(obj.ETag)
	location := rc.objectLocationForKey(upload.Key)
	rc.w.Header().Set("ETag", quotedETag)
	setWriteVersionHeader(rc.w, bkt, obj.VersionID)
	writeObjectSSEResponseHeaders(rc.w.Header(), obj)
	rc.setExpirationHeader(bkt, obj, tags, true)

	if upload.SuccessActionRedirect != "" {
		redirectTarget, err := buildPostRedirectLocation(upload.SuccessActionRedirect, bucketName, upload.Key, quotedETag)
		if err != nil {
			return err
		}
		rc.w.Header().Set("Location", redirectTarget)
		rc.w.WriteHeader(http.StatusSeeOther)
		return nil
	}

	rc.w.Header().Set("Location", location)
	switch upload.SuccessActionStatus {
	case http.StatusOK:
		rc.w.WriteHeader(http.StatusOK)
		return nil
	case http.StatusCreated:
		return rc.writeXML(http.StatusCreated, postResponseXML{
			XMLNS:    S3XMLNamespace,
			Location: location,
			Bucket:   bucketName,
			Key:      upload.Key,
			ETag:     quotedETag,
		})
	default:
		rc.w.WriteHeader(http.StatusNoContent)
		return nil
	}
}

func buildPostRedirectLocation(rawBase, bucket, key, quotedETag string) (string, error) {
	u, err := url.Parse(rawBase)
	if err != nil {
		return "", invalidArgError("Invalid success_action_redirect URL.")
	}
	q := u.Query()
	q.Set("bucket", bucket)
	q.Set("key", key)
	q.Set("etag", quotedETag)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
