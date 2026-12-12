package s3

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 Content-MD5 verification requires MD5
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/model"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/sigv4"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const defaultIdleTimeout = 60 * time.Second

// Config configures the SnowyS3 S3 HTTP data-plane handler.
type Config struct {
	// S3Domain enables virtual-hosted-style addressing for <bucket>.<S3Domain>.
	S3Domain string
	// IdleTimeout bounds per-read/per-write progress on streaming uploads and downloads
	// so stalled clients cannot pin storage locks or quota reservations indefinitely.
	// Defaults to 60s when <= 0.
	IdleTimeout time.Duration
	// BaseURL optionally overrides external URL generation for Location XML elements.
	BaseURL func(*http.Request) string
	// RequestScheme optionally resolves the effective external scheme ("http" or "https")
	// honoring trusted reverse proxies (used for SSE-C HTTPS enforcement, virtual-hosted
	// Location URLs, and Static Website Hosting redirects).
	RequestScheme func(*http.Request) string
	// ClientIP optionally resolves the caller IP honoring trusted reverse proxies.
	ClientIP func(*http.Request) string
	// DevMode indicates ephemeral development mode (allows plaintext HTTP SSE-C requests).
	DevMode bool
	// Audit optionally overrides the audit dispatcher (falls back to services.From(ctx).Audit).
	Audit *audit.Dispatcher
	// Logger optionally receives internal error diagnostics.
	Logger *slog.Logger
	// Now optionally overrides the wall clock used during SigV4 verification.
	Now func(context.Context) time.Time
	// Resolver optionally overrides the SigV4 credential resolver.
	Resolver sigv4.CredentialResolver
}

type handler struct {
	cfg    Config
	routes map[routeKey]routeEntry
}

// NewHandler constructs the S3 HTTP data-plane handler.
// Requests MUST carry the embedded *laravel.App context (so services.From(ctx)
// and db.From(ctx) resolve cleanly).
func NewHandler(cfg Config) http.Handler {
	cfg.S3Domain = normalizeS3Domain(cfg.S3Domain)
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	h := &handler{cfg: cfg}
	h.routes = buildRouteTable()
	return h
}

type routeKey struct {
	kind   targetKind
	method string
	sub    subresourceKind
}

type routeEntry struct {
	op      string
	handler func(*requestContext) error
}

func buildRouteTable() map[routeKey]routeEntry {
	return map[routeKey]routeEntry{
		// Service-level
		{targetService, http.MethodGet, subNone}: {metrics.S3OpListBuckets, (*requestContext).handleListBuckets},

		// Bucket-level
		{targetBucket, http.MethodPut, subNone}:                 {metrics.S3OpCreateBucket, (*requestContext).handleCreateBucket},
		{targetBucket, http.MethodHead, subNone}:                {metrics.S3OpHeadBucket, (*requestContext).handleHeadBucket},
		{targetBucket, http.MethodDelete, subNone}:              {metrics.S3OpDeleteBucket, (*requestContext).handleDeleteBucket},
		{targetBucket, http.MethodGet, subNone}:                 {metrics.S3OpListObjects, (*requestContext).handleListObjectsV1},
		{targetBucket, http.MethodGet, subListType}:             {metrics.S3OpListObjectsV2, (*requestContext).handleListObjectsV2},
		{targetBucket, http.MethodGet, subLocation}:             {metrics.S3OpGetBucketLocation, (*requestContext).handleGetBucketLocation},
		{targetBucket, http.MethodGet, subVersioning}:           {metrics.S3OpGetBucketVersioning, (*requestContext).handleGetBucketVersioning},
		{targetBucket, http.MethodPut, subVersioning}:           {metrics.S3OpPutBucketVersioning, (*requestContext).handlePutBucketVersioning},
		{targetBucket, http.MethodGet, subVersions}:             {metrics.S3OpListObjectVersions, (*requestContext).handleListObjectVersions},
		{targetBucket, http.MethodGet, subTagging}:              {metrics.S3OpGetBucketTagging, (*requestContext).handleGetBucketTagging},
		{targetBucket, http.MethodPut, subTagging}:              {metrics.S3OpPutBucketTagging, (*requestContext).handlePutBucketTagging},
		{targetBucket, http.MethodDelete, subTagging}:           {metrics.S3OpDeleteBucketTagging, (*requestContext).handleDeleteBucketTagging},
		{targetBucket, http.MethodGet, subLifecycle}:            {metrics.S3OpGetBucketLifecycle, (*requestContext).handleGetBucketLifecycle},
		{targetBucket, http.MethodPut, subLifecycle}:            {metrics.S3OpPutBucketLifecycle, (*requestContext).handlePutBucketLifecycle},
		{targetBucket, http.MethodDelete, subLifecycle}:         {metrics.S3OpDeleteBucketLifecycle, (*requestContext).handleDeleteBucketLifecycle},
		{targetBucket, http.MethodGet, subObjectLock}:           {metrics.S3OpGetObjectLockConfiguration, (*requestContext).handleGetObjectLockConfiguration},
		{targetBucket, http.MethodPut, subObjectLock}:           {metrics.S3OpPutObjectLockConfiguration, (*requestContext).handlePutObjectLockConfiguration},
		{targetBucket, http.MethodGet, subEncryption}:           {metrics.S3OpGetBucketEncryption, (*requestContext).handleGetBucketEncryption},
		{targetBucket, http.MethodPut, subEncryption}:           {metrics.S3OpPutBucketEncryption, (*requestContext).handlePutBucketEncryption},
		{targetBucket, http.MethodDelete, subEncryption}:        {metrics.S3OpDeleteBucketEncryption, (*requestContext).handleDeleteBucketEncryption},
		{targetBucket, http.MethodGet, subPublicAccessBlock}:    {metrics.S3OpGetPublicAccessBlock, (*requestContext).handleGetPublicAccessBlock},
		{targetBucket, http.MethodPut, subPublicAccessBlock}:    {metrics.S3OpPutPublicAccessBlock, (*requestContext).handlePutPublicAccessBlock},
		{targetBucket, http.MethodDelete, subPublicAccessBlock}: {metrics.S3OpDeletePublicAccessBlock, (*requestContext).handleDeletePublicAccessBlock},
		{targetBucket, http.MethodGet, subPolicyStatus}:         {metrics.S3OpGetBucketPolicyStatus, (*requestContext).handleGetBucketPolicyStatus},
		{targetBucket, http.MethodGet, subWebsite}:              {metrics.S3OpGetBucketWebsite, (*requestContext).handleGetBucketWebsite},
		{targetBucket, http.MethodPut, subWebsite}:              {metrics.S3OpPutBucketWebsite, (*requestContext).handlePutBucketWebsite},
		{targetBucket, http.MethodDelete, subWebsite}:           {metrics.S3OpDeleteBucketWebsite, (*requestContext).handleDeleteBucketWebsite},
		{targetBucket, http.MethodGet, subNotification}:         {metrics.S3OpGetBucketNotification, (*requestContext).handleGetBucketNotification},
		{targetBucket, http.MethodPut, subNotification}:         {metrics.S3OpPutBucketNotification, (*requestContext).handlePutBucketNotification},
		{targetBucket, http.MethodGet, subPolicy}:               {metrics.S3OpGetBucketPolicy, (*requestContext).handleGetBucketPolicy},
		{targetBucket, http.MethodPut, subPolicy}:               {metrics.S3OpPutBucketPolicy, (*requestContext).handlePutBucketPolicy},
		{targetBucket, http.MethodDelete, subPolicy}:            {metrics.S3OpDeleteBucketPolicy, (*requestContext).handleDeleteBucketPolicy},
		{targetBucket, http.MethodGet, subCORS}:                 {metrics.S3OpGetBucketCORS, (*requestContext).handleGetBucketCORS},
		{targetBucket, http.MethodPut, subCORS}:                 {metrics.S3OpPutBucketCORS, (*requestContext).handlePutBucketCORS},
		{targetBucket, http.MethodDelete, subCORS}:              {metrics.S3OpDeleteBucketCORS, (*requestContext).handleDeleteBucketCORS},
		{targetBucket, http.MethodGet, subOwnershipControls}:    {metrics.S3OpGetBucketOwnershipControls, (*requestContext).handleGetBucketOwnershipControls},
		{targetBucket, http.MethodPut, subOwnershipControls}:    {metrics.S3OpPutBucketOwnershipControls, (*requestContext).handlePutBucketOwnershipControls},
		{targetBucket, http.MethodDelete, subOwnershipControls}: {metrics.S3OpDeleteBucketOwnershipControls, (*requestContext).handleDeleteBucketOwnershipControls},
		{targetBucket, http.MethodGet, subACL}:                  {metrics.S3OpUnknown, (*requestContext).handleGetBucketACL},
		{targetBucket, http.MethodPut, subACL}:                  {metrics.S3OpUnknown, (*requestContext).handlePutBucketACL},
		{targetBucket, http.MethodGet, subUploads}:              {metrics.S3OpListMultipartUploads, (*requestContext).handleListMultipartUploads},
		{targetBucket, http.MethodPost, subDelete}:              {metrics.S3OpDeleteObjects, (*requestContext).handleDeleteObjects},
		{targetBucket, http.MethodPost, subNone}:                {metrics.S3OpPostObject, (*requestContext).handlePostObject},

		// Object-level
		{targetObject, http.MethodGet, subNone}:         {metrics.S3OpGetObject, (*requestContext).handleGetObject},
		{targetObject, http.MethodHead, subNone}:        {metrics.S3OpHeadObject, (*requestContext).handleHeadObject},
		{targetObject, http.MethodGet, subPartNumber}:   {metrics.S3OpGetObject, (*requestContext).handleGetObject},
		{targetObject, http.MethodHead, subPartNumber}:  {metrics.S3OpHeadObject, (*requestContext).handleHeadObject},
		{targetObject, http.MethodGet, subAttributes}:   {metrics.S3OpGetObjectAttributes, (*requestContext).handleGetObjectAttributes},
		{targetObject, http.MethodDelete, subNone}:      {metrics.S3OpDeleteObject, (*requestContext).handleDeleteObject},
		{targetObject, http.MethodGet, subTagging}:      {metrics.S3OpGetObjectTagging, (*requestContext).handleGetObjectTagging},
		{targetObject, http.MethodPut, subTagging}:      {metrics.S3OpPutObjectTagging, (*requestContext).handlePutObjectTagging},
		{targetObject, http.MethodDelete, subTagging}:   {metrics.S3OpDeleteObjectTagging, (*requestContext).handleDeleteObjectTagging},
		{targetObject, http.MethodGet, subRetention}:    {metrics.S3OpGetObjectRetention, (*requestContext).handleGetObjectRetention},
		{targetObject, http.MethodPut, subRetention}:    {metrics.S3OpPutObjectRetention, (*requestContext).handlePutObjectRetention},
		{targetObject, http.MethodGet, subLegalHold}:    {metrics.S3OpGetObjectLegalHold, (*requestContext).handleGetObjectLegalHold},
		{targetObject, http.MethodPut, subLegalHold}:    {metrics.S3OpPutObjectLegalHold, (*requestContext).handlePutObjectLegalHold},
		{targetObject, http.MethodPut, subRenameObject}: {metrics.S3OpRenameObject, (*requestContext).handleRenameObject},
		{targetObject, http.MethodGet, subACL}:          {metrics.S3OpUnknown, (*requestContext).handleGetObjectACL},
		{targetObject, http.MethodPut, subACL}:          {metrics.S3OpUnknown, (*requestContext).handlePutObjectACL},
		{targetObject, http.MethodPost, subUploads}:     {metrics.S3OpCreateMultipartUpload, (*requestContext).handleCreateMultipartUpload},
		{targetObject, http.MethodPost, subUploadID}:    {metrics.S3OpCompleteMultipartUpload, (*requestContext).handleCompleteMultipartUpload},
		{targetObject, http.MethodDelete, subUploadID}:  {metrics.S3OpAbortMultipartUpload, (*requestContext).handleAbortMultipartUpload},
		{targetObject, http.MethodGet, subUploadID}:     {metrics.S3OpListParts, (*requestContext).handleListParts},
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := NewRequestID()
	w.Header().Set("x-amz-request-id", reqID)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	r, span := startS3Span(r, reqID)

	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	svc := services.From(r.Context())
	if svc == nil || svc.Store == nil {
		WriteError(sw, r, NewError(http.StatusInternalServerError, "InternalError", "Storage services are not initialized."), reqID)
		finishS3Span(span, metrics.S3OpUnknown, "", sw.status)
		return
	}

	rc := &requestContext{
		h:     h,
		svc:   svc,
		w:     sw,
		r:     r,
		reqID: reqID,
		op:    metrics.S3OpUnknown,
		audit: s3AuditState{started: time.Now()},
	}
	defer func() {
		rc.recordOperationMetric()
		finishS3Span(span, rc.op, rc.target.Bucket, rc.w.status)
	}()

	target, err := parseTarget(r, h.cfg.S3Domain)
	if err != nil {
		rc.writeError(err)
		rc.emitMalformedAudit(err)
		return
	}
	rc.target = target

	sub, err := validateAndResolveSubresource(target.Query)
	if err != nil {
		rc.writeError(err)
		rc.emitMalformedAudit(err)
		return
	}
	rc.target.Subresource = sub

	if r.Method == http.MethodOptions {
		rc.op = metrics.S3OpOptions
		rc.audit.category = audit.CategoryDataRead
		rc.audit.action = metrics.S3OpOptions
		if err := rc.emitAuditIntent(); err != nil {
			rc.writeError(NewError(http.StatusServiceUnavailable, "ServiceUnavailable", "Audit logging is temporarily unavailable."))
			return
		}
		defer rc.emitAuditOutcome()
		rc.handleOptionsPreflight()
		return
	}

	verified, authMode, err := h.authenticateRequest(r.Context(), r, svc)
	if err != nil {
		rc.writeError(err)
		rc.emitAuthFailureAudit(authMode, err)
		return
	}
	if verified != nil {
		defer verified.Close()
		rc.verified = verified
	}

	entry, err := h.resolveRoute(rc.target, r)
	if err != nil {
		rc.writeError(err)
		rc.emitMalformedAudit(err)
		return
	}
	rc.op = entry.op
	rc.audit.category, rc.audit.action = classifyS3Request(rc.target, r.Method, entry.op)

	// POST /{bucket} authenticates and parses the target key inside handlePostObject
	// before emitting strict-mode intent so intent records include actor and key.
	if entry.op != metrics.S3OpPostObject {
		if err := rc.emitAuditIntent(); err != nil {
			rc.writeError(NewError(http.StatusServiceUnavailable, "ServiceUnavailable", "Audit logging is temporarily unavailable."))
			return
		}
	}
	defer rc.emitAuditOutcome()

	if err := entry.handler(rc); err != nil {
		rc.writeError(err)
	}
}

func (h *handler) resolveRoute(target requestTarget, r *http.Request) (routeEntry, error) {
	if err := validateVersionIDParam(target, r.Method); err != nil {
		return routeEntry{}, err
	}
	if target.Kind == targetObject && r.Method == http.MethodPut {
		if target.Subresource == subNone {
			if r.Header.Get("X-Amz-Copy-Source") != "" {
				return routeEntry{op: metrics.S3OpCopyObject, handler: (*requestContext).handleCopyObject}, nil
			}
			return routeEntry{op: metrics.S3OpPutObject, handler: (*requestContext).handlePutObject}, nil
		}
		if target.Subresource == subPartNumber {
			return routeEntry{}, invalidArgError("partNumber query parameter requires uploadId.")
		}
		if target.Subresource == subPartNumberUploadID {
			if r.Header.Get("X-Amz-Copy-Source") != "" {
				return routeEntry{op: metrics.S3OpUploadPartCopy, handler: (*requestContext).handleUploadPartCopy}, nil
			}
			return routeEntry{op: metrics.S3OpUploadPart, handler: (*requestContext).handleUploadPart}, nil
		}
	}

	if entry, ok := h.routes[routeKey{kind: target.Kind, method: r.Method, sub: target.Subresource}]; ok {
		return entry, nil
	}

	if target.Subresource != subNone && !subresourceValidForTarget(target.Kind, target.Subresource) {
		return routeEntry{}, WrapError(http.StatusNotImplemented, "NotImplemented", "The specified subresource is not implemented for this target.", ErrNotImplemented)
	}
	return routeEntry{}, WrapError(http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", ErrMethodNotAllowed)
}

func subresourceValidForTarget(kind targetKind, sub subresourceKind) bool {
	switch kind {
	case targetService:
		return sub == subNone
	case targetBucket:
		switch sub {
		case subNone, subListType, subUploads, subLocation, subVersioning, subVersions, subTagging, subLifecycle,
			subObjectLock, subEncryption, subPublicAccessBlock, subPolicyStatus, subWebsite, subNotification, subPolicy, subCORS, subDelete, subOwnershipControls, subACL:
			return true
		case subRetention, subLegalHold, subUploadID, subPartNumber, subPartNumberUploadID, subAttributes, subRenameObject:
			return false
		default:
			return false
		}
	case targetObject:
		switch sub {
		case subNone, subUploads, subTagging, subRetention, subLegalHold, subACL, subUploadID, subPartNumber, subPartNumberUploadID, subAttributes, subRenameObject:
			return true
		case subListType, subLocation, subVersioning, subVersions, subLifecycle, subObjectLock, subEncryption, subPublicAccessBlock, subPolicyStatus, subWebsite, subNotification, subPolicy, subCORS, subDelete, subOwnershipControls:
			return false
		default:
			return false
		}
	default:
		return false
	}
}

func validateVersionIDParam(target requestTarget, method string) error {
	if !target.Query.Has("versionId") {
		return nil
	}
	if target.Kind != targetObject {
		return invalidArgError("versionId query parameter is only valid on object operations.")
	}
	vid := target.Query.Get("versionId")
	if hasHeaderControlChar(vid) || len(vid) > MaxObjectKeyBytes {
		return invalidArgError("Invalid versionId query parameter.")
	}
	switch target.Subresource {
	case subNone:
		if method == http.MethodPut {
			return invalidArgError("versionId query parameter is not valid on PutObject or CopyObject.")
		}
		return nil
	case subPartNumber:
		if method == http.MethodPut {
			return invalidArgError("partNumber query parameter requires uploadId.")
		}
		return nil
	case subTagging, subRetention, subLegalHold, subACL, subAttributes:
		return nil
	case subListType, subUploads, subLocation, subVersioning, subVersions, subLifecycle,
		subObjectLock, subEncryption, subPublicAccessBlock, subPolicyStatus, subWebsite, subNotification, subPolicy, subCORS, subDelete, subOwnershipControls,
		subUploadID, subPartNumberUploadID, subRenameObject:
		return invalidArgError("versionId query parameter is not valid for this subresource.")
	default:
		return invalidArgError("versionId query parameter is not valid for this subresource.")
	}
}

type requestContext struct {
	h                 *handler
	svc               *services.Services
	w                 *statusWriter
	r                 *http.Request
	target            requestTarget
	verified          *sigv4.VerifiedRequest
	reqID             string
	op                string
	errStatusOverride string
	corsApplied       bool
	audit             s3AuditState
}

func (rc *requestContext) ctx() context.Context {
	return rc.r.Context()
}

func (rc *requestContext) recordOperationMetric() {
	if rc.svc == nil || rc.svc.Metrics == nil {
		return
	}
	statusLabel := rc.errStatusOverride
	if statusLabel == "" {
		statusLabel = metrics.S3StatusFromCode(rc.w.status)
	}
	rc.svc.Metrics.RecordS3Operation(rc.op, statusLabel)
}

func (rc *requestContext) handleOptionsPreflight() {
	var rules []CORSRule
	if rc.target.Bucket != "" {
		bkt, err := rc.svc.Store.GetBucket(rc.ctx(), rc.target.Bucket)
		if err != nil {
			if !errors.Is(err, storage.ErrNoSuchBucket) && !errors.Is(err, storage.ErrInvalidBucketName) {
				rc.writeError(err)
				return
			}
		} else if parsed, parseErr := ParseCORSRulesJSON(bkt.CORSRules); parseErr == nil {
			rules = parsed
		}
	}
	WriteCORSPreflight(rc.w, rc.r, rules, rc.reqID)
}

func (rc *requestContext) loadBucket(name string) (storage.Bucket, error) {
	bkt, err := rc.svc.Store.GetBucket(rc.ctx(), name)
	if err != nil {
		return storage.Bucket{}, err
	}
	if name == rc.target.Bucket {
		rc.applyBucketCORS(&bkt)
	}
	return bkt, nil
}

func (rc *requestContext) applyBucketCORS(bkt *storage.Bucket) {
	if rc.corsApplied || rc.r.Method == http.MethodOptions {
		return
	}
	if strings.TrimSpace(rc.r.Header.Get("Origin")) == "" {
		return
	}
	if bkt == nil && rc.target.Bucket != "" {
		loaded, err := rc.svc.Store.GetBucket(rc.ctx(), rc.target.Bucket)
		if err != nil {
			return
		}
		bkt = &loaded
	}
	if bkt == nil || strings.TrimSpace(bkt.CORSRules) == "" {
		return
	}
	rules, err := ParseCORSRulesJSON(bkt.CORSRules)
	if err != nil || len(rules) == 0 {
		return
	}
	if ApplyCORSHeaders(rc.w, rc.r, rules) {
		rc.corsApplied = true
	}
}

func (rc *requestContext) writeError(err error) {
	if err == nil {
		return
	}
	if isReadWriteTimeoutError(err) {
		rc.w.Header().Set("Connection", "close")
		err = WrapError(
			http.StatusRequestTimeout,
			"RequestTimeout",
			"Your socket connection to the server was not read from or written to within the timeout period. Idle connections will be closed.",
			err,
		)
	}
	if errors.Is(err, storage.ErrQuotaExceeded) {
		rc.errStatusOverride = metrics.S3StatusQuotaExceeded
	}
	rc.applyBucketCORS(nil)
	apiErr := MapError(err)
	if apiErr != nil {
		rc.audit.errorCode = apiErr.Code
	}
	if apiErr != nil && apiErr.Status >= http.StatusInternalServerError && rc.h.cfg.Logger != nil {
		rc.h.cfg.Logger.ErrorContext(rc.ctx(), "s3 request internal error",
			"request_id", rc.reqID,
			"operation", rc.op,
			"method", rc.r.Method,
			"bucket", rc.target.Bucket,
			"status_code", apiErr.Status,
			"error_code", apiErr.Code,
			"error", err,
		)
	}
	WriteMappedError(rc.w, rc.r, err, rc.target.resourcePath(), rc.reqID)
}

func isReadWriteTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (rc *requestContext) writeXML(status int, doc any) error {
	return WriteXML(rc.w, rc.r, status, doc)
}

func (rc *requestContext) writeXMLBytes(status int, body []byte) error {
	rc.w.Header().Set("Content-Type", "application/xml")
	if rc.r != nil && rc.r.Method == http.MethodHead {
		rc.w.WriteHeader(status)
		return nil
	}
	rc.w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	rc.w.WriteHeader(status)
	_, err := rc.w.Write(body)
	return err
}

func (rc *requestContext) objectLocationForKey(key string) string {
	base := rc.resolveExternalBaseURL()
	encodedKey := EncodeS3URL(key)
	if rc.target.VirtualHosted {
		return base + "/" + encodedKey
	}
	return base + "/" + EncodeS3URL(rc.target.Bucket) + "/" + encodedKey
}

func (rc *requestContext) requestScheme() string {
	if rc.h.cfg.RequestScheme != nil {
		if scheme := strings.ToLower(strings.TrimSpace(rc.h.cfg.RequestScheme(rc.r))); scheme == "http" || scheme == "https" {
			return scheme
		}
	}
	if rc.r != nil && rc.r.TLS != nil {
		return "https"
	}
	return "http"
}

func (rc *requestContext) resolveExternalBaseURL() string {
	if rc.h.cfg.BaseURL != nil && !rc.target.VirtualHosted {
		if base := strings.TrimRight(strings.TrimSpace(rc.h.cfg.BaseURL(rc.r)), "/"); base != "" {
			return base
		}
	}
	scheme := rc.requestScheme()
	host := strings.TrimSpace(rc.r.Host)
	if host == "" {
		host = "localhost"
	}
	return scheme + "://" + host
}

func (rc *requestContext) resolveBucketOwnerXML(bkt *storage.Bucket) *Owner {
	if bkt == nil || bkt.OwnerID == nil {
		return &Owner{ID: "snowy", DisplayName: "snowy"}
	}
	idStr := strconv.FormatInt(*bkt.OwnerID, 10)
	u, err := model.Find[models.User](rc.ctx(), *bkt.OwnerID)
	if err != nil {
		return &Owner{ID: idStr}
	}
	return &Owner{ID: idStr, DisplayName: u.Username}
}

func (rc *requestContext) resolvedUploadContentLength() int64 {
	if rc.verified != nil {
		switch rc.verified.PayloadMode {
		case sigv4.PayloadStreamingSigned, sigv4.PayloadStreamingSignedTrailer, sigv4.PayloadStreamingUnsignedTrailer:
			return rc.verified.DecodedContentLength
		case sigv4.PayloadUnsigned, sigv4.PayloadHexSHA256:
		}
	}
	return rc.r.ContentLength
}

func (rc *requestContext) wrapRequestBody() (io.ReadCloser, func() (storage.ChecksumTrailer, error), *idleTimeoutReader, error) {
	idleR := newIdleTimeoutReader(rc.w, rc.r.Body, rc.h.cfg.IdleTimeout)
	if rc.verified == nil {
		return io.NopCloser(idleR), nil, idleR, nil
	}
	bodyReader, resolveTrailer, err := rc.verified.WrapBody(idleR)
	if err != nil {
		_ = idleR.Close()
		return nil, nil, nil, err
	}
	return bodyReader, resolveTrailer, idleR, nil
}

// readAndVerifyBody reads a bounded request body through SigV4 payload verification
// and verifies optional Content-MD5 (and optional S3 additional checksum headers when
// verifyAdditionalChecksums is true).
func (rc *requestContext) readAndVerifyBody(maxBytes int64, tooLargeErr error, verifyAdditionalChecksums bool) ([]byte, error) {
	return rc.readAndVerifyBodyOpts(maxBytes, tooLargeErr, verifyAdditionalChecksums, "")
}

// readAndVerifyBodyRequiredChecksum reads a bounded request body requiring either
// Content-MD5 or an S3 additional checksum header/trailer, returning 400 InvalidRequest
// with missingChecksumMsg when neither is provided.
func (rc *requestContext) readAndVerifyBodyRequiredChecksum(maxBytes int64, tooLargeErr error, missingChecksumMsg string) ([]byte, error) {
	return rc.readAndVerifyBodyOpts(maxBytes, tooLargeErr, true, missingChecksumMsg)
}

func (rc *requestContext) readAndVerifyBodyOpts(maxBytes int64, tooLargeErr error, verifyAdditionalChecksums bool, missingChecksumMsg string) ([]byte, error) {
	spec, err := parseBodyChecksumSpec(rc.r.Header, verifyAdditionalChecksums)
	if err != nil {
		return nil, err
	}
	if missingChecksumMsg != "" && !rc.hasIntegrityChecksum(spec) {
		return nil, WrapError(http.StatusBadRequest, "InvalidRequest", missingChecksumMsg, ErrInvalidRequest)
	}

	bodyReader, resolveTrailer, idleR, err := rc.wrapRequestBody()
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = bodyReader.Close()
		_ = idleR.Close()
	}()

	if verifyAdditionalChecksums {
		spec.ResolveTrailer = resolveTrailer
	}

	validator, err := storage.NewChecksumValidator(spec)
	if err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(bodyReader, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, tooLargeErr
	}

	if err := verifyBodyBytesChecksum(data, validator); err != nil {
		return nil, err
	}
	return data, nil
}

func (rc *requestContext) hasIntegrityChecksum(spec storage.ChecksumSpec) bool {
	if spec.ContentMD5 != "" || spec.Expected != "" {
		return true
	}
	return rc.verified != nil && rc.verified.TrailerAlgorithm != storage.ChecksumNone
}

func parseBodyChecksumSpec(h http.Header, verifyAdditional bool) (storage.ChecksumSpec, error) {
	if verifyAdditional {
		return ParseChecksumHeaders(h)
	}
	contentMD5, err := singleOptionalHeader(h, "Content-MD5", storage.ErrInvalidDigest)
	if err != nil {
		return storage.ChecksumSpec{}, err
	}
	return storage.ChecksumSpec{ContentMD5: contentMD5}, nil
}

func verifyBodyBytesChecksum(data []byte, validator *storage.ChecksumValidator) error {
	if validator == nil {
		return nil
	}
	if extraW := validator.Writer(); extraW != nil {
		_, _ = extraW.Write(data)
	}
	md5Sum := md5.Sum(data) // #nosec G401 -- S3 Content-MD5 verification requires MD5
	sha256Sum := sha256.Sum256(data)
	_, err := validator.Verify(md5Sum[:], sha256Sum[:])
	return err
}

// validateBucketOwnerEnforcedACL enforces BucketOwnerEnforced semantics:
// any non-"private" x-amz-acl value or any x-amz-grant-* header is rejected
// with 400 AccessControlListNotSupported.
func validateBucketOwnerEnforcedACL(h http.Header) error {
	for _, raw := range headerValuesCI(h, "x-amz-acl") {
		val := strings.TrimSpace(raw)
		if val != "" && val != "private" {
			return ErrAccessControlListNotSupported
		}
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-grant-") {
			return ErrAccessControlListNotSupported
		}
	}
	return nil
}

// statusWriter wraps http.ResponseWriter to capture the HTTP status code and response
// byte count while exposing Unwrap() for http.ResponseController.
type statusWriter struct {
	http.ResponseWriter
	status       int
	wroteHeader  bool
	bytesWritten int64
}

func (sw *statusWriter) WriteHeader(code int) {
	if !sw.wroteHeader {
		sw.status = code
		sw.wroteHeader = true
	}
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *statusWriter) Write(p []byte) (int, error) {
	if !sw.wroteHeader {
		sw.wroteHeader = true
	}
	n, err := sw.ResponseWriter.Write(p)
	sw.bytesWritten += int64(n)
	return n, err
}

func (sw *statusWriter) Unwrap() http.ResponseWriter {
	return sw.ResponseWriter
}

type idleTimeoutReader struct {
	src         io.Reader
	w           http.ResponseWriter
	rc          *http.ResponseController
	timeout     time.Duration
	unsupported bool
	failed      bool
	closed      bool
}

func newIdleTimeoutReader(w http.ResponseWriter, body io.Reader, timeout time.Duration) *idleTimeoutReader {
	if body == nil {
		body = http.NoBody
	}
	return &idleTimeoutReader{
		src:     body,
		w:       w,
		rc:      http.NewResponseController(w),
		timeout: timeout,
	}
}

func (r *idleTimeoutReader) Read(p []byte) (int, error) {
	if !r.unsupported && r.timeout > 0 {
		if err := r.rc.SetReadDeadline(time.Now().Add(r.timeout)); errors.Is(err, http.ErrNotSupported) {
			r.unsupported = true
		}
	}
	n, err := r.src.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.failed = true
	}
	return n, err
}

func (r *idleTimeoutReader) Close() error {
	if !r.closed {
		r.closed = true
		if !r.unsupported && r.timeout > 0 {
			if r.failed {
				// Keep the stalled connection from blocking net/http's post-handler body drain.
				r.w.Header().Set("Connection", "close")
				_ = r.rc.SetReadDeadline(time.Unix(1, 0))
			} else {
				_ = r.rc.SetReadDeadline(time.Time{})
			}
		}
	}
	return nil
}

type idleTimeoutWriter struct {
	dst         io.Writer
	rc          *http.ResponseController
	timeout     time.Duration
	unsupported bool
}

func newIdleTimeoutWriter(w http.ResponseWriter, timeout time.Duration) *idleTimeoutWriter {
	return &idleTimeoutWriter{
		dst:     w,
		rc:      http.NewResponseController(w),
		timeout: timeout,
	}
}

func (w *idleTimeoutWriter) Write(p []byte) (int, error) {
	if !w.unsupported && w.timeout > 0 {
		if err := w.rc.SetWriteDeadline(time.Now().Add(w.timeout)); errors.Is(err, http.ErrNotSupported) {
			w.unsupported = true
		}
	}
	return w.dst.Write(p)
}

func (w *idleTimeoutWriter) ClearDeadline() {
	if !w.unsupported && w.timeout > 0 {
		_ = w.rc.SetWriteDeadline(time.Time{})
	}
}

// primeObjectBody reads up to sse.DefaultChunkSize (64 KiB) from src before HTTP headers
// are committed so first-chunk decryption/authentication or disk errors return a clean S3
// XML error (e.g. 500 InternalError) instead of 200 OK followed by a truncated body.
func primeObjectBody(src io.Reader) (first []byte, eof bool, err error) {
	if src == nil {
		return nil, true, nil
	}
	buf := make([]byte, sse.DefaultChunkSize)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if errors.Is(rerr, io.EOF) {
				return buf[:n], true, nil
			}
			if rerr != nil {
				clear(buf)
				return nil, false, rerr
			}
			return buf[:n], false, nil
		}
		if errors.Is(rerr, io.EOF) {
			clear(buf)
			return nil, true, nil
		}
		if rerr != nil {
			clear(buf)
			return nil, false, rerr
		}
	}
}

// streamObjectBodyWithIdleTimeout writes an already-primed first chunk and streams any
// remaining bytes from src into w while refreshing the write deadline per chunk.
// Storage read errors are returned separately from client write errors so callers can
// abort the HTTP connection on mid-stream corruption without panicking on disconnects.
func streamObjectBodyWithIdleTimeout(w http.ResponseWriter, first []byte, src io.Reader, timeout time.Duration) (readErr, writeErr error) {
	iw := newIdleTimeoutWriter(w, timeout)
	defer iw.ClearDeadline()

	if len(first) > 0 {
		if _, err := iw.Write(first); err != nil {
			return nil, err
		}
	}
	if src == nil {
		return nil, nil
	}

	buf := make([]byte, 32*1024)
	defer clear(buf)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := iw.Write(buf[:n]); werr != nil {
				return nil, werr
			}
		}
		if errors.Is(rerr, io.EOF) {
			return nil, nil
		}
		if rerr != nil {
			return rerr, nil
		}
	}
}

func parseOptionalNonNegIntParam(raw, paramName string) (*int, error) {
	if raw == "" {
		return nil, nil
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return nil, invalidArgError(fmt.Sprintf("%s must be a non-negative integer.", paramName))
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return nil, invalidArgError(fmt.Sprintf("%s must be a non-negative integer.", paramName))
	}
	return &n, nil
}

func parseOptionalBoolParam(raw, paramName string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, invalidArgError(fmt.Sprintf("%s must be 'true' or 'false'.", paramName))
	}
}

func emitComputedChecksumHeader(w http.ResponseWriter, cs storage.ChecksumValues) {
	if !cs.Algorithm.Valid() || cs.Value == "" {
		return
	}
	if hdr := ChecksumHeaderName(cs.Algorithm); hdr != "" {
		w.Header().Set(hdr, cs.Value)
	}
	if cs.Type.Valid() {
		w.Header().Set("x-amz-checksum-type", string(cs.Type))
	}
}

func drainOptionalCreateBucketBody(rc *requestContext) error {
	if rc.r.Body == nil && rc.verified == nil {
		return nil
	}
	data, err := rc.readAndVerifyBody(MaxConfigXMLBytes, ErrMalformedXML, false)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	var cfg struct {
		LocationConstraint string `xml:"LocationConstraint"`
	}
	return DecodeXML(bytes.NewReader(data), MaxConfigXMLBytes, "CreateBucketConfiguration", &cfg)
}
