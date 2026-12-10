package s3

import (
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
)

// WebsiteHandler serves live unauthenticated HTTP Static Website Hosting requests
// for buckets configured via ?website across cas, filetree, and memory.
type WebsiteHandler struct {
	h *handler
}

// NewWebsiteHandler constructs a Static Website Hosting HTTP handler.
// Requests MUST carry the embedded *laravel.App context.
func NewWebsiteHandler(cfg Config) *WebsiteHandler {
	cfg.S3Domain = normalizeS3Domain(cfg.S3Domain)
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	return &WebsiteHandler{h: &handler{cfg: cfg}}
}

// ServeBucket serves a single-port Static Website Hosting request targeting bucketName.
// If preloadedBucket is non-nil (e.g. already loaded during exact-FQDN host dispatch),
// it is reused directly to avoid redundant SQLite queries.
func (wh *WebsiteHandler) ServeBucket(w http.ResponseWriter, r *http.Request, bucketName string, preloadedBucket *storage.Bucket) {
	reqID := NewRequestID()
	w.Header().Set("x-amz-request-id", reqID)
	r, span := startS3Span(r, reqID)

	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	svc := services.From(r.Context())
	if svc == nil || svc.Store == nil {
		writeWebsiteErrorHTML(sw, r, http.StatusInternalServerError, "InternalError", "Storage services are not initialized.", reqID)
		finishS3Span(span, metrics.S3OpWebsiteServe, bucketName, sw.status)
		return
	}

	rc := &requestContext{
		h:      wh.h,
		svc:    svc,
		w:      sw,
		r:      r,
		reqID:  reqID,
		op:     metrics.S3OpWebsiteServe,
		target: requestTarget{Kind: targetBucket, Bucket: bucketName},
		audit: s3AuditState{
			started:  time.Now(),
			category: audit.CategoryDataRead,
			action:   metrics.S3OpWebsiteServe,
			actor:    audit.Actor{AuthType: audit.AuthTypeAnonymous},
			bucket:   bucketName,
		},
	}
	defer func() {
		rc.recordOperationMetric()
		finishS3Span(span, metrics.S3OpWebsiteServe, bucketName, sw.status)
	}()

	if err := rc.emitAuditIntent(); err != nil {
		rc.audit.errorCode = "ServiceUnavailable"
		writeWebsiteErrorHTML(sw, r, http.StatusServiceUnavailable, "ServiceUnavailable", "Audit logging is temporarily unavailable.", reqID)
		return
	}
	defer rc.emitAuditOutcome()

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		sw.Header().Set("Allow", "GET, HEAD")
		rc.audit.errorCode = "MethodNotAllowed"
		writeWebsiteErrorHTML(sw, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", reqID)
		return
	}

	var bkt storage.Bucket
	if preloadedBucket != nil {
		bkt = *preloadedBucket
	} else {
		loaded, err := svc.Store.GetBucket(r.Context(), bucketName)
		if err != nil {
			if errors.Is(err, storage.ErrNoSuchBucket) || errors.Is(err, storage.ErrInvalidBucketName) {
				rc.audit.errorCode = "NoSuchBucket"
				writeWebsiteErrorHTML(sw, r, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", reqID)
				return
			}
			rc.logger().ErrorContext(rc.ctx(), "website bucket lookup failed",
				"bucket", bucketName,
				"error", err,
			)
			rc.audit.errorCode = "InternalError"
			writeWebsiteErrorHTML(sw, r, http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.", reqID)
			return
		}
		bkt = loaded
	}

	if bkt.WebsiteConfig == nil {
		rc.audit.errorCode = "NoSuchWebsiteConfiguration"
		writeWebsiteErrorHTML(sw, r, http.StatusNotFound, "NoSuchWebsiteConfiguration", "The specified bucket does not have a website configuration.", reqID)
		return
	}

	// Strictly enforce Public Access + PublicAccessBlock (RestrictPublicBuckets).
	// Never leak private objects, private error documents, or bucket redirects when blocked.
	if err := s3auth.AuthorizeAnonymous(&bkt, storage.AccessDownload); err != nil {
		rc.audit.errorCode = "AccessDenied"
		writeWebsiteErrorHTML(sw, r, http.StatusForbidden, "AccessDenied", "Access Denied", reqID)
		return
	}

	rawPath, rawQuery, encoded := extractRawPathAndQuery(r)
	key, err := decodeWebsiteKey(rawPath, encoded)
	if err != nil {
		rc.audit.errorCode = "InvalidURI"
		writeWebsiteErrorHTML(sw, r, http.StatusBadRequest, "InvalidURI", "The specified URI is not valid.", reqID)
		return
	}

	cfg := bkt.WebsiteConfig
	if cfg.RedirectAllRequestsTo != nil {
		scheme := cfg.RedirectAllRequestsTo.Protocol
		if scheme == "" {
			scheme = wh.requestScheme(r)
		}
		targetPath := rawPath
		if !strings.HasPrefix(targetPath, "/") {
			targetPath = "/" + targetPath
		}
		loc := scheme + "://" + cfg.RedirectAllRequestsTo.HostName + targetPath
		if rawQuery != "" {
			loc += "?" + rawQuery
		}
		writeWebsiteRedirect(sw, http.StatusMovedPermanently, loc)
		return
	}

	// Pre-fetch RoutingRules (no HttpErrorCodeReturnedEquals condition).
	if loc, status, matched := wh.matchRoutingRules(r, cfg.RoutingRules, key, rawQuery, 0); matched {
		writeWebsiteRedirect(sw, status, loc)
		return
	}

	if cfg.IndexDocument == nil || cfg.IndexDocument.Suffix == "" {
		rc.audit.errorCode = "NoSuchWebsiteConfiguration"
		writeWebsiteErrorHTML(sw, r, http.StatusNotFound, "NoSuchWebsiteConfiguration", "The specified bucket does not have a website configuration.", reqID)
		return
	}
	suffix := cfg.IndexDocument.Suffix

	targetKey := key
	canRedirectDir := false
	switch {
	case key == "":
		targetKey = suffix
	case strings.HasSuffix(key, "/"):
		targetKey = key + suffix
	default:
		canRedirectDir = true
	}

	rc.audit.key = targetKey

	cond, err := ParsePreconditions(r.Header)
	if err != nil {
		rc.audit.errorCode = "InvalidArgument"
		writeWebsiteErrorHTML(sw, r, http.StatusBadRequest, "InvalidArgument", "Invalid conditional header.", reqID)
		return
	}
	byteRange, err := parseOptionalHTTPRange(r.Header)
	if err != nil {
		rc.audit.errorCode = "InvalidRange"
		writeWebsiteErrorHTML(sw, r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable.", reqID)
		return
	}

	if r.Method == http.MethodHead {
		wh.serveHeadObject(rc, bkt, cfg, key, targetKey, rawQuery, suffix, canRedirectDir, cond, byteRange)
		return
	}
	wh.serveGetObject(rc, bkt, cfg, key, targetKey, rawQuery, suffix, canRedirectDir, cond, byteRange)
}

func (wh *WebsiteHandler) serveHeadObject(
	rc *requestContext,
	bkt storage.Bucket,
	cfg *storage.WebsiteConfig,
	reqKey, targetKey, rawQuery, suffix string,
	canRedirectDir bool,
	cond storage.Preconditions,
	byteRange *storage.ByteRange,
) {
	obj, err := rc.svc.Store.HeadObject(rc.ctx(), storage.HeadObjectInput{
		Bucket:        bkt.Name,
		Key:           targetKey,
		Preconditions: cond,
	})
	if err != nil {
		wh.handleLookupError(rc, bkt, cfg, reqKey, rawQuery, suffix, canRedirectDir, err)
		return
	}
	rc.recordAuditObject(obj)
	if obj.WebsiteRedirectLocation != "" {
		writeWebsiteRedirect(rc.w, http.StatusMovedPermanently, obj.WebsiteRedirectLocation)
		return
	}

	var resolvedRange *storage.ResolvedRange
	if byteRange != nil {
		rr, rErr := byteRange.Resolve(obj.Size)
		if rErr != nil {
			rc.audit.errorCode = "InvalidRange"
			writeWebsiteErrorHTML(rc.w, rc.r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable.", rc.reqID)
			return
		}
		resolvedRange = &rr
	}

	status := writeWebsiteObjectHeaders(rc.w, obj, resolvedRange)
	rc.setExpirationHeader(bkt, obj, nil, false)
	rc.w.WriteHeader(status)
}

func (wh *WebsiteHandler) serveGetObject(
	rc *requestContext,
	bkt storage.Bucket,
	cfg *storage.WebsiteConfig,
	reqKey, targetKey, rawQuery, suffix string,
	canRedirectDir bool,
	cond storage.Preconditions,
	byteRange *storage.ByteRange,
) {
	out, err := rc.svc.Store.GetObject(rc.ctx(), storage.GetObjectInput{
		Bucket:        bkt.Name,
		Key:           targetKey,
		Range:         byteRange,
		Preconditions: cond,
	})
	if err != nil {
		wh.handleLookupError(rc, bkt, cfg, reqKey, rawQuery, suffix, canRedirectDir, err)
		return
	}
	if out.Body != nil {
		defer func() { _ = out.Body.Close() }()
	}

	rc.recordAuditObject(out.Object)
	if out.Object.WebsiteRedirectLocation != "" {
		writeWebsiteRedirect(rc.w, http.StatusMovedPermanently, out.Object.WebsiteRedirectLocation)
		return
	}

	firstChunk, bodyEOF, err := primeObjectBody(out.Body)
	if err != nil {
		rc.logger().ErrorContext(rc.ctx(), "website object body read failed",
			"bucket", bkt.Name,
			"key", targetKey,
			"error", err,
		)
		rc.audit.errorCode = "InternalError"
		writeWebsiteErrorHTML(rc.w, rc.r, http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.", rc.reqID)
		return
	}
	defer clear(firstChunk)

	status := writeWebsiteObjectHeaders(rc.w, out.Object, out.ContentRange)
	rc.setExpirationHeader(bkt, out.Object, nil, false)
	rc.w.WriteHeader(status)

	var remBody io.Reader
	if !bodyEOF {
		remBody = out.Body
	}
	readErr, writeErr := streamObjectBodyWithIdleTimeout(rc.w, firstChunk, remBody, rc.h.cfg.IdleTimeout)
	if readErr != nil {
		if rc.h.cfg.Logger != nil {
			rc.h.cfg.Logger.WarnContext(rc.ctx(), "website get object stream read failed",
				"request_id", rc.reqID,
				"bucket", bkt.Name,
				"error", readErr,
			)
		}
		rc.errStatusOverride = metrics.S3StatusServerError
		panic(http.ErrAbortHandler)
	}
	if writeErr != nil && rc.h.cfg.Logger != nil {
		rc.h.cfg.Logger.WarnContext(rc.ctx(), "website get object stream interrupted",
			"request_id", rc.reqID,
			"bucket", bkt.Name,
			"error", writeErr,
		)
	}
}

func (wh *WebsiteHandler) handleLookupError(
	rc *requestContext,
	bkt storage.Bucket,
	cfg *storage.WebsiteConfig,
	reqKey, rawQuery, suffix string,
	canRedirectDir bool,
	err error,
) {
	if errors.Is(err, storage.ErrNotModified) {
		var nmErr *storage.NotModifiedError
		if errors.As(err, &nmErr) {
			if etag := QuoteETag(nmErr.ETag); etag != "" {
				rc.w.Header().Set("ETag", etag)
			}
			if !nmErr.LastModified.IsZero() {
				rc.w.Header().Set("Last-Modified", nmErr.LastModified.UTC().Format(http.TimeFormat))
			}
		}
		rc.w.WriteHeader(http.StatusNotModified)
		return
	}
	if errors.Is(err, storage.ErrPreconditionFailed) {
		rc.audit.errorCode = "PreconditionFailed"
		writeWebsiteErrorHTML(rc.w, rc.r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", rc.reqID)
		return
	}
	if errors.Is(err, storage.ErrInvalidRange) {
		rc.audit.errorCode = "InvalidRange"
		writeWebsiteErrorHTML(rc.w, rc.r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable.", rc.reqID)
		return
	}
	if errors.Is(err, storage.ErrSSECustomerKeyMissing) {
		wh.handleWebsiteError(rc, bkt, cfg, reqKey, rawQuery, http.StatusBadRequest, "InvalidRequest", "The object was stored using SSE-C and cannot be served via the static website endpoint.")
		return
	}
	if errors.Is(err, storage.ErrNoSuchKey) || errors.Is(err, storage.ErrInvalidKey) {
		if canRedirectDir && reqKey != "" {
			dirIndexKey := reqKey + "/" + suffix
			if _, headErr := rc.svc.Store.HeadObject(rc.ctx(), storage.HeadObjectInput{
				Bucket:            bkt.Name,
				Key:               dirIndexKey,
				SkipSSEValidation: true,
			}); headErr == nil {
				loc := "/" + EncodeS3URL(reqKey) + "/"
				if rawQuery != "" {
					loc += "?" + rawQuery
				}
				writeWebsiteRedirect(rc.w, http.StatusFound, loc)
				return
			}
		}
		wh.handleWebsiteError(rc, bkt, cfg, reqKey, rawQuery, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
		return
	}

	rc.logger().ErrorContext(rc.ctx(), "website object lookup failed",
		"bucket", bkt.Name,
		"key", reqKey,
		"error", err,
	)
	wh.handleWebsiteError(rc, bkt, cfg, reqKey, rawQuery, http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.")
}

func (wh *WebsiteHandler) handleWebsiteError(
	rc *requestContext,
	bkt storage.Bucket,
	cfg *storage.WebsiteConfig,
	reqKey, rawQuery string,
	status int,
	code, msg string,
) {
	if loc, redirStatus, matched := wh.matchRoutingRules(rc.r, cfg.RoutingRules, reqKey, rawQuery, status); matched {
		writeWebsiteRedirect(rc.w, redirStatus, loc)
		return
	}

	if status == http.StatusNotFound && cfg.ErrorDocument != nil && cfg.ErrorDocument.Key != "" {
		if wh.tryServeErrorDocument(rc, bkt, cfg.ErrorDocument.Key, status) {
			rc.audit.errorCode = code
			return
		}
	}

	rc.audit.errorCode = code
	writeWebsiteErrorHTML(rc.w, rc.r, status, code, msg, rc.reqID)
}

func (wh *WebsiteHandler) tryServeErrorDocument(rc *requestContext, bkt storage.Bucket, errKey string, status int) bool {
	if rc.r.Method == http.MethodHead {
		obj, err := rc.svc.Store.HeadObject(rc.ctx(), storage.HeadObjectInput{
			Bucket: bkt.Name,
			Key:    errKey,
		})
		if err != nil {
			return false
		}
		writeWebsiteErrorDocHeaders(rc.w, obj)
		rc.w.WriteHeader(status)
		return true
	}

	out, err := rc.svc.Store.GetObject(rc.ctx(), storage.GetObjectInput{
		Bucket: bkt.Name,
		Key:    errKey,
	})
	if err != nil {
		return false
	}
	if out.Body != nil {
		defer func() { _ = out.Body.Close() }()
	}

	firstChunk, bodyEOF, err := primeObjectBody(out.Body)
	if err != nil {
		return false
	}
	defer clear(firstChunk)

	writeWebsiteErrorDocHeaders(rc.w, out.Object)
	rc.w.WriteHeader(status)

	var remBody io.Reader
	if !bodyEOF {
		remBody = out.Body
	}
	readErr, _ := streamObjectBodyWithIdleTimeout(rc.w, firstChunk, remBody, rc.h.cfg.IdleTimeout)
	if readErr != nil {
		rc.errStatusOverride = metrics.S3StatusServerError
		panic(http.ErrAbortHandler)
	}
	return true
}

func writeWebsiteObjectHeaders(w http.ResponseWriter, obj storage.Object, resolvedRange *storage.ResolvedRange) int {
	h := w.Header()
	h.Set("Content-Type", storage.NormalizeContentType(obj.ContentType))
	h.Set("ETag", QuoteETag(obj.ETag))
	h.Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	writePersistedObjectHTTPHeaders(h, obj)
	writeUserMetadataHeaders(h, obj.UserMetadata)
	writeObjectSSEResponseHeaders(h, obj)

	if resolvedRange != nil {
		h.Set("Content-Range", resolvedRange.ContentRangeHeader())
		h.Set("Content-Length", strconv.FormatInt(resolvedRange.Length, 10))
		return http.StatusPartialContent
	}
	h.Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	return http.StatusOK
}

func writeWebsiteErrorDocHeaders(w http.ResponseWriter, obj storage.Object) {
	h := w.Header()
	h.Set("Content-Type", storage.NormalizeContentType(obj.ContentType))
	h.Set("ETag", QuoteETag(obj.ETag))
	h.Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
	writePersistedObjectHTTPHeaders(h, obj)
	h.Set("Content-Length", strconv.FormatInt(obj.Size, 10))
}

func (wh *WebsiteHandler) matchRoutingRules(
	r *http.Request,
	rules []storage.WebsiteRoutingRule,
	key, rawQuery string,
	errStatus int,
) (string, int, bool) {
	errCodeStr := ""
	if errStatus > 0 {
		errCodeStr = strconv.Itoa(errStatus)
	}

	for _, rule := range rules {
		var prefix, condErr string
		if rule.Condition != nil {
			prefix = rule.Condition.KeyPrefixEquals
			condErr = rule.Condition.HttpErrorCodeReturnedEquals
		}
		if errStatus == 0 {
			if condErr != "" {
				continue
			}
		} else {
			if condErr == "" || condErr != errCodeStr {
				continue
			}
		}
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			continue
		}

		loc := wh.buildRoutingRuleLocation(r, rule.Redirect, key, prefix, rawQuery)
		status := http.StatusMovedPermanently
		if rule.Redirect.HttpRedirectCode != "" {
			if parsed, err := strconv.Atoi(rule.Redirect.HttpRedirectCode); err == nil {
				status = parsed
			}
		}
		return loc, status, true
	}
	return "", 0, false
}

func (wh *WebsiteHandler) buildRoutingRuleLocation(
	r *http.Request,
	red storage.WebsiteRoutingRuleRedirect,
	key, prefix, rawQuery string,
) string {
	scheme := red.Protocol
	if scheme == "" {
		scheme = wh.requestScheme(r)
	}
	host := red.HostName
	if host == "" {
		host = strings.TrimSpace(r.Host)
		if host == "" {
			host = "localhost"
		}
	}

	newKey := key
	switch {
	case red.ReplaceKeyWith != nil:
		newKey = *red.ReplaceKeyWith
	case red.ReplaceKeyPrefixWith != nil:
		newKey = *red.ReplaceKeyPrefixWith + strings.TrimPrefix(key, prefix)
	}

	encodedTarget, hasQueryOrFrag := encodeWebsiteRedirectKey(newKey)
	loc := scheme + "://" + host + "/" + encodedTarget
	if rawQuery != "" && !hasQueryOrFrag {
		loc += "?" + rawQuery
	}
	return loc
}

func encodeWebsiteRedirectKey(newKey string) (encoded string, hasQueryOrFrag bool) {
	newKey = strings.TrimPrefix(newKey, "/")
	splitIdx := strings.IndexAny(newKey, "?#")
	if splitIdx >= 0 {
		pathPart := newKey[:splitIdx]
		suffix := newKey[splitIdx:]
		return EncodeS3URL(pathPart) + suffix, true
	}
	return EncodeS3URL(newKey), false
}

func (wh *WebsiteHandler) requestScheme(r *http.Request) string {
	if wh != nil && wh.h != nil && wh.h.cfg.RequestScheme != nil {
		if s := wh.h.cfg.RequestScheme(r); s == "http" || s == "https" {
			return s
		}
	}
	if r != nil && r.TLS != nil {
		return "https"
	}
	return "http"
}

func decodeWebsiteKey(rawPath string, encoded bool) (string, error) {
	trimmed := strings.TrimPrefix(rawPath, "/")
	if trimmed == "" {
		return "", nil
	}
	key := trimmed
	if encoded {
		unescaped, err := url.PathUnescape(trimmed)
		if err != nil {
			return "", err
		}
		key = unescaped
	}
	if !utf8.ValidString(key) || strings.ContainsRune(key, 0) {
		return "", errors.New("invalid website path")
	}
	return key, nil
}

func writeWebsiteRedirect(w http.ResponseWriter, status int, location string) {
	w.Header().Set("Location", location)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

func writeWebsiteErrorHTML(w http.ResponseWriter, r *http.Request, status int, code, message, reqID string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r != nil && r.Method == http.MethodHead {
		w.WriteHeader(status)
		return
	}
	body := fmt.Sprintf(
		"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>%d %s</title></head>"+
			"<body><h1>%d %s</h1><ul><li>Code: %s</li><li>Message: %s</li><li>RequestId: %s</li></ul></body></html>\n",
		status,
		html.EscapeString(http.StatusText(status)),
		status,
		html.EscapeString(http.StatusText(status)),
		html.EscapeString(code),
		html.EscapeString(message),
		html.EscapeString(reqID),
	)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}
