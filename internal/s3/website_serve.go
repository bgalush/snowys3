package s3

import (
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
)

// WebsiteHandlerConfig configures the Static Website Hosting HTTP handler.
type WebsiteHandlerConfig struct {
	// IdleTimeout bounds per-write progress on streaming website downloads.
	// Defaults to 60s when <= 0.
	IdleTimeout time.Duration
	// RequestScheme optionally resolves the effective external scheme ("http" or "https")
	// honoring trusted reverse proxies (used for Static Website Hosting redirects).
	RequestScheme func(*http.Request) string
	// Audit optionally overrides the audit dispatcher (falls back to services.From(ctx).Audit).
	Audit *audit.Dispatcher
	// Logger optionally receives internal error diagnostics.
	Logger *slog.Logger
	// Compression configures optional on-the-fly zstd/gzip HTTP response compression.
	Compression WebsiteCompressionConfig
}

// WebsiteHandler serves live unauthenticated HTTP Static Website Hosting requests
// for buckets configured via ?website across cas, filetree, and memory.
type WebsiteHandler struct {
	cfg WebsiteHandlerConfig
	h   *handler
}

// NewWebsiteHandler constructs a Static Website Hosting HTTP handler.
// Requests MUST carry the embedded *laravel.App context.
func NewWebsiteHandler(cfg WebsiteHandlerConfig) *WebsiteHandler {
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	cfg.Compression = normalizeWebsiteCompressionConfig(cfg.Compression)
	return &WebsiteHandler{
		cfg: cfg,
		h: &handler{
			cfg: Config{
				IdleTimeout:   cfg.IdleTimeout,
				RequestScheme: cfg.RequestScheme,
				Audit:         cfg.Audit,
				Logger:        cfg.Logger,
			},
		},
	}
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
		wh.handleLookupError(rc, bkt, cfg, reqKey, rawQuery, suffix, canRedirectDir, byteRange != nil, err)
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

	decision := wh.selectCompression(rc.r, obj.Size, obj.ContentType, obj.ContentEncoding, resolvedRange != nil)
	status := writeWebsiteObjectHeaders(rc.w, obj, resolvedRange, decision, -1)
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
		wh.handleLookupError(rc, bkt, cfg, reqKey, rawQuery, suffix, canRedirectDir, byteRange != nil, err)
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

	if err := wh.serveWebsiteObjectBody(rc, websiteBodySpec{
		bucket:       bkt,
		obj:          out.Object,
		body:         out.Body,
		contentRange: out.ContentRange,
	}); err != nil {
		rc.logger().ErrorContext(rc.ctx(), "website object body read failed",
			"bucket", bkt.Name,
			"key", targetKey,
			"error", err,
		)
		rc.audit.errorCode = "InternalError"
		writeWebsiteErrorHTML(rc.w, rc.r, http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.", rc.reqID)
	}
}

type websiteBodySpec struct {
	bucket       storage.Bucket
	obj          storage.Object
	body         io.Reader
	contentRange *storage.ResolvedRange
	isErrorDoc   bool
	errorStatus  int
}

func (wh *WebsiteHandler) serveWebsiteObjectBody(rc *requestContext, spec websiteBodySpec) error {
	decision := wh.selectCompression(rc.r, spec.obj.Size, spec.obj.ContentType, spec.obj.ContentEncoding, spec.contentRange != nil)
	wantFullBuffer := decision.Encoding != "" && spec.obj.Size <= sse.DefaultChunkSize

	firstChunk, bodyEOF, err := primeWebsiteObjectBody(spec.body, wantFullBuffer)
	if err != nil {
		return err
	}
	defer clear(firstChunk)

	var (
		payload       = firstChunk
		remBody       io.Reader
		streamEnc     string
		compressedLen int64 = -1
	)
	if decision.Encoding != "" {
		if bodyEOF {
			compressed, compErr := compressWebsiteBytes(decision.Encoding, firstChunk)
			if compErr != nil {
				return compErr
			}
			defer clear(compressed)
			payload = compressed
			compressedLen = int64(len(compressed))
		} else {
			streamEnc = decision.Encoding
			remBody = spec.body
		}
	} else if !bodyEOF {
		remBody = spec.body
	}

	var status int
	if spec.isErrorDoc {
		writeWebsiteErrorDocHeaders(rc.w, spec.obj, decision, compressedLen)
		status = spec.errorStatus
	} else {
		status = writeWebsiteObjectHeaders(rc.w, spec.obj, spec.contentRange, decision, compressedLen)
		rc.setExpirationHeader(spec.bucket, spec.obj, nil, false)
	}
	rc.w.WriteHeader(status)

	var readErr, writeErr error
	if streamEnc != "" {
		readErr, writeErr = streamCompressedObjectBodyWithIdleTimeout(rc.w, streamEnc, payload, remBody, wh.cfg.IdleTimeout)
	} else {
		readErr, writeErr = streamObjectBodyWithIdleTimeout(rc.w, payload, remBody, wh.cfg.IdleTimeout)
	}
	if readErr != nil {
		if wh.cfg.Logger != nil {
			wh.cfg.Logger.WarnContext(rc.ctx(), "website get object stream read failed",
				"request_id", rc.reqID,
				"bucket", spec.bucket.Name,
				"error", readErr,
			)
		}
		rc.errStatusOverride = metrics.S3StatusServerError
		panic(http.ErrAbortHandler)
	}
	if writeErr != nil && !spec.isErrorDoc && wh.cfg.Logger != nil {
		wh.cfg.Logger.WarnContext(rc.ctx(), "website get object stream interrupted",
			"request_id", rc.reqID,
			"bucket", spec.bucket.Name,
			"error", writeErr,
		)
	}
	return nil
}

// primeWebsiteObjectBody reads up to sse.DefaultChunkSize (64 KiB) from src before
// committing HTTP headers. When bufferUpToLimit is true (compressing objects with
// Size <= 64 KiB), it keeps reading until io.EOF or (sse.DefaultChunkSize + 1) bytes
// so disk-backed readers that return (n, nil) before (0, io.EOF) reliably hit the
// buffered compression path with an exact Content-Length.
func primeWebsiteObjectBody(src io.Reader, bufferUpToLimit bool) (first []byte, eof bool, err error) {
	if !bufferUpToLimit {
		return primeObjectBody(src)
	}
	if src == nil {
		return nil, true, nil
	}
	buf := make([]byte, sse.DefaultChunkSize+1)
	total := 0
	for total < len(buf) {
		n, rerr := src.Read(buf[total:])
		total += n
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			clear(buf)
			return nil, false, rerr
		}
		if total > sse.DefaultChunkSize {
			return buf[:total], false, nil
		}
		if errors.Is(rerr, io.EOF) {
			return buf[:total], true, nil
		}
	}
	return buf[:total], false, nil
}

func (wh *WebsiteHandler) selectCompression(
	r *http.Request,
	size int64,
	contentType string,
	persistedContentEncoding string,
	hasRange bool,
) websiteCompressionDecision {
	var hdr http.Header
	if r != nil {
		hdr = r.Header
	}
	return selectWebsiteCompression(wh.cfg.Compression, hdr, size, contentType, persistedContentEncoding, hasRange)
}

func (wh *WebsiteHandler) writeWebsiteNotModified(rc *requestContext, err error, hasRange bool) {
	var nmErr *storage.NotModifiedError
	if errors.As(err, &nmErr) {
		decision := wh.selectCompression(rc.r, nmErr.Size, nmErr.ContentType, nmErr.ContentEncoding, hasRange)
		if etag := formatWebsiteETag(nmErr.ETag, decision.Encoding != ""); etag != "" {
			rc.w.Header().Set("ETag", etag)
		}
		if !nmErr.LastModified.IsZero() {
			rc.w.Header().Set("Last-Modified", nmErr.LastModified.UTC().Format(http.TimeFormat))
		}
		if decision.Eligible {
			addVaryToken(rc.w.Header(), "Accept-Encoding")
		}
		if nmErr.CacheControl != "" {
			rc.w.Header().Set("Cache-Control", nmErr.CacheControl)
		}
		if nmErr.Expires != "" {
			rc.w.Header().Set("Expires", nmErr.Expires)
		}
	}
	rc.w.WriteHeader(http.StatusNotModified)
}

func (wh *WebsiteHandler) handleLookupError(
	rc *requestContext,
	bkt storage.Bucket,
	cfg *storage.WebsiteConfig,
	reqKey, rawQuery, suffix string,
	canRedirectDir bool,
	hasRange bool,
	err error,
) {
	if errors.Is(err, storage.ErrNotModified) {
		wh.writeWebsiteNotModified(rc, err, hasRange)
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
		decision := wh.selectCompression(rc.r, obj.Size, obj.ContentType, obj.ContentEncoding, false)
		writeWebsiteErrorDocHeaders(rc.w, obj, decision, -1)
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

	return wh.serveWebsiteObjectBody(rc, websiteBodySpec{
		bucket:      bkt,
		obj:         out.Object,
		body:        out.Body,
		isErrorDoc:  true,
		errorStatus: status,
	}) == nil
}

func writeWebsiteObjectHeaders(
	w http.ResponseWriter,
	obj storage.Object,
	resolvedRange *storage.ResolvedRange,
	decision websiteCompressionDecision,
	compressedLen int64,
) int {
	h := w.Header()
	h.Set("Content-Type", storage.NormalizeContentType(obj.ContentType))
	if etag := formatWebsiteETag(obj.ETag, decision.Encoding != ""); etag != "" {
		h.Set("ETag", etag)
	}
	h.Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	writePersistedObjectHTTPHeaders(h, obj)
	writeUserMetadataHeaders(h, obj.UserMetadata)
	writeObjectSSEResponseHeaders(h, obj)
	applyWebsiteCompressionHeaders(h, decision, obj.Size, resolvedRange, compressedLen)

	if resolvedRange != nil {
		h.Set("Content-Range", resolvedRange.ContentRangeHeader())
		return http.StatusPartialContent
	}
	return http.StatusOK
}

func writeWebsiteErrorDocHeaders(
	w http.ResponseWriter,
	obj storage.Object,
	decision websiteCompressionDecision,
	compressedLen int64,
) {
	h := w.Header()
	h.Set("Content-Type", storage.NormalizeContentType(obj.ContentType))
	if etag := formatWebsiteETag(obj.ETag, decision.Encoding != ""); etag != "" {
		h.Set("ETag", etag)
	}
	h.Set("Last-Modified", obj.UpdatedAt.UTC().Format(http.TimeFormat))
	writePersistedObjectHTTPHeaders(h, obj)
	applyWebsiteCompressionHeaders(h, decision, obj.Size, nil, compressedLen)
}

func applyWebsiteCompressionHeaders(
	h http.Header,
	decision websiteCompressionDecision,
	objSize int64,
	resolvedRange *storage.ResolvedRange,
	compressedLen int64,
) {
	if decision.Eligible {
		addVaryToken(h, "Accept-Encoding")
	}
	if resolvedRange != nil {
		h.Set("Content-Length", strconv.FormatInt(resolvedRange.Length, 10))
		return
	}
	if decision.Encoding != "" {
		h.Set("Content-Encoding", decision.Encoding)
		if compressedLen >= 0 {
			h.Set("Content-Length", strconv.FormatInt(compressedLen, 10))
		} else {
			h.Del("Content-Length")
		}
		return
	}
	h.Set("Content-Length", strconv.FormatInt(objSize, 10))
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
	if wh != nil && wh.cfg.RequestScheme != nil {
		if s := wh.cfg.RequestScheme(r); s == "http" || s == "https" {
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
