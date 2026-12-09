package metrics

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
)

// ContentType is the Prometheus text exposition format 0.0.4 media type.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Plane identifies the bounded HTTP traffic plane for request metrics.
type Plane string

const (
	PlaneControl Plane = "control"
	PlaneS3      Plane = "s3"
	PlaneProbe   Plane = "probe"
	PlaneMetrics Plane = "metrics"
	PlaneOther   Plane = "other"
)

// Bounded S3 operation label values.
const (
	S3OpListBuckets                = "ListBuckets"
	S3OpCreateBucket               = "CreateBucket"
	S3OpDeleteBucket               = "DeleteBucket"
	S3OpHeadBucket                 = "HeadBucket"
	S3OpGetBucketLocation          = "GetBucketLocation"
	S3OpGetBucketVersioning        = "GetBucketVersioning"
	S3OpPutBucketVersioning        = "PutBucketVersioning"
	S3OpListObjectVersions         = "ListObjectVersions"
	S3OpGetBucketPolicy            = "GetBucketPolicy"
	S3OpPutBucketPolicy            = "PutBucketPolicy"
	S3OpDeleteBucketPolicy         = "DeleteBucketPolicy"
	S3OpGetBucketCORS              = "GetBucketCors"
	S3OpPutBucketCORS              = "PutBucketCors"
	S3OpDeleteBucketCORS           = "DeleteBucketCors"
	S3OpGetBucketOwnershipControls = "GetBucketOwnershipControls"
	S3OpGetBucketLifecycle         = "GetBucketLifecycleConfiguration"
	S3OpPutBucketLifecycle         = "PutBucketLifecycleConfiguration"
	S3OpDeleteBucketLifecycle      = "DeleteBucketLifecycle"
	S3OpGetBucketTagging           = "GetBucketTagging"
	S3OpPutBucketTagging           = "PutBucketTagging"
	S3OpDeleteBucketTagging        = "DeleteBucketTagging"
	S3OpGetObjectLockConfiguration = "GetObjectLockConfiguration"
	S3OpPutObjectLockConfiguration = "PutObjectLockConfiguration"
	S3OpGetBucketEncryption        = "GetBucketEncryption"
	S3OpPutBucketEncryption        = "PutBucketEncryption"
	S3OpDeleteBucketEncryption     = "DeleteBucketEncryption"
	S3OpGetPublicAccessBlock       = "GetPublicAccessBlock"
	S3OpPutPublicAccessBlock       = "PutPublicAccessBlock"
	S3OpDeletePublicAccessBlock    = "DeletePublicAccessBlock"
	S3OpGetBucketPolicyStatus      = "GetBucketPolicyStatus"
	S3OpGetBucketWebsite           = "GetBucketWebsite"
	S3OpPutBucketWebsite           = "PutBucketWebsite"
	S3OpDeleteBucketWebsite        = "DeleteBucketWebsite"
	S3OpWebsiteServe               = "WebsiteServe"
	S3OpGetBucketNotification      = "GetBucketNotificationConfiguration"
	S3OpPutBucketNotification      = "PutBucketNotificationConfiguration"
	S3OpListObjects                = "ListObjects"
	S3OpListObjectsV2              = "ListObjectsV2"
	S3OpPutObject                  = "PutObject"
	S3OpPostObject                 = "PostObject"
	S3OpGetObject                  = "GetObject"
	S3OpHeadObject                 = "HeadObject"
	S3OpGetObjectAttributes        = "GetObjectAttributes"
	S3OpDeleteObject               = "DeleteObject"
	S3OpDeleteObjects              = "DeleteObjects"
	S3OpCopyObject                 = "CopyObject"
	S3OpRenameObject               = "RenameObject"
	S3OpGetObjectTagging           = "GetObjectTagging"
	S3OpPutObjectTagging           = "PutObjectTagging"
	S3OpDeleteObjectTagging        = "DeleteObjectTagging"
	S3OpGetObjectRetention         = "GetObjectRetention"
	S3OpPutObjectRetention         = "PutObjectRetention"
	S3OpGetObjectLegalHold         = "GetObjectLegalHold"
	S3OpPutObjectLegalHold         = "PutObjectLegalHold"
	S3OpCreateMultipartUpload      = "CreateMultipartUpload"
	S3OpUploadPart                 = "UploadPart"
	S3OpUploadPartCopy             = "UploadPartCopy"
	S3OpCompleteMultipartUpload    = "CompleteMultipartUpload"
	S3OpAbortMultipartUpload       = "AbortMultipartUpload"
	S3OpListMultipartUploads       = "ListMultipartUploads"
	S3OpListParts                  = "ListParts"
	S3OpOptions                    = "Options"
	S3OpUnknown                    = "Unknown"
)

// Bounded S3 operation status label values.
const (
	S3StatusOK                 = "ok"
	S3StatusBadRequest         = "bad_request"
	S3StatusDenied             = "denied"
	S3StatusNotFound           = "not_found"
	S3StatusConflict           = "conflict"
	S3StatusPreconditionFailed = "precondition_failed"
	S3StatusQuotaExceeded      = "quota_exceeded"
	S3StatusNotImplemented     = "not_implemented"
	S3StatusClientError        = "client_error"
	S3StatusServerError        = "server_error"
	S3StatusError              = "error"
	S3StatusOther              = "other"
)

// Bounded authentication mechanism label values.
const (
	AuthMechanismBearer       = "bearer"
	AuthMechanismLogin        = "login"
	AuthMechanismBootstrap    = "bootstrap"
	AuthMechanismSigV4Header  = "sigv4_header"
	AuthMechanismSigV4Presign = "sigv4_presign"
	AuthMechanismSigV4Post    = "sigv4_post"
	AuthMechanismAnonymous    = "anonymous"
	AuthMechanismOther        = "other"
)

// Bounded authentication outcome label values.
const (
	AuthOutcomeSuccess         = "success"
	AuthOutcomeUnauthenticated = "unauthenticated"
	AuthOutcomeInvalid         = "invalid"
	AuthOutcomeExpired         = "expired"
	AuthOutcomeDisabled        = "disabled"
	AuthOutcomeForbidden       = "forbidden"
	AuthOutcomeThrottled       = "throttled"
	AuthOutcomeError           = "error"
	AuthOutcomeOther           = "other"
)

// Bounded lifecycle execution outcome label values.
const (
	LifecycleOutcomeSuccess = "success"
	LifecycleOutcomeError   = "error"
)

// Bounded audit event category, outcome, and sink label values.
const (
	AuditCategoryControl        = "control"
	AuditCategoryDataMutation   = "data_mutation"
	AuditCategoryDataRead       = "data_read"
	AuditCategorySystemMutation = "system_mutation"
	AuditCategoryOther          = "other"

	AuditOutcomeSuccess = "success"
	AuditOutcomeDenied  = "denied"
	AuditOutcomeError   = "error"
	AuditOutcomeOther   = "other"

	AuditSinkStdout  = "stdout"
	AuditSinkFile    = "file"
	AuditSinkWebhook = "webhook"
	AuditSinkOther   = "other"
)

// Bounded outbound bucket event webhook delivery status label values.
const (
	WebhookDeliverySucceeded = "succeeded"
	WebhookDeliveryRetrying  = "retrying"
	WebhookDeliveryFailed    = "failed"
	WebhookDeliverySkipped   = "skipped"
	WebhookDeliveryOther     = "other"
)

var httpDurationBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
}

var allowedHTTPMethods = map[string]struct{}{
	http.MethodGet:     {},
	http.MethodHead:    {},
	http.MethodPost:    {},
	http.MethodPut:     {},
	http.MethodPatch:   {},
	http.MethodDelete:  {},
	http.MethodOptions: {},
}

var allowedS3Operations = map[string]struct{}{
	S3OpListBuckets:                {},
	S3OpCreateBucket:               {},
	S3OpDeleteBucket:               {},
	S3OpHeadBucket:                 {},
	S3OpGetBucketLocation:          {},
	S3OpGetBucketVersioning:        {},
	S3OpPutBucketVersioning:        {},
	S3OpListObjectVersions:         {},
	S3OpGetBucketPolicy:            {},
	S3OpPutBucketPolicy:            {},
	S3OpDeleteBucketPolicy:         {},
	S3OpGetBucketCORS:              {},
	S3OpPutBucketCORS:              {},
	S3OpDeleteBucketCORS:           {},
	S3OpGetBucketOwnershipControls: {},
	S3OpGetBucketLifecycle:         {},
	S3OpPutBucketLifecycle:         {},
	S3OpDeleteBucketLifecycle:      {},
	S3OpGetBucketTagging:           {},
	S3OpPutBucketTagging:           {},
	S3OpDeleteBucketTagging:        {},
	S3OpGetObjectLockConfiguration: {},
	S3OpPutObjectLockConfiguration: {},
	S3OpGetBucketEncryption:        {},
	S3OpPutBucketEncryption:        {},
	S3OpDeleteBucketEncryption:     {},
	S3OpGetPublicAccessBlock:       {},
	S3OpPutPublicAccessBlock:       {},
	S3OpDeletePublicAccessBlock:    {},
	S3OpGetBucketPolicyStatus:      {},
	S3OpGetBucketWebsite:           {},
	S3OpPutBucketWebsite:           {},
	S3OpDeleteBucketWebsite:        {},
	S3OpWebsiteServe:               {},
	S3OpGetBucketNotification:      {},
	S3OpPutBucketNotification:      {},
	S3OpListObjects:                {},
	S3OpListObjectsV2:              {},
	S3OpPutObject:                  {},
	S3OpPostObject:                 {},
	S3OpGetObject:                  {},
	S3OpHeadObject:                 {},
	S3OpGetObjectAttributes:        {},
	S3OpDeleteObject:               {},
	S3OpDeleteObjects:              {},
	S3OpCopyObject:                 {},
	S3OpRenameObject:               {},
	S3OpGetObjectTagging:           {},
	S3OpPutObjectTagging:           {},
	S3OpDeleteObjectTagging:        {},
	S3OpGetObjectRetention:         {},
	S3OpPutObjectRetention:         {},
	S3OpGetObjectLegalHold:         {},
	S3OpPutObjectLegalHold:         {},
	S3OpCreateMultipartUpload:      {},
	S3OpUploadPart:                 {},
	S3OpUploadPartCopy:             {},
	S3OpCompleteMultipartUpload:    {},
	S3OpAbortMultipartUpload:       {},
	S3OpListMultipartUploads:       {},
	S3OpListParts:                  {},
	S3OpOptions:                    {},
	S3OpUnknown:                    {},
}

var allowedS3Statuses = map[string]struct{}{
	S3StatusOK:                 {},
	S3StatusBadRequest:         {},
	S3StatusDenied:             {},
	S3StatusNotFound:           {},
	S3StatusConflict:           {},
	S3StatusPreconditionFailed: {},
	S3StatusQuotaExceeded:      {},
	S3StatusNotImplemented:     {},
	S3StatusClientError:        {},
	S3StatusServerError:        {},
	S3StatusError:              {},
	S3StatusOther:              {},
	"2xx":                      {},
	"3xx":                      {},
	"4xx":                      {},
	"5xx":                      {},
}

var allowedAuthMechanisms = map[string]struct{}{
	AuthMechanismBearer:       {},
	AuthMechanismLogin:        {},
	AuthMechanismBootstrap:    {},
	AuthMechanismSigV4Header:  {},
	AuthMechanismSigV4Presign: {},
	AuthMechanismSigV4Post:    {},
	AuthMechanismAnonymous:    {},
	AuthMechanismOther:        {},
}

var allowedAuthOutcomes = map[string]struct{}{
	AuthOutcomeSuccess:         {},
	AuthOutcomeUnauthenticated: {},
	AuthOutcomeInvalid:         {},
	AuthOutcomeExpired:         {},
	AuthOutcomeDisabled:        {},
	AuthOutcomeForbidden:       {},
	AuthOutcomeThrottled:       {},
	AuthOutcomeError:           {},
	AuthOutcomeOther:           {},
}

// Provider is optionally implemented by application service containers to expose
// their shared metrics Registry without introducing package cycles.
type Provider interface {
	MetricsRegistry() *Registry
}

// BucketLister lists buckets across configured storage backends (satisfied by *storage.Store).
type BucketLister interface {
	ListBuckets(ctx context.Context) ([]storage.Bucket, error)
}

// IntegritySummary holds aggregate bucket and corruption counts read from SQLite.
type IntegritySummary struct {
	BucketsCount     int64
	CorruptedObjects int64
	CorruptedBlobs   int64
	LastVerifiedAt   *time.Time
}

type httpReqKey struct {
	plane       string
	method      string
	statusClass string
}

type httpDurKey struct {
	plane  string
	method string
}

type s3OpKey struct {
	operation string
	status    string
}

type authKey struct {
	mechanism string
	outcome   string
}

type auditEventKey struct {
	category string
	outcome  string
}

type bucketStats struct {
	storageType  string
	logicalBytes int64
	objectCount  int64
}

type lifecycleBucketStats struct {
	expiredObjects    uint64
	expiredVersions   uint64
	abortedMultiparts uint64
}

type histogramSeries struct {
	buckets []uint64
	count   uint64
	sum     float64
}

// Registry is a concurrency-safe, zero-dependency Prometheus 0.0.4 metrics registry
// enforcing strict bounded label cardinality across all SnowyS3 metrics.
type Registry struct {
	mu                sync.RWMutex
	httpRequests      map[httpReqKey]uint64
	httpDurations     map[httpDurKey]*histogramSeries
	s3Operations      map[s3OpKey]uint64
	authOutcomes      map[authKey]uint64
	buckets           map[string]bucketStats
	lifecycleRuns     map[string]uint64
	lifecycleBuckets  map[string]lifecycleBucketStats
	auditEvents       map[auditEventKey]uint64
	auditDropped      uint64
	auditSinkErrors   map[string]uint64
	webhookDeliveries map[string]uint64
	webhookDropped    uint64
	webhookQueueDepth int64
	corruptedObjects  int64
	corruptedBlobs    int64
	unverifiableBlobs int64
	scrubberLastRun   *time.Time
}

// NewRegistry creates an empty SnowyS3 Prometheus metrics registry.
func NewRegistry() *Registry {
	return &Registry{
		httpRequests:      make(map[httpReqKey]uint64),
		httpDurations:     make(map[httpDurKey]*histogramSeries),
		s3Operations:      make(map[s3OpKey]uint64),
		authOutcomes:      make(map[authKey]uint64),
		buckets:           make(map[string]bucketStats),
		lifecycleRuns:     make(map[string]uint64),
		lifecycleBuckets:  make(map[string]lifecycleBucketStats),
		auditEvents:       make(map[auditEventKey]uint64),
		auditSinkErrors:   make(map[string]uint64),
		webhookDeliveries: make(map[string]uint64),
	}
}

// StatusClass maps an HTTP status code to a bounded status_class label.
func StatusClass(code int) string {
	switch {
	case code >= 100 && code < 200:
		return "1xx"
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 300 && code < 400:
		return "3xx"
	case code >= 400 && code < 500:
		return "4xx"
	case code >= 500 && code < 600:
		return "5xx"
	default:
		return "unknown"
	}
}

// S3StatusFromCode maps an HTTP status code to a bounded S3 operation status label.
func S3StatusFromCode(code int) string {
	switch {
	case code >= 200 && code < 400:
		return S3StatusOK
	case code == http.StatusBadRequest:
		return S3StatusBadRequest
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return S3StatusDenied
	case code == http.StatusNotFound:
		return S3StatusNotFound
	case code == http.StatusConflict:
		return S3StatusConflict
	case code == http.StatusPreconditionFailed:
		return S3StatusPreconditionFailed
	case code == http.StatusNotImplemented:
		return S3StatusNotImplemented
	case code >= 400 && code < 500:
		return S3StatusClientError
	case code >= 500 && code < 600:
		return S3StatusServerError
	default:
		return S3StatusOther
	}
}

// RecordHTTPRequest records a completed HTTP request count and duration using strictly bounded labels.
func (r *Registry) RecordHTTPRequest(plane Plane, method string, statusCode int, duration time.Duration) {
	if r == nil {
		return
	}

	p := normalizePlane(plane)
	m := normalizeMethod(method)
	sc := StatusClass(statusCode)
	seconds := duration.Seconds()

	r.mu.Lock()
	r.httpRequests[httpReqKey{plane: p, method: m, statusClass: sc}]++

	dk := httpDurKey{plane: p, method: m}
	series := r.httpDurations[dk]
	if series == nil {
		series = &histogramSeries{buckets: make([]uint64, len(httpDurationBuckets))}
		r.httpDurations[dk] = series
	}
	observeHistogram(series, seconds)
	r.mu.Unlock()
}

// RecordHTTP executes serve while capturing the HTTP status code and duration on plane.
func (r *Registry) RecordHTTP(plane Plane, w http.ResponseWriter, req *http.Request, serve func(http.ResponseWriter, *http.Request)) {
	if r == nil {
		serve(w, req)
		return
	}

	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	completed := false
	defer func() {
		if !completed {
			// Aborted mid-stream (e.g. panic(http.ErrAbortHandler)) or unexpected panic:
			// record as 5xx while letting the panic propagate to net/http.
			r.RecordHTTPRequest(plane, req.Method, http.StatusInternalServerError, time.Since(start))
		}
	}()
	serve(rec, req)
	completed = true
	r.RecordHTTPRequest(plane, req.Method, rec.status, time.Since(start))
}

// InstrumentHTTP wraps next to record HTTP request counts and durations on plane.
func (r *Registry) InstrumentHTTP(plane Plane, next http.Handler) http.Handler {
	if r == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.RecordHTTP(plane, w, req, next.ServeHTTP)
	})
}

// RecordS3Operation increments snowy_s3_operations_total using bounded operation and status enums.
func (r *Registry) RecordS3Operation(operation, status string) {
	if r == nil {
		return
	}

	key := s3OpKey{
		operation: normalizeS3Operation(operation),
		status:    normalizeS3Status(status),
	}

	r.mu.Lock()
	r.s3Operations[key]++
	r.mu.Unlock()
}

// RecordAuthOutcome increments snowy_auth_outcomes_total using bounded mechanism and outcome enums.
func (r *Registry) RecordAuthOutcome(mechanism, outcome string) {
	if r == nil {
		return
	}

	key := authKey{
		mechanism: normalizeAuthMechanism(mechanism),
		outcome:   normalizeAuthOutcome(outcome),
	}

	r.mu.Lock()
	r.authOutcomes[key]++
	r.mu.Unlock()
}

// SetBucketStats sets the logical byte and object count gauges for a single valid bucket.
func (r *Registry) SetBucketStats(bucket string, storageType storage.StorageType, logicalBytes, objectCount int64) {
	if r == nil || !naming.ValidBucketName(bucket) {
		return
	}

	r.mu.Lock()
	r.buckets[bucket] = bucketStats{
		storageType:  normalizeStorageType(storageType),
		logicalBytes: max(int64(0), logicalBytes),
		objectCount:  max(int64(0), objectCount),
	}
	r.mu.Unlock()
}

// PruneBucket deletes all bucket-labeled series (gauges and lifecycle counters) for a removed bucket.
func (r *Registry) PruneBucket(bucketName string) {
	if r == nil || bucketName == "" {
		return
	}

	r.mu.Lock()
	delete(r.buckets, bucketName)
	delete(r.lifecycleBuckets, bucketName)
	r.mu.Unlock()
}

// RecordLifecycleRun increments snowy_lifecycle_runs_total using a bounded outcome label ("success" | "error").
func (r *Registry) RecordLifecycleRun(outcome string) {
	if r == nil {
		return
	}
	norm := LifecycleOutcomeError
	if strings.EqualFold(strings.TrimSpace(outcome), LifecycleOutcomeSuccess) {
		norm = LifecycleOutcomeSuccess
	}
	r.mu.Lock()
	r.lifecycleRuns[norm]++
	r.mu.Unlock()
}

// RecordLifecycleBucketResult increments bounded bucket-labeled lifecycle expiration and abort counters.
func (r *Registry) RecordLifecycleBucketResult(bucket string, expiredObjects, expiredVersions, abortedMultiparts int64) {
	if r == nil || !naming.ValidBucketName(bucket) {
		return
	}
	expObj := uint64(max(int64(0), expiredObjects))
	expVer := uint64(max(int64(0), expiredVersions))
	aborted := uint64(max(int64(0), abortedMultiparts))
	if expObj == 0 && expVer == 0 && aborted == 0 {
		return
	}

	r.mu.Lock()
	cur := r.lifecycleBuckets[bucket]
	cur.expiredObjects += expObj
	cur.expiredVersions += expVer
	cur.abortedMultiparts += aborted
	r.lifecycleBuckets[bucket] = cur
	r.mu.Unlock()
}

// RecordAuditEvent increments snowy_audit_events_total using strictly bounded category and outcome enums.
func (r *Registry) RecordAuditEvent(category, outcome string) {
	if r == nil {
		return
	}
	key := auditEventKey{
		category: normalizeAuditCategory(category),
		outcome:  normalizeAuditOutcome(outcome),
	}
	r.mu.Lock()
	r.auditEvents[key]++
	r.mu.Unlock()
}

// RecordAuditDropped increments snowy_audit_dropped_total when an audit event fails across all sinks.
func (r *Registry) RecordAuditDropped() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.auditDropped++
	r.mu.Unlock()
}

// RecordAuditSinkError increments snowy_audit_sink_errors_total using a strictly bounded sink name enum.
func (r *Registry) RecordAuditSinkError(sinkName string) {
	if r == nil {
		return
	}
	sink := normalizeAuditSink(sinkName)
	r.mu.Lock()
	r.auditSinkErrors[sink]++
	r.mu.Unlock()
}

// RecordWebhookDelivery increments snowy_webhook_deliveries_total using a strictly bounded status enum.
func (r *Registry) RecordWebhookDelivery(status string) {
	if r == nil {
		return
	}
	norm := normalizeWebhookDeliveryStatus(status)
	r.mu.Lock()
	r.webhookDeliveries[norm]++
	r.mu.Unlock()
}

// RecordWebhookDropped increments snowy_webhook_dropped_total when an event cannot be queued.
func (r *Registry) RecordWebhookDropped() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.webhookDropped++
	r.mu.Unlock()
}

// SetWebhookQueueDepth updates snowy_webhook_queue_depth to the current in-memory queue depth.
func (r *Registry) SetWebhookQueueDepth(depth int64) {
	if r == nil {
		return
	}
	if depth < 0 {
		depth = 0
	}
	r.mu.Lock()
	r.webhookQueueDepth = depth
	r.mu.Unlock()
}

// SyncBuckets replaces all bucket-labeled gauges with the supplied snapshot,
// automatically pruning any bucket series that no longer exist.
func (r *Registry) SyncBuckets(buckets []storage.Bucket) {
	if r == nil {
		return
	}

	next := make(map[string]bucketStats, len(buckets))
	for _, b := range buckets {
		if !naming.ValidBucketName(b.Name) {
			continue
		}
		next[b.Name] = bucketStats{
			storageType:  normalizeStorageType(b.StorageType),
			logicalBytes: max(int64(0), b.LogicalBytes),
			objectCount:  max(int64(0), b.ObjectCount),
		}
	}

	r.mu.Lock()
	r.buckets = next
	for name := range r.lifecycleBuckets {
		if _, ok := next[name]; !ok {
			delete(r.lifecycleBuckets, name)
		}
	}
	r.mu.Unlock()
}

// RefreshBuckets lists all buckets from lister and synchronizes bucket gauges,
// pruning any deleted bucket series.
func (r *Registry) RefreshBuckets(ctx context.Context, lister BucketLister) error {
	if r == nil || lister == nil {
		return nil
	}

	buckets, err := lister.ListBuckets(ctx)
	if err != nil {
		return fmt.Errorf("refresh bucket metrics: %w", err)
	}
	r.SyncBuckets(buckets)
	return nil
}

// SetIntegrityCounts updates the corrupted object and blob integrity gauges.
func (r *Registry) SetIntegrityCounts(corruptedObjects, corruptedBlobs int64) {
	if r == nil {
		return
	}

	r.mu.Lock()
	r.corruptedObjects = max(int64(0), corruptedObjects)
	r.corruptedBlobs = max(int64(0), corruptedBlobs)
	r.mu.Unlock()
}

// SetScrubberUnverifiableBlobs records the count of SSE-S3 blobs whose DEKs could not
// be unwrapped with the currently configured master keys during the latest scrubber pass.
func (r *Registry) SetScrubberUnverifiableBlobs(count int64) {
	if r == nil {
		return
	}

	r.mu.Lock()
	r.unverifiableBlobs = max(int64(0), count)
	r.mu.Unlock()
}

// ScrubberUnverifiableBlobs returns the latest recorded count of unverifiable SSE-S3 blobs.
func (r *Registry) ScrubberUnverifiableBlobs() int64 {
	if r == nil {
		return 0
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.unverifiableBlobs
}

// SetScrubberLastRun records the UTC completion timestamp of the latest bit-rot scrubber run.
func (r *Registry) SetScrubberLastRun(t time.Time) {
	if r == nil {
		return
	}

	r.mu.Lock()
	if t.IsZero() {
		r.scrubberLastRun = nil
	} else {
		utc := t.UTC()
		r.scrubberLastRun = &utc
	}
	r.mu.Unlock()
}

// ScrubberLastRun returns a copy of the latest recorded scrubber run timestamp, or nil if unset.
func (r *Registry) ScrubberLastRun() *time.Time {
	if r == nil {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.scrubberLastRun == nil {
		return nil
	}
	t := *r.scrubberLastRun
	return &t
}

// RefreshIntegrity queries SQLite integrity counts and updates the registry's integrity gauges.
func (r *Registry) RefreshIntegrity(ctx context.Context) (IntegritySummary, error) {
	summary, err := QueryIntegritySummary(ctx)
	if err != nil {
		return IntegritySummary{}, err
	}
	if r != nil {
		r.SetIntegrityCounts(summary.CorruptedObjects, summary.CorruptedBlobs)
	}
	return summary, nil
}

// QueryIntegritySummary reads aggregate bucket, corruption, and latest verification state from SQLite.
func QueryIntegritySummary(ctx context.Context) (IntegritySummary, error) {
	bucketsCount, err := db.SelectOne[int64](ctx, "SELECT COUNT(*) FROM buckets")
	if err != nil {
		return IntegritySummary{}, fmt.Errorf("query buckets count: %w", err)
	}

	corruptedBlobs, err := db.SelectOne[int64](ctx, "SELECT COUNT(*) FROM blobs WHERE corrupted_at IS NOT NULL")
	if err != nil {
		return IntegritySummary{}, fmt.Errorf("query corrupted blobs count: %w", err)
	}

	corruptedObjects, err := db.SelectOne[int64](ctx, `
		SELECT COUNT(*)
		FROM objects o
		WHERE o.is_delete_marker = 0 AND (
			o.corrupted_at IS NOT NULL
			OR EXISTS (
				SELECT 1
				FROM object_segments os
				JOIN blobs b ON b.id = os.blob_id
				WHERE os.object_id = o.id AND b.corrupted_at IS NOT NULL
			)
		)
	`)
	if err != nil {
		return IntegritySummary{}, fmt.Errorf("query corrupted objects count: %w", err)
	}

	lastVerifiedAt, err := queryLatestVerifiedAt(ctx)
	if err != nil {
		return IntegritySummary{}, err
	}

	return IntegritySummary{
		BucketsCount:     bucketsCount,
		CorruptedObjects: corruptedObjects,
		CorruptedBlobs:   corruptedBlobs,
		LastVerifiedAt:   lastVerifiedAt,
	}, nil
}

func queryLatestVerifiedAt(ctx context.Context) (*time.Time, error) {
	blobVerified, err := selectOptionalTimestamp(ctx, `
		SELECT last_verified_at
		FROM blobs
		WHERE last_verified_at IS NOT NULL
		ORDER BY last_verified_at DESC
		LIMIT 1
	`)
	if err != nil {
		return nil, fmt.Errorf("query latest blob verification: %w", err)
	}

	objVerified, err := selectOptionalTimestamp(ctx, `
		SELECT last_verified_at
		FROM objects
		WHERE is_delete_marker = 0 AND last_verified_at IS NOT NULL
		ORDER BY last_verified_at DESC
		LIMIT 1
	`)
	if err != nil {
		return nil, fmt.Errorf("query latest object verification: %w", err)
	}

	return latestTimestamp(blobVerified, objVerified), nil
}

func selectOptionalTimestamp(ctx context.Context, query string) (*time.Time, error) {
	ts, err := db.SelectOne[time.Time](ctx, query)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	utc := ts.UTC()
	return &utc, nil
}

func latestTimestamp(a, b *time.Time) *time.Time {
	if a == nil {
		return b
	}
	if b == nil || !b.After(*a) {
		return a
	}
	return b
}

type registrySnapshot struct {
	httpRequests      []httpReqSample
	httpDurations     []httpDurSample
	s3Operations      []s3OpSample
	authOutcomes      []authSample
	buckets           []bucketSample
	lifecycleRuns     []lifecycleRunSample
	lifecycleBuckets  []lifecycleBucketSample
	auditEvents       []auditEventSample
	auditDropped      uint64
	auditSinkErrors   []auditSinkErrorSample
	webhookDeliveries []webhookDeliverySample
	webhookDropped    uint64
	webhookQueueDepth int64
	corruptedObjects  int64
	corruptedBlobs    int64
	unverifiableBlobs int64
	scrubberLastRun   *time.Time
}

type auditEventSample struct {
	key   auditEventKey
	value uint64
}

type auditSinkErrorSample struct {
	sink  string
	value uint64
}

type webhookDeliverySample struct {
	status string
	value  uint64
}

type lifecycleRunSample struct {
	outcome string
	value   uint64
}

type lifecycleBucketSample struct {
	bucket string
	stats  lifecycleBucketStats
}

type httpReqSample struct {
	key   httpReqKey
	value uint64
}

type httpDurSample struct {
	key     httpDurKey
	buckets []uint64
	count   uint64
	sum     float64
}

type s3OpSample struct {
	key   s3OpKey
	value uint64
}

type authSample struct {
	key   authKey
	value uint64
}

type bucketSample struct {
	name  string
	stats bucketStats
}

func (r *Registry) snapshot() registrySnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()

	snap := registrySnapshot{
		httpRequests:      make([]httpReqSample, 0, len(r.httpRequests)),
		httpDurations:     make([]httpDurSample, 0, len(r.httpDurations)),
		s3Operations:      make([]s3OpSample, 0, len(r.s3Operations)),
		authOutcomes:      make([]authSample, 0, len(r.authOutcomes)),
		buckets:           make([]bucketSample, 0, len(r.buckets)),
		lifecycleRuns:     make([]lifecycleRunSample, 0, len(r.lifecycleRuns)),
		lifecycleBuckets:  make([]lifecycleBucketSample, 0, len(r.lifecycleBuckets)),
		auditEvents:       make([]auditEventSample, 0, len(r.auditEvents)),
		auditDropped:      r.auditDropped,
		auditSinkErrors:   make([]auditSinkErrorSample, 0, len(r.auditSinkErrors)),
		webhookDeliveries: make([]webhookDeliverySample, 0, len(r.webhookDeliveries)),
		webhookDropped:    r.webhookDropped,
		webhookQueueDepth: r.webhookQueueDepth,
		corruptedObjects:  r.corruptedObjects,
		corruptedBlobs:    r.corruptedBlobs,
		unverifiableBlobs: r.unverifiableBlobs,
	}
	if r.scrubberLastRun != nil {
		t := *r.scrubberLastRun
		snap.scrubberLastRun = &t
	}

	for k, v := range r.httpRequests {
		snap.httpRequests = append(snap.httpRequests, httpReqSample{key: k, value: v})
	}
	for k, s := range r.httpDurations {
		snap.httpDurations = append(snap.httpDurations, httpDurSample{
			key:     k,
			buckets: slices.Clone(s.buckets),
			count:   s.count,
			sum:     s.sum,
		})
	}
	for k, v := range r.s3Operations {
		snap.s3Operations = append(snap.s3Operations, s3OpSample{key: k, value: v})
	}
	for k, v := range r.authOutcomes {
		snap.authOutcomes = append(snap.authOutcomes, authSample{key: k, value: v})
	}
	for name, st := range r.buckets {
		snap.buckets = append(snap.buckets, bucketSample{name: name, stats: st})
	}
	for outcome, v := range r.lifecycleRuns {
		snap.lifecycleRuns = append(snap.lifecycleRuns, lifecycleRunSample{outcome: outcome, value: v})
	}
	for name, st := range r.lifecycleBuckets {
		snap.lifecycleBuckets = append(snap.lifecycleBuckets, lifecycleBucketSample{bucket: name, stats: st})
	}
	for k, v := range r.auditEvents {
		snap.auditEvents = append(snap.auditEvents, auditEventSample{key: k, value: v})
	}
	for sink, v := range r.auditSinkErrors {
		snap.auditSinkErrors = append(snap.auditSinkErrors, auditSinkErrorSample{sink: sink, value: v})
	}
	for status, v := range r.webhookDeliveries {
		snap.webhookDeliveries = append(snap.webhookDeliveries, webhookDeliverySample{status: status, value: v})
	}

	sortSnapshot(&snap)
	return snap
}

func sortSnapshot(snap *registrySnapshot) {
	slices.SortFunc(snap.httpRequests, func(a, b httpReqSample) int {
		return cmp.Or(
			cmp.Compare(a.key.plane, b.key.plane),
			cmp.Compare(a.key.method, b.key.method),
			cmp.Compare(a.key.statusClass, b.key.statusClass),
		)
	})
	slices.SortFunc(snap.httpDurations, func(a, b httpDurSample) int {
		return cmp.Or(
			cmp.Compare(a.key.plane, b.key.plane),
			cmp.Compare(a.key.method, b.key.method),
		)
	})
	slices.SortFunc(snap.s3Operations, func(a, b s3OpSample) int {
		return cmp.Or(
			cmp.Compare(a.key.operation, b.key.operation),
			cmp.Compare(a.key.status, b.key.status),
		)
	})
	slices.SortFunc(snap.authOutcomes, func(a, b authSample) int {
		return cmp.Or(
			cmp.Compare(a.key.mechanism, b.key.mechanism),
			cmp.Compare(a.key.outcome, b.key.outcome),
		)
	})
	slices.SortFunc(snap.buckets, func(a, b bucketSample) int {
		return cmp.Compare(a.name, b.name)
	})
	slices.SortFunc(snap.lifecycleRuns, func(a, b lifecycleRunSample) int {
		return cmp.Compare(a.outcome, b.outcome)
	})
	slices.SortFunc(snap.lifecycleBuckets, func(a, b lifecycleBucketSample) int {
		return cmp.Compare(a.bucket, b.bucket)
	})
	slices.SortFunc(snap.auditEvents, func(a, b auditEventSample) int {
		return cmp.Or(
			cmp.Compare(a.key.category, b.key.category),
			cmp.Compare(a.key.outcome, b.key.outcome),
		)
	})
	slices.SortFunc(snap.auditSinkErrors, func(a, b auditSinkErrorSample) int {
		return cmp.Compare(a.sink, b.sink)
	})
	slices.SortFunc(snap.webhookDeliveries, func(a, b webhookDeliverySample) int {
		return cmp.Compare(a.status, b.status)
	})
}

// WritePrometheus writes all SnowyS3 and Go runtime metrics in Prometheus text format 0.0.4.
func (r *Registry) WritePrometheus(w io.Writer) error {
	var snap registrySnapshot
	if r != nil {
		snap = r.snapshot()
	}

	var buf bytes.Buffer
	writeGoRuntimeMetrics(&buf)
	writeHTTPMetrics(&buf, snap.httpRequests, snap.httpDurations)
	writeS3Metrics(&buf, snap.s3Operations)
	writeBucketMetrics(&buf, snap.buckets)
	writeAuthMetrics(&buf, snap.authOutcomes)
	writeIntegrityMetrics(&buf, snap.corruptedObjects, snap.corruptedBlobs, snap.unverifiableBlobs, snap.scrubberLastRun)
	writeLifecycleMetrics(&buf, snap.lifecycleRuns, snap.lifecycleBuckets)
	writeAuditMetrics(&buf, snap.auditEvents, snap.auditDropped, snap.auditSinkErrors)
	writeWebhookMetrics(&buf, snap.webhookDeliveries, snap.webhookDropped, snap.webhookQueueDepth)

	_, err := w.Write(buf.Bytes())
	return err
}

func writeGoRuntimeMetrics(buf *bytes.Buffer) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	gcStats := debug.GCStats{PauseQuantiles: make([]time.Duration, 5)}
	debug.ReadGCStats(&gcStats)

	threads, _ := runtime.ThreadCreateProfile(nil)

	writeMetricHeader(buf, "go_info", "Information about the Go environment.", "gauge")
	fmt.Fprintf(buf, "go_info{version=\"%s\"} 1\n", escapeLabelValue(runtime.Version()))

	writeMetricHeader(buf, "go_goroutines", "Number of goroutines that currently exist.", "gauge")
	fmt.Fprintf(buf, "go_goroutines %d\n", runtime.NumGoroutine())

	writeMetricHeader(buf, "go_threads", "Number of OS threads created.", "gauge")
	fmt.Fprintf(buf, "go_threads %d\n", threads)

	writeMetricHeader(buf, "go_memstats_alloc_bytes", "Number of bytes allocated in heap and currently in use.", "gauge")
	fmt.Fprintf(buf, "go_memstats_alloc_bytes %d\n", ms.Alloc)

	writeMetricHeader(buf, "go_memstats_alloc_bytes_total", "Total number of bytes allocated in heap, even if freed.", "counter")
	fmt.Fprintf(buf, "go_memstats_alloc_bytes_total %d\n", ms.TotalAlloc)

	writeMetricHeader(buf, "go_memstats_sys_bytes", "Number of bytes obtained from system.", "gauge")
	fmt.Fprintf(buf, "go_memstats_sys_bytes %d\n", ms.Sys)

	writeMetricHeader(buf, "go_memstats_heap_alloc_bytes", "Number of heap bytes allocated and still in use.", "gauge")
	fmt.Fprintf(buf, "go_memstats_heap_alloc_bytes %d\n", ms.HeapAlloc)

	writeMetricHeader(buf, "go_memstats_heap_inuse_bytes", "Number of heap bytes that are in use.", "gauge")
	fmt.Fprintf(buf, "go_memstats_heap_inuse_bytes %d\n", ms.HeapInuse)

	writeMetricHeader(buf, "go_memstats_heap_objects", "Number of currently allocated objects.", "gauge")
	fmt.Fprintf(buf, "go_memstats_heap_objects %d\n", ms.HeapObjects)

	writeMetricHeader(buf, "go_memstats_gc_sys_bytes", "Number of bytes used for garbage collection system metadata.", "gauge")
	fmt.Fprintf(buf, "go_memstats_gc_sys_bytes %d\n", ms.GCSys)

	writeMetricHeader(buf, "go_memstats_next_gc_bytes", "Number of heap bytes when next garbage collection will take place.", "gauge")
	fmt.Fprintf(buf, "go_memstats_next_gc_bytes %d\n", ms.NextGC)

	writeMetricHeader(buf, "go_gc_duration_seconds", "A summary of the wall-time pause (stop-the-world) duration in garbage collection cycles.", "summary")
	quantiles := []string{"0", "0.25", "0.5", "0.75", "1"}
	for i, q := range quantiles {
		var secs float64
		if i < len(gcStats.PauseQuantiles) {
			secs = gcStats.PauseQuantiles[i].Seconds()
		}
		fmt.Fprintf(buf, "go_gc_duration_seconds{quantile=\"%s\"} %s\n", q, formatFloat(secs))
	}
	fmt.Fprintf(buf, "go_gc_duration_seconds_sum %s\n", formatFloat(gcStats.PauseTotal.Seconds()))
	fmt.Fprintf(buf, "go_gc_duration_seconds_count %d\n", max(int64(0), gcStats.NumGC))
}

func writeHTTPMetrics(buf *bytes.Buffer, reqs []httpReqSample, durs []httpDurSample) {
	writeMetricHeader(buf, "snowy_http_requests_total", "Total number of HTTP requests handled by SnowyS3.", "counter")
	for _, s := range reqs {
		fmt.Fprintf(
			buf,
			"snowy_http_requests_total{method=\"%s\",plane=\"%s\",status_class=\"%s\"} %d\n",
			escapeLabelValue(s.key.method),
			escapeLabelValue(s.key.plane),
			escapeLabelValue(s.key.statusClass),
			s.value,
		)
	}

	writeMetricHeader(buf, "snowy_http_request_duration_seconds", "HTTP request latency in seconds.", "histogram")
	for _, s := range durs {
		m := escapeLabelValue(s.key.method)
		p := escapeLabelValue(s.key.plane)
		for i, bound := range httpDurationBuckets {
			fmt.Fprintf(
				buf,
				"snowy_http_request_duration_seconds_bucket{method=\"%s\",plane=\"%s\",le=\"%s\"} %d\n",
				m, p, formatFloat(bound), s.buckets[i],
			)
		}
		fmt.Fprintf(buf, "snowy_http_request_duration_seconds_bucket{method=\"%s\",plane=\"%s\",le=\"+Inf\"} %d\n", m, p, s.count)
		fmt.Fprintf(buf, "snowy_http_request_duration_seconds_sum{method=\"%s\",plane=\"%s\"} %s\n", m, p, formatFloat(s.sum))
		fmt.Fprintf(buf, "snowy_http_request_duration_seconds_count{method=\"%s\",plane=\"%s\"} %d\n", m, p, s.count)
	}
}

func writeS3Metrics(buf *bytes.Buffer, ops []s3OpSample) {
	writeMetricHeader(buf, "snowy_s3_operations_total", "Total number of S3 API operations processed.", "counter")
	for _, s := range ops {
		fmt.Fprintf(
			buf,
			"snowy_s3_operations_total{operation=\"%s\",status=\"%s\"} %d\n",
			escapeLabelValue(s.key.operation),
			escapeLabelValue(s.key.status),
			s.value,
		)
	}
}

func writeBucketMetrics(buf *bytes.Buffer, buckets []bucketSample) {
	writeMetricHeader(buf, "snowy_bucket_logical_bytes", "Logical bytes stored in each bucket including active staged multipart parts.", "gauge")
	for _, b := range buckets {
		fmt.Fprintf(
			buf,
			"snowy_bucket_logical_bytes{bucket=\"%s\",storage_type=\"%s\"} %d\n",
			escapeLabelValue(b.name),
			escapeLabelValue(b.stats.storageType),
			b.stats.logicalBytes,
		)
	}

	writeMetricHeader(buf, "snowy_bucket_objects", "Number of committed objects in each bucket.", "gauge")
	for _, b := range buckets {
		fmt.Fprintf(
			buf,
			"snowy_bucket_objects{bucket=\"%s\",storage_type=\"%s\"} %d\n",
			escapeLabelValue(b.name),
			escapeLabelValue(b.stats.storageType),
			b.stats.objectCount,
		)
	}
}

func writeAuthMetrics(buf *bytes.Buffer, outcomes []authSample) {
	writeMetricHeader(buf, "snowy_auth_outcomes_total", "Total number of authentication and authorization outcomes.", "counter")
	for _, s := range outcomes {
		fmt.Fprintf(
			buf,
			"snowy_auth_outcomes_total{mechanism=\"%s\",outcome=\"%s\"} %d\n",
			escapeLabelValue(s.key.mechanism),
			escapeLabelValue(s.key.outcome),
			s.value,
		)
	}
}

func writeIntegrityMetrics(buf *bytes.Buffer, corruptedObjects, corruptedBlobs, unverifiableBlobs int64, scrubberLastRun *time.Time) {
	writeMetricHeader(buf, "snowy_integrity_corrupted_objects", "Current number of latest objects flagged as corrupted or referencing corrupted blobs.", "gauge")
	fmt.Fprintf(buf, "snowy_integrity_corrupted_objects %d\n", corruptedObjects)

	writeMetricHeader(buf, "snowy_integrity_corrupted_blobs", "Current number of CAS blobs flagged as corrupted.", "gauge")
	fmt.Fprintf(buf, "snowy_integrity_corrupted_blobs %d\n", corruptedBlobs)

	writeMetricHeader(buf, "snowy_integrity_unverifiable_blobs", "Number of SSE-S3 CAS blobs whose DEK could not be unwrapped with configured master keys during the latest scrubber pass.", "gauge")
	fmt.Fprintf(buf, "snowy_integrity_unverifiable_blobs %d\n", unverifiableBlobs)

	writeMetricHeader(buf, "snowy_scrubber_last_run_timestamp_seconds", "Unix timestamp in seconds of the last completed bit-rot scrubber run (0 if never run).", "gauge")
	var unixSecs int64
	if scrubberLastRun != nil && scrubberLastRun.Unix() > 0 {
		unixSecs = scrubberLastRun.Unix()
	}
	fmt.Fprintf(buf, "snowy_scrubber_last_run_timestamp_seconds %d\n", unixSecs)
}

func writeLifecycleMetrics(buf *bytes.Buffer, runs []lifecycleRunSample, buckets []lifecycleBucketSample) {
	writeMetricHeader(buf, "snowy_lifecycle_runs_total", "Total number of bucket lifecycle evaluation runs.", "counter")
	for _, r := range runs {
		fmt.Fprintf(buf, "snowy_lifecycle_runs_total{outcome=\"%s\"} %d\n", escapeLabelValue(r.outcome), r.value)
	}

	writeMetricHeader(buf, "snowy_lifecycle_expired_objects_total", "Total number of current objects and expired delete markers expired by lifecycle rules per bucket.", "counter")
	for _, b := range buckets {
		if b.stats.expiredObjects > 0 {
			fmt.Fprintf(buf, "snowy_lifecycle_expired_objects_total{bucket=\"%s\"} %d\n", escapeLabelValue(b.bucket), b.stats.expiredObjects)
		}
	}

	writeMetricHeader(buf, "snowy_lifecycle_expired_versions_total", "Total number of noncurrent object versions expired by lifecycle rules per bucket.", "counter")
	for _, b := range buckets {
		if b.stats.expiredVersions > 0 {
			fmt.Fprintf(buf, "snowy_lifecycle_expired_versions_total{bucket=\"%s\"} %d\n", escapeLabelValue(b.bucket), b.stats.expiredVersions)
		}
	}

	writeMetricHeader(buf, "snowy_lifecycle_aborted_multiparts_total", "Total number of incomplete multipart uploads aborted by lifecycle rules per bucket.", "counter")
	for _, b := range buckets {
		if b.stats.abortedMultiparts > 0 {
			fmt.Fprintf(buf, "snowy_lifecycle_aborted_multiparts_total{bucket=\"%s\"} %d\n", escapeLabelValue(b.bucket), b.stats.abortedMultiparts)
		}
	}
}

func writeAuditMetrics(buf *bytes.Buffer, events []auditEventSample, dropped uint64, sinkErrors []auditSinkErrorSample) {
	writeMetricHeader(buf, "snowy_audit_events_total", "Total number of audit events recorded by SnowyS3.", "counter")
	for _, ev := range events {
		fmt.Fprintf(
			buf,
			"snowy_audit_events_total{category=\"%s\",outcome=\"%s\"} %d\n",
			escapeLabelValue(ev.key.category),
			escapeLabelValue(ev.key.outcome),
			ev.value,
		)
	}

	writeMetricHeader(buf, "snowy_audit_dropped_total", "Total number of audit events dropped because all configured sinks failed.", "counter")
	fmt.Fprintf(buf, "snowy_audit_dropped_total %d\n", dropped)

	writeMetricHeader(buf, "snowy_audit_sink_errors_total", "Total number of audit sink write or reopen errors by bounded sink name.", "counter")
	for _, se := range sinkErrors {
		fmt.Fprintf(buf, "snowy_audit_sink_errors_total{sink=\"%s\"} %d\n", escapeLabelValue(se.sink), se.value)
	}
}

func writeWebhookMetrics(buf *bytes.Buffer, deliveries []webhookDeliverySample, dropped uint64, queueDepth int64) {
	writeMetricHeader(buf, "snowy_webhook_deliveries_total", "Total number of outbound bucket event webhook deliveries by bounded status.", "counter")
	for _, d := range deliveries {
		fmt.Fprintf(buf, "snowy_webhook_deliveries_total{status=\"%s\"} %d\n", escapeLabelValue(d.status), d.value)
	}

	writeMetricHeader(buf, "snowy_webhook_dropped_total", "Total number of bucket event notifications dropped because the in-memory delivery queue was full or closed.", "counter")
	fmt.Fprintf(buf, "snowy_webhook_dropped_total %d\n", dropped)

	writeMetricHeader(buf, "snowy_webhook_queue_depth", "Current number of bucket event notifications queued in memory awaiting delivery.", "gauge")
	fmt.Fprintf(buf, "snowy_webhook_queue_depth %d\n", queueDepth)
}

func normalizeWebhookDeliveryStatus(status string) string {
	switch status {
	case WebhookDeliverySucceeded, WebhookDeliveryRetrying, WebhookDeliveryFailed, WebhookDeliverySkipped:
		return status
	default:
		return WebhookDeliveryOther
	}
}

func writeMetricHeader(buf *bytes.Buffer, name, help, metricType string) {
	fmt.Fprintf(buf, "# HELP %s %s\n", name, escapeHelp(help))
	fmt.Fprintf(buf, "# TYPE %s %s\n", name, metricType)
}

func observeHistogram(s *histogramSeries, seconds float64) {
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return
	}
	if seconds < 0 {
		seconds = 0
	}
	s.count++
	s.sum += seconds
	for i, bound := range httpDurationBuckets {
		if seconds <= bound {
			s.buckets[i]++
		}
	}
}

func normalizePlane(p Plane) string {
	switch p {
	case PlaneControl, PlaneS3, PlaneProbe, PlaneMetrics, PlaneOther:
		return string(p)
	default:
		return string(PlaneOther)
	}
}

func normalizeMethod(method string) string {
	upper := strings.ToUpper(strings.TrimSpace(method))
	if _, ok := allowedHTTPMethods[upper]; ok {
		return upper
	}
	return "OTHER"
}

func normalizeS3Operation(op string) string {
	if _, ok := allowedS3Operations[op]; ok {
		return op
	}
	return S3OpUnknown
}

func normalizeS3Status(status string) string {
	lower := strings.ToLower(strings.TrimSpace(status))
	if _, ok := allowedS3Statuses[lower]; ok {
		return lower
	}
	return S3StatusOther
}

func normalizeAuthMechanism(mech string) string {
	lower := strings.ToLower(strings.TrimSpace(mech))
	if _, ok := allowedAuthMechanisms[lower]; ok {
		return lower
	}
	return AuthMechanismOther
}

func normalizeAuthOutcome(outcome string) string {
	lower := strings.ToLower(strings.TrimSpace(outcome))
	if _, ok := allowedAuthOutcomes[lower]; ok {
		return lower
	}
	return AuthOutcomeOther
}

func normalizeStorageType(t storage.StorageType) string {
	switch t {
	case storage.StorageCAS:
		return string(storage.StorageCAS)
	case storage.StorageFiletree:
		return string(storage.StorageFiletree)
	case storage.StorageMemory:
		return string(storage.StorageMemory)
	default:
		return "unknown"
	}
}

func normalizeAuditCategory(cat string) string {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case AuditCategoryControl:
		return AuditCategoryControl
	case AuditCategoryDataMutation:
		return AuditCategoryDataMutation
	case AuditCategoryDataRead:
		return AuditCategoryDataRead
	case AuditCategorySystemMutation:
		return AuditCategorySystemMutation
	default:
		return AuditCategoryOther
	}
}

func normalizeAuditOutcome(outcome string) string {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case AuditOutcomeSuccess:
		return AuditOutcomeSuccess
	case AuditOutcomeDenied:
		return AuditOutcomeDenied
	case AuditOutcomeError:
		return AuditOutcomeError
	default:
		return AuditOutcomeOther
	}
}

func normalizeAuditSink(sink string) string {
	switch strings.ToLower(strings.TrimSpace(sink)) {
	case AuditSinkStdout:
		return AuditSinkStdout
	case AuditSinkFile:
		return AuditSinkFile
	case AuditSinkWebhook:
		return AuditSinkWebhook
	default:
		return AuditSinkOther
	}
}

func escapeHelp(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	return r.Replace(s)
}

func escapeLabelValue(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return r.Replace(s)
}

func formatFloat(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	default:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.wroteHeader {
		sr.status = code
		sr.wroteHeader = true
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.wroteHeader = true
	}
	return sr.ResponseWriter.Write(p)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}
