package metrics

import (
	"net/http"
	"strings"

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
	S3OpListBuckets                   = "ListBuckets"
	S3OpCreateBucket                  = "CreateBucket"
	S3OpDeleteBucket                  = "DeleteBucket"
	S3OpHeadBucket                    = "HeadBucket"
	S3OpGetBucketLocation             = "GetBucketLocation"
	S3OpGetBucketVersioning           = "GetBucketVersioning"
	S3OpPutBucketVersioning           = "PutBucketVersioning"
	S3OpListObjectVersions            = "ListObjectVersions"
	S3OpGetBucketPolicy               = "GetBucketPolicy"
	S3OpPutBucketPolicy               = "PutBucketPolicy"
	S3OpDeleteBucketPolicy            = "DeleteBucketPolicy"
	S3OpGetBucketCORS                 = "GetBucketCors"
	S3OpPutBucketCORS                 = "PutBucketCors"
	S3OpDeleteBucketCORS              = "DeleteBucketCors"
	S3OpGetBucketOwnershipControls    = "GetBucketOwnershipControls"
	S3OpPutBucketOwnershipControls    = "PutBucketOwnershipControls"
	S3OpDeleteBucketOwnershipControls = "DeleteBucketOwnershipControls"
	S3OpGetBucketLifecycle            = "GetBucketLifecycleConfiguration"
	S3OpPutBucketLifecycle            = "PutBucketLifecycleConfiguration"
	S3OpDeleteBucketLifecycle         = "DeleteBucketLifecycle"
	S3OpGetBucketTagging              = "GetBucketTagging"
	S3OpPutBucketTagging              = "PutBucketTagging"
	S3OpDeleteBucketTagging           = "DeleteBucketTagging"
	S3OpGetObjectLockConfiguration    = "GetObjectLockConfiguration"
	S3OpPutObjectLockConfiguration    = "PutObjectLockConfiguration"
	S3OpGetBucketEncryption           = "GetBucketEncryption"
	S3OpPutBucketEncryption           = "PutBucketEncryption"
	S3OpDeleteBucketEncryption        = "DeleteBucketEncryption"
	S3OpGetPublicAccessBlock          = "GetPublicAccessBlock"
	S3OpPutPublicAccessBlock          = "PutPublicAccessBlock"
	S3OpDeletePublicAccessBlock       = "DeletePublicAccessBlock"
	S3OpGetBucketPolicyStatus         = "GetBucketPolicyStatus"
	S3OpGetBucketWebsite              = "GetBucketWebsite"
	S3OpPutBucketWebsite              = "PutBucketWebsite"
	S3OpDeleteBucketWebsite           = "DeleteBucketWebsite"
	S3OpWebsiteServe                  = "WebsiteServe"
	S3OpGetBucketNotification         = "GetBucketNotificationConfiguration"
	S3OpPutBucketNotification         = "PutBucketNotificationConfiguration"
	S3OpListObjects                   = "ListObjects"
	S3OpListObjectsV2                 = "ListObjectsV2"
	S3OpPutObject                     = "PutObject"
	S3OpPostObject                    = "PostObject"
	S3OpGetObject                     = "GetObject"
	S3OpHeadObject                    = "HeadObject"
	S3OpGetObjectAttributes           = "GetObjectAttributes"
	S3OpDeleteObject                  = "DeleteObject"
	S3OpDeleteObjects                 = "DeleteObjects"
	S3OpCopyObject                    = "CopyObject"
	S3OpRenameObject                  = "RenameObject"
	S3OpGetObjectTagging              = "GetObjectTagging"
	S3OpPutObjectTagging              = "PutObjectTagging"
	S3OpDeleteObjectTagging           = "DeleteObjectTagging"
	S3OpGetObjectRetention            = "GetObjectRetention"
	S3OpPutObjectRetention            = "PutObjectRetention"
	S3OpGetObjectLegalHold            = "GetObjectLegalHold"
	S3OpPutObjectLegalHold            = "PutObjectLegalHold"
	S3OpCreateMultipartUpload         = "CreateMultipartUpload"
	S3OpUploadPart                    = "UploadPart"
	S3OpUploadPartCopy                = "UploadPartCopy"
	S3OpCompleteMultipartUpload       = "CompleteMultipartUpload"
	S3OpAbortMultipartUpload          = "AbortMultipartUpload"
	S3OpListMultipartUploads          = "ListMultipartUploads"
	S3OpListParts                     = "ListParts"
	S3OpOptions                       = "Options"
	S3OpUnknown                       = "Unknown"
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

// Bounded vector query distance metric label values.
const (
	VectorMetricCosine    = "cosine"
	VectorMetricEuclidean = "euclidean"
	VectorMetricOther     = "other"
)

// Bounded vector mutation operation label values.
const (
	VectorMutationCreateIndex = "create_index"
	VectorMutationDeleteIndex = "delete_index"
	VectorMutationPut         = "put"
	VectorMutationDelete      = "delete"
	VectorMutationOther       = "other"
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
	S3OpListBuckets:                   {},
	S3OpCreateBucket:                  {},
	S3OpDeleteBucket:                  {},
	S3OpHeadBucket:                    {},
	S3OpGetBucketLocation:             {},
	S3OpGetBucketVersioning:           {},
	S3OpPutBucketVersioning:           {},
	S3OpListObjectVersions:            {},
	S3OpGetBucketPolicy:               {},
	S3OpPutBucketPolicy:               {},
	S3OpDeleteBucketPolicy:            {},
	S3OpGetBucketCORS:                 {},
	S3OpPutBucketCORS:                 {},
	S3OpDeleteBucketCORS:              {},
	S3OpGetBucketOwnershipControls:    {},
	S3OpPutBucketOwnershipControls:    {},
	S3OpDeleteBucketOwnershipControls: {},
	S3OpGetBucketLifecycle:            {},
	S3OpPutBucketLifecycle:            {},
	S3OpDeleteBucketLifecycle:         {},
	S3OpGetBucketTagging:              {},
	S3OpPutBucketTagging:              {},
	S3OpDeleteBucketTagging:           {},
	S3OpGetObjectLockConfiguration:    {},
	S3OpPutObjectLockConfiguration:    {},
	S3OpGetBucketEncryption:           {},
	S3OpPutBucketEncryption:           {},
	S3OpDeleteBucketEncryption:        {},
	S3OpGetPublicAccessBlock:          {},
	S3OpPutPublicAccessBlock:          {},
	S3OpDeletePublicAccessBlock:       {},
	S3OpGetBucketPolicyStatus:         {},
	S3OpGetBucketWebsite:              {},
	S3OpPutBucketWebsite:              {},
	S3OpDeleteBucketWebsite:           {},
	S3OpWebsiteServe:                  {},
	S3OpGetBucketNotification:         {},
	S3OpPutBucketNotification:         {},
	S3OpListObjects:                   {},
	S3OpListObjectsV2:                 {},
	S3OpPutObject:                     {},
	S3OpPostObject:                    {},
	S3OpGetObject:                     {},
	S3OpHeadObject:                    {},
	S3OpGetObjectAttributes:           {},
	S3OpDeleteObject:                  {},
	S3OpDeleteObjects:                 {},
	S3OpCopyObject:                    {},
	S3OpRenameObject:                  {},
	S3OpGetObjectTagging:              {},
	S3OpPutObjectTagging:              {},
	S3OpDeleteObjectTagging:           {},
	S3OpGetObjectRetention:            {},
	S3OpPutObjectRetention:            {},
	S3OpGetObjectLegalHold:            {},
	S3OpPutObjectLegalHold:            {},
	S3OpCreateMultipartUpload:         {},
	S3OpUploadPart:                    {},
	S3OpUploadPartCopy:                {},
	S3OpCompleteMultipartUpload:       {},
	S3OpAbortMultipartUpload:          {},
	S3OpListMultipartUploads:          {},
	S3OpListParts:                     {},
	S3OpOptions:                       {},
	S3OpUnknown:                       {},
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

func normalizeWebhookDeliveryStatus(status string) string {
	switch status {
	case WebhookDeliverySucceeded, WebhookDeliveryRetrying, WebhookDeliveryFailed, WebhookDeliverySkipped:
		return status
	default:
		return WebhookDeliveryOther
	}
}

func normalizeVectorMetric(metric string) string {
	switch strings.ToLower(strings.TrimSpace(metric)) {
	case VectorMetricCosine:
		return VectorMetricCosine
	case VectorMetricEuclidean:
		return VectorMetricEuclidean
	default:
		return VectorMetricOther
	}
}

func normalizeVectorMutation(op string) string {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case VectorMutationCreateIndex:
		return VectorMutationCreateIndex
	case VectorMutationDeleteIndex:
		return VectorMutationDeleteIndex
	case VectorMutationPut:
		return VectorMutationPut
	case VectorMutationDelete:
		return VectorMutationDelete
	default:
		return VectorMutationOther
	}
}
