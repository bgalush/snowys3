package s3

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sigv4"
	"github.com/bgalush/snowys3/internal/storage"
)

type s3AuditState struct {
	started          time.Time
	category         audit.Category
	action           string
	actor            audit.Actor
	bucket           string
	key              string
	versionID        string
	blobHash         string
	bytesIn          int64
	sseMode          string
	bypassGovernance bool
	errorCode        string
	intentFailed     bool
	emittedOutcome   bool
}

func (rc *requestContext) auditDispatcher() *audit.Dispatcher {
	if rc.h != nil && rc.h.cfg.Audit != nil {
		return rc.h.cfg.Audit
	}
	if rc.svc != nil && rc.svc.Audit != nil {
		return rc.svc.Audit
	}
	return nil
}

func (rc *requestContext) sourceIP() string {
	if rc.h != nil && rc.h.cfg.ClientIP != nil {
		return rc.h.cfg.ClientIP(rc.r)
	}
	if rc.r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(rc.r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(rc.r.RemoteAddr)
}

func (rc *requestContext) resolveActor() audit.Actor {
	if rc.audit.actor.AuthType != "" || rc.audit.actor.UserID != "" || rc.audit.actor.AccessKeyID != "" {
		return rc.audit.actor
	}
	if rc.verified != nil {
		return actorFromVerified(rc.verified)
	}
	return audit.Actor{AuthType: audit.AuthTypeAnonymous}
}

func actorFromVerified(v *sigv4.VerifiedRequest) audit.Actor {
	if v == nil {
		return audit.Actor{AuthType: audit.AuthTypeAnonymous}
	}
	authType := audit.AuthTypeSigV4
	if v.Mode == sigv4.AuthPresigned {
		authType = audit.AuthTypePresigned
	}
	return actorFromCredential(v.Credential, authType)
}

func actorFromCredential(cred *s3auth.Credential, authType audit.AuthType) audit.Actor {
	actor := audit.Actor{AuthType: authType}
	if cred != nil {
		actor.AccessKeyID = cred.Model.AccessKeyID
		if cred.Owner.ID > 0 {
			actor.UserID = strconv.FormatInt(cred.Owner.ID, 10)
		}
	}
	return actor
}

func classifyS3Request(target requestTarget, method, op string) (audit.Category, string) {
	if target.Subresource == subACL {
		switch target.Kind {
		case targetBucket:
			if method == http.MethodPut {
				return audit.CategoryControl, "PutBucketAcl"
			}
			return audit.CategoryControl, "GetBucketAcl"
		case targetObject:
			if method == http.MethodPut {
				return audit.CategoryDataMutation, "PutObjectAcl"
			}
			return audit.CategoryDataRead, "GetObjectAcl"
		case targetService:
		}
	}
	return classifyS3Operation(op), op
}

func classifyS3Operation(op string) audit.Category {
	switch op {
	case metrics.S3OpCreateBucket,
		metrics.S3OpDeleteBucket,
		metrics.S3OpGetBucketVersioning,
		metrics.S3OpPutBucketVersioning,
		metrics.S3OpGetObjectLockConfiguration,
		metrics.S3OpPutObjectLockConfiguration,
		metrics.S3OpGetBucketEncryption,
		metrics.S3OpPutBucketEncryption,
		metrics.S3OpDeleteBucketEncryption,
		metrics.S3OpGetPublicAccessBlock,
		metrics.S3OpPutPublicAccessBlock,
		metrics.S3OpDeletePublicAccessBlock,
		metrics.S3OpGetBucketPolicyStatus,
		metrics.S3OpGetBucketWebsite,
		metrics.S3OpPutBucketWebsite,
		metrics.S3OpDeleteBucketWebsite,
		metrics.S3OpGetBucketNotification,
		metrics.S3OpPutBucketNotification,
		metrics.S3OpGetBucketLifecycle,
		metrics.S3OpPutBucketLifecycle,
		metrics.S3OpDeleteBucketLifecycle,
		metrics.S3OpGetBucketCORS,
		metrics.S3OpPutBucketCORS,
		metrics.S3OpDeleteBucketCORS,
		metrics.S3OpGetBucketPolicy,
		metrics.S3OpPutBucketPolicy,
		metrics.S3OpDeleteBucketPolicy,
		metrics.S3OpGetBucketTagging,
		metrics.S3OpPutBucketTagging,
		metrics.S3OpDeleteBucketTagging,
		metrics.S3OpPutBucketOwnershipControls,
		metrics.S3OpDeleteBucketOwnershipControls:
		return audit.CategoryControl

	case metrics.S3OpPutObject,
		metrics.S3OpPostObject,
		metrics.S3OpDeleteObject,
		metrics.S3OpDeleteObjects,
		metrics.S3OpCopyObject,
		metrics.S3OpRenameObject,
		metrics.S3OpCreateMultipartUpload,
		metrics.S3OpUploadPart,
		metrics.S3OpUploadPartCopy,
		metrics.S3OpCompleteMultipartUpload,
		metrics.S3OpAbortMultipartUpload,
		metrics.S3OpPutObjectRetention,
		metrics.S3OpPutObjectLegalHold,
		metrics.S3OpPutObjectTagging,
		metrics.S3OpDeleteObjectTagging:
		return audit.CategoryDataMutation

	case metrics.S3OpGetObject,
		metrics.S3OpHeadObject,
		metrics.S3OpListObjects,
		metrics.S3OpListObjectsV2,
		metrics.S3OpListObjectVersions,
		metrics.S3OpListBuckets,
		metrics.S3OpGetObjectAttributes,
		metrics.S3OpGetObjectTagging,
		metrics.S3OpGetObjectRetention,
		metrics.S3OpGetObjectLegalHold,
		metrics.S3OpHeadBucket,
		metrics.S3OpGetBucketLocation,
		metrics.S3OpGetBucketOwnershipControls,
		metrics.S3OpListMultipartUploads,
		metrics.S3OpListParts,
		metrics.S3OpWebsiteServe:
		return audit.CategoryDataRead

	default:
		return ""
	}
}

func sseModeFromHeaders(h http.Header) string {
	if hasAnyHeaderCI(h, HeaderSSECustomerAlgorithm, HeaderSSECustomerKey, HeaderSSECustomerKeyMD5) {
		return "SSE-C"
	}
	if strings.TrimSpace(h.Get(HeaderSSEAlgorithm)) != "" {
		return "SSE-S3"
	}
	return ""
}

func sseModeFromObject(obj storage.Object) string {
	if obj.SSECustomerAlgorithm != "" {
		return "SSE-C"
	}
	if obj.SSEAlgorithm != "" {
		return "SSE-S3"
	}
	return ""
}

func (rc *requestContext) recordAuditObject(obj storage.Object) {
	if obj.VersionID != "" {
		rc.audit.versionID = obj.VersionID
	}
	if obj.SHA256 != nil && *obj.SHA256 != "" {
		rc.audit.blobHash = *obj.SHA256
	}
	if mode := sseModeFromObject(obj); mode != "" {
		rc.audit.sseMode = mode
	}
}

func (rc *requestContext) buildAuditEvent(includeOutcome bool) audit.Event {
	bucket := rc.audit.bucket
	if bucket == "" {
		bucket = rc.target.Bucket
	}
	key := rc.audit.key
	if key == "" {
		key = rc.target.Key
	}
	versionID := rc.audit.versionID
	if versionID == "" && rc.target.Query != nil {
		versionID = rc.target.Query.Get("versionId")
	}
	sseMode := rc.audit.sseMode
	if sseMode == "" {
		sseMode = sseModeFromHeaders(rc.r.Header)
	}
	bypass := rc.audit.bypassGovernance || strings.EqualFold(strings.TrimSpace(rc.r.Header.Get(HeaderBypassGovernanceRetention)), "true")
	traceID, spanID := audit.ExtractTraceContext(rc.ctx(), rc.r.Header.Get("traceparent"))

	ev := audit.Event{
		RequestID:        rc.reqID,
		TraceID:          traceID,
		SpanID:           spanID,
		Category:         rc.audit.category,
		Action:           rc.audit.action,
		Actor:            rc.resolveActor(),
		SourceIP:         rc.sourceIP(),
		UserAgent:        rc.r.Header.Get("User-Agent"),
		Bucket:           bucket,
		Key:              key,
		VersionID:        versionID,
		BlobHash:         rc.audit.blobHash,
		SSEMode:          sseMode,
		BypassGovernance: bypass,
	}
	if includeOutcome {
		ev.BytesIn = rc.audit.bytesIn
		if rc.w != nil {
			ev.BytesOut = rc.w.bytesWritten
			ev.StatusCode = rc.w.status
		}
		ev.ErrorCode = rc.audit.errorCode
		if !rc.audit.started.IsZero() {
			ev.DurationMS = time.Since(rc.audit.started).Milliseconds()
		}
	}
	return ev
}

func (rc *requestContext) emitAuditIntent() error {
	disp := rc.auditDispatcher()
	if disp == nil || rc.audit.category == "" {
		return nil
	}
	if err := disp.EmitIntent(rc.ctx(), rc.buildAuditEvent(false)); err != nil {
		rc.audit.intentFailed = true
		return err
	}
	return nil
}

func (rc *requestContext) emitAuditOutcome() {
	if rc.audit.emittedOutcome || rc.audit.intentFailed || rc.audit.category == "" {
		return
	}
	disp := rc.auditDispatcher()
	if disp == nil {
		return
	}
	rc.audit.emittedOutcome = true
	if err := disp.EmitOutcome(rc.ctx(), rc.buildAuditEvent(true)); err != nil {
		rc.logger().WarnContext(rc.ctx(), "s3 audit outcome emission failed",
			"action", rc.audit.action,
			"bucket", rc.target.Bucket,
			"error", err,
		)
	}
}

func (rc *requestContext) emitMalformedAudit(err error) {
	disp := rc.auditDispatcher()
	if disp == nil || !disp.ShouldAudit(audit.CategoryDataRead) {
		return
	}
	rc.audit.category = audit.CategoryDataRead
	rc.audit.action = "S3Request"
	if apiErr := MapError(err); apiErr != nil {
		rc.audit.errorCode = apiErr.Code
	}
	rc.emitAuditOutcome()
}

func (rc *requestContext) emitAuthFailureAudit(mode sigv4.AuthMode, err error) {
	disp := rc.auditDispatcher()
	if disp == nil || !disp.ShouldAudit(audit.CategoryControl) {
		return
	}
	authType := audit.AuthTypeAnonymous
	switch mode {
	case sigv4.AuthHeader:
		authType = audit.AuthTypeSigV4
	case sigv4.AuthPresigned:
		authType = audit.AuthTypePresigned
	case sigv4.AuthNone:
		authType = audit.AuthTypeAnonymous
	}
	rc.audit.category = audit.CategoryControl
	rc.audit.action = "S3Authenticate"
	rc.audit.actor = audit.Actor{AuthType: authType}
	if apiErr := MapError(err); apiErr != nil {
		rc.audit.errorCode = apiErr.Code
	}
	rc.emitAuditOutcome()
}
