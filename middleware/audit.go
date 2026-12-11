package middleware

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/services"
)

type auditStateKey struct{}

type controlPlaneAuditState struct {
	mu               sync.Mutex
	actor            audit.Actor
	bucket           string
	resourceType     string
	resourceID       string
	runID            string
	forceDelete      bool
	bypassGovernance bool
}

// SetAuditActor records the authenticated Control-Plane principal on the request's audit state.
func SetAuditActor(ctx context.Context, userID int64, authType audit.AuthType) {
	st := auditStateFromContext(ctx)
	if st == nil {
		return
	}
	st.mu.Lock()
	if userID > 0 {
		st.actor.UserID = strconv.FormatInt(userID, 10)
	}
	if authType != "" {
		st.actor.AuthType = authType
	}
	st.mu.Unlock()
}

// SetAuditBucket records the target bucket name on the request's audit state.
func SetAuditBucket(ctx context.Context, bucket string) {
	st := auditStateFromContext(ctx)
	if st == nil || bucket == "" {
		return
	}
	st.mu.Lock()
	st.bucket = bucket
	if st.resourceType == "" {
		st.resourceType = "bucket"
	}
	if st.resourceID == "" {
		st.resourceID = bucket
	}
	st.mu.Unlock()
}

// SetAuditResource records the target Control-Plane resource type and identifier on the request's audit state.
func SetAuditResource(ctx context.Context, resourceType, resourceID string) {
	st := auditStateFromContext(ctx)
	if st == nil {
		return
	}
	st.mu.Lock()
	if resourceType != "" {
		st.resourceType = resourceType
	}
	if resourceID != "" {
		st.resourceID = resourceID
	}
	st.mu.Unlock()
}

// SetAuditRunID records a correlated background/system run ID (e.g., backup or scan run) on the request's audit state.
func SetAuditRunID(ctx context.Context, runID string) {
	st := auditStateFromContext(ctx)
	if st == nil || runID == "" {
		return
	}
	st.mu.Lock()
	st.runID = runID
	st.mu.Unlock()
}

func auditStateFromContext(ctx context.Context) *controlPlaneAuditState {
	if ctx == nil {
		return nil
	}
	st, _ := ctx.Value(auditStateKey{}).(*controlPlaneAuditState)
	return st
}

// Audit instruments Control-Plane /snowy/api/v1/* routes with structured control audit events,
// supporting best-effort fail-open and strict 2-stage fail-closed (pre-execution 503) semantics.
type Audit struct{}

func (Audit) Handle(r *web.Request, next web.Next) *web.Response {
	if isAuditExemptControlPath(r.Method, r.URL.Path) {
		return next(r)
	}

	category := classifyControlPlaneCategory(r.Method, r.URL.Path)
	svc := services.From(r)
	if svc == nil || svc.Audit == nil || !svc.Audit.ShouldAudit(category) {
		return next(r)
	}

	start := time.Now()
	action := classifyControlPlaneAction(r.Method, r.URL.Path)
	resType, resID := inferControlPlaneResource(r)
	st := &controlPlaneAuditState{
		actor:            initialControlActor(r, svc.Audit.IsStrict()),
		bucket:           r.PathValue("bucket"),
		resourceType:     resType,
		resourceID:       resID,
		forceDelete:      r.URL.Query().Get("force") == "true",
		bypassGovernance: r.URL.Query().Get("bypass_governance") == "true",
	}
	reqCtx := context.WithValue(r, auditStateKey{}, st)
	if action == "ControlPlane.CreateBackup" {
		runID := backups.NewRunID()
		st.runID = runID
		reqCtx = backups.WithRunID(reqCtx, runID)
	}
	reqWithState := r.WithContext(reqCtx)

	traceID, spanID := audit.ExtractTraceContext(r, r.Header.Get("traceparent"))
	reqID := r.ID()
	sourceIP := r.IP()
	userAgent := r.Header.Get("User-Agent")

	intentResType, intentResID := st.snapshotResource()
	intentEvent := audit.Event{
		RequestID:        reqID,
		RunID:            st.snapshotRunID(),
		TraceID:          traceID,
		SpanID:           spanID,
		Category:         category,
		Action:           action,
		Actor:            st.snapshotActor(),
		SourceIP:         sourceIP,
		UserAgent:        userAgent,
		ResourceType:     intentResType,
		ResourceID:       intentResID,
		Bucket:           st.snapshotBucket(),
		ForceDelete:      st.forceDelete,
		BypassGovernance: st.bypassGovernance,
	}

	if err := svc.Audit.EmitIntent(reqWithState, intentEvent); err != nil {
		return web.JSON(map[string]string{
			"message": "Audit logging is temporarily unavailable.",
		}).WithStatus(http.StatusServiceUnavailable)
	}

	res := next(reqWithState)

	statusCode := http.StatusOK
	if res != nil && res.Status != 0 {
		statusCode = res.Status
	}

	outResType, outResID := st.snapshotResource()
	outcomeEvent := audit.Event{
		RequestID:        reqID,
		RunID:            st.snapshotRunID(),
		TraceID:          traceID,
		SpanID:           spanID,
		Category:         category,
		Action:           action,
		Actor:            st.snapshotActor(),
		SourceIP:         sourceIP,
		UserAgent:        userAgent,
		ResourceType:     outResType,
		ResourceID:       outResID,
		Bucket:           st.snapshotBucket(),
		StatusCode:       statusCode,
		ErrorCode:        controlPlaneErrorCode(statusCode),
		DurationMS:       time.Since(start).Milliseconds(),
		ForceDelete:      st.forceDelete,
		BypassGovernance: st.bypassGovernance,
	}
	if err := svc.Audit.EmitOutcome(reqWithState, outcomeEvent); err != nil && svc.Logger != nil {
		svc.Logger.WarnContext(reqWithState, "control-plane audit outcome emission failed", "action", action, "error", err)
	}

	return res
}

func (s *controlPlaneAuditState) snapshotActor() audit.Actor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.actor
}

func (s *controlPlaneAuditState) snapshotBucket() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bucket
}

func (s *controlPlaneAuditState) snapshotResource() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resourceType, s.resourceID
}

func (s *controlPlaneAuditState) snapshotRunID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runID
}

func inferControlPlaneResource(r *web.Request) (string, string) {
	rel := strings.TrimPrefix(r.URL.Path, "/snowy/api/v1")
	rel = strings.TrimRight(rel, "/")
	parts := strings.Split(strings.TrimPrefix(rel, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return "", ""
	}
	switch parts[0] {
	case "bootstrap":
		return "user", ""
	case "login", "logout", "whoami":
		return "session", ""
	case "encryption":
		return "encryption", "master-key"
	case "auth":
		if len(parts) >= 2 && parts[1] == "tokens" {
			return "token", r.PathValue("token")
		}
		if len(parts) >= 2 && parts[1] == "device" {
			return "device_challenge", ""
		}
	case "users":
		return "user", r.PathValue("user")
	case "keys":
		return "key", r.PathValue("key")
	case "backups":
		return "backup", r.PathValue("backup")
	case "webhooks":
		return "webhook", r.PathValue("webhook")
	case "buckets":
		return inferBucketControlPlaneResource(r, parts)
	}
	return "", ""
}

func inferBucketControlPlaneResource(r *web.Request, parts []string) (string, string) {
	bucket := r.PathValue("bucket")
	if bucket == "" && len(parts) >= 2 {
		bucket = parts[1]
	}
	if len(parts) < 3 {
		return "bucket", bucket
	}
	switch parts[2] {
	case "grants":
		if targetUser := r.PathValue("user"); targetUser != "" {
			return "bucket_grant", bucket + "/" + targetUser
		}
		return "bucket_grant", bucket
	case "scan":
		if runID := r.PathValue("run_id"); runID != "" {
			return "bucket_scan", runID
		}
		return "bucket_scan", bucket
	case "vectors":
		if len(parts) >= 4 && parts[3] == "indexes" {
			idx := r.PathValue("index")
			if idx == "" && len(parts) >= 5 {
				idx = parts[4]
			}
			if idx != "" {
				return "vector_index", bucket + "/" + idx
			}
			return "vector_index", bucket
		}
	}
	return "bucket", bucket
}

func initialControlActor(r *web.Request, resolveUser bool) audit.Actor {
	rawToken := r.BearerToken()
	if rawToken == "" {
		return audit.Actor{AuthType: audit.AuthTypeAnonymous}
	}
	actor := audit.Actor{AuthType: audit.AuthTypeBearer}
	if resolveUser {
		if u, err := actions.LookupBearerUserReadOnly(r, rawToken); err == nil && u != nil && u.ID > 0 {
			actor.UserID = strconv.FormatInt(u.ID, 10)
		}
	}
	return actor
}

func isAuditExemptControlPath(method, path string) bool {
	if method == http.MethodPost && path == "/snowy/api/v1/auth/device/token" {
		return true
	}
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	switch path {
	case "/snowy/api/v1/status", "/snowy/api/v1/openapi.json":
		return true
	default:
		return false
	}
}

func controlPlaneErrorCode(statusCode int) string {
	switch {
	case statusCode < 400:
		return ""
	case statusCode == http.StatusUnauthorized:
		return "Unauthorized"
	case statusCode == http.StatusForbidden:
		return "Forbidden"
	case statusCode == http.StatusNotFound:
		return "NotFound"
	case statusCode == http.StatusConflict:
		return "Conflict"
	case statusCode == http.StatusGone:
		return "Gone"
	case statusCode == http.StatusRequestEntityTooLarge:
		return "PayloadTooLarge"
	case statusCode == http.StatusUnprocessableEntity:
		return "ValidationError"
	case statusCode == http.StatusTooManyRequests:
		return "TooManyRequests"
	case statusCode == http.StatusServiceUnavailable:
		return "ServiceUnavailable"
	case statusCode == http.StatusInsufficientStorage:
		return "InsufficientStorage"
	case statusCode >= 500:
		return "InternalError"
	default:
		return "BadRequest"
	}
}

func classifyControlPlaneAction(method, rawPath string) string {
	rel := strings.TrimPrefix(rawPath, "/snowy/api/v1")
	rel = strings.TrimRight(rel, "/")
	parts := strings.Split(strings.TrimPrefix(rel, "/"), "/")

	switch parts[0] {
	case "bootstrap":
		return "ControlPlane.Bootstrap"
	case "login":
		return "ControlPlane.Login"
	case "logout":
		return "ControlPlane.Logout"
	case "whoami":
		return "ControlPlane.Whoami"
	case "encryption":
		if len(parts) >= 2 && parts[1] == "rotate" {
			return "ControlPlane.RotateEncryptionKeys"
		}
	case "auth":
		if len(parts) >= 2 && parts[1] == "tokens" {
			return classifyCRUDAction(method, len(parts) == 2, "Tokens", "Token")
		}
		if len(parts) == 2 && parts[1] == "device" && method == http.MethodPost {
			return "ControlPlane.StartDeviceLogin"
		}
		if len(parts) == 3 && parts[1] == "device" && parts[2] == "token" && method == http.MethodPost {
			return "ControlPlane.ExchangeDeviceToken"
		}
	case "users":
		return classifyCRUDAction(method, len(parts) == 1, "Users", "User")
	case "keys":
		return classifyCRUDAction(method, len(parts) == 1, "Keys", "Key")
	case "backups":
		if len(parts) == 2 && method == http.MethodGet {
			return "ControlPlane.DownloadBackup"
		}
		return classifyCRUDAction(method, len(parts) == 1, "Backups", "Backup")
	case "webhooks":
		if len(parts) >= 3 && parts[2] == "test" && method == http.MethodPost {
			return "ControlPlane.TestWebhook"
		}
		if len(parts) >= 3 && parts[2] == "deliveries" && method == http.MethodGet {
			return "ControlPlane.ListWebhookDeliveries"
		}
		return classifyCRUDAction(method, len(parts) == 1, "Webhooks", "Webhook")
	case "buckets":
		return classifyBucketControlAction(method, parts)
	}
	return "ControlPlane." + method + "." + parts[0]
}

func classifyBucketControlAction(method string, parts []string) string {
	if len(parts) <= 2 {
		return classifyCRUDAction(method, len(parts) == 1, "Buckets", "Bucket")
	}
	switch parts[2] {
	case "grants":
		switch method {
		case http.MethodGet:
			return "ControlPlane.ListBucketGrants"
		case http.MethodPut:
			return "ControlPlane.UpsertBucketGrant"
		case http.MethodDelete:
			return "ControlPlane.DeleteBucketGrant"
		}
	case "scan":
		if method == http.MethodPost {
			return "ControlPlane.StartBucketScan"
		}
		return "ControlPlane.GetBucketScan"
	case "versioning":
		switch method {
		case http.MethodGet:
			return "ControlPlane.GetBucketVersioning"
		case http.MethodPut:
			return "ControlPlane.PutBucketVersioning"
		}
	case "lifecycle":
		if len(parts) >= 4 && parts[3] == "run" {
			return "ControlPlane.RunBucketLifecycle"
		}
		switch method {
		case http.MethodGet:
			return "ControlPlane.GetBucketLifecycle"
		case http.MethodPut:
			return "ControlPlane.PutBucketLifecycle"
		case http.MethodDelete:
			return "ControlPlane.DeleteBucketLifecycle"
		}
	case "lock":
		switch method {
		case http.MethodGet:
			return "ControlPlane.GetBucketLock"
		case http.MethodPut:
			return "ControlPlane.PutBucketLock"
		}
	case "encryption":
		switch method {
		case http.MethodGet:
			return "ControlPlane.GetBucketEncryption"
		case http.MethodPut:
			return "ControlPlane.PutBucketEncryption"
		case http.MethodDelete:
			return "ControlPlane.DeleteBucketEncryption"
		}
	case "public-access-block":
		switch method {
		case http.MethodGet:
			return "ControlPlane.GetBucketPublicAccessBlock"
		case http.MethodPut:
			return "ControlPlane.PutBucketPublicAccessBlock"
		case http.MethodDelete:
			return "ControlPlane.DeleteBucketPublicAccessBlock"
		}
	case "website":
		switch method {
		case http.MethodGet:
			return "ControlPlane.GetBucketWebsite"
		case http.MethodPut:
			return "ControlPlane.PutBucketWebsite"
		case http.MethodDelete:
			return "ControlPlane.DeleteBucketWebsite"
		}
	case "notifications":
		switch method {
		case http.MethodGet:
			return "ControlPlane.GetBucketNotifications"
		case http.MethodPut:
			return "ControlPlane.PutBucketNotifications"
		case http.MethodDelete:
			return "ControlPlane.DeleteBucketNotifications"
		}
	case "vectors":
		return classifyBucketVectorAction(method, parts)
	}
	return "ControlPlane." + method + ".buckets"
}

func classifyControlPlaneCategory(method, rawPath string) audit.Category {
	rel := strings.TrimPrefix(rawPath, "/snowy/api/v1")
	rel = strings.TrimRight(rel, "/")
	parts := strings.Split(strings.TrimPrefix(rel, "/"), "/")
	if len(parts) >= 6 && parts[0] == "buckets" && parts[2] == "vectors" && parts[3] == "indexes" {
		switch parts[5] {
		case "put", "delete":
			if method == http.MethodPost {
				return audit.CategoryDataMutation
			}
		case "get", "query":
			if method == http.MethodPost {
				return audit.CategoryDataRead
			}
		case "items":
			if method == http.MethodGet || method == http.MethodHead {
				return audit.CategoryDataRead
			}
		}
	}
	return audit.CategoryControl
}

func classifyBucketVectorAction(method string, parts []string) string {
	if len(parts) < 4 || parts[3] != "indexes" {
		return "ControlPlane." + method + ".buckets"
	}
	if len(parts) == 4 {
		switch method {
		case http.MethodGet, http.MethodHead:
			return "ControlPlane.ListVectorIndexes"
		case http.MethodPost:
			return "ControlPlane.CreateVectorIndex"
		}
		return "ControlPlane." + method + ".vectors"
	}
	if len(parts) == 5 {
		switch method {
		case http.MethodGet, http.MethodHead:
			return "ControlPlane.GetVectorIndex"
		case http.MethodDelete:
			return "ControlPlane.DeleteVectorIndex"
		}
		return "ControlPlane." + method + ".vectors"
	}
	switch parts[5] {
	case "put":
		if method == http.MethodPost {
			return "ControlPlane.PutVectors"
		}
	case "get":
		if method == http.MethodPost {
			return "ControlPlane.GetVectors"
		}
	case "items":
		if method == http.MethodGet || method == http.MethodHead {
			return "ControlPlane.ListVectorItems"
		}
	case "delete":
		if method == http.MethodPost {
			return "ControlPlane.DeleteVectors"
		}
	case "query":
		if method == http.MethodPost {
			return "ControlPlane.QueryVectors"
		}
	}
	return "ControlPlane." + method + ".vectors"
}

func classifyCRUDAction(method string, isCollection bool, plural, singular string) string {
	switch method {
	case http.MethodGet:
		if isCollection {
			return "ControlPlane.List" + plural
		}
		return "ControlPlane.Get" + singular
	case http.MethodPost:
		return "ControlPlane.Create" + singular
	case http.MethodPatch, http.MethodPut:
		return "ControlPlane.Update" + singular
	case http.MethodDelete:
		return "ControlPlane.Delete" + singular
	default:
		return "ControlPlane." + method + singular
	}
}
