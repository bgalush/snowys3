package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"go.laravel.com/log"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/audit"
	imetrics "github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

type metricsErrorEnvelope struct {
	Message string `json:"message"`
}

// ParseBearerToken extracts the trimmed Bearer token from an Authorization header value.
func ParseBearerToken(header string) string {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < len("Bearer ") || !strings.EqualFold(trimmed[:len("Bearer ")], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(trimmed[len("Bearer "):])
}

// ResolveHTTPRequestID returns a sanitized X-Request-Id header value or generates a fresh 32-hex ID.
func ResolveHTTPRequestID(r *http.Request) string {
	if r != nil {
		if existing := audit.SanitizeValue(strings.TrimSpace(r.Header.Get("X-Request-Id")), 128); existing != "" {
			return existing
		}
	}
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

// WithRequestIDContext attaches request_id to ctx so web.LogHandler includes it in slog records.
func WithRequestIDContext(ctx context.Context, reqID string) context.Context {
	if reqID == "" {
		return ctx
	}
	return log.With(ctx, "request_id", reqID)
}

// ResolveClientIP resolves the caller IP using clientIP when provided, falling back to RemoteAddr.
func ResolveClientIP(r *http.Request, clientIP func(*http.Request) string) string {
	if clientIP != nil {
		return clientIP(r)
	}
	if r == nil {
		return ""
	}
	sourceIP := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(sourceIP); err == nil && host != "" {
		return host
	}
	return sourceIP
}

// WriteControlJSONError writes a standard Control-Plane {"message": ...} JSON error response.
func WriteControlJSONError(w http.ResponseWriter, r *http.Request, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if r != nil && r.Method == http.MethodHead {
		return
	}
	payload, err := json.Marshal(metricsErrorEnvelope{Message: message})
	if err != nil {
		return
	}
	_, _ = w.Write(payload)
}

// MetricsAuth wraps next with shared Control-Plane request-ID propagation, method checks,
// Bearer authentication/RBAC (admin or auditor unless metricsPublic), and failure auditing
// for GET/HEAD /snowy/metrics.
func MetricsAuth(
	metricsPublic bool,
	reg *imetrics.Registry,
	clientIP func(*http.Request) string,
	next http.Handler,
) http.Handler {
	var (
		fallbackOnce sync.Once
		fallbackReg  *imetrics.Registry
	)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := ResolveHTTPRequestID(r)
		w.Header().Set("X-Request-Id", reqID)
		r = r.WithContext(WithRequestIDContext(r.Context(), reqID))

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			WriteControlJSONError(w, r, http.StatusMethodNotAllowed, "Method Not Allowed.")
			return
		}

		activeReg := ResolveMetricsRegistry(r.Context(), reg)
		if activeReg == nil {
			fallbackOnce.Do(func() {
				fallbackReg = imetrics.NewRegistry()
			})
			activeReg = fallbackReg
		}
		if !metricsPublic {
			if !authorizeMetricsRequest(w, r, activeReg, reqID, clientIP) {
				return
			}
		}

		next.ServeHTTP(w, r.WithContext(withMetricsRegistry(r.Context(), activeReg)))
	})
}

type metricsRegistryKey struct{}

func withMetricsRegistry(ctx context.Context, reg *imetrics.Registry) context.Context {
	if reg == nil {
		return ctx
	}
	return context.WithValue(ctx, metricsRegistryKey{}, reg)
}

// ResolveMetricsRegistry returns the active metrics Registry from an explicit pointer,
// request context, or services provider, falling back to nil when none is wired.
func ResolveMetricsRegistry(ctx context.Context, reg *imetrics.Registry) *imetrics.Registry {
	if reg != nil {
		return reg
	}
	if ctx != nil {
		if existing, ok := ctx.Value(metricsRegistryKey{}).(*imetrics.Registry); ok && existing != nil {
			return existing
		}
	}
	if svc := services.From(ctx); svc != nil {
		if provider, ok := any(svc).(imetrics.Provider); ok {
			if provided := provider.MetricsRegistry(); provided != nil {
				return provided
			}
		}
	}
	return nil
}

func authorizeMetricsRequest(
	w http.ResponseWriter,
	r *http.Request,
	reg *imetrics.Registry,
	reqID string,
	clientIP func(*http.Request) string,
) bool {
	rawToken := ParseBearerToken(r.Header.Get("Authorization"))
	if rawToken == "" {
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeUnauthenticated)
		emitMetricsAuthFailureAudit(r, nil, http.StatusUnauthorized, reqID, clientIP)
		w.Header().Set("WWW-Authenticate", "Bearer")
		WriteControlJSONError(w, r, http.StatusUnauthorized, "Unauthenticated.")
		return false
	}

	user, err := actions.AuthenticateBearerToken(r.Context(), rawToken)
	if err != nil {
		if svc := services.From(r.Context()); svc != nil && svc.Logger != nil {
			svc.Logger.ErrorContext(r.Context(), "metrics bearer authentication failed", "error", err)
		}
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeError)
		WriteControlJSONError(w, r, http.StatusInternalServerError, "Internal Server Error.")
		return false
	}
	if user == nil {
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeInvalid)
		emitMetricsAuthFailureAudit(r, nil, http.StatusUnauthorized, reqID, clientIP)
		w.Header().Set("WWW-Authenticate", "Bearer")
		WriteControlJSONError(w, r, http.StatusUnauthorized, "Unauthenticated.")
		return false
	}

	if user.Role == models.RoleAdmin || user.Role == models.RoleAuditor {
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeSuccess)
		return true
	}

	reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeForbidden)
	emitMetricsAuthFailureAudit(r, user, http.StatusForbidden, reqID, clientIP)
	WriteControlJSONError(w, r, http.StatusForbidden, "This action is unauthorized.")
	return false
}

func emitMetricsAuthFailureAudit(
	r *http.Request,
	user *models.User,
	statusCode int,
	reqID string,
	clientIP func(*http.Request) string,
) {
	svc := services.From(r.Context())
	if svc == nil || svc.Audit == nil || !svc.Audit.ShouldAudit(audit.CategoryControl) {
		return
	}
	actor := audit.Actor{AuthType: audit.AuthTypeAnonymous}
	if user != nil && user.ID > 0 {
		actor.UserID = strconv.FormatInt(user.ID, 10)
		actor.AuthType = audit.AuthTypeBearer
	} else if ParseBearerToken(r.Header.Get("Authorization")) != "" {
		actor.AuthType = audit.AuthTypeBearer
	}
	traceID, spanID := audit.ExtractTraceContext(r.Context(), r.Header.Get("traceparent"))
	if err := svc.Audit.EmitOutcome(r.Context(), audit.Event{
		RequestID:    reqID,
		TraceID:      traceID,
		SpanID:       spanID,
		Category:     audit.CategoryControl,
		Action:       "ControlPlane.ScrapeMetrics",
		Actor:        actor,
		SourceIP:     ResolveClientIP(r, clientIP),
		UserAgent:    r.Header.Get("User-Agent"),
		ResourceType: "metrics",
		ResourceID:   "/snowy/metrics",
		StatusCode:   statusCode,
		ErrorCode:    controlPlaneErrorCode(statusCode),
	}); err != nil && svc.Logger != nil {
		svc.Logger.WarnContext(r.Context(), "metrics auth failure audit outcome failed", "error", err)
	}
}
