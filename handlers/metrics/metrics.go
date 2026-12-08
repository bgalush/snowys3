package metrics

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/audit"
	imetrics "github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

type errorEnvelope struct {
	Message string `json:"message"`
}

// Handler returns an http.Handler serving Prometheus 0.0.4 metrics for GET/HEAD /snowy/metrics.
//
// Callers must attach the embedded *laravel.App context to r via
// r.WithContext(app.Context(r.Context())) so Bearer authentication, bucket listing,
// and SQLite integrity summary queries can resolve services and the database.
//
// When metricsPublic is false, unauthenticated callers receive 401 Unauthorized,
// member tokens receive 403 Forbidden, and auditor/admin tokens receive 200 OK.
func Handler(metricsPublic bool, reg *imetrics.Registry) http.Handler {
	return HandlerWithClientIP(metricsPublic, reg, nil)
}

// HandlerWithClientIP returns an http.Handler serving Prometheus 0.0.4 metrics for
// GET/HEAD /snowy/metrics while resolving caller IPs via clientIP (honoring trusted proxies)
// and propagating X-Request-Id on metrics auth-failure audit events.
func HandlerWithClientIP(metricsPublic bool, reg *imetrics.Registry, clientIP func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := resolveMetricsRequestID(r)
		w.Header().Set("X-Request-Id", reqID)

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSONError(w, r, http.StatusMethodNotAllowed, "Method Not Allowed.")
			return
		}

		ctx := r.Context()
		activeReg := resolveRegistry(ctx, reg)

		if !metricsPublic {
			if ok := authorizeMetricsScrape(w, r, activeReg, reqID, clientIP); !ok {
				return
			}
		}

		if svc := services.From(ctx); svc != nil && svc.Store != nil {
			if err := activeReg.RefreshBuckets(ctx, svc.Store); err != nil {
				logMetricsError(ctx, "refresh bucket metrics failed", err)
				writeJSONError(w, r, http.StatusInternalServerError, "Internal Server Error.")
				return
			}
		}
		if _, err := activeReg.RefreshIntegrity(ctx); err != nil {
			logMetricsError(ctx, "refresh integrity metrics failed", err)
			writeJSONError(w, r, http.StatusInternalServerError, "Internal Server Error.")
			return
		}

		var buf bytes.Buffer
		if err := activeReg.WritePrometheus(&buf); err != nil {
			logMetricsError(ctx, "encode prometheus metrics failed", err)
			writeJSONError(w, r, http.StatusInternalServerError, "Internal Server Error.")
			return
		}

		w.Header().Set("Content-Type", imetrics.ContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(buf.Bytes())
		}
	})
}

func resolveRegistry(ctx context.Context, reg *imetrics.Registry) *imetrics.Registry {
	if reg != nil {
		return reg
	}
	if svc := services.From(ctx); svc != nil {
		if provider, ok := any(svc).(imetrics.Provider); ok {
			if provided := provider.MetricsRegistry(); provided != nil {
				return provided
			}
		}
	}
	return imetrics.NewRegistry()
}

func authorizeMetricsScrape(w http.ResponseWriter, r *http.Request, reg *imetrics.Registry, reqID string, clientIP func(*http.Request) string) bool {
	rawToken := extractBearerToken(r.Header.Get("Authorization"))
	if rawToken == "" {
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeUnauthenticated)
		emitMetricsAuthFailureAudit(r, nil, http.StatusUnauthorized, "Unauthorized", reqID, clientIP)
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSONError(w, r, http.StatusUnauthorized, "Unauthenticated.")
		return false
	}

	user, err := actions.AuthenticateBearerToken(r.Context(), rawToken)
	if err != nil {
		logMetricsError(r.Context(), "metrics bearer authentication failed", err)
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeError)
		writeJSONError(w, r, http.StatusInternalServerError, "Internal Server Error.")
		return false
	}
	if user == nil {
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeInvalid)
		emitMetricsAuthFailureAudit(r, nil, http.StatusUnauthorized, "Unauthorized", reqID, clientIP)
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSONError(w, r, http.StatusUnauthorized, "Unauthenticated.")
		return false
	}

	switch user.Role {
	case models.RoleAdmin, models.RoleAuditor:
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeSuccess)
		return true
	case models.RoleMember:
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeForbidden)
		emitMetricsAuthFailureAudit(r, user, http.StatusForbidden, "Forbidden", reqID, clientIP)
		writeJSONError(w, r, http.StatusForbidden, "This action is unauthorized.")
		return false
	default:
		reg.RecordAuthOutcome(imetrics.AuthMechanismBearer, imetrics.AuthOutcomeForbidden)
		emitMetricsAuthFailureAudit(r, user, http.StatusForbidden, "Forbidden", reqID, clientIP)
		writeJSONError(w, r, http.StatusForbidden, "This action is unauthorized.")
		return false
	}
}

func extractBearerToken(header string) string {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < len("Bearer ") || !strings.EqualFold(trimmed[:len("Bearer ")], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(trimmed[len("Bearer "):])
}

func writeJSONError(w http.ResponseWriter, r *http.Request, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	payload, err := json.Marshal(errorEnvelope{Message: message})
	if err != nil {
		return
	}
	_, _ = w.Write(payload)
}

func logMetricsError(ctx context.Context, msg string, err error) {
	if svc := services.From(ctx); svc != nil && svc.Logger != nil {
		svc.Logger.ErrorContext(ctx, msg, "error", err)
	}
}

func resolveMetricsRequestID(r *http.Request) string {
	if existing := audit.SanitizeValue(strings.TrimSpace(r.Header.Get("X-Request-Id")), 128); existing != "" {
		return existing
	}
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func resolveMetricsSourceIP(r *http.Request, clientIP func(*http.Request) string) string {
	if clientIP != nil {
		return clientIP(r)
	}
	sourceIP := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(sourceIP); err == nil && host != "" {
		return host
	}
	return sourceIP
}

func emitMetricsAuthFailureAudit(r *http.Request, user *models.User, statusCode int, errorCode, reqID string, clientIP func(*http.Request) string) {
	svc := services.From(r.Context())
	if svc == nil || svc.Audit == nil || !svc.Audit.ShouldAudit(audit.CategoryControl) {
		return
	}
	actor := audit.Actor{AuthType: audit.AuthTypeAnonymous}
	if user != nil && user.ID > 0 {
		actor.UserID = strconv.FormatInt(user.ID, 10)
		actor.AuthType = audit.AuthTypeBearer
	} else if extractBearerToken(r.Header.Get("Authorization")) != "" {
		actor.AuthType = audit.AuthTypeBearer
	}
	traceID, spanID := audit.ExtractTraceContext(r.Context(), r.Header.Get("traceparent"))
	_ = svc.Audit.EmitOutcome(r.Context(), audit.Event{
		RequestID:  reqID,
		TraceID:    traceID,
		SpanID:     spanID,
		Category:   audit.CategoryControl,
		Action:     "ControlPlane.ScrapeMetrics",
		Actor:      actor,
		SourceIP:   resolveMetricsSourceIP(r, clientIP),
		UserAgent:  r.Header.Get("User-Agent"),
		StatusCode: statusCode,
		ErrorCode:  errorCode,
	})
}
