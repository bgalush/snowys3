package s3

import (
	"log/slog"
	"net/http"

	"go.laravel.com/log"
	"go.laravel.com/tracing"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
)

var w3cTracePropagator = propagation.TraceContext{}

// startS3Span attaches x-amz-request-id into r's context for web.LogHandler,
// extracts any incoming W3C traceparent/tracestate context, and starts a span
// on the shared application tracer (no-op when tracing is disabled).
func startS3Span(r *http.Request, reqID string) (*http.Request, tracing.Span) {
	ctx := log.With(r.Context(), "request_id", reqID)
	if r.Header.Get("traceparent") != "" {
		ctx = w3cTracePropagator.Extract(ctx, propagation.HeaderCarrier(r.Header))
	}
	ctx, span := tracing.Start(ctx, "S3",
		attribute.String("http.request.method", r.Method),
		attribute.String("request_id", reqID),
	)
	return r.WithContext(ctx), span
}

func finishS3Span(span tracing.Span, op, bucket string, statusCode int) {
	if span == nil {
		return
	}
	if span.IsRecording() {
		if op != "" {
			span.SetName("S3 " + op)
			span.SetAttributes(attribute.String("s3.operation", op))
		}
		if bucket != "" {
			span.SetAttributes(attribute.String("s3.bucket", bucket))
		}
		if statusCode > 0 {
			span.SetAttributes(attribute.Int("http.response.status_code", statusCode))
			if statusCode >= http.StatusInternalServerError {
				span.SetStatus(codes.Error, http.StatusText(statusCode))
			}
		}
	}
	span.End()
}

func (rc *requestContext) logger() *slog.Logger {
	if rc != nil {
		if rc.h != nil && rc.h.cfg.Logger != nil {
			return rc.h.cfg.Logger
		}
		if rc.svc != nil && rc.svc.Logger != nil {
			return rc.svc.Logger
		}
	}
	return slog.Default()
}
