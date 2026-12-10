package bootstrap_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.laravel.com/config"
	"go.laravel.com/log"
	"go.laravel.com/tracing"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
)

func TestParseOTELEndpoint(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "empty disables tracing", raw: "", want: ""},
		{name: "whitespace disables tracing", raw: "   ", want: ""},
		{name: "base http URL appends /v1/traces", raw: "http://127.0.0.1:4318", want: "http://127.0.0.1:4318/v1/traces"},
		{name: "base https URL with trailing slash", raw: "https://otel.example.com/", want: "https://otel.example.com/v1/traces"},
		{name: "base URL with prefix path", raw: "https://otel.example.com/otlp", want: "https://otel.example.com/otlp/v1/traces"},
		{name: "explicit /v1/traces preserved", raw: "http://collector:4318/v1/traces", want: "http://collector:4318/v1/traces"},
		{name: "missing scheme rejected", raw: "collector:4318", wantErr: true},
		{name: "ftp scheme rejected", raw: "ftp://collector:4318", wantErr: true},
		{name: "missing host rejected", raw: "http:///v1/traces", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := bootstrap.ParseOTELEndpoint(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseOTELEndpoint(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseOTELEndpoint(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("ParseOTELEndpoint(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestParseOTELSampleRatioAndHeaders(t *testing.T) {
	t.Parallel()

	for _, okVal := range []struct {
		raw  string
		want float64
	}{
		{"0", 0},
		{"0.25", 0.25},
		{"1", 1},
		{"1.0", 1},
	} {
		got, err := bootstrap.ParseOTELSampleRatio(okVal.raw)
		if err != nil || got != okVal.want {
			t.Fatalf("ParseOTELSampleRatio(%q) = (%v, %v), want (%v, nil)", okVal.raw, got, err, okVal.want)
		}
	}
	for _, bad := range []string{"", "-0.1", "1.1", "NaN", "Inf", "abc"} {
		if _, err := bootstrap.ParseOTELSampleRatio(bad); err == nil {
			t.Fatalf("ParseOTELSampleRatio(%q) succeeded, want error", bad)
		}
	}

	hdrs, err := bootstrap.ParseOTELHeaders("Authorization=Bearer%20tok123, x-tenant = acme ")
	if err != nil {
		t.Fatalf("ParseOTELHeaders: %v", err)
	}
	if hdrs["Authorization"] != "Bearer tok123" || hdrs["x-tenant"] != "acme" {
		t.Fatalf("unexpected parsed headers: %#v", hdrs)
	}
	if empty, err := bootstrap.ParseOTELHeaders(" , "); err != nil || empty != nil {
		t.Fatalf("ParseOTELHeaders(empty) = (%#v, %v), want (nil, nil)", empty, err)
	}
	for _, bad := range []string{"no-equals", "=val", "key=%ZZ"} {
		if _, err := bootstrap.ParseOTELHeaders(bad); err == nil {
			t.Fatalf("ParseOTELHeaders(%q) succeeded, want error", bad)
		}
	}
}

func TestConfigureTracing(t *testing.T) {
	t.Parallel()

	var lcfg config.Config
	if err := bootstrap.ConfigureTracing(&lcfg, snowycfg.TelemetryConfig{}); err != nil {
		t.Fatalf("ConfigureTracing(empty): %v", err)
	}
	if lcfg.Tracing.Endpoint != "" || lcfg.Tracing.ServiceName != "" {
		t.Fatalf("expected disabled tracing config, got %+v", lcfg.Tracing)
	}

	ratio := 0.5
	inHeaders := map[string]string{"x-api-key": "secret"}
	if err := bootstrap.ConfigureTracing(&lcfg, snowycfg.TelemetryConfig{
		OTELEndpoint:    "http://127.0.0.1:4318",
		OTELServiceName: "snowy-prod",
		OTELSampleRatio: &ratio,
		OTELHeaders:     inHeaders,
	}); err != nil {
		t.Fatalf("ConfigureTracing(enabled): %v", err)
	}
	inHeaders["x-api-key"] = "mutated"
	if lcfg.Tracing.Endpoint != "http://127.0.0.1:4318/v1/traces" ||
		lcfg.Tracing.ServiceName != "snowy-prod" ||
		lcfg.Tracing.Sampler != "parentbased_traceidratio" ||
		lcfg.Tracing.SamplerRatio != 0.5 ||
		lcfg.Tracing.Headers["x-api-key"] != "secret" {
		t.Fatalf("unexpected lcfg.Tracing: %+v", lcfg.Tracing)
	}

	badRatio := 2.0
	if err := bootstrap.ConfigureTracing(&lcfg, snowycfg.TelemetryConfig{OTELSampleRatio: &badRatio}); err == nil {
		t.Fatal("expected error for out-of-range sample ratio")
	}
}

func TestBootstrapTracingZeroAmbientLeakageAndInjectedProviderSlogCorrelation(t *testing.T) {
	// Not parallel because t.Setenv mutates process env.
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
	t.Setenv("OTEL_SERVICE_NAME", "leaked-ambient-service")

	// 1) Without explicit OTELEndpoint or TracerProvider, tracing MUST stay disabled (no-op spans)
	//    even when OTEL_* env vars exist in the process environment.
	appDisabled, err := bootstrap.New(bootstrap.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir: t.TempDir(),
		},
		Telemetry: snowycfg.TelemetryConfig{
			LogFormat: bootstrap.LogFormatJSON,
			LogLevel:  "info",
		},
	})
	if err != nil {
		t.Fatalf("bootstrap.New(disabled): %v", err)
	}
	t.Cleanup(func() { _ = appDisabled.Close() })

	ctxDisabled := appDisabled.Context(context.Background())
	_, noopSpan := tracing.Start(ctxDisabled, "probe-disabled")
	if noopSpan.IsRecording() {
		noopSpan.End()
		t.Fatal("expected non-recording no-op span when tracing is not explicitly opted in")
	}
	noopSpan.End()

	// 2) With an injected TracerProvider, spans record AND JSON slog records emitted
	//    inside an active span automatically carry trace_id and span_id.
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var logBuf bytes.Buffer
	appEnabled, err := bootstrap.New(bootstrap.Config{
		Dev: false,
		Storage: snowycfg.StorageConfig{
			DataDir: t.TempDir(),
		},
		Telemetry: snowycfg.TelemetryConfig{
			LogFormat:      bootstrap.LogFormatJSON,
			LogLevel:       "info",
			LogWriter:      &logBuf,
			TracerProvider: tp,
		},
	})
	if err != nil {
		t.Fatalf("bootstrap.New(enabled): %v", err)
	}
	t.Cleanup(func() { _ = appEnabled.Close() })

	logger, _, _, err := bootstrap.ResolveLogger(bootstrap.LogConfig{
		Level:  "info",
		Format: bootstrap.LogFormatJSON,
		Writer: &logBuf,
	})
	if err != nil {
		t.Fatalf("ResolveLogger: %v", err)
	}

	appCtx := appEnabled.Context(context.Background())
	spanCtx, span := tracing.Start(appCtx, "bootstrap-correlation-test")
	spanCtx = log.With(spanCtx, "request_id", "req-corr-42")
	logger.InfoContext(spanCtx, "correlated diagnostic message")
	span.End()

	spans := exporter.GetSpans()
	if len(spans) == 0 {
		t.Fatal("expected recorded span from injected TracerProvider")
	}
	wantTraceID := spans[0].SpanContext.TraceID().String()
	wantSpanID := spans[0].SpanContext.SpanID().String()

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &rec); err != nil {
		t.Fatalf("unmarshal JSON log %q: %v", logBuf.String(), err)
	}
	if rec["trace_id"] != wantTraceID || rec["span_id"] != wantSpanID || rec["request_id"] != "req-corr-42" {
		t.Fatalf("log record missing trace correlation: got=%v want trace_id=%s span_id=%s", rec, wantTraceID, wantSpanID)
	}

	// Verify Control Plane HTTP request records a span through the shared provider.
	if err := bootstrap.Migrate(context.Background(), appEnabled); err != nil {
		t.Fatalf("bootstrap.Migrate: %v", err)
	}
	exporter.Reset()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/api/v1/status", nil)
	rw := httptest.NewRecorder()
	appEnabled.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("GET /snowy/api/v1/status = %d, want 200", rw.Code)
	}
	if len(exporter.GetSpans()) == 0 {
		t.Fatal("expected Control Plane HTTP request to record an OTel span")
	}
}
