package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.laravel.com/hash"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
)

type toggleAuditSink struct {
	fail atomic.Bool
	mu   sync.Mutex
	raw  [][]byte
}

func (s *toggleAuditSink) Name() string { return "memory" }

func (s *toggleAuditSink) Write(line []byte, _ bool) error {
	if s.fail.Load() {
		return errors.New("simulated audit sink failure")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := append([]byte(nil), line...)
	s.raw = append(s.raw, cp)
	return nil
}

func (s *toggleAuditSink) Close() error  { return nil }
func (s *toggleAuditSink) Reopen() error { return nil }

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestReadyzReturns503DuringDrainAndStrictAuditOutageWhileHealthzStays200(t *testing.T) {
	t.Parallel()

	sink := &toggleAuditSink{}
	srv, err := newTestServer(t, context.Background(), server.Config{
		Storage:  snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, BootstrapAdminUsername: "ops-admin", BootstrapAdminPassword: "secret-password-123"},
		Audit:    snowycfg.AuditConfig{Level: "control", Mode: "strict", Sinks: []audit.Sink{sink}},
		Telemetry: snowycfg.TelemetryConfig{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("newTestServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	checkProbe := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000"+path, nil)
		srv.Handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := checkProbe("/snowy/readyz"); rec.Code != http.StatusOK {
		t.Fatalf("initial /snowy/readyz = %d, want 200", rec.Code)
	}

	// 1) Graceful drain: /snowy/readyz returns 503 while /snowy/healthz stays 200.
	srv.SetDraining(true)
	if rec := checkProbe("/snowy/readyz"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "draining") {
		t.Fatalf("draining /snowy/readyz = %d (%s), want 503 draining", rec.Code, rec.Body.String())
	}
	if rec := checkProbe("/snowy/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("draining /snowy/healthz = %d, want 200", rec.Code)
	}
	srv.SetDraining(false)
	if rec := checkProbe("/snowy/readyz"); rec.Code != http.StatusOK {
		t.Fatalf("post-drain /snowy/readyz = %d, want 200", rec.Code)
	}

	// 2) Strict-mode audit sink outage: /snowy/readyz returns 503 while /snowy/healthz stays 200.
	sink.fail.Store(true)
	_ = srv.Audit.EmitIntent(context.Background(), audit.Event{
		Category: audit.CategoryControl,
		Action:   "ControlPlane.TestOutage",
	})
	if rec := checkProbe("/snowy/readyz"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit") {
		t.Fatalf("unhealthy strict audit /snowy/readyz = %d (%s), want 503 audit", rec.Code, rec.Body.String())
	}
	if rec := checkProbe("/snowy/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("unhealthy strict audit /snowy/healthz = %d, want 200", rec.Code)
	}

	// 3) Sink recovers: next healthy audit write restores /snowy/readyz to 200.
	sink.fail.Store(false)
	if err := srv.Audit.EmitOutcome(context.Background(), audit.Event{
		Category: audit.CategoryControl,
		Action:   "ControlPlane.TestRecovery",
	}); err != nil {
		t.Fatalf("EmitOutcome recovery: %v", err)
	}
	if rec := checkProbe("/snowy/readyz"); rec.Code != http.StatusOK {
		t.Fatalf("recovered /snowy/readyz = %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

func TestAccessLogOptInControlAndS3Planes(t *testing.T) {
	t.Parallel()

	// Default AccessLog=false: normal 2xx requests do NOT emit "http request" access logs.
	var quietLogs lockedBuffer
	quietSrv, err := newTestServer(t, context.Background(), server.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir: t.TempDir(),
		},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Telemetry: snowycfg.TelemetryConfig{
			LogLevel:  "info",
			LogFormat: "json",
			LogWriter: &quietLogs,
			AccessLog: false,
		},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("newTestServer(quiet): %v", err)
	}
	t.Cleanup(func() { _ = quietSrv.Close() })

	rec := httptest.NewRecorder()
	quietSrv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/api/v1/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("quiet status = %d, want 200", rec.Code)
	}
	if strings.Contains(quietLogs.String(), `"msg":"http request"`) {
		t.Fatalf("unexpected access log emitted with AccessLog=false: %s", quietLogs.String())
	}

	// Opt-in AccessLog=true: emits structured JSON access log with required fields across planes.
	var accessLogs lockedBuffer
	srv, err := newTestServer(t, context.Background(), server.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir: t.TempDir(),
		},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Telemetry: snowycfg.TelemetryConfig{
			LogLevel:  "info",
			LogFormat: "json",
			LogWriter: &accessLogs,
			AccessLog: true,
		},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("newTestServer(access-log): %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	cpReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/api/v1/status", nil)
	cpReq.Header.Set("X-Request-Id", "access-cp-1")
	cpRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(cpRec, cpReq)
	if cpRec.Code != http.StatusOK {
		t.Fatalf("control plane status = %d, want 200", cpRec.Code)
	}

	s3Req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/missing-bucket/obj.txt", nil)
	s3Rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(s3Rec, s3Req)

	var sawControl, sawS3 bool
	for line := range strings.SplitSeq(strings.TrimSpace(accessLogs.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("non-JSON line in stderr log stream: %q (%v)", line, err)
		}
		if entry["msg"] != "http request" {
			continue
		}
		switch entry["plane"] {
		case "control":
			if entry["path"] == "/snowy/api/v1/status" && entry["request_id"] == "access-cp-1" && entry["status"] == float64(http.StatusOK) {
				if _, ok := entry["duration_ms"]; ok {
					if _, ok := entry["bytes"]; ok {
						if _, ok := entry["remote_ip"]; ok {
							sawControl = true
						}
					}
				}
			}
		case "s3":
			if entry["path"] == "/missing-bucket/obj.txt" && entry["request_id"] != "" {
				sawS3 = true
			}
		}
	}
	if !sawControl || !sawS3 {
		t.Fatalf("missing structured access logs (control=%v s3=%v) in:\n%s", sawControl, sawS3, accessLogs.String())
	}
}

func TestOTelTracingAcrossControlPlaneS3AndWebsiteWithTraceparent(t *testing.T) {
	t.Parallel()

	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var logBuf lockedBuffer
	srv, err := newTestServer(t, context.Background(), server.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir: t.TempDir(),
		},
		HTTP: snowycfg.HTTPConfig{
			WebsiteDomain: "sites.local",
		},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Telemetry: snowycfg.TelemetryConfig{
			LogLevel:       "info",
			LogFormat:      "json",
			LogWriter:      &logBuf,
			TracerProvider: tp,
		},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("newTestServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Create a public website bucket and index.html.
	appCtx := srv.App.Context(context.Background())
	svc := services.From(appCtx)
	if _, err := svc.Store.CreateBucket(appCtx, storage.CreateBucketInput{
		Name:            "docs",
		StorageType:     storage.StorageMemory,
		AnonymousAccess: storage.AccessDownload,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := svc.Store.PutBucketWebsite(appCtx, "docs", storage.WebsiteConfig{
		IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
	}); err != nil {
		t.Fatalf("PutBucketWebsite: %v", err)
	}
	if _, err := svc.Store.PutObject(appCtx, storage.PutObjectInput{
		Bucket:        "docs",
		Key:           "index.html",
		ContentType:   "text/html",
		ContentLength: 5,
		Body:          strings.NewReader("hello"),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	// 1) Control Plane request with traceparent.
	const parentTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentTraceparent = "00-" + parentTraceID + "-00f067aa0ba902b7-01"

	cpReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy/api/v1/status", nil)
	cpReq.Header.Set("traceparent", parentTraceparent)
	cpRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(cpRec, cpReq)
	if cpRec.Code != http.StatusOK {
		t.Fatalf("Control Plane status = %d, want 200", cpRec.Code)
	}

	// 2) S3 request with traceparent.
	s3Req := httptest.NewRequest(http.MethodHead, "http://127.0.0.1:9000/docs/index.html", nil)
	s3Req.Header.Set("traceparent", parentTraceparent)
	s3Rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(s3Rec, s3Req)

	// 3) Website request with traceparent.
	webReq := httptest.NewRequest(http.MethodGet, "http://docs.sites.local/", nil)
	webReq.Host = "docs.sites.local"
	webReq.Header.Set("traceparent", parentTraceparent)
	webRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(webRec, webReq)
	if webRec.Code != http.StatusOK || webRec.Body.String() != "hello" {
		t.Fatalf("Website GET / = %d %q, want 200 hello", webRec.Code, webRec.Body.String())
	}

	spans := exporter.GetSpans()
	var sawControl, sawS3, sawWebsite bool
	for _, sp := range spans {
		attrs := make(map[string]any, len(sp.Attributes))
		for _, a := range sp.Attributes {
			attrs[string(a.Key)] = a.Value.AsInterface()
		}
		if strings.Contains(sp.Name, "/snowy/api/v1/status") || attrs["url.path"] == "/snowy/api/v1/status" || attrs["http.route"] == "/snowy/api/v1/status" {
			sawControl = true
		}
		if attrs["s3.operation"] == "HeadObject" && attrs["s3.bucket"] == "docs" && attrs["request_id"] != "" {
			if sp.SpanContext.TraceID().String() != parentTraceID {
				t.Errorf("S3 span trace_id = %s, want %s", sp.SpanContext.TraceID(), parentTraceID)
			}
			sawS3 = true
		}
		if attrs["s3.operation"] == "WebsiteServe" && attrs["s3.bucket"] == "docs" && attrs["request_id"] != "" {
			if sp.SpanContext.TraceID().String() != parentTraceID {
				t.Errorf("Website span trace_id = %s, want %s", sp.SpanContext.TraceID(), parentTraceID)
			}
			sawWebsite = true
		}
	}
	if !sawControl || !sawS3 || !sawWebsite {
		t.Fatalf("missing OTel spans (control=%v s3=%v website=%v); recorded=%d", sawControl, sawS3, sawWebsite, len(spans))
	}
}

func TestBootstrapStderrFormatsJSONAndTextCleanly(t *testing.T) {
	t.Parallel()

	// Dev + JSON mode MUST emit a valid JSON notice containing credentials (never unstructured text).
	var devJSONErr bytes.Buffer
	devSrv, err := newTestServer(t, context.Background(), server.Config{
		Dev:      true,
		Storage:  snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Telemetry: snowycfg.TelemetryConfig{
			LogFormat: "json",
			LogWriter: io.Discard,
		},
		BootstrapStderr: &devJSONErr,
	})
	if err != nil {
		t.Fatalf("newTestServer(dev json): %v", err)
	}
	t.Cleanup(func() { _ = devSrv.Close() })

	var devNotice struct {
		Level    string `json:"level"`
		Msg      string `json:"msg"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(devJSONErr.Bytes()), &devNotice); err != nil {
		t.Fatalf("dev JSON stderr notice invalid JSON %q: %v", devJSONErr.String(), err)
	}
	if devNotice.Username != "admin" || devNotice.Password == "" {
		t.Fatalf("unexpected dev JSON bootstrap notice: %+v", devNotice)
	}

	// Production + text mode MUST preserve the human-readable setup token notice.
	var prodTextErr bytes.Buffer
	prodSrv, err := newTestServer(t, context.Background(), server.Config{
		Dev:      false,
		Storage:  snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Telemetry: snowycfg.TelemetryConfig{
			LogFormat: "text",
			LogWriter: io.Discard,
		},
		BootstrapStderr: &prodTextErr,
	})
	if err != nil {
		t.Fatalf("newTestServer(prod text): %v", err)
	}
	t.Cleanup(func() { _ = prodSrv.Close() })

	if !strings.Contains(prodTextErr.String(), "First-boot setup token (single-use): snowy_setup_") {
		t.Fatalf("expected text setup token notice in text mode, got %q", prodTextErr.String())
	}
}
