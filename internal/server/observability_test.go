package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

type toggleAuditSink struct {
	fail atomic.Bool
	mu   sync.Mutex
	raw  [][]byte
}

func (s *toggleAuditSink) Name() string  { return "memory" }
func (s *toggleAuditSink) Close() error  { return nil }
func (s *toggleAuditSink) Reopen() error { return nil }

func (s *toggleAuditSink) Write(line []byte, _ bool) error {
	if s.fail.Load() {
		return errors.New("simulated audit sink failure")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.raw = append(s.raw, append([]byte(nil), line...))
	return nil
}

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

func decodeJSONLogLines(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var entries []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("non-JSON line in log stream: %q (%v)", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

func isControlAccessLog(e map[string]any, path, reqID string, status int) bool {
	if e["msg"] != "http request" || e["plane"] != "control" {
		return false
	}
	_, hasDur := e["duration_ms"]
	_, hasBytes := e["bytes"]
	_, hasIP := e["remote_ip"]
	return e["path"] == path && e["request_id"] == reqID && e["status"] == float64(status) && hasDur && hasBytes && hasIP
}

func isS3AccessLog(e map[string]any, path string) bool {
	return e["msg"] == "http request" && e["plane"] == "s3" && e["path"] == path && e["request_id"] != ""
}

func TestReadyzReturns503DuringDrainAndStrictAuditOutageWhileHealthzStays200(t *testing.T) {
	t.Parallel()

	sink := &toggleAuditSink{}
	srv := tests.StartServer(t,
		tests.WithBootstrapAdmin("ops-admin", "secret-password-123"),
		tests.WithAudit(snowycfg.AuditConfig{Level: "control", Mode: "strict", Sinks: []audit.Sink{sink}}),
	)

	checkProbe := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000"+path, nil))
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
	_ = srv.Audit.EmitIntent(context.Background(), audit.Event{Category: audit.CategoryControl, Action: "ControlPlane.TestOutage"})
	if rec := checkProbe("/snowy/readyz"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit") {
		t.Fatalf("unhealthy strict audit /snowy/readyz = %d (%s), want 503 audit", rec.Code, rec.Body.String())
	}
	if rec := checkProbe("/snowy/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("unhealthy strict audit /snowy/healthz = %d, want 200", rec.Code)
	}

	// 3) Sink recovers: next healthy audit write restores /snowy/readyz to 200.
	sink.fail.Store(false)
	if err := srv.Audit.EmitOutcome(context.Background(), audit.Event{Category: audit.CategoryControl, Action: "ControlPlane.TestRecovery"}); err != nil {
		t.Fatalf("EmitOutcome recovery: %v", err)
	}
	if rec := checkProbe("/snowy/readyz"); rec.Code != http.StatusOK {
		t.Fatalf("recovered /snowy/readyz = %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

func TestAccessLogOptInControlAndS3Planes(t *testing.T) {
	t.Parallel()

	t.Run("default off suppresses normal access logs", func(t *testing.T) {
		t.Parallel()
		var quietLogs lockedBuffer
		srv := tests.StartServer(t,
			tests.WithDev(true),
			tests.WithLogOutput("info", "json", &quietLogs),
		)
		tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil).AssertStatus(t, http.StatusOK)
		if strings.Contains(quietLogs.String(), `"msg":"http request"`) {
			t.Fatalf("unexpected access log emitted with AccessLog=false: %s", quietLogs.String())
		}
	})

	t.Run("opt-in emits structured JSON logs across control and S3 planes", func(t *testing.T) {
		t.Parallel()
		var accessLogs lockedBuffer
		srv := tests.StartServer(t,
			tests.WithDev(true),
			tests.WithLogOutput("info", "json", &accessLogs),
			tests.WithConfig(func(cfg *server.Config) { cfg.Telemetry.AccessLog = true }),
		)

		tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", map[string]string{"X-Request-Id": "access-cp-1"}, nil).
			AssertStatus(t, http.StatusOK)

		s3Rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(s3Rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/missing-bucket/obj.txt", nil))

		var sawControl, sawS3 bool
		for _, entry := range decodeJSONLogLines(t, accessLogs.String()) {
			if isControlAccessLog(entry, "/snowy/api/v1/status", "access-cp-1", http.StatusOK) {
				sawControl = true
			}
			if isS3AccessLog(entry, "/missing-bucket/obj.txt") {
				sawS3 = true
			}
		}
		if !sawControl || !sawS3 {
			t.Fatalf("missing structured access logs (control=%v s3=%v) in:\n%s", sawControl, sawS3, accessLogs.String())
		}
	})
}

func seedTracingWebsiteBucket(t *testing.T, srv *server.Server) {
	t.Helper()
	appCtx := srv.App.Context(context.Background())
	svc := services.From(appCtx)
	if _, err := svc.Store.CreateBucket(appCtx, storage.CreateBucketInput{
		Name: "docs", StorageType: storage.StorageMemory, AnonymousAccess: storage.AccessDownload,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := svc.Store.PutBucketWebsite(appCtx, "docs", storage.WebsiteConfig{
		IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
	}); err != nil {
		t.Fatalf("PutBucketWebsite: %v", err)
	}
	if _, err := svc.Store.PutObject(appCtx, storage.PutObjectInput{
		Bucket: "docs", Key: "index.html", ContentType: "text/html", ContentLength: 5, Body: strings.NewReader("hello"),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
}

func spanAttrMap(sp tracetest.SpanStub) map[string]any {
	attrs := make(map[string]any, len(sp.Attributes))
	for _, a := range sp.Attributes {
		attrs[string(a.Key)] = a.Value.AsInterface()
	}
	return attrs
}

func findS3Span(spans tracetest.SpanStubs, op, bucket string) (tracetest.SpanStub, bool) {
	for _, sp := range spans {
		attrs := spanAttrMap(sp)
		if attrs["s3.operation"] == op && attrs["s3.bucket"] == bucket && attrs["request_id"] != "" {
			return sp, true
		}
	}
	return tracetest.SpanStub{}, false
}

func hasControlSpan(spans tracetest.SpanStubs, path string) bool {
	for _, sp := range spans {
		attrs := spanAttrMap(sp)
		if strings.Contains(sp.Name, path) || attrs["url.path"] == path || attrs["http.route"] == path {
			return true
		}
	}
	return false
}

func TestOTelTracingAcrossControlPlaneS3AndWebsiteWithTraceparent(t *testing.T) {
	t.Parallel()

	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var logBuf lockedBuffer
	srv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithLogOutput("info", "json", &logBuf),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.HTTP.WebsiteDomain = "sites.local"
			cfg.Telemetry.TracerProvider = tp
		}),
	)
	seedTracingWebsiteBucket(t, srv)

	const parentTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentTraceparent = "00-" + parentTraceID + "-00f067aa0ba902b7-01"

	tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", map[string]string{"traceparent": parentTraceparent}, nil).
		AssertStatus(t, http.StatusOK)

	s3Req := httptest.NewRequest(http.MethodHead, "http://127.0.0.1:9000/docs/index.html", nil)
	s3Req.Header.Set("traceparent", parentTraceparent)
	srv.Handler.ServeHTTP(httptest.NewRecorder(), s3Req)

	webReq := httptest.NewRequest(http.MethodGet, "http://docs.sites.local/", nil)
	webReq.Host = "docs.sites.local"
	webReq.Header.Set("traceparent", parentTraceparent)
	webRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(webRec, webReq)
	if webRec.Code != http.StatusOK || webRec.Body.String() != "hello" {
		t.Fatalf("Website GET / = %d %q, want 200 hello", webRec.Code, webRec.Body.String())
	}

	spans := exporter.GetSpans()
	if !hasControlSpan(spans, "/snowy/api/v1/status") {
		t.Fatalf("missing Control Plane OTel span; recorded=%d", len(spans))
	}
	for _, op := range []string{"HeadObject", "WebsiteServe"} {
		sp, ok := findS3Span(spans, op, "docs")
		if !ok {
			t.Fatalf("missing OTel span for %s; recorded=%d", op, len(spans))
		}
		if sp.SpanContext.TraceID().String() != parentTraceID {
			t.Errorf("%s span trace_id = %s, want %s", op, sp.SpanContext.TraceID(), parentTraceID)
		}
	}
}

func TestBootstrapStderrFormatsJSONAndTextCleanly(t *testing.T) {
	t.Parallel()

	// Dev + JSON mode emits a valid JSON notice containing credentials.
	var devJSONErr bytes.Buffer
	tests.StartServer(t,
		tests.WithDev(true),
		tests.WithBootstrapStderr(&devJSONErr),
		tests.WithConfig(func(cfg *server.Config) { cfg.Telemetry.LogFormat = "json" }),
	)
	var devNotice struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(devJSONErr.Bytes()), &devNotice); err != nil {
		t.Fatalf("dev JSON stderr notice invalid JSON %q: %v", devJSONErr.String(), err)
	}
	if devNotice.Username != "admin" || devNotice.Password == "" {
		t.Fatalf("unexpected dev JSON bootstrap notice: %+v", devNotice)
	}

	// Production + text mode preserves the human-readable setup token notice.
	var prodTextErr bytes.Buffer
	tests.StartServer(t,
		tests.WithDev(false),
		tests.WithBootstrapStderr(&prodTextErr),
		tests.WithConfig(func(cfg *server.Config) { cfg.Telemetry.LogFormat = "text" }),
	)
	if !strings.Contains(prodTextErr.String(), "First-boot setup token (single-use): snowy_setup_") {
		t.Fatalf("expected text setup token notice in text mode, got %q", prodTextErr.String())
	}
}
