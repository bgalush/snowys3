package feature_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/hash"

	statushandler "github.com/bgalush/snowys3/handlers/status"
	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

type toggleSink struct {
	name string
	fail atomic.Bool
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (s *toggleSink) Name() string {
	if s.name != "" {
		return s.name
	}
	return "file"
}

func (s *toggleSink) Write(line []byte, _ bool) error {
	if s.fail.Load() {
		return errors.New("simulated sink outage")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.buf.Write(line)
	return err
}

func (s *toggleSink) Reopen() error { return nil }
func (s *toggleSink) Close() error  { return nil }

func (s *toggleSink) Events(t *testing.T) []audit.Event {
	t.Helper()
	s.mu.Lock()
	raw := s.buf.String()
	s.mu.Unlock()
	return decodeJSONLEvents(t, raw)
}

func (s *toggleSink) Raw() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func decodeJSONLEvents(t *testing.T, raw string) []audit.Event {
	t.Helper()
	var events []audit.Event
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal audit JSONL line %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

func newTestMasterKey(t *testing.T) (string, []byte) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(raw), raw
}

func doAuditServerJSON(t *testing.T, h http.Handler, method, path, token string, headers map[string]string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s %s body: %v", method, path, err)
		}
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "http://localhost"+path, reader)
	req.RemoteAddr = "127.0.0.1:42424"
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func bootstrapTestServerAdmin(t *testing.T, srv *server.Server, bootstrapStderr *bytes.Buffer) (adminToken string, setupToken string) {
	t.Helper()
	const prefix = "First-boot setup token (single-use): "
	for line := range strings.SplitSeq(bootstrapStderr.String(), "\n") {
		trimmed := strings.TrimSpace(line)
		if tok, ok := strings.CutPrefix(trimmed, prefix); ok && tok != "" {
			setupToken = strings.TrimSpace(tok)
			break
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				SetupToken string `json:"setup_token"`
			}
			if err := json.Unmarshal([]byte(trimmed), &notice); err == nil && notice.SetupToken != "" {
				setupToken = notice.SetupToken
				break
			}
		}
	}
	if setupToken == "" {
		t.Fatalf("setup token missing in bootstrap stderr: %q", bootstrapStderr.String())
	}

	rec := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/bootstrap", "", nil, map[string]any{
		"setup_token": setupToken,
		"username":    "admin",
		"password":    "Sup3rSecretPass!",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal bootstrap response: %v", err)
	}
	return resp.Token, setupToken
}

func TestAuditConfigDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	// Prod defaults: AuditLevel=mutations, AuditMode=best-effort, LogFormat=json.
	var prodLog syncBuffer
	var prodAudit syncBuffer
	prodSrv, err := tests.NewServer(t, t.Context(), server.Config{

		Dev: false, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Audit: snowycfg.AuditConfig{StdoutWriter: &prodAudit}, Telemetry: snowycfg.TelemetryConfig{LogWriter: &prodLog}, BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("server.New(prod): %v", err)
	}
	defer func() { _ = prodSrv.Close() }()

	rec := doAuditServerJSON(t, prodSrv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status = %d, want 200", rec.Code)
	}
	var st statushandler.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !st.Audit.Enabled || st.Audit.Level != audit.LevelMutations || st.Audit.Mode != audit.ModeBestEffort || !st.Audit.Healthy {
		t.Fatalf("prod default audit status = %+v, want enabled/mutations/best-effort/healthy", st.Audit)
	}
	if len(st.Audit.Sinks) != 1 || st.Audit.Sinks[0] != "stdout" {
		t.Fatalf("prod default audit sinks = %v, want [stdout]", st.Audit.Sinks)
	}

	// Dev defaults: AuditLevel=off, LogFormat=text.
	devSrv, err := tests.NewServer(t, t.Context(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Telemetry: snowycfg.TelemetryConfig{LogWriter: io.Discard}, BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("server.New(dev): %v", err)
	}
	defer func() { _ = devSrv.Close() }()

	recDev := doAuditServerJSON(t, devSrv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil)
	var devSt statushandler.Response
	if err := json.Unmarshal(recDev.Body.Bytes(), &devSt); err != nil {
		t.Fatalf("unmarshal dev status: %v", err)
	}
	if devSt.Audit.Enabled || devSt.Audit.Level != audit.LevelOff || len(devSt.Audit.Sinks) != 0 {
		t.Fatalf("dev default audit status = %+v, want disabled/off/[]", devSt.Audit)
	}

	// hmac PII redaction MUST fail startup without a persistent --secret-key (both prod and dev).
	for _, dev := range []bool{false, true} {
		_, err := tests.NewServer(t, t.Context(), server.Config{

			Dev: dev, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Audit: snowycfg.AuditConfig{Level: "mutations", RedactPII: "hmac", StdoutWriter: io.Discard}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: io.Discard,
		})
		if !errors.Is(err, audit.ErrMissingMasterKey) {
			t.Fatalf("server.New(dev=%v, hmac without secret key) err = %v, want ErrMissingMasterKey", dev, err)
		}
	}

	// Invalid log level/format rejected eagerly.
	if _, err := tests.NewServer(t, t.Context(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Telemetry: snowycfg.TelemetryConfig{LogLevel: "verbose"}, BootstrapStderr: io.Discard,
	}); err == nil {
		t.Fatal("expected error for invalid LogLevel")
	}
	if _, err := tests.NewServer(t, t.Context(), server.Config{

		Dev: true, Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Telemetry: snowycfg.TelemetryConfig{LogFormat: "xml"}, BootstrapStderr: io.Discard,
	}); err == nil {
		t.Fatal("expected error for invalid LogFormat")
	}
}

func TestControlPlaneAuditTraceparentTrustedIPAndZeroSecretLeakage(t *testing.T) {
	t.Parallel()

	var auditBuf syncBuffer
	var logBuf syncBuffer
	var bootBuf bytes.Buffer

	secretKey, _ := newTestMasterKey(t)
	srv, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, HTTP: snowycfg.HTTPConfig{TrustedProxies: []string{"127.0.0.1/8"}}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: secretKey}, Audit: snowycfg.AuditConfig{Level: "control", Mode: "best-effort", StdoutWriter: &auditBuf}, Telemetry: snowycfg.TelemetryConfig{LogLevel: "debug", LogFormat: "json", LogWriter: &logBuf}, BootstrapStderr: &bootBuf})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	adminToken, setupToken := bootstrapTestServerAdmin(t, srv, &bootBuf)

	// Failed login attempt must emit a denied/error control audit event without leaking password.
	badPassword := "WrongPass-987654321!"
	failLogin := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/login", "", map[string]string{
		"X-Forwarded-For": "203.0.113.55",
		"traceparent":     "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"User-Agent":      "SnowyAuditTest/1.0",
	}, map[string]any{
		"username": "admin",
		"password": badPassword,
	})
	if failLogin.Code != http.StatusUnauthorized {
		t.Fatalf("bad login status = %d, want 401", failLogin.Code)
	}

	// Create bucket + force-delete with bypass_governance=true.
	createRec := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, map[string]string{
		"X-Forwarded-For": "198.51.100.42",
		"traceparent":     "00-11111111111111111111111111111111-2222222222222222-01",
	}, map[string]any{
		"name":         "audit-cp-bucket",
		"storage_type": "cas",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create bucket status = %d, want 201 (body=%s)", createRec.Code, createRec.Body.String())
	}

	delRec := doAuditServerJSON(t, srv.Handler, http.MethodDelete, "/snowy/api/v1/buckets/audit-cp-bucket?force=true&bypass_governance=true", adminToken, map[string]string{
		"X-Forwarded-For": "198.51.100.42",
	}, nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("force delete bucket status = %d, want 204 (body=%s)", delRec.Code, delRec.Body.String())
	}

	// Unauthenticated /snowy/metrics scrape must emit ControlPlane.ScrapeMetrics with
	// trusted-proxy source_ip AND propagated X-Request-Id.
	metricsDeny := doAuditServerJSON(t, srv.Handler, http.MethodGet, "/snowy/metrics", "", map[string]string{
		"X-Forwarded-For": "203.0.113.99",
		"X-Request-Id":    "metrics-req-12345",
	}, nil)
	if metricsDeny.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /snowy/metrics = %d, want 401", metricsDeny.Code)
	}
	if gotReqID := metricsDeny.Header().Get("X-Request-Id"); gotReqID != "metrics-req-12345" {
		t.Fatalf("/snowy/metrics X-Request-Id = %q, want metrics-req-12345", gotReqID)
	}

	events := decodeJSONLEvents(t, auditBuf.String())
	var sawBootstrap, sawFailedLogin, sawCreateBucket, sawForceDelete, sawMetricsDeny bool
	for _, ev := range events {
		if ev.SchemaVersion != audit.SchemaVersion || ev.Stream != audit.StreamAudit {
			t.Fatalf("unexpected envelope: %+v", ev)
		}
		if ev.RequestID == "" {
			t.Errorf("missing request_id on control audit event %+v", ev)
		}
		switch ev.Action {
		case "ControlPlane.ScrapeMetrics":
			sawMetricsDeny = true
			if ev.RequestID != "metrics-req-12345" || ev.SourceIP != "203.0.113.99" || ev.StatusCode != http.StatusUnauthorized {
				t.Errorf("unexpected metrics deny audit event: %+v", ev)
			}
		case "ControlPlane.Bootstrap":
			sawBootstrap = true
			if ev.StatusCode != http.StatusCreated || ev.Actor.UserID == "" {
				t.Errorf("unexpected bootstrap audit event: %+v", ev)
			}
		case "ControlPlane.Login":
			if ev.StatusCode == http.StatusUnauthorized {
				sawFailedLogin = true
				if ev.SourceIP != "203.0.113.55" {
					t.Errorf("failed login source_ip = %q, want 203.0.113.55", ev.SourceIP)
				}
				if ev.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || ev.SpanID != "00f067aa0ba902b7" {
					t.Errorf("failed login trace = (%q,%q), want traceparent IDs", ev.TraceID, ev.SpanID)
				}
				if ev.Actor.AuthType != audit.AuthTypeAnonymous || ev.ErrorCode != "Unauthorized" {
					t.Errorf("failed login actor/error = %+v", ev)
				}
			}
		case "ControlPlane.CreateBucket":
			sawCreateBucket = true
			if ev.Bucket != "audit-cp-bucket" || ev.Actor.AuthType != audit.AuthTypeBearer || ev.Actor.UserID == "" {
				t.Errorf("unexpected create bucket audit event: %+v", ev)
			}
			if ev.TraceID != "11111111111111111111111111111111" || ev.SpanID != "2222222222222222" {
				t.Errorf("create bucket trace = (%q,%q)", ev.TraceID, ev.SpanID)
			}
		case "ControlPlane.DeleteBucket":
			sawForceDelete = true
			if !ev.ForceDelete || !ev.BypassGovernance || ev.Bucket != "audit-cp-bucket" {
				t.Errorf("unexpected force delete audit event: %+v", ev)
			}
		}
	}
	if !sawBootstrap || !sawFailedLogin || !sawCreateBucket || !sawForceDelete || !sawMetricsDeny {
		t.Fatalf("missing control events: bootstrap=%v failedLogin=%v createBucket=%v forceDelete=%v metricsDeny=%v",
			sawBootstrap, sawFailedLogin, sawCreateBucket, sawForceDelete, sawMetricsDeny)
	}

	// Hard secret denylist: ZERO secrets in either audit JSONL or diagnostic slog output.
	combined := auditBuf.String() + "\n" + logBuf.String()
	for _, secret := range []string{secretKey, adminToken, setupToken, "Sup3rSecretPass!", badPassword} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into audit/diagnostic logs!", secret)
		}
	}
}

func TestControlPlaneStrictModePreMutation503ProbeExemptionAndMultiSinkQuorum(t *testing.T) {
	t.Parallel()

	sinkA := &toggleSink{name: "file"}
	sinkB := &toggleSink{name: "stdout"}
	var bootBuf bytes.Buffer

	srv, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Audit: snowycfg.AuditConfig{Level: "control", Mode: "strict", Sinks: []audit.Sink{sinkA, sinkB}}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &bootBuf})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	adminToken, _ := bootstrapTestServerAdmin(t, srv, &bootBuf)

	// 1) Fail ONLY sinkA: multi-sink quorum succeeds via sinkB with both intent and outcome!
	sinkA.fail.Store(true)
	recQuorum := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name":         "quorum-bucket",
		"storage_type": "memory",
	})
	if recQuorum.Code != http.StatusCreated {
		t.Fatalf("quorum bucket create = %d, want 201 (body=%s)", recQuorum.Code, recQuorum.Body.String())
	}
	bEvents := sinkB.Events(t)
	var sawIntent, sawOutcome bool
	for _, ev := range bEvents {
		if ev.Action == "ControlPlane.CreateBucket" && ev.Stage == audit.StageIntent {
			if ev.Actor.UserID == "" || ev.Actor.AuthType != audit.AuthTypeBearer {
				t.Errorf("strict intent missing authenticated actor attribution: %+v", ev.Actor)
			}
			sawIntent = true
		}
		if ev.Action == "ControlPlane.CreateBucket" && ev.Stage == audit.StageOutcome && ev.Bucket == "quorum-bucket" {
			sawOutcome = true
		}
	}
	if !sawIntent || !sawOutcome {
		t.Fatalf("expected both intent and outcome on healthy sinkB, got %+v", bEvents)
	}

	// 2) Fail BOTH sinks: Control Plane mutation MUST fail pre-execution with 503 JSON,
	//    bucket MUST NOT be created, and /healthz, /readyz, /status MUST stay 200 OK!
	sinkB.fail.Store(true)
	rec503 := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name":         "blocked-bucket",
		"storage_type": "memory",
	})
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict fail-closed bucket create = %d, want 503 (body=%s)", rec503.Code, rec503.Body.String())
	}

	// Liveness (/healthz) and status (/api/v1/status) MUST remain 200 OK while all audit sinks are failing,
	// whereas readiness (/readyz) MUST fail with 503 Service Unavailable in strict mode so load balancers
	// stop routing traffic while mutations cannot be audited.
	for _, probe := range []string{"/snowy/healthz", "/snowy/api/v1/status"} {
		pr := doAuditServerJSON(t, srv.Handler, http.MethodGet, probe, "", nil, nil)
		if pr.Code != http.StatusOK {
			t.Fatalf("probe %s = %d under strict audit outage, want 200", probe, pr.Code)
		}
	}
	readyRec := doAuditServerJSON(t, srv.Handler, http.MethodGet, "/snowy/readyz", "", nil, nil)
	if readyRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("probe /snowy/readyz = %d under strict audit outage, want 503 (body=%s)", readyRec.Code, readyRec.Body.String())
	}

	// Verify degraded audit status and bounded metrics while sinks failed.
	statusRec := doAuditServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil)
	var st statushandler.Response
	if err := json.Unmarshal(statusRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.Status != statushandler.StatusDegraded || st.Audit.Healthy || st.Audit.DroppedTotal == 0 || st.Audit.SinkErrorsTotal == 0 {
		t.Fatalf("expected degraded status with drops/errors, got %+v", st)
	}

	// Recover sinks and prove blocked-bucket was NEVER created!
	sinkA.fail.Store(false)
	sinkB.fail.Store(false)
	getBlocked := doAuditServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/buckets/blocked-bucket", adminToken, nil, nil)
	if getBlocked.Code != http.StatusNotFound {
		t.Fatalf("GET blocked-bucket = %d, want 404 (must not have been created on 503)", getBlocked.Code)
	}

	// Scrape /snowy/metrics and verify bounded audit metric names + labels.
	metricsRec := doAuditServerJSON(t, srv.Handler, http.MethodGet, "/snowy/metrics", adminToken, nil, nil)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("GET /snowy/metrics = %d, want 200", metricsRec.Code)
	}
	metricsBody := metricsRec.Body.String()
	for _, want := range []string{
		`snowy_audit_events_total{category="control",outcome="success"}`,
		`snowy_audit_dropped_total `,
		`snowy_audit_sink_errors_total{sink="file"}`,
		`snowy_audit_sink_errors_total{sink="stdout"}`,
	} {
		if !strings.Contains(metricsBody, want) {
			t.Errorf("metrics missing %q in:\n%s", want, metricsBody)
		}
	}
}

func TestBestEffortFailOpenAndFileSinkReopen(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit-logs", "audit.jsonl")
	var bootBuf bytes.Buffer

	srv, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: filepath.Join(dir, "data")}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Audit: snowycfg.AuditConfig{Level: "control", Mode: "best-effort", LogPath: auditPath}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &bootBuf})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Status exposes safe sink name ["file"], NEVER the filesystem path!
	stRec := doAuditServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil)
	if strings.Contains(stRec.Body.String(), auditPath) || strings.Contains(stRec.Body.String(), "audit-logs") {
		t.Fatalf("status leaked raw audit file path: %s", stRec.Body.String())
	}
	var st statushandler.Response
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if len(st.Audit.Sinks) != 1 || st.Audit.Sinks[0] != "file" {
		t.Fatalf("status sinks = %v, want [file]", st.Audit.Sinks)
	}

	adminToken, _ := bootstrapTestServerAdmin(t, srv, &bootBuf)

	// Verify 0600 file permissions on Unix.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(auditPath)
		if err != nil {
			t.Fatalf("stat auditPath: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("audit file perm = %o, want 0600", fi.Mode().Perm())
		}
	}

	// Simulate external logrotate: rename active file, call srv.ReopenAudit(), write another event.
	rotatedPath := auditPath + ".1"
	if err := os.Rename(auditPath, rotatedPath); err != nil {
		t.Fatalf("rename audit file: %v", err)
	}
	if err := srv.ReopenAudit(); err != nil {
		t.Fatalf("ReopenAudit: %v", err)
	}

	rec := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name":         "post-reopen-bucket",
		"storage_type": "memory",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bucket after reopen = %d, want 201", rec.Code)
	}

	newRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read reopened audit file: %v", err)
	}
	if !strings.Contains(string(newRaw), "post-reopen-bucket") {
		t.Fatalf("reopened audit file missing post-reopen event: %s", string(newRaw))
	}
	oldRaw, err := os.ReadFile(rotatedPath)
	if err != nil {
		t.Fatalf("read rotated audit file: %v", err)
	}
	if !strings.Contains(string(oldRaw), "ControlPlane.Bootstrap") {
		t.Fatalf("rotated audit file missing earlier bootstrap event: %s", string(oldRaw))
	}

	// Verify best-effort fail-open: failing sink never fails Control Plane requests,
	// increments dropped_total/sink_errors_total, and marks status degraded.
	failSink := &toggleSink{name: "file"}
	var failBoot bytes.Buffer
	var failLog syncBuffer
	beSrv, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: filepath.Join(dir, "data-be")}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Audit: snowycfg.AuditConfig{Level: "control", Mode: "best-effort", Sinks: []audit.Sink{failSink}}, Telemetry: snowycfg.TelemetryConfig{LogLevel: "error", LogFormat: "json", LogWriter: &failLog}, BootstrapStderr: &failBoot})
	if err != nil {
		t.Fatalf("server.New(best-effort): %v", err)
	}
	defer func() { _ = beSrv.Close() }()

	beToken, _ := bootstrapTestServerAdmin(t, beSrv, &failBoot)
	failSink.fail.Store(true)

	beCreate := doAuditServerJSON(t, beSrv.Handler, http.MethodPost, "/snowy/api/v1/buckets", beToken, nil, map[string]any{
		"name":         "fail-open-bucket",
		"storage_type": "memory",
	})
	if beCreate.Code != http.StatusCreated {
		t.Fatalf("best-effort create bucket during sink outage = %d, want 201", beCreate.Code)
	}
	beStRec := doAuditServerJSON(t, beSrv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil)
	var beSt statushandler.Response
	if err := json.Unmarshal(beStRec.Body.Bytes(), &beSt); err != nil {
		t.Fatalf("unmarshal best-effort status: %v", err)
	}
	if beSt.Status != statushandler.StatusDegraded || beSt.Audit.Healthy || beSt.Audit.DroppedTotal == 0 || beSt.Audit.SinkErrorsTotal == 0 {
		t.Fatalf("best-effort degraded status mismatch: %+v", beSt)
	}
	if !strings.Contains(failLog.String(), "audit sink write failed") {
		t.Fatalf("expected slog.Error on best-effort sink failure, got: %s", failLog.String())
	}
}

func TestBackgroundMutatorsAuditAndStrictPauseGuard(t *testing.T) {
	t.Parallel()

	sink := &toggleSink{name: "file"}
	var logBuf syncBuffer
	var bootBuf bytes.Buffer

	srv, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Audit: snowycfg.AuditConfig{Level: "mutations", Mode: "strict", Sinks: []audit.Sink{sink}}, Telemetry: snowycfg.TelemetryConfig{LogLevel: "info", LogFormat: "json", LogWriter: &logBuf}, BootstrapStderr: &bootBuf})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	appCtx := srv.App.Context(context.Background())
	svc := services.From(appCtx)

	// 1) Orphan Sweeper strict-mode pause guard.
	orphanPath := filepath.Join(svc.Dirs.CASStagingDir(), "preboot-orphan.tmp")
	if err := os.MkdirAll(svc.Dirs.CASStagingDir(), 0o750); err != nil {
		t.Fatalf("mkdir staging: %v", err)
	}
	if err := os.WriteFile(orphanPath, []byte("orphan-bytes"), 0o600); err != nil {
		t.Fatalf("write orphan: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(orphanPath, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes orphan: %v", err)
	}

	sweeper := maintenance.NewSweeper(maintenance.SweeperConfig{
		CAS:           svc.CAS,
		Filetree:      svc.Filetree,
		BootWatermark: time.Now().UTC(),
		Audit:         svc.Audit,
		Logger:        svc.Logger,
	})

	// Fail sink -> sweeper MUST pause and leave orphan file untouched!
	sink.fail.Store(true)
	pausedReport, sweepErr := sweeper.Run(appCtx)
	if !errors.Is(sweepErr, audit.ErrAllSinksFailed) || !pausedReport.PausedByAudit || pausedReport.TotalRemoved() != 0 {
		t.Fatalf("sweeper under strict outage: report=%+v err=%v", pausedReport, sweepErr)
	}
	if _, err := os.Stat(orphanPath); err != nil {
		t.Fatalf("orphan file must remain untouched while strict audit is failing: %v", err)
	}
	if !strings.Contains(logBuf.String(), "pausing storage orphan sweep") {
		t.Fatalf("expected loud slog.Error on sweeper strict pause, logs: %s", logBuf.String())
	}

	// Recover sink -> next sweep removes orphan and emits system_mutation audit records!
	sink.fail.Store(false)
	okReport, sweepErr := sweeper.Run(appCtx)
	if sweepErr != nil || okReport.CASStagingFilesRemoved != 1 {
		t.Fatalf("sweeper after recovery: report=%+v err=%v", okReport, sweepErr)
	}
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("orphan file should be removed after recovery, stat err=%v", err)
	}

	// 2) Lifecycle Engine strict-mode pause guard.
	if _, err := svc.Store.CreateBucket(appCtx, storage.CreateBucketInput{
		Name:        "strict-lc-bucket",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	lcJSON := `{"rules":[{"id":"expire-all","status":"Enabled","filter":{},"expiration":{"days":1}}]}`
	if err := svc.Store.PutBucketLifecycle(appCtx, "strict-lc-bucket", lcJSON); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}
	if _, err := svc.Store.PutObject(appCtx, storage.PutObjectInput{
		Bucket:        "strict-lc-bucket",
		Key:           "old.txt",
		ContentLength: 5,
		Body:          strings.NewReader("hello"),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	futureNow := func() time.Time { return time.Now().UTC().Add(48 * time.Hour) }
	engine := &lifecycle.Engine{
		Store:  svc.Store,
		Now:    futureNow,
		Audit:  svc.Audit,
		Logger: svc.Logger,
	}

	// Fail sink -> lifecycle MUST pause BEFORE deleting old.txt!
	sink.fail.Store(true)
	lcResPaused, lcErr := engine.RunBucket(appCtx, "strict-lc-bucket", lifecycle.RunOptions{})
	if !errors.Is(lcErr, audit.ErrAllSinksFailed) || lcResPaused.ExpiredObjects != 0 {
		t.Fatalf("lifecycle under strict outage: res=%+v err=%v", lcResPaused, lcErr)
	}
	if _, err := svc.Store.HeadObject(appCtx, storage.HeadObjectInput{Bucket: "strict-lc-bucket", Key: "old.txt"}); err != nil {
		t.Fatalf("object must remain intact while strict audit is failing: %v", err)
	}
	if !strings.Contains(logBuf.String(), "pausing lifecycle expiration") {
		t.Fatalf("expected loud slog.Error on lifecycle strict pause")
	}

	// Recover sink -> lifecycle expires old.txt and emits system_mutation audit events!
	sink.fail.Store(false)
	lcResOK, lcErr := engine.RunBucket(appCtx, "strict-lc-bucket", lifecycle.RunOptions{})
	if lcErr != nil || lcResOK.ExpiredObjects != 1 {
		t.Fatalf("lifecycle after recovery: res=%+v err=%v", lcResOK, lcErr)
	}

	// 3) Backup Manager emits system_mutation audit events on create.
	if _, err := svc.Backups.Create(appCtx); err != nil {
		t.Fatalf("Backups.Create: %v", err)
	}

	events := sink.Events(t)
	var sawSweepOutcome, sawLifecycleIntent, sawLifecycleOutcome, sawBackupCreate bool
	for _, ev := range events {
		if ev.Category == audit.CategorySystemMutation && ev.Actor.AuthType == audit.AuthTypeSystem {
			if ev.Action == "Sweeper.UnlinkOrphans" && ev.Stage == audit.StageOutcome && ev.RunID != "" {
				sawSweepOutcome = true
			}
			if ev.Action == "Lifecycle.ExpireObject" && ev.Bucket == "strict-lc-bucket" && ev.Key == "old.txt" && ev.RunID != "" {
				if ev.Stage == audit.StageIntent {
					sawLifecycleIntent = true
				}
				if ev.Stage == audit.StageOutcome {
					sawLifecycleOutcome = true
				}
			}
			if ev.Action == "Backup.Create" && ev.Stage == audit.StageOutcome && ev.RunID != "" && ev.BytesOut > 0 {
				sawBackupCreate = true
			}
		}
	}
	if !sawSweepOutcome || !sawLifecycleIntent || !sawLifecycleOutcome || !sawBackupCreate {
		t.Fatalf("missing system_mutation audit events: sweep=%v lcIntent=%v lcOutcome=%v backup=%v",
			sawSweepOutcome, sawLifecycleIntent, sawLifecycleOutcome, sawBackupCreate)
	}
}

func TestAuditWebhookSinkRoutingAndStatusRedaction(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	allowHTTP := true
	cases := []struct {
		name      string
		logPath   string
		stdout    bool
		wantSinks []string
	}{
		{
			name:      "webhook replaces default stdout",
			wantSinks: []string{"webhook"},
		},
		{
			name:      "webhook plus explicit stdout",
			stdout:    true,
			wantSinks: []string{"webhook", "stdout"},
		},
		{
			name:      "file plus webhook plus stdout",
			logPath:   "audit.jsonl",
			stdout:    true,
			wantSinks: []string{"file", "webhook", "stdout"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var bootBuf, stdoutBuf bytes.Buffer
			logPath := ""
			if tc.logPath != "" {
				logPath = filepath.Join(dir, tc.logPath)
			}
			srv, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: filepath.Join(dir, "data")}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Audit: snowycfg.AuditConfig{Level: "control", Mode: "best-effort", LogPath: logPath, Stdout: tc.stdout, StdoutWriter: &stdoutBuf, WebhookURL: ts.URL + "/secret-ingest-path", WebhookSecret: "super-secret-signing-key", WebhookToken: "super-secret-bearer-token"}, Telemetry: snowycfg.TelemetryConfig{WebhookAllowedCIDRs: []string{"127.0.0.0/8", "::1/128"}, WebhookAllowHTTP: &allowHTTP, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &bootBuf})
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			defer func() { _ = srv.Close() }()

			stRec := doAuditServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil)
			if stRec.Code != http.StatusOK {
				t.Fatalf("status HTTP %d: %s", stRec.Code, stRec.Body.String())
			}
			for _, forbidden := range []string{ts.URL, "secret-ingest-path", "super-secret-signing-key", "super-secret-bearer-token"} {
				if strings.Contains(stRec.Body.String(), forbidden) {
					t.Fatalf("status leaked %q: %s", forbidden, stRec.Body.String())
				}
			}
			var st statushandler.Response
			if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
				t.Fatalf("unmarshal status: %v", err)
			}
			if !slices.Equal(st.Audit.Sinks, tc.wantSinks) {
				t.Fatalf("status sinks = %v, want %v", st.Audit.Sinks, tc.wantSinks)
			}
		})
	}

	// Production server rejects http:// audit webhook URL without AllowHTTP.
	if _, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: t.TempDir()}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Audit: snowycfg.AuditConfig{Level: "mutations", WebhookURL: "http://hooks.example.com/audit"}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}); err == nil {
		t.Fatal("expected server.New to reject http:// audit webhook URL in prod")
	}
}
