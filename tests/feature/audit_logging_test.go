package feature_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	statushandler "github.com/bgalush/snowys3/handlers/status"
	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestAuditConfigDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	// Prod defaults: AuditLevel=mutations, AuditMode=best-effort, LogFormat=json.
	var prodLog, prodAudit testutil.SyncBuffer
	prodSrv := tests.StartServer(t,
		tests.WithAudit(snowycfg.AuditConfig{StdoutWriter: &prodAudit}),
		tests.WithLogOutput("", "", &prodLog),
	)

	var st statushandler.Response
	tests.DoServerJSON(t, prodSrv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &st)
	if !st.Audit.Enabled || st.Audit.Level != audit.LevelMutations || st.Audit.Mode != audit.ModeBestEffort || !st.Audit.Healthy {
		t.Fatalf("prod default audit status = %+v, want enabled/mutations/best-effort/healthy", st.Audit)
	}
	if !slices.Equal(st.Audit.Sinks, []string{"stdout"}) {
		t.Fatalf("prod default audit sinks = %v, want [stdout]", st.Audit.Sinks)
	}

	// Dev defaults: AuditLevel=off, LogFormat=text.
	devSrv := tests.StartServer(t,
		tests.WithDev(true),
		tests.WithLogOutput("", "", io.Discard),
	)
	var devSt statushandler.Response
	tests.DoServerJSON(t, devSrv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &devSt)
	if devSt.Audit.Enabled || devSt.Audit.Level != audit.LevelOff || len(devSt.Audit.Sinks) != 0 {
		t.Fatalf("dev default audit status = %+v, want disabled/off/[]", devSt.Audit)
	}

	// hmac PII redaction MUST fail startup without a persistent --secret-key (both prod and dev).
	for _, dev := range []bool{false, true} {
		_, err := tests.TryNewServer(t,
			tests.WithDev(dev),
			tests.WithAudit(snowycfg.AuditConfig{Level: "mutations", RedactPII: "hmac", StdoutWriter: io.Discard}),
		)
		if !errors.Is(err, audit.ErrMissingMasterKey) {
			t.Fatalf("server.New(dev=%v, hmac without secret key) err = %v, want ErrMissingMasterKey", dev, err)
		}
	}

	// Invalid log level/format rejected eagerly.
	for _, tc := range []struct {
		name, level, format string
	}{
		{"invalid LogLevel", "verbose", ""},
		{"invalid LogFormat", "", "xml"},
	} {
		if _, err := tests.TryNewServer(t,
			tests.WithDev(true),
			tests.WithLogOutput(tc.level, tc.format, io.Discard),
		); err == nil {
			t.Fatalf("expected error for %s", tc.name)
		}
	}
}

func TestControlPlaneAuditTraceparentTrustedIPAndZeroSecretLeakage(t *testing.T) {
	t.Parallel()

	var auditBuf, logBuf testutil.SyncBuffer
	var bootBuf bytes.Buffer
	secretKey, _ := newTestMasterKey(t)

	srv := tests.StartServer(t,
		tests.WithTrustedProxies("127.0.0.1/8", "192.0.2.0/24"),
		tests.WithMasterKey(secretKey),
		tests.WithAudit(snowycfg.AuditConfig{Level: "control", Mode: "best-effort", StdoutWriter: &auditBuf}),
		tests.WithLogOutput("debug", "json", &logBuf),
		tests.WithBootstrapStderr(&bootBuf),
	)

	adminToken, setupToken := tests.BootstrapServerAdmin(t, srv, &bootBuf)

	// Failed login attempt must emit a denied/error control audit event without leaking password.
	badPassword := "WrongPass-987654321!"
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/login", "", map[string]string{
		"X-Forwarded-For": "203.0.113.55",
		"traceparent":     "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"User-Agent":      "SnowyAuditTest/1.0",
	}, map[string]any{"username": "admin", "password": badPassword}).AssertStatus(t, http.StatusUnauthorized)

	// Create bucket + force-delete with bypass_governance=true.
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, map[string]string{
		"X-Forwarded-For": "198.51.100.42",
		"traceparent":     "00-11111111111111111111111111111111-2222222222222222-01",
	}, map[string]any{"name": "audit-cp-bucket", "storage_type": "cas"}).AssertStatus(t, http.StatusCreated)

	tests.DoServerJSON(t, srv.Handler, http.MethodDelete, "/snowy/api/v1/buckets/audit-cp-bucket?force=true&bypass_governance=true", adminToken, map[string]string{
		"X-Forwarded-For": "198.51.100.42",
	}, nil).AssertStatus(t, http.StatusNoContent)

	// Unauthenticated /snowy/metrics scrape must emit ControlPlane.ScrapeMetrics with
	// trusted-proxy source_ip AND propagated X-Request-Id.
	metricsDeny := tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/metrics", "", map[string]string{
		"X-Forwarded-For": "203.0.113.99",
		"X-Request-Id":    "metrics-req-12345",
	}, nil).AssertStatus(t, http.StatusUnauthorized)
	if gotReqID := metricsDeny.Header().Get("X-Request-Id"); gotReqID != "metrics-req-12345" {
		t.Fatalf("/snowy/metrics X-Request-Id = %q, want metrics-req-12345", gotReqID)
	}

	events := decodeJSONLEvents(t, auditBuf.String())
	assertAuditEnvelopesValid(t, events)
	assertControlPlaneTraceAndIPAuditEvents(t, events)
	assertNoSecretsLeaked(t, auditBuf.String()+"\n"+logBuf.String(), secretKey, adminToken, setupToken, "Sup3rSecretPass!", badPassword)
}

func assertAuditEnvelopesValid(t *testing.T, events []audit.Event) {
	t.Helper()
	for _, ev := range events {
		if ev.SchemaVersion != audit.SchemaVersion || ev.Stream != audit.StreamAudit {
			t.Fatalf("unexpected envelope: %+v", ev)
		}
		if ev.RequestID == "" {
			t.Errorf("missing request_id on control audit event %+v", ev)
		}
	}
}

func assertControlPlaneTraceAndIPAuditEvents(t *testing.T, events []audit.Event) {
	t.Helper()

	bootEv := mustFindAuditEvent(t, events, "ControlPlane.Bootstrap", audit.StageOutcome)
	if bootEv.StatusCode != http.StatusCreated || bootEv.Actor.UserID == "" {
		t.Errorf("unexpected bootstrap audit event: %+v", bootEv)
	}

	loginEv := mustFindAuditEvent(t, events, "ControlPlane.Login", audit.StageOutcome)
	if loginEv.StatusCode != http.StatusUnauthorized || loginEv.SourceIP != "203.0.113.55" ||
		loginEv.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || loginEv.SpanID != "00f067aa0ba902b7" ||
		loginEv.Actor.AuthType != audit.AuthTypeAnonymous || loginEv.ErrorCode != "Unauthorized" {
		t.Errorf("unexpected failed login audit event: %+v", loginEv)
	}

	createEv := mustFindAuditEvent(t, events, "ControlPlane.CreateBucket", audit.StageOutcome)
	if createEv.Bucket != "audit-cp-bucket" || createEv.Actor.AuthType != audit.AuthTypeBearer || createEv.Actor.UserID == "" ||
		createEv.TraceID != "11111111111111111111111111111111" || createEv.SpanID != "2222222222222222" {
		t.Errorf("unexpected create bucket audit event: %+v", createEv)
	}

	delEv := mustFindAuditEvent(t, events, "ControlPlane.DeleteBucket", audit.StageOutcome)
	if !delEv.ForceDelete || !delEv.BypassGovernance || delEv.Bucket != "audit-cp-bucket" {
		t.Errorf("unexpected force delete audit event: %+v", delEv)
	}

	metricsEv := mustFindAuditEvent(t, events, "ControlPlane.ScrapeMetrics", audit.StageOutcome)
	if metricsEv.RequestID != "metrics-req-12345" || metricsEv.SourceIP != "203.0.113.99" || metricsEv.StatusCode != http.StatusUnauthorized {
		t.Errorf("unexpected metrics deny audit event: %+v", metricsEv)
	}
}

func TestControlPlaneStrictModePreMutation503ProbeExemptionAndMultiSinkQuorum(t *testing.T) {
	t.Parallel()

	sinkA := &toggleAuditSink{name: "file"}
	sinkB := &toggleAuditSink{name: "stdout"}
	var bootBuf bytes.Buffer

	srv := tests.StartServer(t,
		tests.WithAudit(snowycfg.AuditConfig{Level: "control", Mode: "strict", Sinks: []audit.Sink{sinkA, sinkB}}),
		tests.WithBootstrapStderr(&bootBuf),
	)
	adminToken, _ := tests.BootstrapServerAdmin(t, srv, &bootBuf)

	// 1) Fail ONLY sinkA: multi-sink quorum succeeds via sinkB with both intent and outcome.
	sinkA.fail.Store(true)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name":         "quorum-bucket",
		"storage_type": "memory",
	}).AssertStatus(t, http.StatusCreated)

	bEvents := sinkB.Events(t)
	intentEv := mustFindAuditEvent(t, bEvents, "ControlPlane.CreateBucket", audit.StageIntent)
	if intentEv.Actor.UserID == "" || intentEv.Actor.AuthType != audit.AuthTypeBearer {
		t.Errorf("strict intent missing authenticated actor attribution: %+v", intentEv.Actor)
	}
	outcomeEv := mustFindAuditEvent(t, bEvents, "ControlPlane.CreateBucket", audit.StageOutcome)
	if outcomeEv.Bucket != "quorum-bucket" {
		t.Errorf("strict outcome bucket = %q, want quorum-bucket", outcomeEv.Bucket)
	}

	// 2) Fail BOTH sinks: mutation fails pre-execution with 503; /healthz & /status stay 200; /readyz -> 503.
	sinkB.fail.Store(true)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name":         "blocked-bucket",
		"storage_type": "memory",
	}).AssertStatus(t, http.StatusServiceUnavailable)

	tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/healthz", "", nil, nil).AssertStatus(t, http.StatusOK)
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/readyz", "", nil, nil).AssertStatus(t, http.StatusServiceUnavailable)

	var st statushandler.Response
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &st)
	if st.Status != statushandler.StatusDegraded || st.Audit.Healthy || st.Audit.DroppedTotal == 0 || st.Audit.SinkErrorsTotal == 0 {
		t.Fatalf("expected degraded status with drops/errors, got %+v", st)
	}

	// Recover sinks and prove blocked-bucket was NEVER created.
	sinkA.fail.Store(false)
	sinkB.fail.Store(false)
	tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/buckets/blocked-bucket", adminToken, nil, nil).
		AssertStatus(t, http.StatusNotFound)

	// Scrape /snowy/metrics and verify bounded audit metric names + labels.
	metricsBody := tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/metrics", adminToken, nil, nil).
		AssertStatus(t, http.StatusOK).Body.String()
	assertBodyContains(t, metricsBody,
		`snowy_audit_events_total{category="control",outcome="success"}`,
		`snowy_audit_dropped_total `,
		`snowy_audit_sink_errors_total{sink="file"}`,
		`snowy_audit_sink_errors_total{sink="stdout"}`,
	)
}

func TestControlPlaneResourcesAuditActionsAndStrict503(t *testing.T) {
	t.Parallel()

	srv, sink, token := startAuditTestServer(t, audit.LevelControl, audit.ModeStrict, tests.WithDev(true))
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", token, nil, map[string]any{
		"name":         "audit-res-bkt",
		"storage_type": "cas",
	}).AssertStatus(t, http.StatusCreated)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/webhooks", token, nil, map[string]any{
		"name": "audit-notif-hook",
		"url":  receiver.URL,
	}).AssertStatus(t, http.StatusCreated)

	healthyCalls := []struct {
		method, path string
		body         any
		wantStatus   int
		wantAction   string
	}{
		{http.MethodPost, "/snowy/api/v1/auth/tokens", map[string]any{"name": "audit-show-tok"}, http.StatusCreated, "ControlPlane.CreateToken"},
		{http.MethodGet, "/snowy/api/v1/auth/tokens/audit-show-tok", nil, http.StatusOK, "ControlPlane.GetToken"},
		{http.MethodGet, "/snowy/api/v1/buckets/audit-res-bkt/versioning", nil, http.StatusOK, "ControlPlane.GetBucketVersioning"},
		{http.MethodPut, "/snowy/api/v1/buckets/audit-res-bkt/versioning", map[string]any{"status": "enabled"}, http.StatusOK, "ControlPlane.PutBucketVersioning"},
		{http.MethodGet, "/snowy/api/v1/buckets/audit-res-bkt/lock", nil, http.StatusOK, "ControlPlane.GetBucketLock"},
		{http.MethodPut, "/snowy/api/v1/buckets/audit-res-bkt/lock", map[string]any{"enabled": true, "default_retention": map[string]any{"mode": "GOVERNANCE", "days": 14}}, http.StatusOK, "ControlPlane.PutBucketLock"},
		{http.MethodPut, "/snowy/api/v1/buckets/audit-res-bkt/lifecycle", map[string]any{"rules": []map[string]any{{"id": "r1", "status": "Enabled", "filter": map[string]any{"prefix": "tmp/"}, "expiration": map[string]any{"days": 3}}}}, http.StatusOK, "ControlPlane.PutBucketLifecycle"},
		{http.MethodGet, "/snowy/api/v1/buckets/audit-res-bkt/lifecycle", nil, http.StatusOK, "ControlPlane.GetBucketLifecycle"},
		{http.MethodDelete, "/snowy/api/v1/buckets/audit-res-bkt/lifecycle", nil, http.StatusNoContent, "ControlPlane.DeleteBucketLifecycle"},
		{http.MethodPut, "/snowy/api/v1/buckets/audit-res-bkt/encryption", map[string]any{"sse_algorithm": "AES256"}, http.StatusOK, "ControlPlane.PutBucketEncryption"},
		{http.MethodGet, "/snowy/api/v1/buckets/audit-res-bkt/encryption", nil, http.StatusOK, "ControlPlane.GetBucketEncryption"},
		{http.MethodDelete, "/snowy/api/v1/buckets/audit-res-bkt/encryption", nil, http.StatusNoContent, "ControlPlane.DeleteBucketEncryption"},
		{http.MethodPut, "/snowy/api/v1/buckets/audit-res-bkt/public-access-block", map[string]any{"block_public_policy": true}, http.StatusOK, "ControlPlane.PutBucketPublicAccessBlock"},
		{http.MethodGet, "/snowy/api/v1/buckets/audit-res-bkt/public-access-block", nil, http.StatusOK, "ControlPlane.GetBucketPublicAccessBlock"},
		{http.MethodDelete, "/snowy/api/v1/buckets/audit-res-bkt/public-access-block", nil, http.StatusNoContent, "ControlPlane.DeleteBucketPublicAccessBlock"},
		{http.MethodPut, "/snowy/api/v1/buckets/audit-res-bkt/website", map[string]any{"index_document": map[string]any{"suffix": "index.html"}}, http.StatusOK, "ControlPlane.PutBucketWebsite"},
		{http.MethodGet, "/snowy/api/v1/buckets/audit-res-bkt/website", nil, http.StatusOK, "ControlPlane.GetBucketWebsite"},
		{http.MethodDelete, "/snowy/api/v1/buckets/audit-res-bkt/website", nil, http.StatusNoContent, "ControlPlane.DeleteBucketWebsite"},
		{http.MethodPut, "/snowy/api/v1/buckets/audit-res-bkt/notifications", map[string]any{"rules": []map[string]any{{"target_name": "audit-notif-hook", "events": []string{"s3:ObjectCreated:Put"}}}}, http.StatusOK, "ControlPlane.PutBucketNotifications"},
		{http.MethodGet, "/snowy/api/v1/buckets/audit-res-bkt/notifications", nil, http.StatusOK, "ControlPlane.GetBucketNotifications"},
		{http.MethodGet, "/snowy/api/v1/webhooks/audit-notif-hook/deliveries", nil, http.StatusOK, "ControlPlane.ListWebhookDeliveries"},
		{http.MethodPost, "/snowy/api/v1/webhooks", map[string]any{"name": "audited-hook", "url": receiver.URL, "secret": "my-webhook-secret"}, http.StatusCreated, "ControlPlane.CreateWebhook"},
		{http.MethodPatch, "/snowy/api/v1/webhooks/audited-hook", map[string]any{"enabled": false}, http.StatusOK, "ControlPlane.UpdateWebhook"},
		{http.MethodPost, "/snowy/api/v1/webhooks/audited-hook/test", nil, http.StatusOK, "ControlPlane.TestWebhook"},
		{http.MethodDelete, "/snowy/api/v1/webhooks/audited-hook", nil, http.StatusNoContent, "ControlPlane.DeleteWebhook"},
	}

	wantActions := make([]string, 0, len(healthyCalls))
	for _, call := range healthyCalls {
		tests.DoServerJSON(t, srv.Handler, call.method, call.path, token, nil, call.body).
			AssertStatus(t, call.wantStatus)
		wantActions = append(wantActions, call.wantAction)
	}
	assertAuditActions(t, sink.Events(t), audit.StageOutcome, wantActions...)
	assertNoSecretsLeaked(t, sink.Raw(), "my-webhook-secret")

	// Strict audit outage MUST fail closed with 503 BEFORE mutating state for every resource.
	strictCases := []struct {
		name           string
		method, path   string
		body           any
		verifyPath     string
		verifyStatus   int
		verifyContains string
	}{
		{
			name:         "public-access-block",
			method:       http.MethodPut,
			path:         "/snowy/api/v1/buckets/audit-res-bkt/public-access-block",
			body:         map[string]any{"block_public_policy": true},
			verifyPath:   "/snowy/api/v1/buckets/audit-res-bkt/public-access-block",
			verifyStatus: http.StatusNotFound,
		},
		{
			name:         "website",
			method:       http.MethodPut,
			path:         "/snowy/api/v1/buckets/audit-res-bkt/website",
			body:         map[string]any{"index_document": map[string]any{"suffix": "index.html"}},
			verifyPath:   "/snowy/api/v1/buckets/audit-res-bkt/website",
			verifyStatus: http.StatusNotFound,
		},
		{
			name:         "encryption",
			method:       http.MethodPut,
			path:         "/snowy/api/v1/buckets/audit-res-bkt/encryption",
			body:         map[string]any{"sse_algorithm": "AES256"},
			verifyPath:   "/snowy/api/v1/buckets/audit-res-bkt/encryption",
			verifyStatus: http.StatusNotFound,
		},
		{
			name:           "notifications-delete",
			method:         http.MethodDelete,
			path:           "/snowy/api/v1/buckets/audit-res-bkt/notifications",
			verifyPath:     "/snowy/api/v1/buckets/audit-res-bkt/notifications",
			verifyStatus:   http.StatusOK,
			verifyContains: "audit-notif-hook",
		},
		{
			name:         "webhook-create",
			method:       http.MethodPost,
			path:         "/snowy/api/v1/webhooks",
			body:         map[string]any{"name": "blocked-by-audit", "url": receiver.URL},
			verifyPath:   "/snowy/api/v1/webhooks/blocked-by-audit",
			verifyStatus: http.StatusNotFound,
		},
	}

	for _, tc := range strictCases {
		t.Run(tc.name, func(t *testing.T) {
			sink.fail.Store(true)
			tests.DoServerJSON(t, srv.Handler, tc.method, tc.path, token, nil, tc.body).
				AssertStatus(t, http.StatusServiceUnavailable)
			sink.fail.Store(false)

			got := tests.DoServerJSON(t, srv.Handler, http.MethodGet, tc.verifyPath, token, nil, nil).
				AssertStatus(t, tc.verifyStatus)
			if tc.verifyContains != "" {
				assertBodyContains(t, got.Body.String(), tc.verifyContains)
			}
		})
	}
}

func TestBestEffortFailOpenAndFileSinkReopen(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit-logs", "audit.jsonl")
	var bootBuf bytes.Buffer

	srv := tests.StartServer(t,
		tests.WithDataDir(filepath.Join(dir, "data")),
		tests.WithAudit(snowycfg.AuditConfig{Level: "control", Mode: "best-effort", LogPath: auditPath}),
		tests.WithBootstrapStderr(&bootBuf),
	)

	// Status exposes safe sink name ["file"], NEVER the filesystem path.
	stRec := tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil).
		AssertStatus(t, http.StatusOK)
	assertNoSecretsLeaked(t, stRec.Body.String(), auditPath, "audit-logs")
	var st statushandler.Response
	stRec.Decode(t, &st)
	if !slices.Equal(st.Audit.Sinks, []string{"file"}) {
		t.Fatalf("status sinks = %v, want [file]", st.Audit.Sinks)
	}

	adminToken, _ := tests.BootstrapServerAdmin(t, srv, &bootBuf)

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
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name":         "post-reopen-bucket",
		"storage_type": "memory",
	}).AssertStatus(t, http.StatusCreated)

	assertFileContains(t, auditPath, "post-reopen-bucket")
	assertFileContains(t, rotatedPath, "ControlPlane.Bootstrap")

	// Best-effort fail-open: failing sink never fails Control Plane requests, marks status degraded, and logs error.
	var failLog testutil.SyncBuffer
	beSrv, failSink, beToken := startAuditTestServer(t, audit.LevelControl, audit.ModeBestEffort,
		tests.WithDataDir(filepath.Join(dir, "data-be")),
		tests.WithLogOutput("error", "json", &failLog),
	)
	failSink.fail.Store(true)

	tests.DoServerJSON(t, beSrv.Handler, http.MethodPost, "/snowy/api/v1/buckets", beToken, nil, map[string]any{
		"name":         "fail-open-bucket",
		"storage_type": "memory",
	}).AssertStatus(t, http.StatusCreated)

	var beSt statushandler.Response
	tests.DoServerJSON(t, beSrv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &beSt)
	if beSt.Status != statushandler.StatusDegraded || beSt.Audit.Healthy || beSt.Audit.DroppedTotal == 0 || beSt.Audit.SinkErrorsTotal == 0 {
		t.Fatalf("best-effort degraded status mismatch: %+v", beSt)
	}
	assertBodyContains(t, failLog.String(), "audit sink write failed")
}

func assertFileContains(t *testing.T, path, want string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !strings.Contains(string(raw), want) {
		t.Fatalf("%s missing %q: %s", path, want, string(raw))
	}
}

func TestBackgroundMutatorsAuditAndStrictPauseGuard(t *testing.T) {
	t.Parallel()

	sink := &toggleAuditSink{name: "file"}
	var logBuf testutil.SyncBuffer

	srv := tests.StartServer(t,
		tests.WithAudit(snowycfg.AuditConfig{Level: "mutations", Mode: "strict", Sinks: []audit.Sink{sink}}),
		tests.WithLogOutput("info", "json", &logBuf),
	)

	appCtx := srv.App.Context(context.Background())
	svc := services.From(appCtx)

	assertSweeperStrictPauseAndRecover(t, appCtx, svc, sink, &logBuf)
	assertLifecycleStrictPauseAndRecover(t, appCtx, svc, sink, &logBuf)

	// 3) Backup Manager emits system_mutation audit events on create.
	if _, err := svc.Backups.Create(appCtx); err != nil {
		t.Fatalf("Backups.Create: %v", err)
	}

	events := sink.Events(t)
	sweepEv := mustFindAuditEvent(t, events, "Sweeper.UnlinkOrphans", audit.StageOutcome)
	if sweepEv.Category != audit.CategorySystemMutation || sweepEv.Actor.AuthType != audit.AuthTypeSystem || sweepEv.RunID == "" {
		t.Errorf("unexpected sweeper audit event: %+v", sweepEv)
	}
	lcIntent := mustFindAuditEvent(t, events, "Lifecycle.ExpireObject", audit.StageIntent)
	lcOutcome := mustFindAuditEvent(t, events, "Lifecycle.ExpireObject", audit.StageOutcome)
	if lcIntent.Bucket != "strict-lc-bucket" || lcIntent.Key != "old.txt" || lcIntent.RunID == "" ||
		lcOutcome.Bucket != "strict-lc-bucket" || lcOutcome.Key != "old.txt" || lcOutcome.RunID == "" {
		t.Errorf("unexpected lifecycle audit events: intent=%+v outcome=%+v", lcIntent, lcOutcome)
	}
	backupEv := mustFindAuditEvent(t, events, "Backup.Create", audit.StageOutcome)
	if backupEv.Category != audit.CategorySystemMutation || backupEv.RunID == "" || backupEv.BytesOut == 0 {
		t.Errorf("unexpected backup audit event: %+v", backupEv)
	}
}

func assertSweeperStrictPauseAndRecover(t *testing.T, ctx context.Context, svc *services.Services, sink *toggleAuditSink, logBuf *testutil.SyncBuffer) {
	t.Helper()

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

	sink.fail.Store(true)
	pausedReport, sweepErr := sweeper.Run(ctx)
	if !errors.Is(sweepErr, audit.ErrAllSinksFailed) || !pausedReport.PausedByAudit || pausedReport.TotalRemoved() != 0 {
		t.Fatalf("sweeper under strict outage: report=%+v err=%v", pausedReport, sweepErr)
	}
	if _, err := os.Stat(orphanPath); err != nil {
		t.Fatalf("orphan file must remain untouched while strict audit is failing: %v", err)
	}
	assertBodyContains(t, logBuf.String(), "pausing storage orphan sweep")

	sink.fail.Store(false)
	okReport, sweepErr := sweeper.Run(ctx)
	if sweepErr != nil || okReport.CASStagingFilesRemoved != 1 {
		t.Fatalf("sweeper after recovery: report=%+v err=%v", okReport, sweepErr)
	}
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("orphan file should be removed after recovery, stat err=%v", err)
	}
}

func assertLifecycleStrictPauseAndRecover(t *testing.T, ctx context.Context, svc *services.Services, sink *toggleAuditSink, logBuf *testutil.SyncBuffer) {
	t.Helper()

	if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "strict-lc-bucket",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	const lcJSON = `{"rules":[{"id":"expire-all","status":"Enabled","filter":{},"expiration":{"days":1}}]}`
	if err := svc.Store.PutBucketLifecycle(ctx, "strict-lc-bucket", lcJSON); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "strict-lc-bucket",
		Key:           "old.txt",
		ContentLength: 5,
		Body:          strings.NewReader("hello"),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	engine := &lifecycle.Engine{
		Store:  svc.Store,
		Now:    func() time.Time { return time.Now().UTC().Add(48 * time.Hour) },
		Audit:  svc.Audit,
		Logger: svc.Logger,
	}

	sink.fail.Store(true)
	lcResPaused, lcErr := engine.RunBucket(ctx, "strict-lc-bucket", lifecycle.RunOptions{})
	if !errors.Is(lcErr, audit.ErrAllSinksFailed) || lcResPaused.ExpiredObjects != 0 {
		t.Fatalf("lifecycle under strict outage: res=%+v err=%v", lcResPaused, lcErr)
	}
	if _, err := svc.Store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "strict-lc-bucket", Key: "old.txt"}); err != nil {
		t.Fatalf("object must remain intact while strict audit is failing: %v", err)
	}
	assertBodyContains(t, logBuf.String(), "pausing lifecycle expiration")

	sink.fail.Store(false)
	lcResOK, lcErr := engine.RunBucket(ctx, "strict-lc-bucket", lifecycle.RunOptions{})
	if lcErr != nil || lcResOK.ExpiredObjects != 1 {
		t.Fatalf("lifecycle after recovery: res=%+v err=%v", lcResOK, lcErr)
	}
}

func TestAuditWebhookSinkRoutingAndStatusRedaction(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cases := []struct {
		name      string
		logPath   string
		stdout    bool
		wantSinks []string
	}{
		{name: "webhook replaces default stdout", wantSinks: []string{"webhook"}},
		{name: "webhook plus explicit stdout", stdout: true, wantSinks: []string{"webhook", "stdout"}},
		{name: "file plus webhook plus stdout", logPath: "audit.jsonl", stdout: true, wantSinks: []string{"file", "webhook", "stdout"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var stdoutBuf testutil.SyncBuffer
			logPath := ""
			if tc.logPath != "" {
				logPath = filepath.Join(dir, tc.logPath)
			}
			srv := tests.StartServer(t,
				tests.WithDataDir(filepath.Join(dir, "data")),
				tests.WithAudit(snowycfg.AuditConfig{
					Level:         "control",
					Mode:          "best-effort",
					LogPath:       logPath,
					Stdout:        tc.stdout,
					StdoutWriter:  &stdoutBuf,
					WebhookURL:    ts.URL + "/secret-ingest-path",
					WebhookSecret: "super-secret-signing-key",
					WebhookToken:  "super-secret-bearer-token",
				}),
				tests.WithWebhooks([]string{"127.0.0.0/8", "::1/128"}, true),
			)

			stRec := tests.DoServerJSON(t, srv.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil).
				AssertStatus(t, http.StatusOK)
			assertNoSecretsLeaked(t, stRec.Body.String(), ts.URL, "secret-ingest-path", "super-secret-signing-key", "super-secret-bearer-token")
			var st statushandler.Response
			stRec.Decode(t, &st)
			if !slices.Equal(st.Audit.Sinks, tc.wantSinks) {
				t.Fatalf("status sinks = %v, want %v", st.Audit.Sinks, tc.wantSinks)
			}
		})
	}

	// Production server rejects http:// audit webhook URL without AllowHTTP.
	if _, err := tests.TryNewServer(t,
		tests.WithAudit(snowycfg.AuditConfig{Level: "mutations", WebhookURL: "http://hooks.example.com/audit"}),
	); err == nil {
		t.Fatal("expected server.New to reject http:// audit webhook URL in prod")
	}
}
