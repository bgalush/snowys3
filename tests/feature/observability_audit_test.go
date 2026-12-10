package feature_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/workflowtest"

	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
	"github.com/bgalush/snowys3/workflows"
)

func TestControlPlaneAuditResourceIdentityAndBackupCrossLink(t *testing.T) {
	t.Parallel()

	sink := &toggleSink{name: "memory"}
	var bootBuf bytes.Buffer
	secretKey, _ := newTestMasterKey(t)
	allowHTTP := true

	srv, err := tests.NewServer(t, t.Context(), server.Config{
		Storage:  snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: secretKey},
		Audit:    snowycfg.AuditConfig{Level: "mutations", Mode: "strict", Sinks: []audit.Sink{sink}},
		Telemetry: snowycfg.TelemetryConfig{
			WebhookAllowedCIDRs: []string{"127.0.0.0/8", "::1/128"},
			WebhookAllowHTTP:    &allowHTTP,
			Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
		BootstrapStderr: &bootBuf,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	adminToken, _ := bootstrapTestServerAdmin(t, srv, &bootBuf)

	// 1) Create user -> resource_type="user", resource_id=<username or id>.
	createUser := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/users", adminToken, nil, map[string]any{
		"username": "alice",
		"kind":     "human",
		"password": "AlicePassword123!",
		"role":     "member",
	})
	if createUser.Code != http.StatusCreated {
		t.Fatalf("create user = %d (%s)", createUser.Code, createUser.Body.String())
	}

	// 2) Create bucket -> resource_type="bucket", resource_id="res-bucket".
	createBucket := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name":         "res-bucket",
		"storage_type": "cas",
	})
	if createBucket.Code != http.StatusCreated {
		t.Fatalf("create bucket = %d (%s)", createBucket.Code, createBucket.Body.String())
	}

	// 3) Create S3 key -> resource_type="key", resource_id=<access_key_id>.
	createKey := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/keys", adminToken, nil, map[string]any{
		"user":   "alice",
		"name":   "ci-key",
		"grants": "inherit",
	})
	if createKey.Code != http.StatusCreated {
		t.Fatalf("create key = %d (%s)", createKey.Code, createKey.Body.String())
	}
	var keyResp struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
	}
	if err := json.Unmarshal(createKey.Body.Bytes(), &keyResp); err != nil {
		t.Fatalf("unmarshal key: %v", err)
	}

	// 4) Create token -> resource_type="token", resource_id=<id>.
	createTok := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/tokens", adminToken, nil, map[string]any{
		"name": "cli-tok",
	})
	if createTok.Code != http.StatusCreated {
		t.Fatalf("create token = %d (%s)", createTok.Code, createTok.Body.String())
	}

	// 5) Create webhook -> resource_type="webhook", resource_id=<name>.
	createHook := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/webhooks", adminToken, nil, map[string]any{
		"name": "ci-hook",
		"url":  "http://127.0.0.1:9999/hook",
	})
	if createHook.Code != http.StatusCreated {
		t.Fatalf("create webhook = %d (%s)", createHook.Code, createHook.Body.String())
	}

	// 6) Create backup with explicit X-Request-Id -> ControlPlane.CreateBackup & Backup.Create cross-linked!
	createBackup := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/backups", adminToken, map[string]string{
		"X-Request-Id": "backup-xlink-req-99",
	}, nil)
	if createBackup.Code != http.StatusCreated {
		t.Fatalf("create backup = %d (%s)", createBackup.Code, createBackup.Body.String())
	}
	var backupResp struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(createBackup.Body.Bytes(), &backupResp); err != nil {
		t.Fatalf("unmarshal backup: %v", err)
	}

	// Delete key to verify route-param resource extraction too.
	delKey := doAuditServerJSON(t, srv.Handler, http.MethodDelete, "/snowy/api/v1/keys/"+keyResp.Credential.AccessKeyID, adminToken, nil, nil)
	if delKey.Code != http.StatusNoContent {
		t.Fatalf("delete key = %d (%s)", delKey.Code, delKey.Body.String())
	}

	events := sink.Events(t)
	var (
		sawUserCreate, sawBucketCreate, sawKeyCreate, sawKeyDelete, sawTokenCreate, sawWebhookCreate bool
		cpBackupIntent, cpBackupEv, sysBackupIntent, sysBackupEv                                     audit.Event
	)
	for _, ev := range events {
		switch ev.Action {
		case "ControlPlane.CreateUser":
			if ev.ResourceType == "user" && ev.ResourceID != "" {
				sawUserCreate = true
			}
		case "ControlPlane.CreateBucket":
			if ev.ResourceType == "bucket" && ev.ResourceID == "res-bucket" {
				sawBucketCreate = true
			}
		case "ControlPlane.CreateKey":
			if ev.ResourceType == "key" && ev.ResourceID == keyResp.Credential.AccessKeyID {
				sawKeyCreate = true
			}
		case "ControlPlane.DeleteKey":
			if ev.ResourceType == "key" && ev.ResourceID == keyResp.Credential.AccessKeyID {
				sawKeyDelete = true
			}
		case "ControlPlane.CreateToken":
			if ev.ResourceType == "token" && ev.ResourceID != "" {
				sawTokenCreate = true
			}
		case "ControlPlane.CreateWebhook":
			if ev.ResourceType == "webhook" && ev.ResourceID != "" {
				sawWebhookCreate = true
			}
		case "ControlPlane.CreateBackup":
			if ev.Stage == audit.StageIntent {
				cpBackupIntent = ev
			}
			if ev.Stage == audit.StageOutcome {
				cpBackupEv = ev
			}
		case "Backup.Create":
			if ev.Stage == audit.StageIntent {
				sysBackupIntent = ev
			}
			if ev.Stage == audit.StageOutcome {
				sysBackupEv = ev
			}
		}
	}

	if !sawUserCreate || !sawBucketCreate || !sawKeyCreate || !sawKeyDelete || !sawTokenCreate || !sawWebhookCreate {
		t.Fatalf("missing resource_type/resource_id on control plane events: user=%v bucket=%v keyCreate=%v keyDel=%v token=%v webhook=%v",
			sawUserCreate, sawBucketCreate, sawKeyCreate, sawKeyDelete, sawTokenCreate, sawWebhookCreate)
	}
	if cpBackupIntent.Action == "" || cpBackupEv.Action == "" || sysBackupIntent.Action == "" || sysBackupEv.Action == "" {
		t.Fatalf("missing backup intent/outcome events: cpIntent=%+v cp=%+v sysIntent=%+v sys=%+v", cpBackupIntent, cpBackupEv, sysBackupIntent, sysBackupEv)
	}
	if cpBackupIntent.RequestID != "backup-xlink-req-99" || cpBackupEv.RequestID != "backup-xlink-req-99" ||
		sysBackupIntent.RequestID != "backup-xlink-req-99" || sysBackupEv.RequestID != "backup-xlink-req-99" {
		t.Fatalf("backup request_id mismatch: cpIntent=%q cp=%q sysIntent=%q sys=%q",
			cpBackupIntent.RequestID, cpBackupEv.RequestID, sysBackupIntent.RequestID, sysBackupEv.RequestID)
	}
	if cpBackupIntent.RunID == "" || cpBackupIntent.RunID != cpBackupEv.RunID ||
		cpBackupIntent.RunID != sysBackupIntent.RunID || cpBackupIntent.RunID != sysBackupEv.RunID {
		t.Fatalf("backup run_id cross-link mismatch: cpIntent=%q cp=%q sysIntent=%q sys=%q",
			cpBackupIntent.RunID, cpBackupEv.RunID, sysBackupIntent.RunID, sysBackupEv.RunID)
	}
	if cpBackupEv.ResourceType != "backup" || cpBackupEv.ResourceID != backupResp.Name ||
		sysBackupEv.ResourceType != "backup" || sysBackupEv.ResourceID != backupResp.Name {
		t.Fatalf("backup resource mismatch: cp=(%s,%s) sys=(%s,%s) want (backup,%s)",
			cpBackupEv.ResourceType, cpBackupEv.ResourceID, sysBackupEv.ResourceType, sysBackupEv.ResourceID, backupResp.Name)
	}
}

func TestDeclarativeBootstrapBackgroundMutatorsAndStrictIntents(t *testing.T) {
	t.Parallel()

	sink := &toggleSink{name: "memory"}
	var logBuf syncBuffer
	dataDir := t.TempDir()

	srv, err := tests.NewServer(t, t.Context(), server.Config{
		Storage: snowycfg.StorageConfig{DataDir: dataDir},
		Security: snowycfg.SecurityConfig{
			HashingRounds:          hash.MinRounds,
			BootstrapAdminUsername: "decl-admin",
			BootstrapAdminPassword: "DeclPassword123!",
		},
		Audit: snowycfg.AuditConfig{
			Level: "mutations",
			Mode:  "strict",
			Sinks: []audit.Sink{sink},
		},
		Telemetry: snowycfg.TelemetryConfig{
			LogLevel:  "info",
			LogFormat: "json",
			LogWriter: &logBuf,
		},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// 1) Declarative bootstrap emitted Bootstrap.DeclarativeAdmin system_mutation audit.
	var sawDeclarativeAudit bool
	for _, ev := range sink.Events(t) {
		if ev.Category == audit.CategorySystemMutation && ev.Action == "Bootstrap.DeclarativeAdmin" &&
			ev.Stage == audit.StageOutcome && ev.ResourceType == "user" && ev.ResourceID == "decl-admin" {
			sawDeclarativeAudit = true
		}
	}
	if !sawDeclarativeAudit {
		t.Fatalf("expected Bootstrap.DeclarativeAdmin audit event, got %+v", sink.Events(t))
	}

	// 1b) Restarting with declarative bootstrap on an already-initialized DB MUST NOT
	//     emit a dangling strict intent or fail boot even while strict audit sinks are down.
	if err := srv.Close(); err != nil {
		t.Fatalf("close initial declarative server: %v", err)
	}
	restartSink := &toggleSink{name: "memory"}
	restartSink.fail.Store(true)
	restartedSrv, err := tests.NewServer(t, t.Context(), server.Config{
		Storage: snowycfg.StorageConfig{DataDir: dataDir},
		Security: snowycfg.SecurityConfig{
			HashingRounds:          hash.MinRounds,
			BootstrapAdminUsername: "decl-admin",
			BootstrapAdminPassword: "DeclPassword123!",
		},
		Audit: snowycfg.AuditConfig{
			Level: "mutations",
			Mode:  "strict",
			Sinks: []audit.Sink{restartSink},
		},
		Telemetry: snowycfg.TelemetryConfig{
			LogLevel:  "info",
			LogFormat: "json",
			LogWriter: &logBuf,
		},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("restarted server.New with declarative bootstrap under failing strict sink: %v", err)
	}
	if got := len(restartSink.Events(t)); got != 0 {
		_ = restartedSrv.Close()
		t.Fatalf("expected 0 audit events on already-initialized restart, got %d", got)
	}
	// Re-open healthy sink on restartedSrv for the remaining checks in this test.
	srv = restartedSrv
	t.Cleanup(func() { _ = srv.Close() })
	sink = restartSink
	sink.fail.Store(false)
	appCtx := srv.App.Context(context.Background())
	svc := services.From(appCtx)
	if err := (jobs.ReapExpiredMultipartUploads{}).Handle(appCtx); err != nil {
		t.Fatalf("ReapExpiredMultipartUploads.Handle: %v", err)
	}
	if err := (jobs.ReapExpiredS3Credentials{}).Handle(appCtx); err != nil {
		t.Fatalf("ReapExpiredS3Credentials.Handle: %v", err)
	}

	// Run ScanBucketWorkflow synchronously via workflowtest with the strict audit dispatcher wired.
	wfClient := tests.New(t)
	wfSvc := services.From(wfClient.Context())
	wfSvc.Audit = svc.Audit
	wfBkt, err := wfSvc.Store.CreateBucket(wfClient.Context(), storage.CreateBucketInput{
		Name:        "scan-audit-bkt",
		StorageType: storage.StorageFiletree,
	})
	if err != nil {
		t.Fatalf("CreateBucket(filetree): %v", err)
	}
	run := workflowtest.Start(wfClient, workflows.ScanBucketWorkflow{
		BucketID:   wfBkt.ID,
		BucketName: wfBkt.Name,
		Prune:      true,
	})
	run.AssertCompleted()
	runID := run.ID()
	if runID == "" {
		t.Fatal("expected non-empty workflow run ID")
	}

	var sawReapMP, sawReapCred, sawScanIntent, sawScanOutcome bool
	for _, ev := range sink.Events(t) {
		if ev.Category != audit.CategorySystemMutation {
			continue
		}
		switch ev.Action {
		case "Storage.ReapMultipartUploads":
			if ev.Stage == audit.StageOutcome {
				sawReapMP = true
			}
		case "Auth.ReapExpiredCredentials":
			if ev.Stage == audit.StageOutcome {
				sawReapCred = true
			}
		case "Filetree.ScanBucket":
			if ev.Bucket == "scan-audit-bkt" && ev.RunID == string(runID) {
				if ev.Stage == audit.StageIntent {
					sawScanIntent = true
				}
				if ev.Stage == audit.StageOutcome {
					sawScanOutcome = true
				}
			}
		}
	}
	if !sawReapMP || !sawReapCred || !sawScanIntent || !sawScanOutcome {
		t.Fatalf("missing background mutator audits: reapMP=%v reapCred=%v scanIntent=%v scanOutcome=%v",
			sawReapMP, sawReapCred, sawScanIntent, sawScanOutcome)
	}

	// 3) Strict-mode pre-execution EmitIntent checks for Backups, Scrubber, Watcher, and Restore.
	// Create one valid backup first so Restore has a real archive to test against.
	backupInfo, err := svc.Backups.Create(appCtx)
	if err != nil {
		t.Fatalf("initial Backups.Create: %v", err)
	}
	backupPath := filepath.Join(svc.Dirs.BackupDir, backupInfo.Name)

	// Now fail the audit sink: all strict-mode background/offline mutators MUST abort pre-execution!
	sink.fail.Store(true)

	if _, err := svc.Backups.Create(appCtx); !errors.Is(err, audit.ErrAllSinksFailed) {
		t.Fatalf("strict Backups.Create under audit outage err = %v, want ErrAllSinksFailed", err)
	}

	scrubber := maintenance.NewScrubber(maintenance.ScrubberConfig{
		CAS:     svc.CAS,
		Metrics: svc.Metrics,
		Audit:   svc.Audit,
		Logger:  svc.Logger,
	})
	if _, err := scrubber.Run(appCtx); !errors.Is(err, audit.ErrAllSinksFailed) {
		t.Fatalf("strict Scrubber.Run under audit outage err = %v, want ErrAllSinksFailed", err)
	}

	if err := (jobs.ReapExpiredMultipartUploads{}).Handle(appCtx); !errors.Is(err, audit.ErrAllSinksFailed) {
		t.Fatalf("strict ReapExpiredMultipartUploads under audit outage err = %v, want ErrAllSinksFailed", err)
	}
	if err := (jobs.ReapExpiredS3Credentials{}).Handle(appCtx); !errors.Is(err, audit.ErrAllSinksFailed) {
		t.Fatalf("strict ReapExpiredS3Credentials under audit outage err = %v, want ErrAllSinksFailed", err)
	}

	// Watcher strict intent: verify watch.New with strict failing audit constructs cleanly.
	watcher, err := watch.New(watch.Config{
		Spec:       watch.Spec{Enabled: true, All: true},
		Dirs:       svc.Dirs,
		Store:      svc.Store,
		Reconciler: noopWatchReconciler{},
		Audit:      svc.Audit,
		Logger:     svc.Logger,
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	defer func() { _ = watcher.Close() }()

	// Restore strict intent: must abort with ErrAllSinksFailed before touching target DB.
	restoreAudit, err := audit.NewDispatcher(audit.Config{
		Level:  audit.LevelMutations,
		Mode:   audit.ModeStrict,
		Sinks:  []audit.Sink{sink},
		Logger: svc.Logger,
	})
	if err != nil {
		t.Fatalf("audit.NewDispatcher(restore strict): %v", err)
	}
	defer func() { _ = restoreAudit.Close() }()

	restoreDirs := svc.Dirs
	restoreDirs.DBDir = t.TempDir()
	if _, err := restore.Run(context.Background(), restore.Options{
		SnapshotFile: backupPath,
		Dirs:         restoreDirs,
		Audit:        restoreAudit,
		Logger:       svc.Logger,
	}); !errors.Is(err, audit.ErrAllSinksFailed) {
		t.Fatalf("strict restore.Run under audit outage err = %v, want ErrAllSinksFailed", err)
	}
}

func TestS3PostObjectOptionsAndMalformedRequestAuditing(t *testing.T) {
	t.Parallel()

	sink := &toggleSink{name: "memory"}
	var bootBuf bytes.Buffer
	secretKey, _ := newTestMasterKey(t)

	srv, err := tests.NewServer(t, t.Context(), server.Config{
		Storage:  snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: secretKey},
		Audit:    snowycfg.AuditConfig{Level: "all", Mode: "strict", Sinks: []audit.Sink{sink}},
		Telemetry: snowycfg.TelemetryConfig{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
		BootstrapStderr: &bootBuf,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	adminToken, _ := bootstrapTestServerAdmin(t, srv, &bootBuf)

	// Create bucket & S3 credential for admin.
	if rec := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name":         "post-audit-bkt",
		"storage_type": "cas",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create bucket = %d (%s)", rec.Code, rec.Body.String())
	}
	keyRec := doAuditServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/keys", adminToken, nil, map[string]any{
		"name":   "post-key",
		"grants": "inherit",
	})
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create key = %d (%s)", keyRec.Code, keyRec.Body.String())
	}
	var createdKey struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	if err := json.Unmarshal(keyRec.Body.Bytes(), &createdKey); err != nil {
		t.Fatalf("unmarshal key: %v", err)
	}

	// 1) OPTIONS preflight & malformed/unrouted S3 request audited at --audit-level=all.
	optReq := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:9000/post-audit-bkt/file.txt", nil)
	optReq.Header.Set("Origin", "https://app.example.com")
	optReq.Header.Set("Access-Control-Request-Method", "GET")
	optRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(optRec, optReq)

	badMethodReq := httptest.NewRequest(http.MethodPatch, "http://127.0.0.1:9000/post-audit-bkt/file.txt", nil)
	badMethodRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(badMethodRec, badMethodReq)

	// 2) POST /{bucket} with invalid signature emits S3Authenticate failure.
	badPostReq := buildSignedPostRequest(t, "post-audit-bkt", "bad-sig.txt", "hello", createdKey.Credential.AccessKeyID, "WRONG-SECRET-KEY")
	badPostRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(badPostRec, badPostReq)
	if badPostRec.Code != http.StatusForbidden {
		t.Fatalf("bad sig POST = %d, want 403 (%s)", badPostRec.Code, badPostRec.Body.String())
	}

	// 3) Valid POST /{bucket} under strict mode emits StageIntent with resolved actor AND key BEFORE PutObject.
	okPostReq := buildSignedPostRequest(t, "post-audit-bkt", "uploads/hello.txt", "hello-post", createdKey.Credential.AccessKeyID, createdKey.SecretAccessKey)
	okPostRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(okPostRec, okPostReq)
	if okPostRec.Code != http.StatusNoContent && okPostRec.Code != http.StatusOK {
		t.Fatalf("valid POST = %d (%s)", okPostRec.Code, okPostRec.Body.String())
	}

	// 4) Valid POST /{bucket} while audit sink is failing MUST abort pre-commit with 503 and NOT store object.
	sink.fail.Store(true)
	blockedPostReq := buildSignedPostRequest(t, "post-audit-bkt", "uploads/blocked.txt", "blocked", createdKey.Credential.AccessKeyID, createdKey.SecretAccessKey)
	blockedPostRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(blockedPostRec, blockedPostReq)
	if blockedPostRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict failing POST = %d, want 503 (%s)", blockedPostRec.Code, blockedPostRec.Body.String())
	}
	sink.fail.Store(false)

	// Verify blocked object was never persisted.
	appCtx := srv.App.Context(context.Background())
	cnt, err := db.Table("objects").WhereEq("key", "uploads/blocked.txt").Count(appCtx)
	if err != nil || cnt != 0 {
		t.Fatalf("blocked POST object persisted count=(%d, %v), want (0, nil)", cnt, err)
	}

	var sawOptions, sawMalformed, sawBadPostAuth, sawPostIntentResolved bool
	for _, ev := range sink.Events(t) {
		switch ev.Action {
		case "Options":
			if ev.Bucket == "post-audit-bkt" {
				sawOptions = true
			}
		case "S3Request":
			if ev.StatusCode == http.StatusMethodNotAllowed || ev.StatusCode == http.StatusNotImplemented || ev.StatusCode == http.StatusBadRequest {
				sawMalformed = true
			}
		case "S3Authenticate":
			if audit.ClassifyOutcome(ev) == audit.OutcomeDenied {
				sawBadPostAuth = true
			}
		case "PostObject":
			if ev.Stage == audit.StageIntent &&
				ev.Key == "uploads/hello.txt" &&
				ev.Actor.AccessKeyID == createdKey.Credential.AccessKeyID &&
				ev.Actor.AuthType == audit.AuthTypeSigV4 {
				sawPostIntentResolved = true
			}
		}
	}
	if !sawOptions || !sawMalformed || !sawBadPostAuth || !sawPostIntentResolved {
		t.Fatalf("missing S3 audit coverage: options=%v malformed=%v badPostAuth=%v postIntentResolved=%v",
			sawOptions, sawMalformed, sawBadPostAuth, sawPostIntentResolved)
	}
}

func TestNotificationDispatcherPropagatesRequestIDAndLogsTargetExhaustion(t *testing.T) {
	t.Parallel()

	var logBuf syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	whClient := webhook.NewClient(webhook.ClientConfig{
		AllowHTTP: true,
	})
	defer whClient.CloseIdleConnections()

	disp := notifications.NewDispatcher(notifications.Config{
		Client:   whClient,
		Logger:   logger,
		Backoffs: []time.Duration{time.Millisecond, time.Millisecond},
		Resolver: notifications.TargetResolverFunc(func(_ context.Context, _ string) (notifications.ResolvedTarget, bool, error) {
			return notifications.ResolvedTarget{}, false, errors.New("simulated sqlite busy")
		}),
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = disp.Close(ctx)
	}()

	notifCfgJSON, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{
			{
				ID:         "rule-1",
				TargetName: "hook-target",
				Events:     []string{"s3:ObjectCreated:*"},
			},
		},
	})
	if err != nil {
		t.Fatalf("EncodeNotificationConfigJSON: %v", err)
	}

	disp.Emit(storage.Bucket{
		Name:               "notif-bkt",
		NotificationConfig: notifCfgJSON,
	}, notifications.Event{
		EventName: "s3:ObjectCreated:Put",
		Bucket:    "notif-bkt",
		ObjectKey: "doc.txt",
		RequestID: "s3-notif-req-77",
	})

	// Wait briefly for the dispatcher worker to exhaust target resolution retries.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logBuf.String(), "bucket event notification target resolution exhausted") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	out := logBuf.String()
	if !strings.Contains(out, "bucket event notification target resolution exhausted") {
		t.Fatalf("expected target exhaustion warning log, got:\n%s", out)
	}
	if !strings.Contains(out, `"request_id":"s3-notif-req-77"`) {
		t.Fatalf("expected request_id propagated to notification logs, got:\n%s", out)
	}
}

type noopWatchReconciler struct{}

func (noopWatchReconciler) CatchUpScan(context.Context, storage.Bucket) error         { return nil }
func (noopWatchReconciler) SyncFile(context.Context, storage.Bucket, string) error    { return nil }
func (noopWatchReconciler) PrunePath(context.Context, storage.Bucket, string) error   { return nil }
func (noopWatchReconciler) MarkDirtyAndCatchUp(context.Context, storage.Bucket) error { return nil }

func buildSignedPostRequest(t *testing.T, bucket, key, content, accessKey, secretKey string) *http.Request {
	t.Helper()

	now := time.Now().UTC()
	dateStamp := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	region := "us-east-1"
	credential := fmt.Sprintf("%s/%s/%s/s3/aws4_request", accessKey, dateStamp, region)
	expiration := now.Add(15 * time.Minute).Format("2006-01-02T15:04:05Z")

	policyDoc := fmt.Sprintf(`{"expiration":%q,"conditions":[{"bucket":%q},{"key":%q},{"x-amz-algorithm":"AWS4-HMAC-SHA256"},{"x-amz-credential":%q},{"x-amz-date":%q}]}`,
		expiration, bucket, key, credential, amzDate)
	policyB64 := base64.StdEncoding.EncodeToString([]byte(policyDoc))

	hmacSHA := func(k []byte, data string) []byte {
		mac := hmac.New(sha256.New, k)
		_, _ = mac.Write([]byte(data))
		return mac.Sum(nil)
	}
	kDate := hmacSHA([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA(kDate, region)
	kService := hmacSHA(kRegion, "s3")
	kSigning := hmacSHA(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA(kSigning, policyB64))

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, kv := range [][2]string{
		{"key", key},
		{"policy", policyB64},
		{"x-amz-algorithm", "AWS4-HMAC-SHA256"},
		{"x-amz-credential", credential},
		{"x-amz-date", amzDate},
		{"x-amz-signature", signature},
	} {
		if err := mw.WriteField(kv[0], kv[1]); err != nil {
			t.Fatalf("WriteField %s: %v", kv[0], err)
		}
	}
	fw, err := mw.CreateFormFile("file", "upload.txt")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := io.WriteString(fw, content); err != nil {
		t.Fatalf("write form file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9000/"+bucket, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}
