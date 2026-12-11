package feature_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/workflowtest"

	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
	"github.com/bgalush/snowys3/workflows"
)

func TestControlPlaneAuditResourceIdentityAndBackupCrossLink(t *testing.T) {
	t.Parallel()

	secretKey, _ := newTestMasterKey(t)
	srv, sink, adminToken := startAuditTestServer(t, audit.LevelMutations, audit.ModeStrict,
		tests.WithMasterKey(secretKey),
		tests.WithWebhooks([]string{"127.0.0.0/8", "::1/128"}, true),
	)

	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/users", adminToken, nil, map[string]any{
		"username": "alice", "kind": "human", "password": "AlicePassword123!", "role": "member",
	}).AssertStatus(t, http.StatusCreated)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name": "res-bucket", "storage_type": "cas",
	}).AssertStatus(t, http.StatusCreated)

	var keyResp struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/keys", adminToken, nil, map[string]any{
		"user": "alice", "name": "ci-key", "grants": "inherit",
	}).AssertStatus(t, http.StatusCreated).Decode(t, &keyResp)

	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/tokens", adminToken, nil, map[string]any{
		"name": "cli-tok",
	}).AssertStatus(t, http.StatusCreated)
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/webhooks", adminToken, nil, map[string]any{
		"name": "ci-hook", "url": "http://127.0.0.1:9999/hook",
	}).AssertStatus(t, http.StatusCreated)

	var backupResp struct {
		Name string `json:"name"`
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/backups", adminToken, map[string]string{
		"X-Request-Id": "backup-xlink-req-99",
	}, nil).AssertStatus(t, http.StatusCreated).Decode(t, &backupResp)

	tests.DoServerJSON(t, srv.Handler, http.MethodDelete, "/snowy/api/v1/keys/"+keyResp.Credential.AccessKeyID, adminToken, nil, nil).
		AssertStatus(t, http.StatusNoContent)

	events := sink.Events(t)
	for _, want := range []struct {
		action, resType, resID string
	}{
		{"ControlPlane.CreateUser", "user", ""},
		{"ControlPlane.CreateBucket", "bucket", "res-bucket"},
		{"ControlPlane.CreateKey", "key", keyResp.Credential.AccessKeyID},
		{"ControlPlane.DeleteKey", "key", keyResp.Credential.AccessKeyID},
		{"ControlPlane.CreateToken", "token", ""},
		{"ControlPlane.CreateWebhook", "webhook", ""},
	} {
		ev := mustFindAuditEvent(t, events, want.action, audit.StageOutcome)
		if ev.ResourceType != want.resType || ev.ResourceID == "" || (want.resID != "" && ev.ResourceID != want.resID) {
			t.Errorf("%s resource = (%q, %q), want (%q, %q)", want.action, ev.ResourceType, ev.ResourceID, want.resType, want.resID)
		}
	}

	assertBackupAuditCrossLink(t, events, "backup-xlink-req-99", backupResp.Name)
}

func assertBackupAuditCrossLink(t *testing.T, events []audit.Event, wantReqID, wantBackupName string) {
	t.Helper()
	cpIntent := mustFindAuditEvent(t, events, "ControlPlane.CreateBackup", audit.StageIntent)
	cpOutcome := mustFindAuditEvent(t, events, "ControlPlane.CreateBackup", audit.StageOutcome)
	sysIntent := mustFindAuditEvent(t, events, "Backup.Create", audit.StageIntent)
	sysOutcome := mustFindAuditEvent(t, events, "Backup.Create", audit.StageOutcome)

	for _, ev := range []audit.Event{cpIntent, cpOutcome, sysIntent, sysOutcome} {
		if ev.RequestID != wantReqID {
			t.Fatalf("%s/%s request_id = %q, want %q", ev.Action, ev.Stage, ev.RequestID, wantReqID)
		}
		if cpIntent.RunID == "" || ev.RunID != cpIntent.RunID {
			t.Fatalf("%s/%s run_id = %q, want shared %q", ev.Action, ev.Stage, ev.RunID, cpIntent.RunID)
		}
	}
	for _, ev := range []audit.Event{cpOutcome, sysOutcome} {
		if ev.ResourceType != "backup" || ev.ResourceID != wantBackupName {
			t.Fatalf("%s resource = (%q, %q), want (backup, %q)", ev.Action, ev.ResourceType, ev.ResourceID, wantBackupName)
		}
	}
}

func TestDeclarativeBootstrapAuditAndIdempotentRestart(t *testing.T) {
	t.Parallel()

	sink := &toggleAuditSink{name: "memory"}
	var logBuf testutil.SyncBuffer
	dataDir := t.TempDir()

	srv := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithBootstrapAdmin("decl-admin", "DeclPassword123!"),
		tests.WithAudit(snowycfg.AuditConfig{Level: "mutations", Mode: "strict", Sinks: []audit.Sink{sink}}),
		tests.WithLogOutput("info", "json", &logBuf),
	)

	ev := mustFindAuditEvent(t, sink.Events(t), "Bootstrap.DeclarativeAdmin", audit.StageOutcome)
	if ev.Category != audit.CategorySystemMutation || ev.ResourceType != "user" || ev.ResourceID != "decl-admin" {
		t.Fatalf("unexpected declarative bootstrap audit event: %+v", ev)
	}

	// Restarting with declarative bootstrap on an already-initialized DB MUST NOT
	// emit a dangling strict intent or fail boot even while strict audit sinks are down.
	if err := srv.Close(); err != nil {
		t.Fatalf("close initial declarative server: %v", err)
	}
	restartSink := &toggleAuditSink{name: "memory"}
	restartSink.fail.Store(true)
	restarted := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithBootstrapAdmin("decl-admin", "DeclPassword123!"),
		tests.WithAudit(snowycfg.AuditConfig{Level: "mutations", Mode: "strict", Sinks: []audit.Sink{restartSink}}),
		tests.WithLogOutput("info", "json", &logBuf),
	)
	_ = restarted
	if got := len(restartSink.Events(t)); got != 0 {
		t.Fatalf("expected 0 audit events on already-initialized restart, got %d", got)
	}
}

func TestBackgroundMutatorsStrictIntents(t *testing.T) {
	t.Parallel()

	sink := &toggleAuditSink{name: "memory"}
	var logBuf testutil.SyncBuffer
	srv := tests.StartServer(t,
		tests.WithAudit(snowycfg.AuditConfig{Level: "mutations", Mode: "strict", Sinks: []audit.Sink{sink}}),
		tests.WithLogOutput("info", "json", &logBuf),
	)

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
	runID := string(run.ID())
	if runID == "" {
		t.Fatal("expected non-empty workflow run ID")
	}

	events := sink.Events(t)
	for _, action := range []string{"Storage.ReapMultipartUploads", "Auth.ReapExpiredCredentials"} {
		ev := mustFindAuditEvent(t, events, action, audit.StageOutcome)
		if ev.Category != audit.CategorySystemMutation {
			t.Errorf("%s category = %q, want system_mutation", action, ev.Category)
		}
	}
	for _, stage := range []audit.Stage{audit.StageIntent, audit.StageOutcome} {
		ev := mustFindAuditEvent(t, events, "Filetree.ScanBucket", stage)
		if ev.Category != audit.CategorySystemMutation || ev.Bucket != "scan-audit-bkt" || ev.RunID != runID {
			t.Errorf("Filetree.ScanBucket/%s mismatch: %+v (want run_id=%s)", stage, ev, runID)
		}
	}

	// Create one valid snapshot archive for the strict restore check, then fail the audit sink.
	backupInfo, err := svc.Backups.Create(appCtx)
	if err != nil {
		t.Fatalf("initial Backups.Create: %v", err)
	}
	backupPath := filepath.Join(svc.Dirs.BackupDir, backupInfo.Name)

	sink.fail.Store(true)
	scrubber := maintenance.NewScrubber(maintenance.ScrubberConfig{
		CAS: svc.CAS, Metrics: svc.Metrics, Audit: svc.Audit, Logger: svc.Logger,
	})
	restoreDirs := svc.Dirs
	restoreDirs.DBDir = t.TempDir()

	strictMutators := []struct {
		name string
		run  func() error
	}{
		{"Scrubber.Run", func() error { _, err := scrubber.Run(appCtx); return err }},
		{"ReapExpiredMultipartUploads", func() error { return (jobs.ReapExpiredMultipartUploads{}).Handle(appCtx) }},
		{"ReapExpiredS3Credentials", func() error { return (jobs.ReapExpiredS3Credentials{}).Handle(appCtx) }},
		{"restore.Run", func() error {
			_, err := restore.Run(context.Background(), restore.Options{
				SnapshotFile: backupPath, Dirs: restoreDirs, Audit: svc.Audit, Logger: svc.Logger,
			})
			return err
		}},
	}
	for _, m := range strictMutators {
		if err := m.run(); !errors.Is(err, audit.ErrAllSinksFailed) {
			t.Fatalf("strict %s under audit outage err = %v, want ErrAllSinksFailed", m.name, err)
		}
	}
}

func TestS3PostObjectOptionsAndMalformedRequestAuditing(t *testing.T) {
	t.Parallel()

	secretKey, _ := newTestMasterKey(t)
	srv, sink, adminToken := startAuditTestServer(t, audit.LevelAll, audit.ModeStrict,
		tests.WithMasterKey(secretKey),
	)

	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/buckets", adminToken, nil, map[string]any{
		"name": "post-audit-bkt", "storage_type": "cas",
	}).AssertStatus(t, http.StatusCreated)

	var createdKey struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/keys", adminToken, nil, map[string]any{
		"name": "post-key", "grants": "inherit",
	}).AssertStatus(t, http.StatusCreated).Decode(t, &createdKey)

	// 1) OPTIONS preflight & malformed/unrouted S3 request audited at --audit-level=all.
	optReq := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:9000/post-audit-bkt/file.txt", nil)
	optReq.Header.Set("Origin", "https://app.example.com")
	optReq.Header.Set("Access-Control-Request-Method", "GET")
	srv.Handler.ServeHTTP(httptest.NewRecorder(), optReq)

	badMethodReq := httptest.NewRequest(http.MethodPatch, "http://127.0.0.1:9000/post-audit-bkt/file.txt", nil)
	srv.Handler.ServeHTTP(httptest.NewRecorder(), badMethodReq)

	// 2) POST /{bucket} with invalid signature emits S3Authenticate failure.
	badPostRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(badPostRec, buildSignedPostRequest(t, "post-audit-bkt", "bad-sig.txt", "hello", createdKey.Credential.AccessKeyID, "WRONG-SECRET-KEY"))
	if badPostRec.Code != http.StatusForbidden {
		t.Fatalf("bad sig POST = %d, want 403 (%s)", badPostRec.Code, badPostRec.Body.String())
	}

	// 3) Valid POST /{bucket} under strict mode emits StageIntent with resolved actor AND key BEFORE PutObject.
	okPostRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(okPostRec, buildSignedPostRequest(t, "post-audit-bkt", "uploads/hello.txt", "hello-post", createdKey.Credential.AccessKeyID, createdKey.SecretAccessKey))
	if okPostRec.Code != http.StatusNoContent && okPostRec.Code != http.StatusOK {
		t.Fatalf("valid POST = %d (%s)", okPostRec.Code, okPostRec.Body.String())
	}

	// 4) Valid POST /{bucket} while audit sink is failing MUST abort pre-commit with 503 and NOT store object.
	sink.fail.Store(true)
	blockedPostRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(blockedPostRec, buildSignedPostRequest(t, "post-audit-bkt", "uploads/blocked.txt", "blocked", createdKey.Credential.AccessKeyID, createdKey.SecretAccessKey))
	sink.fail.Store(false)
	if blockedPostRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict failing POST = %d, want 503 (%s)", blockedPostRec.Code, blockedPostRec.Body.String())
	}

	cnt, err := db.Table("objects").WhereEq("key", "uploads/blocked.txt").Count(srv.App.Context(context.Background()))
	if err != nil || cnt != 0 {
		t.Fatalf("blocked POST object persisted count=(%d, %v), want (0, nil)", cnt, err)
	}

	assertS3PostAuditEvents(t, sink.Events(t), createdKey.Credential.AccessKeyID)
}

func assertS3PostAuditEvents(t *testing.T, events []audit.Event, accessKeyID string) {
	t.Helper()
	optEv := mustFindAuditEvent(t, events, "Options", "")
	if optEv.Bucket != "post-audit-bkt" {
		t.Errorf("Options bucket = %q, want post-audit-bkt", optEv.Bucket)
	}
	malEv := mustFindAuditEvent(t, events, "S3Request", "")
	if malEv.StatusCode != http.StatusMethodNotAllowed && malEv.StatusCode != http.StatusNotImplemented && malEv.StatusCode != http.StatusBadRequest {
		t.Errorf("S3Request status = %d, want 405/501/400", malEv.StatusCode)
	}
	authEv := mustFindAuditEvent(t, events, "S3Authenticate", "")
	if audit.ClassifyOutcome(authEv) != audit.OutcomeDenied {
		t.Errorf("S3Authenticate outcome = %q, want denied", audit.ClassifyOutcome(authEv))
	}
	postEv := mustFindAuditEvent(t, events, "PostObject", audit.StageIntent)
	if postEv.Key != "uploads/hello.txt" || postEv.Actor.AccessKeyID != accessKeyID || postEv.Actor.AuthType != audit.AuthTypeSigV4 {
		t.Errorf("PostObject intent mismatch: %+v", postEv)
	}
}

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
