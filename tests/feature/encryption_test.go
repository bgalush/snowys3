package feature_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/database/factories"
	statushandler "github.com/bgalush/snowys3/handlers/status"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func randomMasterKeyB64(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(b)
}

func TestEncryptionRotateAPIRBACAndUnkeyedRejection(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rot-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "rot-auditor" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "rot-member" })

	// Unauthenticated -> 401.
	client.PostJSON("/snowy/api/v1/encryption/rotate", nil).
		AssertStatus(http.StatusUnauthorized)

	// Non-admin callers -> 403.
	client.ActingAs(&member).PostJSON("/snowy/api/v1/encryption/rotate", nil).
		AssertStatus(http.StatusForbidden)
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/encryption/rotate", nil).
		AssertStatus(http.StatusForbidden)

	// Admin on unkeyed/ephemeral server -> 422 Unprocessable Entity.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/encryption/rotate", nil).
		AssertStatus(http.StatusUnprocessableEntity)
}

func doEncServerJSON(t *testing.T, srv *server.Server, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
	req.Host = "127.0.0.1"
	req.Header.Set("Accept", "application/json")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

func TestEncryptionRotateAPIZeroDowntimeAndRewrapLifecycle(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	key1 := randomMasterKeyB64(t)
	key2 := randomMasterKeyB64(t)

	// Phase 1: Boot with key1, create admin token, encrypted S3 credential, and SSE-S3 object.
	srv1, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: key1, BootstrapAdminUsername: "rotadmin", BootstrapAdminPassword: "rotadmin-password-123"}})
	if err != nil {
		t.Fatalf("server.New(key1): %v", err)
	}

	ctx1 := srv1.App.Context(t.Context())
	svc1 := services.From(ctx1)
	if _, err := svc1.Store.CreateBucket(ctx1, storage.CreateBucketInput{
		Name:        "vault",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := svc1.Store.PutBucketEncryption(ctx1, "vault", "AES256"); err != nil {
		t.Fatalf("PutBucketEncryption: %v", err)
	}
	if _, err := svc1.Store.PutObject(ctx1, storage.PutObjectInput{
		Bucket:        "vault",
		Key:           "secret-1.txt",
		ContentLength: int64(len("classified-v1")),
		Body:          strings.NewReader("classified-v1"),
	}); err != nil {
		t.Fatalf("PutObject(key1): %v", err)
	}

	loginRec := doEncServerJSON(t, srv1, http.MethodPost, "/snowy/api/v1/login", "", `{"username":"rotadmin","password":"rotadmin-password-123"}`)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("POST /login = %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil || loginResp.Token == "" {
		t.Fatalf("decode login resp: err=%v body=%s", err, loginRec.Body.String())
	}
	adminToken := loginResp.Token

	// Create an S3 key encrypted under key1 via Control-Plane API.
	keyRec1 := doEncServerJSON(t, srv1, http.MethodPost, "/snowy/api/v1/keys", adminToken, `{"name":"key-v1","grants":"inherit"}`)
	if keyRec1.Code != http.StatusCreated {
		t.Fatalf("POST /keys (key1) = %d %s", keyRec1.Code, keyRec1.Body.String())
	}
	var cred1 struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	if err := json.Unmarshal(keyRec1.Body.Bytes(), &cred1); err != nil {
		t.Fatalf("decode key1 resp: %v", err)
	}
	if cred1.Credential.AccessKeyID == "" || cred1.SecretAccessKey == "" {
		t.Fatalf("empty cred1 in resp: %s", keyRec1.Body.String())
	}

	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}

	// Phase 2: Restart with key2 + previous=[key1]; verify zero-downtime read + rotate re-wrap.
	srv2, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: key2, PreviousSecretKeys: []string{key1}}})
	if err != nil {
		t.Fatalf("server.New(key2+key1): %v", err)
	}

	ctx2 := srv2.App.Context(t.Context())
	svc2 := services.From(ctx2)

	// Existing SSE-S3 object written under key1 is transparently readable before rotation.
	got1, err := svc2.Store.GetObject(ctx2, storage.GetObjectInput{Bucket: "vault", Key: "secret-1.txt"})
	if err != nil {
		t.Fatalf("GetObject before rotation: %v", err)
	}
	_ = got1.Body.Close()

	// Write a second SSE-S3 object and a second S3 key under key2.
	if _, err := svc2.Store.PutObject(ctx2, storage.PutObjectInput{
		Bucket:        "vault",
		Key:           "secret-2.txt",
		ContentLength: int64(len("classified-v2")),
		Body:          strings.NewReader("classified-v2"),
	}); err != nil {
		t.Fatalf("PutObject(key2): %v", err)
	}
	keyRec2 := doEncServerJSON(t, srv2, http.MethodPost, "/snowy/api/v1/keys", adminToken, `{"name":"key-v2","grants":"inherit"}`)
	if keyRec2.Code != http.StatusCreated {
		t.Fatalf("POST /keys (key2) = %d %s", keyRec2.Code, keyRec2.Body.String())
	}

	// Invoke POST /snowy/api/v1/encryption/rotate as admin.
	rotRec1 := doEncServerJSON(t, srv2, http.MethodPost, "/snowy/api/v1/encryption/rotate", adminToken, "")
	if rotRec1.Code != http.StatusOK {
		t.Fatalf("POST /encryption/rotate = %d %s, want 200", rotRec1.Code, rotRec1.Body.String())
	}
	var rotRes1 struct {
		RewrappedBlobs       int64 `json:"rewrapped_blobs"`
		RewrappedCredentials int64 `json:"rewrapped_credentials"`
		SkippedCurrent       int64 `json:"skipped_current"`
	}
	if err := json.Unmarshal(rotRec1.Body.Bytes(), &rotRes1); err != nil {
		t.Fatalf("decode rotate resp: %v", err)
	}
	if rotRes1.RewrappedBlobs != 1 || rotRes1.RewrappedCredentials != 1 || rotRes1.SkippedCurrent != 2 {
		t.Fatalf("first rotate = %+v, want {RewrappedBlobs:1 RewrappedCredentials:1 SkippedCurrent:2}", rotRes1)
	}

	// Second rotate is idempotent.
	rotRec2 := doEncServerJSON(t, srv2, http.MethodPost, "/snowy/api/v1/encryption/rotate", adminToken, "")
	if rotRec2.Code != http.StatusOK {
		t.Fatalf("second POST /encryption/rotate = %d %s, want 200", rotRec2.Code, rotRec2.Body.String())
	}
	var rotRes2 struct {
		RewrappedBlobs       int64 `json:"rewrapped_blobs"`
		RewrappedCredentials int64 `json:"rewrapped_credentials"`
		SkippedCurrent       int64 `json:"skipped_current"`
	}
	if err := json.Unmarshal(rotRec2.Body.Bytes(), &rotRes2); err != nil {
		t.Fatalf("decode rotate2 resp: %v", err)
	}
	if rotRes2.RewrappedBlobs != 0 || rotRes2.RewrappedCredentials != 0 || rotRes2.SkippedCurrent != 4 {
		t.Fatalf("second rotate = %+v, want {RewrappedBlobs:0 RewrappedCredentials:0 SkippedCurrent:4}", rotRes2)
	}
	if err := srv2.Close(); err != nil {
		t.Fatalf("srv2.Close: %v", err)
	}

	// Phase 3: Restart with ONLY key2 (key1 removed!) — BOTH objects & cred1 remain readable!
	srv3, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: key2}})
	if err != nil {
		t.Fatalf("server.New(key2 only): %v", err)
	}
	defer func() { _ = srv3.Close() }()

	ctx3 := srv3.App.Context(t.Context())
	svc3 := services.From(ctx3)
	for _, tc := range []struct {
		key  string
		want string
	}{
		{"secret-1.txt", "classified-v1"},
		{"secret-2.txt", "classified-v2"},
	} {
		out, err := svc3.Store.GetObject(ctx3, storage.GetObjectInput{Bucket: "vault", Key: tc.key})
		if err != nil {
			t.Fatalf("GetObject(%s) after removing key1: %v", tc.key, err)
		}
		buf := make([]byte, len(tc.want)+16)
		n, _ := out.Body.Read(buf)
		_ = out.Body.Close()
		if string(buf[:n]) != tc.want {
			t.Fatalf("GetObject(%s) = %q, want %q", tc.key, string(buf[:n]), tc.want)
		}
	}

	// Verify cred1 decrypts under key2 alone (proving s3_credentials was re-wrapped).
	storedSecret, err := svc3.S3SecretCodec.DecodeSecret(cred1.Credential.AccessKeyID, 1, fetchStoredSecretForTest(t, ctx3, cred1.Credential.AccessKeyID))
	if err != nil {
		t.Fatalf("DecodeSecret(cred1) under key2 alone: %v", err)
	}
	if string(storedSecret) != cred1.SecretAccessKey {
		t.Fatalf("decoded cred1 secret mismatch")
	}
}

func fetchStoredSecretForTest(t *testing.T, ctx context.Context, accessKeyID string) string {
	t.Helper()
	stored, err := db.SelectOne[string](ctx, "SELECT secret_access_key FROM s3_credentials WHERE access_key_id = ?", accessKeyID)
	if err != nil {
		t.Fatalf("select stored secret for %s: %v", accessKeyID, err)
	}
	return stored
}

func TestEncryptionRotateReturns422OnMalformedBlobMetadata(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	key1 := randomMasterKeyB64(t)
	key2 := randomMasterKeyB64(t)

	// 1. Seed a valid SSE-S3 object and S3 credential under key1.
	srv1, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: key1, BootstrapAdminUsername: "rot-bad-admin", BootstrapAdminPassword: "very-strong-password-123"}})
	if err != nil {
		t.Fatalf("server.New(1): %v", err)
	}
	loginRec := doEncServerJSON(t, srv1, http.MethodPost, "/snowy/api/v1/login", "", `{"username":"rot-bad-admin","password":"very-strong-password-123"}`)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d: %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	keyRec := doEncServerJSON(t, srv1, http.MethodPost, "/snowy/api/v1/keys", loginResp.Token, `{"name":"partial-k1","grants":"inherit"}`)
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create key status = %d: %s", keyRec.Code, keyRec.Body.String())
	}
	var createdKey struct {
		AccessKeyID string `json:"access_key_id"`
	}
	_ = json.Unmarshal(keyRec.Body.Bytes(), &createdKey)

	ctx1 := srv1.App.Context(t.Context())
	svc1 := services.From(ctx1)
	if _, err := svc1.Store.CreateBucket(ctx1, storage.CreateBucketInput{Name: "rot-partial", StorageType: storage.StorageCAS}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := svc1.Store.PutObject(ctx1, storage.PutObjectInput{
		Bucket:        "rot-partial",
		Key:           "valid.bin",
		ContentLength: 16,
		Body:          strings.NewReader("0123456789abcdef"),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject valid: %v", err)
	}
	_ = srv1.Close()

	// 2. Restart with key2 + previous key1 and insert a malformed blob row (id before/after valid row).
	srv, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: key2, PreviousSecretKeys: []string{key1}}})
	if err != nil {
		t.Fatalf("server.New(2): %v", err)
	}
	defer func() { _ = srv.Close() }()

	appCtx := srv.App.Context(t.Context())
	svc := services.From(appCtx)

	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, execErr := db.Exec(txCtx, `
			INSERT INTO blobs (sha256, size, stored_size, encoding, storage_key, wrapped_dek, chunk_size, nonce_prefix, created_at, updated_at)
			VALUES (?, 16, 32, 'aes256gcm-v1', 'aa/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?, 65536, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "malformed-wrapped-dek", "AAAAAAAAAAA=")
		return execErr
	}); err != nil {
		t.Fatalf("insert malformed wrapped_dek blob: %v", err)
	}

	// Finding #3: POST /encryption/rotate MUST return 422 WITH progress counts & failed_blob_ids,
	// AND MUST still rotate the valid previous-key blob + credential!
	rec1 := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/encryption/rotate", loginResp.Token, "")
	if rec1.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rotate with invalid wrapped_dek status = %d, want 422: %s", rec1.Code, rec1.Body.String())
	}
	var errResp1 struct {
		Message              string  `json:"message"`
		RewrappedBlobs       int64   `json:"rewrapped_blobs"`
		RewrappedCredentials int64   `json:"rewrapped_credentials"`
		SkippedCurrent       int64   `json:"skipped_current"`
		FailedBlobs          int64   `json:"failed_blobs"`
		FailedBlobIDs        []int64 `json:"failed_blob_ids"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &errResp1); err != nil {
		t.Fatalf("decode 422 partial rotate response: %v (body=%s)", err, rec1.Body.String())
	}
	if errResp1.RewrappedBlobs != 1 || errResp1.RewrappedCredentials != 1 || errResp1.FailedBlobs != 1 || len(errResp1.FailedBlobIDs) != 1 {
		t.Fatalf("422 partial rotate response = %+v, want RewrappedBlobs=1 RewrappedCredentials=1 FailedBlobs=1 len(FailedBlobIDs)=1", errResp1)
	}

	// Update the same bad blob to have invalid base64 nonce_prefix: second pass skips already-rotated rows and still reports 422 + failed_blob_ids.
	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, execErr := db.Exec(txCtx, `UPDATE blobs SET nonce_prefix = ? WHERE sha256 = ?`, "!!!not-base64!!!", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
		return execErr
	}); err != nil {
		t.Fatalf("update invalid nonce_prefix blob: %v", err)
	}

	rec2 := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/encryption/rotate", loginResp.Token, "")
	if rec2.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rotate with invalid nonce_prefix status = %d, want 422: %s", rec2.Code, rec2.Body.String())
	}
	var errResp2 struct {
		RewrappedBlobs int64   `json:"rewrapped_blobs"`
		SkippedCurrent int64   `json:"skipped_current"`
		FailedBlobs    int64   `json:"failed_blobs"`
		FailedBlobIDs  []int64 `json:"failed_blob_ids"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &errResp2)
	if errResp2.RewrappedBlobs != 0 || errResp2.SkippedCurrent != 2 || errResp2.FailedBlobs != 1 || len(errResp2.FailedBlobIDs) != 1 {
		t.Fatalf("second 422 partial rotate response = %+v, want RewrappedBlobs=0 SkippedCurrent=2 FailedBlobs=1", errResp2)
	}
}

func TestScrubberWrongMasterKeySurfacesUnverifiableNotCorrupted(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	key1 := randomMasterKeyB64(t)
	keyWrong := randomMasterKeyB64(t)

	// 1. Boot with key1 and write an SSE-S3 object.
	srv1, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: key1, BootstrapAdminUsername: "scrub-enc-admin", BootstrapAdminPassword: "very-strong-password-123"}})
	if err != nil {
		t.Fatalf("server.New(1): %v", err)
	}
	ctx1 := srv1.App.Context(t.Context())
	svc1 := services.From(ctx1)
	if _, err := svc1.Store.CreateBucket(ctx1, storage.CreateBucketInput{Name: "vault-scrub", StorageType: storage.StorageCAS}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := svc1.Store.PutObject(ctx1, storage.PutObjectInput{
		Bucket:        "vault-scrub",
		Key:           "secret.bin",
		ContentLength: 20,
		Body:          strings.NewReader("01234567890123456789"),
		SSEAlgorithm:  sse.AlgorithmAES256,
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	_ = srv1.Close()

	// 2. Boot with wrong key (simulating fat-fingered --previous-secret-keys) and run scrubber job.
	srv2, err := tests.NewServer(t, t.Context(), server.Config{Storage: snowycfg.StorageConfig{DataDir: dataDir}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds, SecretKey: keyWrong}, Telemetry: snowycfg.TelemetryConfig{MetricsPublic: true}})
	if err != nil {
		t.Fatalf("server.New(2): %v", err)
	}
	defer func() { _ = srv2.Close() }()

	if err := (jobs.ScrubStorageIntegrity{}).Handle(srv2.App.Context(t.Context())); err != nil {
		t.Fatalf("ScrubStorageIntegrity.Handle: %v", err)
	}

	// /snowy/api/v1/status must show corrupted_blobs=0 and scrubber.unverifiable_blobs=1.
	statusRec := doEncServerJSON(t, srv2, http.MethodGet, "/snowy/api/v1/status", "", "")
	if statusRec.Code != http.StatusOK {
		t.Fatalf("GET /status = %d: %s", statusRec.Code, statusRec.Body.String())
	}
	var st statushandler.Response
	if err := json.Unmarshal(statusRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.CorruptedBlobs != 0 || st.CorruptedObjects != 0 {
		t.Fatalf("wrong master key must NOT record corrupted blobs/objects, got %+v", st)
	}
	if st.Status != statushandler.StatusDegraded || st.Scrubber.State != statushandler.ScrubberStateDegraded || st.Scrubber.UnverifiableBlobs != 1 {
		t.Fatalf("status = %+v, want degraded with scrubber.unverifiable_blobs=1", st)
	}

	// /snowy/metrics must export snowy_integrity_unverifiable_blobs 1 and snowy_integrity_corrupted_blobs 0.
	mReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/snowy/metrics", nil)
	mReq.Host = "127.0.0.1"
	mRec := httptest.NewRecorder()
	srv2.Handler.ServeHTTP(mRec, mReq)
	if !strings.Contains(mRec.Body.String(), "snowy_integrity_unverifiable_blobs 1") ||
		!strings.Contains(mRec.Body.String(), "snowy_integrity_corrupted_blobs 0") {
		t.Fatalf("/snowy/metrics missing unverifiable=1 / corrupted=0:\n%s", mRec.Body.String())
	}
}

func loginEncAdmin(t *testing.T, srv *server.Server, username, password string) string {
	t.Helper()
	rec := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/login", "", `{"username":"`+username+`","password":"`+password+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /login = %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Token == "" {
		t.Fatalf("decode login resp: err=%v body=%s", err, rec.Body.String())
	}
	return resp.Token
}

func TestEncryptionRotateAPIUpgradesLegacyPlainCredentialsAndSessionTokens(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	key := randomMasterKeyB64(t)

	// Phase 1: Boot WITHOUT --secret-key (unkeyed homelab mode), create an S3 credential
	// (plain:) and attach a legacy plain: session_token directly in SQLite.
	srvUnkeyed, err := tests.NewServer(t, t.Context(), server.Config{
		Storage: snowycfg.StorageConfig{DataDir: dataDir},
		Security: snowycfg.SecurityConfig{
			HashingRounds:          hash.MinRounds,
			BootstrapAdminUsername: "plainadmin",
			BootstrapAdminPassword: "plainadmin-password-123",
		},
	})
	if err != nil {
		t.Fatalf("server.New(unkeyed): %v", err)
	}
	tok1 := loginEncAdmin(t, srvUnkeyed, "plainadmin", "plainadmin-password-123")
	keyRec := doEncServerJSON(t, srvUnkeyed, http.MethodPost, "/snowy/api/v1/keys", tok1, `{"name":"legacy-plain-key","grants":"inherit"}`)
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create key unkeyed = %d %s", keyRec.Code, keyRec.Body.String())
	}
	var keyResp struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	if err := json.Unmarshal(keyRec.Body.Bytes(), &keyResp); err != nil {
		t.Fatalf("decode keyResp: %v", err)
	}

	ctx1 := srvUnkeyed.App.Context(t.Context())
	if _, err := db.Exec(ctx1, `UPDATE s3_credentials SET session_token = 'legacy-bare-sts-tok' WHERE access_key_id = ?`, keyResp.Credential.AccessKeyID); err != nil {
		t.Fatalf("seed legacy bare session_token: %v", err)
	}
	if err := srvUnkeyed.Close(); err != nil {
		t.Fatalf("close unkeyed server: %v", err)
	}

	// Phase 2: Reboot WITH a persistent --secret-key (no --previous-secret-keys!) and call POST /encryption/rotate.
	srvKeyed, err := tests.NewServer(t, t.Context(), server.Config{
		Storage: snowycfg.StorageConfig{DataDir: dataDir},
		Security: snowycfg.SecurityConfig{
			HashingRounds: hash.MinRounds,
			SecretKey:     key,
		},
	})
	if err != nil {
		t.Fatalf("server.New(keyed): %v", err)
	}
	t.Cleanup(func() { _ = srvKeyed.Close() })

	tok2 := loginEncAdmin(t, srvKeyed, "plainadmin", "plainadmin-password-123")
	rotRec := doEncServerJSON(t, srvKeyed, http.MethodPost, "/snowy/api/v1/encryption/rotate", tok2, "")
	if rotRec.Code != http.StatusOK {
		t.Fatalf("POST /encryption/rotate = %d %s, want 200", rotRec.Code, rotRec.Body.String())
	}
	var rotRes sse.RotateResult
	if err := json.Unmarshal(rotRec.Body.Bytes(), &rotRes); err != nil {
		t.Fatalf("decode rotate result: %v", err)
	}
	if rotRes.RewrappedCredentials != 1 || rotRes.FailedCredentials != 0 {
		t.Fatalf("RotateResult = %+v, want RewrappedCredentials=1 FailedCredentials=0", rotRes)
	}

	// Verify both secret_access_key and session_token are now encv1: and verify cleanly.
	ctx2 := srvKeyed.App.Context(t.Context())
	svc2 := services.From(ctx2)
	row, err := db.SelectOne[struct {
		Secret       string  `db:"secret_access_key"`
		SessionToken *string `db:"session_token"`
	}](ctx2, `SELECT secret_access_key, session_token FROM s3_credentials WHERE access_key_id = ?`, keyResp.Credential.AccessKeyID)
	if err != nil {
		t.Fatalf("select upgraded credential: %v", err)
	}
	if !strings.HasPrefix(row.Secret, "encv1:") {
		t.Fatalf("upgraded secret_access_key = %q, want encv1:", row.Secret)
	}
	if row.SessionToken == nil || !strings.HasPrefix(*row.SessionToken, "encv1:") {
		t.Fatalf("upgraded session_token = %v, want encv1:", row.SessionToken)
	}

	loaded, err := s3auth.LookupCredential(ctx2, svc2.S3SecretCodec, keyResp.Credential.AccessKeyID)
	if err != nil {
		t.Fatalf("LookupCredential: %v", err)
	}
	decSec, err := loaded.DecodeSecret()
	if err != nil || string(decSec) != keyResp.SecretAccessKey {
		t.Fatalf("DecodeSecret = (%q, %v), want %q", string(decSec), err, keyResp.SecretAccessKey)
	}
	clear(decSec)
	if err := loaded.VerifySessionToken("legacy-bare-sts-tok"); err != nil {
		t.Fatalf("VerifySessionToken after upgrade: %v", err)
	}
}
