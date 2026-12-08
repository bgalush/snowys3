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

	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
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
	dataDir := t.TempDir()
	key1 := randomMasterKeyB64(t)
	key2 := randomMasterKeyB64(t)

	// Phase 1: Boot with key1, create admin token, encrypted S3 credential, and SSE-S3 object.
	srv1, err := server.New(t.Context(), server.Config{
		DataDir:                dataDir,
		SecretKey:              key1,
		BootstrapAdminUsername: "rotadmin",
		BootstrapAdminPassword: "rotadmin-password-123",
	})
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
	srv2, err := server.New(t.Context(), server.Config{
		DataDir:            dataDir,
		SecretKey:          key2,
		PreviousSecretKeys: []string{key1},
	})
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
	srv3, err := server.New(t.Context(), server.Config{
		DataDir:   dataDir,
		SecretKey: key2,
	})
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
	dataDir := t.TempDir()
	key1 := randomMasterKeyB64(t)

	srv, err := server.New(t.Context(), server.Config{
		DataDir:                dataDir,
		SecretKey:              key1,
		BootstrapAdminUsername: "rot-bad-admin",
		BootstrapAdminPassword: "very-strong-password-123",
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Login to obtain admin Bearer token.
	loginRec := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/login", "", `{"username":"rot-bad-admin","password":"very-strong-password-123"}`)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d: %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login: %v", err)
	}

	appCtx := srv.App.Context(t.Context())
	svc := services.From(appCtx)

	// Insert a blob row with malformed wrapped_dek (triggers sse.ErrInvalidWrappedDEK -> 422).
	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, execErr := db.Exec(txCtx, `
			INSERT INTO blobs (sha256, size, stored_size, encoding, storage_key, wrapped_dek, chunk_size, nonce_prefix, created_at, updated_at)
			VALUES (?, 16, 32, 'aes256gcm-v1', 'aa/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?, 65536, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "malformed-wrapped-dek", "AAAAAAAAAAA=")
		return execErr
	}); err != nil {
		t.Fatalf("insert malformed wrapped_dek blob: %v", err)
	}

	rec1 := doEncServerJSON(t, srv, http.MethodPost, "/snowy/api/v1/encryption/rotate", loginResp.Token, "")
	if rec1.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rotate with invalid wrapped_dek status = %d, want 422: %s", rec1.Code, rec1.Body.String())
	}

	// Update the same blob to have invalid base64 nonce_prefix (triggers sse.ErrInvalidNoncePrefix -> 422).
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
}
