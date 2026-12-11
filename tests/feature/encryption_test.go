package feature_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/database/factories"
	statushandler "github.com/bgalush/snowys3/handlers/status"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestEncryptionRotateAPIRBACAndUnkeyedRejection(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rot-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "rot-auditor" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "rot-member" })

	client.PostJSON("/snowy/api/v1/encryption/rotate", nil).AssertStatus(http.StatusUnauthorized)
	client.ActingAs(&member).PostJSON("/snowy/api/v1/encryption/rotate", nil).AssertStatus(http.StatusForbidden)
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/encryption/rotate", nil).AssertStatus(http.StatusForbidden)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/encryption/rotate", nil).AssertStatus(http.StatusUnprocessableEntity)
}

type createdS3Cred struct {
	Credential struct {
		AccessKeyID string `json:"access_key_id"`
	} `json:"credential"`
	SecretAccessKey string `json:"secret_access_key"`
}

func seedKeyedServerWithObject(t *testing.T, dataDir, masterKey, adminUser, adminPass, bucket, key, body string, enableBucketEnc bool) (string, createdS3Cred) {
	t.Helper()
	srv := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithMasterKey(masterKey),
		tests.WithBootstrapAdmin(adminUser, adminPass),
	)
	ctx := srv.App.Context(t.Context())
	svc := services.From(ctx)
	if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{Name: bucket, StorageType: storage.StorageCAS}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	putIn := storage.PutObjectInput{Bucket: bucket, Key: key, ContentLength: int64(len(body)), Body: strings.NewReader(body)}
	if enableBucketEnc {
		if err := svc.Store.PutBucketEncryption(ctx, bucket, sse.AlgorithmAES256); err != nil {
			t.Fatalf("PutBucketEncryption: %v", err)
		}
	} else {
		putIn.SSEAlgorithm = sse.AlgorithmAES256
	}
	if _, err := svc.Store.PutObject(ctx, putIn); err != nil {
		t.Fatalf("PutObject(%s): %v", key, err)
	}

	adminToken := tests.LoginAdmin(t, srv, adminUser, adminPass)
	var cred createdS3Cred
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/keys", adminToken, nil, map[string]any{
		"name": "key-v1", "grants": "inherit",
	}).AssertStatus(t, http.StatusCreated).Decode(t, &cred)
	if cred.Credential.AccessKeyID == "" || cred.SecretAccessKey == "" {
		t.Fatalf("empty credential returned: %+v", cred)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	return adminToken, cred
}

func assertDecryptedObjects(t *testing.T, ctx context.Context, svc *services.Services, bucket string, want map[string]string) {
	t.Helper()
	for k, wantBody := range want {
		out, err := svc.Store.GetObject(ctx, storage.GetObjectInput{Bucket: bucket, Key: k})
		if err != nil {
			t.Fatalf("GetObject(%s): %v", k, err)
		}
		got, _ := io.ReadAll(out.Body)
		_ = out.Body.Close()
		if string(got) != wantBody {
			t.Fatalf("GetObject(%s) = %q, want %q", k, string(got), wantBody)
		}
	}
}

func TestEncryptionRotateAPIZeroDowntimeAndRewrapLifecycle(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	key1, _ := newTestMasterKey(t)
	key2, _ := newTestMasterKey(t)

	// Phase 1: Boot with key1, create admin token, encrypted S3 credential, and SSE-S3 object.
	adminToken, cred1 := seedKeyedServerWithObject(t, dataDir, key1, "rotadmin", "rotadmin-password-123", "vault", "secret-1.txt", "classified-v1", true)

	// Phase 2: Restart with key2 + previous=[key1]; verify zero-downtime read + rotate re-wrap.
	srv2 := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithMasterKey(key2),
		tests.WithPreviousMasterKeys(key1),
	)
	ctx2 := srv2.App.Context(t.Context())
	svc2 := services.From(ctx2)

	assertDecryptedObjects(t, ctx2, svc2, "vault", map[string]string{"secret-1.txt": "classified-v1"})
	if _, err := svc2.Store.PutObject(ctx2, storage.PutObjectInput{
		Bucket: "vault", Key: "secret-2.txt", ContentLength: int64(len("classified-v2")), Body: strings.NewReader("classified-v2"),
	}); err != nil {
		t.Fatalf("PutObject(key2): %v", err)
	}
	tests.DoServerJSON(t, srv2.Handler, http.MethodPost, "/snowy/api/v1/keys", adminToken, nil, map[string]any{
		"name": "key-v2", "grants": "inherit",
	}).AssertStatus(t, http.StatusCreated)

	var rotRes1 sse.RotateResult
	tests.DoServerJSON(t, srv2.Handler, http.MethodPost, "/snowy/api/v1/encryption/rotate", adminToken, nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &rotRes1)
	if rotRes1.RewrappedBlobs != 1 || rotRes1.RewrappedCredentials != 1 || rotRes1.SkippedCurrent != 2 {
		t.Fatalf("first rotate = %+v, want {RewrappedBlobs:1 RewrappedCredentials:1 SkippedCurrent:2}", rotRes1)
	}

	// Second rotate is idempotent.
	var rotRes2 sse.RotateResult
	tests.DoServerJSON(t, srv2.Handler, http.MethodPost, "/snowy/api/v1/encryption/rotate", adminToken, nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &rotRes2)
	if rotRes2.RewrappedBlobs != 0 || rotRes2.RewrappedCredentials != 0 || rotRes2.SkippedCurrent != 4 {
		t.Fatalf("second rotate = %+v, want {RewrappedBlobs:0 RewrappedCredentials:0 SkippedCurrent:4}", rotRes2)
	}
	if err := srv2.Close(); err != nil {
		t.Fatalf("srv2.Close: %v", err)
	}

	// Phase 3: Restart with ONLY key2 (key1 removed!) — BOTH objects & cred1 remain readable.
	srv3 := tests.StartServer(t, tests.WithDataDir(dataDir), tests.WithMasterKey(key2))
	ctx3 := srv3.App.Context(t.Context())
	svc3 := services.From(ctx3)
	assertDecryptedObjects(t, ctx3, svc3, "vault", map[string]string{
		"secret-1.txt": "classified-v1",
		"secret-2.txt": "classified-v2",
	})

	storedSecret, err := svc3.S3SecretCodec.DecodeSecret(cred1.Credential.AccessKeyID, 1, fetchStoredSecretForTest(t, ctx3, cred1.Credential.AccessKeyID))
	if err != nil || string(storedSecret) != cred1.SecretAccessKey {
		t.Fatalf("DecodeSecret(cred1) under key2 alone = (%q, %v), want %q", string(storedSecret), err, cred1.SecretAccessKey)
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
	key1, _ := newTestMasterKey(t)
	key2, _ := newTestMasterKey(t)

	rotToken, _ := seedKeyedServerWithObject(t, dataDir, key1, "rot-bad-admin", "very-strong-password-123", "rot-partial", "valid.bin", "0123456789abcdef", false)

	srv := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithMasterKey(key2),
		tests.WithPreviousMasterKeys(key1),
	)
	appCtx := srv.App.Context(t.Context())
	svc := services.From(appCtx)

	const badSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, execErr := db.Exec(txCtx, `
			INSERT INTO blobs (sha256, size, stored_size, encoding, storage_key, wrapped_dek, chunk_size, nonce_prefix, created_at, updated_at)
			VALUES (?, 16, 32, 'aes256gcm-v1', 'aa/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?, 65536, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`, badSHA, "malformed-wrapped-dek", "AAAAAAAAAAA=")
		return execErr
	}); err != nil {
		t.Fatalf("insert malformed wrapped_dek blob: %v", err)
	}

	var errResp1 struct {
		RewrappedBlobs       int64   `json:"rewrapped_blobs"`
		RewrappedCredentials int64   `json:"rewrapped_credentials"`
		SkippedCurrent       int64   `json:"skipped_current"`
		FailedBlobs          int64   `json:"failed_blobs"`
		FailedBlobIDs        []int64 `json:"failed_blob_ids"`
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/encryption/rotate", rotToken, nil, nil).
		AssertStatus(t, http.StatusUnprocessableEntity).Decode(t, &errResp1)
	if errResp1.RewrappedBlobs != 1 || errResp1.RewrappedCredentials != 1 || errResp1.FailedBlobs != 1 || len(errResp1.FailedBlobIDs) != 1 {
		t.Fatalf("422 partial rotate response = %+v", errResp1)
	}

	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, execErr := db.Exec(txCtx, `UPDATE blobs SET nonce_prefix = ? WHERE sha256 = ?`, "!!!not-base64!!!", badSHA)
		return execErr
	}); err != nil {
		t.Fatalf("update invalid nonce_prefix blob: %v", err)
	}

	var errResp2 struct {
		RewrappedBlobs int64   `json:"rewrapped_blobs"`
		SkippedCurrent int64   `json:"skipped_current"`
		FailedBlobs    int64   `json:"failed_blobs"`
		FailedBlobIDs  []int64 `json:"failed_blob_ids"`
	}
	tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/encryption/rotate", rotToken, nil, nil).
		AssertStatus(t, http.StatusUnprocessableEntity).Decode(t, &errResp2)
	if errResp2.RewrappedBlobs != 0 || errResp2.SkippedCurrent != 2 || errResp2.FailedBlobs != 1 || len(errResp2.FailedBlobIDs) != 1 {
		t.Fatalf("second 422 partial rotate response = %+v", errResp2)
	}
}

func TestScrubberWrongMasterKeySurfacesUnverifiableNotCorrupted(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	key1, _ := newTestMasterKey(t)
	keyWrong, _ := newTestMasterKey(t)

	seedKeyedServerWithObject(t, dataDir, key1, "scrub-enc-admin", "very-strong-password-123", "vault-scrub", "secret.bin", "01234567890123456789", false)

	srv2 := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithMasterKey(keyWrong),
		tests.WithMetricsPublic(true),
	)
	if err := (jobs.ScrubStorageIntegrity{}).Handle(srv2.App.Context(t.Context())); err != nil {
		t.Fatalf("ScrubStorageIntegrity.Handle: %v", err)
	}

	var st statushandler.Response
	tests.DoServerJSON(t, srv2.Handler, http.MethodGet, "/snowy/api/v1/status", "", nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &st)
	if st.CorruptedBlobs != 0 || st.CorruptedObjects != 0 ||
		st.Status != statushandler.StatusDegraded || st.Scrubber.State != statushandler.ScrubberStateDegraded || st.Scrubber.UnverifiableBlobs != 1 {
		t.Fatalf("unexpected wrong-key status: %+v", st)
	}

	metricsBody := tests.DoServerJSON(t, srv2.Handler, http.MethodGet, "/snowy/metrics", "", nil, nil).
		AssertStatus(t, http.StatusOK).Body.String()
	assertBodyContains(t, metricsBody, "snowy_integrity_unverifiable_blobs 1", "snowy_integrity_corrupted_blobs 0")
}

func TestEncryptionRotateAPIUpgradesLegacyPlainCredentialsAndSessionTokens(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	key, _ := newTestMasterKey(t)

	srvUnkeyed := tests.StartServer(t,
		tests.WithDataDir(dataDir),
		tests.WithBootstrapAdmin("plainadmin", "plainadmin-password-123"),
	)
	tok1 := tests.LoginAdmin(t, srvUnkeyed, "plainadmin", "plainadmin-password-123")
	var keyResp createdS3Cred
	tests.DoServerJSON(t, srvUnkeyed.Handler, http.MethodPost, "/snowy/api/v1/keys", tok1, nil, map[string]any{
		"name": "legacy-plain-key", "grants": "inherit",
	}).AssertStatus(t, http.StatusCreated).Decode(t, &keyResp)

	ctx1 := srvUnkeyed.App.Context(t.Context())
	if _, err := db.Exec(ctx1, `UPDATE s3_credentials SET session_token = 'legacy-bare-sts-tok' WHERE access_key_id = ?`, keyResp.Credential.AccessKeyID); err != nil {
		t.Fatalf("seed legacy bare session_token: %v", err)
	}
	if err := srvUnkeyed.Close(); err != nil {
		t.Fatalf("close unkeyed server: %v", err)
	}

	srvKeyed := tests.StartServer(t, tests.WithDataDir(dataDir), tests.WithMasterKey(key))
	tok2 := tests.LoginAdmin(t, srvKeyed, "plainadmin", "plainadmin-password-123")
	var rotRes sse.RotateResult
	tests.DoServerJSON(t, srvKeyed.Handler, http.MethodPost, "/snowy/api/v1/encryption/rotate", tok2, nil, nil).
		AssertStatus(t, http.StatusOK).Decode(t, &rotRes)
	if rotRes.RewrappedCredentials != 1 || rotRes.FailedCredentials != 0 {
		t.Fatalf("RotateResult = %+v, want RewrappedCredentials=1 FailedCredentials=0", rotRes)
	}

	ctx2 := srvKeyed.App.Context(t.Context())
	svc2 := services.From(ctx2)
	row, err := db.SelectOne[struct {
		Secret       string  `db:"secret_access_key"`
		SessionToken *string `db:"session_token"`
	}](ctx2, `SELECT secret_access_key, session_token FROM s3_credentials WHERE access_key_id = ?`, keyResp.Credential.AccessKeyID)
	if err != nil {
		t.Fatalf("select upgraded credential: %v", err)
	}
	if !strings.HasPrefix(row.Secret, "encv1:") || row.SessionToken == nil || !strings.HasPrefix(*row.SessionToken, "encv1:") {
		t.Fatalf("upgraded credential columns not encv1: secret=%q tok=%v", row.Secret, row.SessionToken)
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
