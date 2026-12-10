package s3_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/model"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/sigv4"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const (
	testRegion  = "us-east-1"
	testService = "s3"
)

type testEnv struct {
	t       *testing.T
	app     *laravel.App
	svc     *services.Services
	handler http.Handler
	now     time.Time
}

type testCred struct {
	user      models.User
	model     models.S3Credential
	accessKey string
	secretKey string
	token     string
}

func newTestEnv(t *testing.T, cfg s3.Config) *testEnv {
	t.Helper()
	app, err := bootstrap.New(bootstrap.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       t.TempDir(),
			SQLiteSyncOff: true,
			TemplateDB:    testutil.MustTemplateDBBytes(t),
		},
		Telemetry: snowycfg.TelemetryConfig{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
	})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		t.Fatal("services.From returned nil or missing Store")
	}

	fixedNow := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	env := &testEnv{
		t:   t,
		app: app,
		svc: svc,
		now: fixedNow,
	}
	if cfg.Now == nil {
		cfg.Now = func(context.Context) time.Time { return env.now }
	}
	s3h := s3.NewHandler(cfg)
	env.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s3h.ServeHTTP(w, r.WithContext(app.Context(r.Context())))
	})
	return env
}

func (e *testEnv) ctx() context.Context {
	return e.app.Context(context.Background())
}

func (e *testEnv) createUser(username string, role models.Role) models.User {
	e.t.Helper()
	u := models.User{
		Username: username,
		Kind:     models.KindHuman,
		Role:     role,
	}
	if err := model.Create(e.ctx(), &u); err != nil {
		e.t.Fatalf("create user %s: %v", username, err)
	}
	return u
}

func (e *testEnv) createCred(user models.User, name, accessKey, secretKey string, grants models.CredentialGrants, opts ...func(*models.S3Credential)) testCred {
	e.t.Helper()
	encodedSecret, err := e.svc.S3SecretCodec.EncodeSecret(accessKey, user.ID, secretKey)
	if err != nil {
		e.t.Fatalf("EncodeSecret: %v", err)
	}
	cred := models.S3Credential{
		UserID:          user.ID,
		Name:            name,
		AccessKeyID:     accessKey,
		SecretAccessKey: encodedSecret,
		Grants:          grants,
	}
	for _, opt := range opts {
		opt(&cred)
	}
	if err := model.Create(e.ctx(), &cred); err != nil {
		e.t.Fatalf("create cred %s: %v", accessKey, err)
	}
	var tok string
	if cred.SessionToken != nil {
		tok = *cred.SessionToken
	}
	return testCred{
		user:      user,
		model:     cred,
		accessKey: accessKey,
		secretKey: secretKey,
		token:     tok,
	}
}

func (e *testEnv) do(r *http.Request) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, r)
	return rec
}

func (e *testEnv) newSignedReq(method, rawTarget, host string, body []byte, cred testCred, payloadHash string, extraHeaders map[string]string) *http.Request {
	e.t.Helper()
	if host == "" {
		host = "s3.local:9000"
	}
	var bodyReader io.Reader = http.NoBody
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://"+host+rawTarget, bodyReader)
	req.Host = host
	req.RequestURI = rawTarget
	if body != nil {
		req.ContentLength = int64(len(body))
	} else {
		req.ContentLength = 0
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if payloadHash == "" {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
	}
	signRequestHeader(req, cred, e.now, payloadHash)
	return req
}

func (e *testEnv) presignURL(method, rawTarget, host string, cred testCred, signTime time.Time, expiresSecs int) *http.Request {
	e.t.Helper()
	if host == "" {
		host = "s3.local:9000"
	}
	rawPath, rawQuery, _ := strings.Cut(rawTarget, "?")
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		e.t.Fatalf("ParseQuery(%q): %v", rawQuery, err)
	}

	amzDate := signTime.UTC().Format(sigv4.ISO8601BasicFormat)
	scope := sigv4.Scope{
		Date:    signTime.UTC().Format(sigv4.DateScopeFormat),
		Region:  testRegion,
		Service: testService,
	}
	q.Set("X-Amz-Algorithm", sigv4.Algorithm)
	q.Set("X-Amz-Credential", cred.accessKey+"/"+scope.String())
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.Itoa(expiresSecs))
	q.Set("X-Amz-SignedHeaders", "host")
	if cred.token != "" {
		q.Set("X-Amz-Security-Token", cred.token)
	}

	unsignedTarget := rawPath + "?" + q.Encode()
	req := httptest.NewRequest(method, "http://"+host+unsignedTarget, http.NoBody)
	req.Host = host
	req.RequestURI = unsignedTarget

	canonQuery, err := sigv4.CanonicalQueryString(q.Encode(), "X-Amz-Signature")
	if err != nil {
		e.t.Fatalf("CanonicalQueryString: %v", err)
	}
	canonHeaders, err := sigv4.CanonicalHeaders(req, []string{"host"})
	if err != nil {
		e.t.Fatalf("CanonicalHeaders: %v", err)
	}
	canonReq := sigv4.BuildCanonicalRequest(method, sigv4.CanonicalURI(req), canonQuery, canonHeaders, "host", sigv4.UnsignedPayload)
	sum := sha256.Sum256([]byte(canonReq))
	sts := sigv4.BuildStringToSign(sigv4.Algorithm, amzDate, scope, hex.EncodeToString(sum[:]))
	kSigning := testDeriveSigningKey([]byte(cred.secretKey), scope)
	sigHex := hex.EncodeToString(testHMAC(kSigning, []byte(sts)))

	q.Set("X-Amz-Signature", sigHex)
	finalTarget := rawPath + "?" + q.Encode()
	finalReq := httptest.NewRequest(method, "http://"+host+finalTarget, http.NoBody)
	finalReq.Host = host
	finalReq.RequestURI = finalTarget
	return finalReq
}

func signRequestHeader(req *http.Request, cred testCred, now time.Time, payloadHash string) string {
	amzDate := now.UTC().Format(sigv4.ISO8601BasicFormat)
	scope := sigv4.Scope{
		Date:    now.UTC().Format(sigv4.DateScopeFormat),
		Region:  testRegion,
		Service: testService,
	}
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if cred.token != "" {
		req.Header.Set("X-Amz-Security-Token", cred.token)
	}

	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if cred.token != "" {
		signed = append(signed, "x-amz-security-token")
	}
	if req.Header.Get("X-Amz-Decoded-Content-Length") != "" {
		signed = append(signed, "x-amz-decoded-content-length")
	}
	if req.Header.Get("X-Amz-Trailer") != "" {
		signed = append(signed, "x-amz-trailer")
	}
	slices.Sort(signed)
	signedRaw := strings.Join(signed, ";")

	_, rawQuery, _ := strings.Cut(req.RequestURI, "?")
	canonQuery, _ := sigv4.CanonicalQueryString(rawQuery, "")
	canonHeaders, _ := sigv4.CanonicalHeaders(req, signed)
	canonReq := sigv4.BuildCanonicalRequest(req.Method, sigv4.CanonicalURI(req), canonQuery, canonHeaders, signedRaw, payloadHash)
	sum := sha256.Sum256([]byte(canonReq))
	sts := sigv4.BuildStringToSign(sigv4.Algorithm, amzDate, scope, hex.EncodeToString(sum[:]))
	kSigning := testDeriveSigningKey([]byte(cred.secretKey), scope)
	sigHex := hex.EncodeToString(testHMAC(kSigning, []byte(sts)))

	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigv4.Algorithm, cred.accessKey, scope.String(), signedRaw, sigHex))
	return sigHex
}

func testDeriveSigningKey(secret []byte, scope sigv4.Scope) []byte {
	kDate := testHMAC(append([]byte("AWS4"), secret...), []byte(scope.Date))
	kRegion := testHMAC(kDate, []byte(scope.Region))
	kService := testHMAC(kRegion, []byte(scope.Service))
	return testHMAC(kService, []byte(sigv4.Terminator))
}

func testHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func decodeErrorXML(t *testing.T, body []byte) s3.ErrorResponse {
	t.Helper()
	var doc s3.ErrorResponse
	if err := xml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("unmarshal ErrorResponse (%q): %v", string(body), err)
	}
	return doc
}

func md5Base64(data []byte) string {
	sum := md5.Sum(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func crc32cBase64(data []byte) string {
	tbl := crc32.MakeTable(crc32.Castagnoli)
	h := crc32.New(tbl)
	_, _ = h.Write(data)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func TestBucketLifecyclePrecedenceACLVersioningAndMetricsPruning(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	env.svc.Storage.DefaultBucketType = storage.StorageCAS
	env.svc.Storage.DefaultBucketMaxBytes = 1024 * 1024
	env.svc.Storage.DefaultBucketMaxObjects = 50
	env.svc.Security.AllowMemberBucketCreate = false

	admin := env.createUser("admin-user", models.RoleAdmin)
	member := env.createUser("member-user", models.RoleMember)
	auditor := env.createUser("auditor-user", models.RoleAuditor)

	ftType := storage.StorageFiletree
	adminCred := env.createCred(admin, "admin-key", "AKIAADMIN0001", "secret-admin-key-1", models.CredentialGrants{Inherit: true})
	adminFTCred := env.createCred(admin, "admin-ft", "AKIAADMIN0002", "secret-admin-key-2", models.CredentialGrants{Inherit: true}, func(c *models.S3Credential) {
		c.DefaultBucketType = &ftType
	})
	memberCred := env.createCred(member, "member-key", "AKIAMEMBER001", "secret-member-key-1", models.CredentialGrants{Inherit: true})
	auditorCred := env.createCred(auditor, "auditor-key", "AKIAAUDIT0001", "secret-audit-key-1", models.CredentialGrants{Inherit: true})

	// Unsigned GET / returns 403 AccessDenied.
	rec := env.do(httptest.NewRequest(http.MethodGet, "http://s3.local:9000/", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned GET / status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	if errDoc := decodeErrorXML(t, rec.Body.Bytes()); errDoc.Code != "AccessDenied" {
		t.Fatalf("unsigned GET / code = %q, want AccessDenied", errDoc.Code)
	}

	// Member denied when AllowMemberBucketCreate is false; auditor always denied.
	rec = env.do(env.newSignedReq(http.MethodPut, "/member-bkt", "", nil, memberCred, "", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member CreateBucket disabled status = %d, want 403", rec.Code)
	}
	rec = env.do(env.newSignedReq(http.MethodPut, "/audit-bkt", "", nil, auditorCred, "", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("auditor CreateBucket status = %d, want 403", rec.Code)
	}

	// Invalid X-Snowy-Storage-Type rejected with 400 InvalidArgument.
	rec = env.do(env.newSignedReq(http.MethodPut, "/bad-type", "", nil, adminCred, "", map[string]string{
		"X-Snowy-Storage-Type": "tape",
	}))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidArgument" {
		t.Fatalf("invalid storage type = %d %s, want 400 InvalidArgument", rec.Code, rec.Body.String())
	}

	// Reserved name "snowy" rejected with 400 InvalidBucketName.
	rec = env.do(env.newSignedReq(http.MethodPut, "/snowy", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidBucketName" {
		t.Fatalf("PUT /snowy = %d %s, want 400 InvalidBucketName", rec.Code, rec.Body.String())
	}

	// Non-private ACL rejected on CreateBucket with 400 AccessControlListNotSupported.
	rec = env.do(env.newSignedReq(http.MethodPut, "/acl-bkt", "", nil, adminCred, "", map[string]string{
		"x-amz-acl": "public-read",
	}))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "AccessControlListNotSupported" {
		t.Fatalf("CreateBucket public-read = %d %s, want 400 AccessControlListNotSupported", rec.Code, rec.Body.String())
	}

	// Create 3 buckets verifying storage type precedence:
	// 1. Server default (cas) + optional CreateBucketConfiguration XML.
	cfgXML := []byte(`<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>us-west-2</LocationConstraint></CreateBucketConfiguration>`)
	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-cas", "", cfgXML, adminCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket bkt-cas = %d %s", rec.Code, rec.Body.String())
	}

	// 2. Credential default_bucket_type (filetree) overrides server default.
	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-ft", "", nil, adminFTCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket bkt-ft = %d %s", rec.Code, rec.Body.String())
	}

	// 3. X-Snowy-Storage-Type header (memory) overrides credential default.
	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-mem", "", nil, adminFTCred, "", map[string]string{
		"X-Snowy-Storage-Type": "memory",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket bkt-mem = %d %s", rec.Code, rec.Body.String())
	}

	// Verify stored types, owner_id, and default quotas.
	for name, wantKind := range map[string]storage.StorageType{
		"bkt-cas": storage.StorageCAS,
		"bkt-ft":  storage.StorageFiletree,
		"bkt-mem": storage.StorageMemory,
	} {
		b, err := env.svc.Store.GetBucket(env.ctx(), name)
		if err != nil {
			t.Fatalf("GetBucket(%s): %v", name, err)
		}
		if b.StorageType != wantKind {
			t.Fatalf("bucket %s type = %q, want %q", name, b.StorageType, wantKind)
		}
		if b.OwnerID == nil || *b.OwnerID != admin.ID {
			t.Fatalf("bucket %s owner_id = %v, want %d", name, b.OwnerID, admin.ID)
		}
		if b.MaxBytes != env.svc.Storage.DefaultBucketMaxBytes || b.MaxObjects != env.svc.Storage.DefaultBucketMaxObjects {
			t.Fatalf("bucket %s quotas = (%d,%d), want (%d,%d)", name, b.MaxBytes, b.MaxObjects, env.svc.Storage.DefaultBucketMaxBytes, env.svc.Storage.DefaultBucketMaxObjects)
		}
	}

	// Duplicate CreateBucket returns 409 BucketAlreadyExists.
	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-cas", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusConflict || decodeErrorXML(t, rec.Body.Bytes()).Code != "BucketAlreadyExists" {
		t.Fatalf("duplicate CreateBucket = %d %s, want 409 BucketAlreadyExists", rec.Code, rec.Body.String())
	}

	// Filtered ListBuckets for scoped credential.
	scopedCred := env.createCred(admin, "scoped-key", "AKIASCOPE0001", "secret-scoped-1", models.CredentialGrants{
		Rules: []models.CredentialGrant{
			{Bucket: "bkt-ft", Actions: []models.GrantPermission{models.PermRead}},
		},
	})
	rec = env.do(env.newSignedReq(http.MethodGet, "/", "", nil, scopedCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped ListBuckets = %d %s", rec.Code, rec.Body.String())
	}
	var listRes s3.ListAllMyBucketsResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &listRes); err != nil {
		t.Fatalf("unmarshal ListAllMyBucketsResult: %v", err)
	}
	if len(listRes.Buckets.Bucket) != 1 || listRes.Buckets.Bucket[0].Name != "bkt-ft" {
		t.Fatalf("scoped ListBuckets = %+v, want [bkt-ft]", listRes.Buckets.Bucket)
	}

	// HeadBucket, GetBucketLocation, GetBucketOwnershipControls, GetBucketVersioning, PutBucketVersioning, PutBucketAcl.
	rec = env.do(env.newSignedReq(http.MethodHead, "/bkt-cas", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HeadBucket = %d", rec.Code)
	}
	rec = env.do(env.newSignedReq(http.MethodHead, "/missing-bkt", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusNotFound || rec.Body.Len() != 0 {
		t.Fatalf("HeadBucket missing = %d body=%q", rec.Code, rec.Body.String())
	}

	rec = env.do(env.newSignedReq(http.MethodGet, "/bkt-cas?location", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<LocationConstraint") {
		t.Fatalf("GetBucketLocation = %d %s", rec.Code, rec.Body.String())
	}

	rec = env.do(env.newSignedReq(http.MethodGet, "/bkt-cas?ownershipControls", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BucketOwnerEnforced") {
		t.Fatalf("GetBucketOwnershipControls = %d %s", rec.Code, rec.Body.String())
	}

	rec = env.do(env.newSignedReq(http.MethodGet, "/bkt-cas?versioning", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<VersioningConfiguration") {
		t.Fatalf("GetBucketVersioning = %d %s", rec.Code, rec.Body.String())
	}

	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-cas?versioning", "", []byte(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`), adminCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("PutBucketVersioning cas = %d %s, want 200 OK", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodGet, "/bkt-cas?versioning", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<Status>Enabled</Status>") {
		t.Fatalf("GetBucketVersioning cas after enable = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-ft?versioning", "", []byte(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`), adminCred, "", nil))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidBucketState" {
		t.Fatalf("PutBucketVersioning filetree = %d %s, want 400 InvalidBucketState", rec.Code, rec.Body.String())
	}

	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-cas?acl", "", nil, adminCred, "", map[string]string{
		"x-amz-acl": "public-read",
	}))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "AccessControlListNotSupported" {
		t.Fatalf("PutBucketAcl public-read = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-cas?acl", "", nil, adminCred, "", map[string]string{
		"x-amz-acl": "private",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("PutBucketAcl private = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodGet, "/bkt-cas?acl", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<AccessControlPolicy") {
		t.Fatalf("GetBucketAcl = %d %s", rec.Code, rec.Body.String())
	}

	// Put an object in bkt-mem, confirm DeleteBucket fails with 409 BucketNotEmpty, then delete object & bucket and confirm metrics pruned.
	rec = env.do(env.newSignedReq(http.MethodPut, "/bkt-mem/temp.txt", "", []byte("hello"), adminCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("PutObject bkt-mem/temp.txt = %d %s", rec.Code, rec.Body.String())
	}
	if err := env.svc.Metrics.RefreshBuckets(env.ctx(), env.svc.Store); err != nil {
		t.Fatalf("RefreshBuckets: %v", err)
	}
	rec = env.do(env.newSignedReq(http.MethodDelete, "/bkt-mem", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusConflict || decodeErrorXML(t, rec.Body.Bytes()).Code != "BucketNotEmpty" {
		t.Fatalf("DeleteBucket non-empty = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodDelete, "/bkt-mem/temp.txt", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DeleteObject = %d", rec.Code)
	}
	rec = env.do(env.newSignedReq(http.MethodDelete, "/bkt-mem", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DeleteBucket empty = %d %s", rec.Code, rec.Body.String())
	}

	var promBuf bytes.Buffer
	if err := env.svc.Metrics.WritePrometheus(&promBuf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	prom := promBuf.String()
	if strings.Contains(prom, `bucket="bkt-mem"`) {
		t.Fatalf("deleted bucket bkt-mem still present in Prometheus output:\n%s", prom)
	}
	if !strings.Contains(prom, `snowy_s3_operations_total{operation="CreateBucket",status="ok"}`) {
		t.Fatalf("missing CreateBucket metric in:\n%s", prom)
	}
	if !strings.Contains(prom, `snowy_auth_outcomes_total{mechanism="sigv4_header",outcome="success"}`) {
		t.Fatalf("missing sigv4_header auth metric in:\n%s", prom)
	}
}

func TestPolicyAnonymousBoundaryCORSAndUnrecognizedSubresources(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("admin-policy", models.RoleAdmin)
	cred := env.createCred(admin, "admin-key", "AKIAPOL0001", "secret-policy-1", models.CredentialGrants{Inherit: true})
	readOnlyCred := env.createCred(admin, "ro-key", "AKIAPOLRO01", "secret-ro-1", models.CredentialGrants{
		Rules: []models.CredentialGrant{{Bucket: "pub-bkt", Actions: []models.GrantPermission{models.PermRead}}},
	})

	if rec := env.do(env.newSignedReq(http.MethodPut, "/pub-bkt", "", nil, cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket = %d", rec.Code)
	}
	if rec := env.do(env.newSignedReq(http.MethodPut, "/pub-bkt/hello.txt", "", []byte("public-data"), cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("PutObject = %d", rec.Code)
	}

	// Unsigned request on missing bucket -> 404 NoSuchBucket; on private bucket -> 403 AccessDenied.
	rec := env.do(httptest.NewRequest(http.MethodGet, "http://s3.local:9000/does-not-exist/a.txt", nil))
	if rec.Code != http.StatusNotFound || decodeErrorXML(t, rec.Body.Bytes()).Code != "NoSuchBucket" {
		t.Fatalf("unsigned missing bucket = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(httptest.NewRequest(http.MethodGet, "http://s3.local:9000/pub-bkt/hello.txt", nil))
	if rec.Code != http.StatusForbidden || decodeErrorXML(t, rec.Body.Bytes()).Code != "AccessDenied" {
		t.Fatalf("unsigned private bucket = %d %s", rec.Code, rec.Body.String())
	}

	// GetBucketPolicy on private -> 404 NoSuchBucketPolicy.
	rec = env.do(env.newSignedReq(http.MethodGet, "/pub-bkt?policy", "", nil, cred, "", nil))
	if rec.Code != http.StatusNotFound || decodeErrorXML(t, rec.Body.Bytes()).Code != "NoSuchBucketPolicy" {
		t.Fatalf("GetBucketPolicy private = %d %s", rec.Code, rec.Body.String())
	}

	// Non-manage credential cannot PutBucketPolicy.
	downloadPolicy := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub-bkt/*"}]}`)
	rec = env.do(env.newSignedReq(http.MethodPut, "/pub-bkt?policy", "", downloadPolicy, readOnlyCred, "", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-manage PutBucketPolicy = %d, want 403", rec.Code)
	}

	// Unsupported policy (PutObject / Deny / Condition) rejected with 400 MalformedPolicy.
	badPolicy := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::pub-bkt/*"}]}`)
	rec = env.do(env.newSignedReq(http.MethodPut, "/pub-bkt?policy", "", badPolicy, cred, "", nil))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "MalformedPolicy" {
		t.Fatalf("bad PutBucketPolicy = %d %s", rec.Code, rec.Body.String())
	}

	// Put download policy -> unsigned GET/HEAD succeed, unsigned ListObjects fails 403.
	rec = env.do(env.newSignedReq(http.MethodPut, "/pub-bkt?policy", "", downloadPolicy, cred, "", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PutBucketPolicy download = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(httptest.NewRequest(http.MethodGet, "http://s3.local:9000/pub-bkt/hello.txt", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "public-data" {
		t.Fatalf("unsigned GET download bucket = %d %q", rec.Code, rec.Body.String())
	}
	// response-* override rejected on unsigned GET.
	rec = env.do(httptest.NewRequest(http.MethodGet, "http://s3.local:9000/pub-bkt/hello.txt?response-content-type=text/plain", nil))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidRequest" {
		t.Fatalf("unsigned response-* override = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(httptest.NewRequest(http.MethodGet, "http://s3.local:9000/pub-bkt?list-type=2", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned ListObjects on download bucket = %d, want 403", rec.Code)
	}

	// Upgrade to public policy -> unsigned ListObjects, HeadBucket, GetBucketLocation succeed.
	publicPolicy := []byte(`{
		"Version":"2012-10-17",
		"Statement":[
			{"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::pub-bkt/*"},
			{"Effect":"Allow","Principal":"*","Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":"arn:aws:s3:::pub-bkt"}
		]
	}`)
	rec = env.do(env.newSignedReq(http.MethodPut, "/pub-bkt?policy", "", publicPolicy, cred, "", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PutBucketPolicy public = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodGet, "/pub-bkt?policy", "", nil, cred, "", nil))
	if rec.Code != http.StatusOK || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("GetBucketPolicy public = %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodGet, "http://s3.local:9000/pub-bkt?list-type=2"},
		{http.MethodHead, "http://s3.local:9000/pub-bkt"},
		{http.MethodGet, "http://s3.local:9000/pub-bkt?location"},
	} {
		r := env.do(httptest.NewRequest(tc.method, tc.target, nil))
		if r.Code != http.StatusOK {
			t.Fatalf("unsigned %s %s on public bucket = %d %s", tc.method, tc.target, r.Code, r.Body.String())
		}
	}

	// Invalid SigV4 signature on PUBLIC bucket MUST return 403 and NEVER fall back to anonymous!
	badCred := cred
	badCred.secretKey = "wrong-secret"
	rec = env.do(env.newSignedReq(http.MethodGet, "/pub-bkt/hello.txt", "", nil, badCred, "", nil))
	if rec.Code != http.StatusForbidden || decodeErrorXML(t, rec.Body.Bytes()).Code != "SignatureDoesNotMatch" {
		t.Fatalf("bad SigV4 on public bucket = %d %s, want 403 SignatureDoesNotMatch", rec.Code, rec.Body.String())
	}

	// Expired credential on PUBLIC bucket MUST return 403 ExpiredToken and NEVER fall back!
	past := env.now.Add(-time.Hour)
	expiredCred := env.createCred(admin, "exp-key", "AKIAEXP0001", "secret-exp-1", models.CredentialGrants{Inherit: true}, func(c *models.S3Credential) {
		c.ExpiresAt = &past
	})
	rec = env.do(env.newSignedReq(http.MethodGet, "/pub-bkt/hello.txt", "", nil, expiredCred, "", nil))
	if rec.Code != http.StatusForbidden || decodeErrorXML(t, rec.Body.Bytes()).Code != "ExpiredToken" {
		t.Fatalf("expired cred on public bucket = %d %s, want 403 ExpiredToken", rec.Code, rec.Body.String())
	}

	// DeleteBucketPolicy resets to private.
	rec = env.do(env.newSignedReq(http.MethodDelete, "/pub-bkt?policy", "", nil, cred, "", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DeleteBucketPolicy = %d", rec.Code)
	}
	rec = env.do(httptest.NewRequest(http.MethodGet, "http://s3.local:9000/pub-bkt/hello.txt", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned GET after DeleteBucketPolicy = %d, want 403", rec.Code)
	}

	// CORS lifecycle & unauthenticated OPTIONS preflight on PRIVATE bucket.
	rec = env.do(env.newSignedReq(http.MethodGet, "/pub-bkt?cors", "", nil, cred, "", nil))
	if rec.Code != http.StatusNotFound || decodeErrorXML(t, rec.Body.Bytes()).Code != "NoSuchCORSConfiguration" {
		t.Fatalf("GetBucketCors empty = %d %s", rec.Code, rec.Body.String())
	}
	// Missing bucket OPTIONS preflight -> 403.
	optReq := httptest.NewRequest(http.MethodOptions, "http://s3.local:9000/no-such-bucket/obj", nil)
	optReq.Header.Set("Origin", "https://app.example.test")
	optReq.Header.Set("Access-Control-Request-Method", "PUT")
	rec = env.do(optReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("OPTIONS missing bucket = %d, want 403", rec.Code)
	}
	// OPTIONS without Origin -> 400 InvalidRequest (never 501).
	rec = env.do(httptest.NewRequest(http.MethodOptions, "http://s3.local:9000/pub-bkt/hello.txt", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("OPTIONS without Origin = %d, want 400", rec.Code)
	}

	corsXML := []byte(`<CORSConfiguration>
		<CORSRule>
			<AllowedOrigin>https://app.example.test</AllowedOrigin>
			<AllowedMethod>GET</AllowedMethod>
			<AllowedMethod>PUT</AllowedMethod>
			<AllowedHeader>x-amz-*</AllowedHeader>
			<ExposeHeader>ETag</ExposeHeader>
			<MaxAgeSeconds>600</MaxAgeSeconds>
		</CORSRule>
	</CORSConfiguration>`)
	rec = env.do(env.newSignedReq(http.MethodPut, "/pub-bkt?cors", "", corsXML, cred, "", map[string]string{
		"Content-MD5": md5Base64(corsXML),
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("PutBucketCors = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodGet, "/pub-bkt?cors", "", nil, cred, "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://app.example.test") {
		t.Fatalf("GetBucketCors = %d %s", rec.Code, rec.Body.String())
	}

	// Unauthenticated OPTIONS preflight succeeds on private bucket with matching CORS rule!
	optReq = httptest.NewRequest(http.MethodOptions, "http://s3.local:9000/pub-bkt/hello.txt", nil)
	optReq.Header.Set("Origin", "https://app.example.test")
	optReq.Header.Set("Access-Control-Request-Method", "PUT")
	optReq.Header.Set("Access-Control-Request-Headers", "x-amz-date, x-amz-content-sha256")
	rec = env.do(optReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("OPTIONS allowed = %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.test" {
		t.Fatalf("ACAO = %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(rec.Header().Get("Access-Control-Allow-Methods"), "PUT") {
		t.Fatalf("ACAM = %q", rec.Header().Get("Access-Control-Allow-Methods"))
	}
	if rec.Header().Get("Vary") == "" {
		t.Fatal("missing Vary header on OPTIONS preflight")
	}

	// Disallowed method on OPTIONS -> 403.
	optDeny := httptest.NewRequest(http.MethodOptions, "http://s3.local:9000/pub-bkt/hello.txt", nil)
	optDeny.Header.Set("Origin", "https://app.example.test")
	optDeny.Header.Set("Access-Control-Request-Method", "DELETE")
	if rec = env.do(optDeny); rec.Code != http.StatusForbidden {
		t.Fatalf("OPTIONS disallowed method = %d, want 403", rec.Code)
	}

	// Normal non-preflight GET carrying Origin receives CORS headers (even on 403 error and 200 success).
	rec = env.do(env.newSignedReq(http.MethodGet, "/pub-bkt/hello.txt", "", nil, cred, "", map[string]string{
		"Origin": "https://app.example.test",
	}))
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.test" {
		t.Fatalf("GET with Origin = %d ACAO=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Expose-Headers") != "ETag" {
		t.Fatalf("ACEH = %q, want ETag", rec.Header().Get("Access-Control-Expose-Headers"))
	}

	// DeleteBucketCors removes rules.
	if rec = env.do(env.newSignedReq(http.MethodDelete, "/pub-bkt?cors", "", nil, cred, "", nil)); rec.Code != http.StatusNoContent {
		t.Fatalf("DeleteBucketCors = %d", rec.Code)
	}

	// Closed subresource allowlist: unrecognized subresources return 501 NotImplemented
	// and DELETE /{bucket}?encryption / ?lifecycle NEVER deletes the bucket!
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodDelete, "/pub-bkt?replication"},
		{http.MethodGet, "/pub-bkt?accelerate"},
		{http.MethodGet, "/pub-bkt?requestPayment"},
		{http.MethodGet, "/pub-bkt?logging"},
		{http.MethodGet, "/pub-bkt/hello.txt?restore"},
		{http.MethodGet, "/pub-bkt/hello.txt?location"},
		{http.MethodGet, "/pub-bkt/hello.txt?encryption"},
		{http.MethodGet, "/pub-bkt/hello.txt?publicAccessBlock"},
		{http.MethodGet, "/pub-bkt/hello.txt?policyStatus"},
		{http.MethodGet, "/pub-bkt/hello.txt?website"},
		{http.MethodDelete, "/pub-bkt/hello.txt?policy"},
	} {
		r := env.do(env.newSignedReq(tc.method, tc.target, "", nil, cred, "", nil))
		if r.Code != http.StatusNotImplemented || decodeErrorXML(t, r.Body.Bytes()).Code != "NotImplemented" {
			t.Fatalf("%s %s = %d %s, want 501 NotImplemented", tc.method, tc.target, r.Code, r.Body.String())
		}
	}
	// Confirm bucket and object survived DELETE ?encryption / ?lifecycle untouched!
	rec = env.do(env.newSignedReq(http.MethodGet, "/pub-bkt/hello.txt", "", nil, cred, "", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "public-data" {
		t.Fatalf("bucket/object damaged after unsupported DELETE subresource: %d %q", rec.Code, rec.Body.String())
	}
}

func TestVirtualHostedAndUncleanedRawPaths(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{S3Domain: "s3.example.test"})
	admin := env.createUser("vh-admin", models.RoleAdmin)
	cred := env.createCred(admin, "vh-key", "AKIAVH00001", "secret-vh-1", models.CredentialGrants{Inherit: true})

	// Create dotted bucket via path-style.
	if rec := env.do(env.newSignedReq(http.MethodPut, "/my.dotted.bucket", "s3.example.test:9000", nil, cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket dotted = %d %s", rec.Code, rec.Body.String())
	}

	// Virtual-hosted PutObject, GetObject, and ListObjects on GET /.
	vhHost := "my.dotted.bucket.s3.example.test:9000"
	rec := env.do(env.newSignedReq(http.MethodPut, "/models/weights.bin", vhHost, []byte("weights-payload"), cred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("VH PutObject = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodGet, "/models/weights.bin", vhHost, nil, cred, "", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "weights-payload" {
		t.Fatalf("VH GetObject = %d %q", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodGet, "/?list-type=2", vhHost, nil, cred, "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<Key>models/weights.bin</Key>") {
		t.Fatalf("VH ListObjectsV2 = %d %s", rec.Code, rec.Body.String())
	}

	// Uncleaned raw paths preserving //, ., .., +, spaces, and Unicode without 301 redirect.
	rawTargets := []struct {
		rawPath string
		wantKey string
	}{
		{"/my.dotted.bucket/a//b.txt", "a//b.txt"},
		{"/my.dotted.bucket/x/../y/./file+1%20test.txt", "x/../y/./file+1 test.txt"},
		{"/my.dotted.bucket/caf%C3%A9/%E6%97%A5%E6%9C%AC%E8%AA%9E.txt", "café/日本語.txt"},
	}
	for _, tc := range rawTargets {
		payload := []byte("payload:" + tc.wantKey)
		rPut := env.do(env.newSignedReq(http.MethodPut, tc.rawPath, "s3.example.test:9000", payload, cred, "", nil))
		if rPut.Code != http.StatusOK {
			t.Fatalf("PUT %s = %d %s", tc.rawPath, rPut.Code, rPut.Body.String())
		}
		rGet := env.do(env.newSignedReq(http.MethodGet, tc.rawPath, "s3.example.test:9000", nil, cred, "", nil))
		if rGet.Code != http.StatusOK || rGet.Body.String() != string(payload) {
			t.Fatalf("GET %s = %d %q, want %q", tc.rawPath, rGet.Code, rGet.Body.String(), payload)
		}
		if _, err := env.svc.Store.HeadObject(env.ctx(), storage.HeadObjectInput{Bucket: "my.dotted.bucket", Key: tc.wantKey}); err != nil {
			t.Fatalf("HeadObject(%q): %v", tc.wantKey, err)
		}
	}
}

func TestObjectOperationsChunkedChecksumsRangesPreconditionsCopyRename(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("obj-admin", models.RoleAdmin)
	cred := env.createCred(admin, "obj-key", "AKIAOBJ0001", "secret-obj-1", models.CredentialGrants{Inherit: true})

	for _, b := range []struct {
		name string
		kind string
	}{
		{"src-cas", "cas"},
		{"dst-ft", "filetree"},
		{"dst-mem", "memory"},
	} {
		rec := env.do(env.newSignedReq(http.MethodPut, "/"+b.name, "", nil, cred, "", map[string]string{
			"X-Snowy-Storage-Type": b.kind,
		}))
		if rec.Code != http.StatusOK {
			t.Fatalf("CreateBucket %s = %d %s", b.name, rec.Code, rec.Body.String())
		}
	}

	// PutObject with Content-Type, x-amz-meta-*, Content-MD5, upfront CRC32C, and If-None-Match: *.
	data := []byte("0123456789abcdefghij")
	wantCRC32C := crc32cBase64(data)
	rec := env.do(env.newSignedReq(http.MethodPut, "/src-cas/item.txt", "", data, cred, "", map[string]string{
		"Content-Type":          "text/plain; charset=utf-8",
		"Content-MD5":           md5Base64(data),
		"x-amz-checksum-crc32c": wantCRC32C,
		"x-amz-meta-Author":     "snowy",
		"If-None-Match":         "*",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("PutObject = %d %s", rec.Code, rec.Body.String())
	}
	etag := rec.Header().Get("ETag")
	if !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) {
		t.Fatalf("ETag = %q, want quoted", etag)
	}
	if rec.Header().Get("x-amz-checksum-crc32c") != wantCRC32C {
		t.Fatalf("echoed crc32c = %q, want %q", rec.Header().Get("x-amz-checksum-crc32c"), wantCRC32C)
	}

	// If-None-Match: * on existing key fails with 412 PreconditionFailed.
	rec = env.do(env.newSignedReq(http.MethodPut, "/src-cas/item.txt", "", data, cred, "", map[string]string{
		"If-None-Match": "*",
	}))
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("PutObject If-None-Match:* existing = %d, want 412", rec.Code)
	}

	// HeadObject + GetObject ranges, preconditions, metadata, response-* overrides.
	rec = env.do(env.newSignedReq(http.MethodHead, "/src-cas/item.txt", "", nil, cred, "", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rawHeaderVal(rec.Header(), "x-amz-meta-author") != "snowy" || rec.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatalf("HeadObject = %d headers=%v bodyLen=%d", rec.Code, rec.Header(), rec.Body.Len())
	}

	rec = env.do(env.newSignedReq(http.MethodGet, "/src-cas/item.txt?response-content-disposition=attachment&response-content-type=application/custom", "", nil, cred, "", map[string]string{
		"Range": "bytes=4-9",
	}))
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "456789" {
		t.Fatalf("Range GetObject = %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Range") != "bytes 4-9/20" || rec.Header().Get("Content-Disposition") != "attachment" || rec.Header().Get("Content-Type") != "application/custom" {
		t.Fatalf("Range/override headers = %v", rec.Header())
	}

	// Out-of-bounds range -> 416 InvalidRange.
	rec = env.do(env.newSignedReq(http.MethodGet, "/src-cas/item.txt", "", nil, cred, "", map[string]string{
		"Range": "bytes=100-200",
	}))
	if rec.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("invalid range = %d, want 416", rec.Code)
	}

	// If-None-Match matching -> 304 Not Modified with empty body and ETag validator header.
	rec = env.do(env.newSignedReq(http.MethodGet, "/src-cas/item.txt", "", nil, cred, "", map[string]string{
		"If-None-Match": etag,
	}))
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 || rec.Header().Get("ETag") != etag {
		t.Fatalf("If-None-Match = %d body=%q etag=%q, want 304 empty etag=%q", rec.Code, rec.Body.String(), rec.Header().Get("ETag"), etag)
	}

	// If-Match mismatch -> 412 PreconditionFailed.
	rec = env.do(env.newSignedReq(http.MethodGet, "/src-cas/item.txt", "", nil, cred, "", map[string]string{
		"If-Match": `"00000000000000000000000000000000"`,
	}))
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("If-Match mismatch = %d, want 412", rec.Code)
	}

	// Presigned GET succeeds; expired presigned GET returns 403.
	rec = env.do(env.presignURL(http.MethodGet, "/src-cas/item.txt?response-cache-control=no-cache", "", cred, env.now, 300))
	if rec.Code != http.StatusOK || rec.Body.String() != string(data) || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("presigned GET = %d %q cc=%q", rec.Code, rec.Body.String(), rec.Header().Get("Cache-Control"))
	}
	rec = env.do(env.presignURL(http.MethodGet, "/src-cas/item.txt", "", cred, env.now.Add(-10*time.Minute), 60))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired presigned GET = %d, want 403", rec.Code)
	}

	// Streaming aws-chunked upload with trailing CRC32C checksum (valid + corrupted).
	chunkPayload := []byte("hello-aws-chunked-trailer")
	goodTrailerCRC := crc32cBase64(chunkPayload)
	streamBody := buildUnsignedTrailerStream(chunkPayload, "x-amz-checksum-crc32c", goodTrailerCRC)
	rec = env.do(env.newSignedReq(http.MethodPut, "/src-cas/chunked.bin", "", streamBody, cred, sigv4.StreamingUnsignedPayloadTrailer, map[string]string{
		"Content-Encoding":             "aws-chunked",
		"X-Amz-Decoded-Content-Length": strconv.Itoa(len(chunkPayload)),
		"X-Amz-Trailer":                "x-amz-checksum-crc32c",
		"X-Amz-Sdk-Checksum-Algorithm": "CRC32C",
	}))
	if rec.Code != http.StatusOK || rec.Header().Get("x-amz-checksum-crc32c") != goodTrailerCRC {
		t.Fatalf("aws-chunked PutObject = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodGet, "/src-cas/chunked.bin", "", nil, cred, "", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != string(chunkPayload) {
		t.Fatalf("GET chunked.bin = %d %q", rec.Code, rec.Body.String())
	}

	// Corrupted trailing checksum -> 400 BadDigest and key not committed.
	badStream := buildUnsignedTrailerStream(chunkPayload, "x-amz-checksum-crc32c", crc32cBase64([]byte("wrong")))
	rec = env.do(env.newSignedReq(http.MethodPut, "/src-cas/corrupt.bin", "", badStream, cred, sigv4.StreamingUnsignedPayloadTrailer, map[string]string{
		"Content-Encoding":             "aws-chunked",
		"X-Amz-Decoded-Content-Length": strconv.Itoa(len(chunkPayload)),
		"X-Amz-Trailer":                "x-amz-checksum-crc32c",
	}))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "BadDigest" {
		t.Fatalf("bad trailer PutObject = %d %s, want 400 BadDigest", rec.Code, rec.Body.String())
	}
	if rec = env.do(env.newSignedReq(http.MethodHead, "/src-cas/corrupt.bin", "", nil, cred, "", nil)); rec.Code != http.StatusNotFound {
		t.Fatalf("corrupt.bin should not exist, got %d", rec.Code)
	}

	// CopyObject cross-kind (cas -> filetree with REPLACE metadata) + RBAC check.
	rec = env.do(env.newSignedReq(http.MethodPut, "/dst-ft/copied.txt", "", nil, cred, "", map[string]string{
		"X-Amz-Copy-Source":        "/src-cas/item.txt",
		"X-Amz-Metadata-Directive": "REPLACE",
		"Content-Type":             "text/markdown",
		"x-amz-meta-copied":        "yes",
	}))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<CopyObjectResult") {
		t.Fatalf("CopyObject = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(env.newSignedReq(http.MethodHead, "/dst-ft/copied.txt", "", nil, cred, "", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/markdown" || rawHeaderVal(rec.Header(), "x-amz-meta-copied") != "yes" || rawHeaderVal(rec.Header(), "x-amz-meta-author") != "" {
		t.Fatalf("copied HeadObject = %d headers=%v", rec.Code, rec.Header())
	}

	// RenameObject: write-only credential rejected 403; delete+write succeeds atomically across cas, filetree, memory.
	writeOnlyCred := env.createCred(admin, "wo-key", "AKIAWO00001", "secret-wo-1", models.CredentialGrants{
		Rules: []models.CredentialGrant{{Bucket: "*", Actions: []models.GrantPermission{models.PermWrite}}},
	})
	rec = env.do(env.newSignedReq(http.MethodPut, "/src-cas/renamed.txt?renameObject", "", nil, writeOnlyCred, "", map[string]string{
		"X-Amz-Rename-Source": "item.txt",
	}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("RenameObject without delete perm = %d, want 403", rec.Code)
	}
	rec = env.do(env.newSignedReq(http.MethodPut, "/src-cas/renamed.txt?renameObject", "", nil, cred, "", map[string]string{
		"X-Amz-Rename-Source":          "item.txt",
		"X-Amz-Rename-Source-If-Match": etag,
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("RenameObject = %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(env.newSignedReq(http.MethodHead, "/src-cas/item.txt", "", nil, cred, "", nil)); rec.Code != http.StatusNotFound {
		t.Fatalf("old rename source still exists: %d", rec.Code)
	}
	if rec = env.do(env.newSignedReq(http.MethodGet, "/src-cas/renamed.txt", "", nil, cred, "", nil)); rec.Code != http.StatusOK || rec.Body.String() != string(data) {
		t.Fatalf("renamed target = %d %q", rec.Code, rec.Body.String())
	}
}

func buildUnsignedTrailerStream(payload []byte, trailerName, trailerVal string) []byte {
	var buf bytes.Buffer
	if len(payload) > 0 {
		fmt.Fprintf(&buf, "%x\r\n", len(payload))
		buf.Write(payload)
		buf.WriteString("\r\n")
	}
	buf.WriteString("0\r\n")
	fmt.Fprintf(&buf, "%s:%s\r\n", trailerName, trailerVal)
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func TestListingPaginationPrefixRBACAndDeleteObjectsPartialRBAC(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("list-admin", models.RoleAdmin)
	adminCred := env.createCred(admin, "admin-key", "AKIALIST001", "secret-list-1", models.CredentialGrants{Inherit: true})
	// Restic-style backup credential: read/write/list under backups, delete ONLY under locks/.
	resticCred := env.createCred(admin, "restic-key", "AKIAREST001", "secret-restic-1", models.CredentialGrants{
		Rules: []models.CredentialGrant{
			{Bucket: "backups", KeyPrefix: "team-a/", Actions: []models.GrantPermission{models.PermList}},
			{Bucket: "backups", KeyPrefix: "locks/", Actions: []models.GrantPermission{models.PermDelete}},
		},
	})

	if rec := env.do(env.newSignedReq(http.MethodPut, "/backups", "", nil, adminCred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket = %d", rec.Code)
	}
	keys := []string{"locks/lock-1", "snapshots/snap-1", "team-a/a 1.txt", "team-a/b+2.txt", "team-a/sub/c.txt", "team-b/secret.txt"}
	for _, k := range keys {
		escaped := "/" + "backups/" + s3.EncodeS3URL(k)
		if rec := env.do(env.newSignedReq(http.MethodPut, escaped, "", []byte(k), adminCred, "", nil)); rec.Code != http.StatusOK {
			t.Fatalf("PutObject %s = %d %s", k, rec.Code, rec.Body.String())
		}
	}

	// Prefix-scoped list RBAC: team-a/ succeeds, empty prefix and team-b/ fail 403.
	rec := env.do(env.newSignedReq(http.MethodGet, "/backups?list-type=2&prefix=team-a/", "", nil, resticCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped ListObjectsV2 team-a/ = %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(env.newSignedReq(http.MethodGet, "/backups?list-type=2", "", nil, resticCred, "", nil)); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped ListObjectsV2 empty prefix = %d, want 403", rec.Code)
	}
	if rec = env.do(env.newSignedReq(http.MethodGet, "/backups?list-type=2&prefix=team-b/", "", nil, resticCred, "", nil)); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped ListObjectsV2 team-b/ = %d, want 403", rec.Code)
	}

	// ListObjectsV2 pagination with delimiter, encoding-type=url, max-keys=1, fetch-owner=true.
	rec = env.do(env.newSignedReq(http.MethodGet, "/backups?list-type=2&prefix=team-a/&delimiter=/&max-keys=1&encoding-type=url&fetch-owner=true", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ListObjectsV2 page 1 = %d %s", rec.Code, rec.Body.String())
	}
	var p1 s3.ListBucketResultV2
	if err := xml.Unmarshal(rec.Body.Bytes(), &p1); err != nil {
		t.Fatalf("unmarshal p1: %v", err)
	}
	if !p1.IsTruncated || p1.NextContinuationToken == "" || len(p1.Contents) != 1 || p1.Contents[0].Key != "team-a/a%201.txt" || p1.Contents[0].Owner == nil {
		t.Fatalf("unexpected p1 = %+v", p1)
	}

	// Page 2 using ContinuationToken.
	rec = env.do(env.newSignedReq(http.MethodGet, "/backups?list-type=2&prefix=team-a/&delimiter=/&max-keys=2&encoding-type=url&continuation-token="+url.QueryEscape(p1.NextContinuationToken), "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ListObjectsV2 page 2 = %d %s", rec.Code, rec.Body.String())
	}
	var p2 s3.ListBucketResultV2
	if err := xml.Unmarshal(rec.Body.Bytes(), &p2); err != nil {
		t.Fatalf("unmarshal p2: %v", err)
	}
	if p2.IsTruncated || len(p2.Contents) != 1 || p2.Contents[0].Key != "team-a/b%2B2.txt" || len(p2.CommonPrefixes) != 1 || p2.CommonPrefixes[0].Prefix != "team-a/sub/" {
		t.Fatalf("unexpected p2 = %+v", p2)
	}

	// ListObjects v1 pagination with marker/NextMarker.
	rec = env.do(env.newSignedReq(http.MethodGet, "/backups?prefix=team-a/&delimiter=/&max-keys=1", "", nil, adminCred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ListObjects v1 = %d %s", rec.Code, rec.Body.String())
	}
	var v1 s3.ListBucketResultV1
	if err := xml.Unmarshal(rec.Body.Bytes(), &v1); err != nil {
		t.Fatalf("unmarshal v1: %v", err)
	}
	if !v1.IsTruncated || v1.NextMarker == "" || len(v1.Contents) != 1 || v1.Contents[0].Owner == nil {
		t.Fatalf("unexpected v1 = %+v", v1)
	}

	// DeleteObjects: bad Content-MD5 rejected 400 BadDigest.
	delXML := []byte(`<Delete><Object><Key>locks/lock-1</Key></Object><Object><Key>snapshots/snap-1</Key></Object></Delete>`)
	rec = env.do(env.newSignedReq(http.MethodPost, "/backups?delete", "", delXML, resticCred, "", map[string]string{
		"Content-MD5": md5Base64([]byte("wrong")),
	}))
	if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "BadDigest" {
		t.Fatalf("DeleteObjects bad MD5 = %d %s", rec.Code, rec.Body.String())
	}

	// DeleteObjects with per-key RBAC: locks/lock-1 deleted, snapshots/snap-1 returns AccessDenied <Error>.
	rec = env.do(env.newSignedReq(http.MethodPost, "/backups?delete", "", delXML, resticCred, "", map[string]string{
		"Content-MD5": md5Base64(delXML),
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteObjects partial RBAC = %d %s", rec.Code, rec.Body.String())
	}
	var delRes s3.DeleteResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &delRes); err != nil {
		t.Fatalf("unmarshal DeleteResult: %v", err)
	}
	if len(delRes.Deleted) != 1 || delRes.Deleted[0].Key != "locks/lock-1" {
		t.Fatalf("DeleteResult.Deleted = %+v, want [locks/lock-1]", delRes.Deleted)
	}
	if len(delRes.Errors) != 1 || delRes.Errors[0].Key != "snapshots/snap-1" || delRes.Errors[0].Code != "AccessDenied" {
		t.Fatalf("DeleteResult.Errors = %+v, want AccessDenied for snapshots/snap-1", delRes.Errors)
	}

	// Quiet mode suppresses <Deleted> while keeping <Error>.
	quietXML := []byte(`<Delete><Quiet>true</Quiet><Object><Key>locks/lock-2</Key></Object><Object><Key>snapshots/snap-1</Key></Object></Delete>`)
	rec = env.do(env.newSignedReq(http.MethodPost, "/backups?delete", "", quietXML, resticCred, "", map[string]string{
		"Content-MD5": md5Base64(quietXML),
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteObjects quiet = %d %s", rec.Code, rec.Body.String())
	}
	var quietRes s3.DeleteResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &quietRes); err != nil {
		t.Fatalf("unmarshal quiet DeleteResult: %v", err)
	}
	if len(quietRes.Deleted) != 0 || len(quietRes.Errors) != 1 {
		t.Fatalf("quiet DeleteResult = %+v, want 0 deleted & 1 error", quietRes)
	}
}

func TestMultipartFullLifecycleAndAbortRBAC(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("mp-admin", models.RoleAdmin)
	cred := env.createCred(admin, "mp-key", "AKIAMP00001", "secret-mp-1", models.CredentialGrants{Inherit: true})
	manageOnly := env.createCred(admin, "mp-mgr", "AKIAMPMGR01", "secret-mp-mgr", models.CredentialGrants{
		Rules: []models.CredentialGrant{{Bucket: "mp-bkt", Actions: []models.GrantPermission{models.PermManage}}},
	})
	readOnly := env.createCred(admin, "mp-ro", "AKIAMPRO001", "secret-mp-ro", models.CredentialGrants{
		Rules: []models.CredentialGrant{{Bucket: "mp-bkt", Actions: []models.GrantPermission{models.PermRead}}},
	})

	if rec := env.do(env.newSignedReq(http.MethodPut, "/mp-bkt", "", nil, cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket = %d", rec.Code)
	}
	// Seed a >= 5 MiB source object for UploadPartCopy!
	part1Data := bytes.Repeat([]byte("A"), 5<<20)
	if rec := env.do(env.newSignedReq(http.MethodPut, "/mp-bkt/seed.bin", "", part1Data, cred, sigv4.UnsignedPayload, nil)); rec.Code != http.StatusOK {
		t.Fatalf("PutObject seed = %d %s", rec.Code, rec.Body.String())
	}

	// CreateMultipartUpload.
	rec := env.do(env.newSignedReq(http.MethodPost, "/mp-bkt/assembled.bin?uploads", "", nil, cred, "", map[string]string{
		"Content-Type":    "application/octet-stream",
		"x-amz-meta-kind": "multipart",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateMultipartUpload = %d %s", rec.Code, rec.Body.String())
	}
	var initRes s3.InitiateMultipartUploadResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &initRes); err != nil {
		t.Fatalf("unmarshal initRes: %v", err)
	}
	uploadID := initRes.UploadID

	// UploadPartCopy for part 1 (5 MiB range copy).
	rec = env.do(env.newSignedReq(http.MethodPut, "/mp-bkt/assembled.bin?partNumber=1&uploadId="+url.QueryEscape(uploadID), "", nil, cred, "", map[string]string{
		"X-Amz-Copy-Source":       "/mp-bkt/seed.bin",
		"X-Amz-Copy-Source-Range": fmt.Sprintf("bytes=0-%d", (5<<20)-1),
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("UploadPartCopy = %d %s", rec.Code, rec.Body.String())
	}
	var copyPartRes s3.CopyPartResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &copyPartRes); err != nil {
		t.Fatalf("unmarshal CopyPartResult: %v", err)
	}

	// UploadPart for part 2 using aws-chunked + CRC32C trailer.
	part2Data := []byte("tail-part-2")
	part2CRC := crc32cBase64(part2Data)
	part2Stream := buildUnsignedTrailerStream(part2Data, "x-amz-checksum-crc32c", part2CRC)
	rec = env.do(env.newSignedReq(http.MethodPut, "/mp-bkt/assembled.bin?partNumber=2&uploadId="+url.QueryEscape(uploadID), "", part2Stream, cred, sigv4.StreamingUnsignedPayloadTrailer, map[string]string{
		"Content-Encoding":             "aws-chunked",
		"X-Amz-Decoded-Content-Length": strconv.Itoa(len(part2Data)),
		"X-Amz-Trailer":                "x-amz-checksum-crc32c",
	}))
	if rec.Code != http.StatusOK || rec.Header().Get("x-amz-checksum-crc32c") != part2CRC {
		t.Fatalf("UploadPart 2 = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	part2ETag := rec.Header().Get("ETag")

	// ListMultipartUploads (manage-only allowed; read-only denied).
	if rec = env.do(env.newSignedReq(http.MethodGet, "/mp-bkt?uploads", "", nil, readOnly, "", nil)); rec.Code != http.StatusForbidden {
		t.Fatalf("readOnly ListMultipartUploads = %d, want 403", rec.Code)
	}
	rec = env.do(env.newSignedReq(http.MethodGet, "/mp-bkt?uploads", "", nil, manageOnly, "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), uploadID) {
		t.Fatalf("manageOnly ListMultipartUploads = %d %s", rec.Code, rec.Body.String())
	}

	// ListParts.
	rec = env.do(env.newSignedReq(http.MethodGet, "/mp-bkt/assembled.bin?uploadId="+url.QueryEscape(uploadID), "", nil, cred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ListParts = %d %s", rec.Code, rec.Body.String())
	}
	var listPartsRes s3.ListPartsResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &listPartsRes); err != nil {
		t.Fatalf("unmarshal ListPartsResult: %v", err)
	}
	if len(listPartsRes.Parts) != 2 {
		t.Fatalf("ListParts count = %d, want 2", len(listPartsRes.Parts))
	}

	// CompleteMultipartUpload.
	compXML := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part><Part><PartNumber>2</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`,
		copyPartRes.ETag, part2ETag)
	rec = env.do(env.newSignedReq(http.MethodPost, "/mp-bkt/assembled.bin?uploadId="+url.QueryEscape(uploadID), "", []byte(compXML), cred, "", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("CompleteMultipartUpload = %d %s", rec.Code, rec.Body.String())
	}
	var compRes s3.CompleteMultipartUploadResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &compRes); err != nil {
		t.Fatalf("unmarshal CompleteMultipartUploadResult: %v", err)
	}
	if !strings.HasSuffix(strings.Trim(compRes.ETag, `"`), "-2") {
		t.Fatalf("multipart ETag = %q, want *-2", compRes.ETag)
	}

	// Verify assembled object size & metadata.
	rec = env.do(env.newSignedReq(http.MethodHead, "/mp-bkt/assembled.bin", "", nil, cred, "", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Length") != strconv.Itoa((5<<20)+len(part2Data)) || rawHeaderVal(rec.Header(), "x-amz-meta-kind") != "multipart" {
		t.Fatalf("assembled HeadObject = %d headers=%v", rec.Code, rec.Header())
	}

	// AbortMultipartUpload: read-only denied 403, manage-only allowed 204!
	rec = env.do(env.newSignedReq(http.MethodPost, "/mp-bkt/abort-me.bin?uploads", "", nil, cred, "", nil))
	var abortInit s3.InitiateMultipartUploadResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &abortInit); err != nil {
		t.Fatalf("unmarshal abortInit: %v", err)
	}
	if rec = env.do(env.newSignedReq(http.MethodDelete, "/mp-bkt/abort-me.bin?uploadId="+url.QueryEscape(abortInit.UploadID), "", nil, readOnly, "", nil)); rec.Code != http.StatusForbidden {
		t.Fatalf("readOnly AbortMultipartUpload = %d, want 403", rec.Code)
	}
	if rec = env.do(env.newSignedReq(http.MethodDelete, "/mp-bkt/abort-me.bin?uploadId="+url.QueryEscape(abortInit.UploadID), "", nil, manageOnly, "", nil)); rec.Code != http.StatusNoContent {
		t.Fatalf("manageOnly AbortMultipartUpload = %d %s, want 204", rec.Code, rec.Body.String())
	}
}

func TestBrowserPostUploadStatusesRedirectAndBounds(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("post-admin", models.RoleAdmin)
	cred := env.createCred(admin, "post-key", "AKIAPOST001", "secret-post-1", models.CredentialGrants{Inherit: true})
	readOnly := env.createCred(admin, "post-ro", "AKIAPOSTRO1", "secret-post-ro", models.CredentialGrants{
		Rules: []models.CredentialGrant{{Bucket: "uploads", Actions: []models.GrantPermission{models.PermRead}}},
	})

	if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:        "uploads",
		StorageType: storage.StorageMemory,
		OwnerID:     &admin.ID,
		MaxBytes:    64,
	}); err != nil {
		t.Fatalf("CreateBucket uploads: %v", err)
	}

	buildPost := func(c testCred, fields map[string]string, conditions []any, filename string, fileData []byte, fileFirst bool) *http.Request {
		amzDate := env.now.UTC().Format(sigv4.ISO8601BasicFormat)
		scope := sigv4.Scope{
			Date:    env.now.UTC().Format(sigv4.DateScopeFormat),
			Region:  testRegion,
			Service: testService,
		}
		policyDoc := map[string]any{
			"expiration": env.now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
			"conditions": append([]any{
				map[string]string{"bucket": "uploads"},
				map[string]string{"x-amz-algorithm": sigv4.Algorithm},
				map[string]string{"x-amz-credential": c.accessKey + "/" + scope.String()},
				map[string]string{"x-amz-date": amzDate},
			}, conditions...),
		}
		policyJSON, _ := json.Marshal(policyDoc)
		policyB64 := base64.StdEncoding.EncodeToString(policyJSON)
		kSigning := testDeriveSigningKey([]byte(c.secretKey), scope)
		sigHex := hex.EncodeToString(testHMAC(kSigning, []byte(policyB64)))

		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		writeFile := func() {
			fw, _ := mw.CreateFormFile("file", filename)
			_, _ = fw.Write(fileData)
		}
		if fileFirst {
			writeFile()
		}
		allFields := map[string]string{
			"policy":           policyB64,
			"X-Amz-Algorithm":  sigv4.Algorithm,
			"X-Amz-Credential": c.accessKey + "/" + scope.String(),
			"X-Amz-Date":       amzDate,
			"X-Amz-Signature":  sigHex,
		}
		for k, v := range fields {
			allFields[k] = v
		}
		for k, v := range allFields {
			_ = mw.WriteField(k, v)
		}
		if !fileFirst {
			writeFile()
		}
		_ = mw.Close()

		req := httptest.NewRequest(http.MethodPost, "http://s3.local:9000/uploads", &buf)
		req.Host = "s3.local:9000"
		req.RequestURI = "/uploads"
		req.Header.Set("Content-Type", mw.FormDataContentType())
		return req
	}

	// 1. 201 Created with ${filename} path-traversal sanitization.
	req := buildPost(cred,
		map[string]string{
			"key":                   "inbox/${filename}",
			"Content-Type":          "text/plain",
			"success_action_status": "201",
			"x-amz-meta-src":        "browser",
		},
		[]any{
			[]any{"starts-with", "$key", "inbox/"},
			map[string]string{"Content-Type": "text/plain"},
			map[string]string{"success_action_status": "201"},
			map[string]string{"x-amz-meta-src": "browser"},
			[]any{"content-length-range", 1, 32},
		},
		"../../evil/photo.txt",
		[]byte("browser-body"),
		false,
	)
	rec := env.do(req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), "<Key>inbox/photo.txt</Key>") {
		t.Fatalf("POST 201 = %d %s", rec.Code, rec.Body.String())
	}
	getRec := env.do(env.newSignedReq(http.MethodGet, "/uploads/inbox/photo.txt", "", nil, cred, "", nil))
	if getRec.Code != http.StatusOK || getRec.Body.String() != "browser-body" || rawHeaderVal(getRec.Header(), "x-amz-meta-src") != "browser" {
		t.Fatalf("GET posted object = %d %q headers=%v", getRec.Code, getRec.Body.String(), getRec.Header())
	}

	// 2. success_action_redirect -> 303 See Other with bucket, key, etag query params.
	req = buildPost(cred,
		map[string]string{
			"key":                     "redir.txt",
			"success_action_redirect": "https://app.example.test/done?tab=1",
		},
		[]any{
			map[string]string{"key": "redir.txt"},
			map[string]string{"success_action_redirect": "https://app.example.test/done?tab=1"},
		},
		"redir.txt",
		[]byte("ok"),
		false,
	)
	rec = env.do(req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST redirect = %d %s", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || loc.Query().Get("bucket") != "uploads" || loc.Query().Get("key") != "redir.txt" || loc.Query().Get("etag") == "" {
		t.Fatalf("redirect Location = %q", rec.Header().Get("Location"))
	}

	// 3. File part before policy -> 400 InvalidPolicyDocument.
	req = buildPost(cred, map[string]string{"key": "early.txt"}, []any{map[string]string{"key": "early.txt"}}, "early.txt", []byte("x"), true)
	if rec = env.do(req); rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidPolicyDocument" {
		t.Fatalf("file-before-policy = %d %s", rec.Code, rec.Body.String())
	}

	// 4. Read-only credential -> 403 AccessDenied.
	req = buildPost(readOnly, map[string]string{"key": "denied.txt"}, []any{map[string]string{"key": "denied.txt"}}, "denied.txt", []byte("x"), false)
	if rec = env.do(req); rec.Code != http.StatusForbidden {
		t.Fatalf("readOnly POST = %d, want 403", rec.Code)
	}

	// 5. Exceeding bucket max_bytes quota -> 403 QuotaExceeded.
	req = buildPost(cred, map[string]string{"key": "too-big.bin"}, []any{
		map[string]string{"key": "too-big.bin"},
		[]any{"content-length-range", 0, 1024},
	}, "too-big.bin", bytes.Repeat([]byte("Z"), 100), false)
	if rec = env.do(req); rec.Code != http.StatusForbidden || decodeErrorXML(t, rec.Body.Bytes()).Code != "QuotaExceeded" {
		t.Fatalf("POST over quota = %d %s, want 403 QuotaExceeded", rec.Code, rec.Body.String())
	}

	// Confirm sigv4_post & quota_exceeded metrics recorded.
	var promBuf bytes.Buffer
	if err := env.svc.Metrics.WritePrometheus(&promBuf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	prom := promBuf.String()
	if !strings.Contains(prom, `snowy_auth_outcomes_total{mechanism="sigv4_post",outcome="success"}`) {
		t.Fatalf("missing sigv4_post success metric in:\n%s", prom)
	}
	if !strings.Contains(prom, `snowy_s3_operations_total{operation="PostObject",status="quota_exceeded"}`) {
		t.Fatalf("missing PostObject quota_exceeded metric in:\n%s", prom)
	}
}

func TestIdleProgressTimeoutReleasesStalledUpload(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{IdleTimeout: 120 * time.Millisecond})
	admin := env.createUser("slow-admin", models.RoleAdmin)
	cred := env.createCred(admin, "slow-key", "AKIASLOW001", "secret-slow-1", models.CredentialGrants{Inherit: true})

	if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:        "slow-bkt",
		StorageType: storage.StorageFiletree,
		OwnerID:     &admin.ID,
		MaxBytes:    1024,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	ts := httptest.NewServer(env.handler)
	defer ts.Close()

	// Stall mid-upload over a raw TCP connection while keeping the client socket open,
	// verifying the server's IdleTimeout proactively aborts the upload and releases locks/quotas.
	addr := strings.TrimPrefix(ts.URL, "http://")
	signProbe := httptest.NewRequest(http.MethodPut, ts.URL+"/slow-bkt/stalled.bin", http.NoBody)
	signProbe.Host = addr
	signProbe.RequestURI = "/slow-bkt/stalled.bin"
	signRequestHeader(signProbe, cred, env.now, sigv4.UnsignedPayload)

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout: %v", err)
	}
	defer func() { _ = conn.Close() }()

	var rawReq strings.Builder
	rawReq.WriteString("PUT /slow-bkt/stalled.bin HTTP/1.1\r\n")
	rawReq.WriteString("Host: " + addr + "\r\n")
	rawReq.WriteString("Content-Length: 512\r\n")
	rawReq.WriteString("Authorization: " + signProbe.Header.Get("Authorization") + "\r\n")
	rawReq.WriteString("X-Amz-Date: " + signProbe.Header.Get("X-Amz-Date") + "\r\n")
	rawReq.WriteString("X-Amz-Content-Sha256: " + sigv4.UnsignedPayload + "\r\n")
	rawReq.WriteString("\r\npartial")

	if _, err := conn.Write([]byte(rawReq.String())); err != nil {
		t.Fatalf("write partial PUT: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBytes, readErr := io.ReadAll(conn)
	if readErr != nil && len(respBytes) == 0 {
		t.Fatalf("expected server 408 RequestTimeout response within IdleTimeout, got err=%v", readErr)
	}
	if !strings.Contains(string(respBytes), "408 Request Timeout") || !strings.Contains(string(respBytes), "<Code>RequestTimeout</Code>") {
		t.Fatalf("stalled upload response = %q, want 408 RequestTimeout XML", string(respBytes))
	}
	_ = conn.Close()

	// Quota reservation and filetree keyLock MUST be released so a subsequent normal upload succeeds!
	okReq := env.newSignedReq(http.MethodPut, "/slow-bkt/stalled.bin", "", []byte("complete-body"), cred, "", nil)
	if rec := env.do(okReq); rec.Code != http.StatusOK {
		t.Fatalf("subsequent PutObject after stalled upload = %d %s", rec.Code, rec.Body.String())
	}
}

func TestOptionsPreflightEnforcesSubresourceAllowlist(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("opt-admin", models.RoleAdmin)
	cred := env.createCred(admin, "opt-key", "AKIAOPT001", "secret-opt-1", models.CredentialGrants{Inherit: true})

	if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:        "opt-bkt",
		StorageType: storage.StorageCAS,
		OwnerID:     &admin.ID,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	corsXML := `<CORSConfiguration><CORSRule><AllowedOrigin>https://app.example.test</AllowedOrigin><AllowedMethod>PUT</AllowedMethod><AllowedHeader>*</AllowedHeader></CORSRule></CORSConfiguration>`
	if rec := env.do(env.newSignedReq(http.MethodPut, "/opt-bkt?cors", "", []byte(corsXML), cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("PutBucketCors = %d %s", rec.Code, rec.Body.String())
	}

	// Unrecognized subresource on OPTIONS must return 501 NotImplemented (closed allowlist).
	reqUnsupported := httptest.NewRequest(http.MethodOptions, "http://s3.local/opt-bkt?replication", http.NoBody)
	reqUnsupported.Header.Set("Origin", "https://app.example.test")
	reqUnsupported.Header.Set("Access-Control-Request-Method", "PUT")
	if rec := env.do(reqUnsupported); rec.Code != http.StatusNotImplemented || decodeErrorXML(t, rec.Body.Bytes()).Code != "NotImplemented" {
		t.Fatalf("OPTIONS /opt-bkt?replication = %d %s, want 501 NotImplemented", rec.Code, rec.Body.String())
	}

	// Valid unauthenticated OPTIONS preflight continues to succeed without SigV4.
	reqValid := httptest.NewRequest(http.MethodOptions, "http://s3.local/opt-bkt/obj.bin", http.NoBody)
	reqValid.Header.Set("Origin", "https://app.example.test")
	reqValid.Header.Set("Access-Control-Request-Method", "PUT")
	if rec := env.do(reqValid); rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.test" {
		t.Fatalf("valid OPTIONS preflight = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
}

func TestBrowserPostRespectsInFlightRemainingBucketQuota(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("postq-admin", models.RoleAdmin)
	cred := env.createCred(admin, "postq-key", "AKIAPOSTQ1", "secret-postq-1", models.CredentialGrants{Inherit: true})

	bkt, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:        "postq-bkt",
		StorageType: storage.StorageCAS,
		OwnerID:     &admin.ID,
		MaxBytes:    100,
	})
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Hold an active 90-byte in-flight reservation so only 10 bytes remain before PutObject starts.
	res, err := env.svc.Quota.Reserve(env.ctx(), quota.ReserveRequest{
		BucketID:      bkt.ID,
		StorageType:   bkt.StorageType,
		ContentLength: 90,
		IsNewObject:   true,
	}, func(context.Context) (quota.Snapshot, error) {
		return quota.Snapshot{BucketMaxBytes: 100}, nil
	})
	if err != nil {
		t.Fatalf("Quota.Reserve: %v", err)
	}
	defer res.Release()

	if got := env.svc.Quota.InFlightBucketBytes(bkt.ID); got != 90 {
		t.Fatalf("InFlightBucketBytes = %d, want 90", got)
	}

	// Policy allows up to 500 bytes, but remaining bucket quota (10 bytes) caps postFileReader at 10 bytes.
	scope := sigv4.Scope{Date: env.now.UTC().Format(sigv4.DateScopeFormat), Region: testRegion, Service: testService}
	amzDate := env.now.UTC().Format(sigv4.ISO8601BasicFormat)
	credStr := cred.accessKey + "/" + scope.String()
	policyDoc := map[string]any{
		"expiration": env.now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
		"conditions": []any{
			map[string]string{"bucket": "postq-bkt"},
			map[string]string{"key": "capped.bin"},
			map[string]string{"x-amz-algorithm": sigv4.Algorithm},
			map[string]string{"x-amz-credential": credStr},
			map[string]string{"x-amz-date": amzDate},
			[]any{"content-length-range", 0, 500},
		},
	}
	rawPolicy, _ := json.Marshal(policyDoc)
	policyB64 := base64.StdEncoding.EncodeToString(rawPolicy)
	kSigning := testDeriveSigningKey([]byte(cred.secretKey), scope)
	sig := hex.EncodeToString(testHMAC(kSigning, []byte(policyB64)))

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, kv := range [][2]string{
		{"key", "capped.bin"},
		{"X-Amz-Algorithm", sigv4.Algorithm},
		{"X-Amz-Credential", credStr},
		{"X-Amz-Date", amzDate},
		{"policy", policyB64},
		{"X-Amz-Signature", sig},
	} {
		_ = mw.WriteField(kv[0], kv[1])
	}
	fw, _ := mw.CreateFormFile("file", "capped.bin")
	_, _ = fw.Write(bytes.Repeat([]byte("Q"), 40))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "http://s3.local:9000/postq-bkt", &body)
	req.Host = "s3.local:9000"
	req.RequestURI = "/postq-bkt"
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := env.do(req)
	if rec.Code != http.StatusForbidden || decodeErrorXML(t, rec.Body.Bytes()).Code != "QuotaExceeded" {
		t.Fatalf("POST exceeding remaining in-flight quota = %d %s, want 403 QuotaExceeded", rec.Code, rec.Body.String())
	}

	// Verify nothing was committed to the bucket.
	headRec := env.do(env.newSignedReq(http.MethodHead, "/postq-bkt/capped.bin", "", nil, cred, "", nil))
	if headRec.Code != http.StatusNotFound {
		t.Fatalf("HEAD capped.bin after quota rejection = %d, want 404", headRec.Code)
	}
}

func rawHeaderVal(h http.Header, exactKey string) string {
	vals := h[exactKey]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func TestS3ProtocolConformanceRegressions(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("compat-admin", models.RoleAdmin)
	cred := env.createCred(admin, "compat-key", "AKIACOMPAT1", "secret-compat-1", models.CredentialGrants{Inherit: true})

	for _, b := range []struct {
		name string
		kind storage.StorageType
	}{
		{"compat-cas", storage.StorageCAS},
		{"compat-ft", storage.StorageFiletree},
	} {
		if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
			Name:        b.name,
			StorageType: b.kind,
			OwnerID:     &admin.ID,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", b.name, err)
		}
	}

	t.Run("x-amz-meta lowercase on HTTP wire", func(t *testing.T) {
		putRec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/meta.txt", "", []byte("hello"), cred, "", map[string]string{
			"X-Amz-Meta-Meta1": "mymeta",
		}))
		if putRec.Code != http.StatusOK {
			t.Fatalf("PutObject = %d %s", putRec.Code, putRec.Body.String())
		}

		srv := httptest.NewServer(env.handler)
		defer srv.Close()

		req := env.newSignedReq(http.MethodGet, "/compat-cas/meta.txt", srv.Listener.Addr().String(), nil, cred, "", nil)

		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("net.Dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		if err := req.Write(conn); err != nil {
			t.Fatalf("req.Write: %v", err)
		}
		br := bufio.NewReader(conn)
		var rawHeaderLines []string
		for {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				t.Fatalf("ReadString: %v", rErr)
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				break
			}
			rawHeaderLines = append(rawHeaderLines, trimmed)
		}
		joined := strings.Join(rawHeaderLines, "\n")
		if !strings.Contains(joined, "x-amz-meta-meta1: mymeta") {
			t.Fatalf("wire response missing exact lowercase x-amz-meta-meta1 header:\n%s", joined)
		}
		if strings.Contains(joined, "X-Amz-Meta-Meta1") {
			t.Fatalf("wire response must not canonicalize x-amz-meta-meta1:\n%s", joined)
		}
	})

	t.Run("ListObjects v1 NextMarker at CommonPrefix", func(t *testing.T) {
		for _, k := range []string{"asdf", "boo/bar", "boo/baz/xyzzy", "cquux/bla", "cquux/thud"} {
			rec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/"+k, "", []byte(k), cred, "", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("PutObject(%s) = %d", k, rec.Code)
			}
		}

		assertV1Page := func(marker string, maxKeys int, wantTrunc bool, wantKeys, wantCPs []string, wantNext string) string {
			t.Helper()
			q := fmt.Sprintf("/compat-cas?delimiter=/&max-keys=%d", maxKeys)
			if marker != "" {
				q += "&marker=" + url.QueryEscape(marker)
			}
			rec := env.do(env.newSignedReq(http.MethodGet, q, "", nil, cred, "", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("ListObjects(%s) = %d %s", q, rec.Code, rec.Body.String())
			}
			var res s3.ListBucketResultV1
			if err := xml.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatalf("unmarshal ListBucketResultV1: %v", err)
			}
			var gotKeys, gotCPs []string
			for _, obj := range res.Contents {
				gotKeys = append(gotKeys, obj.Key)
			}
			for _, cp := range res.CommonPrefixes {
				gotCPs = append(gotCPs, cp.Prefix)
			}
			if res.IsTruncated != wantTrunc || res.NextMarker != wantNext || !slices.Equal(gotKeys, wantKeys) || !slices.Equal(gotCPs, wantCPs) {
				t.Fatalf("page(marker=%q,max=%d) got trunc=%v next=%q keys=%v cps=%v; want trunc=%v next=%q keys=%v cps=%v",
					marker, maxKeys, res.IsTruncated, res.NextMarker, gotKeys, gotCPs, wantTrunc, wantNext, wantKeys, wantCPs)
			}
			return res.NextMarker
		}

		// Filter out meta.txt created by earlier subtest by using a dedicated prefix bucket (compat-ft).
		for _, k := range []string{"asdf", "boo/bar", "boo/baz/xyzzy", "cquux/bla", "cquux/thud"} {
			rec := env.do(env.newSignedReq(http.MethodPut, "/compat-ft/"+k, "", []byte(k), cred, "", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("PutObject(ft/%s) = %d", k, rec.Code)
			}
		}
		assertFTPage := func(marker string, maxKeys int, wantTrunc bool, wantKeys, wantCPs []string, wantNext string) string {
			t.Helper()
			q := fmt.Sprintf("/compat-ft?delimiter=/&max-keys=%d", maxKeys)
			if marker != "" {
				q += "&marker=" + url.QueryEscape(marker)
			}
			rec := env.do(env.newSignedReq(http.MethodGet, q, "", nil, cred, "", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("ListObjects(%s) = %d %s", q, rec.Code, rec.Body.String())
			}
			var res s3.ListBucketResultV1
			if err := xml.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatalf("unmarshal ListBucketResultV1: %v", err)
			}
			var gotKeys, gotCPs []string
			for _, obj := range res.Contents {
				gotKeys = append(gotKeys, obj.Key)
			}
			for _, cp := range res.CommonPrefixes {
				gotCPs = append(gotCPs, cp.Prefix)
			}
			if res.IsTruncated != wantTrunc || res.NextMarker != wantNext || !slices.Equal(gotKeys, wantKeys) || !slices.Equal(gotCPs, wantCPs) {
				t.Fatalf("ft page(marker=%q,max=%d) got trunc=%v next=%q keys=%v cps=%v; want trunc=%v next=%q keys=%v cps=%v",
					marker, maxKeys, res.IsTruncated, res.NextMarker, gotKeys, gotCPs, wantTrunc, wantNext, wantKeys, wantCPs)
			}
			return res.NextMarker
		}

		m := assertFTPage("", 1, true, []string{"asdf"}, nil, "asdf")
		m = assertFTPage(m, 1, true, nil, []string{"boo/"}, "boo/")
		assertFTPage(m, 1, false, nil, []string{"cquux/"}, "")

		m2 := assertFTPage("", 2, true, []string{"asdf"}, []string{"boo/"}, "boo/")
		assertFTPage(m2, 2, false, nil, []string{"cquux/"}, "")

		// Also verify CAS stops at NextMarker="boo/" and advances cleanly to "cquux/".
		mCas := assertV1Page("asdf", 1, true, nil, []string{"boo/"}, "boo/")
		assertV1Page(mCas, 1, true, nil, []string{"cquux/"}, "cquux/")
	})

	t.Run("ListObjectsV2 empty continuation-token echoed", func(t *testing.T) {
		rec := env.do(env.newSignedReq(http.MethodGet, "/compat-ft?list-type=2&continuation-token=", "", nil, cred, "", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("ListObjectsV2 empty token = %d %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "<ContinuationToken></ContinuationToken>") {
			t.Fatalf("ListObjectsV2 empty token XML missing <ContinuationToken></ContinuationToken>: %s", rec.Body.String())
		}

		recNoTok := env.do(env.newSignedReq(http.MethodGet, "/compat-ft?list-type=2", "", nil, cred, "", nil))
		if recNoTok.Code != http.StatusOK || strings.Contains(recNoTok.Body.String(), "<ContinuationToken>") {
			t.Fatalf("ListObjectsV2 without token should omit <ContinuationToken>: %d %s", recNoTok.Code, recNoTok.Body.String())
		}
	})

	t.Run("304 Not Modified includes ETag and Last-Modified", func(t *testing.T) {
		putRec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/cond.txt", "", []byte("bar"), cred, "", nil))
		if putRec.Code != http.StatusOK {
			t.Fatalf("PutObject = %d", putRec.Code)
		}
		etag := putRec.Header().Get("ETag")

		recINM := env.do(env.newSignedReq(http.MethodGet, "/compat-cas/cond.txt", "", nil, cred, "", map[string]string{
			"If-None-Match": etag,
		}))
		if recINM.Code != http.StatusNotModified || recINM.Header().Get("ETag") != etag || recINM.Header().Get("Last-Modified") == "" {
			t.Fatalf("GET 304 If-None-Match = %d headers=%v, want ETag=%s", recINM.Code, recINM.Header(), etag)
		}

		future := time.Now().UTC().Add(time.Hour).Format(http.TimeFormat)
		recIMS := env.do(env.newSignedReq(http.MethodGet, "/compat-cas/cond.txt", "", nil, cred, "", map[string]string{
			"If-Modified-Since": future,
		}))
		if recIMS.Code != http.StatusNotModified || recIMS.Header().Get("ETag") != etag || recIMS.Header().Get("Last-Modified") == "" {
			t.Fatalf("GET 304 If-Modified-Since = %d headers=%v, want ETag=%s", recIMS.Code, recIMS.Header(), etag)
		}
	})

	t.Run("CopyObject self-copy requires MetadataDirective=REPLACE", func(t *testing.T) {
		putRec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/self.txt", "", []byte("foo"), cred, "", nil))
		if putRec.Code != http.StatusOK {
			t.Fatalf("PutObject = %d", putRec.Code)
		}
		recBad := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/self.txt", "", nil, cred, "", map[string]string{
			"X-Amz-Copy-Source": "/compat-cas/self.txt",
		}))
		if recBad.Code != http.StatusBadRequest || decodeErrorXML(t, recBad.Body.Bytes()).Code != "InvalidRequest" {
			t.Fatalf("self CopyObject COPY = %d %s, want 400 InvalidRequest", recBad.Code, recBad.Body.String())
		}
		recOK := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/self.txt", "", nil, cred, "", map[string]string{
			"X-Amz-Copy-Source":        "/compat-cas/self.txt",
			"X-Amz-Metadata-Directive": "REPLACE",
			"x-amz-meta-foo":           "bar",
		}))
		if recOK.Code != http.StatusOK {
			t.Fatalf("self CopyObject REPLACE = %d %s", recOK.Code, recOK.Body.String())
		}
	})

	t.Run("UploadPartCopy rejects out-of-bounds x-amz-copy-source-range", func(t *testing.T) {
		for _, bkt := range []string{"compat-cas", "compat-ft"} {
			if rec := env.do(env.newSignedReq(http.MethodPut, "/"+bkt+"/src5", "", []byte("12345"), cred, "", nil)); rec.Code != http.StatusOK {
				t.Fatalf("PutObject(%s/src5) = %d", bkt, rec.Code)
			}
			initRec := env.do(env.newSignedReq(http.MethodPost, "/"+bkt+"/dst-mp?uploads", "", nil, cred, "", nil))
			if initRec.Code != http.StatusOK {
				t.Fatalf("CreateMultipartUpload(%s) = %d", bkt, initRec.Code)
			}
			var initRes s3.InitiateMultipartUploadResult
			if err := xml.Unmarshal(initRec.Body.Bytes(), &initRes); err != nil {
				t.Fatalf("unmarshal init: %v", err)
			}
			rec := env.do(env.newSignedReq(http.MethodPut, "/"+bkt+"/dst-mp?partNumber=1&uploadId="+url.QueryEscape(initRes.UploadID), "", nil, cred, "", map[string]string{
				"X-Amz-Copy-Source":       "/" + bkt + "/src5",
				"X-Amz-Copy-Source-Range": "bytes=0-21",
			}))
			if rec.Code != http.StatusRequestedRangeNotSatisfiable || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidRange" {
				t.Fatalf("UploadPartCopy(%s) invalid range = %d %s, want 416 InvalidRange", bkt, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("PutObject and CompleteMultipartUpload If-Match on missing key return 404 NoSuchKey", func(t *testing.T) {
		for _, hdr := range []string{"*", `"badetag"`} {
			rec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/does-not-exist", "", []byte("abc"), cred, "", map[string]string{
				"If-Match": hdr,
			}))
			if rec.Code != http.StatusNotFound || decodeErrorXML(t, rec.Body.Bytes()).Code != "NoSuchKey" {
				t.Fatalf("PutObject missing key If-Match=%s = %d %s, want 404 NoSuchKey", hdr, rec.Code, rec.Body.String())
			}
		}

		initRec := env.do(env.newSignedReq(http.MethodPost, "/compat-cas/mp-missing?uploads", "", nil, cred, "", nil))
		var initRes s3.InitiateMultipartUploadResult
		if err := xml.Unmarshal(initRec.Body.Bytes(), &initRes); err != nil {
			t.Fatalf("unmarshal init: %v", err)
		}
		upRec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/mp-missing?partNumber=1&uploadId="+url.QueryEscape(initRes.UploadID), "", []byte("abc"), cred, "", nil))
		if upRec.Code != http.StatusOK {
			t.Fatalf("UploadPart = %d", upRec.Code)
		}
		compXML := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, upRec.Header().Get("ETag"))
		compRec := env.do(env.newSignedReq(http.MethodPost, "/compat-cas/mp-missing?uploadId="+url.QueryEscape(initRes.UploadID), "", []byte(compXML), cred, "", map[string]string{
			"If-Match": "*",
		}))
		if compRec.Code != http.StatusNotFound || decodeErrorXML(t, compRec.Body.Bytes()).Code != "NoSuchKey" {
			t.Fatalf("CompleteMultipartUpload missing key If-Match=* = %d %s, want 404 NoSuchKey", compRec.Code, compRec.Body.String())
		}
	})

	t.Run("PutBucketVersioning accepts MfaDelete Disabled and rejects Enabled or invalid", func(t *testing.T) {
		if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
			Name:        "compat-cas-mfa",
			StorageType: storage.StorageCAS,
			OwnerID:     &admin.ID,
		}); err != nil {
			t.Fatalf("CreateBucket(compat-cas-mfa): %v", err)
		}

		rec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas-mfa?versioning", "",
			[]byte(`<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`), cred, "", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("PutBucketVersioning MfaDelete=Disabled (Enabled) = %d %s, want 200", rec.Code, rec.Body.String())
		}
		getRec := env.do(env.newSignedReq(http.MethodGet, "/compat-cas-mfa?versioning", "", nil, cred, "", nil))
		if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "<Status>Enabled</Status>") {
			t.Fatalf("GetBucketVersioning after MfaDelete=Disabled = %d %s", getRec.Code, getRec.Body.String())
		}

		rec = env.do(env.newSignedReq(http.MethodPut, "/compat-cas-mfa?versioning", "",
			[]byte(`<VersioningConfiguration><Status>Suspended</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>`), cred, "", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("PutBucketVersioning MfaDelete=Disabled (Suspended) = %d %s, want 200", rec.Code, rec.Body.String())
		}
		getRec = env.do(env.newSignedReq(http.MethodGet, "/compat-cas-mfa?versioning", "", nil, cred, "", nil))
		if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "<Status>Suspended</Status>") {
			t.Fatalf("GetBucketVersioning after suspend = %d %s", getRec.Code, getRec.Body.String())
		}

		rec = env.do(env.newSignedReq(http.MethodPut, "/compat-cas-mfa?versioning", "",
			[]byte(`<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>`), cred, "", nil))
		if rec.Code != http.StatusNotImplemented || decodeErrorXML(t, rec.Body.Bytes()).Code != "NotImplemented" {
			t.Fatalf("PutBucketVersioning MfaDelete=Enabled = %d %s, want 501 NotImplemented", rec.Code, rec.Body.String())
		}

		rec = env.do(env.newSignedReq(http.MethodPut, "/compat-cas-mfa?versioning", "",
			[]byte(`<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Bogus</MfaDelete></VersioningConfiguration>`), cred, "", nil))
		if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "MalformedXML" {
			t.Fatalf("PutBucketVersioning MfaDelete=Bogus = %d %s, want 400 MalformedXML", rec.Code, rec.Body.String())
		}
	})

	t.Run("PutObject and CreateMultipartUpload accept bare x-amz-tagging keys", func(t *testing.T) {
		rec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/bare-tags.txt", "", []byte("tagged"), cred, "", map[string]string{
			"x-amz-tagging": "foo=bar&bar",
		}))
		if rec.Code != http.StatusOK {
			t.Fatalf("PutObject bare tags = %d %s", rec.Code, rec.Body.String())
		}
		headRec := env.do(env.newSignedReq(http.MethodHead, "/compat-cas/bare-tags.txt", "", nil, cred, "", nil))
		if headRec.Code != http.StatusOK || headRec.Header().Get("x-amz-tagging-count") != "2" {
			t.Fatalf("HeadObject bare tags = %d count=%q", headRec.Code, headRec.Header().Get("x-amz-tagging-count"))
		}
		tagRec := env.do(env.newSignedReq(http.MethodGet, "/compat-cas/bare-tags.txt?tagging", "", nil, cred, "", nil))
		if tagRec.Code != http.StatusOK {
			t.Fatalf("GetObjectTagging bare tags = %d %s", tagRec.Code, tagRec.Body.String())
		}
		tags, err := s3.ParseTaggingXML(bytes.NewReader(tagRec.Body.Bytes()))
		if err != nil || len(tags) != 2 || tags["foo"] != "bar" || tags["bar"] != "" {
			t.Fatalf("GetObjectTagging parsed=%v err=%v, want foo=bar and bar=''", tags, err)
		}

		rec = env.do(env.newSignedReq(http.MethodPut, "/compat-cas/single-bare-tag.txt", "", []byte("t"), cred, "", map[string]string{
			"x-amz-tagging": "bar",
		}))
		if rec.Code != http.StatusOK {
			t.Fatalf("PutObject single bare tag = %d %s", rec.Code, rec.Body.String())
		}
		tagRec = env.do(env.newSignedReq(http.MethodGet, "/compat-cas/single-bare-tag.txt?tagging", "", nil, cred, "", nil))
		tags, err = s3.ParseTaggingXML(bytes.NewReader(tagRec.Body.Bytes()))
		if err != nil || len(tags) != 1 || tags["bar"] != "" {
			t.Fatalf("GetObjectTagging single bare parsed=%v err=%v, want bar=''", tags, err)
		}

		rec = env.do(env.newSignedReq(http.MethodPut, "/compat-cas/dup-bare-tag.txt", "", []byte("t"), cred, "", map[string]string{
			"x-amz-tagging": "bar=1&bar",
		}))
		if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidTag" {
			t.Fatalf("PutObject dup bare tag = %d %s, want 400 InvalidTag", rec.Code, rec.Body.String())
		}

		rec = env.do(env.newSignedReq(http.MethodPut, "/compat-cas/empty-seg-tag.txt", "", []byte("t"), cred, "", map[string]string{
			"x-amz-tagging": "foo=bar&&baz",
		}))
		if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidArgument" {
			t.Fatalf("PutObject empty segment tag = %d %s, want 400 InvalidArgument", rec.Code, rec.Body.String())
		}
	})

	t.Run("Non-streaming PutObject and CreateMultipartUpload strip aws-chunked Content-Encoding", func(t *testing.T) {
		cases := []struct {
			name   string
			header string
			want   string
		}{
			{"aws-chunked only", "aws-chunked", ""},
			{"aws-chunked then gzip", "aws-chunked, gzip", "gzip"},
			{"gzip then aws-chunked", "gzip, aws-chunked", "gzip"},
			{"deflate and gzip preserved", "deflate, gzip", "deflate, gzip"},
		}
		payload := []byte("non-streaming-content-encoding-body")

		for i, tc := range cases {
			for _, payloadHash := range []string{"", sigv4.UnsignedPayload} {
				key := fmt.Sprintf("enc-put-%d-%v.bin", i, payloadHash == sigv4.UnsignedPayload)
				rec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/"+key, "", payload, cred, payloadHash, map[string]string{
					"Content-Encoding": tc.header,
				}))
				if rec.Code != http.StatusOK {
					t.Fatalf("PutObject(%s, payload=%q) = %d %s", tc.name, payloadHash, rec.Code, rec.Body.String())
				}
				headRec := env.do(env.newSignedReq(http.MethodHead, "/compat-cas/"+key, "", nil, cred, "", nil))
				if headRec.Code != http.StatusOK || headRec.Header().Get("Content-Encoding") != tc.want {
					t.Fatalf("HeadObject(%s) = %d Content-Encoding=%q, want %q", tc.name, headRec.Code, headRec.Header().Get("Content-Encoding"), tc.want)
				}
				getRec := env.do(env.newSignedReq(http.MethodGet, "/compat-cas/"+key, "", nil, cred, "", nil))
				if getRec.Code != http.StatusOK || getRec.Header().Get("Content-Encoding") != tc.want || !bytes.Equal(getRec.Body.Bytes(), payload) {
					t.Fatalf("GetObject(%s) = %d Content-Encoding=%q body=%q, want %q", tc.name, getRec.Code, getRec.Header().Get("Content-Encoding"), getRec.Body.String(), tc.want)
				}
			}

			mpKey := fmt.Sprintf("enc-mp-%d.bin", i)
			initRec := env.do(env.newSignedReq(http.MethodPost, "/compat-cas/"+mpKey+"?uploads", "", nil, cred, "", map[string]string{
				"Content-Encoding": tc.header,
			}))
			if initRec.Code != http.StatusOK {
				t.Fatalf("CreateMultipartUpload(%s) = %d %s", tc.name, initRec.Code, initRec.Body.String())
			}
			var initRes s3.InitiateMultipartUploadResult
			if err := xml.Unmarshal(initRec.Body.Bytes(), &initRes); err != nil {
				t.Fatalf("unmarshal init (%s): %v", tc.name, err)
			}
			upRec := env.do(env.newSignedReq(http.MethodPut, "/compat-cas/"+mpKey+"?partNumber=1&uploadId="+url.QueryEscape(initRes.UploadID), "", payload, cred, "", nil))
			if upRec.Code != http.StatusOK {
				t.Fatalf("UploadPart(%s) = %d %s", tc.name, upRec.Code, upRec.Body.String())
			}
			compXML := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, upRec.Header().Get("ETag"))
			compRec := env.do(env.newSignedReq(http.MethodPost, "/compat-cas/"+mpKey+"?uploadId="+url.QueryEscape(initRes.UploadID), "", []byte(compXML), cred, "", nil))
			if compRec.Code != http.StatusOK {
				t.Fatalf("CompleteMultipartUpload(%s) = %d %s", tc.name, compRec.Code, compRec.Body.String())
			}
			headRec := env.do(env.newSignedReq(http.MethodHead, "/compat-cas/"+mpKey, "", nil, cred, "", nil))
			if headRec.Code != http.StatusOK || headRec.Header().Get("Content-Encoding") != tc.want {
				t.Fatalf("HeadObject multipart(%s) = %d Content-Encoding=%q, want %q", tc.name, headRec.Code, headRec.Header().Get("Content-Encoding"), tc.want)
			}
		}
	})
}

func TestVirtualHostedLocationHonorsRequestScheme(t *testing.T) {
	t.Parallel()

	scheme := "https"
	env := newTestEnv(t, s3.Config{
		S3Domain: "s3.example.test",
		BaseURL: func(*http.Request) string {
			return "http://ignored-for-virtual-hosted.example"
		},
		RequestScheme: func(*http.Request) string {
			return scheme
		},
	})

	admin := env.createUser("vh-admin", models.RoleAdmin)
	cred := env.createCred(admin, "vh-key", "SNOWYVHADMIN00000001", "vh-secret-key-000001", models.CredentialGrants{Inherit: true})
	if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:            "photos",
		StorageType:     storage.StorageCAS,
		OwnerID:         &admin.ID,
		AnonymousAccess: storage.AccessPrivate,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// 1. Virtual-hosted CompleteMultipartUpload behind TLS-terminating proxy emits https:// Location.
	initReq := env.newSignedReq(http.MethodPost, "/album/pic.jpg?uploads", "photos.s3.example.test", nil, cred, "", nil)
	initRec := env.do(initReq)
	if initRec.Code != http.StatusOK {
		t.Fatalf("CreateMultipartUpload = %d %s", initRec.Code, initRec.Body.String())
	}
	var initRes s3.InitiateMultipartUploadResult
	if err := xml.Unmarshal(initRec.Body.Bytes(), &initRes); err != nil {
		t.Fatalf("unmarshal init: %v", err)
	}

	payload := []byte("virtual-hosted-tls-proxy-payload")
	upReq := env.newSignedReq(http.MethodPut, "/album/pic.jpg?partNumber=1&uploadId="+url.QueryEscape(initRes.UploadID), "photos.s3.example.test", payload, cred, "", nil)
	upRec := env.do(upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("UploadPart = %d %s", upRec.Code, upRec.Body.String())
	}

	compXML := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, upRec.Header().Get("ETag"))
	compReq := env.newSignedReq(http.MethodPost, "/album/pic.jpg?uploadId="+url.QueryEscape(initRes.UploadID), "photos.s3.example.test", []byte(compXML), cred, "", nil)
	compRec := env.do(compReq)
	if compRec.Code != http.StatusOK {
		t.Fatalf("CompleteMultipartUpload = %d %s", compRec.Code, compRec.Body.String())
	}
	var compRes s3.CompleteMultipartUploadResult
	if err := xml.Unmarshal(compRec.Body.Bytes(), &compRes); err != nil {
		t.Fatalf("unmarshal complete: %v", err)
	}
	wantHTTPS := "https://photos.s3.example.test/album/pic.jpg"
	if compRes.Location != wantHTTPS {
		t.Fatalf("virtual-hosted CompleteMultipartUpload Location = %q, want %q", compRes.Location, wantHTTPS)
	}

	// 2. When RequestScheme reports "http" (e.g. direct HTTP or untrusted peer), Location stays http://.
	scheme = "http"
	initReq2 := env.newSignedReq(http.MethodPost, "/album/plain.jpg?uploads", "photos.s3.example.test", nil, cred, "", nil)
	initRec2 := env.do(initReq2)
	if initRec2.Code != http.StatusOK {
		t.Fatalf("CreateMultipartUpload(http) = %d %s", initRec2.Code, initRec2.Body.String())
	}
	var initRes2 s3.InitiateMultipartUploadResult
	if err := xml.Unmarshal(initRec2.Body.Bytes(), &initRes2); err != nil {
		t.Fatalf("unmarshal init2: %v", err)
	}
	upReq2 := env.newSignedReq(http.MethodPut, "/album/plain.jpg?partNumber=1&uploadId="+url.QueryEscape(initRes2.UploadID), "photos.s3.example.test", payload, cred, "", nil)
	upRec2 := env.do(upReq2)
	if upRec2.Code != http.StatusOK {
		t.Fatalf("UploadPart(http) = %d %s", upRec2.Code, upRec2.Body.String())
	}
	compXML2 := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, upRec2.Header().Get("ETag"))
	compReq2 := env.newSignedReq(http.MethodPost, "/album/plain.jpg?uploadId="+url.QueryEscape(initRes2.UploadID), "photos.s3.example.test", []byte(compXML2), cred, "", nil)
	compRec2 := env.do(compReq2)
	if compRec2.Code != http.StatusOK {
		t.Fatalf("CompleteMultipartUpload(http) = %d %s", compRec2.Code, compRec2.Body.String())
	}
	var compRes2 s3.CompleteMultipartUploadResult
	if err := xml.Unmarshal(compRec2.Body.Bytes(), &compRes2); err != nil {
		t.Fatalf("unmarshal complete2: %v", err)
	}
	wantHTTP := "http://photos.s3.example.test/album/plain.jpg"
	if compRes2.Location != wantHTTP {
		t.Fatalf("virtual-hosted CompleteMultipartUpload Location (http) = %q, want %q", compRes2.Location, wantHTTP)
	}
}
