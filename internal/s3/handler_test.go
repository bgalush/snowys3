package s3_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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

	env := &testEnv{
		t:   t,
		app: app,
		svc: svc,
		now: time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC),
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

func (e *testEnv) createCred(user models.User, name, accessKey, secretKey string, grants models.CredentialGrants) testCred {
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
	if err := model.Create(e.ctx(), &cred); err != nil {
		e.t.Fatalf("create cred %s: %v", accessKey, err)
	}
	return testCred{
		user:      user,
		model:     cred,
		accessKey: accessKey,
		secretKey: secretKey,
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
	req.ContentLength = int64(len(body))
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

func signRequestHeader(req *http.Request, cred testCred, now time.Time, payloadHash string) {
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

	// Quota reservation and filetree keyLock MUST be released so a subsequent normal upload succeeds.
	okReq := env.newSignedReq(http.MethodPut, "/slow-bkt/stalled.bin", "", []byte("complete-body"), cred, "", nil)
	if rec := env.do(okReq); rec.Code != http.StatusOK {
		t.Fatalf("subsequent PutObject after stalled upload = %d %s", rec.Code, rec.Body.String())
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

func TestRawWireLowercaseUserMetadata(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("meta-admin", models.RoleAdmin)
	cred := env.createCred(admin, "meta-key", "AKIAMETA001", "secret-meta-1", models.CredentialGrants{Inherit: true})

	if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:        "meta-cas",
		StorageType: storage.StorageCAS,
		OwnerID:     &admin.ID,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	putRec := env.do(env.newSignedReq(http.MethodPut, "/meta-cas/meta.txt", "", []byte("hello"), cred, "", map[string]string{
		"X-Amz-Meta-Meta1": "mymeta",
	}))
	if putRec.Code != http.StatusOK {
		t.Fatalf("PutObject = %d %s", putRec.Code, putRec.Body.String())
	}

	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	req := env.newSignedReq(http.MethodGet, "/meta-cas/meta.txt", srv.Listener.Addr().String(), nil, cred, "", nil)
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
}

func completeVirtualHostMultipart(t *testing.T, env *testEnv, cred testCred, host, key string, payload []byte) string {
	t.Helper()
	initRec := env.do(env.newSignedReq(http.MethodPost, "/"+key+"?uploads", host, nil, cred, "", nil))
	if initRec.Code != http.StatusOK {
		t.Fatalf("CreateMultipartUpload(%s) = %d %s", key, initRec.Code, initRec.Body.String())
	}
	var initRes s3.InitiateMultipartUploadResult
	if err := xml.Unmarshal(initRec.Body.Bytes(), &initRes); err != nil {
		t.Fatalf("unmarshal init: %v", err)
	}

	upTarget := "/" + key + "?partNumber=1&uploadId=" + url.QueryEscape(initRes.UploadID)
	upRec := env.do(env.newSignedReq(http.MethodPut, upTarget, host, payload, cred, "", nil))
	if upRec.Code != http.StatusOK {
		t.Fatalf("UploadPart(%s) = %d %s", key, upRec.Code, upRec.Body.String())
	}

	compXML := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, upRec.Header().Get("ETag"))
	compRec := env.do(env.newSignedReq(http.MethodPost, "/"+key+"?uploadId="+url.QueryEscape(initRes.UploadID), host, []byte(compXML), cred, "", nil))
	if compRec.Code != http.StatusOK {
		t.Fatalf("CompleteMultipartUpload(%s) = %d %s", key, compRec.Code, compRec.Body.String())
	}
	var compRes s3.CompleteMultipartUploadResult
	if err := xml.Unmarshal(compRec.Body.Bytes(), &compRes); err != nil {
		t.Fatalf("unmarshal complete: %v", err)
	}
	return compRes.Location
}

func TestVirtualHostedLocationHonorsRequestScheme(t *testing.T) {
	t.Parallel()

	scheme := "https"
	env := newTestEnv(t, s3.Config{
		S3Domain:      "s3.example.test",
		BaseURL:       func(*http.Request) string { return "http://ignored-for-virtual-hosted.example" },
		RequestScheme: func(*http.Request) string { return scheme },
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

	payload := []byte("virtual-hosted-tls-proxy-payload")
	if got := completeVirtualHostMultipart(t, env, cred, "photos.s3.example.test", "album/pic.jpg", payload); got != "https://photos.s3.example.test/album/pic.jpg" {
		t.Fatalf("virtual-hosted CompleteMultipartUpload Location (https) = %q, want https://photos.s3.example.test/album/pic.jpg", got)
	}

	scheme = "http"
	if got := completeVirtualHostMultipart(t, env, cred, "photos.s3.example.test", "album/plain.jpg", payload); got != "http://photos.s3.example.test/album/plain.jpg" {
		t.Fatalf("virtual-hosted CompleteMultipartUpload Location (http) = %q, want http://photos.s3.example.test/album/plain.jpg", got)
	}
}

func newUnsignedReq(method, rawTarget, host string, extraHeaders map[string]string) *http.Request {
	if host == "" {
		host = "s3.local:9000"
	}
	req := httptest.NewRequest(method, "http://"+host+rawTarget, http.NoBody)
	req.Host = host
	req.RequestURI = rawTarget
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	return req
}

func assertS3ObjectSecurityHeaders(t *testing.T, label string, hdr http.Header, wantCT, wantCD string) {
	t.Helper()
	if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("%s X-Content-Type-Options = %q, want nosniff", label, got)
	}
	if got := hdr.Get("Content-Security-Policy"); got != "sandbox" {
		t.Fatalf("%s Content-Security-Policy = %q, want sandbox", label, got)
	}
	if got := hdr.Get("Cross-Origin-Resource-Policy"); got != "" {
		t.Fatalf("%s Cross-Origin-Resource-Policy = %q, want omitted", label, got)
	}
	if wantCT != "" && hdr.Get("Content-Type") != wantCT {
		t.Fatalf("%s Content-Type = %q, want %q", label, hdr.Get("Content-Type"), wantCT)
	}
	if wantCD != "" && hdr.Get("Content-Disposition") != wantCD {
		t.Fatalf("%s Content-Disposition = %q, want %q", label, hdr.Get("Content-Disposition"), wantCD)
	}
}

func assertS3NonObjectSecurityHeaders(t *testing.T, label string, hdr http.Header) {
	t.Helper()
	if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("%s X-Content-Type-Options = %q, want nosniff", label, got)
	}
	if got := hdr.Get("Cross-Origin-Resource-Policy"); got != "" {
		t.Fatalf("%s Cross-Origin-Resource-Policy = %q, want omitted", label, got)
	}
}

type s3SecurityAddressMode struct {
	name      string
	host      string
	keyTarget func(bucket, keyAndQuery string) string
	bktTarget func(bucket, query string) string
}

func testS3AddressModes() []s3SecurityAddressMode {
	return []s3SecurityAddressMode{
		{
			name: "path-style",
			host: "s3.local:9000",
			keyTarget: func(bucket, keyAndQuery string) string {
				return "/" + bucket + "/" + keyAndQuery
			},
			bktTarget: func(bucket, query string) string {
				return "/" + bucket + query
			},
		},
		{
			name: "virtual-hosted",
			host: "",
			keyTarget: func(_ string, keyAndQuery string) string {
				return "/" + keyAndQuery
			},
			bktTarget: func(_ string, query string) string {
				if query == "" {
					return "/"
				}
				return "/" + query
			},
		},
	}
}

func (m s3SecurityAddressMode) hostFor(bucket string) string {
	if m.host != "" {
		return m.host
	}
	return bucket + ".s3.example.test"
}

func TestS3RESTBrowserSecurityHeaders(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, s3.Config{S3Domain: "s3.example.test"})
	admin := env.createUser("sec-admin", models.RoleAdmin)
	cred := env.createCred(admin, "sec-key", "SNOWYSECADMIN0000001", "sec-secret-key-000001", models.CredentialGrants{Inherit: true})

	corsJSON, err := s3.MarshalCORSRulesJSON([]s3.CORSRule{{
		AllowedOrigins: []string{"https://app.example.test"},
		AllowedMethods: []string{"GET", "HEAD"},
		AllowedHeaders: []string{"*"},
	}})
	if err != nil {
		t.Fatalf("MarshalCORSRulesJSON: %v", err)
	}

	if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:              "pub-sec",
		StorageType:       storage.StorageCAS,
		OwnerID:           &admin.ID,
		AnonymousAccess:   storage.AccessDownload,
		CORSRules:         corsJSON,
		PublicAccessBlock: &storage.PublicAccessBlock{},
	}); err != nil {
		t.Fatalf("CreateBucket(pub-sec): %v", err)
	}
	if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:            "priv-sec",
		StorageType:     storage.StorageCAS,
		OwnerID:         &admin.ID,
		AnonymousAccess: storage.AccessPrivate,
	}); err != nil {
		t.Fatalf("CreateBucket(priv-sec): %v", err)
	}

	// Enable versioning on pub-sec so ?versionId= reads can be verified.
	verBody := []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)
	if rec := env.do(env.newSignedReq(http.MethodPut, "/pub-sec?versioning", "", verBody, cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("PutBucketVersioning = %d %s", rec.Code, rec.Body.String())
	}

	putFixture := func(bucket, key, ct, cd string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		hdrs := map[string]string{"Content-Type": ct}
		if cd != "" {
			hdrs["Content-Disposition"] = cd
		}
		rec := env.do(env.newSignedReq(http.MethodPut, "/"+bucket+"/"+key, "", body, cred, "", hdrs))
		if rec.Code != http.StatusOK {
			t.Fatalf("PutObject(%s/%s) = %d %s", bucket, key, rec.Code, rec.Body.String())
		}
		return rec
	}

	v1Rec := putFixture("pub-sec", "page.html", "text/html; charset=utf-8", `inline; filename="page.html"`, []byte("<h1>v1</h1><script>alert(1)</script>"))
	v1ID := v1Rec.Header().Get("x-amz-version-id")
	if v1ID == "" {
		t.Fatal("expected non-empty x-amz-version-id for page.html v1")
	}
	v2Rec := putFixture("pub-sec", "page.html", "text/html; charset=utf-8", `inline; filename="page.html"`, []byte("<h1>v2</h1><script>alert(2)</script>"))
	pageETag := v2Rec.Header().Get("ETag")

	putFixture("pub-sec", "icon.svg", "image/svg+xml", "inline", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`))
	putFixture("pub-sec", "doc.pdf", "application/pdf", `inline; filename="doc.pdf"`, []byte("%PDF-1.4\n%test"))
	putFixture("pub-sec", "notes.txt", "text/plain", `attachment; filename="notes.txt"`, []byte("0123456789abcdef"))
	putFixture("priv-sec", "secret.txt", "text/plain", "", []byte("top-secret"))

	_ = completeVirtualHostMultipart(t, env, cred, "pub-sec.s3.example.test", "multi.bin", []byte("multipart-part-one"))

	for _, mode := range testS3AddressModes() {
		t.Run(mode.name+"/object-reads", func(t *testing.T) {
			verifyUnitObjectReadSecurityHeaders(t, env, cred, mode, v1ID)
		})
		t.Run(mode.name+"/non-object-and-errors", func(t *testing.T) {
			verifyUnitNonObjectSecurityHeaders(t, env, cred, mode, pageETag)
		})
	}
}

func verifyUnitObjectReadSecurityHeaders(t *testing.T, env *testEnv, cred testCred, mode s3SecurityAddressMode, v1ID string) {
	t.Helper()
	pubHost := mode.hostFor("pub-sec")

	fixtures := []struct {
		key, ct, cd string
	}{
		{"page.html", "text/html; charset=utf-8", `inline; filename="page.html"`},
		{"icon.svg", "image/svg+xml", "inline"},
		{"doc.pdf", "application/pdf", `inline; filename="doc.pdf"`},
		{"notes.txt", "text/plain", `attachment; filename="notes.txt"`},
	}

	for _, fx := range fixtures {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			target := mode.keyTarget("pub-sec", fx.key)
			authRec := env.do(env.newSignedReq(method, target, pubHost, nil, cred, "", nil))
			if authRec.Code != http.StatusOK {
				t.Fatalf("auth %s %s = %d %s", method, target, authRec.Code, authRec.Body.String())
			}
			assertS3ObjectSecurityHeaders(t, "auth "+method+" "+fx.key, authRec.Header(), fx.ct, fx.cd)

			anonRec := env.do(newUnsignedReq(method, target, pubHost, nil))
			if anonRec.Code != http.StatusOK {
				t.Fatalf("anon %s %s = %d %s", method, target, anonRec.Code, anonRec.Body.String())
			}
			assertS3ObjectSecurityHeaders(t, "anon "+method+" "+fx.key, anonRec.Header(), fx.ct, fx.cd)
		}
	}

	// Range request -> 206 Partial Content on GET and HEAD.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rec := env.do(env.newSignedReq(method, mode.keyTarget("pub-sec", "notes.txt"), pubHost, nil, cred, "", map[string]string{
			"Range": "bytes=0-4",
		}))
		if rec.Code != http.StatusPartialContent {
			t.Fatalf("Range %s notes.txt = %d %s, want 206", method, rec.Code, rec.Body.String())
		}
		assertS3ObjectSecurityHeaders(t, "Range "+method, rec.Header(), "text/plain", `attachment; filename="notes.txt"`)
	}

	// ?partNumber=1 -> 206 Partial Content on GET and HEAD.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rec := env.do(env.newSignedReq(method, mode.keyTarget("pub-sec", "multi.bin?partNumber=1"), pubHost, nil, cred, "", nil))
		if rec.Code != http.StatusPartialContent {
			t.Fatalf("partNumber %s multi.bin = %d %s, want 206", method, rec.Code, rec.Body.String())
		}
		assertS3ObjectSecurityHeaders(t, "partNumber "+method, rec.Header(), "application/octet-stream", "")
	}

	// ?versionId= -> 200 OK on GET and HEAD serving v1.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		target := mode.keyTarget("pub-sec", "page.html?versionId="+url.QueryEscape(v1ID))
		rec := env.do(env.newSignedReq(method, target, pubHost, nil, cred, "", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("versionId %s page.html = %d %s, want 200", method, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("x-amz-version-id"); got != v1ID {
			t.Fatalf("versionId %s x-amz-version-id = %q, want %q", method, got, v1ID)
		}
		assertS3ObjectSecurityHeaders(t, "versionId "+method, rec.Header(), "text/html; charset=utf-8", `inline; filename="page.html"`)
	}

	// ?response-content-type=text/html override preserves override while still sandboxing.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		target := mode.keyTarget("pub-sec", "notes.txt?response-content-type=text%2Fhtml&response-content-disposition=inline")
		rec := env.do(env.newSignedReq(method, target, pubHost, nil, cred, "", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("override %s notes.txt = %d %s, want 200", method, rec.Code, rec.Body.String())
		}
		assertS3ObjectSecurityHeaders(t, "override "+method, rec.Header(), "text/html", "inline")
	}
}

func verifyUnitNonObjectSecurityHeaders(t *testing.T, env *testEnv, cred testCred, mode s3SecurityAddressMode, pageETag string) {
	t.Helper()
	pubHost := mode.hostFor("pub-sec")
	privHost := mode.hostFor("priv-sec")

	// ListObjectsV2 -> 200 OK with nosniff.
	listRec := env.do(env.newSignedReq(http.MethodGet, mode.bktTarget("pub-sec", "?list-type=2"), pubHost, nil, cred, "", nil))
	if listRec.Code != http.StatusOK {
		t.Fatalf("ListObjectsV2 = %d %s", listRec.Code, listRec.Body.String())
	}
	assertS3NonObjectSecurityHeaders(t, "ListObjectsV2", listRec.Header())

	// OPTIONS preflight (allowed 200 and denied 403) -> nosniff.
	optOK := env.do(newUnsignedReq(http.MethodOptions, mode.keyTarget("pub-sec", "page.html"), pubHost, map[string]string{
		"Origin":                        "https://app.example.test",
		"Access-Control-Request-Method": http.MethodGet,
	}))
	if optOK.Code != http.StatusOK {
		t.Fatalf("OPTIONS allowed = %d %s", optOK.Code, optOK.Body.String())
	}
	assertS3NonObjectSecurityHeaders(t, "OPTIONS 200", optOK.Header())

	optDeny := env.do(newUnsignedReq(http.MethodOptions, mode.keyTarget("pub-sec", "page.html"), pubHost, map[string]string{
		"Origin":                        "https://blocked.example.test",
		"Access-Control-Request-Method": http.MethodGet,
	}))
	if optDeny.Code != http.StatusForbidden {
		t.Fatalf("OPTIONS denied = %d %s, want 403", optDeny.Code, optDeny.Body.String())
	}
	assertS3NonObjectSecurityHeaders(t, "OPTIONS 403", optDeny.Header())

	// Conditional 304 Not Modified on GET and HEAD -> nosniff.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		nmRec := env.do(env.newSignedReq(method, mode.keyTarget("pub-sec", "page.html"), pubHost, nil, cred, "", map[string]string{
			"If-None-Match": pageETag,
		}))
		if nmRec.Code != http.StatusNotModified {
			t.Fatalf("304 %s = %d %s, want 304", method, nmRec.Code, nmRec.Body.String())
		}
		assertS3NonObjectSecurityHeaders(t, "304 "+method, nmRec.Header())
	}

	// XML 403 AccessDenied (anonymous read on private bucket) -> nosniff.
	denyRec := env.do(newUnsignedReq(http.MethodGet, mode.keyTarget("priv-sec", "secret.txt"), privHost, nil))
	if denyRec.Code != http.StatusForbidden || decodeErrorXML(t, denyRec.Body.Bytes()).Code != "AccessDenied" {
		t.Fatalf("403 AccessDenied = %d %s", denyRec.Code, denyRec.Body.String())
	}
	assertS3NonObjectSecurityHeaders(t, "403 AccessDenied", denyRec.Header())

	// XML 404 NoSuchKey (GET and HEAD) -> nosniff.
	notFoundGet := env.do(env.newSignedReq(http.MethodGet, mode.keyTarget("pub-sec", "missing.txt"), pubHost, nil, cred, "", nil))
	if notFoundGet.Code != http.StatusNotFound || decodeErrorXML(t, notFoundGet.Body.Bytes()).Code != "NoSuchKey" {
		t.Fatalf("404 GET NoSuchKey = %d %s", notFoundGet.Code, notFoundGet.Body.String())
	}
	assertS3NonObjectSecurityHeaders(t, "404 GET NoSuchKey", notFoundGet.Header())

	notFoundHead := env.do(env.newSignedReq(http.MethodHead, mode.keyTarget("pub-sec", "missing.txt"), pubHost, nil, cred, "", nil))
	if notFoundHead.Code != http.StatusNotFound {
		t.Fatalf("404 HEAD = %d %s", notFoundHead.Code, notFoundHead.Body.String())
	}
	assertS3NonObjectSecurityHeaders(t, "404 HEAD", notFoundHead.Header())
}
