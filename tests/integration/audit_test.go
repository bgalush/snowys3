package integration_test

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
)

type integrationSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *integrationSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *integrationSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *integrationSyncBuf) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

type integrationToggleSink struct {
	name string
	fail atomic.Bool
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (s *integrationToggleSink) Name() string {
	if s.name != "" {
		return s.name
	}
	return "file"
}

func (s *integrationToggleSink) Write(line []byte, _ bool) error {
	if s.fail.Load() {
		return errors.New("simulated s3 audit sink failure")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.buf.Write(line)
	return err
}

func (s *integrationToggleSink) Reopen() error { return nil }
func (s *integrationToggleSink) Close() error  { return nil }

func (s *integrationToggleSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func parseAuditLines(t *testing.T, raw string) []audit.Event {
	t.Helper()
	var events []audit.Event
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal audit JSONL %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

type headerInjectRoundTripper struct {
	base    http.RoundTripper
	headers map[string]string
}

func (rt *headerInjectRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	for k, v := range rt.headers {
		cloned.Header.Set(k, v)
	}
	return rt.base.RoundTrip(cloned)
}

func TestS3AuditLevelsAndFieldsAndZeroSecretLeakage(t *testing.T) {
	t.Run("off emits zero events", func(t *testing.T) {
		var buf integrationSyncBuf
		env := startTestServer(t, withAuditLevel("off"), withAuditStdoutWriter(&buf))
		client := env.s3Client(env.adminKey)

		if _, err := client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("audit-off")}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		if _, err := client.PutObject(t.Context(), &s3.PutObjectInput{
			Bucket: aws.String("audit-off"),
			Key:    aws.String("hello.txt"),
			Body:   strings.NewReader("payload"),
		}); err != nil {
			t.Fatalf("PutObject: %v", err)
		}
		if strings.TrimSpace(buf.String()) != "" {
			t.Fatalf("expected 0 audit lines when level=off, got:\n%s", buf.String())
		}
	})

	t.Run("control audits bucket config only and mutations audits writes without reads", func(t *testing.T) {
		// 1) level=control: CreateBucket audited, PutObject & GetObject skipped.
		var ctrlBuf integrationSyncBuf
		ctrlEnv := startTestServer(t, withAuditLevel("control"), withAuditStdoutWriter(&ctrlBuf))
		ctrlClient := ctrlEnv.s3Client(ctrlEnv.adminKey)
		if _, err := ctrlClient.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("audit-ctrl")}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		if _, err := ctrlClient.PutObject(t.Context(), &s3.PutObjectInput{
			Bucket: aws.String("audit-ctrl"),
			Key:    aws.String("k.txt"),
			Body:   strings.NewReader("v"),
		}); err != nil {
			t.Fatalf("PutObject: %v", err)
		}
		gotCtrl, err := ctrlClient.GetObject(t.Context(), &s3.GetObjectInput{
			Bucket: aws.String("audit-ctrl"),
			Key:    aws.String("k.txt"),
		})
		if err != nil {
			t.Fatalf("GetObject: %v", err)
		}
		_ = readAllClose(t, gotCtrl.Body)

		var sawCtrlCreate, sawCtrlPut, sawCtrlGet bool
		for _, ev := range parseAuditLines(t, ctrlBuf.String()) {
			switch ev.Action {
			case "CreateBucket":
				sawCtrlCreate = true
			case "PutObject":
				sawCtrlPut = true
			case "GetObject":
				sawCtrlGet = true
			}
		}
		if !sawCtrlCreate || sawCtrlPut || sawCtrlGet {
			t.Fatalf("level=control events mismatch: create=%v put=%v get=%v", sawCtrlCreate, sawCtrlPut, sawCtrlGet)
		}

		// 2) level=mutations: CreateBucket & PutObject audited, GetObject skipped.
		var mutBuf integrationSyncBuf
		mutEnv := startTestServer(t, withAuditLevel("mutations"), withAuditStdoutWriter(&mutBuf))
		mutClient := mutEnv.s3Client(mutEnv.adminKey)
		if _, err := mutClient.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("audit-mut")}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		if _, err := mutClient.PutObject(t.Context(), &s3.PutObjectInput{
			Bucket: aws.String("audit-mut"),
			Key:    aws.String("k.txt"),
			Body:   strings.NewReader("v"),
		}); err != nil {
			t.Fatalf("PutObject: %v", err)
		}
		gotMut, err := mutClient.GetObject(t.Context(), &s3.GetObjectInput{
			Bucket: aws.String("audit-mut"),
			Key:    aws.String("k.txt"),
		})
		if err != nil {
			t.Fatalf("GetObject: %v", err)
		}
		_ = readAllClose(t, gotMut.Body)

		var sawMutCreate, sawMutPut, sawMutGet bool
		for _, ev := range parseAuditLines(t, mutBuf.String()) {
			switch ev.Action {
			case "CreateBucket":
				sawMutCreate = true
			case "PutObject":
				sawMutPut = true
			case "GetObject":
				sawMutGet = true
			}
		}
		if !sawMutCreate || !sawMutPut || sawMutGet {
			t.Fatalf("level=mutations events mismatch: create=%v put=%v get=%v", sawMutCreate, sawMutPut, sawMutGet)
		}
	})

	t.Run("mutations skips reads while all captures reads presigned anonymous SSE-C and zero SQLite writes", func(t *testing.T) {
		var auditBuf integrationSyncBuf
		var logBuf integrationSyncBuf
		env := startTestServer(t,
			withPersistentSecretKey(),
			withTrustedProxies([]string{"127.0.0.1/8"}),
			withDevMode(),
			withAuditLevel("all"),
			withAuditStdoutWriter(&auditBuf),
			withDiagnosticLog("debug", "json", &logBuf),
		)

		rt := &headerInjectRoundTripper{
			base: env.httpClient.Transport,
			headers: map[string]string{
				"X-Forwarded-For": "203.0.113.77",
				"traceparent":     "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
			},
		}
		client := env.s3ClientWithTransport(env.adminKey, rt)
		ctx := t.Context()

		if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("audit-all")}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		if _, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
			Bucket:                  aws.String("audit-all"),
			VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
		}); err != nil {
			t.Fatalf("PutBucketVersioning: %v", err)
		}

		// Upload SSE-C object (verify sse_mode == "SSE-C" and raw customer key NEVER leaks!).
		custKey := make([]byte, 32)
		if _, err := rand.Read(custKey); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		custKeyB64 := base64.StdEncoding.EncodeToString(custKey)
		custMD5Sum := md5.Sum(custKey)
		custKeyMD5 := base64.StdEncoding.EncodeToString(custMD5Sum[:])

		secretBody := "TOP-SECRET-BODY-PAYLOAD-XYZ987"
		putOut, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:               aws.String("audit-all"),
			Key:                  aws.String("docs/secret.txt"),
			Body:                 strings.NewReader(secretBody),
			SSECustomerAlgorithm: aws.String("AES256"),
			SSECustomerKey:       aws.String(custKeyB64),
			SSECustomerKeyMD5:    aws.String(custKeyMD5),
		})
		if err != nil {
			t.Fatalf("PutObject(SSE-C): %v", err)
		}
		versionID := aws.ToString(putOut.VersionId)

		// Upload a public plaintext object and allow anonymous download to verify anonymous read audit.
		env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/audit-all", env.adminToken, map[string]any{
			"anonymous_access": "download",
		}, http.StatusOK, nil)
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("audit-all"),
			Key:    aws.String("public/readme.txt"),
			Body:   strings.NewReader("public-readme"),
		}); err != nil {
			t.Fatalf("PutObject(public): %v", err)
		}

		// Record SQLite schema/data version before lock-free GET reads.
		appCtx := env.srv.App.Context(ctx)
		beforeChanges, err := db.SelectOne[int64](appCtx, "PRAGMA data_version")
		if err != nil {
			t.Fatalf("PRAGMA data_version before: %v", err)
		}

		// 1) Authenticated SigV4 GetObject (SSE-C)
		getOut, err := client.GetObject(ctx, &s3.GetObjectInput{
			Bucket:               aws.String("audit-all"),
			Key:                  aws.String("docs/secret.txt"),
			SSECustomerAlgorithm: aws.String("AES256"),
			SSECustomerKey:       aws.String(custKeyB64),
			SSECustomerKeyMD5:    aws.String(custKeyMD5),
		})
		if err != nil {
			t.Fatalf("GetObject(SSE-C): %v", err)
		}
		got := readAllClose(t, getOut.Body)
		if string(got) != secretBody {
			t.Fatalf("GetObject body = %q, want %q", string(got), secretBody)
		}

		// 2) Presigned GetObject
		presigner := s3.NewPresignClient(env.s3Client(env.adminKey))
		presigned, err := presigner.PresignGetObject(ctx, &s3.GetObjectInput{
			Bucket: aws.String("audit-all"),
			Key:    aws.String("public/readme.txt"),
		}, s3.WithPresignExpires(5*time.Minute))
		if err != nil {
			t.Fatalf("PresignGetObject: %v", err)
		}
		preReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, presigned.URL, nil)
		preResp, err := env.httpClient.Do(preReq)
		if err != nil {
			t.Fatalf("presigned GET: %v", err)
		}
		defer func() { _ = preResp.Body.Close() }()
		_ = readAllClose(t, preResp.Body)
		if preResp.StatusCode != http.StatusOK {
			t.Fatalf("presigned GET status = %d, want 200", preResp.StatusCode)
		}

		// 3) Anonymous GetObject
		anonReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, env.baseURL+"/audit-all/public/readme.txt", nil)
		anonResp, err := env.httpClient.Do(anonReq)
		if err != nil {
			t.Fatalf("anonymous GET: %v", err)
		}
		defer func() { _ = anonResp.Body.Close() }()
		_ = readAllClose(t, anonResp.Body)
		if anonResp.StatusCode != http.StatusOK {
			t.Fatalf("anonymous GET status = %d, want 200", anonResp.StatusCode)
		}

		// Verify zero SQLite writes happened during GET reads under --audit-level=all!
		afterChanges, err := db.SelectOne[int64](appCtx, "PRAGMA data_version")
		if err != nil {
			t.Fatalf("PRAGMA data_version after: %v", err)
		}
		if afterChanges != beforeChanges {
			t.Fatalf("SQLite data_version changed from %d to %d during S3 GET reads!", beforeChanges, afterChanges)
		}

		events := parseAuditLines(t, auditBuf.String())
		var sawCreateBucket, sawPutSSEC, sawGetSigV4, sawGetPresigned, sawGetAnon bool
		for _, ev := range events {
			switch {
			case ev.Action == "CreateBucket" && ev.Category == audit.CategoryControl && ev.Bucket == "audit-all":
				sawCreateBucket = true
				if ev.SourceIP != "203.0.113.77" {
					t.Errorf("CreateBucket source_ip = %q, want 203.0.113.77", ev.SourceIP)
				}
				if ev.TraceID != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || ev.SpanID != "bbbbbbbbbbbbbbbb" {
					t.Errorf("CreateBucket trace = (%q,%q)", ev.TraceID, ev.SpanID)
				}
			case ev.Action == "PutObject" && ev.Key == "docs/secret.txt":
				sawPutSSEC = true
				if ev.Category != audit.CategoryDataMutation || ev.SSEMode != "SSE-C" || ev.VersionID != versionID {
					t.Errorf("PutObject SSE-C audit mismatch: %+v", ev)
				}
				if ev.BytesIn != int64(len(secretBody)) || ev.Actor.AuthType != audit.AuthTypeSigV4 || ev.Actor.AccessKeyID != env.adminKey.AccessKeyID {
					t.Errorf("PutObject bytes/actor mismatch: %+v", ev)
				}
			case ev.Action == "GetObject" && ev.Key == "docs/secret.txt" && ev.Actor.AuthType == audit.AuthTypeSigV4:
				sawGetSigV4 = true
				if ev.Category != audit.CategoryDataRead || ev.BytesOut != int64(len(secretBody)) || ev.SSEMode != "SSE-C" {
					t.Errorf("GetObject SigV4 audit mismatch: %+v", ev)
				}
			case ev.Action == "GetObject" && ev.Key == "public/readme.txt" && ev.Actor.AuthType == audit.AuthTypePresigned:
				sawGetPresigned = true
			case ev.Action == "GetObject" && ev.Key == "public/readme.txt" && ev.Actor.AuthType == audit.AuthTypeAnonymous:
				sawGetAnon = true
			}
		}
		if !sawCreateBucket || !sawPutSSEC || !sawGetSigV4 || !sawGetPresigned || !sawGetAnon {
			t.Fatalf("missing S3 audit events: create=%v putSSEC=%v getSigV4=%v getPresigned=%v getAnon=%v",
				sawCreateBucket, sawPutSSEC, sawGetSigV4, sawGetPresigned, sawGetAnon)
		}

		// Hard secret denylist: ZERO secret leakage in audit JSONL or diagnostic stderr!
		combined := auditBuf.String() + "\n" + logBuf.String()
		for _, secret := range []string{
			custKeyB64,
			env.adminKey.SecretAccessKey,
			env.adminToken,
			secretBody,
			"X-Amz-Signature=",
			"Signature=",
		} {
			if strings.Contains(combined, secret) {
				t.Fatalf("secret %q leaked into S3 audit/diagnostic output!", secret)
			}
		}
	})
}

func TestS3StrictModePreMutation503AndMultiSinkQuorum(t *testing.T) {
	sinkA := &integrationToggleSink{name: "file"}
	sinkB := &integrationToggleSink{name: "stdout"}

	env := startTestServer(t,
		withAuditLevel("mutations"),
		withAuditMode("strict"),
		withAuditSinks(sinkA, sinkB),
	)
	client := env.s3Client(env.adminKey)
	ctx := t.Context()

	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("strict-s3")}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Single sink failure -> multi-sink quorum succeeds and emits intent + outcome on healthy sinkB.
	sinkA.fail.Store(true)
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("strict-s3"),
		Key:    aws.String("quorum-ok.txt"),
		Body:   strings.NewReader("quorum-payload"),
	}); err != nil {
		t.Fatalf("PutObject under single-sink outage failed: %v", err)
	}

	// All sinks failing -> PutObject and PutBucketAcl MUST fail pre-mutation with 503 ServiceUnavailable!
	sinkB.fail.Store(true)
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("strict-s3"),
		Key:    aws.String("blocked.txt"),
		Body:   strings.NewReader("must-not-be-written"),
	})
	assertS3Error(t, err, http.StatusServiceUnavailable, "ServiceUnavailable")

	_, aclErr := client.PutBucketAcl(ctx, &s3.PutBucketAclInput{
		Bucket: aws.String("strict-s3"),
		ACL:    types.BucketCannedACLPrivate,
	})
	assertS3Error(t, aclErr, http.StatusServiceUnavailable, "ServiceUnavailable")

	// Recover sinks and verify blocked.txt was NEVER written to storage and GetBucketAcl is audited!
	sinkA.fail.Store(false)
	sinkB.fail.Store(false)

	if _, err := client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: aws.String("strict-s3")}); err != nil {
		t.Fatalf("GetBucketAcl after recovery: %v", err)
	}

	_, headErr := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String("strict-s3"),
		Key:    aws.String("blocked.txt"),
	})
	assertS3Error(t, headErr, http.StatusNotFound, "")

	// Verify quorum-ok.txt got both intent and outcome on sinkB, and GetBucketAcl was audited.
	events := parseAuditLines(t, sinkB.String())
	var sawIntent, sawOutcome, sawGetBucketACL bool
	for _, ev := range events {
		if ev.Action == "PutObject" && ev.Key == "quorum-ok.txt" {
			if ev.Stage == audit.StageIntent {
				sawIntent = true
			}
			if ev.Stage == audit.StageOutcome && ev.StatusCode == http.StatusOK {
				sawOutcome = true
			}
		}
		if ev.Action == "GetBucketAcl" && ev.Category == audit.CategoryControl && ev.Stage == audit.StageOutcome {
			sawGetBucketACL = true
		}
	}
	if !sawIntent || !sawOutcome || !sawGetBucketACL {
		t.Fatalf("expected intent+outcome for quorum-ok.txt and GetBucketAcl, got intent=%v outcome=%v acl=%v", sawIntent, sawOutcome, sawGetBucketACL)
	}
}

func TestS3AuditPIIRedactionHMACAndOmit(t *testing.T) {
	rawMaster := make([]byte, 32)
	if _, err := rand.Read(rawMaster); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	secretKey := "base64:" + base64.StdEncoding.EncodeToString(rawMaster)
	parsedKey, err := sse.ParseSecretKey(secretKey)
	if err != nil {
		t.Fatalf("ParseSecretKey: %v", err)
	}
	hmacKey, err := audit.DeriveHMACKey(parsedKey)
	if err != nil {
		t.Fatalf("DeriveHMACKey: %v", err)
	}

	const piiKey = "customers/alice@example.com/ssn.pdf"
	const piiIP = "198.51.100.88"
	wantKeyHash := audit.HashPII(hmacKey, piiKey)
	wantIPHash := audit.HashPII(hmacKey, piiIP)

	t.Run("hmac", func(t *testing.T) {
		var buf integrationSyncBuf
		env := startTestServer(t,
			withExplicitSecretKeys(secretKey),
			withTrustedProxies([]string{"127.0.0.1/8"}),
			withAuditLevel("mutations"),
			withAuditRedactPII("hmac"),
			withAuditStdoutWriter(&buf),
		)
		rt := &headerInjectRoundTripper{
			base:    env.httpClient.Transport,
			headers: map[string]string{"X-Forwarded-For": piiIP},
		}
		client := env.s3ClientWithTransport(env.adminKey, rt)
		ctx := t.Context()

		if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("pii-hmac")}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("pii-hmac"),
			Key:    aws.String(piiKey),
			Body:   strings.NewReader("pii-data"),
		}); err != nil {
			t.Fatalf("PutObject: %v", err)
		}

		raw := buf.String()
		if strings.Contains(raw, piiKey) || strings.Contains(raw, piiIP) || strings.Contains(raw, secretKey) {
			t.Fatalf("cleartext PII or master key leaked under hmac mode:\n%s", raw)
		}
		events := parseAuditLines(t, raw)
		var matched bool
		for _, ev := range events {
			if ev.Action == "PutObject" && ev.Bucket == "pii-hmac" {
				matched = true
				if ev.Key != wantKeyHash {
					t.Errorf("hmac key = %q, want %q", ev.Key, wantKeyHash)
				}
				if ev.SourceIP != wantIPHash {
					t.Errorf("hmac source_ip = %q, want %q", ev.SourceIP, wantIPHash)
				}
			}
		}
		if !matched {
			t.Fatalf("PutObject audit event not found in:\n%s", raw)
		}
	})

	t.Run("omit", func(t *testing.T) {
		var buf integrationSyncBuf
		env := startTestServer(t,
			withDefaultBucketType(storage.StorageMemory),
			withTrustedProxies([]string{"127.0.0.1/8"}),
			withAuditLevel("mutations"),
			withAuditRedactPII("omit"),
			withAuditStdoutWriter(&buf),
		)
		rt := &headerInjectRoundTripper{
			base:    env.httpClient.Transport,
			headers: map[string]string{"X-Forwarded-For": piiIP},
		}
		client := env.s3ClientWithTransport(env.adminKey, rt)
		ctx := t.Context()

		if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("pii-omit")}); err != nil {
			t.Fatalf("CreateBucket: %v", err)
		}
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("pii-omit"),
			Key:    aws.String(piiKey),
			Body:   strings.NewReader("pii-data"),
		}); err != nil {
			t.Fatalf("PutObject: %v", err)
		}

		raw := buf.String()
		if strings.Contains(raw, piiKey) || strings.Contains(raw, piiIP) {
			t.Fatalf("PII leaked under omit mode:\n%s", raw)
		}
		events := parseAuditLines(t, raw)
		var matched bool
		for _, ev := range events {
			if ev.Action == "PutObject" && ev.Bucket == "pii-omit" {
				matched = true
				if ev.Key != "" || ev.SourceIP != "" {
					t.Errorf("expected empty key & source_ip under omit mode, got key=%q ip=%q", ev.Key, ev.SourceIP)
				}
			}
		}
		if !matched {
			t.Fatalf("PutObject audit event not found in:\n%s", raw)
		}
	})
}
