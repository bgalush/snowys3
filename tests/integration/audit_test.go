package integration_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
)

func TestS3AuditLevelsAndFieldsAndZeroSecretLeakage(t *testing.T) {
	t.Parallel()

	t.Run("off emits zero events", verifyAuditLevelOff)
	t.Run("control audits bucket config only and mutations audits writes without reads", func(t *testing.T) {
		verifyAuditLevelFiltering(t, "control", "audit-ctrl", false, false)
		verifyAuditLevelFiltering(t, "mutations", "audit-mut", true, false)
	})
	t.Run("mutations skips reads while all captures reads presigned anonymous SSE-C and zero SQLite writes", verifyAuditAllFieldsAndZeroSecretLeakage)
}

func verifyAuditLevelOff(t *testing.T) {
	var buf testutil.SyncBuffer
	env := startTestServer(t, withConfig(func(c *server.Config) {
		c.Audit.Level = "off"
		c.Audit.StdoutWriter = &buf
	}))
	h := env.s3(env.s3Client(env.adminKey))
	h.mustCreateBucket("audit-off")
	h.mustPut("audit-off", "hello.txt", []byte("payload"))

	if strings.TrimSpace(buf.String()) != "" {
		t.Fatalf("expected 0 audit lines when level=off, got:\n%s", buf.String())
	}
}

func verifyAuditLevelFiltering(t *testing.T, level, bucket string, wantPut, wantGet bool) {
	t.Helper()
	var buf testutil.SyncBuffer
	env := startTestServer(t, withConfig(func(c *server.Config) {
		c.Audit.Level = level
		c.Audit.StdoutWriter = &buf
	}))
	h := env.s3(env.s3Client(env.adminKey))
	h.mustCreateBucket(bucket)
	h.mustPut(bucket, "k.txt", []byte("v"))
	_ = h.mustGetBytes(bucket, "k.txt")

	var sawCreate, sawPut, sawGet bool
	for _, ev := range parseAuditLines(t, buf.String()) {
		switch ev.Action {
		case "CreateBucket":
			sawCreate = true
		case "PutObject":
			sawPut = true
		case "GetObject":
			sawGet = true
		}
	}
	if !sawCreate || sawPut != wantPut || sawGet != wantGet {
		t.Fatalf("level=%s events mismatch: create=%v put=%v(want %v) get=%v(want %v)", level, sawCreate, sawPut, wantPut, sawGet, wantGet)
	}
}

func verifyAuditAllFieldsAndZeroSecretLeakage(t *testing.T) {
	var auditBuf, logBuf testutil.SyncBuffer
	env := startTestServer(t,
		withPersistentSecretKey(),
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.HTTP.TrustedProxies = []string{"127.0.0.1/8"}
			c.Maintenance.DisableBackgroundWorkers = true
			c.Audit.Level = "all"
			c.Audit.StdoutWriter = &auditBuf
			c.Telemetry.LogLevel = "debug"
			c.Telemetry.LogFormat = "json"
			c.Telemetry.LogWriter = &logBuf
		}),
	)

	rt := &headerInjectRoundTripper{
		base: env.httpClient.Transport,
		headers: map[string]string{
			"X-Forwarded-For": "203.0.113.77",
			"traceparent":     "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
		},
	}
	h := newS3Helper(t, env.s3ClientWithTransport(env.adminKey, rt))
	ctx := t.Context()

	h.mustCreateBucket("audit-all")
	h.mustEnableVersioning("audit-all")

	// Upload SSE-C object (verify sse_mode == "SSE-C" and raw customer key NEVER leaks).
	custKeyB64, custKeyMD5 := generateSSECKey(t)
	const secretBody = "TOP-SECRET-BODY-PAYLOAD-XYZ987"
	putOut := h.mustPut("audit-all", "docs/secret.txt", []byte(secretBody), func(in *s3.PutObjectInput) {
		in.SSECustomerAlgorithm = aws.String("AES256")
		in.SSECustomerKey = aws.String(custKeyB64)
		in.SSECustomerKeyMD5 = aws.String(custKeyMD5)
	})
	versionID := aws.ToString(putOut.VersionId)

	// Upload a public plaintext object and allow anonymous download to verify anonymous read audit.
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/audit-all", env.adminToken, map[string]any{
		"anonymous_access": "download",
	}, http.StatusOK, nil)
	h.mustPut("audit-all", "public/readme.txt", []byte("public-readme"))

	// Record SQLite data_version via an independent single-connection read-only observer before GET reads.
	readDataVersion := env.openDataVersionObserver(t)
	beforeChanges := readDataVersion(ctx)

	// 1) Authenticated SigV4 GetObject (SSE-C)
	got := h.mustGetBytes("audit-all", "docs/secret.txt", func(in *s3.GetObjectInput) {
		in.SSECustomerAlgorithm = aws.String("AES256")
		in.SSECustomerKey = aws.String(custKeyB64)
		in.SSECustomerKeyMD5 = aws.String(custKeyMD5)
	})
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
	if preResp, _ := env.doRawHTTP(http.MethodGet, presigned.URL, nil, nil); preResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned GET status = %d, want 200", preResp.StatusCode)
	}

	// 3) Anonymous GetObject
	if anonResp, _ := env.doRawHTTP(http.MethodGet, "/audit-all/public/readme.txt", nil, nil); anonResp.StatusCode != http.StatusOK {
		t.Fatalf("anonymous GET status = %d, want 200", anonResp.StatusCode)
	}

	// Verify zero SQLite writes happened during GET reads under --audit-level=all.
	if afterChanges := readDataVersion(ctx); afterChanges != beforeChanges {
		t.Fatalf("SQLite data_version changed from %d to %d during S3 GET reads!", beforeChanges, afterChanges)
	}

	assertAuditFieldPopulation(t, parseAuditLines(t, auditBuf.String()), env.adminKey.AccessKeyID, versionID, int64(len(secretBody)))
	assertAuditZeroSecretLeakage(t, auditBuf.String()+"\n"+logBuf.String(),
		custKeyB64, env.adminKey.SecretAccessKey, env.adminToken, secretBody, "X-Amz-Signature=", "Signature=",
	)
}

func findAuditEvent(t *testing.T, events []audit.Event, desc string, pred func(audit.Event) bool) audit.Event {
	t.Helper()
	for _, ev := range events {
		if pred(ev) {
			return ev
		}
	}
	t.Fatalf("missing S3 audit event: %s", desc)
	return audit.Event{}
}

func assertAuditFieldPopulation(t *testing.T, events []audit.Event, accessKeyID, versionID string, bodyLen int64) {
	t.Helper()
	createEv := findAuditEvent(t, events, "CreateBucket", func(ev audit.Event) bool {
		return ev.Action == "CreateBucket" && ev.Category == audit.CategoryControl && ev.Bucket == "audit-all"
	})
	if createEv.SourceIP != "203.0.113.77" || createEv.TraceID != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || createEv.SpanID != "bbbbbbbbbbbbbbbb" {
		t.Errorf("CreateBucket ip/trace mismatch: ip=%q trace=(%q,%q)", createEv.SourceIP, createEv.TraceID, createEv.SpanID)
	}

	putEv := findAuditEvent(t, events, "PutObject SSE-C", func(ev audit.Event) bool {
		return ev.Action == "PutObject" && ev.Key == "docs/secret.txt"
	})
	if putEv.Category != audit.CategoryDataMutation || putEv.SSEMode != "SSE-C" || putEv.VersionID != versionID ||
		putEv.BytesIn != bodyLen || putEv.Actor.AuthType != audit.AuthTypeSigV4 || putEv.Actor.AccessKeyID != accessKeyID {
		t.Errorf("PutObject SSE-C audit mismatch: %+v", putEv)
	}

	getSigV4 := findAuditEvent(t, events, "GetObject SigV4 SSE-C", func(ev audit.Event) bool {
		return ev.Action == "GetObject" && ev.Key == "docs/secret.txt" && ev.Actor.AuthType == audit.AuthTypeSigV4
	})
	if getSigV4.Category != audit.CategoryDataRead || getSigV4.BytesOut != bodyLen || getSigV4.SSEMode != "SSE-C" {
		t.Errorf("GetObject SigV4 audit mismatch: %+v", getSigV4)
	}

	_ = findAuditEvent(t, events, "GetObject presigned", func(ev audit.Event) bool {
		return ev.Action == "GetObject" && ev.Key == "public/readme.txt" && ev.Actor.AuthType == audit.AuthTypePresigned
	})
	_ = findAuditEvent(t, events, "GetObject anonymous", func(ev audit.Event) bool {
		return ev.Action == "GetObject" && ev.Key == "public/readme.txt" && ev.Actor.AuthType == audit.AuthTypeAnonymous
	})
}

func assertAuditZeroSecretLeakage(t *testing.T, combined string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into S3 audit/diagnostic output!", secret)
		}
	}
}

func TestS3StrictModePreMutation503AndMultiSinkQuorum(t *testing.T) {
	t.Parallel()

	sinkA := &recordingAuditSink{name: "file"}
	sinkB := &recordingAuditSink{name: "stdout"}

	env := startTestServer(t,
		withConfig(func(c *server.Config) {
			c.Audit.Level = "mutations"
			c.Audit.Mode = "strict"
		}),
		withAuditSinks(sinkA, sinkB),
	)
	h := env.s3(env.s3Client(env.adminKey))
	ctx := t.Context()

	h.mustCreateBucket("strict-s3")

	// Single sink failure -> multi-sink quorum succeeds and emits intent + outcome on healthy sinkB.
	sinkA.SetError(errors.New("simulated s3 audit sink failure"))
	h.mustPut("strict-s3", "quorum-ok.txt", []byte("quorum-payload"))

	// All sinks failing -> PutObject and PutBucketAcl MUST fail pre-mutation with 503 ServiceUnavailable.
	sinkB.SetError(errors.New("simulated s3 audit sink failure"))
	_, err := h.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("strict-s3"),
		Key:    aws.String("blocked.txt"),
		Body:   strings.NewReader("must-not-be-written"),
	})
	assertS3Error(t, err, http.StatusServiceUnavailable, "ServiceUnavailable")

	_, aclErr := h.client.PutBucketAcl(ctx, &s3.PutBucketAclInput{
		Bucket: aws.String("strict-s3"),
		ACL:    types.BucketCannedACLPrivate,
	})
	assertS3Error(t, aclErr, http.StatusServiceUnavailable, "ServiceUnavailable")

	// Recover sinks and verify blocked.txt was NEVER written to storage and GetBucketAcl is audited.
	sinkA.SetError(nil)
	sinkB.SetError(nil)

	if _, err := h.client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: aws.String("strict-s3")}); err != nil {
		t.Fatalf("GetBucketAcl after recovery: %v", err)
	}
	h.assertNotFound("strict-s3", "blocked.txt")

	// Verify quorum-ok.txt got both intent and outcome on sinkB, and GetBucketAcl was audited.
	var sawIntent, sawOutcome, sawGetBucketACL bool
	for _, ev := range sinkB.Events(t) {
		if ev.Action == "PutObject" && ev.Key == "quorum-ok.txt" {
			sawIntent = sawIntent || ev.Stage == audit.StageIntent
			sawOutcome = sawOutcome || (ev.Stage == audit.StageOutcome && ev.StatusCode == http.StatusOK)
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
	t.Parallel()

	secretKey := randomMasterKey(t)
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

	t.Run("hmac", func(t *testing.T) {
		verifyAuditPIIMode(t, "hmac", "pii-hmac", piiKey, piiIP,
			audit.HashPII(hmacKey, piiKey), audit.HashPII(hmacKey, piiIP),
			[]string{piiKey, piiIP, secretKey},
			withExplicitSecretKeys(secretKey),
		)
	})
	t.Run("omit", func(t *testing.T) {
		verifyAuditPIIMode(t, "omit", "pii-omit", piiKey, piiIP,
			"", "",
			[]string{piiKey, piiIP},
			withDefaultBucketType(storage.StorageMemory),
		)
	})
}

func verifyAuditPIIMode(t *testing.T, mode, bucket, piiKey, piiIP, wantKey, wantIP string, forbidden []string, extraOpts ...serverOpt) {
	t.Helper()
	var buf testutil.SyncBuffer
	opts := append([]serverOpt{withConfig(func(c *server.Config) {
		c.HTTP.TrustedProxies = []string{"127.0.0.1/8"}
		c.Audit.Level = "mutations"
		c.Audit.RedactPII = mode
		c.Audit.StdoutWriter = &buf
	})}, extraOpts...)
	env := startTestServer(t, opts...)

	rt := &headerInjectRoundTripper{
		base:    env.httpClient.Transport,
		headers: map[string]string{"X-Forwarded-For": piiIP},
	}
	h := newS3Helper(t, env.s3ClientWithTransport(env.adminKey, rt))
	h.mustCreateBucket(bucket)
	h.mustPut(bucket, piiKey, []byte("pii-data"))

	raw := buf.String()
	for _, needle := range forbidden {
		if strings.Contains(raw, needle) {
			t.Fatalf("sensitive value %q leaked under %s mode:\n%s", needle, mode, raw)
		}
	}

	var matched bool
	for _, ev := range parseAuditLines(t, raw) {
		if ev.Action == "PutObject" && ev.Bucket == bucket {
			matched = true
			if ev.Key != wantKey || ev.SourceIP != wantIP {
				t.Errorf("%s redaction mismatch: got key=%q ip=%q, want key=%q ip=%q", mode, ev.Key, ev.SourceIP, wantKey, wantIP)
			}
		}
	}
	if !matched {
		t.Fatalf("PutObject audit event not found in:\n%s", raw)
	}
}
