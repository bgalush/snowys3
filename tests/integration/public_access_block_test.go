package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/storage"
)

func buildPublicReadPolicyJSON(bucket string) string {
	doc := map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{
			{
				"Effect":    "Allow",
				"Principal": "*",
				"Action":    "s3:GetObject",
				"Resource":  fmt.Sprintf("arn:aws:s3:::%s/*", bucket),
			},
			{
				"Effect":    "Allow",
				"Principal": "*",
				"Action":    []string{"s3:ListBucket", "s3:GetBucketLocation"},
				"Resource":  fmt.Sprintf("arn:aws:s3:::%s", bucket),
			},
		},
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func buildDownloadOnlyPolicyJSON(bucket string) string {
	doc := map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{
			{
				"Effect":    "Allow",
				"Principal": "*",
				"Action":    "s3:GetObject",
				"Resource":  fmt.Sprintf("arn:aws:s3:::%s/*", bucket),
			},
		},
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func TestS3PublicAccessBlockPolicyStatusAndEnforcementAcrossBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withDevMode(), withAllowMemberBucketCreate(true))
	ctx := context.Background()

	env.createUser("pab-owner", "human", "member", "owner-pass-12345")
	ownerTok := env.login("pab-owner", "owner-pass-12345")
	ownerKey := env.createKey(ownerTok, map[string]any{"name": "owner-key", "grants": "inherit"})

	env.createUser("pab-collab", "human", "member", "collab-pass-12345")
	collabTok := env.login("pab-collab", "collab-pass-12345")
	collabKey := env.createKey(collabTok, map[string]any{"name": "collab-key", "grants": "inherit"})

	adminS3 := env.s3Client(env.adminKey)
	ownerS3 := env.s3Client(ownerKey)
	collabS3 := env.s3Client(collabKey)

	for _, st := range allStorageTypes {
		t.Run(string(st), func(t *testing.T) {
			bucket := "s3-pab-" + string(st)
			env.createBucketCP(ownerTok, bucket, st)
			env.upsertBucketGrant(ownerTok, bucket, "pab-collab", []string{"read", "write", "delete", "list", "manage"})

			if _, err := ownerS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("hello.txt"),
				Body:   strings.NewReader("public-payload"),
			}); err != nil {
				t.Fatalf("PutObject: %v", err)
			}

			// 1. Default posture: PAB is unset (404 NoSuchPublicAccessBlockConfiguration)
			//    and GetBucketPolicyStatus returns 404 NoSuchBucketPolicy on private bucket.
			_, err := ownerS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchPublicAccessBlockConfiguration")

			_, err = ownerS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchBucketPolicy")

			// 2. RBAC: anonymous and collaborator (even with manage grant) receive 403 AccessDenied.
			for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
				req, err := http.NewRequestWithContext(ctx, method, env.baseURL+"/"+bucket+"?publicAccessBlock", strings.NewReader(`<PublicAccessBlockConfiguration/>`))
				if err != nil {
					t.Fatalf("NewRequest: %v", err)
				}
				resp, err := env.httpClient.Do(req)
				if err != nil {
					t.Fatalf("anonymous %s ?publicAccessBlock: %v", method, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("anonymous %s ?publicAccessBlock status = %d, want 403", method, resp.StatusCode)
				}
			}
			{
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.baseURL+"/"+bucket+"?policyStatus", nil)
				if err != nil {
					t.Fatalf("NewRequest: %v", err)
				}
				resp, err := env.httpClient.Do(req)
				if err != nil {
					t.Fatalf("anonymous GET ?policyStatus: %v", err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("anonymous GET ?policyStatus status = %d, want 403", resp.StatusCode)
				}
			}

			_, err = collabS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
			_, err = collabS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
				Bucket: aws.String(bucket),
				PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{
					BlockPublicPolicy: aws.Bool(true),
				},
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
			_, err = collabS3.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
			_, err = collabS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// 3. PutPublicAccessBlock -> GetPublicAccessBlock round-trip (owner + admin).
			if _, err := ownerS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
				Bucket: aws.String(bucket),
				PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{
					BlockPublicAcls:       aws.Bool(true),
					IgnorePublicAcls:      aws.Bool(false),
					BlockPublicPolicy:     aws.Bool(true),
					RestrictPublicBuckets: aws.Bool(false),
				},
			}); err != nil {
				t.Fatalf("PutPublicAccessBlock: %v", err)
			}

			gotPAB, err := adminS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
			if err != nil {
				t.Fatalf("admin GetPublicAccessBlock: %v", err)
			}
			cfg := gotPAB.PublicAccessBlockConfiguration
			if cfg == nil || !aws.ToBool(cfg.BlockPublicAcls) || aws.ToBool(cfg.IgnorePublicAcls) || !aws.ToBool(cfg.BlockPublicPolicy) || aws.ToBool(cfg.RestrictPublicBuckets) {
				t.Fatalf("unexpected GetPublicAccessBlock config: %+v", cfg)
			}

			// 4. BlockPublicPolicy == true rejects PutBucketPolicy (download & public) with 403 AccessDenied
			//    and rejects Control-Plane PATCH anonymous_access with 403 Forbidden.
			_, err = ownerS3.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: aws.String(bucket),
				Policy: aws.String(buildDownloadOnlyPolicyJSON(bucket)),
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			_, err = ownerS3.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: aws.String(bucket),
				Policy: aws.String(buildPublicReadPolicyJSON(bucket)),
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bucket, ownerTok, map[string]any{
				"anonymous_access": "public",
			}, http.StatusForbidden, nil)

			// 5. Disable BlockPublicPolicy -> PutBucketPolicy succeeds -> GetBucketPolicyStatus returns IsPublic=true.
			if _, err := ownerS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
				Bucket: aws.String(bucket),
				PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{
					BlockPublicAcls:       aws.Bool(false),
					IgnorePublicAcls:      aws.Bool(false),
					BlockPublicPolicy:     aws.Bool(false),
					RestrictPublicBuckets: aws.Bool(false),
				},
			}); err != nil {
				t.Fatalf("PutPublicAccessBlock (disable): %v", err)
			}

			if _, err := ownerS3.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: aws.String(bucket),
				Policy: aws.String(buildPublicReadPolicyJSON(bucket)),
			}); err != nil {
				t.Fatalf("PutBucketPolicy(public): %v", err)
			}

			ps, err := ownerS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
			if err != nil {
				t.Fatalf("GetBucketPolicyStatus: %v", err)
			}
			if ps.PolicyStatus == nil || !aws.ToBool(ps.PolicyStatus.IsPublic) {
				t.Fatalf("GetBucketPolicyStatus = %+v, want IsPublic=true", ps.PolicyStatus)
			}

			// 6. Verify anonymous operations succeed BEFORE RestrictPublicBuckets.
			assertAnonStatus := func(method, rawURL string, wantStatus int) {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
				if err != nil {
					t.Fatalf("NewRequest(%s %s): %v", method, rawURL, err)
				}
				if strings.Contains(rawURL, "?attributes") {
					req.Header.Set("x-amz-object-attributes", "ETag")
				}
				resp, err := env.httpClient.Do(req)
				if err != nil {
					t.Fatalf("Do(%s %s): %v", method, rawURL, err)
				}
				defer func() { _ = resp.Body.Close() }()
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != wantStatus {
					t.Fatalf("anonymous %s %s status = %d (body=%s), want %d", method, rawURL, resp.StatusCode, string(body), wantStatus)
				}
			}

			anonChecks := []struct {
				method string
				url    string
			}{
				{http.MethodGet, env.baseURL + "/" + bucket + "/hello.txt"},
				{http.MethodHead, env.baseURL + "/" + bucket + "/hello.txt"},
				{http.MethodGet, env.baseURL + "/" + bucket + "/hello.txt?attributes"},
				{http.MethodGet, env.baseURL + "/" + bucket},
				{http.MethodGet, env.baseURL + "/" + bucket + "?list-type=2"},
				{http.MethodHead, env.baseURL + "/" + bucket},
				{http.MethodGet, env.baseURL + "/" + bucket + "?location"},
			}
			for _, chk := range anonChecks {
				assertAnonStatus(chk.method, chk.url, http.StatusOK)
			}
			// Anonymous ListObjectVersions is always denied.
			assertAnonStatus(http.MethodGet, env.baseURL+"/"+bucket+"?versions", http.StatusForbidden)

			// 7. Enable RestrictPublicBuckets == true -> ALL anonymous ops immediately return 403 AccessDenied!
			if _, err := ownerS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
				Bucket: aws.String(bucket),
				PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{
					BlockPublicAcls:       aws.Bool(false),
					IgnorePublicAcls:      aws.Bool(false),
					BlockPublicPolicy:     aws.Bool(false),
					RestrictPublicBuckets: aws.Bool(true),
				},
			}); err != nil {
				t.Fatalf("PutPublicAccessBlock (RestrictPublicBuckets=true): %v", err)
			}

			for _, chk := range anonChecks {
				assertAnonStatus(chk.method, chk.url, http.StatusForbidden)
			}

			// Per AWS S3, GetBucketPolicyStatus reflects the policy itself (still IsPublic=true).
			psRestricted, err := ownerS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
			if err != nil {
				t.Fatalf("GetBucketPolicyStatus under RestrictPublicBuckets: %v", err)
			}
			if psRestricted.PolicyStatus == nil || !aws.ToBool(psRestricted.PolicyStatus.IsPublic) {
				t.Fatalf("GetBucketPolicyStatus under RestrictPublicBuckets = %+v, want IsPublic=true", psRestricted.PolicyStatus)
			}

			// Authenticated owner, admin, AND explicitly granted collaborator remain completely unaffected!
			for name, cli := range map[string]*s3.Client{"owner": ownerS3, "admin": adminS3, "collab": collabS3} {
				getOut, err := cli.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("hello.txt")})
				if err != nil {
					t.Fatalf("%s GetObject under RestrictPublicBuckets: %v", name, err)
				}
				if got := string(readAllClose(t, getOut.Body)); got != "public-payload" {
					t.Fatalf("%s GetObject body = %q, want public-payload", name, got)
				}
				if _, err := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket)}); err != nil {
					t.Fatalf("%s ListObjectsV2 under RestrictPublicBuckets: %v", name, err)
				}
				if _, err := cli.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(bucket)}); err != nil {
					t.Fatalf("%s GetBucketLocation under RestrictPublicBuckets: %v", name, err)
				}
			}

			// 8. DeletePublicAccessBlock clears PAB idempotently -> anonymous access restored!
			if _, err := ownerS3.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String(bucket)}); err != nil {
				t.Fatalf("DeletePublicAccessBlock: %v", err)
			}
			if _, err := ownerS3.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String(bucket)}); err != nil {
				t.Fatalf("DeletePublicAccessBlock (idempotent): %v", err)
			}
			_, err = ownerS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchPublicAccessBlockConfiguration")

			assertAnonStatus(http.MethodGet, env.baseURL+"/"+bucket+"/hello.txt", http.StatusOK)

			// 9. DeleteBucketPolicy -> GetBucketPolicyStatus returns 404 NoSuchBucketPolicy.
			if _, err := ownerS3.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(bucket)}); err != nil {
				t.Fatalf("DeleteBucketPolicy: %v", err)
			}
			_, err = ownerS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchBucketPolicy")
		})
	}

	// Missing bucket -> 404 NoSuchBucket on all 4 ops.
	_, err := adminS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String("missing-pab-bkt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucket")
	_, err = adminS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
		Bucket:                         aws.String("missing-pab-bkt"),
		PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{BlockPublicAcls: aws.Bool(true)},
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucket")
	_, err = adminS3.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String("missing-pab-bkt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucket")
	_, err = adminS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String("missing-pab-bkt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucket")

	// Verify bounded Prometheus S3 operation counters were recorded for all 4 new ops.
	metricsText := env.scrapeMetrics(env.adminToken)
	for _, op := range []string{
		`snowy_s3_operations_total{operation="GetPublicAccessBlock"`,
		`snowy_s3_operations_total{operation="PutPublicAccessBlock"`,
		`snowy_s3_operations_total{operation="DeletePublicAccessBlock"`,
		`snowy_s3_operations_total{operation="GetBucketPolicyStatus"`,
	} {
		if !strings.Contains(metricsText, op) {
			t.Fatalf("metrics output missing %s:\n%s", op, metricsText)
		}
	}
}

func TestDefaultBlockPublicAccessServerFlagIntegration(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withDevMode(), withDefaultBlockPublicAccess(true))
	ctx := context.Background()
	adminS3 := env.s3Client(env.adminKey)

	// 1. S3 CreateBucket auto-persists all 4 PAB flags as true.
	if _, err := adminS3.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("s3-default-pab")}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	got, err := adminS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String("s3-default-pab")})
	if err != nil {
		t.Fatalf("GetPublicAccessBlock: %v", err)
	}
	cfg := got.PublicAccessBlockConfiguration
	if cfg == nil || !aws.ToBool(cfg.BlockPublicAcls) || !aws.ToBool(cfg.IgnorePublicAcls) || !aws.ToBool(cfg.BlockPublicPolicy) || !aws.ToBool(cfg.RestrictPublicBuckets) {
		t.Fatalf("expected all 4 PAB flags true by default, got %+v", cfg)
	}

	// PutBucketPolicy is blocked immediately.
	_, err = adminS3.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
		Bucket: aws.String("s3-default-pab"),
		Policy: aws.String(buildPublicReadPolicyJSON("s3-default-pab")),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// 2. Control Plane POST /buckets also auto-persists all 4 flags as true and rejects public anonymous_access.
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":             "cp-default-pab-blocked",
		"storage_type":     "cas",
		"anonymous_access": "public",
	}, http.StatusForbidden, nil)

	env.createBucketCP(env.adminToken, "cp-default-pab", storage.StorageCAS)
	var cpPAB struct {
		Bucket                string `json:"bucket"`
		BlockPublicAcls       bool   `json:"block_public_acls"`
		IgnorePublicAcls      bool   `json:"ignore_public_acls"`
		BlockPublicPolicy     bool   `json:"block_public_policy"`
		RestrictPublicBuckets bool   `json:"restrict_public_buckets"`
	}
	env.doControlJSON(http.MethodGet, "/snowy/api/v1/buckets/cp-default-pab/public-access-block", env.adminToken, nil, http.StatusOK, &cpPAB)
	if !cpPAB.BlockPublicAcls || !cpPAB.IgnorePublicAcls || !cpPAB.BlockPublicPolicy || !cpPAB.RestrictPublicBuckets {
		t.Fatalf("CP bucket created with DefaultBlockPublicAccess = %+v, want all true", cpPAB)
	}
}

type pabRecordingAuditSink struct {
	mu     sync.Mutex
	fail   bool
	events []audit.Event
}

func (s *pabRecordingAuditSink) Name() string { return "file" }

func (s *pabRecordingAuditSink) Write(line []byte, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("simulated audit sink write failure")
	}
	var ev audit.Event
	if err := json.Unmarshal(bytes.TrimSpace(line), &ev); err == nil {
		s.events = append(s.events, ev)
	}
	return nil
}

func (s *pabRecordingAuditSink) Close() error  { return nil }
func (s *pabRecordingAuditSink) Reopen() error { return nil }

func (s *pabRecordingAuditSink) setFail(fail bool) {
	s.mu.Lock()
	s.fail = fail
	s.mu.Unlock()
}

func (s *pabRecordingAuditSink) hasAction(action string, category audit.Category) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range s.events {
		if ev.Action == action && ev.Category == category && ev.Stage == audit.StageOutcome {
			return true
		}
	}
	return false
}

func TestS3PublicAccessBlockStrictAuditClassification(t *testing.T) {
	t.Parallel()

	sink := &pabRecordingAuditSink{}
	env := startTestServer(t,
		withDevMode(),
		withAuditLevel(string(audit.LevelControl)),
		withAuditMode(string(audit.ModeStrict)),
		withAuditSinks(sink),
	)
	ctx := context.Background()
	adminS3 := env.s3Client(env.adminKey)

	env.createBucketCP(env.adminToken, "audit-pab-bkt", storage.StorageCAS)

	if _, err := adminS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
		Bucket: aws.String("audit-pab-bkt"),
		PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{
			BlockPublicPolicy: aws.Bool(true),
		},
	}); err != nil {
		t.Fatalf("PutPublicAccessBlock: %v", err)
	}
	if _, err := adminS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String("audit-pab-bkt")}); err != nil {
		t.Fatalf("GetPublicAccessBlock: %v", err)
	}
	_, _ = adminS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String("audit-pab-bkt")})
	if _, err := adminS3.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String("audit-pab-bkt")}); err != nil {
		t.Fatalf("DeletePublicAccessBlock: %v", err)
	}

	for _, action := range []string{
		"PutPublicAccessBlock",
		"GetPublicAccessBlock",
		"DeletePublicAccessBlock",
		"GetBucketPolicyStatus",
	} {
		if !sink.hasAction(action, audit.CategoryControl) {
			t.Fatalf("missing control audit outcome event for %s", action)
		}
	}

	// Fail closed with 503 ServiceUnavailable when strict audit sink fails.
	sink.setFail(true)
	_, err := adminS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
		Bucket: aws.String("audit-pab-bkt"),
		PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{
			BlockPublicPolicy: aws.Bool(true),
		},
	})
	assertS3Error(t, err, http.StatusServiceUnavailable, "ServiceUnavailable")

	sink.setFail(false)
	_, err = adminS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String("audit-pab-bkt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchPublicAccessBlockConfiguration")
}
