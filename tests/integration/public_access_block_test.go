package integration_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/server"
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
		"Statement": []map[string]any{{
			"Effect":    "Allow",
			"Principal": "*",
			"Action":    "s3:GetObject",
			"Resource":  fmt.Sprintf("arn:aws:s3:::%s/*", bucket),
		}},
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func TestS3PublicAccessBlockPolicyStatusAndEnforcementAcrossBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) { c.Security.AllowMemberBucketCreate = true }),
	)
	owner := env.createMember("pab-owner", "member", "inherit")
	collab := env.createMember("pab-collab", "member", "inherit")
	adminS3 := env.s3Client(env.adminKey)

	forEachBackend(t, allStorageTypes, func(t *testing.T, st storage.StorageType) {
		bucket := "s3-pab-" + string(st)
		env.createBucketCP(owner.Token, bucket, st)
		env.upsertBucketGrant(owner.Token, bucket, "pab-collab", []string{"read", "write", "delete", "list", "manage"})
		newS3Helper(t, owner.Client).mustPut(bucket, "hello.txt", []byte("public-payload"))

		verifyPABCrudAndPolicyStatus(t, env, bucket, adminS3, owner, collab)
		verifyPABEnforcement(t, env, bucket, adminS3, owner.Client, collab.Client)
	})

	assertMissingBucketPABErrors(t, adminS3, "missing-pab-bkt")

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

func verifyPABCrudAndPolicyStatus(t *testing.T, env *testEnv, bucket string, adminS3 *s3.Client, owner, collab memberBundle) {
	t.Helper()
	ctx := t.Context()

	// 1. Default posture: PAB unset (404) and GetBucketPolicyStatus returns 404 on private bucket.
	_, err := owner.Client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchPublicAccessBlockConfiguration")
	_, err = owner.Client.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucketPolicy")

	// 2. RBAC: anonymous and collaborator (even with manage grant) receive 403 AccessDenied.
	assertPABRBACDenied(t, env, bucket, collab.Client)

	// 3. PutPublicAccessBlock -> GetPublicAccessBlock round-trip (owner + admin).
	mustPutPAB(t, owner.Client, bucket, &types.PublicAccessBlockConfiguration{
		BlockPublicAcls:       aws.Bool(true),
		IgnorePublicAcls:      aws.Bool(false),
		BlockPublicPolicy:     aws.Bool(true),
		RestrictPublicBuckets: aws.Bool(false),
	})
	gotPAB, err := adminS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
	if err != nil {
		t.Fatalf("admin GetPublicAccessBlock: %v", err)
	}
	cfg := gotPAB.PublicAccessBlockConfiguration
	if cfg == nil || !aws.ToBool(cfg.BlockPublicAcls) || aws.ToBool(cfg.IgnorePublicAcls) || !aws.ToBool(cfg.BlockPublicPolicy) || aws.ToBool(cfg.RestrictPublicBuckets) {
		t.Fatalf("unexpected GetPublicAccessBlock config: %+v", cfg)
	}

	// 4. BlockPublicPolicy == true rejects PutBucketPolicy (download & public) and CP PATCH anonymous_access.
	for _, pol := range []string{buildDownloadOnlyPolicyJSON(bucket), buildPublicReadPolicyJSON(bucket)} {
		_, err = owner.Client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(bucket), Policy: aws.String(pol)})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	}
	env.doControlJSON(http.MethodPatch, "/snowy/api/v1/buckets/"+bucket, owner.Token, map[string]any{"anonymous_access": "public"}, http.StatusForbidden, nil)

	// 5. Disable BlockPublicPolicy -> PutBucketPolicy succeeds -> GetBucketPolicyStatus returns IsPublic=true.
	mustPutPAB(t, owner.Client, bucket, &types.PublicAccessBlockConfiguration{
		BlockPublicAcls:       aws.Bool(false),
		IgnorePublicAcls:      aws.Bool(false),
		BlockPublicPolicy:     aws.Bool(false),
		RestrictPublicBuckets: aws.Bool(false),
	})
	if _, err := owner.Client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
		Bucket: aws.String(bucket),
		Policy: aws.String(buildPublicReadPolicyJSON(bucket)),
	}); err != nil {
		t.Fatalf("PutBucketPolicy(public): %v", err)
	}
	assertPolicyStatusPublic(t, owner.Client, bucket)
}

func verifyPABEnforcement(t *testing.T, env *testEnv, bucket string, adminS3, ownerS3, collabS3 *s3.Client) {
	t.Helper()
	ctx := t.Context()

	anonChecks := []struct{ method, path string }{
		{http.MethodGet, "/" + bucket + "/hello.txt"},
		{http.MethodHead, "/" + bucket + "/hello.txt"},
		{http.MethodGet, "/" + bucket + "/hello.txt?attributes"},
		{http.MethodGet, "/" + bucket},
		{http.MethodGet, "/" + bucket + "?list-type=2"},
		{http.MethodHead, "/" + bucket},
		{http.MethodGet, "/" + bucket + "?location"},
	}
	for _, chk := range anonChecks {
		assertAnonHTTPStatus(t, env, chk.method, chk.path, http.StatusOK)
	}
	// Anonymous ListObjectVersions is always denied.
	assertAnonHTTPStatus(t, env, http.MethodGet, "/"+bucket+"?versions", http.StatusForbidden)

	// Enable RestrictPublicBuckets == true -> ALL anonymous ops immediately return 403 AccessDenied.
	mustPutPAB(t, ownerS3, bucket, &types.PublicAccessBlockConfiguration{
		BlockPublicAcls:       aws.Bool(false),
		IgnorePublicAcls:      aws.Bool(false),
		BlockPublicPolicy:     aws.Bool(false),
		RestrictPublicBuckets: aws.Bool(true),
	})
	for _, chk := range anonChecks {
		assertAnonHTTPStatus(t, env, chk.method, chk.path, http.StatusForbidden)
	}

	// Per AWS S3, GetBucketPolicyStatus reflects the policy itself (still IsPublic=true).
	assertPolicyStatusPublic(t, ownerS3, bucket)

	// Authenticated owner, admin, AND explicitly granted collaborator remain completely unaffected.
	for name, cli := range map[string]*s3.Client{"owner": ownerS3, "admin": adminS3, "collab": collabS3} {
		h := newS3Helper(t, cli)
		if got := string(h.mustGetBytes(bucket, "hello.txt")); got != "public-payload" {
			t.Fatalf("%s GetObject body = %q, want public-payload", name, got)
		}
		_ = h.mustListV2Keys(bucket)
		if _, err := cli.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(bucket)}); err != nil {
			t.Fatalf("%s GetBucketLocation under RestrictPublicBuckets: %v", name, err)
		}
	}

	// DeletePublicAccessBlock clears PAB idempotently -> anonymous access restored.
	for i := range 2 {
		if _, err := ownerS3.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String(bucket)}); err != nil {
			t.Fatalf("DeletePublicAccessBlock attempt %d: %v", i+1, err)
		}
	}
	_, err := ownerS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchPublicAccessBlockConfiguration")
	assertAnonHTTPStatus(t, env, http.MethodGet, "/"+bucket+"/hello.txt", http.StatusOK)

	// DeleteBucketPolicy -> GetBucketPolicyStatus returns 404 NoSuchBucketPolicy.
	if _, err := ownerS3.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("DeleteBucketPolicy: %v", err)
	}
	_, err = ownerS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucketPolicy")
}

func assertPABRBACDenied(t *testing.T, env *testEnv, bucket string, collabS3 *s3.Client) {
	t.Helper()
	ctx := t.Context()

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		resp, _ := env.doRawHTTP(method, "/"+bucket+"?publicAccessBlock", []byte(`<PublicAccessBlockConfiguration/>`), nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("anonymous %s ?publicAccessBlock status = %d, want 403", method, resp.StatusCode)
		}
	}
	assertAnonHTTPStatus(t, env, http.MethodGet, "/"+bucket+"?policyStatus", http.StatusForbidden)

	_, err := collabS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = collabS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
		Bucket:                         aws.String(bucket),
		PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{BlockPublicPolicy: aws.Bool(true)},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = collabS3.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = collabS3.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
}

func assertMissingBucketPABErrors(t *testing.T, client *s3.Client, bucket string) {
	t.Helper()
	ctx := t.Context()
	_, err := client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucket")
	_, err = client.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
		Bucket:                         aws.String(bucket),
		PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{BlockPublicAcls: aws.Bool(true)},
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucket")
	_, err = client.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucket")
	_, err = client.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchBucket")
}

func mustPutPAB(t *testing.T, client *s3.Client, bucket string, cfg *types.PublicAccessBlockConfiguration) {
	t.Helper()
	if _, err := client.PutPublicAccessBlock(t.Context(), &s3.PutPublicAccessBlockInput{
		Bucket:                         aws.String(bucket),
		PublicAccessBlockConfiguration: cfg,
	}); err != nil {
		t.Fatalf("PutPublicAccessBlock(%s): %v", bucket, err)
	}
}

func assertPolicyStatusPublic(t *testing.T, client *s3.Client, bucket string) {
	t.Helper()
	ps, err := client.GetBucketPolicyStatus(t.Context(), &s3.GetBucketPolicyStatusInput{Bucket: aws.String(bucket)})
	if err != nil {
		t.Fatalf("GetBucketPolicyStatus(%s): %v", bucket, err)
	}
	if ps.PolicyStatus == nil || !aws.ToBool(ps.PolicyStatus.IsPublic) {
		t.Fatalf("GetBucketPolicyStatus(%s) = %+v, want IsPublic=true", bucket, ps.PolicyStatus)
	}
}

func assertAnonHTTPStatus(t *testing.T, env *testEnv, method, path string, wantStatus int) {
	t.Helper()
	var hdrs map[string]string
	if strings.Contains(path, "?attributes") {
		hdrs = map[string]string{"x-amz-object-attributes": "ETag"}
	}
	resp, body := env.doRawHTTP(method, path, nil, hdrs)
	if resp.StatusCode != wantStatus {
		t.Fatalf("anonymous %s %s status = %d (body=%s), want %d", method, path, resp.StatusCode, string(body), wantStatus)
	}
}

func TestDefaultBlockPublicAccessServerFlagIntegration(t *testing.T) {
	t.Parallel()

	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) { c.Security.DefaultBlockPublicAccess = true }),
	)
	ctx := t.Context()
	adminH := env.s3(env.s3Client(env.adminKey))

	// 1. S3 CreateBucket auto-persists all 4 PAB flags as true.
	adminH.mustCreateBucket("s3-default-pab")
	got, err := adminH.client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String("s3-default-pab")})
	if err != nil {
		t.Fatalf("GetPublicAccessBlock: %v", err)
	}
	cfg := got.PublicAccessBlockConfiguration
	if cfg == nil || !aws.ToBool(cfg.BlockPublicAcls) || !aws.ToBool(cfg.IgnorePublicAcls) || !aws.ToBool(cfg.BlockPublicPolicy) || !aws.ToBool(cfg.RestrictPublicBuckets) {
		t.Fatalf("expected all 4 PAB flags true by default, got %+v", cfg)
	}

	// PutBucketPolicy is blocked immediately.
	_, err = adminH.client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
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

func TestS3PublicAccessBlockStrictAuditClassification(t *testing.T) {
	t.Parallel()

	sink := &recordingAuditSink{}
	env := startTestServer(t,
		withDevMode(),
		withConfig(func(c *server.Config) {
			c.Audit.Level = string(audit.LevelControl)
			c.Audit.Mode = string(audit.ModeStrict)
		}),
		withAuditSinks(sink),
	)
	ctx := t.Context()
	adminS3 := env.s3Client(env.adminKey)

	env.createBucketCP(env.adminToken, "audit-pab-bkt", storage.StorageCAS)

	mustPutPAB(t, adminS3, "audit-pab-bkt", &types.PublicAccessBlockConfiguration{BlockPublicPolicy: aws.Bool(true)})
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
		if !sink.HasAction(t, action, audit.CategoryControl) {
			t.Fatalf("missing control audit outcome event for %s", action)
		}
	}

	// Fail closed with 503 ServiceUnavailable when strict audit sink fails.
	sink.SetError(errors.New("simulated audit sink write failure"))
	_, err := adminS3.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{
		Bucket:                         aws.String("audit-pab-bkt"),
		PublicAccessBlockConfiguration: &types.PublicAccessBlockConfiguration{BlockPublicPolicy: aws.Bool(true)},
	})
	assertS3Error(t, err, http.StatusServiceUnavailable, "ServiceUnavailable")

	sink.SetError(nil)
	_, err = adminS3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String("audit-pab-bkt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchPublicAccessBlockConfiguration")
}
