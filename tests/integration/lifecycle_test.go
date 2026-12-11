package integration_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
)

func TestS3BucketLifecycleConfigurationAndRunAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	adminClient := env.s3Client(env.adminKey)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		verifyLifecycleConfigAndRunBackend(t, env, newS3Helper(t, adminClient), kind)
	})
}

func verifyLifecycleConfigAndRunBackend(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType) {
	t.Helper()
	bucket := fmt.Sprintf("lc-s3-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)
	pastMidnight := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)

	// Unset -> 404; unsupported Transition -> 501 without persisting.
	_, err := h.client.GetBucketLifecycleConfiguration(h.ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchLifecycleConfiguration")

	_, err = h.client.PutBucketLifecycleConfiguration(h.ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: []types.LifecycleRule{{
			ID: aws.String("bad-transition"), Status: types.ExpirationStatusEnabled,
			Filter:      &types.LifecycleRuleFilter{Prefix: aws.String("archive/")},
			Transitions: []types.Transition{{Days: aws.Int32(30), StorageClass: types.TransitionStorageClassGlacier}},
		}}},
	})
	assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")
	_, err = h.client.GetBucketLifecycleConfiguration(h.ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchLifecycleConfiguration")

	h.mustPutLifecycle(bucket,
		types.LifecycleRule{
			ID: aws.String("expire-past-tagged"), Status: types.ExpirationStatusEnabled,
			Filter: &types.LifecycleRuleFilter{And: &types.LifecycleRuleAndOperator{
				Prefix: aws.String("tmp/"), ObjectSizeGreaterThan: aws.Int64(3),
				Tags: []types.Tag{{Key: aws.String("ephemeral"), Value: aws.String("yes")}},
			}},
			Expiration: &types.LifecycleExpiration{Date: aws.Time(pastMidnight)},
		},
		types.LifecycleRule{
			ID: aws.String("disabled-rule"), Status: types.ExpirationStatusDisabled,
			Filter:     &types.LifecycleRuleFilter{Prefix: aws.String("keep/")},
			Expiration: &types.LifecycleExpiration{Date: aws.Time(pastMidnight)},
		},
	)

	gotCfg, err := h.client.GetBucketLifecycleConfiguration(h.ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String(bucket)})
	if err != nil || len(gotCfg.Rules) != 2 || aws.ToString(gotCfg.Rules[0].ID) != "expire-past-tagged" || gotCfg.Rules[1].Status != types.ExpirationStatusDisabled {
		t.Fatalf("unexpected lifecycle rules: (%+v, %v)", gotCfg, err)
	}

	h.mustPut(bucket, "tmp/match.txt", []byte("0123456789"), func(in *s3.PutObjectInput) { in.Tagging = aws.String("ephemeral=yes") })
	h.mustPut(bucket, "tmp/small.txt", []byte("hi"), func(in *s3.PutObjectInput) { in.Tagging = aws.String("ephemeral=yes") })
	h.mustPut(bucket, "keep/safe.txt", []byte("0123456789"))

	var dryRes struct {
		DryRun         bool  `json:"dry_run"`
		ExpiredObjects int64 `json:"expired_objects"`
		BytesReclaimed int64 `json:"bytes_reclaimed"`
	}
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, map[string]any{"dry_run": true}, http.StatusOK, &dryRes)
	if !dryRes.DryRun || dryRes.ExpiredObjects != 1 || dryRes.BytesReclaimed != 10 {
		t.Fatalf("dry-run result = %+v, want (true, 1, 10)", dryRes)
	}
	h.mustHead(bucket, "tmp/match.txt")

	var liveRes struct {
		DryRun         bool  `json:"dry_run"`
		ExpiredObjects int64 `json:"expired_objects"`
	}
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, nil, http.StatusOK, &liveRes)
	if liveRes.DryRun || liveRes.ExpiredObjects != 1 {
		t.Fatalf("live result = %+v, want (false, 1)", liveRes)
	}
	h.assertNotFound(bucket, "tmp/match.txt")
	h.mustHead(bucket, "tmp/small.txt")
	h.mustHead(bucket, "keep/safe.txt")

	if _, err := h.client.DeleteBucketLifecycle(h.ctx, &s3.DeleteBucketLifecycleInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("DeleteBucketLifecycle: %v", err)
	}
	_, err = h.client.GetBucketLifecycleConfiguration(h.ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchLifecycleConfiguration")
}

func TestS3BucketLifecycleRBAC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withConfig(func(c *server.Config) {
		c.Security.AllowMemberBucketCreate = true
	}))
	ctx := t.Context()

	owner := env.createMember("lc-owner", "member", "inherit")
	collab := env.createMember("lc-collab", "member", "inherit")
	adminClient := env.s3Client(env.adminKey)

	const bucket = "lc-rbac-bkt"
	env.createBucketCP(owner.Token, bucket, storage.StorageCAS)
	env.upsertBucketGrant(owner.Token, bucket, "lc-collab", []string{"read", "write", "delete", "list", "manage"})

	rule := types.LifecycleRule{
		ID: aws.String("r1"), Status: types.ExpirationStatusEnabled,
		Filter:     &types.LifecycleRuleFilter{Prefix: aws.String("tmp/")},
		Expiration: &types.LifecycleExpiration{Days: aws.Int32(7)},
	}

	_, err := collab.Client.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket), LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: []types.LifecycleRule{rule}},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	newS3Helper(t, owner.Client).mustPutLifecycle(bucket, rule)
	if _, err := adminClient.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("admin GetBucketLifecycleConfiguration: %v", err)
	}
	_, err = collab.Client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = collab.Client.DeleteBucketLifecycle(ctx, &s3.DeleteBucketLifecycleInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	if _, err := owner.Client.DeleteBucketLifecycle(ctx, &s3.DeleteBucketLifecycleInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("owner DeleteBucketLifecycle: %v", err)
	}
}

func TestS3LifecycleObjectLockInteraction(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	h := env.s3(env.s3Client(env.adminKey))

	const bucket = "lc-object-lock-e2e"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name": bucket, "storage_type": "cas", "object_lock_enabled": true,
	}, http.StatusCreated, nil)

	h.mustPutLifecycle(bucket, types.LifecycleRule{
		ID:                          aws.String("expire-noncurrent-1d"),
		Status:                      types.ExpirationStatusEnabled,
		Filter:                      &types.LifecycleRuleFilter{Prefix: aws.String("worm/")},
		NoncurrentVersionExpiration: &types.NoncurrentVersionExpiration{NoncurrentDays: aws.Int32(1)},
	})

	future2h := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	compV1 := aws.ToString(h.mustPut(bucket, "worm/compliance.bin", []byte("comp-v1"), func(in *s3.PutObjectInput) {
		in.ObjectLockMode = types.ObjectLockModeCompliance
		in.ObjectLockRetainUntilDate = aws.Time(future2h)
	}).VersionId)
	govV1 := aws.ToString(h.mustPut(bucket, "worm/governance.bin", []byte("gov-v1"), func(in *s3.PutObjectInput) {
		in.ObjectLockMode = types.ObjectLockModeGovernance
		in.ObjectLockRetainUntilDate = aws.Time(future2h)
	}).VersionId)
	lhV1 := aws.ToString(h.mustPut(bucket, "worm/legalhold.bin", []byte("lh-v1"), func(in *s3.PutObjectInput) {
		in.ObjectLockLegalHoldStatus = types.ObjectLockLegalHoldStatusOn
	}).VersionId)
	freeV1 := aws.ToString(h.mustPut(bucket, "worm/unlocked.bin", []byte("free-v1")).VersionId)

	// Overwrite each key so all v1 versions become noncurrent.
	for _, key := range []string{"worm/compliance.bin", "worm/governance.bin", "worm/legalhold.bin", "worm/unlocked.bin"} {
		h.mustPut(bucket, key, []byte("current-v2"))
	}

	// Backdate noncurrent_since by 48h so NoncurrentDays=1 matches all 4 noncurrent versions.
	appCtx := env.srv.App.Context(t.Context())
	svc := services.From(appCtx)
	past := time.Now().UTC().Add(-48 * time.Hour)
	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, err := db.Exec(txCtx, `UPDATE objects SET noncurrent_since = ? WHERE is_latest = 0 AND noncurrent_since IS NOT NULL`, past)
		return err
	}); err != nil {
		t.Fatalf("backdate noncurrent_since: %v", err)
	}

	var runRes struct {
		ExpiredNoncurrentVersions int64 `json:"expired_noncurrent_versions"`
		SkippedLockedVersions     int64 `json:"skipped_locked_versions"`
	}
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, nil, http.StatusOK, &runRes)
	if runRes.ExpiredNoncurrentVersions != 1 || runRes.SkippedLockedVersions != 3 {
		t.Fatalf("lifecycle run = %+v, want (expired_noncurrent=1, skipped_locked=3)", runRes)
	}

	// All 3 locked noncurrent versions MUST survive intact; unlocked v1 MUST be permanently expired.
	for _, tc := range []struct{ key, vid, want string }{
		{"worm/compliance.bin", compV1, "comp-v1"},
		{"worm/governance.bin", govV1, "gov-v1"},
		{"worm/legalhold.bin", lhV1, "lh-v1"},
	} {
		got := string(h.mustGetBytes(bucket, tc.key, func(in *s3.GetObjectInput) { in.VersionId = aws.String(tc.vid) }))
		if got != tc.want {
			t.Fatalf("locked version %s@%s = %q, want %q", tc.key, tc.vid, got, tc.want)
		}
	}
	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("worm/unlocked.bin"), VersionId: aws.String(freeV1),
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchVersion")
	if got := string(h.mustGetBytes(bucket, "worm/unlocked.bin")); got != "current-v2" {
		t.Fatalf("worm/unlocked.bin current = %q, want current-v2", got)
	}
}

func TestS3LifecycleExpirationHeaderAllOperationsAndBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	adminClient := env.s3Client(env.adminKey)
	fixedDate := time.Date(2027, time.June, 15, 0, 0, 0, 0, time.UTC)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		bucket := fmt.Sprintf("lc-exp-hdr-%s", kind)
		env.createBucketCP(env.adminToken, bucket, kind)
		h := newS3Helper(t, adminClient)

		verifyLifecycleNonMatchingRules(t, h, bucket, fixedDate)
		verifyLifecycleExpirationHeaderOps(t, env, h, bucket, fixedDate)
	})
}

func verifyLifecycleNonMatchingRules(t *testing.T, h *s3Helper, bucket string, fixedDate time.Time) {
	t.Helper()

	if putNoLC := h.mustPut(bucket, "plain.txt", []byte("hello")); aws.ToString(putNoLC.Expiration) != "" {
		t.Fatalf("PutObject without lifecycle emitted Expiration=%q", aws.ToString(putNoLC.Expiration))
	}
	if headNoLC := h.mustHead(bucket, "plain.txt"); aws.ToString(headNoLC.Expiration) != "" {
		t.Fatalf("HeadObject without lifecycle emitted Expiration=%q", aws.ToString(headNoLC.Expiration))
	}

	h.mustPutLifecycle(bucket,
		types.LifecycleRule{
			ID: aws.String("rule-logs-7d"), Status: types.ExpirationStatusEnabled,
			Filter: &types.LifecycleRuleFilter{Prefix: aws.String("logs/")}, Expiration: &types.LifecycleExpiration{Days: aws.Int32(7)},
		},
		types.LifecycleRule{
			ID: aws.String("rule-early-date"), Status: types.ExpirationStatusEnabled,
			Filter: &types.LifecycleRuleFilter{Prefix: aws.String("logs/early/")}, Expiration: &types.LifecycleExpiration{Date: aws.Time(fixedDate)},
		},
		types.LifecycleRule{
			ID: aws.String("rule-tagged-2d"), Status: types.ExpirationStatusEnabled,
			Filter: &types.LifecycleRuleFilter{And: &types.LifecycleRuleAndOperator{
				Prefix: aws.String("tagged/"),
				Tags:   []types.Tag{{Key: aws.String("env"), Value: aws.String("tmp")}, {Key: aws.String("tier"), Value: aws.String("cold")}},
			}},
			Expiration: &types.LifecycleExpiration{Days: aws.Int32(2)},
		},
		types.LifecycleRule{
			ID: aws.String("rule-disabled"), Status: types.ExpirationStatusDisabled,
			Filter: &types.LifecycleRuleFilter{Prefix: aws.String("disabled/")}, Expiration: &types.LifecycleExpiration{Days: aws.Int32(1)},
		},
		types.LifecycleRule{
			ID: aws.String("rule-noncurrent-only"), Status: types.ExpirationStatusEnabled,
			Filter:                      &types.LifecycleRuleFilter{Prefix: aws.String("noncur/")},
			NoncurrentVersionExpiration: &types.NoncurrentVersionExpiration{NoncurrentDays: aws.Int32(1)},
		},
	)

	for _, key := range []string{"disabled/a.txt", "noncur/b.txt", "unmatched/c.txt"} {
		if got := aws.ToString(h.mustPut(bucket, key, []byte("data")).Expiration); got != "" {
			t.Fatalf("PutObject(%s) Expiration = %q, want empty", key, got)
		}
		if got := aws.ToString(h.mustHead(bucket, key).Expiration); got != "" {
			t.Fatalf("HeadObject(%s) Expiration = %q, want empty", key, got)
		}
	}
}

func verifyLifecycleExpirationHeaderOps(t *testing.T, env *testEnv, h *s3Helper, bucket string, fixedDate time.Time) {
	t.Helper()

	// Prefix Days rule across Put/Head/Get.
	putLog := h.mustPut(bucket, "logs/app.log", []byte("log line"))
	headLog := h.mustHead(bucket, "logs/app.log")
	getLog, _ := h.mustGet(bucket, "logs/app.log")
	wantLogExp := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headLog.LastModified), 7), "rule-logs-7d")
	if aws.ToString(putLog.Expiration) != wantLogExp || aws.ToString(headLog.Expiration) != wantLogExp || aws.ToString(getLog.Expiration) != wantLogExp {
		t.Fatalf("logs/app.log Expiration mismatch: put=%q head=%q get=%q want=%q",
			aws.ToString(putLog.Expiration), aws.ToString(headLog.Expiration), aws.ToString(getLog.Expiration), wantLogExp)
	}

	// Multiple matching rules: earlier date wins.
	putEarly := h.mustPut(bucket, "logs/early/report.txt", []byte("early"))
	headEarly := h.mustHead(bucket, "logs/early/report.txt")
	wantEarly := lifecycle.FormatExpirationHeader(fixedDate, "rule-early-date")
	if sevenDay := lifecycle.ExpectedExpirationTime(aws.ToTime(headEarly.LastModified), 7); sevenDay.Before(fixedDate) {
		wantEarly = lifecycle.FormatExpirationHeader(sevenDay, "rule-logs-7d")
	}
	if aws.ToString(putEarly.Expiration) != wantEarly || aws.ToString(headEarly.Expiration) != wantEarly {
		t.Fatalf("logs/early Expiration mismatch: put=%q head=%q want=%q", aws.ToString(putEarly.Expiration), aws.ToString(headEarly.Expiration), wantEarly)
	}

	// Tag-filtered rule across Put, Head, Get, Copy (COPY vs REPLACE), DeleteObjectTagging, Multipart, Browser POST.
	putTagged := h.mustPut(bucket, "tagged/item.txt", []byte("tagged-body"), func(in *s3.PutObjectInput) { in.Tagging = aws.String("env=tmp&tier=cold") })
	headTagged := h.mustHead(bucket, "tagged/item.txt")
	getTagged, _ := h.mustGet(bucket, "tagged/item.txt")
	wantTagged := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headTagged.LastModified), 2), "rule-tagged-2d")
	if aws.ToString(putTagged.Expiration) != wantTagged || aws.ToString(headTagged.Expiration) != wantTagged || aws.ToString(getTagged.Expiration) != wantTagged {
		t.Fatalf("tagged/item.txt Expiration mismatch")
	}

	copyKeep := h.mustCopy(bucket, "tagged/copied-keep.txt", bucket+"/tagged/item.txt")
	wantCopyKeep := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(h.mustHead(bucket, "tagged/copied-keep.txt").LastModified), 2), "rule-tagged-2d")
	if aws.ToString(copyKeep.Expiration) != wantCopyKeep {
		t.Fatalf("CopyObject(keep tags) Expiration = %q, want %q", aws.ToString(copyKeep.Expiration), wantCopyKeep)
	}
	copyDrop := h.mustCopy(bucket, "tagged/copied-drop.txt", bucket+"/tagged/item.txt", func(in *s3.CopyObjectInput) {
		in.TaggingDirective = types.TaggingDirectiveReplace
		in.Tagging = aws.String("env=prod")
	})
	if aws.ToString(copyDrop.Expiration) != "" {
		t.Fatalf("CopyObject(replace tags) Expiration = %q, want empty", aws.ToString(copyDrop.Expiration))
	}

	if _, err := h.client.DeleteObjectTagging(h.ctx, &s3.DeleteObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("tagged/item.txt")}); err != nil {
		t.Fatalf("DeleteObjectTagging: %v", err)
	}
	if got := aws.ToString(h.mustHead(bucket, "tagged/item.txt").Expiration); got != "" {
		t.Fatalf("HeadObject after DeleteObjectTagging Expiration = %q, want empty", got)
	}

	fx := h.mustPutMultipart(bucket, "tagged/multipart.bin", [][]byte{[]byte("multipart-payload")},
		withMultipartCreate(func(in *s3.CreateMultipartUploadInput) { in.Tagging = aws.String("env=tmp&tier=cold") }))
	wantMPU := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(h.mustHead(bucket, "tagged/multipart.bin").LastModified), 2), "rule-tagged-2d")
	if aws.ToString(fx.completeOut.Expiration) != wantMPU {
		t.Fatalf("CompleteMultipartUpload Expiration = %q, want %q", aws.ToString(fx.completeOut.Expiration), wantMPU)
	}

	tagXML := `<Tagging><TagSet><Tag><Key>env</Key><Value>tmp</Value></Tag><Tag><Key>tier</Key><Value>cold</Value></Tag></TagSet></Tagging>`
	postResp, postBody := env.doBrowserPost(env.adminKey, bucket, "tagged/post.txt", []byte("post-payload"), browserPostOptions{
		Filename: "post.txt",
		Fields:   map[string]string{"tagging": tagXML, "success_action_status": "201"},
	})
	if postResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status = %d, want 201 (%s)", postResp.StatusCode, string(postBody))
	}
	wantPost := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(h.mustHead(bucket, "tagged/post.txt").LastModified), 2), "rule-tagged-2d")
	if got := postResp.Header.Get("X-Amz-Expiration"); got != wantPost {
		t.Fatalf("POST X-Amz-Expiration = %q, want %q", got, wantPost)
	}
}

func TestS3LifecycleExpirationHeaderVersionedCurrentVsNoncurrent(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	adminClient := env.s3Client(env.adminKey)

	forEachBackend(t, []storage.StorageType{storage.StorageCAS, storage.StorageMemory}, func(t *testing.T, kind storage.StorageType) {
		verifyVersionedExpirationHeaders(t, env, newS3Helper(t, adminClient), kind)
	})
}

func verifyVersionedExpirationHeaders(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType) {
	t.Helper()
	bucket := fmt.Sprintf("lc-ver-exp-%s", kind)
	env.createBucketCP(env.adminToken, bucket, kind)
	h.mustEnableVersioning(bucket)
	h.mustPutLifecycle(bucket, types.LifecycleRule{
		ID: aws.String("current-3d"), Status: types.ExpirationStatusEnabled,
		Filter: &types.LifecycleRuleFilter{Prefix: aws.String("docs/")}, Expiration: &types.LifecycleExpiration{Days: aws.Int32(3)},
	})

	v1 := h.mustPut(bucket, "docs/spec.txt", []byte("v1"))
	v2 := h.mustPut(bucket, "docs/spec.txt", []byte("v2"))
	if aws.ToString(v1.Expiration) == "" || aws.ToString(v2.Expiration) == "" {
		t.Fatal("expected PutObject v1 and v2 to emit x-amz-expiration")
	}

	headLatest := h.mustHead(bucket, "docs/spec.txt")
	wantV2 := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headLatest.LastModified), 3), "current-3d")
	headV2 := h.mustHead(bucket, "docs/spec.txt", func(in *s3.HeadObjectInput) { in.VersionId = v2.VersionId })
	getV2, _ := h.mustGet(bucket, "docs/spec.txt", func(in *s3.GetObjectInput) { in.VersionId = v2.VersionId })
	if aws.ToString(headLatest.Expiration) != wantV2 || aws.ToString(headV2.Expiration) != wantV2 || aws.ToString(getV2.Expiration) != wantV2 {
		t.Fatalf("latest/v2 Expiration mismatch: latest=%q headV2=%q getV2=%q want=%q",
			aws.ToString(headLatest.Expiration), aws.ToString(headV2.Expiration), aws.ToString(getV2.Expiration), wantV2)
	}

	// Noncurrent version (v1) MUST NOT emit x-amz-expiration.
	headV1 := h.mustHead(bucket, "docs/spec.txt", func(in *s3.HeadObjectInput) { in.VersionId = v1.VersionId })
	getV1, _ := h.mustGet(bucket, "docs/spec.txt", func(in *s3.GetObjectInput) { in.VersionId = v1.VersionId })
	if aws.ToString(headV1.Expiration) != "" || aws.ToString(getV1.Expiration) != "" {
		t.Fatalf("noncurrent v1 emitted Expiration: head=%q get=%q", aws.ToString(headV1.Expiration), aws.ToString(getV1.Expiration))
	}
}

func TestS3LifecycleExpirationHeaderZeroSQLiteWritesOnRead(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS), withConfig(func(c *server.Config) {
		c.Maintenance.DisableBackgroundWorkers = true
	}))
	h := env.s3(env.s3Client(env.adminKey))

	const bucket = "lc-ro-check"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	h.mustPutLifecycle(bucket, types.LifecycleRule{
		ID: aws.String("tag-ro-rule"), Status: types.ExpirationStatusEnabled,
		Filter: &types.LifecycleRuleFilter{And: &types.LifecycleRuleAndOperator{
			Prefix: aws.String("data/"), Tags: []types.Tag{{Key: aws.String("k"), Value: aws.String("v")}},
		}},
		Expiration: &types.LifecycleExpiration{Days: aws.Int32(5)},
	})
	h.mustPut(bucket, "data/obj.txt", []byte("lock-free read"), func(in *s3.PutObjectInput) { in.Tagging = aws.String("k=v") })

	readDataVersion := env.openDataVersionObserver(t)
	beforeVer := readDataVersion(t.Context())

	if aws.ToString(h.mustHead(bucket, "data/obj.txt").Expiration) == "" {
		t.Fatal("expected HeadObject to emit x-amz-expiration")
	}
	if getOut, _ := h.mustGet(bucket, "data/obj.txt"); aws.ToString(getOut.Expiration) == "" {
		t.Fatal("expected GetObject to emit x-amz-expiration")
	}
	if afterVer := readDataVersion(t.Context()); afterVer != beforeVer {
		t.Fatalf("SQLite data_version changed from %d to %d during lifecycle-evaluated reads", beforeVer, afterVer)
	}
}
