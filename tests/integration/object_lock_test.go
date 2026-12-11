package integration_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3ObjectLockCoreLifecycleAndBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	adminClient := env.s3Client(env.adminKey)

	forEachBackend(t, []storage.StorageType{storage.StorageCAS, storage.StorageMemory}, func(t *testing.T, kind storage.StorageType) {
		h := newS3Helper(t, adminClient)
		lockedBucket := fmt.Sprintf("ol-create-%s", kind)
		existingBucket := fmt.Sprintf("ol-exist-%s", kind)

		verifyObjectLockBucketDefaults(t, env, h, kind, lockedBucket, existingBucket)
		compVerID := verifyObjectLockRetentionAndLegalHold(t, h, lockedBucket)
		verifyObjectLockGovernanceBypassAndDelete(t, h, lockedBucket, compVerID)
	})

	metricsBody := env.scrapeMetrics(env.adminToken)
	for _, op := range []string{
		`operation="GetObjectLockConfiguration"`,
		`operation="PutObjectLockConfiguration"`,
		`operation="GetObjectRetention"`,
		`operation="PutObjectRetention"`,
		`operation="GetObjectLegalHold"`,
		`operation="PutObjectLegalHold"`,
	} {
		if !strings.Contains(metricsBody, op) {
			t.Errorf("/snowy/metrics missing expected bounded label %s", op)
		}
	}
}

func verifyObjectLockBucketDefaults(t *testing.T, env *testEnv, h *s3Helper, kind storage.StorageType, lockedBucket, existingBucket string) {
	t.Helper()
	ctx := t.Context()

	// 1. Creation-time Object Lock enablement via S3 CreateBucket header.
	_, err := h.client.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket:                     aws.String(lockedBucket),
		ObjectLockEnabledForBucket: aws.Bool(true),
	}, func(o *s3.Options) {
		o.APIOptions = append(o.APIOptions, addHeaderMiddleware("X-Snowy-Storage-Type", string(kind)))
	})
	if err != nil {
		t.Fatalf("CreateBucket(ObjectLockEnabledForBucket=true): %v", err)
	}

	verCfg, err := h.client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(lockedBucket)})
	if err != nil || verCfg.Status != types.BucketVersioningStatusEnabled {
		t.Fatalf("GetBucketVersioning = (%+v, %v), want Enabled", verCfg, err)
	}
	lockCfg, err := h.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(lockedBucket)})
	if err != nil || lockCfg.ObjectLockConfiguration == nil ||
		lockCfg.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled ||
		lockCfg.ObjectLockConfiguration.Rule != nil {
		t.Fatalf("unexpected initial ObjectLockConfiguration: (%+v, %v)", lockCfg, err)
	}

	// Suspending versioning on an Object Lock bucket MUST fail with 409 InvalidBucketState.
	_, err = h.client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(lockedBucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusSuspended},
	})
	assertS3Error(t, err, http.StatusConflict, "InvalidBucketState")

	// 2. Existing bucket dual-path enablement & DefaultRetention stamping.
	env.createBucketCP(env.adminToken, existingBucket, kind)
	_, err = h.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(existingBucket)})
	assertS3Error(t, err, http.StatusNotFound, "ObjectLockConfigurationNotFoundError")

	_, err = h.client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket:                  aws.String(existingBucket),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{ObjectLockEnabled: types.ObjectLockEnabledEnabled},
	})
	assertS3Error(t, err, http.StatusConflict, "InvalidBucketState")

	h.mustEnableVersioning(existingBucket)

	_, err = h.client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket: aws.String(existingBucket),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{
			ObjectLockEnabled: types.ObjectLockEnabledEnabled,
			Rule:              &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeGovernance, Days: aws.Int32(0)}},
		},
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidRetentionPeriod")

	if _, err := h.client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket: aws.String(existingBucket),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{
			ObjectLockEnabled: types.ObjectLockEnabledEnabled,
			Rule:              &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeGovernance, Days: aws.Int32(30)}},
		},
	}); err != nil {
		t.Fatalf("PutObjectLockConfiguration: %v", err)
	}

	gotCfg, err := h.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(existingBucket)})
	if err != nil || gotCfg.ObjectLockConfiguration == nil || gotCfg.ObjectLockConfiguration.Rule == nil ||
		gotCfg.ObjectLockConfiguration.Rule.DefaultRetention == nil ||
		gotCfg.ObjectLockConfiguration.Rule.DefaultRetention.Mode != types.ObjectLockRetentionModeGovernance ||
		aws.ToInt32(gotCfg.ObjectLockConfiguration.Rule.DefaultRetention.Days) != 30 {
		t.Fatalf("unexpected DefaultRetention config: (%+v, %v)", gotCfg, err)
	}

	verifyDefaultRetentionAndCopyIsolation(t, h, existingBucket, lockedBucket)
}

func verifyDefaultRetentionAndCopyIsolation(t *testing.T, h *s3Helper, existingBucket, lockedBucket string) {
	t.Helper()
	ctx := t.Context()

	beforePut := time.Now().UTC()
	putDef := h.mustPut(existingBucket, "default-locked.txt", []byte("auto-locked payload"))
	defVerID := aws.ToString(putDef.VersionId)

	headDef := h.mustHead(existingBucket, "default-locked.txt", func(in *s3.HeadObjectInput) { in.VersionId = aws.String(defVerID) })
	if headDef.ObjectLockMode != types.ObjectLockModeGovernance ||
		headDef.ObjectLockRetainUntilDate == nil || headDef.ObjectLockRetainUntilDate.Before(beforePut.AddDate(0, 0, 29)) {
		t.Fatalf("HeadObject default retention = (mode=%q, until=%v)", headDef.ObjectLockMode, headDef.ObjectLockRetainUntilDate)
	}

	gotRet, err := h.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(existingBucket), Key: aws.String("default-locked.txt"), VersionId: aws.String(defVerID),
	})
	if err != nil || gotRet.Retention == nil || gotRet.Retention.Mode != types.ObjectLockRetentionModeGovernance {
		t.Fatalf("GetObjectRetention = (%+v, %v), want GOVERNANCE", gotRet, err)
	}

	_, err = h.client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
		Bucket: aws.String(existingBucket), Key: aws.String("default-locked.txt"), VersionId: aws.String(defVerID),
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchObjectLockConfiguration")

	// CopyObject does NOT implicitly copy source lock state.
	cpOut := h.mustCopy(lockedBucket, "copied-no-inherit.txt", existingBucket+"/default-locked.txt")
	_, err = h.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("copied-no-inherit.txt"), VersionId: cpOut.VersionId,
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchObjectLockConfiguration")
}

func verifyObjectLockRetentionAndLegalHold(t *testing.T, h *s3Helper, lockedBucket string) string {
	t.Helper()
	ctx := t.Context()

	future1h := time.Now().UTC().Add(1 * time.Hour).Truncate(time.Second)
	future2h := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	future4h := time.Now().UTC().Add(4 * time.Hour).Truncate(time.Second)

	putComp := h.mustPut(lockedBucket, "compliance.bin", []byte("immutable-data"), func(in *s3.PutObjectInput) {
		in.ObjectLockMode = types.ObjectLockModeCompliance
		in.ObjectLockRetainUntilDate = aws.Time(future2h)
		in.ObjectLockLegalHoldStatus = types.ObjectLockLegalHoldStatusOn
	})
	compVerID := aws.ToString(putComp.VersionId)

	getComp, _ := h.mustGet(lockedBucket, "compliance.bin", func(in *s3.GetObjectInput) { in.VersionId = aws.String(compVerID) })
	if getComp.ObjectLockMode != types.ObjectLockModeCompliance ||
		getComp.ObjectLockLegalHoldStatus != types.ObjectLockLegalHoldStatusOn ||
		getComp.ObjectLockRetainUntilDate == nil || !getComp.ObjectLockRetainUntilDate.Equal(future2h) {
		t.Fatalf("GetObject lock headers = (mode=%q, until=%v, lh=%q)", getComp.ObjectLockMode, getComp.ObjectLockRetainUntilDate, getComp.ObjectLockLegalHoldStatus)
	}

	// COMPLIANCE blocks deletion, shortening, and downgrade even with bypass.
	_, err := h.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("compliance.bin"),
		VersionId: aws.String(compVerID), BypassGovernanceRetention: aws.Bool(true),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	for _, ret := range []types.ObjectLockRetention{
		{Mode: types.ObjectLockRetentionModeCompliance, RetainUntilDate: aws.Time(future1h)},
		{Mode: types.ObjectLockRetentionModeGovernance, RetainUntilDate: aws.Time(future4h)},
	} {
		_, err = h.client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
			Bucket: aws.String(lockedBucket), Key: aws.String("compliance.bin"),
			VersionId: aws.String(compVerID), BypassGovernanceRetention: aws.Bool(true), Retention: &ret,
		})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	}

	// COMPLIANCE allows extending RetainUntilDate forward.
	if _, err := h.client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("compliance.bin"), VersionId: aws.String(compVerID),
		Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeCompliance, RetainUntilDate: aws.Time(future4h)},
	}); err != nil {
		t.Fatalf("extend COMPLIANCE retention: %v", err)
	}

	// Unversioned DeleteObject inserts a delete marker; lock subresources on delete marker return 405.
	delDM := h.mustDelete(lockedBucket, "compliance.bin")
	dmVerID := aws.ToString(delDM.VersionId)
	if !aws.ToBool(delDM.DeleteMarker) || dmVerID == "" {
		t.Fatalf("expected delete marker, got %+v", delDM)
	}

	_, err = h.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("compliance.bin"), VersionId: aws.String(dmVerID),
	})
	assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")
	_, err = h.client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("compliance.bin"), VersionId: aws.String(dmVerID),
	})
	assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

	h.mustDelete(lockedBucket, "compliance.bin", func(in *s3.DeleteObjectInput) { in.VersionId = aws.String(dmVerID) })

	// Multipart upload with explicit Object Lock headers.
	fx := h.mustPutMultipart(lockedBucket, "mpu-locked.bin", [][]byte{[]byte("multipart-locked-payload")},
		withMultipartCreate(func(in *s3.CreateMultipartUploadInput) {
			in.ObjectLockMode = types.ObjectLockModeGovernance
			in.ObjectLockRetainUntilDate = aws.Time(future2h)
			in.ObjectLockLegalHoldStatus = types.ObjectLockLegalHoldStatusOn
		}),
	)
	headMPU := h.mustHead(lockedBucket, "mpu-locked.bin", func(in *s3.HeadObjectInput) { in.VersionId = aws.String(fx.versionID) })
	if headMPU.ObjectLockMode != types.ObjectLockModeGovernance || headMPU.ObjectLockLegalHoldStatus != types.ObjectLockLegalHoldStatusOn {
		t.Fatalf("HeadObject MPU lock = (mode=%q, lh=%q), want (GOVERNANCE, ON)", headMPU.ObjectLockMode, headMPU.ObjectLockLegalHoldStatus)
	}

	return compVerID
}

func verifyObjectLockGovernanceBypassAndDelete(t *testing.T, h *s3Helper, lockedBucket, compVerID string) {
	t.Helper()
	ctx := t.Context()

	future2h := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	future4h := time.Now().UTC().Add(4 * time.Hour).Truncate(time.Second)

	putGov := h.mustPut(lockedBucket, "gov.bin", []byte("gov-data"), func(in *s3.PutObjectInput) {
		in.ObjectLockMode = types.ObjectLockModeGovernance
		in.ObjectLockRetainUntilDate = aws.Time(future2h)
	})
	govVerID := aws.ToString(putGov.VersionId)
	freeVerID := aws.ToString(h.mustPut(lockedBucket, "free.bin", []byte("free-data")).VersionId)

	// Active GOVERNANCE -> COMPLIANCE without bypass returns 403 AccessDenied.
	_, err := h.client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("gov.bin"), VersionId: aws.String(govVerID),
		Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeCompliance, RetainUntilDate: aws.Time(future4h)},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// DeleteObjects without bypass deletes free.bin and returns AccessDenied for gov.bin.
	batchOut, err := h.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(lockedBucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("free.bin"), VersionId: aws.String(freeVerID)},
			{Key: aws.String("gov.bin"), VersionId: aws.String(govVerID)},
		}},
	})
	assertBatchOutcome(t, batchOut, err, "free.bin", "gov.bin", "AccessDenied")

	// LegalHold ON blocks even BypassGovernanceRetention=true.
	if _, err := h.client.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("gov.bin"), VersionId: aws.String(govVerID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOn},
	}); err != nil {
		t.Fatalf("PutObjectLegalHold ON: %v", err)
	}
	lhOut, err := h.client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("gov.bin"), VersionId: aws.String(govVerID),
	})
	if err != nil || lhOut.LegalHold == nil || lhOut.LegalHold.Status != types.ObjectLockLegalHoldStatusOn {
		t.Fatalf("GetObjectLegalHold = (%+v, %v), want ON", lhOut, err)
	}

	_, err = h.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("gov.bin"),
		VersionId: aws.String(govVerID), BypassGovernanceRetention: aws.Bool(true),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// Lift LegalHold OFF -> bypass deletes gov.bin while still rejecting compliance.bin.
	if _, err := h.client.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket: aws.String(lockedBucket), Key: aws.String("gov.bin"), VersionId: aws.String(govVerID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOff},
	}); err != nil {
		t.Fatalf("PutObjectLegalHold OFF: %v", err)
	}

	batchBypass, err := h.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(lockedBucket), BypassGovernanceRetention: aws.Bool(true),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("gov.bin"), VersionId: aws.String(govVerID)},
			{Key: aws.String("compliance.bin"), VersionId: aws.String(compVerID)},
		}},
	})
	assertBatchOutcome(t, batchBypass, err, "gov.bin", "compliance.bin", "AccessDenied")
}

func assertBatchOutcome(t *testing.T, out *s3.DeleteObjectsOutput, err error, wantDeleted, wantErrKey, wantErrCode string) {
	t.Helper()
	if err != nil {
		t.Fatalf("DeleteObjects: %v", err)
	}
	if len(out.Deleted) != 1 || aws.ToString(out.Deleted[0].Key) != wantDeleted {
		t.Fatalf("DeleteObjects Deleted = %+v, want [%s]", out.Deleted, wantDeleted)
	}
	if len(out.Errors) != 1 || aws.ToString(out.Errors[0].Key) != wantErrKey || aws.ToString(out.Errors[0].Code) != wantErrCode {
		t.Fatalf("DeleteObjects Errors = %+v, want [%s %s]", out.Errors, wantErrKey, wantErrCode)
	}
}

func TestS3ObjectLockFiletreeRejection(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageFiletree))
	ctx := t.Context()
	adminClient := env.s3Client(env.adminKey)

	_, err := adminClient.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket: aws.String("ft-lock-nope"), ObjectLockEnabledForBucket: aws.Bool(true),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	env.createBucketCP(env.adminToken, "ft-existing", storage.StorageFiletree)
	_, err = adminClient.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket:                  aws.String("ft-existing"),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{ObjectLockEnabled: types.ObjectLockEnabledEnabled},
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	_, err = adminClient.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String("ft-existing")})
	assertS3Error(t, err, http.StatusNotFound, "ObjectLockConfigurationNotFoundError")
}

func TestS3ObjectLockBackupSafeRBACAndAnonymousOmission(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withConfig(func(c *server.Config) {
		c.Security.AllowMemberBucketCreate = true
	}))
	ctx := t.Context()

	owner := env.createMember("ol-owner", "member", "inherit")
	env.createUser("ol-backup", "service", "member", "")
	backupKey := env.createKey(env.adminToken, map[string]any{"user": "ol-backup", "name": "backup-key", "grants": "inherit"})
	backupClient := env.s3Client(backupKey)
	backupH := newS3Helper(t, backupClient)

	const bucket = "ol-rbac-bkt"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", owner.Token, map[string]any{
		"name": bucket, "storage_type": "cas", "anonymous_access": "public", "object_lock_enabled": true,
	}, http.StatusCreated, nil)
	env.upsertBucketGrant(owner.Token, bucket, "ol-backup", []string{"read", "write", "delete", "list", "manage"})

	// 1. Collaborator cannot read or mutate bucket Object Lock configuration.
	_, err := backupClient.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = backupClient.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket:                  aws.String(bucket),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{ObjectLockEnabled: types.ObjectLockEnabledEnabled},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// 2. Backup key can upload with GOVERNANCE, read, and extend without bypass.
	future1h := time.Now().UTC().Add(1 * time.Hour).Truncate(time.Second)
	future2h := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	future3h := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second)

	putOut := backupH.mustPut(bucket, "snap-1.tar", []byte("backup-snapshot-payload"), func(in *s3.PutObjectInput) {
		in.ObjectLockMode = types.ObjectLockModeGovernance
		in.ObjectLockRetainUntilDate = aws.Time(future2h)
	})
	verID := aws.ToString(putOut.VersionId)

	if _, err := backupClient.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(bucket), Key: aws.String("snap-1.tar"), VersionId: aws.String(verID),
	}); err != nil {
		t.Fatalf("backup GetObjectRetention: %v", err)
	}
	if _, err := backupClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(bucket), Key: aws.String("snap-1.tar"), VersionId: aws.String(verID),
		Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeGovernance, RetainUntilDate: aws.Time(future3h)},
	}); err != nil {
		t.Fatalf("backup extend GOVERNANCE retention: %v", err)
	}

	// 3. Compromised backup key cannot bypass governance or toggle legal hold.
	verifyBackupKeyLockRestrictions(t, owner.Client, backupClient, bucket, verID, future1h)

	// 4. Anonymous reads: retention/legal-hold -> 403; GET/HEAD -> 200 with lock headers omitted.
	for _, sub := range []string{"?retention", "?legal-hold"} {
		resp, _ := env.doRawHTTP(http.MethodGet, "/"+bucket+"/snap-1.tar"+sub, nil, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("anon GET %s status = %d, want 403", sub, resp.StatusCode)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		resp, _ := env.doRawHTTP(method, "/"+bucket+"/snap-1.tar", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("anon %s status = %d, want 200", method, resp.StatusCode)
		}
		for _, hdr := range []string{"x-amz-object-lock-mode", "x-amz-object-lock-retain-until-date", "x-amz-object-lock-legal-hold"} {
			if got := resp.Header.Get(hdr); got != "" {
				t.Errorf("anon %s leaked %s=%q", method, hdr, got)
			}
		}
	}
}

func verifyBackupKeyLockRestrictions(t *testing.T, ownerClient, backupClient *s3.Client, bucket, verID string, shorter time.Time) {
	t.Helper()
	ctx := t.Context()

	_, err := backupClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(bucket), Key: aws.String("snap-1.tar"), VersionId: aws.String(verID),
		BypassGovernanceRetention: aws.Bool(true),
		Retention:                 &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeGovernance, RetainUntilDate: aws.Time(shorter)},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = backupClient.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("snap-1.tar"), VersionId: aws.String(verID), BypassGovernanceRetention: aws.Bool(true),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = backupClient.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket), BypassGovernanceRetention: aws.Bool(true),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("snap-1.tar"), VersionId: aws.String(verID)}}},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = backupClient.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket: aws.String(bucket), Key: aws.String("snap-1.tar"), VersionId: aws.String(verID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOn},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	if _, err := ownerClient.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket: aws.String(bucket), Key: aws.String("snap-1.tar"), VersionId: aws.String(verID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOn},
	}); err != nil {
		t.Fatalf("owner PutObjectLegalHold ON: %v", err)
	}
	lhRead, err := backupClient.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
		Bucket: aws.String(bucket), Key: aws.String("snap-1.tar"), VersionId: aws.String(verID),
	})
	if err != nil || lhRead.LegalHold.Status != types.ObjectLockLegalHoldStatusOn {
		t.Fatalf("backup GetObjectLegalHold = (%+v, %v), want ON", lhRead, err)
	}
	_, err = backupClient.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket: aws.String(bucket), Key: aws.String("snap-1.tar"), VersionId: aws.String(verID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOff},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
}

func TestS3ObjectLockIntegrityHeaderEnforcement(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey())
	h := env.s3(env.s3Client(env.adminKey))

	const bucket = "ol-integrity"
	const noDefBucket = "ol-nodef-integrity"
	for _, name := range []string{bucket, noDefBucket} {
		env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
			"name": name, "storage_type": "cas", "object_lock_enabled": true,
		}, http.StatusCreated, nil)
	}
	env.createBucketCP(env.adminToken, "ol-disabled-bkt", storage.StorageCAS)

	verifyObjectLockIntegrityTable(t, env, bucket, noDefBucket)
	verifyObjectLockBrowserPostAndBypassClear(t, env, h, noDefBucket)
}

func verifyObjectLockIntegrityTable(t *testing.T, env *testEnv, bucket, noDefBucket string) {
	t.Helper()

	lockXML := []byte(`<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>5</Days></DefaultRetention></Rule></ObjectLockConfiguration>`)
	payload := []byte("hello-worm")
	futureISO := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	pastISO := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	retXML := fmt.Appendf(nil, `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`, time.Now().UTC().Add(4*time.Hour).Format(time.RFC3339))
	lhXML := []byte(`<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>ON</Status></LegalHold>`)

	cases := []struct {
		name       string
		path       string
		body       []byte
		headers    map[string]string
		wantStatus int
		wantCode   string
	}{
		{"PutObjectLockConfig missing checksum", "/" + bucket + "?object-lock", lockXML, nil, http.StatusBadRequest, "InvalidRequest"},
		{"PutObjectLockConfig alg-only header", "/" + bucket + "?object-lock", lockXML, map[string]string{"x-amz-checksum-algorithm": "SHA256"}, http.StatusBadRequest, "InvalidRequest"},
		{"PutObjectLockConfig bad MD5", "/" + bucket + "?object-lock", lockXML, map[string]string{"Content-MD5": computeMD5B64([]byte("wrong-payload"))}, http.StatusBadRequest, "BadDigest"},
		{"PutObjectLockConfig invalid MD5", "/" + bucket + "?object-lock", lockXML, map[string]string{"Content-MD5": "not-valid-base64!!!"}, http.StatusBadRequest, "InvalidDigest"},
		{"PutObjectLockConfig valid CRC32", "/" + bucket + "?object-lock", lockXML, map[string]string{"x-amz-checksum-crc32": computeChecksumB64(storage.ChecksumCRC32, lockXML)}, http.StatusOK, ""},
		{"PutObject default-retention missing checksum", "/" + bucket + "/def.txt", payload, nil, http.StatusBadRequest, "InvalidRequest"},
		{"PutObject default-retention SHA256", "/" + bucket + "/def.txt", payload, map[string]string{"x-amz-checksum-sha256": computeChecksumB64(storage.ChecksumSHA256, payload)}, http.StatusOK, ""},
		{"PutObject explicit lock missing checksum", "/" + noDefBucket + "/explicit.txt", payload, map[string]string{"x-amz-object-lock-mode": "GOVERNANCE", "x-amz-object-lock-retain-until-date": futureISO}, http.StatusBadRequest, "InvalidRequest"},
		{"PutObject explicit lock alg-only", "/" + noDefBucket + "/explicit.txt", payload, map[string]string{"x-amz-object-lock-mode": "GOVERNANCE", "x-amz-object-lock-retain-until-date": futureISO, "x-amz-checksum-algorithm": "SHA256"}, http.StatusBadRequest, "InvalidRequest"},
		{"PutObject explicit lock MD5", "/" + noDefBucket + "/explicit.txt", payload, map[string]string{"x-amz-object-lock-mode": "GOVERNANCE", "x-amz-object-lock-retain-until-date": futureISO, "Content-MD5": computeMD5B64(payload)}, http.StatusOK, ""},
		{"PutObjectRetention missing checksum", "/" + noDefBucket + "/explicit.txt?retention", retXML, nil, http.StatusBadRequest, "InvalidRequest"},
		{"PutObjectRetention MD5", "/" + noDefBucket + "/explicit.txt?retention", retXML, map[string]string{"Content-MD5": computeMD5B64(retXML)}, http.StatusOK, ""},
		{"PutObjectLegalHold missing checksum", "/" + noDefBucket + "/explicit.txt?legal-hold", lhXML, nil, http.StatusBadRequest, "InvalidRequest"},
		{"PutObjectLegalHold CRC32", "/" + noDefBucket + "/explicit.txt?legal-hold", lhXML, map[string]string{"x-amz-checksum-crc32": computeChecksumB64(storage.ChecksumCRC32, lhXML)}, http.StatusOK, ""},
		{"PutObject unpaired lock mode", "/" + noDefBucket + "/bad-unpaired.txt", payload, map[string]string{"x-amz-object-lock-mode": "GOVERNANCE", "Content-MD5": computeMD5B64(payload)}, http.StatusBadRequest, "InvalidArgument"},
		{"PutObject past retain-until", "/" + noDefBucket + "/bad-past.txt", payload, map[string]string{"x-amz-object-lock-mode": "GOVERNANCE", "x-amz-object-lock-retain-until-date": pastISO, "Content-MD5": computeMD5B64(payload)}, http.StatusBadRequest, "InvalidArgument"},
		{"PutObject lock headers on non-lock bucket", "/ol-disabled-bkt/nope.txt", payload, map[string]string{"x-amz-object-lock-mode": "GOVERNANCE", "x-amz-object-lock-retain-until-date": futureISO, "Content-MD5": computeMD5B64(payload)}, http.StatusBadRequest, "InvalidRequest"},
	}

	for _, tc := range cases {
		resp, body := env.doSignedRawS3(env.adminKey, http.MethodPut, tc.path, tc.body, tc.headers)
		assertRawS3Error(t, resp, body, tc.wantStatus, tc.wantCode)
	}
}

func verifyObjectLockBrowserPostAndBypassClear(t *testing.T, env *testEnv, h *s3Helper, noDefBucket string) {
	t.Helper()

	postUntil := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	postResp, postBody := env.doBrowserPost(env.adminKey, noDefBucket, "post-locked.txt", []byte("posted-worm-body"), browserPostOptions{
		Fields: map[string]string{
			"x-amz-object-lock-mode":              "GOVERNANCE",
			"x-amz-object-lock-retain-until-date": postUntil,
			"x-amz-object-lock-legal-hold":        "ON",
		},
	})
	if postResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST object status = %d, want 204 (body=%s)", postResp.StatusCode, string(postBody))
	}

	headPost := h.mustHead(noDefBucket, "post-locked.txt")
	if headPost.ObjectLockMode != types.ObjectLockModeGovernance || headPost.ObjectLockLegalHoldStatus != types.ObjectLockLegalHoldStatusOn {
		t.Fatalf("POST object lock = (mode=%q, lh=%q), want (GOVERNANCE, ON)", headPost.ObjectLockMode, headPost.ObjectLockLegalHoldStatus)
	}

	clearXML := []byte(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`)
	resp, body := env.doSignedRawS3(env.adminKey, http.MethodPut, "/"+noDefBucket+"/post-locked.txt?retention", clearXML, map[string]string{
		"Content-MD5": computeMD5B64(clearXML),
	})
	assertRawS3Error(t, resp, body, http.StatusForbidden, "AccessDenied")

	// Unsigned x-amz-bypass-governance-retention header appended post-signing MUST be rejected.
	assertUnsignedBypassRejected(t, env, noDefBucket, clearXML)

	// Signed bypass clears GOVERNANCE retention; clearing unset retention without bypass still returns 403.
	resp, body = env.doSignedRawS3(env.adminKey, http.MethodPut, "/"+noDefBucket+"/post-locked.txt?retention", clearXML, map[string]string{
		"Content-MD5":                       computeMD5B64(clearXML),
		"x-amz-bypass-governance-retention": "true",
	})
	assertRawS3Error(t, resp, body, http.StatusOK, "")

	_, err := h.client.GetObjectRetention(t.Context(), &s3.GetObjectRetentionInput{
		Bucket: aws.String(noDefBucket), Key: aws.String("post-locked.txt"),
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchObjectLockConfiguration")

	resp, body = env.doSignedRawS3(env.adminKey, http.MethodPut, "/"+noDefBucket+"/post-locked.txt?retention", clearXML, map[string]string{
		"Content-MD5": computeMD5B64(clearXML),
	})
	assertRawS3Error(t, resp, body, http.StatusForbidden, "AccessDenied")
}

func assertUnsignedBypassRejected(t *testing.T, env *testEnv, bucket string, clearXML []byte) {
	t.Helper()
	ctx := t.Context()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, env.baseURL+"/"+bucket+"/post-locked.txt?retention", bytes.NewReader(clearXML))
	if err != nil {
		t.Fatalf("new unsigned bypass request: %v", err)
	}
	req.ContentLength = int64(len(clearXML))
	req.Header.Set("Content-MD5", computeMD5B64(clearXML))
	clearSum := sha256.Sum256(clearXML)
	clearHash := hex.EncodeToString(clearSum[:])
	req.Header.Set("X-Amz-Content-Sha256", clearHash)
	if err := v4.NewSigner().SignHTTP(
		ctx,
		aws.Credentials{AccessKeyID: env.adminKey.AccessKeyID, SecretAccessKey: env.adminKey.SecretAccessKey},
		req, clearHash, "s3", testRegion, time.Now().UTC(),
		func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true },
	); err != nil {
		t.Fatalf("SignHTTP unsigned bypass: %v", err)
	}
	req.Header.Set("x-amz-bypass-governance-retention", "true")
	resp, err := env.httpClient.Do(req)
	if err != nil {
		t.Fatalf("do unsigned bypass request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody := readAllClose(t, resp.Body)
	assertRawS3Error(t, rawHTTPResp{StatusCode: resp.StatusCode, Header: resp.Header}, respBody, http.StatusForbidden, "AccessDenied")
}

func addHeaderMiddleware(name, value string) func(*middleware.Stack) error {
	return smithyhttp.AddHeaderValue(name, value)
}
