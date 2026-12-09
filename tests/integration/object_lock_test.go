package integration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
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

	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3ObjectLockCoreLifecycleAndBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	backends := []storage.StorageType{storage.StorageCAS, storage.StorageMemory}

	for _, kind := range backends {
		t.Run(string(kind), func(t *testing.T) {
			// 1. Creation-time Object Lock enablement via S3 CreateBucket header.
			lockedBucket := fmt.Sprintf("ol-create-%s", kind)
			_, err := adminClient.CreateBucket(ctx, &s3.CreateBucketInput{
				Bucket:                     aws.String(lockedBucket),
				ObjectLockEnabledForBucket: aws.Bool(true),
			}, func(o *s3.Options) {
				o.APIOptions = append(o.APIOptions, addHeaderMiddleware("X-Snowy-Storage-Type", string(kind)))
			})
			if err != nil {
				t.Fatalf("CreateBucket(ObjectLockEnabledForBucket=true): %v", err)
			}

			verCfg, err := adminClient.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
				Bucket: aws.String(lockedBucket),
			})
			if err != nil {
				t.Fatalf("GetBucketVersioning: %v", err)
			}
			if verCfg.Status != types.BucketVersioningStatusEnabled {
				t.Fatalf("VersioningStatus = %q, want Enabled", verCfg.Status)
			}

			lockCfg, err := adminClient.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{
				Bucket: aws.String(lockedBucket),
			})
			if err != nil {
				t.Fatalf("GetObjectLockConfiguration: %v", err)
			}
			if lockCfg.ObjectLockConfiguration == nil || lockCfg.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled || lockCfg.ObjectLockConfiguration.Rule != nil {
				t.Fatalf("unexpected initial ObjectLockConfiguration: %+v", lockCfg.ObjectLockConfiguration)
			}

			// Suspending versioning on an Object Lock bucket MUST fail with 409 InvalidBucketState.
			_, err = adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
				Bucket: aws.String(lockedBucket),
				VersioningConfiguration: &types.VersioningConfiguration{
					Status: types.BucketVersioningStatusSuspended,
				},
			})
			assertS3Error(t, err, http.StatusConflict, "InvalidBucketState")

			// 2. Existing bucket dual-path enablement.
			existingBucket := fmt.Sprintf("ol-exist-%s", kind)
			env.createBucketCP(env.adminToken, existingBucket, kind)

			_, err = adminClient.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{
				Bucket: aws.String(existingBucket),
			})
			assertS3Error(t, err, http.StatusNotFound, "ObjectLockConfigurationNotFoundError")

			// PutObjectLockConfiguration on unversioned bucket -> 409 InvalidBucketState.
			_, err = adminClient.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
				Bucket: aws.String(existingBucket),
				ObjectLockConfiguration: &types.ObjectLockConfiguration{
					ObjectLockEnabled: types.ObjectLockEnabledEnabled,
				},
			})
			assertS3Error(t, err, http.StatusConflict, "InvalidBucketState")

			// Enable versioning, reject Days <= 0 with 400 InvalidRetentionPeriod, then enable Object Lock with DefaultRetention (GOVERNANCE, 30 days).
			if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
				Bucket: aws.String(existingBucket),
				VersioningConfiguration: &types.VersioningConfiguration{
					Status: types.BucketVersioningStatusEnabled,
				},
			}); err != nil {
				t.Fatalf("PutBucketVersioning Enabled: %v", err)
			}

			_, err = adminClient.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
				Bucket: aws.String(existingBucket),
				ObjectLockConfiguration: &types.ObjectLockConfiguration{
					ObjectLockEnabled: types.ObjectLockEnabledEnabled,
					Rule: &types.ObjectLockRule{
						DefaultRetention: &types.DefaultRetention{
							Mode: types.ObjectLockRetentionModeGovernance,
							Days: aws.Int32(0),
						},
					},
				},
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidRetentionPeriod")

			if _, err := adminClient.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
				Bucket: aws.String(existingBucket),
				ObjectLockConfiguration: &types.ObjectLockConfiguration{
					ObjectLockEnabled: types.ObjectLockEnabledEnabled,
					Rule: &types.ObjectLockRule{
						DefaultRetention: &types.DefaultRetention{
							Mode: types.ObjectLockRetentionModeGovernance,
							Days: aws.Int32(30),
						},
					},
				},
			}); err != nil {
				t.Fatalf("PutObjectLockConfiguration on existing versioned bucket: %v", err)
			}

			gotCfg, err := adminClient.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{
				Bucket: aws.String(existingBucket),
			})
			if err != nil {
				t.Fatalf("GetObjectLockConfiguration after enable: %v", err)
			}
			if gotCfg.ObjectLockConfiguration == nil ||
				gotCfg.ObjectLockConfiguration.Rule == nil ||
				gotCfg.ObjectLockConfiguration.Rule.DefaultRetention == nil ||
				gotCfg.ObjectLockConfiguration.Rule.DefaultRetention.Mode != types.ObjectLockRetentionModeGovernance ||
				aws.ToInt32(gotCfg.ObjectLockConfiguration.Rule.DefaultRetention.Days) != 30 {
				t.Fatalf("unexpected DefaultRetention config: %+v", gotCfg.ObjectLockConfiguration)
			}

			// 3. DefaultRetention stamping on PutObject without explicit lock headers.
			beforePut := time.Now().UTC()
			putDef, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(existingBucket),
				Key:    aws.String("default-locked.txt"),
				Body:   strings.NewReader("auto-locked payload"),
			})
			if err != nil {
				t.Fatalf("PutObject default-retained: %v", err)
			}
			defVerID := aws.ToString(putDef.VersionId)

			headDef, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:    aws.String(existingBucket),
				Key:       aws.String("default-locked.txt"),
				VersionId: aws.String(defVerID),
			})
			if err != nil {
				t.Fatalf("HeadObject default-retained: %v", err)
			}
			if headDef.ObjectLockMode != types.ObjectLockModeGovernance {
				t.Fatalf("HeadObject ObjectLockMode = %q, want GOVERNANCE", headDef.ObjectLockMode)
			}
			if headDef.ObjectLockRetainUntilDate == nil || headDef.ObjectLockRetainUntilDate.Before(beforePut.AddDate(0, 0, 29)) {
				t.Fatalf("HeadObject ObjectLockRetainUntilDate = %v, want ~30 days out", headDef.ObjectLockRetainUntilDate)
			}

			gotRet, err := adminClient.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
				Bucket:    aws.String(existingBucket),
				Key:       aws.String("default-locked.txt"),
				VersionId: aws.String(defVerID),
			})
			if err != nil {
				t.Fatalf("GetObjectRetention: %v", err)
			}
			if gotRet.Retention == nil || gotRet.Retention.Mode != types.ObjectLockRetentionModeGovernance {
				t.Fatalf("GetObjectRetention = %+v, want GOVERNANCE", gotRet.Retention)
			}

			// Legal hold is unset -> 404 NoSuchObjectLockConfiguration.
			_, err = adminClient.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
				Bucket:    aws.String(existingBucket),
				Key:       aws.String("default-locked.txt"),
				VersionId: aws.String(defVerID),
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchObjectLockConfiguration")

			// 4. CopyObject does NOT implicitly copy source lock state.
			cpOut, err := adminClient.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     aws.String(lockedBucket),
				Key:        aws.String("copied-no-inherit.txt"),
				CopySource: aws.String(existingBucket + "/default-locked.txt"),
			})
			if err != nil {
				t.Fatalf("CopyObject: %v", err)
			}
			cpVerID := aws.ToString(cpOut.VersionId)
			_, err = adminClient.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("copied-no-inherit.txt"),
				VersionId: aws.String(cpVerID),
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchObjectLockConfiguration")

			// 5. Explicit COMPLIANCE retention + LegalHold ON via PutObject & Multipart Upload.
			future2h := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
			future4h := time.Now().UTC().Add(4 * time.Hour).Truncate(time.Second)
			future1h := time.Now().UTC().Add(1 * time.Hour).Truncate(time.Second)

			putComp, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:                    aws.String(lockedBucket),
				Key:                       aws.String("compliance.bin"),
				Body:                      strings.NewReader("immutable-data"),
				ObjectLockMode:            types.ObjectLockModeCompliance,
				ObjectLockRetainUntilDate: aws.Time(future2h),
				ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
			})
			if err != nil {
				t.Fatalf("PutObject COMPLIANCE: %v", err)
			}
			compVerID := aws.ToString(putComp.VersionId)

			getComp, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("compliance.bin"),
				VersionId: aws.String(compVerID),
			})
			if err != nil {
				t.Fatalf("GetObject COMPLIANCE: %v", err)
			}
			_ = readAllClose(t, getComp.Body)
			if getComp.ObjectLockMode != types.ObjectLockModeCompliance ||
				getComp.ObjectLockLegalHoldStatus != types.ObjectLockLegalHoldStatusOn ||
				getComp.ObjectLockRetainUntilDate == nil || !getComp.ObjectLockRetainUntilDate.Equal(future2h) {
				t.Fatalf("GetObject lock headers = (mode=%q, until=%v, lh=%q)", getComp.ObjectLockMode, getComp.ObjectLockRetainUntilDate, getComp.ObjectLockLegalHoldStatus)
			}

			// COMPLIANCE blocks deletion even with BypassGovernanceRetention=true.
			_, err = adminClient.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:                    aws.String(lockedBucket),
				Key:                       aws.String("compliance.bin"),
				VersionId:                 aws.String(compVerID),
				BypassGovernanceRetention: aws.Bool(true),
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// COMPLIANCE blocks shortening or downgrading to GOVERNANCE even with bypass.
			_, err = adminClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
				Bucket:                    aws.String(lockedBucket),
				Key:                       aws.String("compliance.bin"),
				VersionId:                 aws.String(compVerID),
				BypassGovernanceRetention: aws.Bool(true),
				Retention: &types.ObjectLockRetention{
					Mode:            types.ObjectLockRetentionModeCompliance,
					RetainUntilDate: aws.Time(future1h),
				},
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			_, err = adminClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
				Bucket:                    aws.String(lockedBucket),
				Key:                       aws.String("compliance.bin"),
				VersionId:                 aws.String(compVerID),
				BypassGovernanceRetention: aws.Bool(true),
				Retention: &types.ObjectLockRetention{
					Mode:            types.ObjectLockRetentionModeGovernance,
					RetainUntilDate: aws.Time(future4h),
				},
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// COMPLIANCE allows extending RetainUntilDate forward.
			if _, err := adminClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("compliance.bin"),
				VersionId: aws.String(compVerID),
				Retention: &types.ObjectLockRetention{
					Mode:            types.ObjectLockRetentionModeCompliance,
					RetainUntilDate: aws.Time(future4h),
				},
			}); err != nil {
				t.Fatalf("extend COMPLIANCE retention: %v", err)
			}

			// Unversioned DeleteObject inserts a delete marker while preserving the COMPLIANCE version.
			delDM, err := adminClient.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(lockedBucket),
				Key:    aws.String("compliance.bin"),
			})
			if err != nil {
				t.Fatalf("unversioned DeleteObject on COMPLIANCE key: %v", err)
			}
			if !aws.ToBool(delDM.DeleteMarker) || aws.ToString(delDM.VersionId) == "" {
				t.Fatalf("expected delete marker, got %+v", delDM)
			}
			dmVerID := aws.ToString(delDM.VersionId)

			// Get/PutObjectRetention & LegalHold on delete marker -> 405 MethodNotAllowed.
			_, err = adminClient.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("compliance.bin"),
				VersionId: aws.String(dmVerID),
			})
			assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

			_, err = adminClient.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("compliance.bin"),
				VersionId: aws.String(dmVerID),
			})
			assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

			// Permanently deleting the delete marker itself succeeds.
			if _, err := adminClient.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("compliance.bin"),
				VersionId: aws.String(dmVerID),
			}); err != nil {
				t.Fatalf("DeleteObject delete marker: %v", err)
			}

			// 6. GOVERNANCE retention + LegalHold + BypassGovernanceRetention + DeleteObjects partial batch.
			putGov, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:                    aws.String(lockedBucket),
				Key:                       aws.String("gov.bin"),
				Body:                      strings.NewReader("gov-data"),
				ObjectLockMode:            types.ObjectLockModeGovernance,
				ObjectLockRetainUntilDate: aws.Time(future2h),
			})
			if err != nil {
				t.Fatalf("PutObject GOVERNANCE: %v", err)
			}
			govVerID := aws.ToString(putGov.VersionId)

			putFree, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(lockedBucket),
				Key:    aws.String("free.bin"),
				Body:   strings.NewReader("free-data"),
			})
			if err != nil {
				t.Fatalf("PutObject free: %v", err)
			}
			freeVerID := aws.ToString(putFree.VersionId)

			// Active GOVERNANCE -> COMPLIANCE without bypass returns 403 AccessDenied.
			_, err = adminClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("gov.bin"),
				VersionId: aws.String(govVerID),
				Retention: &types.ObjectLockRetention{
					Mode:            types.ObjectLockRetentionModeCompliance,
					RetainUntilDate: aws.Time(future4h),
				},
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// DeleteObjects without bypass deletes free.bin and returns AccessDenied for gov.bin.
			batchOut, err := adminClient.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: aws.String(lockedBucket),
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{
						{Key: aws.String("free.bin"), VersionId: aws.String(freeVerID)},
						{Key: aws.String("gov.bin"), VersionId: aws.String(govVerID)},
					},
				},
			})
			if err != nil {
				t.Fatalf("DeleteObjects partial batch: %v", err)
			}
			if len(batchOut.Deleted) != 1 || aws.ToString(batchOut.Deleted[0].Key) != "free.bin" {
				t.Fatalf("DeleteObjects Deleted = %+v, want [free.bin]", batchOut.Deleted)
			}
			if len(batchOut.Errors) != 1 || aws.ToString(batchOut.Errors[0].Key) != "gov.bin" || aws.ToString(batchOut.Errors[0].Code) != "AccessDenied" {
				t.Fatalf("DeleteObjects Errors = %+v, want [gov.bin AccessDenied]", batchOut.Errors)
			}

			// Put LegalHold ON on gov.bin -> even DeleteObjects with BypassGovernanceRetention=true refuses!
			if _, err := adminClient.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("gov.bin"),
				VersionId: aws.String(govVerID),
				LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOn},
			}); err != nil {
				t.Fatalf("PutObjectLegalHold ON: %v", err)
			}

			lhOut, err := adminClient.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("gov.bin"),
				VersionId: aws.String(govVerID),
			})
			if err != nil || lhOut.LegalHold == nil || lhOut.LegalHold.Status != types.ObjectLockLegalHoldStatusOn {
				t.Fatalf("GetObjectLegalHold = (%+v, %v), want ON", lhOut, err)
			}

			_, err = adminClient.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:                    aws.String(lockedBucket),
				Key:                       aws.String("gov.bin"),
				VersionId:                 aws.String(govVerID),
				BypassGovernanceRetention: aws.Bool(true),
			})
			assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

			// Lift LegalHold OFF -> DeleteObjects with BypassGovernanceRetention=true now deletes gov.bin while still rejecting compliance.bin!
			if _, err := adminClient.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("gov.bin"),
				VersionId: aws.String(govVerID),
				LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOff},
			}); err != nil {
				t.Fatalf("PutObjectLegalHold OFF: %v", err)
			}

			batchBypass, err := adminClient.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket:                    aws.String(lockedBucket),
				BypassGovernanceRetention: aws.Bool(true),
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{
						{Key: aws.String("gov.bin"), VersionId: aws.String(govVerID)},
						{Key: aws.String("compliance.bin"), VersionId: aws.String(compVerID)},
					},
				},
			})
			if err != nil {
				t.Fatalf("DeleteObjects bypass batch: %v", err)
			}
			if len(batchBypass.Deleted) != 1 || aws.ToString(batchBypass.Deleted[0].Key) != "gov.bin" {
				t.Fatalf("DeleteObjects bypass Deleted = %+v, want [gov.bin]", batchBypass.Deleted)
			}
			if len(batchBypass.Errors) != 1 || aws.ToString(batchBypass.Errors[0].Key) != "compliance.bin" || aws.ToString(batchBypass.Errors[0].Code) != "AccessDenied" {
				t.Fatalf("DeleteObjects bypass Errors = %+v, want [compliance.bin AccessDenied]", batchBypass.Errors)
			}

			// 7. Multipart Upload with explicit Object Lock headers.
			mpu, err := adminClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket:                    aws.String(lockedBucket),
				Key:                       aws.String("mpu-locked.bin"),
				ObjectLockMode:            types.ObjectLockModeGovernance,
				ObjectLockRetainUntilDate: aws.Time(future2h),
				ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload with lock headers: %v", err)
			}
			partResp, err := adminClient.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(lockedBucket),
				Key:        aws.String("mpu-locked.bin"),
				UploadId:   mpu.UploadId,
				PartNumber: aws.Int32(1),
				Body:       strings.NewReader("multipart-locked-payload"),
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			compMPU, err := adminClient.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(lockedBucket),
				Key:      aws.String("mpu-locked.bin"),
				UploadId: mpu.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: partResp.ETag}},
				},
			})
			if err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			headMPU, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:    aws.String(lockedBucket),
				Key:       aws.String("mpu-locked.bin"),
				VersionId: compMPU.VersionId,
			})
			if err != nil {
				t.Fatalf("HeadObject mpu-locked.bin: %v", err)
			}
			if headMPU.ObjectLockMode != types.ObjectLockModeGovernance ||
				headMPU.ObjectLockLegalHoldStatus != types.ObjectLockLegalHoldStatusOn {
				t.Fatalf("HeadObject MPU lock = (mode=%q, lh=%q), want (GOVERNANCE, ON)", headMPU.ObjectLockMode, headMPU.ObjectLockLegalHoldStatus)
			}
		})
	}

	// Verify bounded Object Lock operation labels appear on /snowy/metrics.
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

func TestS3ObjectLockFiletreeRejection(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageFiletree))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	// CreateBucket with ObjectLockEnabledForBucket=true on filetree -> 400 InvalidBucketState.
	_, err := adminClient.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket:                     aws.String("ft-lock-nope"),
		ObjectLockEnabledForBucket: aws.Bool(true),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	// Existing filetree bucket rejects PutObjectLockConfiguration with 400 InvalidBucketState.
	env.createBucketCP(env.adminToken, "ft-existing", storage.StorageFiletree)
	_, err = adminClient.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket: aws.String("ft-existing"),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{
			ObjectLockEnabled: types.ObjectLockEnabledEnabled,
		},
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	_, err = adminClient.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{
		Bucket: aws.String("ft-existing"),
	})
	assertS3Error(t, err, http.StatusNotFound, "ObjectLockConfigurationNotFoundError")
}

func TestS3ObjectLockBackupSafeRBACAndAnonymousOmission(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withAllowMemberBucketCreate(true))
	ctx := context.Background()

	env.createUser("ol-owner", "human", "member", "owner-pass-12345")
	env.createUser("ol-backup", "service", "member", "")
	ownerTok := env.login("ol-owner", "owner-pass-12345")

	ownerKey := env.createKey(ownerTok, map[string]any{"name": "owner-key", "grants": "inherit"})
	backupKey := env.createKey(env.adminToken, map[string]any{"user": "ol-backup", "name": "backup-key", "grants": "inherit"})

	ownerClient := env.s3Client(ownerKey)
	backupClient := env.s3Client(backupKey)

	const bucket = "ol-rbac-bkt"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", ownerTok, map[string]any{
		"name":                bucket,
		"storage_type":        "cas",
		"anonymous_access":    "public",
		"object_lock_enabled": true,
	}, http.StatusCreated, nil)
	// Grant backup service principal full delegated permissions INCLUDING manage!
	env.upsertBucketGrant(ownerTok, bucket, "ol-backup", []string{"read", "write", "delete", "list", "manage"})

	// 1. Collaborator cannot read or mutate bucket Object Lock configuration.
	_, err := backupClient.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = backupClient.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket: aws.String(bucket),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{
			ObjectLockEnabled: types.ObjectLockEnabledEnabled,
		},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// 2. Backup key CAN upload with GOVERNANCE retention, read retention, and extend/upgrade it without bypass.
	future2h := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	future3h := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second)
	future1h := time.Now().UTC().Add(1 * time.Hour).Truncate(time.Second)

	putOut, err := backupClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(bucket),
		Key:                       aws.String("snap-1.tar"),
		Body:                      strings.NewReader("backup-snapshot-payload"),
		ObjectLockMode:            types.ObjectLockModeGovernance,
		ObjectLockRetainUntilDate: aws.Time(future2h),
	})
	if err != nil {
		t.Fatalf("backup PutObject with GOVERNANCE: %v", err)
	}
	verID := aws.ToString(putOut.VersionId)

	if _, err := backupClient.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("snap-1.tar"),
		VersionId: aws.String(verID),
	}); err != nil {
		t.Fatalf("backup GetObjectRetention: %v", err)
	}

	if _, err := backupClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("snap-1.tar"),
		VersionId: aws.String(verID),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeGovernance,
			RetainUntilDate: aws.Time(future3h),
		},
	}); err != nil {
		t.Fatalf("backup extend GOVERNANCE retention: %v", err)
	}

	// 3. Compromised backup key CANNOT bypass governance or toggle legal hold!
	_, err = backupClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:                    aws.String(bucket),
		Key:                       aws.String("snap-1.tar"),
		VersionId:                 aws.String(verID),
		BypassGovernanceRetention: aws.Bool(true),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeGovernance,
			RetainUntilDate: aws.Time(future1h),
		},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = backupClient.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:                    aws.String(bucket),
		Key:                       aws.String("snap-1.tar"),
		VersionId:                 aws.String(verID),
		BypassGovernanceRetention: aws.Bool(true),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = backupClient.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket:                    aws.String(bucket),
		BypassGovernanceRetention: aws.Bool(true),
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{{Key: aws.String("snap-1.tar"), VersionId: aws.String(verID)}},
		},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = backupClient.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("snap-1.tar"),
		VersionId: aws.String(verID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOn},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// Owner sets LegalHold ON; backup key can read it (PermRead) but CANNOT lift it!
	if _, err := ownerClient.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("snap-1.tar"),
		VersionId: aws.String(verID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOn},
	}); err != nil {
		t.Fatalf("owner PutObjectLegalHold ON: %v", err)
	}
	lhRead, err := backupClient.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("snap-1.tar"),
		VersionId: aws.String(verID),
	})
	if err != nil || lhRead.LegalHold.Status != types.ObjectLockLegalHoldStatusOn {
		t.Fatalf("backup GetObjectLegalHold = (%+v, %v), want ON", lhRead, err)
	}
	_, err = backupClient.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("snap-1.tar"),
		VersionId: aws.String(verID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOff},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// 4. Anonymous reads on public Object Lock bucket:
	// - GetObjectRetention & GetObjectLegalHold -> 403 AccessDenied
	// - GetObject & HeadObject -> 200 OK with x-amz-object-lock-* headers OMITTED!
	for _, sub := range []string{"?retention", "?legal-hold"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.baseURL+"/"+bucket+"/snap-1.tar"+sub, nil)
		if err != nil {
			t.Fatalf("build anon %s request: %v", sub, err)
		}
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("anon GET %s: %v", sub, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("anon GET %s status = %d, want 403", sub, resp.StatusCode)
		}
	}

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req, err := http.NewRequestWithContext(ctx, method, env.baseURL+"/"+bucket+"/snap-1.tar", nil)
		if err != nil {
			t.Fatalf("build anon %s request: %v", method, err)
		}
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("anon %s: %v", method, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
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

func TestS3ObjectLockIntegrityHeaderEnforcement(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey())
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	const bucket = "ol-integrity"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":                bucket,
		"storage_type":        "cas",
		"object_lock_enabled": true,
	}, http.StatusCreated, nil)

	futureISO := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)

	// 1. PutObjectLockConfiguration without Content-MD5 or x-amz-checksum-* -> 400 InvalidRequest.
	lockXML := []byte(`<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>5</Days></DefaultRetention></Rule></ObjectLockConfiguration>`)
	status, body := env.doSignedRawS3(t, http.MethodPut, "/"+bucket+"?object-lock", lockXML, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidRequest</Code>") {
		t.Fatalf("PutObjectLockConfiguration without checksum = (%d, %s), want 400 InvalidRequest", status, body)
	}

	// Algorithm-only header (no digest value and no streaming trailer) MUST still be rejected with 400 InvalidRequest.
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+bucket+"?object-lock", lockXML, map[string]string{
		"x-amz-checksum-algorithm": "SHA256",
	})
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidRequest</Code>") {
		t.Fatalf("PutObjectLockConfiguration algorithm-only header = (%d, %s), want 400 InvalidRequest", status, body)
	}

	// Bad digest -> 400 BadDigest.
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+bucket+"?object-lock", lockXML, map[string]string{
		"Content-MD5": computeMD5B64([]byte("wrong-payload")),
	})
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>BadDigest</Code>") {
		t.Fatalf("PutObjectLockConfiguration bad MD5 = (%d, %s), want 400 BadDigest", status, body)
	}

	// Invalid digest -> 400 InvalidDigest.
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+bucket+"?object-lock", lockXML, map[string]string{
		"Content-MD5": "not-valid-base64!!!",
	})
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidDigest</Code>") {
		t.Fatalf("PutObjectLockConfiguration invalid MD5 = (%d, %s), want 400 InvalidDigest", status, body)
	}

	// Valid x-amz-checksum-crc32 -> 200 OK (sets DefaultRetention on bucket).
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+bucket+"?object-lock", lockXML, map[string]string{
		"x-amz-checksum-crc32": computeChecksumB64(storage.ChecksumCRC32, lockXML),
	})
	if status != http.StatusOK {
		t.Fatalf("PutObjectLockConfiguration valid CRC32 = (%d, %s), want 200", status, body)
	}

	// 2. PutObject targeting bucket with DefaultRetention WITHOUT Content-MD5 or checksum -> 400 InvalidRequest.
	payload := []byte("hello-worm")
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+bucket+"/def.txt", payload, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidRequest</Code>") {
		t.Fatalf("PutObject on DefaultRetention bucket without checksum = (%d, %s), want 400 InvalidRequest", status, body)
	}

	// PutObject with valid x-amz-checksum-sha256 -> 200 OK.
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+bucket+"/def.txt", payload, map[string]string{
		"x-amz-checksum-sha256": computeChecksumB64(storage.ChecksumSHA256, payload),
	})
	if status != http.StatusOK {
		t.Fatalf("PutObject with SHA256 checksum = (%d, %s), want 200", status, body)
	}

	// PutObject with explicit lock headers without checksum on a bucket without DefaultRetention -> 400 InvalidRequest.
	const noDefBucket = "ol-nodef-integrity"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":                noDefBucket,
		"storage_type":        "cas",
		"object_lock_enabled": true,
	}, http.StatusCreated, nil)

	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/explicit.txt", payload, map[string]string{
		"x-amz-object-lock-mode":              "GOVERNANCE",
		"x-amz-object-lock-retain-until-date": futureISO,
	})
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidRequest</Code>") {
		t.Fatalf("PutObject explicit lock without checksum = (%d, %s), want 400 InvalidRequest", status, body)
	}

	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/explicit.txt", payload, map[string]string{
		"x-amz-object-lock-mode":              "GOVERNANCE",
		"x-amz-object-lock-retain-until-date": futureISO,
		"x-amz-checksum-algorithm":            "SHA256",
	})
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidRequest</Code>") {
		t.Fatalf("PutObject explicit lock algorithm-only header = (%d, %s), want 400 InvalidRequest", status, body)
	}

	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/explicit.txt", payload, map[string]string{
		"x-amz-object-lock-mode":              "GOVERNANCE",
		"x-amz-object-lock-retain-until-date": futureISO,
		"Content-MD5":                         computeMD5B64(payload),
	})
	if status != http.StatusOK {
		t.Fatalf("PutObject explicit lock with Content-MD5 = (%d, %s), want 200", status, body)
	}

	// 3. PutObjectRetention & PutObjectLegalHold without checksum -> 400 InvalidRequest; with checksum -> 200 OK.
	retXML := fmt.Appendf(nil, `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`, time.Now().UTC().Add(4*time.Hour).Format(time.RFC3339))
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/explicit.txt?retention", retXML, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidRequest</Code>") {
		t.Fatalf("PutObjectRetention without checksum = (%d, %s), want 400 InvalidRequest", status, body)
	}
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/explicit.txt?retention", retXML, map[string]string{
		"Content-MD5": computeMD5B64(retXML),
	})
	if status != http.StatusOK {
		t.Fatalf("PutObjectRetention with MD5 = (%d, %s), want 200", status, body)
	}

	lhXML := []byte(`<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>ON</Status></LegalHold>`)
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/explicit.txt?legal-hold", lhXML, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidRequest</Code>") {
		t.Fatalf("PutObjectLegalHold without checksum = (%d, %s), want 400 InvalidRequest", status, body)
	}
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/explicit.txt?legal-hold", lhXML, map[string]string{
		"x-amz-checksum-crc32": computeChecksumB64(storage.ChecksumCRC32, lhXML),
	})
	if status != http.StatusOK {
		t.Fatalf("PutObjectLegalHold with CRC32 = (%d, %s), want 200", status, body)
	}

	// Browser POST upload with explicit Object Lock form fields.
	now := time.Now().UTC()
	dateScope := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	postUntil := now.Add(3 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	policyObj := map[string]any{
		"expiration": now.Add(15 * time.Minute).Format(time.RFC3339),
		"conditions": []any{
			map[string]string{"bucket": noDefBucket},
			[]any{"eq", "$key", "post-locked.txt"},
			map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
			map[string]string{"x-amz-credential": fmt.Sprintf("%s/%s/%s/s3/aws4_request", env.adminKey.AccessKeyID, dateScope, testRegion)},
			map[string]string{"x-amz-date": amzDate},
			map[string]string{"x-amz-object-lock-mode": "GOVERNANCE"},
			map[string]string{"x-amz-object-lock-retain-until-date": postUntil},
			map[string]string{"x-amz-object-lock-legal-hold": "ON"},
		},
	}
	policyB64, sig := signPostPolicy(t, policyObj, testRegion, dateScope, env.adminKey.SecretAccessKey)
	formBuf, contentType := buildMultipartForm(t, []multipartField{
		{name: "key", body: []byte("post-locked.txt")},
		{name: "policy", body: []byte(policyB64)},
		{name: "x-amz-algorithm", body: []byte("AWS4-HMAC-SHA256")},
		{name: "x-amz-credential", body: []byte(fmt.Sprintf("%s/%s/%s/s3/aws4_request", env.adminKey.AccessKeyID, dateScope, testRegion))},
		{name: "x-amz-date", body: []byte(amzDate)},
		{name: "x-amz-signature", body: []byte(sig)},
		{name: "x-amz-object-lock-mode", body: []byte("GOVERNANCE")},
		{name: "x-amz-object-lock-retain-until-date", body: []byte(postUntil)},
		{name: "x-amz-object-lock-legal-hold", body: []byte("ON")},
		{name: "file", filename: "post-locked.txt", body: []byte("posted-worm-body")},
	})
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+noDefBucket, formBuf)
	if err != nil {
		t.Fatalf("new POST request: %v", err)
	}
	postReq.Header.Set("Content-Type", contentType)
	postResp, err := env.httpClient.Do(postReq)
	if err != nil {
		t.Fatalf("POST object: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST object status = %d, want 204 (body=%s)", postResp.StatusCode, string(postBody))
	}

	headPost, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(noDefBucket),
		Key:    aws.String("post-locked.txt"),
	})
	if err != nil {
		t.Fatalf("HeadObject post-locked.txt: %v", err)
	}
	if headPost.ObjectLockMode != types.ObjectLockModeGovernance ||
		headPost.ObjectLockLegalHoldStatus != types.ObjectLockLegalHoldStatusOn {
		t.Fatalf("POST object lock = (mode=%q, lh=%q), want (GOVERNANCE, ON)", headPost.ObjectLockMode, headPost.ObjectLockLegalHoldStatus)
	}

	// Clearing GOVERNANCE retention via empty <Retention/> WITHOUT bypass returns 403 AccessDenied.
	clearXML := []byte(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`)
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/post-locked.txt?retention", clearXML, map[string]string{
		"Content-MD5": computeMD5B64(clearXML),
	})
	if status != http.StatusForbidden || !strings.Contains(body, "<Code>AccessDenied</Code>") {
		t.Fatalf("clear GOVERNANCE retention without bypass = (%d, %s), want 403 AccessDenied", status, body)
	}

	// Appending an UNSIGNED x-amz-bypass-governance-retention: true header after SigV4 signing MUST be rejected (403 AccessDenied).
	unsignedBypassReq, err := http.NewRequestWithContext(ctx, http.MethodPut, env.baseURL+"/"+noDefBucket+"/post-locked.txt?retention", bytes.NewReader(clearXML))
	if err != nil {
		t.Fatalf("new unsigned bypass request: %v", err)
	}
	unsignedBypassReq.ContentLength = int64(len(clearXML))
	unsignedBypassReq.Header.Set("Content-MD5", computeMD5B64(clearXML))
	clearSum := sha256.Sum256(clearXML)
	clearHash := hex.EncodeToString(clearSum[:])
	unsignedBypassReq.Header.Set("X-Amz-Content-Sha256", clearHash)
	if err := v4.NewSigner().SignHTTP(
		ctx,
		aws.Credentials{AccessKeyID: env.adminKey.AccessKeyID, SecretAccessKey: env.adminKey.SecretAccessKey},
		unsignedBypassReq,
		clearHash,
		"s3",
		testRegion,
		time.Now().UTC(),
		func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true },
	); err != nil {
		t.Fatalf("SignHTTP unsigned bypass test: %v", err)
	}
	unsignedBypassReq.Header.Set("x-amz-bypass-governance-retention", "true")
	ubResp, err := env.httpClient.Do(unsignedBypassReq)
	if err != nil {
		t.Fatalf("do unsigned bypass request: %v", err)
	}
	ubBody, _ := io.ReadAll(ubResp.Body)
	_ = ubResp.Body.Close()
	if ubResp.StatusCode != http.StatusForbidden || !strings.Contains(string(ubBody), "<Code>AccessDenied</Code>") {
		t.Fatalf("unsigned bypass header = (%d, %s), want 403 AccessDenied", ubResp.StatusCode, string(ubBody))
	}

	// Clearing GOVERNANCE retention via empty <Retention/> with SIGNED BypassGovernanceRetention=true succeeds.
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/post-locked.txt?retention", clearXML, map[string]string{
		"Content-MD5":                       computeMD5B64(clearXML),
		"x-amz-bypass-governance-retention": "true",
	})
	if status != http.StatusOK {
		t.Fatalf("clear GOVERNANCE retention with empty <Retention/> = (%d, %s), want 200", status, body)
	}
	_, err = adminClient.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(noDefBucket),
		Key:    aws.String("post-locked.txt"),
	})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchObjectLockConfiguration")

	// Empty <Retention/> clear on an object with NO retention set without bypass still returns 403 AccessDenied.
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/post-locked.txt?retention", clearXML, map[string]string{
		"Content-MD5": computeMD5B64(clearXML),
	})
	if status != http.StatusForbidden || !strings.Contains(body, "<Code>AccessDenied</Code>") {
		t.Fatalf("clear unset retention without bypass = (%d, %s), want 403 AccessDenied", status, body)
	}

	// Write-time header validation:
	// - Unpaired x-amz-object-lock-mode -> 400 InvalidArgument
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/bad-unpaired.txt", payload, map[string]string{
		"x-amz-object-lock-mode": "GOVERNANCE",
		"Content-MD5":            computeMD5B64(payload),
	})
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidArgument</Code>") {
		t.Fatalf("PutObject unpaired lock mode = (%d, %s), want 400 InvalidArgument", status, body)
	}

	// - Past retain-until date -> 400 InvalidArgument
	pastISO := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	status, body = env.doSignedRawS3(t, http.MethodPut, "/"+noDefBucket+"/bad-past.txt", payload, map[string]string{
		"x-amz-object-lock-mode":              "GOVERNANCE",
		"x-amz-object-lock-retain-until-date": pastISO,
		"Content-MD5":                         computeMD5B64(payload),
	})
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidArgument</Code>") {
		t.Fatalf("PutObject past retain-until date = (%d, %s), want 400 InvalidArgument", status, body)
	}

	// - Lock headers targeting a bucket without Object Lock enabled -> 400 InvalidRequest
	env.createBucketCP(env.adminToken, "ol-disabled-bkt", storage.StorageCAS)
	status, body = env.doSignedRawS3(t, http.MethodPut, "/ol-disabled-bkt/nope.txt", payload, map[string]string{
		"x-amz-object-lock-mode":              "GOVERNANCE",
		"x-amz-object-lock-retain-until-date": futureISO,
		"Content-MD5":                         computeMD5B64(payload),
	})
	if status != http.StatusBadRequest || !strings.Contains(body, "<Code>InvalidRequest</Code>") {
		t.Fatalf("PutObject lock headers on non-lock bucket = (%d, %s), want 400 InvalidRequest", status, body)
	}
}

func (e *testEnv) doSignedRawS3(t *testing.T, method, pathAndQuery string, body []byte, headers map[string]string) (int, string) {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), method, e.baseURL+pathAndQuery, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new raw request %s %s: %v", method, pathAndQuery, err)
	}
	req.ContentLength = int64(len(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	signer := v4.NewSigner()
	if err := signer.SignHTTP(
		context.Background(),
		aws.Credentials{
			AccessKeyID:     e.adminKey.AccessKeyID,
			SecretAccessKey: e.adminKey.SecretAccessKey,
		},
		req,
		payloadHash,
		"s3",
		testRegion,
		time.Now().UTC(),
		func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		},
	); err != nil {
		t.Fatalf("SignHTTP %s %s: %v", method, pathAndQuery, err)
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		t.Fatalf("do raw S3 %s %s: %v", method, pathAndQuery, err)
	}
	respBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read raw S3 response: %v", err)
	}
	return resp.StatusCode, string(respBytes)
}

func addHeaderMiddleware(name, value string) func(*middleware.Stack) error {
	return smithyhttp.AddHeaderValue(name, value)
}
