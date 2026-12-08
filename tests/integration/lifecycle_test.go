package integration_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestS3BucketLifecycleConfigurationAndRunAllBackends(t *testing.T) {
	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	pastMidnight := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("lc-s3-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// 1. Initially unset -> 404 NoSuchLifecycleConfiguration.
			_, err := adminClient.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchLifecycleConfiguration")

			// 2. Unsupported Transition action -> 501 NotImplemented without persisting config.
			_, err = adminClient.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
				Bucket: aws.String(bucket),
				LifecycleConfiguration: &types.BucketLifecycleConfiguration{
					Rules: []types.LifecycleRule{
						{
							ID:     aws.String("bad-transition"),
							Status: types.ExpirationStatusEnabled,
							Filter: &types.LifecycleRuleFilter{Prefix: aws.String("archive/")},
							Transitions: []types.Transition{
								{Days: aws.Int32(30), StorageClass: types.TransitionStorageClassGlacier},
							},
						},
					},
				},
			})
			assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")

			_, err = adminClient.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchLifecycleConfiguration")

			// 3. Valid v2 lifecycle configuration with And (Prefix + Tag + size bounds), Expiration Date, and Disabled rule.
			if _, err := adminClient.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
				Bucket: aws.String(bucket),
				LifecycleConfiguration: &types.BucketLifecycleConfiguration{
					Rules: []types.LifecycleRule{
						{
							ID:     aws.String("expire-past-tagged"),
							Status: types.ExpirationStatusEnabled,
							Filter: &types.LifecycleRuleFilter{
								And: &types.LifecycleRuleAndOperator{
									Prefix:                aws.String("tmp/"),
									Tags:                  []types.Tag{{Key: aws.String("ephemeral"), Value: aws.String("yes")}},
									ObjectSizeGreaterThan: aws.Int64(3),
								},
							},
							Expiration: &types.LifecycleExpiration{
								Date: aws.Time(pastMidnight),
							},
						},
						{
							ID:     aws.String("disabled-rule"),
							Status: types.ExpirationStatusDisabled,
							Filter: &types.LifecycleRuleFilter{Prefix: aws.String("keep/")},
							Expiration: &types.LifecycleExpiration{
								Date: aws.Time(pastMidnight),
							},
						},
					},
				},
			}); err != nil {
				t.Fatalf("PutBucketLifecycleConfiguration: %v", err)
			}

			gotCfg, err := adminClient.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketLifecycleConfiguration: %v", err)
			}
			if len(gotCfg.Rules) != 2 || aws.ToString(gotCfg.Rules[0].ID) != "expire-past-tagged" || gotCfg.Rules[1].Status != types.ExpirationStatusDisabled {
				t.Fatalf("unexpected round-tripped lifecycle rules: %+v", gotCfg.Rules)
			}

			// Upload 3 objects:
			// - tmp/match.txt (10B, ephemeral=yes) -> matches rule 1
			// - tmp/small.txt (2B, ephemeral=yes) -> excluded by ObjectSizeGreaterThan=3
			// - keep/safe.txt (10B) -> excluded because rule 2 is Disabled
			if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("tmp/match.txt"),
				Body:    strings.NewReader("0123456789"),
				Tagging: aws.String("ephemeral=yes"),
			}); err != nil {
				t.Fatalf("PutObject match: %v", err)
			}
			if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("tmp/small.txt"),
				Body:    strings.NewReader("hi"),
				Tagging: aws.String("ephemeral=yes"),
			}); err != nil {
				t.Fatalf("PutObject small: %v", err)
			}
			if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("keep/safe.txt"),
				Body:   strings.NewReader("0123456789"),
			}); err != nil {
				t.Fatalf("PutObject keep: %v", err)
			}

			// Dry-run via Control Plane reports 1 match without deleting tmp/match.txt.
			var dryRes struct {
				DryRun         bool  `json:"dry_run"`
				ExpiredObjects int64 `json:"expired_objects"`
				BytesReclaimed int64 `json:"bytes_reclaimed"`
			}
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run?dry_run=true", env.adminToken, nil, http.StatusOK, &dryRes)
			if !dryRes.DryRun || dryRes.ExpiredObjects != 1 || dryRes.BytesReclaimed != 10 {
				t.Fatalf("dry-run result = %+v, want (dry_run=true expired=1 bytes=10)", dryRes)
			}
			if _, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("tmp/match.txt")}); err != nil {
				t.Fatalf("tmp/match.txt should still exist after dry-run: %v", err)
			}

			// Live run deletes ONLY tmp/match.txt.
			var liveRes struct {
				DryRun         bool  `json:"dry_run"`
				ExpiredObjects int64 `json:"expired_objects"`
			}
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+bucket+"/lifecycle/run", env.adminToken, nil, http.StatusOK, &liveRes)
			if liveRes.DryRun || liveRes.ExpiredObjects != 1 {
				t.Fatalf("live result = %+v, want (dry_run=false expired=1)", liveRes)
			}
			_, err = adminClient.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("tmp/match.txt")})
			assertS3Error(t, err, http.StatusNotFound, "")
			if _, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("tmp/small.txt")}); err != nil {
				t.Fatalf("tmp/small.txt should remain intact: %v", err)
			}
			if _, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("keep/safe.txt")}); err != nil {
				t.Fatalf("keep/safe.txt should remain intact: %v", err)
			}

			// DeleteBucketLifecycle -> 204, then Get -> 404 NoSuchLifecycleConfiguration.
			if _, err := adminClient.DeleteBucketLifecycle(ctx, &s3.DeleteBucketLifecycleInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("DeleteBucketLifecycle: %v", err)
			}
			_, err = adminClient.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchLifecycleConfiguration")
		})
	}
}

func TestS3BucketLifecycleRBAC(t *testing.T) {
	env := startTestServer(t, withPersistentSecretKey(), withAllowMemberBucketCreate(true))
	ctx := context.Background()

	env.createUser("lc-owner", "human", "member", "owner-pass-12345")
	env.createUser("lc-collab", "human", "member", "collab-pass-12345")
	ownerTok := env.login("lc-owner", "owner-pass-12345")
	collabTok := env.login("lc-collab", "collab-pass-12345")
	ownerKey := env.createKey(ownerTok, map[string]any{"name": "owner-key", "grants": "inherit"})
	collabKey := env.createKey(collabTok, map[string]any{"name": "collab-key", "grants": "inherit"})

	ownerClient := env.s3Client(ownerKey)
	collabClient := env.s3Client(collabKey)
	adminClient := env.s3Client(env.adminKey)

	const bucket = "lc-rbac-bkt"
	env.createBucketCP(ownerTok, bucket, storage.StorageCAS)
	env.upsertBucketGrant(ownerTok, bucket, "lc-collab", []string{"read", "write", "delete", "list", "manage"})

	validCfg := &types.BucketLifecycleConfiguration{
		Rules: []types.LifecycleRule{
			{
				ID:         aws.String("r1"),
				Status:     types.ExpirationStatusEnabled,
				Filter:     &types.LifecycleRuleFilter{Prefix: aws.String("tmp/")},
				Expiration: &types.LifecycleExpiration{Days: aws.Int32(7)},
			},
		},
	}

	// Non-owner collaborator (even with manage grant) denied 403 on Put/Get/Delete lifecycle.
	_, err := collabClient.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket:                 aws.String(bucket),
		LifecycleConfiguration: validCfg,
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// Owner puts, admin gets, collaborator denied on get & delete, owner deletes.
	if _, err := ownerClient.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket:                 aws.String(bucket),
		LifecycleConfiguration: validCfg,
	}); err != nil {
		t.Fatalf("owner PutBucketLifecycleConfiguration: %v", err)
	}
	if _, err := adminClient.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
	}); err != nil {
		t.Fatalf("admin GetBucketLifecycleConfiguration: %v", err)
	}
	_, err = collabClient.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = collabClient.DeleteBucketLifecycle(ctx, &s3.DeleteBucketLifecycleInput{
		Bucket: aws.String(bucket),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	if _, err := ownerClient.DeleteBucketLifecycle(ctx, &s3.DeleteBucketLifecycleInput{
		Bucket: aws.String(bucket),
	}); err != nil {
		t.Fatalf("owner DeleteBucketLifecycle: %v", err)
	}
}

func TestS3LifecycleExpirationHeaderAllOperationsAndBackends(t *testing.T) {
	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	fixedDate := time.Date(2027, time.June, 15, 0, 0, 0, 0, time.UTC)
	wantFixedDateHeader := lifecycle.FormatExpirationHeader(fixedDate, "rule-early-date")

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("lc-exp-hdr-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// 1. Without lifecycle configuration, Put/Head/Get emit no x-amz-expiration header.
			putNoLC, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("plain.txt"),
				Body:   strings.NewReader("hello"),
			})
			if err != nil {
				t.Fatalf("PutObject(no lifecycle): %v", err)
			}
			if got := aws.ToString(putNoLC.Expiration); got != "" {
				t.Fatalf("PutObject without lifecycle emitted Expiration=%q, want empty", got)
			}
			headNoLC, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("plain.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject(no lifecycle): %v", err)
			}
			if got := aws.ToString(headNoLC.Expiration); got != "" {
				t.Fatalf("HeadObject without lifecycle emitted Expiration=%q, want empty", got)
			}

			// 2. Configure multiple lifecycle rules: prefix+Days, earlier Date, tag+And, Disabled, and Noncurrent-only.
			if _, err := adminClient.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
				Bucket: aws.String(bucket),
				LifecycleConfiguration: &types.BucketLifecycleConfiguration{
					Rules: []types.LifecycleRule{
						{
							ID:         aws.String("rule-logs-7d"),
							Status:     types.ExpirationStatusEnabled,
							Filter:     &types.LifecycleRuleFilter{Prefix: aws.String("logs/")},
							Expiration: &types.LifecycleExpiration{Days: aws.Int32(7)},
						},
						{
							ID:         aws.String("rule-early-date"),
							Status:     types.ExpirationStatusEnabled,
							Filter:     &types.LifecycleRuleFilter{Prefix: aws.String("logs/early/")},
							Expiration: &types.LifecycleExpiration{Date: aws.Time(fixedDate)},
						},
						{
							ID:     aws.String("rule-tagged-2d"),
							Status: types.ExpirationStatusEnabled,
							Filter: &types.LifecycleRuleFilter{
								And: &types.LifecycleRuleAndOperator{
									Prefix: aws.String("tagged/"),
									Tags: []types.Tag{
										{Key: aws.String("env"), Value: aws.String("tmp")},
										{Key: aws.String("tier"), Value: aws.String("cold")},
									},
								},
							},
							Expiration: &types.LifecycleExpiration{Days: aws.Int32(2)},
						},
						{
							ID:         aws.String("rule-disabled"),
							Status:     types.ExpirationStatusDisabled,
							Filter:     &types.LifecycleRuleFilter{Prefix: aws.String("disabled/")},
							Expiration: &types.LifecycleExpiration{Days: aws.Int32(1)},
						},
						{
							ID:                          aws.String("rule-noncurrent-only"),
							Status:                      types.ExpirationStatusEnabled,
							Filter:                      &types.LifecycleRuleFilter{Prefix: aws.String("noncur/")},
							NoncurrentVersionExpiration: &types.NoncurrentVersionExpiration{NoncurrentDays: aws.Int32(1)},
						},
					},
				},
			}); err != nil {
				t.Fatalf("PutBucketLifecycleConfiguration: %v", err)
			}

			// 3. PutObject + HeadObject + GetObject for prefix Days rule.
			putLog, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("logs/app.log"),
				Body:   strings.NewReader("log line"),
			})
			if err != nil {
				t.Fatalf("PutObject(logs/app.log): %v", err)
			}
			headLog, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("logs/app.log"),
			})
			if err != nil {
				t.Fatalf("HeadObject(logs/app.log): %v", err)
			}
			wantLogExp := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headLog.LastModified), 7), "rule-logs-7d")
			if got := aws.ToString(putLog.Expiration); got != wantLogExp {
				t.Fatalf("PutObject Expiration = %q, want %q", got, wantLogExp)
			}
			if got := aws.ToString(headLog.Expiration); got != wantLogExp {
				t.Fatalf("HeadObject Expiration = %q, want %q", got, wantLogExp)
			}
			getLog, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("logs/app.log"),
			})
			if err != nil {
				t.Fatalf("GetObject(logs/app.log): %v", err)
			}
			_ = readAllClose(t, getLog.Body)
			if got := aws.ToString(getLog.Expiration); got != wantLogExp {
				t.Fatalf("GetObject Expiration = %q, want %q", got, wantLogExp)
			}

			// 4. Multiple matching rules: Date (2027-06-15) vs 7d -> earlier wins.
			putEarly, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("logs/early/report.txt"),
				Body:   strings.NewReader("early"),
			})
			if err != nil {
				t.Fatalf("PutObject(logs/early/report.txt): %v", err)
			}
			headEarly, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("logs/early/report.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject(logs/early/report.txt): %v", err)
			}
			wantEarlyExp := wantFixedDateHeader
			sevenDayExp := lifecycle.ExpectedExpirationTime(aws.ToTime(headEarly.LastModified), 7)
			if sevenDayExp.Before(fixedDate) {
				wantEarlyExp = lifecycle.FormatExpirationHeader(sevenDayExp, "rule-logs-7d")
			}
			if got := aws.ToString(putEarly.Expiration); got != wantEarlyExp {
				t.Fatalf("PutObject(early) Expiration = %q, want %q", got, wantEarlyExp)
			}
			if got := aws.ToString(headEarly.Expiration); got != wantEarlyExp {
				t.Fatalf("HeadObject(early) Expiration = %q, want %q", got, wantEarlyExp)
			}

			// 5. Disabled and NoncurrentVersionExpiration-only rules omit x-amz-expiration.
			for _, key := range []string{"disabled/a.txt", "noncur/b.txt", "unmatched/c.txt"} {
				pOut, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
					Body:   strings.NewReader("data"),
				})
				if err != nil {
					t.Fatalf("PutObject(%s): %v", key, err)
				}
				if got := aws.ToString(pOut.Expiration); got != "" {
					t.Fatalf("PutObject(%s) Expiration = %q, want empty", key, got)
				}
				hOut, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
				})
				if err != nil {
					t.Fatalf("HeadObject(%s): %v", key, err)
				}
				if got := aws.ToString(hOut.Expiration); got != "" {
					t.Fatalf("HeadObject(%s) Expiration = %q, want empty", key, got)
				}
			}

			// 6. Tag-filtered rule across PutObject, PutObjectTagging, HeadObject, GetObject, DeleteObjectTagging.
			putTagged, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("tagged/item.txt"),
				Body:    strings.NewReader("tagged-body"),
				Tagging: aws.String("env=tmp&tier=cold"),
			})
			if err != nil {
				t.Fatalf("PutObject(tagged): %v", err)
			}
			headTagged, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged/item.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject(tagged): %v", err)
			}
			wantTaggedExp := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headTagged.LastModified), 2), "rule-tagged-2d")
			if got := aws.ToString(putTagged.Expiration); got != wantTaggedExp {
				t.Fatalf("PutObject(tagged) Expiration = %q, want %q", got, wantTaggedExp)
			}
			if got := aws.ToString(headTagged.Expiration); got != wantTaggedExp {
				t.Fatalf("HeadObject(tagged) Expiration = %q, want %q", got, wantTaggedExp)
			}
			getTagged, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged/item.txt"),
			})
			if err != nil {
				t.Fatalf("GetObject(tagged): %v", err)
			}
			_ = readAllClose(t, getTagged.Body)
			if got := aws.ToString(getTagged.Expiration); got != wantTaggedExp {
				t.Fatalf("GetObject(tagged) Expiration = %q, want %q", got, wantTaggedExp)
			}

			// CopyObject preserving source tags (COPY directive) -> emits x-amz-expiration.
			copyKeepTags, err := adminClient.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("tagged/copied-keep.txt"),
				CopySource: aws.String(bucket + "/tagged/item.txt"),
			})
			if err != nil {
				t.Fatalf("CopyObject(keep tags): %v", err)
			}
			headCopyKeep, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged/copied-keep.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject(copied-keep): %v", err)
			}
			wantCopyKeepExp := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headCopyKeep.LastModified), 2), "rule-tagged-2d")
			if got := aws.ToString(copyKeepTags.Expiration); got != wantCopyKeepExp {
				t.Fatalf("CopyObject(keep tags) Expiration = %q, want %q", got, wantCopyKeepExp)
			}

			// CopyObject replacing tags with non-matching tag (REPLACE directive) -> omits x-amz-expiration.
			copyDropTags, err := adminClient.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:           aws.String(bucket),
				Key:              aws.String("tagged/copied-drop.txt"),
				CopySource:       aws.String(bucket + "/tagged/item.txt"),
				TaggingDirective: types.TaggingDirectiveReplace,
				Tagging:          aws.String("env=prod"),
			})
			if err != nil {
				t.Fatalf("CopyObject(replace tags): %v", err)
			}
			if got := aws.ToString(copyDropTags.Expiration); got != "" {
				t.Fatalf("CopyObject(replace non-matching tags) Expiration = %q, want empty", got)
			}

			// Deleting tags removes dynamic x-amz-expiration on subsequent HeadObject.
			if _, err := adminClient.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged/item.txt"),
			}); err != nil {
				t.Fatalf("DeleteObjectTagging: %v", err)
			}
			headUntagged, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged/item.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject(untagged): %v", err)
			}
			if got := aws.ToString(headUntagged.Expiration); got != "" {
				t.Fatalf("HeadObject after DeleteObjectTagging Expiration = %q, want empty", got)
			}

			// 7. CompleteMultipartUpload with tags from CreateMultipartUpload -> emits x-amz-expiration.
			mpuCreate, err := adminClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("tagged/multipart.bin"),
				Tagging: aws.String("env=tmp&tier=cold"),
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			partResp, err := adminClient.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("tagged/multipart.bin"),
				UploadId:   mpuCreate.UploadId,
				PartNumber: aws.Int32(1),
				Body:       strings.NewReader("multipart-payload"),
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			mpuComplete, err := adminClient.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("tagged/multipart.bin"),
				UploadId: mpuCreate.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{
						{PartNumber: aws.Int32(1), ETag: partResp.ETag},
					},
				},
			})
			if err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			headMPU, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged/multipart.bin"),
			})
			if err != nil {
				t.Fatalf("HeadObject(multipart): %v", err)
			}
			wantMPUExp := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headMPU.LastModified), 2), "rule-tagged-2d")
			if got := aws.ToString(mpuComplete.Expiration); got != wantMPUExp {
				t.Fatalf("CompleteMultipartUpload Expiration = %q, want %q", got, wantMPUExp)
			}

			// 8. Browser POST upload -> emits x-amz-expiration on HTTP response.
			now := time.Now().UTC()
			dateScope := now.Format("20060102")
			amzDate := now.Format("20060102T150405Z")
			credentialStr := fmt.Sprintf("%s/%s/%s/s3/aws4_request", env.adminKey.AccessKeyID, dateScope, testRegion)
			tagXML := `<Tagging><TagSet><Tag><Key>env</Key><Value>tmp</Value></Tag><Tag><Key>tier</Key><Value>cold</Value></Tag></TagSet></Tagging>`
			policy := map[string]any{
				"expiration": now.Add(15 * time.Minute).Format(time.RFC3339),
				"conditions": []any{
					map[string]string{"bucket": bucket},
					map[string]string{"key": "tagged/post.txt"},
					map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
					map[string]string{"x-amz-credential": credentialStr},
					map[string]string{"x-amz-date": amzDate},
					map[string]string{"tagging": tagXML},
					map[string]string{"success_action_status": "201"},
				},
			}
			policyB64, sig := signPostPolicy(t, policy, testRegion, dateScope, env.adminKey.SecretAccessKey)
			formBody, formCT := buildMultipartForm(t, []multipartField{
				{name: "key", body: []byte("tagged/post.txt")},
				{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
				{name: "X-Amz-Credential", body: []byte(credentialStr)},
				{name: "X-Amz-Date", body: []byte(amzDate)},
				{name: "policy", body: []byte(policyB64)},
				{name: "X-Amz-Signature", body: []byte(sig)},
				{name: "tagging", body: []byte(tagXML)},
				{name: "success_action_status", body: []byte("201")},
				{name: "file", filename: "post.txt", body: []byte("post-payload")},
			})
			postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+bucket, formBody)
			if err != nil {
				t.Fatalf("new POST request: %v", err)
			}
			postReq.Header.Set("Content-Type", formCT)
			postResp, err := env.httpClient.Do(postReq)
			if err != nil {
				t.Fatalf("POST upload: %v", err)
			}
			defer func() { _ = postResp.Body.Close() }()
			_ = readAllClose(t, postResp.Body)
			if postResp.StatusCode != http.StatusCreated {
				t.Fatalf("POST status = %d, want 201", postResp.StatusCode)
			}
			headPost, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged/post.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject(post): %v", err)
			}
			wantPostExp := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headPost.LastModified), 2), "rule-tagged-2d")
			if got := postResp.Header.Get("X-Amz-Expiration"); got != wantPostExp {
				t.Fatalf("POST X-Amz-Expiration = %q, want %q", got, wantPostExp)
			}
		})
	}
}

func TestS3LifecycleExpirationHeaderVersionedCurrentVsNoncurrent(t *testing.T) {
	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("lc-ver-exp-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)
			if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
				Bucket:                  aws.String(bucket),
				VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
			}); err != nil {
				t.Fatalf("PutBucketVersioning: %v", err)
			}
			if _, err := adminClient.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
				Bucket: aws.String(bucket),
				LifecycleConfiguration: &types.BucketLifecycleConfiguration{
					Rules: []types.LifecycleRule{
						{
							ID:         aws.String("current-3d"),
							Status:     types.ExpirationStatusEnabled,
							Filter:     &types.LifecycleRuleFilter{Prefix: aws.String("docs/")},
							Expiration: &types.LifecycleExpiration{Days: aws.Int32(3)},
						},
					},
				},
			}); err != nil {
				t.Fatalf("PutBucketLifecycleConfiguration: %v", err)
			}

			v1, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("docs/spec.txt"),
				Body:   strings.NewReader("v1"),
			})
			if err != nil {
				t.Fatalf("PutObject v1: %v", err)
			}
			if aws.ToString(v1.Expiration) == "" {
				t.Fatal("expected PutObject v1 to emit x-amz-expiration")
			}

			v2, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("docs/spec.txt"),
				Body:   strings.NewReader("v2"),
			})
			if err != nil {
				t.Fatalf("PutObject v2: %v", err)
			}
			if aws.ToString(v2.Expiration) == "" {
				t.Fatal("expected PutObject v2 to emit x-amz-expiration")
			}

			// Latest version (both implicit and explicit ?versionId=v2) MUST emit x-amz-expiration.
			headLatest, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("docs/spec.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject(latest): %v", err)
			}
			wantV2Exp := lifecycle.FormatExpirationHeader(lifecycle.ExpectedExpirationTime(aws.ToTime(headLatest.LastModified), 3), "current-3d")
			if got := aws.ToString(headLatest.Expiration); got != wantV2Exp {
				t.Fatalf("HeadObject(latest) Expiration = %q, want %q", got, wantV2Exp)
			}

			headV2, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("docs/spec.txt"),
				VersionId: v2.VersionId,
			})
			if err != nil {
				t.Fatalf("HeadObject(v2): %v", err)
			}
			if got := aws.ToString(headV2.Expiration); got != wantV2Exp {
				t.Fatalf("HeadObject(v2) Expiration = %q, want %q", got, wantV2Exp)
			}

			getV2, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("docs/spec.txt"),
				VersionId: v2.VersionId,
			})
			if err != nil {
				t.Fatalf("GetObject(v2): %v", err)
			}
			_ = readAllClose(t, getV2.Body)
			if got := aws.ToString(getV2.Expiration); got != wantV2Exp {
				t.Fatalf("GetObject(v2) Expiration = %q, want %q", got, wantV2Exp)
			}

			// Noncurrent version (v1) MUST NOT emit x-amz-expiration.
			headV1, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("docs/spec.txt"),
				VersionId: v1.VersionId,
			})
			if err != nil {
				t.Fatalf("HeadObject(v1): %v", err)
			}
			if got := aws.ToString(headV1.Expiration); got != "" {
				t.Fatalf("HeadObject(noncurrent v1) Expiration = %q, want empty", got)
			}

			getV1, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("docs/spec.txt"),
				VersionId: v1.VersionId,
			})
			if err != nil {
				t.Fatalf("GetObject(v1): %v", err)
			}
			_ = readAllClose(t, getV1.Body)
			if got := aws.ToString(getV1.Expiration); got != "" {
				t.Fatalf("GetObject(noncurrent v1) Expiration = %q, want empty", got)
			}
		})
	}
}

func TestS3LifecycleExpirationHeaderZeroSQLiteWritesOnRead(t *testing.T) {
	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	const bucket = "lc-ro-check"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	if _, err := adminClient.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{
			Rules: []types.LifecycleRule{
				{
					ID:     aws.String("tag-ro-rule"),
					Status: types.ExpirationStatusEnabled,
					Filter: &types.LifecycleRuleFilter{
						And: &types.LifecycleRuleAndOperator{
							Prefix: aws.String("data/"),
							Tags:   []types.Tag{{Key: aws.String("k"), Value: aws.String("v")}},
						},
					},
					Expiration: &types.LifecycleExpiration{Days: aws.Int32(5)},
				},
			},
		},
	}); err != nil {
		t.Fatalf("PutBucketLifecycleConfiguration: %v", err)
	}
	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("data/obj.txt"),
		Body:    strings.NewReader("lock-free read"),
		Tagging: aws.String("k=v"),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	appCtx := env.srv.App.Context(ctx)
	beforeVer, err := db.SelectOne[int64](appCtx, "PRAGMA data_version")
	if err != nil {
		t.Fatalf("PRAGMA data_version before: %v", err)
	}

	headOut, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("data/obj.txt"),
	})
	if err != nil {
		t.Fatalf("HeadObject: %v", err)
	}
	if aws.ToString(headOut.Expiration) == "" {
		t.Fatal("expected HeadObject to emit x-amz-expiration")
	}

	getOut, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("data/obj.txt"),
	})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	_ = readAllClose(t, getOut.Body)
	if aws.ToString(getOut.Expiration) == "" {
		t.Fatal("expected GetObject to emit x-amz-expiration")
	}

	afterVer, err := db.SelectOne[int64](appCtx, "PRAGMA data_version")
	if err != nil {
		t.Fatalf("PRAGMA data_version after: %v", err)
	}
	if afterVer != beforeVer {
		t.Fatalf("SQLite data_version changed from %d to %d during lifecycle-evaluated GET/HEAD reads!", beforeVer, afterVer)
	}
}
