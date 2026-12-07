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
