package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
)

func TestS3ObjectVersioningCASAndMemory(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	versionedBackends := []storage.StorageType{storage.StorageCAS, storage.StorageMemory}

	for _, kind := range versionedBackends {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("ver-bkt-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// 1. Initially unversioned -> empty Status.
			vCfg, err := adminClient.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketVersioning initial: %v", err)
			}
			if vCfg.Status != "" {
				t.Fatalf("initial Status = %q, want empty", vCfg.Status)
			}

			// Put an object before versioning is enabled (gets version_id="null").
			putPre, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("doc.txt"),
				Body:   strings.NewReader("v0-null"),
			})
			if err != nil {
				t.Fatalf("PutObject pre-versioning: %v", err)
			}
			if aws.ToString(putPre.VersionId) != "" {
				t.Fatalf("pre-versioning PutObject VersionId = %q, want omitted", aws.ToString(putPre.VersionId))
			}

			// 2. Enable versioning.
			if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
				Bucket: aws.String(bucket),
				VersioningConfiguration: &types.VersioningConfiguration{
					Status: types.BucketVersioningStatusEnabled,
				},
			}); err != nil {
				t.Fatalf("PutBucketVersioning Enabled: %v", err)
			}
			vCfg, err = adminClient.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketVersioning Enabled: %v", err)
			}
			if vCfg.Status != types.BucketVersioningStatusEnabled {
				t.Fatalf("Status = %q, want Enabled", vCfg.Status)
			}

			// 3. Upload v1 & v2 with distinct tags.
			putV1, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("doc.txt"),
				Body:    strings.NewReader("version-1-data"),
				Tagging: aws.String("ver=1"),
			})
			if err != nil {
				t.Fatalf("PutObject v1: %v", err)
			}
			v1ID := aws.ToString(putV1.VersionId)
			if v1ID == "" || v1ID == "null" {
				t.Fatalf("v1 VersionId = %q, want opaque non-null ID", v1ID)
			}

			putV2, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("doc.txt"),
				Body:    strings.NewReader("version-2-longer-data"),
				Tagging: aws.String("ver=2&env=prod"),
			})
			if err != nil {
				t.Fatalf("PutObject v2: %v", err)
			}
			v2ID := aws.ToString(putV2.VersionId)
			if v2ID == "" || v2ID == "null" || v2ID == v1ID {
				t.Fatalf("v2 VersionId = %q (v1=%q), want distinct opaque ID", v2ID, v1ID)
			}

			// Latest GetObject returns v2; explicit ?versionId= returns v1 and null!
			getLatest, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("doc.txt"),
			})
			if err != nil {
				t.Fatalf("GetObject latest: %v", err)
			}
			if got := string(readAllClose(t, getLatest.Body)); got != "version-2-longer-data" || aws.ToString(getLatest.VersionId) != v2ID {
				t.Fatalf("GetObject latest = (%q, ver=%q), want (version-2-longer-data, %q)", got, aws.ToString(getLatest.VersionId), v2ID)
			}

			getV1, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(v1ID),
			})
			if err != nil {
				t.Fatalf("GetObject v1: %v", err)
			}
			if got := string(readAllClose(t, getV1.Body)); got != "version-1-data" || aws.ToString(getV1.VersionId) != v1ID {
				t.Fatalf("GetObject v1 = (%q, ver=%q), want (version-1-data, %q)", got, aws.ToString(getV1.VersionId), v1ID)
			}

			getNull, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String("null"),
			})
			if err != nil {
				t.Fatalf("GetObject null: %v", err)
			}
			if got := string(readAllClose(t, getNull.Body)); got != "v0-null" || aws.ToString(getNull.VersionId) != "null" {
				t.Fatalf("GetObject null = (%q, ver=%q), want (v0-null, null)", got, aws.ToString(getNull.VersionId))
			}

			// Version-aware Object Tagging keeps v1 and v2 tags independent.
			tagsV1, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(v1ID),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging v1: %v", err)
			}
			assertTagSetEqual(t, tagsV1.TagSet, map[string]string{"ver": "1"})
			if aws.ToString(tagsV1.VersionId) != v1ID {
				t.Fatalf("GetObjectTagging v1 VersionId = %q, want %q", aws.ToString(tagsV1.VersionId), v1ID)
			}

			if _, err := adminClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(v1ID),
				Tagging:   &types.Tagging{TagSet: []types.Tag{{Key: aws.String("ver"), Value: aws.String("1-updated")}}},
			}); err != nil {
				t.Fatalf("PutObjectTagging v1: %v", err)
			}
			tagsV2, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(v2ID),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging v2: %v", err)
			}
			assertTagSetEqual(t, tagsV2.TagSet, map[string]string{"ver": "2", "env": "prod"})

			// 4. CopyObject from older version (?versionId=v1ID) & self-copy restoring v1!
			copyOut, err := adminClient.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("copied-from-v1.txt"),
				CopySource: aws.String(fmt.Sprintf("%s/doc.txt?versionId=%s", bucket, v1ID)),
			})
			if err != nil {
				t.Fatalf("CopyObject from v1: %v", err)
			}
			if aws.ToString(copyOut.CopySourceVersionId) != v1ID {
				t.Fatalf("CopySourceVersionId = %q, want %q", aws.ToString(copyOut.CopySourceVersionId), v1ID)
			}
			if aws.ToString(copyOut.VersionId) == "" || aws.ToString(copyOut.VersionId) == "null" {
				t.Fatalf("CopyObject VersionId = %q, want opaque ID", aws.ToString(copyOut.VersionId))
			}
			copiedGet, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copied-from-v1.txt"),
			})
			if err != nil {
				t.Fatalf("GetObject copied-from-v1: %v", err)
			}
			if got := string(readAllClose(t, copiedGet.Body)); got != "version-1-data" {
				t.Fatalf("copied-from-v1 body = %q, want version-1-data", got)
			}

			// UploadPartCopy from older version + CompleteMultipartUpload returns VersionId.
			mpuCreate, err := adminClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("mpu-copy.txt"),
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			upcOut, err := adminClient.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("mpu-copy.txt"),
				UploadId:   mpuCreate.UploadId,
				PartNumber: aws.Int32(1),
				CopySource: aws.String(fmt.Sprintf("%s/doc.txt?versionId=%s", bucket, v1ID)),
			})
			if err != nil {
				t.Fatalf("UploadPartCopy from v1: %v", err)
			}
			if aws.ToString(upcOut.CopySourceVersionId) != v1ID {
				t.Fatalf("UploadPartCopy CopySourceVersionId = %q, want %q", aws.ToString(upcOut.CopySourceVersionId), v1ID)
			}
			mpuComplete, err := adminClient.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("mpu-copy.txt"),
				UploadId: mpuCreate.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: upcOut.CopyPartResult.ETag}},
				},
			})
			if err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			if aws.ToString(mpuComplete.VersionId) == "" || aws.ToString(mpuComplete.VersionId) == "null" {
				t.Fatalf("CompleteMultipartUpload VersionId = %q, want opaque ID", aws.ToString(mpuComplete.VersionId))
			}

			// 5. Unversioned DeleteObject creates a delete marker.
			delMarkerOut, err := adminClient.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("doc.txt"),
			})
			if err != nil {
				t.Fatalf("DeleteObject (create marker): %v", err)
			}
			if !aws.ToBool(delMarkerOut.DeleteMarker) || aws.ToString(delMarkerOut.VersionId) == "" {
				t.Fatalf("DeleteObject marker = (DeleteMarker=%v, VersionId=%q), want (true, non-empty)", delMarkerOut.DeleteMarker, aws.ToString(delMarkerOut.VersionId))
			}
			dmID := aws.ToString(delMarkerOut.VersionId)

			// ListObjectsV2 hides doc.txt (current entry is delete marker) and noncurrent versions.
			lv2, err := adminClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("ListObjectsV2: %v", err)
			}
			for _, obj := range lv2.Contents {
				if aws.ToString(obj.Key) == "doc.txt" {
					t.Fatalf("ListObjectsV2 should hide key with latest delete marker: %+v", lv2.Contents)
				}
			}

			// Unversioned GET/HEAD on delete marker -> 404 NoSuchKey with x-amz-delete-marker: true & x-amz-version-id.
			_, err = adminClient.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt")})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")
			_, err = adminClient.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt")})
			assertS3Error(t, err, http.StatusNotFound, "")

			// Explicit ?versionId=<dmID> GET/HEAD/Tagging -> 405 MethodNotAllowed with x-amz-delete-marker: true.
			_, err = adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(dmID),
			})
			assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

			_, err = adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(dmID),
			})
			assertS3Error(t, err, http.StatusMethodNotAllowed, "")

			_, err = adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(dmID),
			})
			assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

			_, err = adminClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(dmID),
				Tagging:   &types.Tagging{TagSet: []types.Tag{{Key: aws.String("a"), Value: aws.String("b")}}},
			})
			assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

			// 6. ListObjectVersions (paginated, max-keys=2) returns newest-first per key!
			var allVersions []types.ObjectVersion
			var allMarkers []types.DeleteMarkerEntry
			var keyMarker, verMarker *string
			for {
				page, err := adminClient.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
					Bucket:          aws.String(bucket),
					Prefix:          aws.String("doc.txt"),
					KeyMarker:       keyMarker,
					VersionIdMarker: verMarker,
					MaxKeys:         aws.Int32(2),
				})
				if err != nil {
					t.Fatalf("ListObjectVersions: %v", err)
				}
				allVersions = append(allVersions, page.Versions...)
				allMarkers = append(allMarkers, page.DeleteMarkers...)
				if !aws.ToBool(page.IsTruncated) {
					break
				}
				keyMarker = page.NextKeyMarker
				verMarker = page.NextVersionIdMarker
			}
			if len(allMarkers) != 1 || aws.ToString(allMarkers[0].VersionId) != dmID || !aws.ToBool(allMarkers[0].IsLatest) {
				t.Fatalf("ListObjectVersions markers = %+v, want 1 latest marker %q", allMarkers, dmID)
			}
			if len(allVersions) != 3 ||
				aws.ToString(allVersions[0].VersionId) != v2ID ||
				aws.ToString(allVersions[1].VersionId) != v1ID ||
				aws.ToString(allVersions[2].VersionId) != "null" {
				t.Fatalf("ListObjectVersions order = %+v, want [%s, %s, null]", allVersions, v2ID, v1ID)
			}

			// 7. Control-Plane quota accounting: noncurrent versions count bytes+count; delete markers count 0 bytes + 1 count!
			// Objects in bucket right now:
			// - doc.txt: null(7B) + v1(14B) + v2(21B) + dm(0B) = 42B, 4 rows
			// - copied-from-v1.txt: 14B, 1 row
			// - mpu-copy.txt: 14B, 1 row
			// Total: 70 bytes, 6 objects.
			var bktResp struct {
				LogicalBytes int64 `json:"logical_bytes"`
				ObjectCount  int64 `json:"object_count"`
			}
			env.doControlJSON(http.MethodGet, "/snowy/api/v1/buckets/"+bucket, env.adminToken, nil, http.StatusOK, &bktResp)
			if bktResp.LogicalBytes != 70 || bktResp.ObjectCount != 6 {
				t.Fatalf("quota counters = (bytes=%d count=%d), want (70, 6)", bktResp.LogicalBytes, bktResp.ObjectCount)
			}

			// 8. Delete the delete marker permanently -> promotes v2 back to latest!
			delDM, err := adminClient.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String("doc.txt"),
				VersionId: aws.String(dmID),
			})
			if err != nil {
				t.Fatalf("DeleteObject(dmID): %v", err)
			}
			if !aws.ToBool(delDM.DeleteMarker) || aws.ToString(delDM.VersionId) != dmID {
				t.Fatalf("DeleteObject(dmID) resp = (%v, %q), want (true, %q)", delDM.DeleteMarker, aws.ToString(delDM.VersionId), dmID)
			}
			restoredV2, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("doc.txt"),
			})
			if err != nil {
				t.Fatalf("GetObject after deleting marker: %v", err)
			}
			if got := string(readAllClose(t, restoredV2.Body)); got != "version-2-longer-data" || aws.ToString(restoredV2.VersionId) != v2ID {
				t.Fatalf("restored latest = (%q, ver=%q), want (version-2-longer-data, %q)", got, aws.ToString(restoredV2.VersionId), v2ID)
			}

			// 9. DeleteObjects batch XML with explicit VersionId (v2) promotes v1 to latest!
			batchDel, err := adminClient.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: aws.String(bucket),
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{
						{Key: aws.String("doc.txt"), VersionId: aws.String(v2ID)},
						{Key: aws.String("copied-from-v1.txt")}, // unversioned -> inserts delete marker!
					},
				},
			})
			if err != nil {
				t.Fatalf("DeleteObjects batch: %v", err)
			}
			if len(batchDel.Errors) != 0 || len(batchDel.Deleted) != 2 {
				t.Fatalf("DeleteObjects result = (deleted=%+v, errs=%+v)", batchDel.Deleted, batchDel.Errors)
			}
			if aws.ToString(batchDel.Deleted[0].VersionId) != v2ID || aws.ToBool(batchDel.Deleted[0].DeleteMarker) {
				t.Fatalf("batch deleted[0] = %+v, want permanent delete of %q", batchDel.Deleted[0], v2ID)
			}
			if !aws.ToBool(batchDel.Deleted[1].DeleteMarker) || aws.ToString(batchDel.Deleted[1].DeleteMarkerVersionId) == "" {
				t.Fatalf("batch deleted[1] = %+v, want delete marker created", batchDel.Deleted[1])
			}
			promotedV1, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("doc.txt"),
			})
			if err != nil {
				t.Fatalf("GetObject after deleting v2: %v", err)
			}
			if got := string(readAllClose(t, promotedV1.Body)); got != "version-1-data" || aws.ToString(promotedV1.VersionId) != v1ID {
				t.Fatalf("promoted v1 = (%q, ver=%q), want (version-1-data, %q)", got, aws.ToString(promotedV1.VersionId), v1ID)
			}

			// 10. RenameObject rejected on Enabled bucket with 400 InvalidBucketState.
			_, err = adminClient.RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("renamed.txt"),
				RenameSource: aws.String("doc.txt"),
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

			// 11. Suspend versioning: new PutObject writes "null" replacing prior "null", preserving v1; RenameObject still 400 InvalidBucketState!
			if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
				Bucket: aws.String(bucket),
				VersioningConfiguration: &types.VersioningConfiguration{
					Status: types.BucketVersioningStatusSuspended,
				},
			}); err != nil {
				t.Fatalf("PutBucketVersioning Suspended: %v", err)
			}
			vCfg, err = adminClient.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
				Bucket: aws.String(bucket),
			})
			if err != nil || vCfg.Status != types.BucketVersioningStatusSuspended {
				t.Fatalf("GetBucketVersioning Suspended = (%+v, %v)", vCfg, err)
			}

			putSusp, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("doc.txt"),
				Body:   strings.NewReader("suspended-null-v2"),
			})
			if err != nil {
				t.Fatalf("PutObject while Suspended: %v", err)
			}
			if aws.ToString(putSusp.VersionId) != "" {
				t.Fatalf("Suspended PutObject VersionId = %q, want omitted", aws.ToString(putSusp.VersionId))
			}

			getSusp, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("doc.txt"),
			})
			if err != nil {
				t.Fatalf("GetObject after Suspended put: %v", err)
			}
			if got := string(readAllClose(t, getSusp.Body)); got != "suspended-null-v2" || aws.ToString(getSusp.VersionId) != "null" {
				t.Fatalf("Suspended latest = (%q, ver=%q), want (suspended-null-v2, null)", got, aws.ToString(getSusp.VersionId))
			}

			_, err = adminClient.RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("renamed-susp.txt"),
				RenameSource: aws.String("doc.txt"),
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

			// 12. Non-force DeleteBucket fails with 409 BucketNotEmpty; Control-Plane DELETE ?force=true purges ALL versions & markers!
			_, err = adminClient.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusConflict, "BucketNotEmpty")

			env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+bucket+"?force=true", env.adminToken, nil, http.StatusNoContent, nil)

			_, err = adminClient.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
			assertS3Error(t, err, http.StatusNotFound, "")
		})
	}
}

func TestS3VersioningFiletreeRejectedAndPostAndRBAC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withAllowMemberBucketCreate(true))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	// 1. filetree bucket rejects PutBucketVersioning with 400 InvalidBucketState.
	const ftBucket = "ver-ft-rejected"
	env.createBucketCP(env.adminToken, ftBucket, storage.StorageFiletree)
	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(ftBucket),
		Key:    aws.String("plain.txt"),
		Body:   strings.NewReader("posix-only"),
	}); err != nil {
		t.Fatalf("PutObject filetree: %v", err)
	}

	_, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(ftBucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	// ListObjectVersions on filetree returns current objects with VersionId="null".
	ftVers, err := adminClient.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
		Bucket: aws.String(ftBucket),
	})
	if err != nil {
		t.Fatalf("ListObjectVersions filetree: %v", err)
	}
	if len(ftVers.Versions) != 1 || aws.ToString(ftVers.Versions[0].VersionId) != "null" || !aws.ToBool(ftVers.Versions[0].IsLatest) {
		t.Fatalf("filetree ListObjectVersions = %+v", ftVers.Versions)
	}

	// 2. PutBucketVersioning RBAC: owner & admin allowed; non-owner (even with manage grant) denied 403!
	env.createUser("ver-owner", "human", "member", "owner-pass-12345")
	env.createUser("ver-collab", "human", "member", "collab-pass-12345")
	ownerTok := env.login("ver-owner", "owner-pass-12345")
	collabTok := env.login("ver-collab", "collab-pass-12345")
	ownerKey := env.createKey(ownerTok, map[string]any{"name": "owner-key", "grants": "inherit"})
	collabKey := env.createKey(collabTok, map[string]any{"name": "collab-key", "grants": "inherit"})
	ownerClient := env.s3Client(ownerKey)
	collabClient := env.s3Client(collabKey)

	const rbacBucket = "ver-rbac-bkt"
	env.createBucketCP(ownerTok, rbacBucket, storage.StorageCAS)
	env.upsertBucketGrant(ownerTok, rbacBucket, "ver-collab", []string{"read", "write", "delete", "list", "manage"})

	_, err = collabClient.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
		Bucket: aws.String(rbacBucket),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	_, err = collabClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(rbacBucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	if _, err := ownerClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(rbacBucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	}); err != nil {
		t.Fatalf("owner PutBucketVersioning: %v", err)
	}

	// 3. Browser POST on Enabled bucket returns x-amz-version-id response header!
	now := time.Now().UTC()
	dateScope := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	credentialStr := fmt.Sprintf("%s/%s/%s/s3/aws4_request", ownerKey.AccessKeyID, dateScope, testRegion)
	policy := map[string]any{
		"expiration": now.Add(15 * time.Minute).Format(time.RFC3339),
		"conditions": []any{
			map[string]string{"bucket": rbacBucket},
			map[string]string{"key": "post-ver.txt"},
			map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
			map[string]string{"x-amz-credential": credentialStr},
			map[string]string{"x-amz-date": amzDate},
			map[string]string{"success_action_status": "201"},
		},
	}
	policyB64, sig := signPostPolicy(t, policy, testRegion, dateScope, ownerKey.SecretAccessKey)
	formBody, formCT := buildMultipartForm(t, []multipartField{
		{name: "key", body: []byte("post-ver.txt")},
		{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
		{name: "X-Amz-Credential", body: []byte(credentialStr)},
		{name: "X-Amz-Date", body: []byte(amzDate)},
		{name: "policy", body: []byte(policyB64)},
		{name: "X-Amz-Signature", body: []byte(sig)},
		{name: "success_action_status", body: []byte("201")},
		{name: "file", filename: "post-ver.txt", body: bytes.Repeat([]byte("z"), 12)},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+rbacBucket, formBody)
	if err != nil {
		t.Fatalf("new POST req: %v", err)
	}
	req.Header.Set("Content-Type", formCT)
	resp, err := env.httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST upload: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status = %d, want 201", resp.StatusCode)
	}
	postVerID := resp.Header.Get("x-amz-version-id")
	if postVerID == "" || postVerID == "null" {
		t.Fatalf("POST x-amz-version-id = %q, want opaque version ID", postVerID)
	}

	// 4. Anonymous caller on a public versioned bucket:
	// - GET /{bucket}?versions -> 403 AccessDenied
	// - GET/HEAD /{bucket}/{key}?versionId=... -> 403 AccessDenied
	// - Unversioned GET/HEAD /{bucket}/{key} -> 200 OK (current object only)
	const pubVerBucket = "ver-public-anon"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":             pubVerBucket,
		"storage_type":     string(storage.StorageCAS),
		"anonymous_access": "public",
	}, http.StatusCreated, nil)
	if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(pubVerBucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	}); err != nil {
		t.Fatalf("PutBucketVersioning pubVerBucket: %v", err)
	}
	pubV1, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(pubVerBucket),
		Key:    aws.String("pub.txt"),
		Body:   strings.NewReader("old-secret-v1"),
	})
	if err != nil {
		t.Fatalf("PutObject pubV1: %v", err)
	}
	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(pubVerBucket),
		Key:    aws.String("pub.txt"),
		Body:   strings.NewReader("current-public-v2"),
	}); err != nil {
		t.Fatalf("PutObject pubV2: %v", err)
	}

	anonDeniedURLs := []struct {
		method string
		url    string
	}{
		{http.MethodGet, env.baseURL + "/" + pubVerBucket + "?versions"},
		{http.MethodGet, env.baseURL + "/" + pubVerBucket + "/pub.txt?versionId=" + aws.ToString(pubV1.VersionId)},
		{http.MethodHead, env.baseURL + "/" + pubVerBucket + "/pub.txt?versionId=" + aws.ToString(pubV1.VersionId)},
	}
	for _, tc := range anonDeniedURLs {
		r, reqErr := http.NewRequestWithContext(ctx, tc.method, tc.url, nil)
		if reqErr != nil {
			t.Fatalf("new anon req %s %s: %v", tc.method, tc.url, reqErr)
		}
		anonResp, doErr := env.httpClient.Do(r)
		if doErr != nil {
			t.Fatalf("anon %s %s: %v", tc.method, tc.url, doErr)
		}
		_ = readAllClose(t, anonResp.Body)
		_ = anonResp.Body.Close()
		if anonResp.StatusCode != http.StatusForbidden {
			t.Fatalf("anon %s %s status = %d, want 403", tc.method, tc.url, anonResp.StatusCode)
		}
	}

	for _, method := range []string{http.MethodHead, http.MethodGet} {
		r, reqErr := http.NewRequestWithContext(ctx, method, env.baseURL+"/"+pubVerBucket+"/pub.txt", nil)
		if reqErr != nil {
			t.Fatalf("new anon current %s: %v", method, reqErr)
		}
		anonResp, doErr := env.httpClient.Do(r)
		if doErr != nil {
			t.Fatalf("anon current %s: %v", method, doErr)
		}
		body := readAllClose(t, anonResp.Body)
		_ = anonResp.Body.Close()
		if anonResp.StatusCode != http.StatusOK {
			t.Fatalf("anon current %s status = %d, want 200", method, anonResp.StatusCode)
		}
		if method == http.MethodGet && string(body) != "current-public-v2" {
			t.Fatalf("anon current GET body = %q, want current-public-v2", string(body))
		}
	}

	// 5. ListObjectVersions raw XML interleaves <Version> and <DeleteMarker> in exact (Key ASC, newest-first) order.
	const orderBucket = "ver-xml-order"
	env.createBucketCP(env.adminToken, orderBucket, storage.StorageCAS)
	if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(orderBucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	}); err != nil {
		t.Fatalf("PutBucketVersioning orderBucket: %v", err)
	}
	ordV1, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(orderBucket),
		Key:    aws.String("seq.txt"),
		Body:   strings.NewReader("one"),
	})
	if err != nil {
		t.Fatalf("PutObject ordV1: %v", err)
	}
	ordDM, err := adminClient.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(orderBucket),
		Key:    aws.String("seq.txt"),
	})
	if err != nil {
		t.Fatalf("DeleteObject ordDM: %v", err)
	}
	ordV2, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(orderBucket),
		Key:    aws.String("seq.txt"),
		Body:   strings.NewReader("two"),
	})
	if err != nil {
		t.Fatalf("PutObject ordV2: %v", err)
	}

	var capturedRawXML string
	captureRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		resp, rtErr := env.httpClient.Transport.RoundTrip(r)
		if rtErr != nil {
			return nil, rtErr
		}
		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		capturedRawXML = string(raw)
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return resp, nil
	})
	if _, err := env.s3ClientWithTransport(env.adminKey, captureRT).ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
		Bucket: aws.String(orderBucket),
	}); err != nil {
		t.Fatalf("ListObjectVersions raw XML capture: %v", err)
	}
	idxV2 := strings.Index(capturedRawXML, "<VersionId>"+aws.ToString(ordV2.VersionId)+"</VersionId>")
	idxDM := strings.Index(capturedRawXML, "<DeleteMarker><Key>seq.txt</Key><VersionId>"+aws.ToString(ordDM.VersionId)+"</VersionId>")
	idxV1 := strings.Index(capturedRawXML, "<VersionId>"+aws.ToString(ordV1.VersionId)+"</VersionId>")
	if idxV2 < 0 || idxDM < 0 || idxV1 < 0 || idxV2 >= idxDM || idxDM >= idxV1 {
		t.Fatalf("ListObjectVersions raw XML not interleaved (v2 < dm < v1): idx=(%d,%d,%d)\n%s", idxV2, idxDM, idxV1, capturedRawXML)
	}

	// 6. Control-Plane DELETE ?force=true purges >1000 versions of the SAME key across multiple pages.
	const bigVerBucket = "ver-force-many"
	env.createBucketCP(env.adminToken, bigVerBucket, storage.StorageMemory)
	if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(bigVerBucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	}); err != nil {
		t.Fatalf("PutBucketVersioning bigVerBucket: %v", err)
	}
	appCtx := env.srv.App.Context(ctx)
	svc := services.From(appCtx)
	for i := range 1005 {
		if _, err := svc.Store.PutObject(appCtx, storage.PutObjectInput{
			Bucket:        bigVerBucket,
			Key:           "hot-key.txt",
			ContentLength: 1,
			Body:          strings.NewReader("x"),
		}); err != nil {
			t.Fatalf("PutObject hot-key version %d: %v", i, err)
		}
	}
	env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+bigVerBucket+"?force=true", env.adminToken, nil, http.StatusNoContent, nil)
	_, err = adminClient.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bigVerBucket)})
	assertS3Error(t, err, http.StatusNotFound, "")
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestS3BucketVersioningMfaDeleteHandling(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	const bucket = "ver-mfadelete-bkt"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)

	// <MfaDelete>Disabled</MfaDelete> with Enabled succeeds.
	if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status:    types.BucketVersioningStatusEnabled,
			MFADelete: types.MFADeleteDisabled,
		},
	}); err != nil {
		t.Fatalf("PutBucketVersioning Enabled+MfaDelete=Disabled: %v", err)
	}
	vCfg, err := adminClient.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
		Bucket: aws.String(bucket),
	})
	if err != nil {
		t.Fatalf("GetBucketVersioning after Enabled: %v", err)
	}
	if vCfg.Status != types.BucketVersioningStatusEnabled {
		t.Fatalf("Status = %q, want Enabled", vCfg.Status)
	}

	// <MfaDelete>Disabled</MfaDelete> with Suspended succeeds.
	if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status:    types.BucketVersioningStatusSuspended,
			MFADelete: types.MFADeleteDisabled,
		},
	}); err != nil {
		t.Fatalf("PutBucketVersioning Suspended+MfaDelete=Disabled: %v", err)
	}
	vCfg, err = adminClient.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
		Bucket: aws.String(bucket),
	})
	if err != nil {
		t.Fatalf("GetBucketVersioning after Suspended: %v", err)
	}
	if vCfg.Status != types.BucketVersioningStatusSuspended {
		t.Fatalf("Status = %q, want Suspended", vCfg.Status)
	}

	// <MfaDelete>Enabled</MfaDelete> is still rejected with 501 NotImplemented.
	_, err = adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status:    types.BucketVersioningStatusEnabled,
			MFADelete: types.MFADeleteEnabled,
		},
	})
	assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")
}
