package integration_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/services"
)

func TestS3ObjectVersioningCASAndMemory(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	adminClient := env.s3Client(env.adminKey)

	forEachBackend(t, []storage.StorageType{storage.StorageCAS, storage.StorageMemory}, func(t *testing.T, kind storage.StorageType) {
		bucket := fmt.Sprintf("ver-bkt-%s", kind)
		env.createBucketCP(env.adminToken, bucket, kind)
		h := newS3Helper(t, adminClient)

		v1ID, v2ID := verifyVersionedPutGetAndTags(t, h, bucket)
		verifyVersionedCopyAndMultipart(t, h, bucket, v1ID)
		dmID := verifyVersionedDeleteMarkerAndListVersions(t, env, h, bucket, v1ID, v2ID)
		verifyVersionedSuspendAndBatchDelete(t, env, h, bucket, v1ID, v2ID, dmID)
	})
}

func verifyVersionedPutGetAndTags(t *testing.T, h *s3Helper, bucket string) (v1ID, v2ID string) {
	t.Helper()

	vCfg, err := h.client.GetBucketVersioning(h.ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(bucket)})
	if err != nil || vCfg.Status != "" {
		t.Fatalf("GetBucketVersioning initial = (%+v, %v), want empty", vCfg, err)
	}

	// Pre-versioning object gets version_id="null" (omitted on response).
	if putPre := h.mustPut(bucket, "doc.txt", []byte("v0-null")); aws.ToString(putPre.VersionId) != "" {
		t.Fatalf("pre-versioning VersionId = %q, want omitted", aws.ToString(putPre.VersionId))
	}

	h.mustEnableVersioning(bucket)
	vCfg, err = h.client.GetBucketVersioning(h.ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(bucket)})
	if err != nil || vCfg.Status != types.BucketVersioningStatusEnabled {
		t.Fatalf("GetBucketVersioning Enabled = (%+v, %v)", vCfg, err)
	}

	putV1 := h.mustPut(bucket, "doc.txt", []byte("version-1-data"), func(in *s3.PutObjectInput) { in.Tagging = aws.String("ver=1") })
	v1ID = aws.ToString(putV1.VersionId)
	putV2 := h.mustPut(bucket, "doc.txt", []byte("version-2-longer-data"), func(in *s3.PutObjectInput) { in.Tagging = aws.String("ver=2&env=prod") })
	v2ID = aws.ToString(putV2.VersionId)
	if v1ID == "" || v1ID == "null" || v2ID == "" || v2ID == "null" || v2ID == v1ID {
		t.Fatalf("unexpected version IDs v1=%q v2=%q", v1ID, v2ID)
	}

	for _, tc := range []struct{ reqVer, wantVer, wantBody string }{
		{"", v2ID, "version-2-longer-data"},
		{v1ID, v1ID, "version-1-data"},
		{"null", "null", "v0-null"},
	} {
		out, body := h.mustGet(bucket, "doc.txt", func(in *s3.GetObjectInput) {
			if tc.reqVer != "" {
				in.VersionId = aws.String(tc.reqVer)
			}
		})
		if string(body) != tc.wantBody || aws.ToString(out.VersionId) != tc.wantVer {
			t.Fatalf("GetObject(ver=%q) = (%q, %q), want (%q, %q)", tc.reqVer, string(body), aws.ToString(out.VersionId), tc.wantBody, tc.wantVer)
		}
	}

	// Version-aware tagging keeps v1 and v2 tags independent.
	tagsV1, err := h.client.GetObjectTagging(h.ctx, &s3.GetObjectTaggingInput{
		Bucket: aws.String(bucket), Key: aws.String("doc.txt"), VersionId: aws.String(v1ID),
	})
	if err != nil || aws.ToString(tagsV1.VersionId) != v1ID {
		t.Fatalf("GetObjectTagging v1 = (%+v, %v)", tagsV1, err)
	}
	assertTagSetEqual(t, tagsV1.TagSet, map[string]string{"ver": "1"})

	if _, err := h.client.PutObjectTagging(h.ctx, &s3.PutObjectTaggingInput{
		Bucket: aws.String(bucket), Key: aws.String("doc.txt"), VersionId: aws.String(v1ID),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("ver"), Value: aws.String("1-updated")}}},
	}); err != nil {
		t.Fatalf("PutObjectTagging v1: %v", err)
	}
	tagsV2, err := h.client.GetObjectTagging(h.ctx, &s3.GetObjectTaggingInput{
		Bucket: aws.String(bucket), Key: aws.String("doc.txt"), VersionId: aws.String(v2ID),
	})
	if err != nil {
		t.Fatalf("GetObjectTagging v2: %v", err)
	}
	assertTagSetEqual(t, tagsV2.TagSet, map[string]string{"ver": "2", "env": "prod"})
	return v1ID, v2ID
}

func verifyVersionedCopyAndMultipart(t *testing.T, h *s3Helper, bucket, v1ID string) {
	t.Helper()

	copyOut := h.mustCopy(bucket, "copied-from-v1.txt", fmt.Sprintf("%s/doc.txt?versionId=%s", bucket, v1ID))
	if aws.ToString(copyOut.CopySourceVersionId) != v1ID || aws.ToString(copyOut.VersionId) == "" || aws.ToString(copyOut.VersionId) == "null" {
		t.Fatalf("CopyObject from v1 = (%+v)", copyOut)
	}
	if got := string(h.mustGetBytes(bucket, "copied-from-v1.txt")); got != "version-1-data" {
		t.Fatalf("copied-from-v1 body = %q", got)
	}

	mpuCreate, err := h.client.CreateMultipartUpload(h.ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("mpu-copy.txt"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	upcOut, err := h.client.UploadPartCopy(h.ctx, &s3.UploadPartCopyInput{
		Bucket: aws.String(bucket), Key: aws.String("mpu-copy.txt"), UploadId: mpuCreate.UploadId,
		PartNumber: aws.Int32(1), CopySource: aws.String(fmt.Sprintf("%s/doc.txt?versionId=%s", bucket, v1ID)),
	})
	if err != nil || aws.ToString(upcOut.CopySourceVersionId) != v1ID {
		t.Fatalf("UploadPartCopy from v1 = (%+v, %v)", upcOut, err)
	}
	mpuComp, err := h.client.CompleteMultipartUpload(h.ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("mpu-copy.txt"), UploadId: mpuCreate.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: upcOut.CopyPartResult.ETag}}},
	})
	if err != nil || aws.ToString(mpuComp.VersionId) == "" || aws.ToString(mpuComp.VersionId) == "null" {
		t.Fatalf("CompleteMultipartUpload = (%+v, %v)", mpuComp, err)
	}
}

func verifyVersionedDeleteMarkerAndListVersions(t *testing.T, env *testEnv, h *s3Helper, bucket, v1ID, v2ID string) string {
	t.Helper()

	delMarker := h.mustDelete(bucket, "doc.txt")
	dmID := aws.ToString(delMarker.VersionId)
	if !aws.ToBool(delMarker.DeleteMarker) || dmID == "" {
		t.Fatalf("expected delete marker, got %+v", delMarker)
	}
	if slices.Contains(h.mustListV2Keys(bucket), "doc.txt") {
		t.Fatal("ListObjectsV2 should hide key with latest delete marker")
	}

	// Unversioned GET/HEAD -> 404; explicit delete marker versionId -> 405.
	_, err := h.client.GetObject(h.ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt")})
	assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")
	h.assertNotFound(bucket, "doc.txt")

	_, err = h.client.GetObject(h.ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt"), VersionId: aws.String(dmID)})
	assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")
	_, err = h.client.HeadObject(h.ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt"), VersionId: aws.String(dmID)})
	assertS3Error(t, err, http.StatusMethodNotAllowed, "")
	_, err = h.client.GetObjectTagging(h.ctx, &s3.GetObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("doc.txt"), VersionId: aws.String(dmID)})
	assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")
	_, err = h.client.PutObjectTagging(h.ctx, &s3.PutObjectTaggingInput{
		Bucket: aws.String(bucket), Key: aws.String("doc.txt"), VersionId: aws.String(dmID),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("a"), Value: aws.String("b")}}},
	})
	assertS3Error(t, err, http.StatusMethodNotAllowed, "MethodNotAllowed")

	// Paginated ListObjectVersions returns newest-first per key.
	allVersions, allMarkers := collectAllObjectVersions(t, h, bucket, "doc.txt", 2)
	if len(allMarkers) != 1 || aws.ToString(allMarkers[0].VersionId) != dmID || !aws.ToBool(allMarkers[0].IsLatest) {
		t.Fatalf("ListObjectVersions markers = %+v", allMarkers)
	}
	if len(allVersions) != 3 || aws.ToString(allVersions[0].VersionId) != v2ID ||
		aws.ToString(allVersions[1].VersionId) != v1ID || aws.ToString(allVersions[2].VersionId) != "null" {
		t.Fatalf("ListObjectVersions order = %+v", allVersions)
	}

	// Control-Plane quota: doc.txt(7+14+21+0=42B, 4 rows) + copied-from-v1(14B, 1) + mpu-copy(14B, 1) = 70B, 6 rows.
	var bktResp struct {
		LogicalBytes int64 `json:"logical_bytes"`
		ObjectCount  int64 `json:"object_count"`
	}
	env.doControlJSON(http.MethodGet, "/snowy/api/v1/buckets/"+bucket, env.adminToken, nil, http.StatusOK, &bktResp)
	if bktResp.LogicalBytes != 70 || bktResp.ObjectCount != 6 {
		t.Fatalf("quota counters = (%d, %d), want (70, 6)", bktResp.LogicalBytes, bktResp.ObjectCount)
	}
	return dmID
}

func collectAllObjectVersions(t *testing.T, h *s3Helper, bucket, prefix string, maxKeys int32) ([]types.ObjectVersion, []types.DeleteMarkerEntry) {
	t.Helper()
	var versions []types.ObjectVersion
	var markers []types.DeleteMarkerEntry
	var keyMarker, verMarker *string
	for {
		page := h.mustListVersions(bucket, func(in *s3.ListObjectVersionsInput) {
			in.Prefix = aws.String(prefix)
			in.KeyMarker = keyMarker
			in.VersionIdMarker = verMarker
			in.MaxKeys = aws.Int32(maxKeys)
		})
		versions = append(versions, page.Versions...)
		markers = append(markers, page.DeleteMarkers...)
		if !aws.ToBool(page.IsTruncated) {
			return versions, markers
		}
		keyMarker, verMarker = page.NextKeyMarker, page.NextVersionIdMarker
	}
}

func verifyVersionedSuspendAndBatchDelete(t *testing.T, env *testEnv, h *s3Helper, bucket, v1ID, v2ID, dmID string) {
	t.Helper()

	// Delete delete marker -> promotes v2 back to latest.
	delDM := h.mustDelete(bucket, "doc.txt", func(in *s3.DeleteObjectInput) { in.VersionId = aws.String(dmID) })
	if !aws.ToBool(delDM.DeleteMarker) || aws.ToString(delDM.VersionId) != dmID {
		t.Fatalf("DeleteObject(dmID) = %+v", delDM)
	}
	restored, body := h.mustGet(bucket, "doc.txt")
	if string(body) != "version-2-longer-data" || aws.ToString(restored.VersionId) != v2ID {
		t.Fatalf("restored latest = (%q, %q)", string(body), aws.ToString(restored.VersionId))
	}

	// DeleteObjects batch with explicit VersionId (v2) promotes v1; unversioned key gets delete marker.
	batchDel, err := h.client.DeleteObjects(h.ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("doc.txt"), VersionId: aws.String(v2ID)},
			{Key: aws.String("copied-from-v1.txt")},
		}},
	})
	if err != nil || len(batchDel.Errors) != 0 || len(batchDel.Deleted) != 2 ||
		aws.ToString(batchDel.Deleted[0].VersionId) != v2ID || aws.ToBool(batchDel.Deleted[0].DeleteMarker) ||
		!aws.ToBool(batchDel.Deleted[1].DeleteMarker) || aws.ToString(batchDel.Deleted[1].DeleteMarkerVersionId) == "" {
		t.Fatalf("DeleteObjects batch = (%+v, %v)", batchDel, err)
	}
	promoted, pBody := h.mustGet(bucket, "doc.txt")
	if string(pBody) != "version-1-data" || aws.ToString(promoted.VersionId) != v1ID {
		t.Fatalf("promoted v1 = (%q, %q)", string(pBody), aws.ToString(promoted.VersionId))
	}

	// RenameObject rejected on Enabled & Suspended buckets.
	_, err = h.client.RenameObject(h.ctx, &s3.RenameObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("renamed.txt"), RenameSource: aws.String("doc.txt"),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	if _, err := h.client.PutBucketVersioning(h.ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusSuspended},
	}); err != nil {
		t.Fatalf("PutBucketVersioning Suspended: %v", err)
	}
	if putSusp := h.mustPut(bucket, "doc.txt", []byte("suspended-null-v2")); aws.ToString(putSusp.VersionId) != "" {
		t.Fatalf("Suspended PutObject VersionId = %q, want omitted", aws.ToString(putSusp.VersionId))
	}
	getSusp, sBody := h.mustGet(bucket, "doc.txt")
	if string(sBody) != "suspended-null-v2" || aws.ToString(getSusp.VersionId) != "null" {
		t.Fatalf("Suspended latest = (%q, %q)", string(sBody), aws.ToString(getSusp.VersionId))
	}
	_, err = h.client.RenameObject(h.ctx, &s3.RenameObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("renamed-susp.txt"), RenameSource: aws.String("doc.txt"),
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	// Non-force DeleteBucket fails 409; Control-Plane DELETE ?force=true purges all versions & markers.
	_, err = h.client.DeleteBucket(h.ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusConflict, "BucketNotEmpty")
	env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+bucket+"?force=true", env.adminToken, nil, http.StatusNoContent, nil)
	_, err = h.client.HeadBucket(h.ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
	assertS3Error(t, err, http.StatusNotFound, "")
}

func TestS3VersioningFiletreeRejectedAndPostAndRBAC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withConfig(func(c *server.Config) {
		c.Security.AllowMemberBucketCreate = true
	}))
	adminH := env.s3(env.s3Client(env.adminKey))

	verifyFiletreeVersioningRejected(t, env, adminH)
	verifyVersionedBrowserPostAndRBAC(t, env)
	verifyVersionedAnonymousAndXMLInterleavingAndForcePurge(t, env, adminH)
}

func verifyFiletreeVersioningRejected(t *testing.T, env *testEnv, adminH *s3Helper) {
	t.Helper()
	const ftBucket = "ver-ft-rejected"
	env.createBucketCP(env.adminToken, ftBucket, storage.StorageFiletree)
	adminH.mustPut(ftBucket, "plain.txt", []byte("posix-only"))

	_, err := adminH.client.PutBucketVersioning(adminH.ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(ftBucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	})
	assertS3Error(t, err, http.StatusBadRequest, "InvalidBucketState")

	ftVers := adminH.mustListVersions(ftBucket)
	if len(ftVers.Versions) != 1 || aws.ToString(ftVers.Versions[0].VersionId) != "null" || !aws.ToBool(ftVers.Versions[0].IsLatest) {
		t.Fatalf("filetree ListObjectVersions = %+v", ftVers.Versions)
	}
}

func verifyVersionedBrowserPostAndRBAC(t *testing.T, env *testEnv) {
	t.Helper()
	owner := env.createMember("ver-owner", "member", "inherit")
	collab := env.createMember("ver-collab", "member", "inherit")

	const rbacBucket = "ver-rbac-bkt"
	env.createBucketCP(owner.Token, rbacBucket, storage.StorageCAS)
	env.upsertBucketGrant(owner.Token, rbacBucket, "ver-collab", []string{"read", "write", "delete", "list", "manage"})

	_, err := collab.Client.GetBucketVersioning(t.Context(), &s3.GetBucketVersioningInput{Bucket: aws.String(rbacBucket)})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = collab.Client.PutBucketVersioning(t.Context(), &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(rbacBucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	newS3Helper(t, owner.Client).mustEnableVersioning(rbacBucket)

	postResp, postBody := env.doBrowserPost(owner.Cred, rbacBucket, "post-ver.txt", bytes.Repeat([]byte("z"), 12), browserPostOptions{
		Fields: map[string]string{"success_action_status": "201"},
	})
	if postResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status = %d, want 201 (%s)", postResp.StatusCode, string(postBody))
	}
	if vid := postResp.Header.Get("x-amz-version-id"); vid == "" || vid == "null" {
		t.Fatalf("POST x-amz-version-id = %q, want opaque version ID", vid)
	}
}

func verifyVersionedAnonymousAndXMLInterleavingAndForcePurge(t *testing.T, env *testEnv, adminH *s3Helper) {
	t.Helper()

	// Anonymous caller on public versioned bucket: ?versions and ?versionId= denied 403; current GET/HEAD 200.
	const pubBucket = "ver-public-anon"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name": pubBucket, "storage_type": "cas", "anonymous_access": "public",
	}, http.StatusCreated, nil)
	adminH.mustEnableVersioning(pubBucket)
	pubV1 := adminH.mustPut(pubBucket, "pub.txt", []byte("old-secret-v1"))
	adminH.mustPut(pubBucket, "pub.txt", []byte("current-public-v2"))

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/" + pubBucket + "?versions"},
		{http.MethodGet, "/" + pubBucket + "/pub.txt?versionId=" + aws.ToString(pubV1.VersionId)},
		{http.MethodHead, "/" + pubBucket + "/pub.txt?versionId=" + aws.ToString(pubV1.VersionId)},
	} {
		if resp, _ := env.doRawHTTP(tc.method, tc.path, nil, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("anon %s %s = %d, want 403", tc.method, tc.path, resp.StatusCode)
		}
	}
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		resp, body := env.doRawHTTP(method, "/"+pubBucket+"/pub.txt", nil, nil)
		if resp.StatusCode != http.StatusOK || (method == http.MethodGet && string(body) != "current-public-v2") {
			t.Fatalf("anon current %s = (%d, %q)", method, resp.StatusCode, string(body))
		}
	}

	// ListObjectVersions raw XML interleaves <Version> and <DeleteMarker> newest-first.
	const orderBucket = "ver-xml-order"
	env.createBucketCP(env.adminToken, orderBucket, storage.StorageCAS)
	adminH.mustEnableVersioning(orderBucket)
	ordV1 := adminH.mustPut(orderBucket, "seq.txt", []byte("one"))
	ordDM := adminH.mustDelete(orderBucket, "seq.txt")
	ordV2 := adminH.mustPut(orderBucket, "seq.txt", []byte("two"))

	var rawXML string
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
		rawXML = string(raw)
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return resp, nil
	})
	if _, err := env.s3ClientWithTransport(env.adminKey, captureRT).ListObjectVersions(adminH.ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(orderBucket)}); err != nil {
		t.Fatalf("ListObjectVersions raw XML: %v", err)
	}
	idxV2 := strings.Index(rawXML, "<VersionId>"+aws.ToString(ordV2.VersionId)+"</VersionId>")
	idxDM := strings.Index(rawXML, "<DeleteMarker><Key>seq.txt</Key><VersionId>"+aws.ToString(ordDM.VersionId)+"</VersionId>")
	idxV1 := strings.Index(rawXML, "<VersionId>"+aws.ToString(ordV1.VersionId)+"</VersionId>")
	if idxV2 < 0 || idxDM < 0 || idxV1 < 0 || idxV2 >= idxDM || idxDM >= idxV1 {
		t.Fatalf("ListObjectVersions XML not interleaved (v2 < dm < v1): idx=(%d,%d,%d)", idxV2, idxDM, idxV1)
	}

	// Force-delete purges >1000 versions across multiple pages.
	const bigBucket = "ver-force-many"
	env.createBucketCP(env.adminToken, bigBucket, storage.StorageMemory)
	adminH.mustEnableVersioning(bigBucket)
	appCtx := env.srv.App.Context(t.Context())
	svc := services.From(appCtx)
	for i := range 1005 {
		if _, err := svc.Store.PutObject(appCtx, storage.PutObjectInput{
			Bucket: bigBucket, Key: "hot-key.txt", ContentLength: 1, Body: strings.NewReader("x"),
		}); err != nil {
			t.Fatalf("PutObject hot-key %d: %v", i, err)
		}
	}
	env.doControlJSON(http.MethodDelete, "/snowy/api/v1/buckets/"+bigBucket+"?force=true", env.adminToken, nil, http.StatusNoContent, nil)
	_, err := adminH.client.HeadBucket(adminH.ctx, &s3.HeadBucketInput{Bucket: aws.String(bigBucket)})
	assertS3Error(t, err, http.StatusNotFound, "")
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestS3BucketVersioningMfaDeleteHandling(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := t.Context()
	adminClient := env.s3Client(env.adminKey)

	const bucket = "ver-mfadelete-bkt"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)

	for _, status := range []types.BucketVersioningStatus{types.BucketVersioningStatusEnabled, types.BucketVersioningStatusSuspended} {
		if _, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
			Bucket:                  aws.String(bucket),
			VersioningConfiguration: &types.VersioningConfiguration{Status: status, MFADelete: types.MFADeleteDisabled},
		}); err != nil {
			t.Fatalf("PutBucketVersioning(%s, MfaDelete=Disabled): %v", status, err)
		}
		vCfg, err := adminClient.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(bucket)})
		if err != nil || vCfg.Status != status {
			t.Fatalf("GetBucketVersioning = (%+v, %v), want %s", vCfg, err, status)
		}
	}

	_, err := adminClient.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled, MFADelete: types.MFADeleteEnabled},
	})
	assertS3Error(t, err, http.StatusNotImplemented, "NotImplemented")
}
