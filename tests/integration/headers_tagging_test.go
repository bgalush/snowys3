package integration_test

import (
	"bytes"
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

func TestS3ObjectHTTPHeadersPersistenceAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	expiresVal := time.Date(2030, time.October, 21, 7, 28, 0, 0, time.UTC)
	expiresHTTP := expiresVal.Format(http.TimeFormat)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-hdrs-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// 1. PutObject WITHOUT ContentEncoding (AWS SDK v2 uses aws-chunked framing):
			// verify "aws-chunked" is NOT persisted or echoed on Head/GetObject.
			if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("plain.txt"),
				Body:   strings.NewReader("plain-body"),
			}); err != nil {
				t.Fatalf("PutObject plain: %v", err)
			}
			headPlain, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("plain.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject plain: %v", err)
			}
			if aws.ToString(headPlain.ContentEncoding) != "" {
				t.Fatalf("plain ContentEncoding = %q, want empty (aws-chunked must be stripped)", aws.ToString(headPlain.ContentEncoding))
			}

			// 2. PutObject with all 5 standard HTTP headers.
			if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:             aws.String(bucket),
				Key:                aws.String("full.bin"),
				Body:               strings.NewReader("full-headers-payload"),
				ContentType:        aws.String("application/octet-stream"),
				CacheControl:       aws.String("max-age=3600"),
				ContentDisposition: aws.String(`attachment; filename="a.bin"`),
				ContentEncoding:    aws.String("gzip"),
				ContentLanguage:    aws.String("en-US"),
				Expires:            aws.Time(expiresVal),
			}); err != nil {
				t.Fatalf("PutObject full: %v", err)
			}

			assertPersistedHeaders := func(key, wantCC, wantCD, wantCE, wantCL, wantExp string) {
				t.Helper()
				headOut, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
				})
				if err != nil {
					t.Fatalf("HeadObject(%q): %v", key, err)
				}
				if aws.ToString(headOut.CacheControl) != wantCC ||
					aws.ToString(headOut.ContentDisposition) != wantCD ||
					aws.ToString(headOut.ContentEncoding) != wantCE ||
					aws.ToString(headOut.ContentLanguage) != wantCL ||
					aws.ToString(headOut.ExpiresString) != wantExp {
					t.Fatalf("HeadObject(%q) headers = (CC=%q CD=%q CE=%q CL=%q Exp=%q), want (%q %q %q %q %q)",
						key,
						aws.ToString(headOut.CacheControl),
						aws.ToString(headOut.ContentDisposition),
						aws.ToString(headOut.ContentEncoding),
						aws.ToString(headOut.ContentLanguage),
						aws.ToString(headOut.ExpiresString),
						wantCC, wantCD, wantCE, wantCL, wantExp,
					)
				}

				getOut, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
				})
				if err != nil {
					t.Fatalf("GetObject(%q): %v", key, err)
				}
				_ = readAllClose(t, getOut.Body)
				if aws.ToString(getOut.CacheControl) != wantCC ||
					aws.ToString(getOut.ContentDisposition) != wantCD ||
					aws.ToString(getOut.ContentEncoding) != wantCE ||
					aws.ToString(getOut.ContentLanguage) != wantCL ||
					aws.ToString(getOut.ExpiresString) != wantExp {
					t.Fatalf("GetObject(%q) headers = (CC=%q CD=%q CE=%q CL=%q Exp=%q), want (%q %q %q %q %q)",
						key,
						aws.ToString(getOut.CacheControl),
						aws.ToString(getOut.ContentDisposition),
						aws.ToString(getOut.ContentEncoding),
						aws.ToString(getOut.ContentLanguage),
						aws.ToString(getOut.ExpiresString),
						wantCC, wantCD, wantCE, wantCL, wantExp,
					)
				}
			}

			assertPersistedHeaders("full.bin", "max-age=3600", `attachment; filename="a.bin"`, "gzip", "en-US", expiresHTTP)

			// 3. GetObject response-* query overrides take precedence without mutating stored values.
			overrideExp := time.Date(2031, time.January, 1, 0, 0, 0, 0, time.UTC)
			getOv, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket:                     aws.String(bucket),
				Key:                        aws.String("full.bin"),
				ResponseCacheControl:       aws.String("no-store"),
				ResponseContentDisposition: aws.String("inline"),
				ResponseContentEncoding:    aws.String("identity"),
				ResponseContentLanguage:    aws.String("fr-FR"),
				ResponseExpires:            aws.Time(overrideExp),
			})
			if err != nil {
				t.Fatalf("GetObject with overrides: %v", err)
			}
			_ = readAllClose(t, getOv.Body)
			if aws.ToString(getOv.CacheControl) != "no-store" ||
				aws.ToString(getOv.ContentDisposition) != "inline" ||
				aws.ToString(getOv.ContentEncoding) != "identity" ||
				aws.ToString(getOv.ContentLanguage) != "fr-FR" ||
				aws.ToString(getOv.ExpiresString) != overrideExp.Format(http.TimeFormat) {
				t.Fatalf("GetObject overrides mismatch: CC=%q CD=%q CE=%q CL=%q Exp=%q",
					aws.ToString(getOv.CacheControl),
					aws.ToString(getOv.ContentDisposition),
					aws.ToString(getOv.ContentEncoding),
					aws.ToString(getOv.ContentLanguage),
					aws.ToString(getOv.ExpiresString),
				)
			}
			// Confirm persisted headers were not modified by response-* overrides.
			assertPersistedHeaders("full.bin", "max-age=3600", `attachment; filename="a.bin"`, "gzip", "en-US", expiresHTTP)

			// 4. CopyObject MetadataDirective=COPY preserves HTTP headers; REPLACE replaces them.
			if _, err := adminClient.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("copy-keep.bin"),
				CopySource:        aws.String(bucket + "/full.bin"),
				MetadataDirective: types.MetadataDirectiveCopy,
			}); err != nil {
				t.Fatalf("CopyObject COPY: %v", err)
			}
			assertPersistedHeaders("copy-keep.bin", "max-age=3600", `attachment; filename="a.bin"`, "gzip", "en-US", expiresHTTP)

			if _, err := adminClient.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:            aws.String(bucket),
				Key:               aws.String("copy-replace.bin"),
				CopySource:        aws.String(bucket + "/full.bin"),
				MetadataDirective: types.MetadataDirectiveReplace,
				CacheControl:      aws.String("private, max-age=60"),
				ContentLanguage:   aws.String("de-DE"),
			}); err != nil {
				t.Fatalf("CopyObject REPLACE: %v", err)
			}
			assertPersistedHeaders("copy-replace.bin", "private, max-age=60", "", "", "de-DE", "")

			// 5. Multipart upload persists all 5 HTTP headers across Create -> Complete.
			mpuOut, err := adminClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket:             aws.String(bucket),
				Key:                aws.String("mpu.bin"),
				ContentType:        aws.String("application/json"),
				CacheControl:       aws.String("public, max-age=120"),
				ContentDisposition: aws.String(`attachment; filename="mpu.json"`),
				ContentEncoding:    aws.String("br"),
				ContentLanguage:    aws.String("es-ES"),
				Expires:            aws.Time(expiresVal),
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			partOut, err := adminClient.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("mpu.bin"),
				UploadId:   mpuOut.UploadId,
				PartNumber: aws.Int32(1),
				Body:       bytes.NewReader([]byte(`{"ok":true}`)),
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			if _, err := adminClient.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("mpu.bin"),
				UploadId: mpuOut.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{
						{PartNumber: aws.Int32(1), ETag: partOut.ETag},
					},
				},
			}); err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			assertPersistedHeaders("mpu.bin", "public, max-age=120", `attachment; filename="mpu.json"`, "br", "es-ES", expiresHTTP)

			// 6. Browser POST upload persists HTTP headers and tagging XML.
			now := time.Now().UTC()
			dateScope := now.Format("20060102")
			amzDate := now.Format("20060102T150405Z")
			credentialStr := fmt.Sprintf("%s/%s/%s/s3/aws4_request", env.adminKey.AccessKeyID, dateScope, testRegion)
			tagXML := `<Tagging><TagSet><Tag><Key>source</Key><Value>browser-post</Value></Tag></TagSet></Tagging>`
			policy := map[string]any{
				"expiration": now.Add(15 * time.Minute).Format(time.RFC3339),
				"conditions": []any{
					map[string]string{"bucket": bucket},
					map[string]string{"key": "post-obj.txt"},
					map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
					map[string]string{"x-amz-credential": credentialStr},
					map[string]string{"x-amz-date": amzDate},
					map[string]string{"cache-control": "max-age=42"},
					map[string]string{"content-disposition": "inline"},
					map[string]string{"content-encoding": "gzip"},
					map[string]string{"content-language": "en"},
					map[string]string{"expires": expiresHTTP},
					map[string]string{"tagging": tagXML},
					map[string]string{"success_action_status": "201"},
				},
			}
			policyB64, sig := signPostPolicy(t, policy, testRegion, dateScope, env.adminKey.SecretAccessKey)
			formBody, formCT := buildMultipartForm(t, []multipartField{
				{name: "key", body: []byte("post-obj.txt")},
				{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
				{name: "X-Amz-Credential", body: []byte(credentialStr)},
				{name: "X-Amz-Date", body: []byte(amzDate)},
				{name: "policy", body: []byte(policyB64)},
				{name: "X-Amz-Signature", body: []byte(sig)},
				{name: "Cache-Control", body: []byte("max-age=42")},
				{name: "Content-Disposition", body: []byte("inline")},
				{name: "Content-Encoding", body: []byte("gzip")},
				{name: "Content-Language", body: []byte("en")},
				{name: "Expires", body: []byte(expiresHTTP)},
				{name: "tagging", body: []byte(tagXML)},
				{name: "success_action_status", body: []byte("201")},
				{name: "file", filename: "post-obj.txt", body: []byte("post-body")},
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+bucket, formBody)
			if err != nil {
				t.Fatalf("new POST request: %v", err)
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
			assertPersistedHeaders("post-obj.txt", "max-age=42", "inline", "gzip", "en", expiresHTTP)
			postTags, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("post-obj.txt"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging post-obj.txt: %v", err)
			}
			assertTagSetEqual(t, postTags.TagSet, map[string]string{"source": "browser-post"})
		})
	}
}

func TestS3ObjectAndBucketTaggingAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()
	adminClient := env.s3Client(env.adminKey)

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-tags-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// --- Bucket Tagging ---
			// Initially empty -> 404 NoSuchTagSet.
			_, err := adminClient.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchTagSet")

			// Put 50 bucket tags (max allowed).
			maxBucketTags := make([]types.Tag, 0, 50)
			wantBucketTags := make(map[string]string, 50)
			for i := 1; i <= 50; i++ {
				k := fmt.Sprintf("bk-%02d", i)
				v := fmt.Sprintf("bv-%02d", i)
				maxBucketTags = append(maxBucketTags, types.Tag{Key: aws.String(k), Value: aws.String(v)})
				wantBucketTags[k] = v
			}
			if _, err := adminClient.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
				Bucket:  aws.String(bucket),
				Tagging: &types.Tagging{TagSet: maxBucketTags},
			}); err != nil {
				t.Fatalf("PutBucketTagging(50): %v", err)
			}

			gotBktTags, err := adminClient.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketTagging: %v", err)
			}
			assertTagSetEqual(t, gotBktTags.TagSet, wantBucketTags)

			// 51 bucket tags -> 400 InvalidTag; existing 50 tags preserved.
			tooManyBkt := append(append([]types.Tag(nil), maxBucketTags...), types.Tag{
				Key:   aws.String("bk-51"),
				Value: aws.String("overflow"),
			})
			_, err = adminClient.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
				Bucket:  aws.String(bucket),
				Tagging: &types.Tagging{TagSet: tooManyBkt},
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidTag")

			gotBktTags, err = adminClient.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketTagging after rejected 51: %v", err)
			}
			if len(gotBktTags.TagSet) != 50 {
				t.Fatalf("bucket tag count = %d, want 50 preserved", len(gotBktTags.TagSet))
			}

			// DeleteBucketTagging -> 204, then GetBucketTagging -> 404 NoSuchTagSet.
			if _, err := adminClient.DeleteBucketTagging(ctx, &s3.DeleteBucketTaggingInput{
				Bucket: aws.String(bucket),
			}); err != nil {
				t.Fatalf("DeleteBucketTagging: %v", err)
			}
			_, err = adminClient.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{
				Bucket: aws.String(bucket),
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchTagSet")

			// --- Object Tagging ---
			// Untagged object -> empty TagSet and no x-amz-tagging-count header.
			if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("untagged.txt"),
				Body:   strings.NewReader("no-tags"),
			}); err != nil {
				t.Fatalf("PutObject untagged: %v", err)
			}
			untaggedOut, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("untagged.txt"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging untagged: %v", err)
			}
			if len(untaggedOut.TagSet) != 0 {
				t.Fatalf("untagged TagSet = %+v, want empty", untaggedOut.TagSet)
			}
			headUntagged, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("untagged.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject untagged: %v", err)
			}
			if headUntagged.TagCount != nil {
				t.Fatalf("untagged HeadObject TagCount = %v, want nil", *headUntagged.TagCount)
			}

			// PutObject with x-amz-tagging header -> GetObjectTagging & x-amz-tagging-count on Head/Get.
			if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("tagged.txt"),
				Body:    strings.NewReader("tagged-body"),
				Tagging: aws.String("env=prod&team=ml"),
			}); err != nil {
				t.Fatalf("PutObject tagged: %v", err)
			}
			objTagsOut, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging tagged: %v", err)
			}
			assertTagSetEqual(t, objTagsOut.TagSet, map[string]string{"env": "prod", "team": "ml"})

			headTagged, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject tagged: %v", err)
			}
			if aws.ToInt32(headTagged.TagCount) != 2 {
				t.Fatalf("HeadObject TagCount = %v, want 2", headTagged.TagCount)
			}
			getTagged, err := adminClient.GetObject(ctx, &s3.GetObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
			})
			if err != nil {
				t.Fatalf("GetObject tagged: %v", err)
			}
			_ = readAllClose(t, getTagged.Body)
			if aws.ToInt32(getTagged.TagCount) != 2 {
				t.Fatalf("GetObject TagCount = %v, want 2", getTagged.TagCount)
			}

			// PutObjectTagging replaces tags; 11 tags rejected with 400 InvalidTag preserving existing tags.
			if _, err := adminClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
				Tagging: &types.Tagging{
					TagSet: []types.Tag{
						{Key: aws.String("tier"), Value: aws.String("gold")},
					},
				},
			}); err != nil {
				t.Fatalf("PutObjectTagging replace: %v", err)
			}
			tooManyObj := make([]types.Tag, 0, 11)
			for i := 1; i <= 11; i++ {
				tooManyObj = append(tooManyObj, types.Tag{
					Key:   aws.String(fmt.Sprintf("k%d", i)),
					Value: aws.String("v"),
				})
			}
			_, err = adminClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("tagged.txt"),
				Tagging: &types.Tagging{TagSet: tooManyObj},
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidTag")

			// Invalid characters rejected with 400 InvalidTag.
			_, err = adminClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
				Tagging: &types.Tagging{
					TagSet: []types.Tag{
						{Key: aws.String("bad*key"), Value: aws.String("v")},
					},
				},
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidTag")

			// Existing tag "tier=gold" preserved after rejected PutObjectTagging calls.
			objTagsOut, err = adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging after invalid puts: %v", err)
			}
			assertTagSetEqual(t, objTagsOut.TagSet, map[string]string{"tier": "gold"})

			// CopyObject TaggingDirective=COPY vs REPLACE.
			if _, err := adminClient.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:           aws.String(bucket),
				Key:              aws.String("copy-tags-keep.txt"),
				CopySource:       aws.String(bucket + "/tagged.txt"),
				TaggingDirective: types.TaggingDirectiveCopy,
			}); err != nil {
				t.Fatalf("CopyObject TaggingDirective=COPY: %v", err)
			}
			keepTags, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copy-tags-keep.txt"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging copy-tags-keep: %v", err)
			}
			assertTagSetEqual(t, keepTags.TagSet, map[string]string{"tier": "gold"})

			if _, err := adminClient.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:           aws.String(bucket),
				Key:              aws.String("copy-tags-replace.txt"),
				CopySource:       aws.String(bucket + "/tagged.txt"),
				TaggingDirective: types.TaggingDirectiveReplace,
				Tagging:          aws.String("replaced=yes&env=staging"),
			}); err != nil {
				t.Fatalf("CopyObject TaggingDirective=REPLACE: %v", err)
			}
			repTags, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("copy-tags-replace.txt"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging copy-tags-replace: %v", err)
			}
			assertTagSetEqual(t, repTags.TagSet, map[string]string{"replaced": "yes", "env": "staging"})

			// Multipart upload with x-amz-tagging preserves tags on CompleteMultipartUpload.
			mpuOut, err := adminClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("mpu-tagged.bin"),
				Tagging: aws.String("upload=mpu&stage=prod"),
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload tagged: %v", err)
			}
			partOut, err := adminClient.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("mpu-tagged.bin"),
				UploadId:   mpuOut.UploadId,
				PartNumber: aws.Int32(1),
				Body:       strings.NewReader("part-payload"),
			})
			if err != nil {
				t.Fatalf("UploadPart tagged: %v", err)
			}
			if _, err := adminClient.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("mpu-tagged.bin"),
				UploadId: mpuOut.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: partOut.ETag}},
				},
			}); err != nil {
				t.Fatalf("CompleteMultipartUpload tagged: %v", err)
			}
			mpuTags, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("mpu-tagged.bin"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging mpu-tagged: %v", err)
			}
			assertTagSetEqual(t, mpuTags.TagSet, map[string]string{"upload": "mpu", "stage": "prod"})

			// DeleteObjectTagging clears tags and removes x-amz-tagging-count.
			if _, err := adminClient.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
			}); err != nil {
				t.Fatalf("DeleteObjectTagging: %v", err)
			}
			afterDelTags, err := adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging after delete: %v", err)
			}
			if len(afterDelTags.TagSet) != 0 {
				t.Fatalf("TagSet after delete = %+v, want empty", afterDelTags.TagSet)
			}
			headAfterDel, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("tagged.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject after tag delete: %v", err)
			}
			if headAfterDel.TagCount != nil {
				t.Fatalf("HeadObject TagCount after delete = %v, want nil", *headAfterDel.TagCount)
			}

			// Missing key -> 404 NoSuchKey.
			_, err = adminClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("does-not-exist.txt"),
			})
			assertS3Error(t, err, http.StatusNotFound, "NoSuchKey")
		})
	}
}

func TestS3TaggingRBAC(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withAllowMemberBucketCreate(true))
	ctx := context.Background()

	env.createUser("owner", "human", "member", "owner-pass-12345")
	env.createUser("reader", "human", "member", "reader-pass-12345")
	env.createUser("writer", "human", "member", "writer-pass-12345")
	env.createUser("manager", "human", "member", "manager-pass-12345")
	env.createUser("auditor", "human", "auditor", "auditor-pass-12345")

	ownerToken := env.login("owner", "owner-pass-12345")
	readerToken := env.login("reader", "reader-pass-12345")
	writerToken := env.login("writer", "writer-pass-12345")
	managerToken := env.login("manager", "manager-pass-12345")

	ownerKey := env.createKey(ownerToken, map[string]any{"name": "owner-key", "grants": "inherit"})
	readerKey := env.createKey(readerToken, map[string]any{"name": "reader-key", "grants": "inherit"})
	writerKey := env.createKey(writerToken, map[string]any{"name": "writer-key", "grants": "inherit"})
	managerKey := env.createKey(managerToken, map[string]any{"name": "manager-key", "grants": "inherit"})
	auditorKey := env.createKey(env.adminToken, map[string]any{"name": "auditor-key", "user": "auditor", "grants": "inherit"})

	adminClient := env.s3Client(env.adminKey)
	ownerClient := env.s3Client(ownerKey)
	readerClient := env.s3Client(readerKey)
	writerClient := env.s3Client(writerKey)
	managerClient := env.s3Client(managerKey)
	auditorClient := env.s3Client(auditorKey)

	const bucket = "rbac-tagging-bkt"
	env.createBucketCP(ownerToken, bucket, storage.StorageCAS)
	env.upsertBucketGrant(ownerToken, bucket, "reader", []string{"read"})
	env.upsertBucketGrant(ownerToken, bucket, "writer", []string{"write"})
	env.upsertBucketGrant(ownerToken, bucket, "manager", []string{"read", "write", "delete", "list", "manage"})
	env.upsertBucketGrant(ownerToken, bucket, "auditor", []string{"read", "list"})

	if _, err := ownerClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("doc.txt"),
		Body:    strings.NewReader("secret"),
		Tagging: aws.String("owner=true"),
	}); err != nil {
		t.Fatalf("owner PutObject: %v", err)
	}

	// Bucket tagging: owner & admin succeed; non-owner (even with manage grant) & auditor get 403 AccessDenied.
	if _, err := ownerClient.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
		Bucket:  aws.String(bucket),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("dept"), Value: aws.String("eng")}}},
	}); err != nil {
		t.Fatalf("owner PutBucketTagging: %v", err)
	}
	if _, err := adminClient.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("admin GetBucketTagging: %v", err)
	}

	for name, cli := range map[string]*s3.Client{
		"reader":  readerClient,
		"writer":  writerClient,
		"manager": managerClient,
		"auditor": auditorClient,
	} {
		_, err := cli.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: aws.String(bucket)})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
		_, err = cli.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket:  aws.String(bucket),
			Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("x"), Value: aws.String("y")}}},
		})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
		_, err = cli.DeleteBucketTagging(ctx, &s3.DeleteBucketTaggingInput{Bucket: aws.String(bucket)})
		assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
		_ = name
	}

	// Object tagging RBAC:
	// - reader (read only): Get succeeds; Put & Delete denied.
	if _, err := readerClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("doc.txt"),
	}); err != nil {
		t.Fatalf("reader GetObjectTagging: %v", err)
	}
	_, err := readerClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("doc.txt"),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("k"), Value: aws.String("v")}}},
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	_, err = readerClient.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("doc.txt"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")

	// - writer (write only): Put & Delete succeed; Get denied.
	_, err = writerClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("doc.txt"),
	})
	assertS3Error(t, err, http.StatusForbidden, "AccessDenied")
	if _, err := writerClient.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("doc.txt"),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("writer"), Value: aws.String("ok")}}},
	}); err != nil {
		t.Fatalf("writer PutObjectTagging: %v", err)
	}
	if _, err := writerClient.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("doc.txt"),
	}); err != nil {
		t.Fatalf("writer DeleteObjectTagging: %v", err)
	}

	// Unauthenticated requests on private bucket denied.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.baseURL+"/"+bucket+"/doc.txt?tagging", nil)
	if err != nil {
		t.Fatalf("new anon tagging req: %v", err)
	}
	resp, err := env.httpClient.Do(req)
	if err != nil {
		t.Fatalf("anon GetObjectTagging: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anon GetObjectTagging status = %d, want 403", resp.StatusCode)
	}

	// Anonymous access on a download/public bucket:
	// - Anonymous GetObjectTagging MUST still return 403 AccessDenied.
	// - Anonymous HeadObject and GetObject succeed (200) and MUST omit x-amz-tagging-count.
	// - Authenticated HeadObject and GetObject on the same object still emit x-amz-tagging-count.
	const pubBucket = "rbac-public-tagging-bkt"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":             pubBucket,
		"storage_type":     string(storage.StorageCAS),
		"anonymous_access": "public",
	}, http.StatusCreated, nil)
	if _, err := adminClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  aws.String(pubBucket),
		Key:     aws.String("pub-doc.txt"),
		Body:    strings.NewReader("public-content"),
		Tagging: aws.String("env=public&team=core"),
	}); err != nil {
		t.Fatalf("PutObject pub-doc.txt: %v", err)
	}

	pubTagReq, err := http.NewRequestWithContext(ctx, http.MethodGet, env.baseURL+"/"+pubBucket+"/pub-doc.txt?tagging", nil)
	if err != nil {
		t.Fatalf("new anon public tagging req: %v", err)
	}
	pubTagResp, err := env.httpClient.Do(pubTagReq)
	if err != nil {
		t.Fatalf("anon public GetObjectTagging: %v", err)
	}
	defer func() { _ = pubTagResp.Body.Close() }()
	if pubTagResp.StatusCode != http.StatusForbidden {
		t.Fatalf("anon public GetObjectTagging status = %d, want 403", pubTagResp.StatusCode)
	}

	for _, method := range []string{http.MethodHead, http.MethodGet} {
		anonReq, err := http.NewRequestWithContext(ctx, method, env.baseURL+"/"+pubBucket+"/pub-doc.txt", nil)
		if err != nil {
			t.Fatalf("new anon %s req: %v", method, err)
		}
		anonResp, err := env.httpClient.Do(anonReq)
		if err != nil {
			t.Fatalf("anon %s pub-doc.txt: %v", method, err)
		}
		bodyBytes := readAllClose(t, anonResp.Body)
		_ = anonResp.Body.Close()
		if anonResp.StatusCode != http.StatusOK {
			t.Fatalf("anon %s status = %d, want 200 (body=%q)", method, anonResp.StatusCode, string(bodyBytes))
		}
		if got := anonResp.Header.Get("x-amz-tagging-count"); got != "" {
			t.Fatalf("anon %s emitted x-amz-tagging-count=%q, want omitted", method, got)
		}
	}

	authHeadPub, err := adminClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(pubBucket),
		Key:    aws.String("pub-doc.txt"),
	})
	if err != nil {
		t.Fatalf("auth HeadObject pub-doc.txt: %v", err)
	}
	if aws.ToInt32(authHeadPub.TagCount) != 2 {
		t.Fatalf("auth HeadObject pub-doc.txt TagCount = %v, want 2", authHeadPub.TagCount)
	}
}

func assertTagSetEqual(t *testing.T, got []types.Tag, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("TagSet length = %d, want %d (got=%+v, want=%v)", len(got), len(want), got, want)
	}
	gotMap := make(map[string]string, len(got))
	for _, tag := range got {
		gotMap[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
	}
	for k, v := range want {
		if gotMap[k] != v {
			t.Fatalf("tag[%q] = %q, want %q (full=%v)", k, gotMap[k], v, gotMap)
		}
	}
}

func TestS3NonStreamingAWSChunkedAndBareTagKeysAllBackends(t *testing.T) {
	t.Parallel()

	env := startTestServer(t, withPersistentSecretKey(), withDefaultBucketType(storage.StorageCAS))
	ctx := context.Background()

	var lastPayloadHeader string
	inspectRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPut {
			lastPayloadHeader = r.Header.Get("X-Amz-Content-Sha256")
		}
		return env.httpClient.Transport.RoundTrip(r)
	})
	nonStreamingClient := env.s3ClientWithTransport(env.adminKey, inspectRT, func(o *s3.Options) {
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	})

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			bucket := fmt.Sprintf("bkt-edge5a-%s", kind)
			env.createBucketCP(env.adminToken, bucket, kind)

			// 1. Non-streaming PutObject with Content-Encoding: aws-chunked strips aws-chunked.
			if _, err := nonStreamingClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:          aws.String(bucket),
				Key:             aws.String("ce-only.txt"),
				Body:            strings.NewReader("payload-1"),
				ContentEncoding: aws.String("aws-chunked"),
			}); err != nil {
				t.Fatalf("PutObject aws-chunked: %v", err)
			}
			if strings.HasPrefix(lastPayloadHeader, "STREAMING-") {
				t.Fatalf("expected non-streaming PutObject, got X-Amz-Content-Sha256=%q", lastPayloadHeader)
			}
			headOnly, err := nonStreamingClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("ce-only.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject ce-only.txt: %v", err)
			}
			if aws.ToString(headOnly.ContentEncoding) != "" {
				t.Fatalf("ce-only ContentEncoding = %q, want empty", aws.ToString(headOnly.ContentEncoding))
			}

			// 2. Non-streaming PutObject with Content-Encoding: aws-chunked, gzip preserves gzip.
			if _, err := nonStreamingClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:          aws.String(bucket),
				Key:             aws.String("ce-gzip.txt"),
				Body:            strings.NewReader("payload-2"),
				ContentEncoding: aws.String("aws-chunked, gzip"),
			}); err != nil {
				t.Fatalf("PutObject aws-chunked, gzip: %v", err)
			}
			if strings.HasPrefix(lastPayloadHeader, "STREAMING-") {
				t.Fatalf("expected non-streaming PutObject, got X-Amz-Content-Sha256=%q", lastPayloadHeader)
			}
			headGzip, err := nonStreamingClient.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("ce-gzip.txt"),
			})
			if err != nil {
				t.Fatalf("HeadObject ce-gzip.txt: %v", err)
			}
			if aws.ToString(headGzip.ContentEncoding) != "gzip" {
				t.Fatalf("ce-gzip ContentEncoding = %q, want gzip", aws.ToString(headGzip.ContentEncoding))
			}

			// 3. Bare keys without '=' in x-amz-tagging header persist with empty values.
			if _, err := nonStreamingClient.PutObject(ctx, &s3.PutObjectInput{
				Bucket:  aws.String(bucket),
				Key:     aws.String("bare-tags.txt"),
				Body:    strings.NewReader("tagged"),
				Tagging: aws.String("foo=bar&bare"),
			}); err != nil {
				t.Fatalf("PutObject bare tags: %v", err)
			}
			gotTags, err := nonStreamingClient.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("bare-tags.txt"),
			})
			if err != nil {
				t.Fatalf("GetObjectTagging bare-tags.txt: %v", err)
			}
			assertTagSetEqual(t, gotTags.TagSet, map[string]string{"foo": "bar", "bare": ""})
		})
	}
}
