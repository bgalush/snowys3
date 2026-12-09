package storage_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/memory"
)

func assertObjectHTTPHeaders(t *testing.T, obj storage.Object, wantCC, wantCD, wantCE, wantCL, wantExp string) {
	t.Helper()
	if obj.CacheControl != wantCC ||
		obj.ContentDisposition != wantCD ||
		obj.ContentEncoding != wantCE ||
		obj.ContentLanguage != wantCL ||
		obj.Expires != wantExp {
		t.Fatalf("object %q HTTP headers = (CC=%q CD=%q CE=%q CL=%q Exp=%q), want (CC=%q CD=%q CE=%q CL=%q Exp=%q)",
			obj.Key,
			obj.CacheControl, obj.ContentDisposition, obj.ContentEncoding, obj.ContentLanguage, obj.Expires,
			wantCC, wantCD, wantCE, wantCL, wantExp,
		)
	}
}

func TestStoreHTTPHeadersAndTaggingAcrossAllBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	kinds := []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory}
	for _, kind := range kinds {
		t.Run(string(kind), func(t *testing.T) {
			bucketName := "hdr-tag-" + string(kind)
			bkt, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        bucketName,
				StorageType: kind,
			})
			if err != nil {
				t.Fatalf("CreateBucket(%s): %v", bucketName, err)
			}
			if bkt.VersioningStatus != storage.VersioningUnversioned {
				t.Fatalf("Bucket.VersioningStatus = %q, want %q", bkt.VersioningStatus, storage.VersioningUnversioned)
			}
			if bkt.LifecycleJSON != "" {
				t.Fatalf("Bucket.LifecycleJSON = %q, want empty", bkt.LifecycleJSON)
			}

			// Bucket tagging: empty returns ErrNoSuchTagSet.
			if _, err := h.store.GetBucketTagging(h.ctx, bucketName); !errors.Is(err, storage.ErrNoSuchTagSet) {
				t.Fatalf("GetBucketTagging(empty) err = %v, want ErrNoSuchTagSet", err)
			}
			// Bucket tagging: reject > 50 tags.
			tooManyBucketTags := make(map[string]string, 51)
			for i := range 51 {
				tooManyBucketTags[fmt.Sprintf("k%d", i)] = "v"
			}
			if err := h.store.PutBucketTagging(h.ctx, bucketName, tooManyBucketTags); !errors.Is(err, storage.ErrInvalidTag) {
				t.Fatalf("PutBucketTagging(51) err = %v, want ErrInvalidTag", err)
			}
			// Bucket tagging: put, get, replace, delete.
			bktTags := map[string]string{"team": "storage", "tier": "gold"}
			if err := h.store.PutBucketTagging(h.ctx, bucketName, bktTags); err != nil {
				t.Fatalf("PutBucketTagging: %v", err)
			}
			gotBktTags, err := h.store.GetBucketTagging(h.ctx, bucketName)
			if err != nil {
				t.Fatalf("GetBucketTagging: %v", err)
			}
			if !maps.Equal(gotBktTags, bktTags) {
				t.Fatalf("GetBucketTagging = %v, want %v", gotBktTags, bktTags)
			}
			if err := h.store.DeleteBucketTagging(h.ctx, bucketName); err != nil {
				t.Fatalf("DeleteBucketTagging: %v", err)
			}
			if _, err := h.store.GetBucketTagging(h.ctx, bucketName); !errors.Is(err, storage.ErrNoSuchTagSet) {
				t.Fatalf("GetBucketTagging(after delete) err = %v, want ErrNoSuchTagSet", err)
			}

			// PutObject with all 5 HTTP headers + tags.
			putTags := map[string]string{"env": "prod", "owner": "alice"}
			putObj, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:             bucketName,
				Key:                "doc.txt",
				ContentLength:      5,
				Body:               bytes.NewReader([]byte("hello")),
				ContentType:        "text/plain",
				CacheControl:       "public, max-age=3600",
				ContentDisposition: `attachment; filename="doc.txt"`,
				ContentEncoding:    "gzip",
				ContentLanguage:    "en-US",
				Expires:            "Wed, 21 Oct 2037 07:28:00 GMT",
				UserMetadata:       map[string]string{"note": "v1"},
				Tags:               putTags,
			})
			if err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			assertObjectHTTPHeaders(t, putObj, "public, max-age=3600", `attachment; filename="doc.txt"`, "gzip", "en-US", "Wed, 21 Oct 2037 07:28:00 GMT")
			if putObj.TagCount != 2 {
				t.Fatalf("PutObject TagCount = %d, want 2", putObj.TagCount)
			}

			// HeadObject returns persisted headers & TagCount.
			headObj, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bucketName, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("HeadObject: %v", err)
			}
			assertObjectHTTPHeaders(t, headObj, "public, max-age=3600", `attachment; filename="doc.txt"`, "gzip", "en-US", "Wed, 21 Oct 2037 07:28:00 GMT")
			if headObj.TagCount != 2 {
				t.Fatalf("HeadObject TagCount = %d, want 2", headObj.TagCount)
			}

			// GetObject returns persisted headers & TagCount.
			getOut, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bucketName, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("GetObject: %v", err)
			}
			_ = readAllAndClose(t, getOut.Body)
			assertObjectHTTPHeaders(t, getOut.Object, "public, max-age=3600", `attachment; filename="doc.txt"`, "gzip", "en-US", "Wed, 21 Oct 2037 07:28:00 GMT")
			if getOut.Object.TagCount != 2 {
				t.Fatalf("GetObject TagCount = %d, want 2", getOut.Object.TagCount)
			}

			// GetObjectTagging / PutObjectTagging / DeleteObjectTagging preserve LastModified.
			origUpdatedAt := headObj.UpdatedAt
			tagOut, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucketName, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("GetObjectTagging: %v", err)
			}
			if tagOut.VersionID != "null" || !maps.Equal(tagOut.Tags, putTags) {
				t.Fatalf("GetObjectTagging = %+v, want version=null tags=%v", tagOut, putTags)
			}
			// Requesting unknown versionId returns ErrNoSuchVersion.
			if _, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{
				Bucket: bucketName, Key: "doc.txt", VersionID: "does-not-exist",
			}); !errors.Is(err, storage.ErrNoSuchVersion) {
				t.Fatalf("GetObjectTagging(bad versionId) err = %v, want ErrNoSuchVersion", err)
			}

			// Sleep briefly so an accidental updated_at write would be observable.
			time.Sleep(5 * time.Millisecond)
			newTags := map[string]string{"stage": "canary"}
			putTagOut, err := h.store.PutObjectTagging(h.ctx, storage.PutObjectTaggingInput{
				Bucket: bucketName,
				Key:    "doc.txt",
				Tags:   newTags,
			})
			if err != nil {
				t.Fatalf("PutObjectTagging: %v", err)
			}
			if putTagOut.VersionID != "null" || !maps.Equal(putTagOut.Tags, newTags) {
				t.Fatalf("PutObjectTagging = %+v, want version=null tags=%v", putTagOut, newTags)
			}
			headAfterTag, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bucketName, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("HeadObject after PutObjectTagging: %v", err)
			}
			if headAfterTag.TagCount != 1 {
				t.Fatalf("HeadObject TagCount after PutObjectTagging = %d, want 1", headAfterTag.TagCount)
			}
			if !headAfterTag.UpdatedAt.Equal(origUpdatedAt) {
				t.Fatalf("PutObjectTagging mutated UpdatedAt: got %v, want %v", headAfterTag.UpdatedAt, origUpdatedAt)
			}

			// CopyObject default (COPY metadata + COPY tags).
			copiedDefault, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
				SourceBucket: bucketName,
				SourceKey:    "doc.txt",
				DestBucket:   bucketName,
				DestKey:      "doc-copy-default.txt",
			})
			if err != nil {
				t.Fatalf("CopyObject(default): %v", err)
			}
			assertObjectHTTPHeaders(t, copiedDefault, "public, max-age=3600", `attachment; filename="doc.txt"`, "gzip", "en-US", "Wed, 21 Oct 2037 07:28:00 GMT")
			if copiedDefault.TagCount != 1 {
				t.Fatalf("CopyObject(default) TagCount = %d, want 1", copiedDefault.TagCount)
			}
			copiedDefaultTags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucketName, Key: "doc-copy-default.txt"})
			if err != nil {
				t.Fatalf("GetObjectTagging(doc-copy-default.txt): %v", err)
			}
			if !maps.Equal(copiedDefaultTags.Tags, newTags) {
				t.Fatalf("CopyObject(default) tags = %v, want %v", copiedDefaultTags.Tags, newTags)
			}

			// CopyObject with ReplaceMetadata=true and TaggingDirective=REPLACE.
			replacedTags := map[string]string{"a": "1", "b": "2", "c": "3"}
			copiedReplace, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
				SourceBucket:       bucketName,
				SourceKey:          "doc.txt",
				DestBucket:         bucketName,
				DestKey:            "doc-copy-replace.txt",
				ContentType:        "application/json",
				CacheControl:       "no-store",
				ContentDisposition: "inline",
				ContentEncoding:    "",
				ContentLanguage:    "fr",
				Expires:            "",
				ReplaceMetadata:    true,
				TaggingDirective:   storage.TaggingDirectiveReplace,
				Tags:               replacedTags,
			})
			if err != nil {
				t.Fatalf("CopyObject(replace): %v", err)
			}
			assertObjectHTTPHeaders(t, copiedReplace, "no-store", "inline", "", "fr", "")
			if copiedReplace.TagCount != 3 {
				t.Fatalf("CopyObject(replace) TagCount = %d, want 3", copiedReplace.TagCount)
			}
			copiedReplaceTags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucketName, Key: "doc-copy-replace.txt"})
			if err != nil {
				t.Fatalf("GetObjectTagging(doc-copy-replace.txt): %v", err)
			}
			if !maps.Equal(copiedReplaceTags.Tags, replacedTags) {
				t.Fatalf("CopyObject(replace) tags = %v, want %v", copiedReplaceTags.Tags, replacedTags)
			}

			// Self-copy with ReplaceMetadata=false and TaggingDirective=REPLACE (must still replace tags!).
			selfReplaceTags := map[string]string{"self": "updated"}
			selfCopy, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
				SourceBucket:     bucketName,
				SourceKey:        "doc-copy-replace.txt",
				DestBucket:       bucketName,
				DestKey:          "doc-copy-replace.txt",
				ReplaceMetadata:  false,
				TaggingDirective: storage.TaggingDirectiveReplace,
				Tags:             selfReplaceTags,
			})
			if err != nil {
				t.Fatalf("CopyObject(self replace tags): %v", err)
			}
			assertObjectHTTPHeaders(t, selfCopy, "no-store", "inline", "", "fr", "")
			if selfCopy.TagCount != 1 {
				t.Fatalf("CopyObject(self replace tags) TagCount = %d, want 1", selfCopy.TagCount)
			}
			gotSelfTags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucketName, Key: "doc-copy-replace.txt"})
			if err != nil {
				t.Fatalf("GetObjectTagging(self): %v", err)
			}
			if !maps.Equal(gotSelfTags.Tags, selfReplaceTags) {
				t.Fatalf("self copy tags = %v, want %v", gotSelfTags.Tags, selfReplaceTags)
			}

			// RenameObject preserves HTTP headers and tags.
			renamed, err := h.store.RenameObject(h.ctx, storage.RenameObjectInput{
				Bucket:    bucketName,
				SourceKey: "doc-copy-default.txt",
				DestKey:   "doc-renamed.txt",
			})
			if err != nil {
				t.Fatalf("RenameObject: %v", err)
			}
			assertObjectHTTPHeaders(t, renamed, "public, max-age=3600", `attachment; filename="doc.txt"`, "gzip", "en-US", "Wed, 21 Oct 2037 07:28:00 GMT")
			if renamed.TagCount != 1 {
				t.Fatalf("RenameObject TagCount = %d, want 1", renamed.TagCount)
			}
			renamedTags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucketName, Key: "doc-renamed.txt"})
			if err != nil {
				t.Fatalf("GetObjectTagging(doc-renamed.txt): %v", err)
			}
			if !maps.Equal(renamedTags.Tags, newTags) {
				t.Fatalf("RenameObject tags = %v, want %v", renamedTags.Tags, newTags)
			}

			// DeleteObjectTagging clears tags and leaves TagCount=0 without changing UpdatedAt.
			delTagOut, err := h.store.DeleteObjectTagging(h.ctx, storage.DeleteObjectTaggingInput{Bucket: bucketName, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("DeleteObjectTagging: %v", err)
			}
			if delTagOut.VersionID != "null" || len(delTagOut.Tags) != 0 {
				t.Fatalf("DeleteObjectTagging = %+v, want empty tags", delTagOut)
			}
			afterDelTags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucketName, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("GetObjectTagging after delete: %v", err)
			}
			if len(afterDelTags.Tags) != 0 {
				t.Fatalf("GetObjectTagging after delete = %v, want empty", afterDelTags.Tags)
			}
			headAfterDelTag, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bucketName, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("HeadObject after DeleteObjectTagging: %v", err)
			}
			if headAfterDelTag.TagCount != 0 {
				t.Fatalf("HeadObject TagCount after DeleteObjectTagging = %d, want 0", headAfterDelTag.TagCount)
			}
			if !headAfterDelTag.UpdatedAt.Equal(origUpdatedAt) {
				t.Fatalf("DeleteObjectTagging mutated UpdatedAt: got %v, want %v", headAfterDelTag.UpdatedAt, origUpdatedAt)
			}

			// PutObject overwrite clears old headers and tags when omitted.
			overwritten, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bucketName,
				Key:           "doc.txt",
				ContentLength: 2,
				Body:          bytes.NewReader([]byte("v2")),
			})
			if err != nil {
				t.Fatalf("PutObject overwrite: %v", err)
			}
			assertObjectHTTPHeaders(t, overwritten, "", "", "", "", "")
			if overwritten.TagCount != 0 {
				t.Fatalf("PutObject overwrite TagCount = %d, want 0", overwritten.TagCount)
			}

			// Multipart upload persists HTTP headers & tags through CompleteMultipartUpload.
			mpTags := map[string]string{"upload": "multipart", "part": "1"}
			up, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
				Bucket:             bucketName,
				Key:                "mp.bin",
				ContentType:        "application/octet-stream",
				CacheControl:       "private, max-age=60",
				ContentDisposition: `attachment; filename="mp.bin"`,
				ContentEncoding:    "br",
				ContentLanguage:    "de",
				Expires:            "Thu, 01 Jan 2037 00:00:00 GMT",
				Tags:               mpTags,
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			if up.CacheControl != "private, max-age=60" || up.ContentEncoding != "br" || !maps.Equal(up.Tags, mpTags) {
				t.Fatalf("CreateMultipartUpload returned %+v, want headers & tags", up)
			}
			part, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
				Bucket:        bucketName,
				Key:           "mp.bin",
				UploadID:      up.UploadID,
				PartNumber:    1,
				ContentLength: 7,
				Body:          bytes.NewReader([]byte("payload")),
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			comp, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
				Bucket:   bucketName,
				Key:      "mp.bin",
				UploadID: up.UploadID,
				Parts:    []storage.CompletePart{{PartNumber: 1, ETag: part.ETag}},
			})
			if err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			assertObjectHTTPHeaders(t, comp, "private, max-age=60", `attachment; filename="mp.bin"`, "br", "de", "Thu, 01 Jan 2037 00:00:00 GMT")
			if comp.TagCount != 2 {
				t.Fatalf("CompleteMultipartUpload TagCount = %d, want 2", comp.TagCount)
			}
			gotMPTags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucketName, Key: "mp.bin"})
			if err != nil {
				t.Fatalf("GetObjectTagging(mp.bin): %v", err)
			}
			if !maps.Equal(gotMPTags.Tags, mpTags) {
				t.Fatalf("CompleteMultipartUpload tags = %v, want %v", gotMPTags.Tags, mpTags)
			}

			// Invalid tags rejected on PutObject, CreateMultipartUpload, CopyObject(REPLACE), PutObjectTagging.
			badTags := map[string]string{"bad!key": "val"}
			if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket: bucketName, Key: "bad.txt", ContentLength: 0, Body: bytes.NewReader(nil), Tags: badTags,
			}); !errors.Is(err, storage.ErrInvalidTag) {
				t.Fatalf("PutObject(bad tags) err = %v, want ErrInvalidTag", err)
			}
			if _, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
				Bucket: bucketName, Key: "bad-mp.bin", Tags: badTags,
			}); !errors.Is(err, storage.ErrInvalidTag) {
				t.Fatalf("CreateMultipartUpload(bad tags) err = %v, want ErrInvalidTag", err)
			}
			if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
				SourceBucket: bucketName, SourceKey: "mp.bin", DestBucket: bucketName, DestKey: "bad-copy.bin",
				TaggingDirective: storage.TaggingDirectiveReplace, Tags: badTags,
			}); !errors.Is(err, storage.ErrInvalidTag) {
				t.Fatalf("CopyObject(bad tags) err = %v, want ErrInvalidTag", err)
			}
			if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
				SourceBucket: bucketName, SourceKey: "mp.bin", DestBucket: bucketName, DestKey: "bad-dir.bin",
				TaggingDirective: "BOGUS",
			}); !errors.Is(err, storage.ErrInvalidArgument) {
				t.Fatalf("CopyObject(bad directive) err = %v, want ErrInvalidArgument", err)
			}
			if _, err := h.store.PutObjectTagging(h.ctx, storage.PutObjectTaggingInput{
				Bucket: bucketName, Key: "mp.bin", Tags: badTags,
			}); !errors.Is(err, storage.ErrInvalidTag) {
				t.Fatalf("PutObjectTagging(bad tags) err = %v, want ErrInvalidTag", err)
			}
		})
	}
}

func TestStoreCrossBackendCopyHeadersAndTags(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, pair := range []struct {
		name string
		kind storage.StorageType
	}{
		{"x-cas", storage.StorageCAS},
		{"x-ft", storage.StorageFiletree},
		{"x-mem", storage.StorageMemory},
	} {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{Name: pair.name, StorageType: pair.kind}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", pair.name, err)
		}
	}

	srcTags := map[string]string{"origin": "cas", "keep": "yes"}
	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:             "x-cas",
		Key:                "src.bin",
		ContentLength:      4,
		Body:               bytes.NewReader([]byte("data")),
		ContentType:        "application/pdf",
		CacheControl:       "max-age=120",
		ContentDisposition: "inline",
		ContentEncoding:    "identity",
		ContentLanguage:    "en",
		Expires:            "Wed, 21 Oct 2037 07:28:00 GMT",
		Tags:               srcTags,
	}); err != nil {
		t.Fatalf("PutObject(x-cas/src.bin): %v", err)
	}

	// cas -> filetree (COPY metadata + COPY tags).
	ftCopy, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "x-cas",
		SourceKey:    "src.bin",
		DestBucket:   "x-ft",
		DestKey:      "copied.bin",
	})
	if err != nil {
		t.Fatalf("CopyObject(cas->filetree): %v", err)
	}
	assertObjectHTTPHeaders(t, ftCopy, "max-age=120", "inline", "identity", "en", "Wed, 21 Oct 2037 07:28:00 GMT")
	if ftCopy.TagCount != 2 {
		t.Fatalf("cas->filetree TagCount = %d, want 2", ftCopy.TagCount)
	}
	ftTags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: "x-ft", Key: "copied.bin"})
	if err != nil {
		t.Fatalf("GetObjectTagging(x-ft/copied.bin): %v", err)
	}
	if !maps.Equal(ftTags.Tags, srcTags) {
		t.Fatalf("cas->filetree tags = %v, want %v", ftTags.Tags, srcTags)
	}

	// filetree -> memory (REPLACE metadata + REPLACE tags).
	memTags := map[string]string{"dest": "mem"}
	memCopy, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket:       "x-ft",
		SourceKey:          "copied.bin",
		DestBucket:         "x-mem",
		DestKey:            "final.bin",
		ContentType:        "text/csv",
		CacheControl:       "no-cache",
		ContentDisposition: "attachment",
		ReplaceMetadata:    true,
		TaggingDirective:   storage.TaggingDirectiveReplace,
		Tags:               memTags,
	})
	if err != nil {
		t.Fatalf("CopyObject(filetree->memory): %v", err)
	}
	assertObjectHTTPHeaders(t, memCopy, "no-cache", "attachment", "", "", "")
	if memCopy.TagCount != 1 {
		t.Fatalf("filetree->memory TagCount = %d, want 1", memCopy.TagCount)
	}
	gotMemTags, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: "x-mem", Key: "final.bin"})
	if err != nil {
		t.Fatalf("GetObjectTagging(x-mem/final.bin): %v", err)
	}
	if !maps.Equal(gotMemTags.Tags, memTags) {
		t.Fatalf("filetree->memory tags = %v, want %v", gotMemTags.Tags, memTags)
	}
}

func TestStoreObjectTaggingRejectsDeleteMarker(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree} {
		bucketName := "dm-" + string(kind)
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{Name: bucketName, StorageType: kind}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bucketName, err)
		}
		obj, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket: bucketName, Key: "deleted.txt", ContentLength: 1, Body: bytes.NewReader([]byte("x")),
		})
		if err != nil {
			t.Fatalf("PutObject: %v", err)
		}
		if _, err := db.Exec(h.ctx, "UPDATE objects SET is_delete_marker = 1 WHERE id = ?", obj.ID); err != nil {
			t.Fatalf("mark is_delete_marker: %v", err)
		}

		if _, err := h.store.GetObjectTagging(h.ctx, storage.GetObjectTaggingInput{Bucket: bucketName, Key: "deleted.txt"}); !errors.Is(err, storage.ErrMethodNotAllowed) {
			t.Fatalf("%s GetObjectTagging(delete marker) err = %v, want ErrMethodNotAllowed", kind, err)
		}
		if _, err := h.store.PutObjectTagging(h.ctx, storage.PutObjectTaggingInput{Bucket: bucketName, Key: "deleted.txt", Tags: map[string]string{"k": "v"}}); !errors.Is(err, storage.ErrMethodNotAllowed) {
			t.Fatalf("%s PutObjectTagging(delete marker) err = %v, want ErrMethodNotAllowed", kind, err)
		}
		if _, err := h.store.DeleteObjectTagging(h.ctx, storage.DeleteObjectTaggingInput{Bucket: bucketName, Key: "deleted.txt"}); !errors.Is(err, storage.ErrMethodNotAllowed) {
			t.Fatalf("%s DeleteObjectTagging(delete marker) err = %v, want ErrMethodNotAllowed", kind, err)
		}
	}
}

func TestMemoryStandaloneAndHydratedBucketMetadata(t *testing.T) {
	t.Parallel()
	// 1. Standalone pure-RAM memory backend (gate == nil).
	memOnly := memory.New(nil, nil)
	ctx := t.Context()
	bkt, err := memOnly.CreateBucket(ctx, storage.CreateBucketInput{Name: "ram-only", StorageType: storage.StorageMemory})
	if err != nil {
		t.Fatalf("CreateBucket(ram-only): %v", err)
	}
	if bkt.VersioningStatus != storage.VersioningUnversioned {
		t.Fatalf("VersioningStatus = %q, want unversioned", bkt.VersioningStatus)
	}
	if _, err := memOnly.GetBucketTagging(ctx, "ram-only"); !errors.Is(err, storage.ErrNoSuchTagSet) {
		t.Fatalf("GetBucketTagging(empty) = %v, want ErrNoSuchTagSet", err)
	}
	wantTags := map[string]string{"mode": "ram"}
	if err := memOnly.PutBucketTagging(ctx, "ram-only", wantTags); err != nil {
		t.Fatalf("PutBucketTagging: %v", err)
	}
	gotTags, err := memOnly.GetBucketTagging(ctx, "ram-only")
	if err != nil || !maps.Equal(gotTags, wantTags) {
		t.Fatalf("GetBucketTagging = (%v, %v), want %v", gotTags, err, wantTags)
	}
	if err := memOnly.DeleteBucketTagging(ctx, "ram-only"); err != nil {
		t.Fatalf("DeleteBucketTagging: %v", err)
	}
	if _, err := memOnly.GetBucketTagging(ctx, "ram-only"); !errors.Is(err, storage.ErrNoSuchTagSet) {
		t.Fatalf("GetBucketTagging(after delete) = %v, want ErrNoSuchTagSet", err)
	}

	// 2. SQLite-backed memory backend restart hydration of tags, versioning_status, lifecycle_json.
	h := newRouterHarness(t)
	if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{Name: "mem-persist", StorageType: storage.StorageMemory}); err != nil {
		t.Fatalf("CreateBucket(mem-persist): %v", err)
	}
	persistTags := map[string]string{"persist": "true", "env": "dev"}
	if err := h.store.PutBucketTagging(h.ctx, "mem-persist", persistTags); err != nil {
		t.Fatalf("PutBucketTagging: %v", err)
	}
	if _, err := db.Exec(h.ctx, "UPDATE buckets SET versioning_status = 'enabled', lifecycle_json = '{\"rules\":[]}' WHERE name = ?", "mem-persist"); err != nil {
		t.Fatalf("update versioning_status & lifecycle_json: %v", err)
	}

	// Fresh memory backend simulating process restart against same SQLite DB.
	restarted := memory.New(sqlitex.NewWriterGate(), nil)
	reloadedBkt, err := restarted.GetBucket(h.ctx, "mem-persist")
	if err != nil {
		t.Fatalf("restarted.GetBucket: %v", err)
	}
	if reloadedBkt.VersioningStatus != storage.VersioningEnabled {
		t.Fatalf("reloaded VersioningStatus = %q, want enabled", reloadedBkt.VersioningStatus)
	}
	if reloadedBkt.LifecycleJSON != `{"rules":[]}` {
		t.Fatalf("reloaded LifecycleJSON = %q, want {\"rules\":[]}", reloadedBkt.LifecycleJSON)
	}
	reloadedTags, err := restarted.GetBucketTagging(h.ctx, "mem-persist")
	if err != nil || !maps.Equal(reloadedTags, persistTags) {
		t.Fatalf("restarted.GetBucketTagging = (%v, %v), want %v", reloadedTags, err, persistTags)
	}
}
