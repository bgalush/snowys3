package storage_test

import (
	"maps"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestStoreTaggingPreservesUpdatedAtAndRenamePreservesHeadersAndTags(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			verifyTaggingTimestampAndRenameHeaders(t, kind, t0)
		})
	}
}

func verifyTaggingTimestampAndRenameHeaders(t *testing.T, kind storage.StorageType, t0 time.Time) {
	t.Helper()
	h := newStoreHarness(t, storagetest.WithVirtualClock(t0))
	bucket := "hdr-tag-" + string(kind)
	h.actions().MustCreateBucket(bucket, kind)

	origTags := map[string]string{"env": "prod", "owner": "alice"}
	putObj := h.actions().MustPut(bucket, "doc.txt", []byte("hello"), func(in *storage.PutObjectInput) {
		in.ContentType = "text/plain"
		in.CacheControl = "public, max-age=3600"
		in.ContentDisposition = `attachment; filename="doc.txt"`
		in.ContentEncoding = "gzip"
		in.ContentLanguage = "en-US"
		in.Expires = "Wed, 21 Oct 2037 07:28:00 GMT"
		in.Tags = origTags
	})

	// Travel 5 minutes forward: PutObjectTagging and DeleteObjectTagging MUST NOT mutate UpdatedAt or ETag.
	h.env.Travel(5 * time.Minute)
	newTags := map[string]string{"stage": "canary"}
	if _, err := h.store.PutObjectTagging(h.env.Context(), storage.PutObjectTaggingInput{
		Bucket: bucket, Key: "doc.txt", Tags: newTags,
	}); err != nil {
		t.Fatalf("PutObjectTagging: %v", err)
	}
	afterPutTag := h.actions().MustHead(bucket, "doc.txt")
	if !afterPutTag.UpdatedAt.Equal(putObj.UpdatedAt) || afterPutTag.ETag != putObj.ETag || afterPutTag.TagCount != 1 {
		t.Fatalf("after PutObjectTagging = (UpdatedAt=%v ETag=%q Tags=%d), want (%v, %q, 1)",
			afterPutTag.UpdatedAt, afterPutTag.ETag, afterPutTag.TagCount, putObj.UpdatedAt, putObj.ETag)
	}

	// RenameObject preserves all 5 HTTP headers and object tags.
	renamed, err := h.store.RenameObject(h.env.Context(), storage.RenameObjectInput{
		Bucket: bucket, SourceKey: "doc.txt", DestKey: "doc-renamed.txt",
	})
	if err != nil {
		t.Fatalf("RenameObject: %v", err)
	}
	if renamed.CacheControl != "public, max-age=3600" ||
		renamed.ContentDisposition != `attachment; filename="doc.txt"` ||
		renamed.ContentEncoding != "gzip" ||
		renamed.ContentLanguage != "en-US" ||
		renamed.Expires != "Wed, 21 Oct 2037 07:28:00 GMT" ||
		renamed.TagCount != 1 {
		t.Fatalf("RenameObject lost headers or tags: %+v", renamed)
	}
	gotTags, err := h.store.GetObjectTagging(h.env.Context(), storage.GetObjectTaggingInput{Bucket: bucket, Key: "doc-renamed.txt"})
	if err != nil || !maps.Equal(gotTags.Tags, newTags) {
		t.Fatalf("renamed object tags = (%v, %v), want %v", gotTags.Tags, err, newTags)
	}

	// DeleteObjectTagging clears tags without altering UpdatedAt or ETag.
	h.env.Travel(5 * time.Minute)
	if _, err := h.store.DeleteObjectTagging(h.env.Context(), storage.DeleteObjectTaggingInput{
		Bucket: bucket, Key: "doc-renamed.txt",
	}); err != nil {
		t.Fatalf("DeleteObjectTagging: %v", err)
	}
	afterDelTag := h.actions().MustHead(bucket, "doc-renamed.txt")
	if !afterDelTag.UpdatedAt.Equal(renamed.UpdatedAt) || afterDelTag.ETag != renamed.ETag || afterDelTag.TagCount != 0 {
		t.Fatalf("after DeleteObjectTagging = (UpdatedAt=%v ETag=%q Tags=%d), want (%v, %q, 0)",
			afterDelTag.UpdatedAt, afterDelTag.ETag, afterDelTag.TagCount, renamed.UpdatedAt, renamed.ETag)
	}
}
