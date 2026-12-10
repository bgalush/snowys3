package storage_test

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 Content-MD5 verification in tests
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

type testHarness struct {
	ctx   context.Context
	dirs  layout.Dirs
	store *storage.Store
}

func newRouterHarness(t *testing.T) *testHarness {
	t.Helper()

	base := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: base})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	_, ctx := testutil.OpenMigratedApp(t, dirs.DataDir, dirs.DBPath())

	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})

	casBackend, err := cas.New(cas.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftBackend, err := filetree.New(filetree.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	memBackend := memory.New(gate, qm)

	return &testHarness{
		ctx:   ctx,
		dirs:  dirs,
		store: storage.NewStore(casBackend, ftBackend, memBackend),
	}
}

func readAllAndClose(t *testing.T, rc io.ReadCloser) []byte {
	t.Helper()
	if rc == nil {
		return nil
	}
	defer func() {
		if err := rc.Close(); err != nil {
			t.Errorf("close body: %v", err)
		}
	}()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	return data
}

func TestStoreBucketLifecycleAndValidation(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	if h.store.Kind() != "" {
		t.Fatalf("Store.Kind() = %q, want empty", h.store.Kind())
	}
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		b, err := h.store.BackendFor(kind)
		if err != nil {
			t.Fatalf("BackendFor(%s): %v", kind, err)
		}
		if b.Kind() != kind {
			t.Fatalf("BackendFor(%s).Kind() = %q", kind, b.Kind())
		}
	}
	if _, err := h.store.BackendFor(storage.StorageType("tape")); !errors.Is(err, storage.ErrInvalidStorageType) {
		t.Fatalf("BackendFor(tape) err = %v, want ErrInvalidStorageType", err)
	}

	for _, badName := range []string{"", "BAD", "ab", "a..b"} {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        badName,
			StorageType: storage.StorageCAS,
		}); !errors.Is(err, storage.ErrInvalidBucketName) {
			t.Fatalf("CreateBucket(%q) err = %v, want ErrInvalidBucketName", badName, err)
		}
	}

	if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "bad-type-bucket",
		StorageType: storage.StorageType("glacier"),
	}); !errors.Is(err, storage.ErrInvalidStorageType) {
		t.Fatalf("CreateBucket(glacier) err = %v, want ErrInvalidStorageType", err)
	}

	if _, err := h.store.GetBucket(h.ctx, "missing-bucket"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("GetBucket(missing) err = %v, want ErrNoSuchBucket", err)
	}

	buckets := []struct {
		name string
		kind storage.StorageType
	}{
		{name: "bucket-cas", kind: storage.StorageCAS},
		{name: "bucket-ft", kind: storage.StorageFiletree},
		{name: "bucket-mem", kind: storage.StorageMemory},
	}

	for _, bk := range buckets {
		created, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        bk.name,
			StorageType: bk.kind,
		})
		if err != nil {
			t.Fatalf("CreateBucket(%s): %v", bk.name, err)
		}
		if created.StorageType != bk.kind {
			t.Fatalf("created.StorageType = %q, want %q", created.StorageType, bk.kind)
		}

		got, err := h.store.GetBucket(h.ctx, bk.name)
		if err != nil {
			t.Fatalf("GetBucket(%s): %v", bk.name, err)
		}
		if got.Name != bk.name || got.StorageType != bk.kind {
			t.Fatalf("GetBucket(%s) = %+v", bk.name, got)
		}

		if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        bk.name,
			Key:           "item.txt",
			ContentLength: 5,
			Body:          strings.NewReader("hello"),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", bk.name, err)
		}

		if err := h.store.DeleteBucket(h.ctx, bk.name); !errors.Is(err, storage.ErrBucketNotEmpty) {
			t.Fatalf("DeleteBucket(%s non-empty) err = %v, want ErrBucketNotEmpty", bk.name, err)
		}

		if _, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{
			Bucket: bk.name,
			Key:    "item.txt",
		}); err != nil {
			t.Fatalf("DeleteObject(%s): %v", bk.name, err)
		}

		if err := h.store.DeleteBucket(h.ctx, bk.name); err != nil {
			t.Fatalf("DeleteBucket(%s empty): %v", bk.name, err)
		}
		if _, err := h.store.GetBucket(h.ctx, bk.name); !errors.Is(err, storage.ErrNoSuchBucket) {
			t.Fatalf("GetBucket(%s after delete) err = %v, want ErrNoSuchBucket", bk.name, err)
		}
	}
}

func TestStoreCrossKindCopyObject(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	kindBuckets := map[storage.StorageType]string{
		storage.StorageCAS:      "src-cas",
		storage.StorageFiletree: "src-ft",
		storage.StorageMemory:   "src-mem",
	}
	for kind, name := range kindBuckets {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        name,
			StorageType: kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", name, err)
		}
	}

	payload := bytes.Repeat([]byte("snowys3-cross-kind-payload-"), 128)
	pairs := []struct {
		src storage.StorageType
		dst storage.StorageType
	}{
		{storage.StorageCAS, storage.StorageFiletree},
		{storage.StorageFiletree, storage.StorageCAS},
		{storage.StorageMemory, storage.StorageCAS},
		{storage.StorageCAS, storage.StorageMemory},
		{storage.StorageFiletree, storage.StorageMemory},
		{storage.StorageMemory, storage.StorageFiletree},
	}

	for _, p := range pairs {
		srcBucket := kindBuckets[p.src]
		dstBucket := kindBuckets[p.dst]
		srcKey := "from-" + string(p.src) + ".bin"
		dstPreserve := "to-" + string(p.dst) + "-from-" + string(p.src) + "-preserve.bin"
		dstReplace := "to-" + string(p.dst) + "-from-" + string(p.src) + "-replace.bin"

		srcObj, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        srcBucket,
			Key:           srcKey,
			ContentLength: int64(len(payload)),
			Body:          bytes.NewReader(payload),
			ContentType:   "application/x-snowy-test",
			UserMetadata:  map[string]string{"x-amz-meta-origin": string(p.src)},
		})
		if err != nil {
			t.Fatalf("PutObject(%s/%s): %v", srcBucket, srcKey, err)
		}

		// ReplaceMetadata: false preserves source ContentType and UserMetadata.
		copiedPreserve, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
			SourceBucket:    srcBucket,
			SourceKey:       srcKey,
			DestBucket:      dstBucket,
			DestKey:         dstPreserve,
			ReplaceMetadata: false,
			ContentType:     "text/plain",
			UserMetadata:    map[string]string{"ignored": "yes"},
		})
		if err != nil {
			t.Fatalf("CopyObject(%s->%s preserve): %v", p.src, p.dst, err)
		}
		if copiedPreserve.ContentType != "application/x-snowy-test" || copiedPreserve.UserMetadata["origin"] != string(p.src) {
			t.Fatalf("preserve metadata mismatch (%s->%s): ct=%q meta=%#v", p.src, p.dst, copiedPreserve.ContentType, copiedPreserve.UserMetadata)
		}

		getPreserve, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: dstBucket, Key: dstPreserve})
		if err != nil {
			t.Fatalf("GetObject(%s/%s): %v", dstBucket, dstPreserve, err)
		}
		gotBytes := readAllAndClose(t, getPreserve.Body)
		if !bytes.Equal(gotBytes, payload) {
			t.Fatalf("byte parity mismatch on %s->%s", p.src, p.dst)
		}

		// ReplaceMetadata: true replaces ContentType and UserMetadata.
		copiedReplace, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
			SourceBucket:    srcBucket,
			SourceKey:       srcKey,
			DestBucket:      dstBucket,
			DestKey:         dstReplace,
			ReplaceMetadata: true,
			ContentType:     "text/markdown",
			UserMetadata:    map[string]string{"x-amz-meta-target": string(p.dst)},
		})
		if err != nil {
			t.Fatalf("CopyObject(%s->%s replace): %v", p.src, p.dst, err)
		}
		if copiedReplace.ContentType != "text/markdown" || copiedReplace.UserMetadata["target"] != string(p.dst) || len(copiedReplace.UserMetadata) != 1 {
			t.Fatalf("replace metadata mismatch (%s->%s): ct=%q meta=%#v", p.src, p.dst, copiedReplace.ContentType, copiedReplace.UserMetadata)
		}

		// SourcePreconditions: IfNoneMatch matching source must map ErrNotModified -> ErrPreconditionFailed (412).
		if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
			SourceBucket: srcBucket,
			SourceKey:    srcKey,
			DestBucket:   dstBucket,
			DestKey:      "should-not-exist",
			SourcePreconditions: storage.Preconditions{
				IfNoneMatch: `"` + srcObj.ETag + `"`,
			},
		}); !errors.Is(err, storage.ErrPreconditionFailed) {
			t.Fatalf("CopyObject(%s->%s IfNoneMatch) err = %v, want ErrPreconditionFailed", p.src, p.dst, err)
		}
	}

	// Nonexistent SourceVersionID returns ErrNoSuchVersion.
	if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket:    "src-cas",
		SourceKey:       "from-cas.bin",
		SourceVersionID: "v1",
		DestBucket:      "src-ft",
		DestKey:         "ver.bin",
	}); !errors.Is(err, storage.ErrNoSuchVersion) {
		t.Fatalf("CopyObject(SourceVersionID=v1) err = %v, want ErrNoSuchVersion", err)
	}

	// Destination QuotaManager enforcement (max_bytes and max_objects).
	if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "dst-cap-bytes",
		StorageType: storage.StorageFiletree,
		MaxBytes:    100,
	}); err != nil {
		t.Fatalf("CreateBucket(dst-cap-bytes): %v", err)
	}
	if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "src-cas",
		SourceKey:    "from-cas.bin",
		DestBucket:   "dst-cap-bytes",
		DestKey:      "too-big.bin",
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("CopyObject exceeding dst max_bytes err = %v, want ErrQuotaExceeded", err)
	}

	if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "dst-cap-objs",
		StorageType: storage.StorageMemory,
		MaxObjects:  1,
	}); err != nil {
		t.Fatalf("CreateBucket(dst-cap-objs): %v", err)
	}
	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "dst-cap-objs",
		Key:           "zero.bin",
		ContentLength: 0,
		Body:          bytes.NewReader(nil),
	}); err != nil {
		t.Fatalf("PutObject(dst-cap-objs): %v", err)
	}
	if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "src-ft",
		SourceKey:    "from-filetree.bin",
		DestBucket:   "dst-cap-objs",
		DestKey:      "second-obj.bin",
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("CopyObject exceeding dst max_objects err = %v, want ErrQuotaExceeded", err)
	}
}

func TestStoreCrossKindUploadPartCopyAndCompleteMultipart(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, bk := range []struct {
		name string
		kind storage.StorageType
	}{
		{name: "mp-src-cas", kind: storage.StorageCAS},
		{name: "mp-src-mem", kind: storage.StorageMemory},
		{name: "mp-dst-ft", kind: storage.StorageFiletree},
	} {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        bk.name,
			StorageType: bk.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bk.name, err)
		}
	}

	// Non-final part must be >= 5 MiB.
	part1Data := bytes.Repeat([]byte("A"), storage.MinMultipartPartSize+123)
	part2FullData := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
	part2SliceRange := &storage.ByteRange{Start: 10, End: 35} // "ABCDEFGHIJKLMNOPQRSTUVWXYZ" (26 bytes)
	part2Expected := part2FullData[10:36]

	src1, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "mp-src-cas",
		Key:           "big-part.bin",
		ContentLength: int64(len(part1Data)),
		Body:          bytes.NewReader(part1Data),
	})
	if err != nil {
		t.Fatalf("PutObject(part1 source): %v", err)
	}
	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "mp-src-mem",
		Key:           "slice-src.bin",
		ContentLength: int64(len(part2FullData)),
		Body:          bytes.NewReader(part2FullData),
	}); err != nil {
		t.Fatalf("PutObject(part2 source): %v", err)
	}
	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "mp-src-cas",
		Key:           "empty.bin",
		ContentLength: 0,
		Body:          bytes.NewReader(nil),
	}); err != nil {
		t.Fatalf("PutObject(empty source): %v", err)
	}

	up, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
		Bucket:      "mp-dst-ft",
		Key:         "assembled.bin",
		ContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	// Validation checks on UploadPartCopy.
	if _, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket: "mp-src-cas",
		SourceKey:    "big-part.bin",
		DestBucket:   "mp-dst-ft",
		DestKey:      "assembled.bin",
		UploadID:     up.UploadID,
		PartNumber:   0,
	}); !errors.Is(err, storage.ErrInvalidPart) {
		t.Fatalf("UploadPartCopy part 0 err = %v, want ErrInvalidPart", err)
	}
	if _, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "mp-src-cas",
		SourceKey:       "empty.bin",
		DestBucket:      "mp-dst-ft",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 0, End: 0},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("UploadPartCopy 0-byte source with range err = %v, want ErrInvalidRange", err)
	}
	if _, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "mp-src-cas",
		SourceKey:       "big-part.bin",
		DestBucket:      "mp-dst-ft",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Suffix: 10, End: -1},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("UploadPartCopy suffix range err = %v, want ErrInvalidRange", err)
	}
	if _, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "mp-src-cas",
		SourceKey:       "big-part.bin",
		DestBucket:      "mp-dst-ft",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Suffix: -1, Start: 0, End: 0},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("UploadPartCopy negative suffix range err = %v, want ErrInvalidRange", err)
	}
	// Out-of-bounds CopySourceRange (End >= srcSize) must reject without clamping.
	if _, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "mp-src-cas",
		SourceKey:       "big-part.bin",
		DestBucket:      "mp-dst-ft",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      1,
		CopySourceRange: &storage.ByteRange{Start: 0, End: src1.Size + 10},
	}); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("UploadPartCopy out-of-bounds range err = %v, want ErrInvalidRange", err)
	}
	if _, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket: "mp-src-cas",
		SourceKey:    "big-part.bin",
		DestBucket:   "mp-dst-ft",
		DestKey:      "assembled.bin",
		UploadID:     up.UploadID,
		PartNumber:   1,
		SourcePreconditions: storage.Preconditions{
			IfNoneMatch: `"` + src1.ETag + `"`,
		},
	}); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("UploadPartCopy IfNoneMatch err = %v, want ErrPreconditionFailed", err)
	}

	// Copy Part 1 (cas -> filetree, full object).
	cp1, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket: "mp-src-cas",
		SourceKey:    "big-part.bin",
		DestBucket:   "mp-dst-ft",
		DestKey:      "assembled.bin",
		UploadID:     up.UploadID,
		PartNumber:   1,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy part 1: %v", err)
	}

	// Copy Part 2 (memory -> filetree, with CopySourceRange).
	cp2, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket:    "mp-src-mem",
		SourceKey:       "slice-src.bin",
		DestBucket:      "mp-dst-ft",
		DestKey:         "assembled.bin",
		UploadID:        up.UploadID,
		PartNumber:      2,
		CopySourceRange: part2SliceRange,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy part 2: %v", err)
	}

	uploadsList, err := h.store.ListMultipartUploads(h.ctx, storage.ListMultipartUploadsInput{Bucket: "mp-dst-ft"})
	if err != nil {
		t.Fatalf("ListMultipartUploads: %v", err)
	}
	if len(uploadsList.Uploads) != 1 || uploadsList.Uploads[0].UploadID != up.UploadID {
		t.Fatalf("unexpected ListMultipartUploads: %+v", uploadsList)
	}

	partsList, err := h.store.ListParts(h.ctx, storage.ListPartsInput{
		Bucket:   "mp-dst-ft",
		Key:      "assembled.bin",
		UploadID: up.UploadID,
	})
	if err != nil {
		t.Fatalf("ListParts: %v", err)
	}
	if len(partsList.Parts) != 2 {
		t.Fatalf("ListParts len = %d, want 2", len(partsList.Parts))
	}

	completed, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   "mp-dst-ft",
		Key:      "assembled.bin",
		UploadID: up.UploadID,
		Parts: []storage.CompletePart{
			{PartNumber: 1, ETag: cp1.ETag},
			{PartNumber: 2, ETag: cp2.ETag},
		},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	expected := append(append([]byte(nil), part1Data...), part2Expected...)
	if completed.Size != int64(len(expected)) {
		t.Fatalf("completed.Size = %d, want %d", completed.Size, len(expected))
	}
	gotOut, err := h.store.GetObject(h.ctx, storage.GetObjectInput{
		Bucket: "mp-dst-ft",
		Key:    "assembled.bin",
	})
	if err != nil {
		t.Fatalf("GetObject(assembled): %v", err)
	}
	gotData := readAllAndClose(t, gotOut.Body)
	if !bytes.Equal(gotData, expected) {
		t.Fatalf("assembled object mismatch: len=%d want=%d", len(gotData), len(expected))
	}

	// Verify AbortMultipartUpload routing through Store.
	abUp, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
		Bucket: "mp-dst-ft",
		Key:    "aborted.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(abort): %v", err)
	}
	if _, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
		SourceBucket: "mp-src-cas",
		SourceKey:    "empty.bin",
		DestBucket:   "mp-dst-ft",
		DestKey:      "aborted.bin",
		UploadID:     abUp.UploadID,
		PartNumber:   1,
	}); err != nil {
		t.Fatalf("UploadPartCopy(empty source): %v", err)
	}
	if err := h.store.AbortMultipartUpload(h.ctx, storage.AbortMultipartUploadInput{
		Bucket:   "mp-dst-ft",
		Key:      "aborted.bin",
		UploadID: abUp.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
}

func TestStoreIntraKindCopies(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, bk := range []struct {
		name string
		kind storage.StorageType
	}{
		{name: "cas-a", kind: storage.StorageCAS},
		{name: "cas-b", kind: storage.StorageCAS},
		{name: "mem-a", kind: storage.StorageMemory},
		{name: "mem-b", kind: storage.StorageMemory},
		{name: "ft-a", kind: storage.StorageFiletree},
		{name: "ft-b", kind: storage.StorageFiletree},
	} {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        bk.name,
			StorageType: bk.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bk.name, err)
		}
	}

	// 1. Intra-kind cas -> cas: zero-copy shares single blob row and single file on disk.
	casPayload := []byte("cas-zero-copy-shared-blob-payload")
	sum := sha256.Sum256(casPayload)
	shaHex := hex.EncodeToString(sum[:])

	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "cas-a",
		Key:           "orig.txt",
		ContentLength: int64(len(casPayload)),
		Body:          bytes.NewReader(casPayload),
	}); err != nil {
		t.Fatalf("PutObject(cas-a): %v", err)
	}
	if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "cas-a",
		SourceKey:    "orig.txt",
		DestBucket:   "cas-b",
		DestKey:      "copy.txt",
	}); err != nil {
		t.Fatalf("CopyObject(cas->cas): %v", err)
	}

	blobRows, err := db.SelectOne[int](h.ctx, "SELECT COUNT(*) FROM blobs WHERE sha256 = ?", shaHex)
	if err != nil {
		t.Fatalf("count blobs: %v", err)
	}
	if blobRows != 1 {
		t.Fatalf("blobs count for shared CAS copy = %d, want 1", blobRows)
	}
	var diskBlobs int
	if walkErr := filepath.WalkDir(h.dirs.CASBlobsDir(), func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			diskBlobs++
		}
		return nil
	}); walkErr != nil {
		t.Fatalf("WalkDir(CASBlobsDir): %v", walkErr)
	}
	if diskBlobs != 1 {
		t.Fatalf("on-disk blob files = %d, want 1", diskBlobs)
	}

	// 2. Intra-kind memory -> memory: zero-copy copy survives source deletion.
	memPayload := []byte("memory-zero-copy-payload")
	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "mem-a",
		Key:           "orig.txt",
		ContentLength: int64(len(memPayload)),
		Body:          bytes.NewReader(memPayload),
	}); err != nil {
		t.Fatalf("PutObject(mem-a): %v", err)
	}
	if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "mem-a",
		SourceKey:    "orig.txt",
		DestBucket:   "mem-b",
		DestKey:      "copy.txt",
	}); err != nil {
		t.Fatalf("CopyObject(mem->mem): %v", err)
	}
	if _, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: "mem-a", Key: "orig.txt"}); err != nil {
		t.Fatalf("DeleteObject(mem-a): %v", err)
	}
	memOut, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: "mem-b", Key: "copy.txt"})
	if err != nil {
		t.Fatalf("GetObject(mem-b): %v", err)
	}
	if got := readAllAndClose(t, memOut.Body); !bytes.Equal(got, memPayload) {
		t.Fatalf("mem->mem copy mismatch: %q", got)
	}

	// 3. Intra-kind filetree -> filetree: streaming copy creates independent POSIX file.
	ftPayload := []byte("filetree-streaming-copy-payload")
	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "ft-a",
		Key:           "dir/orig.txt",
		ContentLength: int64(len(ftPayload)),
		Body:          bytes.NewReader(ftPayload),
	}); err != nil {
		t.Fatalf("PutObject(ft-a): %v", err)
	}
	if _, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: "ft-a",
		SourceKey:    "dir/orig.txt",
		DestBucket:   "ft-b",
		DestKey:      "other/copy.txt",
	}); err != nil {
		t.Fatalf("CopyObject(ft->ft): %v", err)
	}
	if _, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: "ft-a", Key: "dir/orig.txt"}); err != nil {
		t.Fatalf("DeleteObject(ft-a): %v", err)
	}
	ftOut, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: "ft-b", Key: "other/copy.txt"})
	if err != nil {
		t.Fatalf("GetObject(ft-b): %v", err)
	}
	if got := readAllAndClose(t, ftOut.Body); !bytes.Equal(got, ftPayload) {
		t.Fatalf("ft->ft copy mismatch: %q", got)
	}
}

func TestStoreRenameAndOpenRange(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, bk := range []struct {
		name string
		kind storage.StorageType
	}{
		{name: "ren-cas", kind: storage.StorageCAS},
		{name: "ren-ft", kind: storage.StorageFiletree},
		{name: "ren-mem", kind: storage.StorageMemory},
	} {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        bk.name,
			StorageType: bk.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bk.name, err)
		}

		payload := []byte("rename-payload-" + string(bk.kind))
		if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        bk.name,
			Key:           "old/key.txt",
			ContentLength: int64(len(payload)),
			Body:          bytes.NewReader(payload),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", bk.name, err)
		}

		// Cross-bucket rename rejected.
		if _, err := h.store.RenameObject(h.ctx, storage.RenameObjectInput{
			Bucket:       bk.name,
			SourceBucket: "other-bucket",
			SourceKey:    "old/key.txt",
			DestKey:      "new/key.txt",
		}); !errors.Is(err, storage.ErrInvalidArgument) {
			t.Fatalf("cross-bucket RenameObject(%s) err = %v, want ErrInvalidArgument", bk.name, err)
		}

		// Versioned rename rejected.
		if _, err := h.store.RenameObject(h.ctx, storage.RenameObjectInput{
			Bucket:          bk.name,
			SourceKey:       "old/key.txt",
			SourceVersionID: "v1",
			DestKey:         "new/key.txt",
		}); !errors.Is(err, storage.ErrInvalidArgument) {
			t.Fatalf("versioned RenameObject(%s) err = %v, want ErrInvalidArgument", bk.name, err)
		}

		if _, err := h.store.RenameObject(h.ctx, storage.RenameObjectInput{
			Bucket:    bk.name,
			SourceKey: "old/key.txt",
			DestKey:   "new/key.txt",
		}); err != nil {
			t.Fatalf("RenameObject(%s): %v", bk.name, err)
		}
		if _, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bk.name, Key: "old/key.txt"}); !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("HeadObject(old key %s) err = %v, want ErrNoSuchKey", bk.name, err)
		}
		// SourceBucket-only rename fallback must work identically across all 3 backends (cas, filetree, memory).
		if _, err := h.store.RenameObject(h.ctx, storage.RenameObjectInput{
			SourceBucket: bk.name,
			SourceKey:    "new/key.txt",
			DestKey:      "final/key.txt",
		}); err != nil {
			t.Fatalf("SourceBucket-only RenameObject(%s): %v", bk.name, err)
		}
		out, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bk.name, Key: "final/key.txt"})
		if err != nil {
			t.Fatalf("GetObject(final key %s): %v", bk.name, err)
		}
		if got := readAllAndClose(t, out.Body); !bytes.Equal(got, payload) {
			t.Fatalf("renamed payload(%s) = %q, want %q", bk.name, got, payload)
		}
	}

	// OpenRange delegation via Store for CAS blob.
	rangePayload := []byte("0123456789abcdefghij")
	sum := sha256.Sum256(rangePayload)
	shaHex := hex.EncodeToString(sum[:])

	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "ren-cas",
		Key:           "range.bin",
		ContentLength: int64(len(rangePayload)),
		Body:          bytes.NewReader(rangePayload),
	}); err != nil {
		t.Fatalf("PutObject(range.bin): %v", err)
	}

	type blobRow struct {
		ID         int64  `db:"id"`
		SHA256     string `db:"sha256"`
		Size       int64  `db:"size"`
		StoredSize int64  `db:"stored_size"`
		Encoding   string `db:"encoding"`
		StorageKey string `db:"storage_key"`
	}
	br, err := db.SelectOne[blobRow](h.ctx, "SELECT id, sha256, size, stored_size, encoding, storage_key FROM blobs WHERE sha256 = ?", shaHex)
	if err != nil {
		t.Fatalf("select blobRow: %v", err)
	}

	rc, err := h.store.OpenRange(h.ctx, storage.Blob{
		ID:         br.ID,
		SHA256:     br.SHA256,
		Size:       br.Size,
		StoredSize: br.StoredSize,
		Encoding:   storage.BlobEncoding(br.Encoding),
		StorageKey: br.StorageKey,
	}, 5, 10)
	if err != nil {
		t.Fatalf("Store.OpenRange: %v", err)
	}
	gotSlice := readAllAndClose(t, rc)
	if !bytes.Equal(gotSlice, rangePayload[5:15]) {
		t.Fatalf("OpenRange bytes = %q, want %q", gotSlice, rangePayload[5:15])
	}
}

func TestStoreFiletreeSelfCopyNearQuotaWithReplaceMetadata(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        "ft-self-quota",
		StorageType: storage.StorageFiletree,
		MaxBytes:    100,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	payload := bytes.Repeat([]byte("S"), 80)
	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "ft-self-quota",
		Key:           "item.bin",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		ContentType:   "application/octet-stream",
		UserMetadata:  map[string]string{"x-amz-meta-gen": "1"},
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	copied, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket:    "ft-self-quota",
		SourceKey:       "item.bin",
		DestBucket:      "ft-self-quota",
		DestKey:         "item.bin",
		ReplaceMetadata: true,
		ContentType:     "text/plain",
		UserMetadata:    map[string]string{"x-amz-meta-gen": "2"},
	})
	if err != nil {
		t.Fatalf("self CopyObject near quota failed: %v", err)
	}
	if copied.Size != 80 || copied.ContentType != "text/plain" || copied.UserMetadata["gen"] != "2" {
		t.Fatalf("unexpected copied metadata: size=%d ct=%q meta=%#v", copied.Size, copied.ContentType, copied.UserMetadata)
	}

	out, err := h.store.GetObject(h.ctx, storage.GetObjectInput{
		Bucket: "ft-self-quota",
		Key:    "item.bin",
	})
	if err != nil {
		t.Fatalf("GetObject after self-copy: %v", err)
	}
	if got := readAllAndClose(t, out.Body); !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch after self-copy: len=%d want=%d", len(got), len(payload))
	}

	bk, err := h.store.GetBucket(h.ctx, "ft-self-quota")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bk.LogicalBytes != 80 || bk.ObjectCount != 1 {
		t.Fatalf("bucket counters after self-copy = (%d, %d), want (80, 1)", bk.LogicalBytes, bk.ObjectCount)
	}
}

func TestStoreChecksumsAcrossAllBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	payload := []byte("123456789")
	md5Sum := md5.Sum(payload) // #nosec G401 -- S3 Content-MD5 verification
	goodMD5 := base64.StdEncoding.EncodeToString(md5Sum[:])
	badMD5Sum := md5.Sum([]byte("corrupted")) // #nosec G401 -- S3 Content-MD5 verification
	badMD5 := base64.StdEncoding.EncodeToString(badMD5Sum[:])

	kinds := []struct {
		bucket string
		kind   storage.StorageType
	}{
		{"chk-cas", storage.StorageCAS},
		{"chk-ft", storage.StorageFiletree},
		{"chk-mem", storage.StorageMemory},
	}

	algVectors := []struct {
		alg  storage.ChecksumAlgorithm
		want string
	}{
		{storage.ChecksumCRC32, "y/Q5Jg=="},
		{storage.ChecksumCRC32C, "4waSgw=="},
		{storage.ChecksumSHA1, "98O8HYCOBHMq32eZZczDTKeuNEE="},
		{storage.ChecksumSHA256, "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU="},
		{storage.ChecksumCRC64NVME, "rosUhgp5mIg="},
	}

	for _, bk := range kinds {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        bk.bucket,
			StorageType: bk.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bk.bucket, err)
		}

		// 1. Valid PutObject across all 5 checksum algorithms + Content-MD5.
		for _, v := range algVectors {
			key := "put-" + strings.ToLower(string(v.alg)) + ".bin"
			obj, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bk.bucket,
				Key:           key,
				ContentLength: int64(len(payload)),
				Body:          bytes.NewReader(payload),
				Checksum: storage.ChecksumSpec{
					ContentMD5: goodMD5,
					Algorithm:  v.alg,
					Expected:   v.want,
				},
			})
			if err != nil {
				t.Fatalf("PutObject(%s, %s): %v", bk.bucket, v.alg, err)
			}
			if obj.Checksum.Algorithm != v.alg || obj.Checksum.Value != v.want {
				t.Fatalf("PutObject(%s, %s) checksum = %+v, want {%s %s}", bk.bucket, v.alg, obj.Checksum, v.alg, v.want)
			}
		}

		// 2. Content-MD5 mismatch leaves no object and does not advance counters.
		before, err := h.store.GetBucket(h.ctx, bk.bucket)
		if err != nil {
			t.Fatalf("GetBucket(%s before bad md5): %v", bk.bucket, err)
		}
		if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        bk.bucket,
			Key:           "bad-md5.bin",
			ContentLength: int64(len(payload)),
			Body:          bytes.NewReader(payload),
			Checksum:      storage.ChecksumSpec{ContentMD5: badMD5},
		}); !errors.Is(err, storage.ErrBadDigest) {
			t.Fatalf("PutObject(%s bad MD5) err = %v, want ErrBadDigest", bk.bucket, err)
		}
		if _, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bk.bucket, Key: "bad-md5.bin"}); !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("HeadObject(%s bad-md5.bin) err = %v, want ErrNoSuchKey", bk.bucket, err)
		}
		after, err := h.store.GetBucket(h.ctx, bk.bucket)
		if err != nil {
			t.Fatalf("GetBucket(%s after bad md5): %v", bk.bucket, err)
		}
		if after.LogicalBytes != before.LogicalBytes || after.ObjectCount != before.ObjectCount {
			t.Fatalf("bucket %s counters drifted on bad MD5: before=(%d,%d) after=(%d,%d)", bk.bucket, before.LogicalBytes, before.ObjectCount, after.LogicalBytes, after.ObjectCount)
		}

		// 3. Invalid base64 Content-MD5 -> ErrInvalidDigest.
		if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        bk.bucket,
			Key:           "invalid-md5.bin",
			ContentLength: int64(len(payload)),
			Body:          bytes.NewReader(payload),
			Checksum:      storage.ChecksumSpec{ContentMD5: "!!!"},
		}); !errors.Is(err, storage.ErrInvalidDigest) {
			t.Fatalf("PutObject(%s invalid MD5) err = %v, want ErrInvalidDigest", bk.bucket, err)
		}

		// 4. Deferred trailer (aws-chunked) match & mismatch on PutObject and UploadPart.
		trailerObj, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        bk.bucket,
			Key:           "trailer-ok.bin",
			ContentLength: -1,
			Body:          bytes.NewReader(payload),
			Checksum: storage.ChecksumSpec{
				Algorithm: storage.ChecksumCRC64NVME,
				ResolveTrailer: func() (storage.ChecksumTrailer, error) {
					return storage.ChecksumTrailer{
						Algorithm: storage.ChecksumCRC64NVME,
						Expected:  "rosUhgp5mIg=",
					}, nil
				},
			},
		})
		if err != nil {
			t.Fatalf("PutObject(%s trailer ok): %v", bk.bucket, err)
		}
		if trailerObj.Checksum.Algorithm != storage.ChecksumCRC64NVME || trailerObj.Checksum.Value != "rosUhgp5mIg=" {
			t.Fatalf("PutObject(%s trailer ok) checksum = %+v", bk.bucket, trailerObj.Checksum)
		}

		if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        bk.bucket,
			Key:           "trailer-bad.bin",
			ContentLength: -1,
			Body:          bytes.NewReader(payload),
			Checksum: storage.ChecksumSpec{
				Algorithm: storage.ChecksumCRC64NVME,
				ResolveTrailer: func() (storage.ChecksumTrailer, error) {
					return storage.ChecksumTrailer{
						Algorithm: storage.ChecksumCRC64NVME,
						Expected:  "AAAAAAAAAAA=",
					}, nil
				},
			},
		}); !errors.Is(err, storage.ErrBadDigest) {
			t.Fatalf("PutObject(%s trailer bad) err = %v, want ErrBadDigest", bk.bucket, err)
		}
		if _, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bk.bucket, Key: "trailer-bad.bin"}); !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("HeadObject(%s trailer-bad.bin) err = %v, want ErrNoSuchKey", bk.bucket, err)
		}

		up, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
			Bucket: bk.bucket,
			Key:    "mp-checksum.bin",
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload(%s): %v", bk.bucket, err)
		}

		part, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
			Bucket:        bk.bucket,
			Key:           "mp-checksum.bin",
			UploadID:      up.UploadID,
			PartNumber:    1,
			ContentLength: int64(len(payload)),
			Body:          bytes.NewReader(payload),
			Checksum: storage.ChecksumSpec{
				ContentMD5: goodMD5,
				Algorithm:  storage.ChecksumCRC32C,
				ResolveTrailer: func() (storage.ChecksumTrailer, error) {
					return storage.ChecksumTrailer{
						Algorithm: storage.ChecksumCRC32C,
						Expected:  "4waSgw==",
					}, nil
				},
			},
		})
		if err != nil {
			t.Fatalf("UploadPart(%s checksum ok): %v", bk.bucket, err)
		}
		if part.Checksum.Algorithm != storage.ChecksumCRC32C || part.Checksum.Value != "4waSgw==" {
			t.Fatalf("UploadPart(%s) checksum = %+v", bk.bucket, part.Checksum)
		}

		if _, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
			Bucket:        bk.bucket,
			Key:           "mp-checksum.bin",
			UploadID:      up.UploadID,
			PartNumber:    2,
			ContentLength: int64(len(payload)),
			Body:          bytes.NewReader(payload),
			Checksum: storage.ChecksumSpec{
				Algorithm: storage.ChecksumCRC32C,
				Expected:  "AAAAAA==",
			},
		}); !errors.Is(err, storage.ErrBadDigest) {
			t.Fatalf("UploadPart(%s bad checksum) err = %v, want ErrBadDigest", bk.bucket, err)
		}

		parts, err := h.store.ListParts(h.ctx, storage.ListPartsInput{
			Bucket:   bk.bucket,
			Key:      "mp-checksum.bin",
			UploadID: up.UploadID,
		})
		if err != nil {
			t.Fatalf("ListParts(%s): %v", bk.bucket, err)
		}
		if len(parts.Parts) != 1 || parts.Parts[0].PartNumber != 1 {
			t.Fatalf("ListParts(%s) = %+v, want only part 1", bk.bucket, parts.Parts)
		}
	}
}

func TestStoreListBucketsAndUpdateBucket(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	// Create buckets out of lexical order across all 3 kinds.
	for _, bk := range []struct {
		name string
		kind storage.StorageType
	}{
		{"z-mem", storage.StorageMemory},
		{"a-cas", storage.StorageCAS},
		{"m-ft", storage.StorageFiletree},
	} {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        bk.name,
			StorageType: bk.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bk.name, err)
		}
	}

	// Put an object in z-mem so RAM counters diverge from SQLite's 0 baseline.
	if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
		Bucket:        "z-mem",
		Key:           "live.txt",
		ContentLength: 11,
		Body:          strings.NewReader("hello-world"),
	}); err != nil {
		t.Fatalf("PutObject(z-mem): %v", err)
	}

	listed, err := h.store.ListBuckets(h.ctx)
	if err != nil {
		t.Fatalf("ListBuckets: %v", err)
	}
	gotNames := make([]string, len(listed))
	for i, b := range listed {
		gotNames[i] = b.Name
	}
	if !slices.Equal(gotNames, []string{"a-cas", "m-ft", "z-mem"}) {
		t.Fatalf("ListBuckets order = %v, want [a-cas m-ft z-mem]", gotNames)
	}
	if listed[2].LogicalBytes != 11 || listed[2].ObjectCount != 1 {
		t.Fatalf("z-mem live counters in ListBuckets = (%d, %d), want (11, 1)", listed[2].LogicalBytes, listed[2].ObjectCount)
	}

	// UpdateBucket across all 3 kinds and verify persistence + quota enforcement.
	anonRead := storage.AccessDownload
	corsJSON := `[{"AllowedOrigins":["*"],"AllowedMethods":["GET"]}]`
	maxBytes := int64(20)
	maxObjects := int64(5)

	for _, name := range []string{"a-cas", "m-ft", "z-mem"} {
		updated, err := h.store.UpdateBucket(h.ctx, storage.UpdateBucketInput{
			Name:            name,
			AnonymousAccess: &anonRead,
			CORSRules:       &corsJSON,
			MaxBytes:        &maxBytes,
			MaxObjects:      &maxObjects,
			SetOwnerID:      true,
			OwnerID:         nil,
		})
		if err != nil {
			t.Fatalf("UpdateBucket(%s): %v", name, err)
		}
		if updated.AnonymousAccess != anonRead || updated.CORSRules != corsJSON || updated.MaxBytes != maxBytes || updated.MaxObjects != maxObjects {
			t.Fatalf("UpdateBucket(%s) returned %+v", name, updated)
		}

		fetched, err := h.store.GetBucket(h.ctx, name)
		if err != nil {
			t.Fatalf("GetBucket(%s): %v", name, err)
		}
		if fetched.AnonymousAccess != anonRead || fetched.CORSRules != corsJSON || fetched.MaxBytes != maxBytes || fetched.MaxObjects != maxObjects {
			t.Fatalf("GetBucket(%s) after update = %+v", name, fetched)
		}

		// Verify SQLite row was also updated (including for memory buckets).
		rowMax, err := db.SelectOne[int64](h.ctx, "SELECT max_bytes FROM buckets WHERE name = ?", name)
		if err != nil || rowMax != maxBytes {
			t.Fatalf("SQLite max_bytes for %s = (%d, %v), want %d", name, rowMax, err, maxBytes)
		}

		// Updated MaxBytes=20 must be enforced immediately on PutObject.
		if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        name,
			Key:           "oversize.bin",
			ContentLength: 25,
			Body:          bytes.NewReader(bytes.Repeat([]byte("x"), 25)),
		}); !errors.Is(err, storage.ErrQuotaExceeded) {
			t.Fatalf("PutObject(%s exceeding updated MaxBytes) err = %v, want ErrQuotaExceeded", name, err)
		}
	}

	// Validation & not-found errors.
	neg := int64(-1)
	if _, err := h.store.UpdateBucket(h.ctx, storage.UpdateBucketInput{
		Name:     "a-cas",
		MaxBytes: &neg,
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("UpdateBucket(negative MaxBytes) err = %v, want ErrInvalidArgument", err)
	}
	badAnon := storage.AnonymousAccess("public-everything")
	if _, err := h.store.UpdateBucket(h.ctx, storage.UpdateBucketInput{
		Name:            "a-cas",
		AnonymousAccess: &badAnon,
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("UpdateBucket(invalid AnonymousAccess) err = %v, want ErrInvalidArgument", err)
	}
	if _, err := h.store.UpdateBucket(h.ctx, storage.UpdateBucketInput{
		Name:            "does-not-exist",
		AnonymousAccess: &anonRead,
	}); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("UpdateBucket(missing) err = %v, want ErrNoSuchBucket", err)
	}
}

func TestConcurrentBucketConfigMutationsPreserveMemoryMirrorConsistency(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	const bucket = "mem-concurrent-cfg"
	if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        bucket,
		StorageType: storage.StorageMemory,
	}); err != nil {
		t.Fatalf("CreateBucket(%s): %v", bucket, err)
	}

	memBackend, err := h.store.BackendFor(storage.StorageMemory)
	if err != nil {
		t.Fatalf("BackendFor(memory): %v", err)
	}

	const workers = 8
	const iterations = 15
	errCh := make(chan error, workers*iterations)
	var wg sync.WaitGroup

	for w := range workers {
		wg.Go(func() {
			for i := range iterations {
				switch (w + i) % 4 {
				case 0:
					errCh <- h.store.PutPublicAccessBlock(h.ctx, bucket, storage.PublicAccessBlock{
						BlockPublicAcls:       (w+i)%2 == 0,
						IgnorePublicAcls:      w%2 == 0,
						BlockPublicPolicy:     i%2 == 0,
						RestrictPublicBuckets: (w+i)%3 == 0,
					})
				case 1:
					errCh <- h.store.PutBucketTagging(h.ctx, bucket, map[string]string{
						"worker": fmt.Sprintf("w%d", w),
						"iter":   fmt.Sprintf("i%d", i),
					})
				case 2:
					lc := fmt.Sprintf(`{"rules":[{"id":"r-%d-%d","status":"Enabled","prefix":"p%d/","expiration_days":%d}]}`, w, i, w, i+1)
					errCh <- h.store.PutBucketLifecycle(h.ctx, bucket, lc)
				case 3:
					errCh <- h.store.PutBucketWebsite(h.ctx, bucket, storage.WebsiteConfig{
						IndexDocument: &storage.WebsiteIndexDocument{
							Suffix: fmt.Sprintf("index-%d-%d.html", w, i),
						},
					})
				}
			}
		})
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent bucket config mutation failed: %v", err)
		}
	}

	// Verify the RAM mirror matches the committed SQLite row on every mirrored field.
	sqlRow, err := storage.SelectSQLiteBucketRowByName(h.ctx, bucket)
	if err != nil {
		t.Fatalf("SelectSQLiteBucketRowByName: %v", err)
	}
	wantBucket, err := sqlRow.ToBucket()
	if err != nil {
		t.Fatalf("sqlRow.ToBucket: %v", err)
	}
	gotMemBucket, err := memBackend.GetBucket(h.ctx, bucket)
	if err != nil {
		t.Fatalf("memBackend.GetBucket: %v", err)
	}

	if !reflect.DeepEqual(gotMemBucket.PublicAccessBlock, wantBucket.PublicAccessBlock) {
		t.Fatalf("RAM PublicAccessBlock = %+v, want SQLite %+v", gotMemBucket.PublicAccessBlock, wantBucket.PublicAccessBlock)
	}
	if gotMemBucket.LifecycleJSON != wantBucket.LifecycleJSON {
		t.Fatalf("RAM LifecycleJSON = %q, want SQLite %q", gotMemBucket.LifecycleJSON, wantBucket.LifecycleJSON)
	}
	if !reflect.DeepEqual(gotMemBucket.WebsiteConfig, wantBucket.WebsiteConfig) {
		t.Fatalf("RAM WebsiteConfig = %+v, want SQLite %+v", gotMemBucket.WebsiteConfig, wantBucket.WebsiteConfig)
	}
	if !gotMemBucket.UpdatedAt.Equal(wantBucket.UpdatedAt) {
		t.Fatalf("RAM UpdatedAt = %v, want SQLite %v", gotMemBucket.UpdatedAt, wantBucket.UpdatedAt)
	}
}

func TestObjectLockAllowsWhitespaceOnlyKeys(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		bucket := "ws-lock-" + string(kind)
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:              bucket,
			StorageType:       kind,
			ObjectLockEnabled: true,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bucket, err)
		}

		const wsKey = " "
		if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
			Bucket:        bucket,
			Key:           wsKey,
			ContentLength: 5,
			Body:          strings.NewReader("space"),
		}); err != nil {
			t.Fatalf("PutObject(%s, %q): %v", bucket, wsKey, err)
		}

		retainUntil := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
		if err := h.store.PutObjectRetention(h.ctx, storage.PutObjectRetentionInput{
			Bucket: bucket,
			Key:    wsKey,
			Retention: &storage.ObjectRetention{
				Mode:            storage.RetentionModeGovernance,
				RetainUntilDate: retainUntil,
			},
		}); err != nil {
			t.Fatalf("PutObjectRetention(%s, %q): %v", bucket, wsKey, err)
		}
		gotRet, err := h.store.GetObjectRetention(h.ctx, storage.GetObjectRetentionInput{
			Bucket: bucket,
			Key:    wsKey,
		})
		if err != nil {
			t.Fatalf("GetObjectRetention(%s, %q): %v", bucket, wsKey, err)
		}
		if gotRet.Mode != storage.RetentionModeGovernance || !gotRet.RetainUntilDate.Equal(retainUntil) {
			t.Fatalf("GetObjectRetention(%s, %q) = %+v, want GOVERNANCE/%v", bucket, wsKey, gotRet, retainUntil)
		}

		if err := h.store.PutObjectLegalHold(h.ctx, storage.PutObjectLegalHoldInput{
			Bucket: bucket,
			Key:    wsKey,
			Status: storage.LegalHoldOn,
		}); err != nil {
			t.Fatalf("PutObjectLegalHold(%s, %q): %v", bucket, wsKey, err)
		}
		gotLH, err := h.store.GetObjectLegalHold(h.ctx, storage.GetObjectLegalHoldInput{
			Bucket: bucket,
			Key:    wsKey,
		})
		if err != nil {
			t.Fatalf("GetObjectLegalHold(%s, %q): %v", bucket, wsKey, err)
		}
		if gotLH.Status != storage.LegalHoldOn {
			t.Fatalf("GetObjectLegalHold(%s, %q) = %+v, want ON", bucket, wsKey, gotLH)
		}

		// Empty key must still be rejected with ErrInvalidKey.
		if _, err := h.store.GetObjectRetention(h.ctx, storage.GetObjectRetentionInput{Bucket: bucket, Key: ""}); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("GetObjectRetention(empty key) err = %v, want ErrInvalidKey", err)
		}
		if err := h.store.PutObjectRetention(h.ctx, storage.PutObjectRetentionInput{Bucket: bucket, Key: ""}); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("PutObjectRetention(empty key) err = %v, want ErrInvalidKey", err)
		}
		if _, err := h.store.GetObjectLegalHold(h.ctx, storage.GetObjectLegalHoldInput{Bucket: bucket, Key: ""}); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("GetObjectLegalHold(empty key) err = %v, want ErrInvalidKey", err)
		}
		if err := h.store.PutObjectLegalHold(h.ctx, storage.PutObjectLegalHoldInput{Bucket: bucket, Key: "", Status: storage.LegalHoldOn}); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("PutObjectLegalHold(empty key) err = %v, want ErrInvalidKey", err)
		}
	}
}
