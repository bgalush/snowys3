package filetree

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.laravel.com/db"
	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type modelObject struct {
	data        []byte
	etag        string
	sha256      string
	contentType string
	meta        map[string]string
}

type modelPart struct {
	partNumber int
	data       []byte
	etag       string
}

type modelUpload struct {
	uploadID    string
	key         string
	contentType string
	meta        map[string]string
	parts       map[int]modelPart
}

const rapidFullCheckInterval = 12

type filetreeSM struct {
	ctx         context.Context
	dirs        layout.Dirs
	fb          *FiletreeBackend
	bucket      string
	bucketDir   string
	objects     map[string]modelObject
	uploads     map[string]*modelUpload
	uploadOrder []string
	keyPool     []string
	checkSteps  int
}

func newFiletreeSM(t *rapid.T, h *testHarness, iter int) *filetreeSM {
	if _, err := db.Exec(h.ctx, "DELETE FROM multipart_uploads"); err != nil {
		t.Fatalf("clean multipart_uploads: %v", err)
	}
	if _, err := db.Exec(h.ctx, "DELETE FROM objects"); err != nil {
		t.Fatalf("clean objects: %v", err)
	}
	if _, err := db.Exec(h.ctx, "DELETE FROM buckets"); err != nil {
		t.Fatalf("clean buckets: %v", err)
	}
	if err := os.RemoveAll(h.dirs.BucketsDir); err != nil {
		t.Fatalf("clean buckets dir: %v", err)
	}
	if err := os.MkdirAll(h.dirs.BucketsDir, layout.DirMode); err != nil {
		t.Fatalf("recreate buckets dir: %v", err)
	}

	bucket := fmt.Sprintf("rapid-ft-%d", iter)
	if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
		Name:        bucket,
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket(%s): %v", bucket, err)
	}

	return &filetreeSM{
		ctx:       h.ctx,
		dirs:      h.dirs,
		fb:        h.fb,
		bucket:    bucket,
		bucketDir: filepath.Join(h.dirs.BucketsDir, bucket),
		objects:   make(map[string]modelObject),
		uploads:   make(map[string]*modelUpload),
		keyPool: []string{
			"alpha.txt",
			"empty.bin",
			"dir",
			"dir/one.txt",
			"dir/sub/two.bin",
			"dir0/sibling.txt",
			"2026-12-06T03:00:00Z/event:1.json",
		},
	}
}

func (sm *filetreeSM) pickKey(t *rapid.T) string {
	return rapid.SampledFrom(sm.keyPool).Draw(t, "key")
}

func (sm *filetreeSM) pickPayload(t *rapid.T) []byte {
	n := rapid.IntRange(0, 1024).Draw(t, "size")
	if n == 0 {
		return nil
	}
	return rapid.SliceOfN(rapid.Byte(), n, n).Draw(t, "bytes")
}

func hasPathConflict(objects map[string]modelObject, candidate string) bool {
	if _, exists := objects[candidate]; exists {
		return false
	}
	prefix := candidate + "/"
	for k := range objects {
		if strings.HasPrefix(k, prefix) {
			return true
		}
		if strings.HasPrefix(candidate, k+"/") {
			return true
		}
	}
	return false
}

func (sm *filetreeSM) PutObject(t *rapid.T) {
	key := sm.pickKey(t)
	payload := sm.pickPayload(t)
	useCond := rapid.IntRange(0, 3).Draw(t, "condMode")

	var cond storage.Preconditions
	switch useCond {
	case 1:
		cond.IfNoneMatch = "*"
	case 2:
		if cur, ok := sm.objects[key]; ok {
			cond.IfMatch = cur.etag
		} else {
			cond.IfMatch = "00000000000000000000000000000000"
		}
	case 3:
		cond.IfMatch = "deadbeefdeadbeefdeadbeefdeadbeef"
	}

	ct := rapid.SampledFrom([]string{"", "text/plain", "application/json"}).Draw(t, "ct")
	meta := map[string]string{"tag": rapid.StringMatching(`[a-z0-9]{1,8}`).Draw(t, "tag")}

	obj, err := sm.fb.PutObject(sm.ctx, storage.PutObjectInput{
		Bucket:        sm.bucket,
		Key:           key,
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		ContentType:   ct,
		UserMetadata:  meta,
		Preconditions: cond,
	})

	// Evaluate expected precondition outcome first (preconditions are checked before dir conflict).
	var existingPtr *storage.Object
	if cur, ok := sm.objects[key]; ok {
		existingPtr = &storage.Object{ETag: cur.etag}
	}
	preErr := storage.EvaluatePreconditions(existingPtr, cond, true)
	if preErr != nil {
		if !errors.Is(err, preErr) {
			t.Fatalf("PutObject(%q) err = %v, want %v", key, err, preErr)
		}
		return
	}
	if hasPathConflict(sm.objects, key) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("PutObject(%q) conflict err = %v, want ErrConflict", key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("PutObject(%q) unexpected err = %v", key, err)
	}

	sum := sha256.Sum256(payload)
	normCT := storage.NormalizeContentType(ct)
	sm.objects[key] = modelObject{
		data:        slices.Clone(payload),
		etag:        md5Hex(payload),
		sha256:      hex.EncodeToString(sum[:]),
		contentType: normCT,
		meta:        meta,
	}
	if obj.ETag != sm.objects[key].etag || obj.Size != int64(len(payload)) {
		t.Fatalf("PutObject(%q) returned mismatch obj=%+v", key, obj)
	}
}

func (sm *filetreeSM) GetAndRangeObject(t *rapid.T) {
	key := sm.pickKey(t)
	cur, ok := sm.objects[key]

	out, err := sm.fb.GetObject(sm.ctx, storage.GetObjectInput{Bucket: sm.bucket, Key: key})
	if !ok {
		if !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("GetObject(%q) missing err = %v, want ErrNoSuchKey", key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("GetObject(%q) unexpected err = %v", key, err)
	}
	got := readAllRapid(t, out.Body)
	if !bytes.Equal(got, cur.data) {
		t.Fatalf("GetObject(%q) byte mismatch: got %d bytes, want %d", key, len(got), len(cur.data))
	}
	if out.Object.ETag != cur.etag || out.Object.ContentType != cur.contentType {
		t.Fatalf("GetObject(%q) metadata mismatch: %+v vs %+v", key, out.Object, cur)
	}

	// Random Range GET parity check.
	if len(cur.data) == 0 {
		_, rErr := sm.fb.GetObject(sm.ctx, storage.GetObjectInput{
			Bucket: sm.bucket,
			Key:    key,
			Range:  &storage.ByteRange{Start: 0, End: 0},
		})
		if !errors.Is(rErr, storage.ErrInvalidRange) {
			t.Fatalf("0-byte Range GET(%q) err = %v, want ErrInvalidRange", key, rErr)
		}
		return
	}

	start := rapid.IntRange(0, len(cur.data)-1).Draw(t, "rangeStart")
	end := rapid.IntRange(start, len(cur.data)-1).Draw(t, "rangeEnd")
	rOut, rErr := sm.fb.GetObject(sm.ctx, storage.GetObjectInput{
		Bucket: sm.bucket,
		Key:    key,
		Range:  &storage.ByteRange{Start: int64(start), End: int64(end)},
	})
	if rErr != nil {
		t.Fatalf("Range GET(%q, %d-%d) err = %v", key, start, end, rErr)
	}
	if rOut.StatusCode != http.StatusPartialContent || rOut.ContentRange == nil {
		t.Fatalf("Range GET(%q) status=%d contentRange=%v", key, rOut.StatusCode, rOut.ContentRange)
	}
	rGot := readAllRapid(t, rOut.Body)
	if !bytes.Equal(rGot, cur.data[start:end+1]) {
		t.Fatalf("Range GET(%q, %d-%d) byte mismatch", key, start, end)
	}
}

func (sm *filetreeSM) DeleteObject(t *rapid.T) {
	key := sm.pickKey(t)
	_, err := sm.fb.DeleteObject(sm.ctx, storage.DeleteObjectInput{Bucket: sm.bucket, Key: key})
	if hasPathConflict(sm.objects, key) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("DeleteObject(%q) conflict err = %v, want ErrConflict", key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("DeleteObject(%q) unexpected err = %v", key, err)
	}
	delete(sm.objects, key)
}

func (sm *filetreeSM) CopyObject(t *rapid.T) {
	srcKey := sm.pickKey(t)
	dstKey := sm.pickKey(t)

	_, err := sm.fb.CopyObject(sm.ctx, storage.CopyObjectInput{
		SourceBucket: sm.bucket,
		SourceKey:    srcKey,
		DestBucket:   sm.bucket,
		DestKey:      dstKey,
	})

	srcObj, ok := sm.objects[srcKey]
	if !ok {
		if !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("CopyObject(%q->%q) missing src err = %v, want ErrNoSuchKey", srcKey, dstKey, err)
		}
		return
	}
	if srcKey != dstKey && hasPathConflict(sm.objects, dstKey) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("CopyObject(%q->%q) conflict err = %v, want ErrConflict", srcKey, dstKey, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CopyObject(%q->%q) unexpected err = %v", srcKey, dstKey, err)
	}
	etag := srcObj.etag
	if srcKey != dstKey {
		etag = md5Hex(srcObj.data)
	}
	sm.objects[dstKey] = modelObject{
		data:        slices.Clone(srcObj.data),
		etag:        etag,
		sha256:      srcObj.sha256,
		contentType: srcObj.contentType,
		meta:        srcObj.meta,
	}
}

func (sm *filetreeSM) RenameObject(t *rapid.T) {
	srcKey := sm.pickKey(t)
	dstKey := sm.pickKey(t)

	_, err := sm.fb.RenameObject(sm.ctx, storage.RenameObjectInput{
		Bucket:    sm.bucket,
		SourceKey: srcKey,
		DestKey:   dstKey,
	})

	srcObj, ok := sm.objects[srcKey]
	if !ok {
		if !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("RenameObject(%q->%q) missing src err = %v, want ErrNoSuchKey", srcKey, dstKey, err)
		}
		return
	}
	if srcKey == dstKey {
		if err != nil {
			t.Fatalf("RenameObject self-rename(%q) err = %v", srcKey, err)
		}
		return
	}
	if hasPathConflict(sm.objects, dstKey) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("RenameObject(%q->%q) conflict err = %v, want ErrConflict", srcKey, dstKey, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("RenameObject(%q->%q) unexpected err = %v", srcKey, dstKey, err)
	}
	delete(sm.objects, srcKey)
	sm.objects[dstKey] = srcObj
}

func (sm *filetreeSM) CreateMultipartUpload(t *rapid.T) {
	key := sm.pickKey(t)
	up, err := sm.fb.CreateMultipartUpload(sm.ctx, storage.CreateMultipartUploadInput{
		Bucket:       sm.bucket,
		Key:          key,
		ContentType:  "application/octet-stream",
		UserMetadata: map[string]string{"mp": "yes"},
	})
	if hasPathConflict(sm.objects, key) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("CreateMultipartUpload(%q) conflict err = %v, want ErrConflict", key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%q) err = %v", key, err)
	}
	sm.uploads[up.UploadID] = &modelUpload{
		uploadID:    up.UploadID,
		key:         key,
		contentType: storage.DefaultContentType,
		meta:        map[string]string{"mp": "yes"},
		parts:       make(map[int]modelPart),
	}
	sm.uploadOrder = append(sm.uploadOrder, up.UploadID)
}

func (sm *filetreeSM) UploadPart(t *rapid.T) {
	if len(sm.uploads) == 0 {
		return
	}
	uploadID := sm.pickUploadID(t)
	up := sm.uploads[uploadID]
	partNum := rapid.IntRange(1, 3).Draw(t, "partNum")
	payload := sm.pickPayload(t)

	part, err := sm.fb.UploadPart(sm.ctx, storage.UploadPartInput{
		Bucket:        sm.bucket,
		Key:           up.key,
		UploadID:      uploadID,
		PartNumber:    partNum,
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("UploadPart(%s, %d) err = %v", uploadID, partNum, err)
	}
	up.parts[partNum] = modelPart{
		partNumber: partNum,
		data:       slices.Clone(payload),
		etag:       part.ETag,
	}
}

func (sm *filetreeSM) UploadPartCopy(t *rapid.T) {
	if len(sm.uploads) == 0 {
		return
	}
	uploadID := sm.pickUploadID(t)
	up := sm.uploads[uploadID]
	partNum := rapid.IntRange(1, 3).Draw(t, "partNum")
	srcKey := sm.pickKey(t)

	srcObj, ok := sm.objects[srcKey]
	var copyRange *storage.ByteRange
	var expectedData []byte
	expectInvalidRange := false
	if ok && rapid.Bool().Draw(t, "useRange") {
		if len(srcObj.data) == 0 {
			copyRange = &storage.ByteRange{Start: 0, End: 0}
			expectInvalidRange = true
		} else {
			start := rapid.IntRange(0, len(srcObj.data)-1).Draw(t, "copyStart")
			end := rapid.IntRange(start, len(srcObj.data)-1).Draw(t, "copyEnd")
			copyRange = &storage.ByteRange{Start: int64(start), End: int64(end)}
			expectedData = srcObj.data[start : end+1]
		}
	} else if ok {
		expectedData = srcObj.data
	}

	part, err := sm.fb.UploadPartCopy(sm.ctx, storage.UploadPartCopyInput{
		SourceBucket:    sm.bucket,
		SourceKey:       srcKey,
		DestBucket:      sm.bucket,
		DestKey:         up.key,
		UploadID:        uploadID,
		PartNumber:      partNum,
		CopySourceRange: copyRange,
	})
	if !ok {
		if !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("UploadPartCopy(%q) missing src err = %v, want ErrNoSuchKey", srcKey, err)
		}
		return
	}
	if expectInvalidRange {
		if !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("UploadPartCopy(%q) 0-byte range err = %v, want ErrInvalidRange", srcKey, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("UploadPartCopy(%q) unexpected err = %v", srcKey, err)
	}
	up.parts[partNum] = modelPart{
		partNumber: partNum,
		data:       slices.Clone(expectedData),
		etag:       part.ETag,
	}
}

func (sm *filetreeSM) CompleteMultipartUpload(t *rapid.T) {
	if len(sm.uploads) == 0 {
		return
	}
	uploadID := sm.pickUploadID(t)
	up := sm.uploads[uploadID]
	if len(up.parts) == 0 {
		return
	}

	// Pick either a single part (always valid regardless of size) or all uploaded parts.
	nums := make([]int, 0, len(up.parts))
	for n := range up.parts {
		nums = append(nums, n)
	}
	sort.Ints(nums)

	singleOnly := rapid.Bool().Draw(t, "singlePart")
	if singleOnly && len(nums) > 1 {
		nums = nums[:1]
	}

	reqParts := make([]storage.CompletePart, len(nums))
	var combined []byte
	var partETags []string
	expectTooSmall := false
	for i, n := range nums {
		p := up.parts[n]
		reqParts[i] = storage.CompletePart{PartNumber: n, ETag: p.etag}
		partETags = append(partETags, p.etag)
		combined = append(combined, p.data...)
		if i < len(nums)-1 && int64(len(p.data)) < storage.MinMultipartPartSize {
			expectTooSmall = true
		}
	}

	obj, err := sm.fb.CompleteMultipartUpload(sm.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   sm.bucket,
		Key:      up.key,
		UploadID: uploadID,
		Parts:    reqParts,
	})
	if expectTooSmall {
		if !errors.Is(err, storage.ErrEntityTooSmall) {
			t.Fatalf("CompleteMultipartUpload small non-final err = %v, want ErrEntityTooSmall", err)
		}
		return
	}
	if hasPathConflict(sm.objects, up.key) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("CompleteMultipartUpload(%q) conflict err = %v, want ErrConflict", up.key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CompleteMultipartUpload(%q) unexpected err = %v", up.key, err)
	}

	wantETag, _ := storage.ComputeMultipartETag(partETags)
	sum := sha256.Sum256(combined)
	sm.objects[up.key] = modelObject{
		data:        combined,
		etag:        wantETag,
		sha256:      hex.EncodeToString(sum[:]),
		contentType: up.contentType,
		meta:        up.meta,
	}
	sm.removeUpload(uploadID)
	if obj.ETag != wantETag || obj.Size != int64(len(combined)) {
		t.Fatalf("CompleteMultipartUpload(%q) mismatch: got=%+v", up.key, obj)
	}
}

func (sm *filetreeSM) AbortMultipartUpload(t *rapid.T) {
	if len(sm.uploads) == 0 {
		return
	}
	uploadID := sm.pickUploadID(t)
	up := sm.uploads[uploadID]
	if err := sm.fb.AbortMultipartUpload(sm.ctx, storage.AbortMultipartUploadInput{
		Bucket:   sm.bucket,
		Key:      up.key,
		UploadID: uploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload(%s): %v", uploadID, err)
	}
	sm.removeUpload(uploadID)
}

func (sm *filetreeSM) ListObjectsV2(t *rapid.T) {
	prefix := rapid.SampledFrom([]string{"", "dir/", "d"}).Draw(t, "prefix")
	maxKeys := rapid.IntRange(1, 3).Draw(t, "maxKeys")

	var gotKeys []string
	var token string
	for {
		out, err := sm.fb.ListObjectsV2(sm.ctx, storage.ListObjectsInput{
			Bucket:            sm.bucket,
			Prefix:            prefix,
			ContinuationToken: token,
			MaxKeys:           &maxKeys,
		})
		if err != nil {
			t.Fatalf("ListObjectsV2: %v", err)
		}
		for _, o := range out.Contents {
			gotKeys = append(gotKeys, o.Key)
		}
		if !out.IsTruncated {
			break
		}
		token = out.NextContinuationToken
	}

	var wantKeys []string
	for k := range sm.objects {
		if strings.HasPrefix(k, prefix) {
			wantKeys = append(wantKeys, k)
		}
	}
	sort.Strings(wantKeys)
	if !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("ListObjectsV2(%q) = %v, want %v", prefix, gotKeys, wantKeys)
	}
}

func (sm *filetreeSM) pickUploadID(t *rapid.T) string {
	idx := rapid.IntRange(0, len(sm.uploadOrder)-1).Draw(t, "uploadIdx")
	return sm.uploadOrder[idx]
}

func (sm *filetreeSM) removeUpload(uploadID string) {
	delete(sm.uploads, uploadID)
	for i, id := range sm.uploadOrder {
		if id == uploadID {
			sm.uploadOrder = append(sm.uploadOrder[:i], sm.uploadOrder[i+1:]...)
			return
		}
	}
}

func (sm *filetreeSM) Check(t *rapid.T) {
	sm.checkFast(t)
	sm.checkSteps++
	if sm.checkSteps%rapidFullCheckInterval == 0 {
		sm.checkFullBody(t)
	}
}

func (sm *filetreeSM) checkFast(t *rapid.T) {
	b, err := sm.fb.GetBucket(sm.ctx, sm.bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	var expectedObjectBytes int64
	for _, mObj := range sm.objects {
		expectedObjectBytes += int64(len(mObj.data))
	}
	var expectedStagedBytes int64
	for _, up := range sm.uploads {
		for _, p := range up.parts {
			expectedStagedBytes += int64(len(p.data))
		}
	}
	wantLogical := expectedObjectBytes + expectedStagedBytes
	if b.LogicalBytes != wantLogical || b.ObjectCount != int64(len(sm.objects)) {
		t.Fatalf("bucket counters = (bytes=%d, count=%d), want (bytes=%d, count=%d)",
			b.LogicalBytes, b.ObjectCount, wantLogical, len(sm.objects))
	}
}

func (sm *filetreeSM) checkFull(t *rapid.T) {
	sm.checkFast(t)
	sm.checkFullBody(t)
}

func (sm *filetreeSM) checkFullBody(t *rapid.T) {
	// 1. Walk bucket root on disk (excluding .snowy-staging) -> 1:1 parity with model & SQLite.
	diskFiles := make(map[string][]byte)
	stagingFiles := make(map[string]int64)

	err := filepath.WalkDir(sm.bucketDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == sm.bucketDir {
			return nil
		}
		rel, err := filepath.Rel(sm.bucketDir, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == stagingDirName || strings.HasPrefix(relSlash, stagingDirName+"/") {
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			stagingFiles[relSlash] = info.Size()
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			t.Fatalf("unexpected symlink %s", relSlash)
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		diskFiles[relSlash] = data
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", sm.bucketDir, err)
	}

	// Verify 1:1 disk files == model objects (byte-for-byte).
	if len(diskFiles) != len(sm.objects) {
		t.Fatalf("disk file count = %d, model object count = %d", len(diskFiles), len(sm.objects))
	}
	var expectedObjectBytes int64
	for k, mObj := range sm.objects {
		dBytes, ok := diskFiles[k]
		if !ok {
			t.Fatalf("model object %q missing on disk", k)
		}
		if !bytes.Equal(dBytes, mObj.data) {
			t.Fatalf("disk content mismatch for %q", k)
		}
		expectedObjectBytes += int64(len(mObj.data))
	}

	// Verify SQLite objects rows match 1:1 with disk/model.
	b, err := sm.fb.GetBucket(sm.ctx, sm.bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	type sqlObj struct {
		Key  string `db:"key"`
		Size int64  `db:"size"`
	}
	rows, err := db.Select[sqlObj](sm.ctx, "SELECT key, size FROM objects WHERE bucket_id = ?", b.ID)
	if err != nil {
		t.Fatalf("select sqlite objects: %v", err)
	}
	if len(rows) != len(diskFiles) {
		t.Fatalf("sqlite objects count = %d, disk count = %d", len(rows), len(diskFiles))
	}
	for _, r := range rows {
		dBytes, ok := diskFiles[r.Key]
		if !ok || int64(len(dBytes)) != r.Size {
			t.Fatalf("sqlite/disk mismatch for key %q (sqlite=%d, disk=%d, ok=%v)", r.Key, r.Size, len(dBytes), ok)
		}
	}

	// Verify .snowy-staging contains ONLY active multipart part files (zero leaked tmp/bak/aborted files).
	expectedStaging := make(map[string]int64)
	var expectedStagedBytes int64
	for uid, up := range sm.uploads {
		for pn, p := range up.parts {
			rel := fmt.Sprintf("%s/mp-%s/%d.part", stagingDirName, uid, pn)
			expectedStaging[rel] = int64(len(p.data))
			expectedStagedBytes += int64(len(p.data))
		}
	}
	if len(stagingFiles) != len(expectedStaging) {
		t.Fatalf("staging files = %v, expected active parts = %v", stagingFiles, expectedStaging)
	}
	for rel, sz := range expectedStaging {
		gotSz, ok := stagingFiles[rel]
		if !ok || gotSz != sz {
			t.Fatalf("staging file %q mismatch: got=%d (ok=%v) want=%d", rel, gotSz, ok, sz)
		}
	}

	// Verify exact bucket logical_bytes & object_count counters.
	wantLogical := expectedObjectBytes + expectedStagedBytes
	if b.LogicalBytes != wantLogical || b.ObjectCount != int64(len(sm.objects)) {
		t.Fatalf("bucket counters = (bytes=%d, count=%d), want (bytes=%d, count=%d)",
			b.LogicalBytes, b.ObjectCount, wantLogical, len(sm.objects))
	}
}

func readAllRapid(t *rapid.T, rc io.ReadCloser) []byte {
	t.Helper()
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return b
}

func TestFiletreeBackendStateMachine(t *testing.T) {
	t.Parallel()

	ctx, dirs := openMigratedTestApp(t, t.TempDir())
	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})
	fb, err := New(Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	h := &testHarness{ctx: ctx, dirs: dirs, gate: gate, qm: qm, fb: fb}

	var iter int
	rapid.Check(t, func(t *rapid.T) {
		iter++
		sm := newFiletreeSM(t, h, iter)
		t.Repeat(rapid.StateMachineActions(sm))
		sm.checkFull(t)
	})
}
