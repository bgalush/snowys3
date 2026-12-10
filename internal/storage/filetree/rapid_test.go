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
	"maps"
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

const (
	rapidMinMultipartPartSize = 64 << 10 // 64 KiB for fast multi-part completion parity under -race
	rapidFullCheckInterval    = 12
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
	bucket      string
	key         string
	contentType string
	meta        map[string]string
	parts       map[int]modelPart
}

func (u *modelUpload) stagedBytes() int64 {
	var total int64
	for _, p := range u.parts {
		total += int64(len(p.data))
	}
	return total
}

type filetreeSM struct {
	ctx         context.Context
	dirs        layout.Dirs
	quota       *quota.Manager
	fb          *FiletreeBackend
	buckets     []string
	objects     map[string]map[string]modelObject // bucket -> key -> modelObject
	uploads     map[string]*modelUpload           // uploadID -> *modelUpload
	uploadOrder []string
	keyPool     []string
	largePool   [][]byte
	checkSteps  int
}

func newFiletreeSM(t *rapid.T, h *testHarness, largePool [][]byte, iter int) *filetreeSM {
	for _, stmt := range []string{
		"DELETE FROM object_parts",
		"DELETE FROM multipart_parts",
		"DELETE FROM multipart_uploads",
		"DELETE FROM objects",
		"DELETE FROM buckets",
	} {
		if _, err := db.Exec(h.ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := os.RemoveAll(h.dirs.BucketsDir); err != nil {
		t.Fatalf("clean buckets dir: %v", err)
	}
	if err := os.MkdirAll(h.dirs.BucketsDir, layout.DirMode); err != nil {
		t.Fatalf("recreate buckets dir: %v", err)
	}

	buckets := []string{
		fmt.Sprintf("rapid-ft-a-%d", iter),
		fmt.Sprintf("rapid-ft-b-%d", iter),
	}
	objects := make(map[string]map[string]modelObject, len(buckets))
	for _, b := range buckets {
		if _, err := h.fb.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        b,
			StorageType: storage.StorageFiletree,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", b, err)
		}
		objects[b] = make(map[string]modelObject)
	}

	return &filetreeSM{
		ctx:       h.ctx,
		dirs:      h.dirs,
		quota:     h.qm,
		fb:        h.fb,
		buckets:   buckets,
		objects:   objects,
		uploads:   make(map[string]*modelUpload),
		largePool: largePool,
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

func (sm *filetreeSM) pickBucket(t *rapid.T, label string) string {
	return rapid.SampledFrom(sm.buckets).Draw(t, label)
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

func pickContentType(t *rapid.T) string {
	return rapid.SampledFrom([]string{"", "text/plain", "application/octet-stream", "application/json"}).Draw(t, "ct")
}

func pickUserMeta(t *rapid.T) map[string]string {
	return rapid.SampledFrom([]map[string]string{
		nil,
		{"tag": "one"},
		{"env": "prod", "owner": "rapid"},
	}).Draw(t, "meta")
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
	bucket := sm.pickBucket(t, "bucket")
	key := sm.pickKey(t)
	payload := sm.pickPayload(t)
	useCond := rapid.IntRange(0, 3).Draw(t, "condMode")

	var cond storage.Preconditions
	switch useCond {
	case 1:
		cond.IfNoneMatch = "*"
	case 2:
		if cur, ok := sm.objects[bucket][key]; ok {
			cond.IfMatch = cur.etag
		} else {
			cond.IfMatch = "00000000000000000000000000000000"
		}
	case 3:
		cond.IfMatch = "deadbeefdeadbeefdeadbeefdeadbeef"
	}

	ct := pickContentType(t)
	meta := pickUserMeta(t)
	unknownLen := rapid.Bool().Draw(t, "unknownLen")
	contentLen := int64(len(payload))
	if unknownLen {
		contentLen = -1
	}

	obj, err := sm.fb.PutObject(sm.ctx, storage.PutObjectInput{
		Bucket:        bucket,
		Key:           key,
		ContentLength: contentLen,
		Body:          bytes.NewReader(payload),
		ContentType:   ct,
		UserMetadata:  meta,
		Preconditions: cond,
	})

	var existingPtr *storage.Object
	if cur, ok := sm.objects[bucket][key]; ok {
		existingPtr = &storage.Object{ETag: cur.etag}
	}
	preErr := storage.EvaluatePreconditions(existingPtr, cond, true)
	if preErr != nil {
		if !errors.Is(err, preErr) {
			t.Fatalf("PutObject(%s/%q) err = %v, want %v", bucket, key, err, preErr)
		}
		return
	}
	if hasPathConflict(sm.objects[bucket], key) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("PutObject(%s/%q) conflict err = %v, want ErrConflict", bucket, key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("PutObject(%s/%q) unexpected err = %v", bucket, key, err)
	}

	normMeta, _ := storage.NormalizeAndValidateUserMetadata(meta)
	sum := sha256.Sum256(payload)
	normCT := storage.NormalizeContentType(ct)
	sm.objects[bucket][key] = modelObject{
		data:        slices.Clone(payload),
		etag:        md5Hex(payload),
		sha256:      hex.EncodeToString(sum[:]),
		contentType: normCT,
		meta:        normMeta,
	}
	if obj.ETag != sm.objects[bucket][key].etag || obj.Size != int64(len(payload)) {
		t.Fatalf("PutObject(%s/%q) returned mismatch obj=%+v", bucket, key, obj)
	}
}

func (sm *filetreeSM) GetAndRangeObject(t *rapid.T) {
	bucket := sm.pickBucket(t, "bucket")
	key := sm.pickKey(t)
	cur, ok := sm.objects[bucket][key]

	out, err := sm.fb.GetObject(sm.ctx, storage.GetObjectInput{Bucket: bucket, Key: key})
	if !ok {
		if !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("GetObject(%s/%q) missing err = %v, want ErrNoSuchKey", bucket, key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("GetObject(%s/%q) unexpected err = %v", bucket, key, err)
	}
	got := readAllRapid(t, out.Body)
	if !bytes.Equal(got, cur.data) {
		t.Fatalf("GetObject(%s/%q) byte mismatch: got %d bytes, want %d", bucket, key, len(got), len(cur.data))
	}
	if out.Object.ETag != cur.etag || out.Object.ContentType != cur.contentType {
		t.Fatalf("GetObject(%s/%q) metadata mismatch: %+v vs %+v", bucket, key, out.Object, cur)
	}

	if len(cur.data) == 0 {
		_, rErr := sm.fb.GetObject(sm.ctx, storage.GetObjectInput{
			Bucket: bucket,
			Key:    key,
			Range:  &storage.ByteRange{Start: 0, End: 0},
		})
		if !errors.Is(rErr, storage.ErrInvalidRange) {
			t.Fatalf("0-byte Range GET(%s/%q) err = %v, want ErrInvalidRange", bucket, key, rErr)
		}
		return
	}

	start := rapid.IntRange(0, len(cur.data)-1).Draw(t, "rangeStart")
	end := rapid.IntRange(start, len(cur.data)-1).Draw(t, "rangeEnd")
	rOut, rErr := sm.fb.GetObject(sm.ctx, storage.GetObjectInput{
		Bucket: bucket,
		Key:    key,
		Range:  &storage.ByteRange{Start: int64(start), End: int64(end)},
	})
	if rErr != nil {
		t.Fatalf("Range GET(%s/%q, %d-%d) err = %v", bucket, key, start, end, rErr)
	}
	if rOut.StatusCode != http.StatusPartialContent || rOut.ContentRange == nil {
		t.Fatalf("Range GET(%s/%q) status=%d contentRange=%v", bucket, key, rOut.StatusCode, rOut.ContentRange)
	}
	rGot := readAllRapid(t, rOut.Body)
	if !bytes.Equal(rGot, cur.data[start:end+1]) {
		t.Fatalf("Range GET(%s/%q, %d-%d) byte mismatch", bucket, key, start, end)
	}
}

func (sm *filetreeSM) DeleteObject(t *rapid.T) {
	bucket := sm.pickBucket(t, "bucket")
	key := sm.pickKey(t)
	_, err := sm.fb.DeleteObject(sm.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: key})
	if hasPathConflict(sm.objects[bucket], key) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("DeleteObject(%s/%q) conflict err = %v, want ErrConflict", bucket, key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("DeleteObject(%s/%q) unexpected err = %v", bucket, key, err)
	}
	delete(sm.objects[bucket], key)
}

func (sm *filetreeSM) CopyObject(t *rapid.T) {
	srcBucket := sm.pickBucket(t, "srcBucket")
	srcKey := sm.pickKey(t)
	dstBucket := sm.pickBucket(t, "dstBucket")
	dstKey := sm.pickKey(t)
	replaceMeta := rapid.Bool().Draw(t, "replaceMeta")
	ct := pickContentType(t)
	rawMeta := pickUserMeta(t)

	copied, err := sm.fb.CopyObject(sm.ctx, storage.CopyObjectInput{
		SourceBucket:    srcBucket,
		SourceKey:       srcKey,
		DestBucket:      dstBucket,
		DestKey:         dstKey,
		ReplaceMetadata: replaceMeta,
		ContentType:     ct,
		UserMetadata:    rawMeta,
	})

	srcObj, ok := sm.objects[srcBucket][srcKey]
	if !ok {
		if !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("CopyObject(%s/%q->%s/%q) missing src err = %v, want ErrNoSuchKey", srcBucket, srcKey, dstBucket, dstKey, err)
		}
		return
	}
	sameObj := srcBucket == dstBucket && srcKey == dstKey
	if !sameObj && hasPathConflict(sm.objects[dstBucket], dstKey) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("CopyObject(%s/%q->%s/%q) conflict err = %v, want ErrConflict", srcBucket, srcKey, dstBucket, dstKey, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CopyObject(%s/%q->%s/%q) unexpected err = %v", srcBucket, srcKey, dstBucket, dstKey, err)
	}

	etag := srcObj.etag
	if !sameObj {
		etag = md5Hex(srcObj.data)
	}
	newCT := srcObj.contentType
	newMeta := maps.Clone(srcObj.meta)
	if replaceMeta {
		newCT = storage.NormalizeContentType(ct)
		newMeta, _ = storage.NormalizeAndValidateUserMetadata(rawMeta)
	}
	if copied.ETag != etag || copied.Size != int64(len(srcObj.data)) || copied.ContentType != newCT {
		t.Fatalf("CopyObject(%s/%q->%s/%q) metadata mismatch: got=%+v want=(size=%d etag=%q ct=%q)",
			srcBucket, srcKey, dstBucket, dstKey, copied, len(srcObj.data), etag, newCT)
	}

	sm.objects[dstBucket][dstKey] = modelObject{
		data:        slices.Clone(srcObj.data),
		etag:        etag,
		sha256:      srcObj.sha256,
		contentType: newCT,
		meta:        newMeta,
	}
}

func (sm *filetreeSM) RenameObject(t *rapid.T) {
	bucket := sm.pickBucket(t, "bucket")
	srcKey := sm.pickKey(t)
	dstKey := sm.pickKey(t)

	_, err := sm.fb.RenameObject(sm.ctx, storage.RenameObjectInput{
		Bucket:    bucket,
		SourceKey: srcKey,
		DestKey:   dstKey,
	})

	srcObj, ok := sm.objects[bucket][srcKey]
	if !ok {
		if !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("RenameObject(%s: %q->%q) missing src err = %v, want ErrNoSuchKey", bucket, srcKey, dstKey, err)
		}
		return
	}
	if srcKey == dstKey {
		if err != nil {
			t.Fatalf("RenameObject self-rename(%s/%q) err = %v", bucket, srcKey, err)
		}
		return
	}
	if hasPathConflict(sm.objects[bucket], dstKey) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("RenameObject(%s: %q->%q) conflict err = %v, want ErrConflict", bucket, srcKey, dstKey, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("RenameObject(%s: %q->%q) unexpected err = %v", bucket, srcKey, dstKey, err)
	}
	delete(sm.objects[bucket], srcKey)
	sm.objects[bucket][dstKey] = srcObj
}

func (sm *filetreeSM) CreateMultipartUpload(t *rapid.T) {
	if len(sm.uploads) >= 6 {
		return
	}
	bucket := sm.pickBucket(t, "bucket")
	key := sm.pickKey(t)
	ct := pickContentType(t)
	rawMeta := pickUserMeta(t)

	up, err := sm.fb.CreateMultipartUpload(sm.ctx, storage.CreateMultipartUploadInput{
		Bucket:       bucket,
		Key:          key,
		ContentType:  ct,
		UserMetadata: rawMeta,
	})
	if hasPathConflict(sm.objects[bucket], key) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("CreateMultipartUpload(%s/%q) conflict err = %v, want ErrConflict", bucket, key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%s/%q) err = %v", bucket, key, err)
	}
	normMeta, _ := storage.NormalizeAndValidateUserMetadata(rawMeta)
	sm.uploads[up.UploadID] = &modelUpload{
		uploadID:    up.UploadID,
		bucket:      bucket,
		key:         key,
		contentType: storage.NormalizeContentType(ct),
		meta:        normMeta,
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
	partNum := rapid.IntRange(1, 4).Draw(t, "partNum")
	useLarge := rapid.IntRange(0, 5).Draw(t, "useLarge") == 0

	var payload []byte
	if useLarge {
		payload = rapid.SampledFrom(sm.largePool).Draw(t, "largePayload")
	} else {
		payload = sm.pickPayload(t)
	}

	part, err := sm.fb.UploadPart(sm.ctx, storage.UploadPartInput{
		Bucket:        up.bucket,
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
	partNum := rapid.IntRange(1, 4).Draw(t, "partNum")
	srcBucket := sm.pickBucket(t, "srcBucket")
	srcKey := sm.pickKey(t)

	srcObj, ok := sm.objects[srcBucket][srcKey]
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
		SourceBucket:    srcBucket,
		SourceKey:       srcKey,
		DestBucket:      up.bucket,
		DestKey:         up.key,
		UploadID:        uploadID,
		PartNumber:      partNum,
		CopySourceRange: copyRange,
	})
	if !ok {
		if !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("UploadPartCopy(%s/%q) missing src err = %v, want ErrNoSuchKey", srcBucket, srcKey, err)
		}
		return
	}
	if expectInvalidRange {
		if !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("UploadPartCopy(%s/%q) 0-byte range err = %v, want ErrInvalidRange", srcBucket, srcKey, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("UploadPartCopy(%s/%q) unexpected err = %v", srcBucket, srcKey, err)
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

	nums := make([]int, 0, len(up.parts))
	for n := range up.parts {
		nums = append(nums, n)
	}
	sort.Ints(nums)

	// Optionally omit one part to exercise unused-part cleanup alongside multi-part completion.
	if len(nums) > 1 && rapid.Bool().Draw(t, "dropPart") {
		dropIdx := rapid.IntRange(0, len(nums)-1).Draw(t, "dropIdx")
		nums = append(nums[:dropIdx], nums[dropIdx+1:]...)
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
		if i < len(nums)-1 && int64(len(p.data)) < rapidMinMultipartPartSize {
			expectTooSmall = true
		}
	}

	obj, err := sm.fb.CompleteMultipartUpload(sm.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   up.bucket,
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
	if hasPathConflict(sm.objects[up.bucket], up.key) {
		if !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("CompleteMultipartUpload(%s/%q) conflict err = %v, want ErrConflict", up.bucket, up.key, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CompleteMultipartUpload(%s/%q) unexpected err = %v", up.bucket, up.key, err)
	}

	wantETag, _ := storage.ComputeMultipartETag(partETags)
	sum := sha256.Sum256(combined)
	sm.objects[up.bucket][up.key] = modelObject{
		data:        combined,
		etag:        wantETag,
		sha256:      hex.EncodeToString(sum[:]),
		contentType: up.contentType,
		meta:        maps.Clone(up.meta),
	}
	sm.removeUpload(uploadID)
	if obj.ETag != wantETag || obj.Size != int64(len(combined)) {
		t.Fatalf("CompleteMultipartUpload(%s/%q) mismatch: got=%+v", up.bucket, up.key, obj)
	}
}

func (sm *filetreeSM) AbortMultipartUpload(t *rapid.T) {
	if len(sm.uploads) == 0 {
		return
	}
	uploadID := sm.pickUploadID(t)
	up := sm.uploads[uploadID]
	if err := sm.fb.AbortMultipartUpload(sm.ctx, storage.AbortMultipartUploadInput{
		Bucket:   up.bucket,
		Key:      up.key,
		UploadID: uploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload(%s): %v", uploadID, err)
	}
	sm.removeUpload(uploadID)
}

func (sm *filetreeSM) ListObjectsV2(t *rapid.T) {
	bucket := sm.pickBucket(t, "bucket")
	prefix := rapid.SampledFrom([]string{"", "dir/", "d"}).Draw(t, "prefix")
	delimiter := rapid.SampledFrom([]string{"", "/"}).Draw(t, "delimiter")
	maxKeys := rapid.IntRange(1, 3).Draw(t, "maxKeys")

	var gotKeys []string
	var gotPrefixes []string
	var token string
	for {
		out, err := sm.fb.ListObjectsV2(sm.ctx, storage.ListObjectsInput{
			Bucket:            bucket,
			Prefix:            prefix,
			Delimiter:         delimiter,
			ContinuationToken: token,
			MaxKeys:           &maxKeys,
		})
		if err != nil {
			t.Fatalf("ListObjectsV2(%s): %v", bucket, err)
		}
		for _, o := range out.Contents {
			gotKeys = append(gotKeys, o.Key)
		}
		for _, cp := range out.CommonPrefixes {
			gotPrefixes = append(gotPrefixes, cp.Prefix)
		}
		if !out.IsTruncated {
			break
		}
		if out.NextContinuationToken == "" {
			t.Fatal("truncated ListObjectsV2 returned empty NextContinuationToken")
		}
		token = out.NextContinuationToken
	}

	var wantKeys []string
	cpSet := make(map[string]struct{})
	for k := range sm.objects[bucket] {
		if prefix != "" && !strings.HasPrefix(k, prefix) {
			continue
		}
		if delimiter != "" {
			rest := strings.TrimPrefix(k, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				cpSet[prefix+rest[:idx+len(delimiter)]] = struct{}{}
				continue
			}
		}
		wantKeys = append(wantKeys, k)
	}
	sort.Strings(wantKeys)
	wantPrefixes := make([]string, 0, len(cpSet))
	for cp := range cpSet {
		wantPrefixes = append(wantPrefixes, cp)
	}
	sort.Strings(wantPrefixes)

	if !slices.Equal(gotKeys, wantKeys) || !slices.Equal(gotPrefixes, wantPrefixes) {
		t.Fatalf("ListObjectsV2(%s, prefix=%q delim=%q): gotKeys=%v wantKeys=%v gotCP=%v wantCP=%v",
			bucket, prefix, delimiter, gotKeys, wantKeys, gotPrefixes, wantPrefixes)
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
	c, bBytes, mem := sm.quota.InFlightBytes()
	if c != 0 || bBytes != 0 || mem != 0 {
		t.Fatalf("leaked in-flight bytes: (%d, %d, %d)", c, bBytes, mem)
	}
	for _, bName := range sm.buckets {
		b, err := sm.fb.GetBucket(sm.ctx, bName)
		if err != nil {
			t.Fatalf("GetBucket(%s): %v", bName, err)
		}
		var expectedObjectBytes int64
		for _, mObj := range sm.objects[bName] {
			expectedObjectBytes += int64(len(mObj.data))
		}
		var expectedStagedBytes int64
		for _, up := range sm.uploads {
			if up.bucket == bName {
				expectedStagedBytes += up.stagedBytes()
			}
		}
		wantLogical := expectedObjectBytes + expectedStagedBytes
		if b.LogicalBytes != wantLogical || b.ObjectCount != int64(len(sm.objects[bName])) {
			t.Fatalf("bucket %s counters = (bytes=%d, count=%d), want (bytes=%d, count=%d)",
				bName, b.LogicalBytes, b.ObjectCount, wantLogical, len(sm.objects[bName]))
		}
	}
}

func (sm *filetreeSM) checkFull(t *rapid.T) {
	sm.checkFast(t)
	sm.checkFullBody(t)
}

func (sm *filetreeSM) checkFullBody(t *rapid.T) {
	for _, bName := range sm.buckets {
		bucketDir := filepath.Join(sm.dirs.BucketsDir, bName)
		diskFiles := make(map[string][]byte)
		stagingFiles := make(map[string]int64)

		err := filepath.WalkDir(bucketDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if p == bucketDir {
				return nil
			}
			rel, err := filepath.Rel(bucketDir, p)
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
				t.Fatalf("unexpected symlink %s/%s", bName, relSlash)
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
			t.Fatalf("WalkDir(%s): %v", bucketDir, err)
		}

		bObjs := sm.objects[bName]
		if len(diskFiles) != len(bObjs) {
			t.Fatalf("bucket %s disk file count = %d, model object count = %d", bName, len(diskFiles), len(bObjs))
		}
		var expectedObjectBytes int64
		for k, mObj := range bObjs {
			dBytes, ok := diskFiles[k]
			if !ok {
				t.Fatalf("model object %s/%q missing on disk", bName, k)
			}
			if !bytes.Equal(dBytes, mObj.data) {
				t.Fatalf("disk content mismatch for %s/%q", bName, k)
			}
			head, err := sm.fb.HeadObject(sm.ctx, storage.HeadObjectInput{Bucket: bName, Key: k})
			if err != nil {
				t.Fatalf("HeadObject(%s/%q): %v", bName, k, err)
			}
			if head.Size != int64(len(mObj.data)) || head.ETag != mObj.etag || head.ContentType != mObj.contentType {
				t.Fatalf("HeadObject(%s/%q) mismatch: got (%d, %q, %q), want (%d, %q, %q)",
					bName, k, head.Size, head.ETag, head.ContentType, len(mObj.data), mObj.etag, mObj.contentType)
			}
			expectedObjectBytes += int64(len(mObj.data))
		}

		b, err := sm.fb.GetBucket(sm.ctx, bName)
		if err != nil {
			t.Fatalf("GetBucket(%s): %v", bName, err)
		}
		type sqlObj struct {
			Key  string `db:"key"`
			Size int64  `db:"size"`
		}
		rows, err := db.Select[sqlObj](sm.ctx, "SELECT key, size FROM objects WHERE bucket_id = ?", b.ID)
		if err != nil {
			t.Fatalf("select sqlite objects(%s): %v", bName, err)
		}
		if len(rows) != len(diskFiles) {
			t.Fatalf("bucket %s sqlite objects count = %d, disk count = %d", bName, len(rows), len(diskFiles))
		}
		for _, r := range rows {
			dBytes, ok := diskFiles[r.Key]
			if !ok || int64(len(dBytes)) != r.Size {
				t.Fatalf("sqlite/disk mismatch for %s/%q (sqlite=%d, disk=%d, ok=%v)", bName, r.Key, r.Size, len(dBytes), ok)
			}
		}

		expectedStaging := make(map[string]int64)
		var expectedStagedBytes int64
		for uid, up := range sm.uploads {
			if up.bucket != bName {
				continue
			}
			for pn, p := range up.parts {
				rel := fmt.Sprintf("%s/mp-%s/%d.part", stagingDirName, uid, pn)
				expectedStaging[rel] = int64(len(p.data))
				expectedStagedBytes += int64(len(p.data))
			}
		}
		if len(stagingFiles) != len(expectedStaging) {
			t.Fatalf("bucket %s staging files = %v, expected active parts = %v", bName, stagingFiles, expectedStaging)
		}
		for rel, sz := range expectedStaging {
			gotSz, ok := stagingFiles[rel]
			if !ok || gotSz != sz {
				t.Fatalf("bucket %s staging file %q mismatch: got=%d (ok=%v) want=%d", bName, rel, gotSz, ok, sz)
			}
		}

		wantLogical := expectedObjectBytes + expectedStagedBytes
		if b.LogicalBytes != wantLogical || b.ObjectCount != int64(len(bObjs)) {
			t.Fatalf("bucket %s counters = (bytes=%d, count=%d), want (bytes=%d, count=%d)",
				bName, b.LogicalBytes, b.ObjectCount, wantLogical, len(bObjs))
		}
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
		Dirs:                 dirs,
		Gate:                 gate,
		Quota:                qm,
		DevMode:              true,
		MinMultipartPartSize: rapidMinMultipartPartSize,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	h := &testHarness{ctx: ctx, dirs: dirs, gate: gate, qm: qm, fb: fb}
	largePool := [][]byte{
		bytes.Repeat([]byte("L"), rapidMinMultipartPartSize),
		bytes.Repeat([]byte("M"), rapidMinMultipartPartSize+17),
	}

	var iter int
	rapid.Check(t, func(t *rapid.T) {
		iter++
		sm := newFiletreeSM(t, h, largePool, iter)
		t.Repeat(rapid.StateMachineActions(sm))
		sm.checkFull(t)
	})
}
