package memory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type modelObject struct {
	data []byte
	etag string
}

type modelUpload struct {
	key         string
	parts       map[int]modelObject
	stagedBytes int64
}

type modelBucket struct {
	maxBytes   int64
	maxObjects int64
	objects    map[string]modelObject
	uploads    map[string]*modelUpload
}

func (mb *modelBucket) logicalBytes() int64 {
	var total int64
	for _, obj := range mb.objects {
		total += int64(len(obj.data))
	}
	for _, up := range mb.uploads {
		total += up.stagedBytes
	}
	return total
}

type memStateMachine struct {
	ctx           context.Context
	qm            *quota.Manager
	backend       *Backend
	memoryMaxByte int64
	buckets       map[string]*modelBucket
}

func newMemStateMachine(t *rapid.T) *memStateMachine {
	memMax := rapid.Int64Range(0, 64*1024).Draw(t, "memoryMaxBytes")
	if rapid.Bool().Draw(t, "unlimitedMem") {
		memMax = 0
	}
	qm := quota.NewManager(quota.Config{MemoryMaxBytes: memMax})
	sm := &memStateMachine{
		ctx:           context.Background(),
		qm:            qm,
		backend:       New(nil, qm),
		memoryMaxByte: memMax,
		buckets:       make(map[string]*modelBucket),
	}

	// Seed an initial bucket so object/multipart actions can run immediately.
	initMaxBytes := rapid.Int64Range(0, 16*1024).Draw(t, "initMaxBytes")
	initMaxObjs := rapid.Int64Range(0, 12).Draw(t, "initMaxObjects")
	if _, err := sm.backend.CreateBucket(sm.ctx, storage.CreateBucketInput{
		Name:        "mem-alpha",
		StorageType: storage.StorageMemory,
		MaxBytes:    initMaxBytes,
		MaxObjects:  initMaxObjs,
	}); err != nil {
		t.Fatalf("seed CreateBucket: %v", err)
	}
	sm.buckets["mem-alpha"] = &modelBucket{
		maxBytes:   initMaxBytes,
		maxObjects: initMaxObjs,
		objects:    make(map[string]modelObject),
		uploads:    make(map[string]*modelUpload),
	}
	return sm
}

var (
	sampleBucketNames = []string{"mem-alpha", "mem-beta", "mem-gamma"}
	sampleKeys        = []string{"a/1", "a/2", "a0", "b/x/y", "c.bin", "dir/", "a//b"}
)

func (sm *memStateMachine) drawExistingBucket(t *rapid.T) string {
	names := slices.Sorted(maps.Keys(sm.buckets))
	if len(names) == 0 {
		t.Skip("no buckets")
	}
	return rapid.SampledFrom(names).Draw(t, "bucket")
}

func (sm *memStateMachine) drawPayload(t *rapid.T) []byte {
	kind := rapid.IntRange(0, 3).Draw(t, "payloadKind")
	switch kind {
	case 0:
		return nil
	case 1:
		return rapid.SliceOfN(rapid.Byte(), 1, 512).Draw(t, "smallPayload")
	case 2:
		// Shared repeated patterns to trigger SHA-256 deduplication frequently.
		pat := rapid.SampledFrom([]string{"alpha", "beta", "gamma"}).Draw(t, "pattern")
		reps := rapid.IntRange(1, 200).Draw(t, "reps")
		return bytes.Repeat([]byte(pat), reps)
	default:
		return rapid.SliceOfN(rapid.Byte(), 513, 4096).Draw(t, "mediumPayload")
	}
}

func (sm *memStateMachine) CreateBucket(t *rapid.T) {
	name := rapid.SampledFrom(sampleBucketNames).Draw(t, "bucketName")
	maxBytes := rapid.Int64Range(0, 16*1024).Draw(t, "maxBytes")
	maxObjs := rapid.Int64Range(0, 10).Draw(t, "maxObjects")

	_, err := sm.backend.CreateBucket(sm.ctx, storage.CreateBucketInput{
		Name:        name,
		StorageType: storage.StorageMemory,
		MaxBytes:    maxBytes,
		MaxObjects:  maxObjs,
	})
	if _, exists := sm.buckets[name]; exists {
		if !errors.Is(err, storage.ErrBucketAlreadyExists) {
			t.Fatalf("duplicate CreateBucket(%s) err = %v, want ErrBucketAlreadyExists", name, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CreateBucket(%s) err = %v", name, err)
	}
	sm.buckets[name] = &modelBucket{
		maxBytes:   maxBytes,
		maxObjects: maxObjs,
		objects:    make(map[string]modelObject),
		uploads:    make(map[string]*modelUpload),
	}
}

func (sm *memStateMachine) DeleteBucket(t *rapid.T) {
	name := sm.drawExistingBucket(t)
	mb := sm.buckets[name]
	err := sm.backend.DeleteBucket(sm.ctx, name)
	if len(mb.objects) > 0 || len(mb.uploads) > 0 {
		if !errors.Is(err, storage.ErrBucketNotEmpty) {
			t.Fatalf("DeleteBucket non-empty(%s) err = %v, want ErrBucketNotEmpty", name, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("DeleteBucket empty(%s) err = %v", name, err)
	}
	delete(sm.buckets, name)
}

func (sm *memStateMachine) PutObject(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	key := rapid.SampledFrom(sampleKeys).Draw(t, "key")
	payload := sm.drawPayload(t)
	unknownLen := rapid.Bool().Draw(t, "unknownLen")
	useIfNoneMatch := rapid.Bool().Draw(t, "ifNoneMatch")

	var precond storage.Preconditions
	if useIfNoneMatch {
		precond.IfNoneMatch = "*"
	}

	contentLen := int64(len(payload))
	if unknownLen {
		contentLen = -1
	}

	mb := sm.buckets[bktName]
	existing, exists := mb.objects[key]
	newSize := int64(len(payload))
	oldSize := int64(len(existing.data))

	// Check expected outcome against limits.
	var expectErr error
	switch {
	case useIfNoneMatch && exists:
		expectErr = storage.ErrPreconditionFailed
	case sm.memoryMaxByte > 0 && sm.backend.globalMemUsed+newSize > sm.memoryMaxByte:
		expectErr = storage.ErrQuotaExceeded
	case mb.maxBytes > 0 && unknownLen && mb.logicalBytes()+newSize > mb.maxBytes:
		// Unknown-length BoundedReader enforces CommittedBytes + n <= MaxBytes without subtracting oldSize.
		expectErr = storage.ErrQuotaExceeded
	case mb.maxBytes > 0 && !unknownLen && mb.logicalBytes()+newSize > mb.maxBytes:
		// Reserve checks CommittedBytes + ContentLength <= MaxBytes.
		expectErr = storage.ErrQuotaExceeded
	case !exists && mb.maxObjects > 0 && int64(len(mb.objects))+1 > mb.maxObjects:
		expectErr = storage.ErrQuotaExceeded
	}
	_ = oldSize

	obj, err := sm.backend.PutObject(sm.ctx, storage.PutObjectInput{
		Bucket:        bktName,
		Key:           key,
		ContentLength: contentLen,
		Body:          bytes.NewReader(payload),
		Preconditions: precond,
	})
	if expectErr != nil {
		if !errors.Is(err, expectErr) {
			t.Fatalf("PutObject(%s/%s) err = %v, want %v", bktName, key, err, expectErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("PutObject(%s/%s) unexpected err = %v", bktName, key, err)
	}
	mb.objects[key] = modelObject{
		data: slices.Clone(payload),
		etag: obj.ETag,
	}
}

func (sm *memStateMachine) GetObjectRange(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	mb := sm.buckets[bktName]
	if len(mb.objects) == 0 {
		t.Skip("no objects in bucket")
	}
	keys := slices.Sorted(maps.Keys(mb.objects))
	key := rapid.SampledFrom(keys).Draw(t, "key")
	mObj := mb.objects[key]

	if len(mObj.data) == 0 {
		if _, err := sm.backend.GetObject(sm.ctx, storage.GetObjectInput{
			Bucket: bktName,
			Key:    key,
			Range:  &storage.ByteRange{Start: 0, End: 0},
		}); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("0-byte range GetObject err = %v, want ErrInvalidRange", err)
		}
		return
	}

	sz := int64(len(mObj.data))
	start := rapid.Int64Range(0, sz-1).Draw(t, "start")
	end := rapid.Int64Range(start, sz-1).Draw(t, "end")

	got, err := sm.backend.GetObject(sm.ctx, storage.GetObjectInput{
		Bucket: bktName,
		Key:    key,
		Range:  &storage.ByteRange{Start: start, End: end},
	})
	if err != nil {
		t.Fatalf("GetObject range(%s/%s [%d-%d]): %v", bktName, key, start, end, err)
	}
	defer func() { _ = got.Body.Close() }()
	gotBytes, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatalf("read range body: %v", err)
	}
	want := mObj.data[start : end+1]
	if !bytes.Equal(gotBytes, want) {
		t.Fatalf("range mismatch on %s/%s [%d-%d]: got %d bytes, want %d", bktName, key, start, end, len(gotBytes), len(want))
	}
}

func (sm *memStateMachine) DeleteObject(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	key := rapid.SampledFrom(sampleKeys).Draw(t, "key")
	if err := sm.backend.DeleteObject(sm.ctx, storage.DeleteObjectInput{
		Bucket: bktName,
		Key:    key,
	}); err != nil {
		t.Fatalf("DeleteObject(%s/%s): %v", bktName, key, err)
	}
	delete(sm.buckets[bktName].objects, key)
}

func (sm *memStateMachine) CopyObject(t *rapid.T) {
	srcBktName := sm.drawExistingBucket(t)
	srcBkt := sm.buckets[srcBktName]
	if len(srcBkt.objects) == 0 {
		t.Skip("no source objects")
	}
	srcKeys := slices.Sorted(maps.Keys(srcBkt.objects))
	srcKey := rapid.SampledFrom(srcKeys).Draw(t, "srcKey")
	dstBktName := sm.drawExistingBucket(t)
	dstKey := rapid.SampledFrom(sampleKeys).Draw(t, "dstKey")

	dstBkt := sm.buckets[dstBktName]
	srcObj := srcBkt.objects[srcKey]
	dstObj, dstExists := dstBkt.objects[dstKey]

	var expectErr error
	switch {
	case !dstExists && dstBkt.maxObjects > 0 && int64(len(dstBkt.objects))+1 > dstBkt.maxObjects:
		expectErr = storage.ErrQuotaExceeded
	case dstBkt.maxBytes > 0 && dstBkt.logicalBytes()-int64(len(dstObj.data))+int64(len(srcObj.data)) > dstBkt.maxBytes:
		expectErr = storage.ErrQuotaExceeded
	}

	copied, err := sm.backend.CopyObject(sm.ctx, storage.CopyObjectInput{
		SourceBucket: srcBktName,
		SourceKey:    srcKey,
		DestBucket:   dstBktName,
		DestKey:      dstKey,
	})
	if expectErr != nil {
		if !errors.Is(err, expectErr) {
			t.Fatalf("CopyObject err = %v, want %v", err, expectErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("CopyObject unexpected err = %v", err)
	}
	dstBkt.objects[dstKey] = modelObject{
		data: slices.Clone(srcObj.data),
		etag: copied.ETag,
	}
}

func (sm *memStateMachine) RenameObject(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	mb := sm.buckets[bktName]
	if len(mb.objects) == 0 {
		t.Skip("no objects to rename")
	}
	srcKeys := slices.Sorted(maps.Keys(mb.objects))
	srcKey := rapid.SampledFrom(srcKeys).Draw(t, "srcKey")
	dstKey := rapid.SampledFrom(sampleKeys).Draw(t, "dstKey")

	renamed, err := sm.backend.RenameObject(sm.ctx, storage.RenameObjectInput{
		Bucket:    bktName,
		SourceKey: srcKey,
		DestKey:   dstKey,
	})
	if err != nil {
		t.Fatalf("RenameObject(%s: %s -> %s): %v", bktName, srcKey, dstKey, err)
	}
	if srcKey == dstKey {
		return
	}
	srcObj := mb.objects[srcKey]
	srcObj.etag = renamed.ETag
	delete(mb.objects, srcKey)
	mb.objects[dstKey] = srcObj
}

func (sm *memStateMachine) CreateMultipartUpload(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	key := rapid.SampledFrom(sampleKeys).Draw(t, "key")
	up, err := sm.backend.CreateMultipartUpload(sm.ctx, storage.CreateMultipartUploadInput{
		Bucket: bktName,
		Key:    key,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	sm.buckets[bktName].uploads[up.UploadID] = &modelUpload{
		key:   key,
		parts: make(map[int]modelObject),
	}
}

func (sm *memStateMachine) UploadPart(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	mb := sm.buckets[bktName]
	if len(mb.uploads) == 0 {
		t.Skip("no active multipart uploads")
	}
	uploadIDs := slices.Sorted(maps.Keys(mb.uploads))
	uploadID := rapid.SampledFrom(uploadIDs).Draw(t, "uploadID")
	up := mb.uploads[uploadID]

	partNum := rapid.IntRange(1, 5).Draw(t, "partNumber")
	payload := sm.drawPayload(t)
	newSize := int64(len(payload))
	oldPart, hadPart := up.parts[partNum]
	oldSize := int64(len(oldPart.data))

	var expectErr error
	switch {
	case sm.memoryMaxByte > 0 && sm.backend.globalMemUsed+newSize > sm.memoryMaxByte:
		expectErr = storage.ErrQuotaExceeded
	case mb.maxBytes > 0 && mb.logicalBytes()+newSize > mb.maxBytes:
		// Reserve checks CommittedBytes + ContentLength <= MaxBytes.
		expectErr = storage.ErrQuotaExceeded
	}

	part, err := sm.backend.UploadPart(sm.ctx, storage.UploadPartInput{
		Bucket:        bktName,
		Key:           up.key,
		UploadID:      uploadID,
		PartNumber:    partNum,
		ContentLength: newSize,
		Body:          bytes.NewReader(payload),
	})
	if expectErr != nil {
		if !errors.Is(err, expectErr) {
			t.Fatalf("UploadPart err = %v, want %v", err, expectErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("UploadPart unexpected err = %v", err)
	}
	if hadPart {
		up.stagedBytes -= oldSize
	}
	up.stagedBytes += newSize
	up.parts[partNum] = modelObject{
		data: slices.Clone(payload),
		etag: part.ETag,
	}
}

func (sm *memStateMachine) UploadPartCopy(t *rapid.T) {
	dstBktName := sm.drawExistingBucket(t)
	dstBkt := sm.buckets[dstBktName]
	if len(dstBkt.uploads) == 0 {
		t.Skip("no active multipart uploads")
	}
	uploadIDs := slices.Sorted(maps.Keys(dstBkt.uploads))
	uploadID := rapid.SampledFrom(uploadIDs).Draw(t, "uploadID")
	up := dstBkt.uploads[uploadID]

	srcBktName := sm.drawExistingBucket(t)
	srcBkt := sm.buckets[srcBktName]
	if len(srcBkt.objects) == 0 {
		t.Skip("no source objects")
	}
	srcKeys := slices.Sorted(maps.Keys(srcBkt.objects))
	srcKey := rapid.SampledFrom(srcKeys).Draw(t, "srcKey")
	srcObj := srcBkt.objects[srcKey]

	partNum := rapid.IntRange(1, 5).Draw(t, "partNumber")
	var rng *storage.ByteRange
	var copiedBytes []byte
	if len(srcObj.data) > 0 && rapid.Bool().Draw(t, "useRange") {
		sz := int64(len(srcObj.data))
		start := rapid.Int64Range(0, sz-1).Draw(t, "start")
		end := rapid.Int64Range(start, sz-1).Draw(t, "end")
		rng = &storage.ByteRange{Start: start, End: end}
		copiedBytes = srcObj.data[start : end+1]
	} else {
		copiedBytes = srcObj.data
	}

	newSize := int64(len(copiedBytes))
	oldPart, hadPart := up.parts[partNum]
	oldSize := int64(len(oldPart.data))

	var expectErr error
	if dstBkt.maxBytes > 0 && dstBkt.logicalBytes()-oldSize+newSize > dstBkt.maxBytes {
		expectErr = storage.ErrQuotaExceeded
	}

	part, err := sm.backend.UploadPartCopy(sm.ctx, storage.UploadPartCopyInput{
		SourceBucket:    srcBktName,
		SourceKey:       srcKey,
		DestBucket:      dstBktName,
		DestKey:         up.key,
		UploadID:        uploadID,
		PartNumber:      partNum,
		CopySourceRange: rng,
	})
	if expectErr != nil {
		if !errors.Is(err, expectErr) {
			t.Fatalf("UploadPartCopy err = %v, want %v", err, expectErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("UploadPartCopy unexpected err = %v", err)
	}
	if hadPart {
		up.stagedBytes -= oldSize
	}
	up.stagedBytes += newSize
	up.parts[partNum] = modelObject{
		data: slices.Clone(copiedBytes),
		etag: part.ETag,
	}
}

func (sm *memStateMachine) CompleteMultipartUpload(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	mb := sm.buckets[bktName]
	if len(mb.uploads) == 0 {
		t.Skip("no active multipart uploads")
	}
	uploadIDs := slices.Sorted(maps.Keys(mb.uploads))
	uploadID := rapid.SampledFrom(uploadIDs).Draw(t, "uploadID")
	up := mb.uploads[uploadID]
	if len(up.parts) == 0 {
		t.Skip("upload has no parts")
	}

	partNums := slices.Sorted(maps.Keys(up.parts))
	// Choose either all parts or a single part to also exercise unused part cleanup and EntityTooSmall.
	var chosenNums []int
	if len(partNums) > 1 && rapid.Bool().Draw(t, "singlePartOnly") {
		chosenNums = []int{rapid.SampledFrom(partNums).Draw(t, "singlePart")}
	} else {
		chosenNums = partNums
	}

	completeParts := make([]storage.CompletePart, 0, len(chosenNums))
	var assembled []byte
	var expectErr error
	for i, pn := range chosenNums {
		p := up.parts[pn]
		if i < len(chosenNums)-1 && int64(len(p.data)) < storage.MinMultipartPartSize {
			expectErr = storage.ErrEntityTooSmall
		}
		completeParts = append(completeParts, storage.CompletePart{
			PartNumber: pn,
			ETag:       p.etag,
		})
		assembled = append(assembled, p.data...)
	}

	existing, exists := mb.objects[up.key]
	if expectErr == nil {
		switch {
		case !exists && mb.maxObjects > 0 && int64(len(mb.objects))+1 > mb.maxObjects:
			expectErr = storage.ErrQuotaExceeded
		case mb.maxBytes > 0 && mb.logicalBytes()-up.stagedBytes-int64(len(existing.data))+int64(len(assembled)) > mb.maxBytes:
			expectErr = storage.ErrQuotaExceeded
		}
	}

	obj, err := sm.backend.CompleteMultipartUpload(sm.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   bktName,
		Key:      up.key,
		UploadID: uploadID,
		Parts:    completeParts,
	})
	if expectErr != nil {
		if !errors.Is(err, expectErr) {
			t.Fatalf("CompleteMultipartUpload err = %v, want %v", err, expectErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("CompleteMultipartUpload unexpected err = %v", err)
	}
	delete(mb.uploads, uploadID)
	mb.objects[up.key] = modelObject{
		data: assembled,
		etag: obj.ETag,
	}
}

func (sm *memStateMachine) AbortMultipartUpload(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	mb := sm.buckets[bktName]
	if len(mb.uploads) == 0 {
		t.Skip("no active multipart uploads")
	}
	uploadIDs := slices.Sorted(maps.Keys(mb.uploads))
	uploadID := rapid.SampledFrom(uploadIDs).Draw(t, "uploadID")
	up := mb.uploads[uploadID]

	if err := sm.backend.AbortMultipartUpload(sm.ctx, storage.AbortMultipartUploadInput{
		Bucket:   bktName,
		Key:      up.key,
		UploadID: uploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	delete(mb.uploads, uploadID)
}

func (sm *memStateMachine) ListObjectsPaginated(t *rapid.T) {
	bktName := sm.drawExistingBucket(t)
	mb := sm.buckets[bktName]
	prefix := rapid.SampledFrom([]string{"", "a/", "b/"}).Draw(t, "prefix")
	delim := rapid.SampledFrom([]string{"", "/"}).Draw(t, "delimiter")
	maxKeys := rapid.IntRange(1, 3).Draw(t, "maxKeys")

	var gotKeys []string
	var gotPrefixes []string
	token := ""
	for range 20 {
		out, err := sm.backend.ListObjectsV2(sm.ctx, storage.ListObjectsInput{
			Bucket:            bktName,
			Prefix:            prefix,
			Delimiter:         delim,
			ContinuationToken: token,
			MaxKeys:           &maxKeys,
		})
		if err != nil {
			t.Fatalf("ListObjectsV2: %v", err)
		}
		for _, obj := range out.Contents {
			gotKeys = append(gotKeys, obj.Key)
		}
		for _, cp := range out.CommonPrefixes {
			gotPrefixes = append(gotPrefixes, cp.Prefix)
		}
		if !out.IsTruncated {
			break
		}
		token = out.NextContinuationToken
	}

	// Build expected Contents & CommonPrefixes from model.
	allKeys := slices.Sorted(maps.Keys(mb.objects))
	var wantKeys []string
	var wantPrefixes []string
	seenCP := make(map[string]struct{})
	for _, k := range allKeys {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if delim != "" {
			rest := k[len(prefix):]
			if idx := strings.Index(rest, delim); idx >= 0 {
				cp := prefix + rest[:idx+len(delim)]
				if _, ok := seenCP[cp]; !ok {
					seenCP[cp] = struct{}{}
					wantPrefixes = append(wantPrefixes, cp)
				}
				continue
			}
		}
		wantKeys = append(wantKeys, k)
	}
	if !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("ListObjectsV2 keys = %v, want %v (prefix=%q delim=%q)", gotKeys, wantKeys, prefix, delim)
	}
	if !slices.Equal(gotPrefixes, wantPrefixes) {
		t.Fatalf("ListObjectsV2 prefixes = %v, want %v (prefix=%q delim=%q)", gotPrefixes, wantPrefixes, prefix, delim)
	}
}

func (sm *memStateMachine) Check(t *rapid.T) {
	casInFlight, bucketsInFlight, memInFlight := sm.qm.InFlightBytes()
	if casInFlight != 0 || bucketsInFlight != 0 || memInFlight != 0 {
		t.Fatalf("non-zero InFlightBytes after step: (%d, %d, %d)", casInFlight, bucketsInFlight, memInFlight)
	}

	sm.backend.mu.Lock()
	defer sm.backend.mu.Unlock()

	if len(sm.backend.buckets) != len(sm.buckets) {
		t.Fatalf("bucket count mismatch: backend=%d model=%d", len(sm.backend.buckets), len(sm.buckets))
	}

	var totalSegCount int64
	for bktName, mbModel := range sm.buckets {
		mbActual, ok := sm.backend.buckets[bktName]
		if !ok {
			t.Fatalf("missing bucket %q in backend", bktName)
		}

		wantLogical := mbModel.logicalBytes()
		wantObjCount := int64(len(mbModel.objects))
		if mbActual.bucket.LogicalBytes != wantLogical {
			t.Fatalf("bucket %q LogicalBytes = %d, want %d", bktName, mbActual.bucket.LogicalBytes, wantLogical)
		}
		if mbActual.bucket.ObjectCount != wantObjCount {
			t.Fatalf("bucket %q ObjectCount = %d, want %d", bktName, mbActual.bucket.ObjectCount, wantObjCount)
		}

		if len(mbActual.objects) != len(mbModel.objects) {
			t.Fatalf("bucket %q objects len = %d, want %d", bktName, len(mbActual.objects), len(mbModel.objects))
		}
		for key, mObj := range mbModel.objects {
			mo, exists := mbActual.objects[key]
			if !exists {
				t.Fatalf("bucket %q missing object %q", bktName, key)
			}
			var buf bytes.Buffer
			for _, seg := range mo.segments {
				totalSegCount++
				if seg.blob == nil || sm.backend.blobs[seg.blob.sha256] != seg.blob {
					t.Fatalf("bucket %q object %q references untracked blob", bktName, key)
				}
				if seg.size > 0 {
					buf.Write(seg.blob.data[seg.blobOffset : seg.blobOffset+seg.size])
				}
			}
			if !bytes.Equal(buf.Bytes(), mObj.data) {
				t.Fatalf("bucket %q object %q byte mismatch: got %d bytes, want %d", bktName, key, buf.Len(), len(mObj.data))
			}
		}

		if len(mbActual.uploads) != len(mbModel.uploads) {
			t.Fatalf("bucket %q uploads len = %d, want %d", bktName, len(mbActual.uploads), len(mbModel.uploads))
		}
		for upID, mUp := range mbModel.uploads {
			upActual, exists := mbActual.uploads[upID]
			if !exists {
				t.Fatalf("bucket %q missing upload %q", bktName, upID)
			}
			for _, mp := range upActual.parts {
				for _, seg := range mp.segments {
					totalSegCount++
					if seg.blob == nil || sm.backend.blobs[seg.blob.sha256] != seg.blob {
						t.Fatalf("bucket %q upload %q part references untracked blob", bktName, upID)
					}
				}
			}
			if upActual.upload.StagedBytes != mUp.stagedBytes {
				t.Fatalf("bucket %q upload %q StagedBytes = %d, want %d", bktName, upID, upActual.upload.StagedBytes, mUp.stagedBytes)
			}
		}
	}

	var sumRefCounts int64
	var sumBlobBytes int64
	for sha, blob := range sm.backend.blobs {
		if blob.refCount <= 0 {
			t.Fatalf("leaked 0-refcount blob %s (refCount=%d)", sha, blob.refCount)
		}
		sumRefCounts += blob.refCount
		sumBlobBytes += blob.size
	}
	if sumRefCounts != totalSegCount {
		t.Fatalf("blob refCount sum = %d, want total segment count %d", sumRefCounts, totalSegCount)
	}
	if sm.backend.globalMemUsed != sumBlobBytes {
		t.Fatalf("globalMemUsed = %d, want sumBlobBytes %d", sm.backend.globalMemUsed, sumBlobBytes)
	}
	if sm.memoryMaxByte > 0 && sm.backend.globalMemUsed > sm.memoryMaxByte {
		t.Fatalf("globalMemUsed %d exceeded memoryMaxBytes %d", sm.backend.globalMemUsed, sm.memoryMaxByte)
	}
}

func TestMemoryBackendStateMachine(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		sm := newMemStateMachine(t)
		t.Repeat(rapid.StateMachineActions(sm))
	})
}
