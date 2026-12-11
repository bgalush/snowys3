package storagetest

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

const (
	// RapidMinMultipartPartSize is the compact 64 KiB test part floor used across
	// rapid state-machine tests for fast multi-part completion parity under -race.
	RapidMinMultipartPartSize = 64 << 10
	// RapidFullCheckInterval runs full disk/SQLite/byte-parity sweeps periodically
	// during shrinking in addition to the final end-of-sequence sweep.
	RapidFullCheckInterval = 12
)

// CoreObject is the reference-model representation of a live object.
type CoreObject struct {
	Data        []byte
	ETag        string
	ContentType string
	Meta        map[string]string
}

// CorePart is the reference-model representation of a staged multipart part.
type CorePart struct {
	Data []byte
	ETag string
}

// CoreUpload is the reference-model representation of an active multipart upload.
type CoreUpload struct {
	UploadID    string
	Bucket      string
	Key         string
	ContentType string
	Meta        map[string]string
	Parts       map[int]CorePart
}

// StagedBytes returns the total logical bytes staged across all parts of u.
func (u *CoreUpload) StagedBytes() int64 {
	var total int64
	for _, p := range u.Parts {
		total += int64(len(p.Data))
	}
	return total
}

// CoreBucket is the reference-model representation of a bucket and its live objects.
type CoreBucket struct {
	Name       string
	MaxBytes   int64
	MaxObjects int64
	Objects    map[string]CoreObject
}

// LogicalBytes returns the total logical bytes (objects + active staged parts) for b.
func (b *CoreBucket) LogicalBytes(uploads map[string]*CoreUpload) int64 {
	var total int64
	for _, obj := range b.Objects {
		total += int64(len(obj.Data))
	}
	for _, up := range uploads {
		if up.Bucket == b.Name {
			total += up.StagedBytes()
		}
	}
	return total
}

// CoreModel exposes the reference state to backend-specific invariant checkers.
type CoreModel struct {
	Buckets map[string]*CoreBucket
	Uploads map[string]*CoreUpload
}

// CoreInstance is constructed fresh for each rapid iteration by CoreHooks.NewInstance.
type CoreInstance struct {
	Ctx           context.Context
	Backend       storage.CoreBackend
	Quota         *quota.Manager
	Buckets       []storage.CreateBucketInput
	MemoryMaxByte int64
	GlobalMemUsed func() int64
	CheckFast     func(t *rapid.T, model *CoreModel)
	CheckFull     func(t *rapid.T, model *CoreModel)
}

// CoreHooks configures RunCoreStateMachine for a specific storage backend.
type CoreHooks struct {
	Kind               storage.StorageType
	NewInstance        func(t *rapid.T, iter int) CoreInstance
	Keys               []string
	ListPrefixes       []string
	DynamicBuckets     []string
	DynamicMaxBytes    int64
	DynamicMaxObjects  int64
	HasPathConflict    func(existing map[string]CoreObject, key string) bool
	CopyRecomputesETag bool
	MinPartSize        int64
}

// RunCoreStateMachine executes the unified rapid property-based state machine
// for a storage backend, asserting byte parity, zero leaked blobs/staging files,
// and exact quota counters.
func RunCoreStateMachine(t *testing.T, hooks CoreHooks) {
	t.Helper()
	hooks = normalizeCoreHooks(hooks)
	largePool := [][]byte{
		bytes.Repeat([]byte("L"), int(hooks.MinPartSize)),
		bytes.Repeat([]byte("M"), int(hooks.MinPartSize)+17),
	}

	var iter int
	rapid.Check(t, func(rt *rapid.T) {
		iter++
		m := newCoreMachine(rt, hooks, largePool, iter)
		if len(hooks.DynamicBuckets) > 0 {
			rt.Repeat(rapid.StateMachineActions(&dynamicCoreMachine{coreMachine: m}))
		} else {
			rt.Repeat(rapid.StateMachineActions(m))
		}
		m.checkFull(rt)
	})
}

func normalizeCoreHooks(h CoreHooks) CoreHooks {
	if h.MinPartSize <= 0 {
		h.MinPartSize = RapidMinMultipartPartSize
	}
	if len(h.Keys) == 0 {
		h.Keys = []string{"a", "a/1", "a/2", "a0", "b/c.txt", "empty", "percent%k_1", "Z-top"}
	}
	if len(h.ListPrefixes) == 0 {
		h.ListPrefixes = []string{"", "a/", "percent%"}
	}
	return h
}

type coreMachine struct {
	hooks      CoreHooks
	inst       CoreInstance
	model      *CoreModel
	dedupPool  [][]byte
	largePool  [][]byte
	checkSteps int
}

type dynamicCoreMachine struct {
	*coreMachine
}

func newCoreMachine(t *rapid.T, hooks CoreHooks, largePool [][]byte, iter int) *coreMachine {
	inst := hooks.NewInstance(t, iter)
	initialBuckets := inst.Buckets
	if len(initialBuckets) == 0 {
		initialBuckets = []storage.CreateBucketInput{
			{Name: "alpha", StorageType: hooks.Kind},
			{Name: "beta", StorageType: hooks.Kind},
		}
	}

	model := &CoreModel{
		Buckets: make(map[string]*CoreBucket, len(initialBuckets)),
		Uploads: make(map[string]*CoreUpload),
	}
	for _, in := range initialBuckets {
		if in.StorageType == "" {
			in.StorageType = hooks.Kind
		}
		if _, err := inst.Backend.CreateBucket(inst.Ctx, in); err != nil {
			t.Fatalf("CreateBucket(%q): %v", in.Name, err)
		}
		model.Buckets[in.Name] = &CoreBucket{
			Name:       in.Name,
			MaxBytes:   in.MaxBytes,
			MaxObjects: in.MaxObjects,
			Objects:    make(map[string]CoreObject),
		}
	}

	return &coreMachine{
		hooks: hooks,
		inst:  inst,
		model: model,
		dedupPool: [][]byte{
			{},
			[]byte("shared-small"),
			bytes.Repeat([]byte("xet-xorb-"), 32),
		},
		largePool: largePool,
	}
}

func (m *coreMachine) pickBucket(t *rapid.T, label string) (string, *CoreBucket, bool) {
	names := slices.Sorted(maps.Keys(m.model.Buckets))
	if len(names) == 0 {
		return "", nil, false
	}
	name := rapid.SampledFrom(names).Draw(t, label)
	return name, m.model.Buckets[name], true
}

func (m *coreMachine) pickKey(t *rapid.T, label string) string {
	return rapid.SampledFrom(m.hooks.Keys).Draw(t, label)
}

func (m *coreMachine) pickUpload(t *rapid.T) *CoreUpload {
	ids := slices.Sorted(maps.Keys(m.model.Uploads))
	chosen := rapid.SampledFrom(ids).Draw(t, "uploadID")
	return m.model.Uploads[chosen]
}

func (m *coreMachine) drawSmallPayload(t *rapid.T) []byte {
	return rapid.OneOf(
		rapid.SampledFrom(m.dedupPool),
		rapid.SliceOfN(rapid.Byte(), 0, 512),
	).Draw(t, "payload")
}

func drawCoreContentType(t *rapid.T) string {
	return rapid.SampledFrom([]string{"", "text/plain", "application/octet-stream", "application/json"}).Draw(t, "ct")
}

func drawCoreUserMeta(t *rapid.T) map[string]string {
	return rapid.SampledFrom([]map[string]string{
		nil,
		{"X-Amz-Meta-Tag": "one"},
		{"env": "prod", "owner": "rapid"},
	}).Draw(t, "meta")
}

func (m *coreMachine) hasConflict(mb *CoreBucket, key string) bool {
	if m.hooks.HasPathConflict == nil {
		return false
	}
	return m.hooks.HasPathConflict(mb.Objects, key)
}

func (m *coreMachine) exceedsGlobalMem(newSize int64) bool {
	return m.inst.MemoryMaxByte > 0 && m.inst.GlobalMemUsed != nil &&
		m.inst.GlobalMemUsed()+newSize > m.inst.MemoryMaxByte
}

func (m *dynamicCoreMachine) CreateBucket(t *rapid.T) {
	name := rapid.SampledFrom(m.hooks.DynamicBuckets).Draw(t, "bucketName")
	var maxBytes, maxObjs int64
	if m.hooks.DynamicMaxBytes > 0 && rapid.Bool().Draw(t, "limitBytes") {
		maxBytes = rapid.Int64Range(1, m.hooks.DynamicMaxBytes).Draw(t, "maxBytes")
	}
	if m.hooks.DynamicMaxObjects > 0 && rapid.Bool().Draw(t, "limitObjs") {
		maxObjs = rapid.Int64Range(1, m.hooks.DynamicMaxObjects).Draw(t, "maxObjects")
	}

	_, err := m.inst.Backend.CreateBucket(m.inst.Ctx, storage.CreateBucketInput{
		Name:        name,
		StorageType: m.hooks.Kind,
		MaxBytes:    maxBytes,
		MaxObjects:  maxObjs,
	})
	if _, exists := m.model.Buckets[name]; exists {
		AssertErrIs(t, err, storage.ErrBucketAlreadyExists, "duplicate CreateBucket")
		return
	}
	if err != nil {
		t.Fatalf("CreateBucket(%s): %v", name, err)
	}
	m.model.Buckets[name] = &CoreBucket{
		Name:       name,
		MaxBytes:   maxBytes,
		MaxObjects: maxObjs,
		Objects:    make(map[string]CoreObject),
	}
}

func (m *dynamicCoreMachine) DeleteBucket(t *rapid.T) {
	name, mb, ok := m.pickBucket(t, "bucket")
	if !ok {
		return
	}
	hasUploads := false
	for _, up := range m.model.Uploads {
		if up.Bucket == name {
			hasUploads = true
			break
		}
	}
	err := m.inst.Backend.DeleteBucket(m.inst.Ctx, name)
	if len(mb.Objects) > 0 || hasUploads {
		AssertErrIs(t, err, storage.ErrBucketNotEmpty, "DeleteBucket non-empty")
		return
	}
	if err != nil {
		t.Fatalf("DeleteBucket(%s): %v", name, err)
	}
	delete(m.model.Buckets, name)
}

func (m *coreMachine) PutObject(t *rapid.T) {
	bName, mb, ok := m.pickBucket(t, "bucket")
	if !ok {
		return
	}
	key := m.pickKey(t, "key")
	payload := m.drawSmallPayload(t)
	ct := drawCoreContentType(t)
	rawMeta := drawCoreUserMeta(t)
	cond := drawPutPreconditions(t, mb.Objects, key)

	contentLen := int64(len(payload))
	if rapid.Bool().Draw(t, "unknownLen") {
		contentLen = -1
	}

	wantErr := m.expectedPutErr(mb, key, int64(len(payload)), cond)
	obj, err := m.inst.Backend.PutObject(m.inst.Ctx, storage.PutObjectInput{
		Bucket:        bName,
		Key:           key,
		ContentLength: contentLen,
		Body:          bytes.NewReader(payload),
		ContentType:   ct,
		UserMetadata:  rawMeta,
		Preconditions: cond,
	})
	if wantErr != nil {
		AssertErrIs(t, err, wantErr, "PutObject("+bName+"/"+key+")")
		return
	}
	if err != nil {
		t.Fatalf("PutObject(%s/%s): %v", bName, key, err)
	}

	normMeta, _ := storage.NormalizeAndValidateUserMetadata(rawMeta)
	wantETag := MD5Hex(payload)
	if obj.ETag != wantETag || obj.Size != int64(len(payload)) {
		t.Fatalf("PutObject mismatch: got (%d, %q), want (%d, %q)", obj.Size, obj.ETag, len(payload), wantETag)
	}
	mb.Objects[key] = CoreObject{
		Data:        slices.Clone(payload),
		ETag:        wantETag,
		ContentType: storage.NormalizeContentType(ct),
		Meta:        normMeta,
	}
}

func drawPutPreconditions(t *rapid.T, objs map[string]CoreObject, key string) storage.Preconditions {
	var cond storage.Preconditions
	switch rapid.IntRange(0, 3).Draw(t, "condMode") {
	case 1:
		cond.IfNoneMatch = "*"
	case 2:
		if cur, ok := objs[key]; ok {
			cond.IfMatch = `"` + cur.ETag + `"`
		} else {
			cond.IfMatch = `"00000000000000000000000000000000"`
		}
	case 3:
		cond.IfMatch = `"ffffffffffffffffffffffffffffffff"`
	}
	return cond
}

func (m *coreMachine) expectedPutErr(mb *CoreBucket, key string, newSize int64, cond storage.Preconditions) error {
	existing, exists := mb.Objects[key]
	if preErr := storage.EvaluatePreconditions(coreObjPtr(existing, exists), cond, true); preErr != nil {
		return preErr
	}
	if m.hasConflict(mb, key) {
		return storage.ErrConflict
	}
	oldSize := int64(len(existing.Data))
	if m.exceedsGlobalMem(newSize) {
		return storage.ErrQuotaExceeded
	}
	if mb.MaxBytes > 0 && mb.LogicalBytes(m.model.Uploads)-oldSize+newSize > mb.MaxBytes {
		return storage.ErrQuotaExceeded
	}
	if !exists && mb.MaxObjects > 0 && int64(len(mb.Objects))+1 > mb.MaxObjects {
		return storage.ErrQuotaExceeded
	}
	return nil
}

func (m *coreMachine) GetObjectAndRange(t *rapid.T) {
	bName, mb, ok := m.pickBucket(t, "bucket")
	if !ok {
		return
	}
	key := m.pickKey(t, "key")
	useRange := rapid.Bool().Draw(t, "useRange")

	model, exists := mb.Objects[key]
	if !exists {
		_, err := m.inst.Backend.GetObject(m.inst.Ctx, storage.GetObjectInput{Bucket: bName, Key: key})
		AssertErrIs(t, err, storage.ErrNoSuchKey, "GetObject missing")
		return
	}
	if !useRange {
		m.verifyFullGet(t, bName, key, model)
		return
	}
	m.verifyRangeGet(t, bName, key, model)
}

func (m *coreMachine) verifyFullGet(t *rapid.T, bName, key string, model CoreObject) {
	out, err := m.inst.Backend.GetObject(m.inst.Ctx, storage.GetObjectInput{Bucket: bName, Key: key})
	if err != nil {
		t.Fatalf("GetObject(%s/%s): %v", bName, key, err)
	}
	got := readRapidBody(t, out.Body)
	if !bytes.Equal(got, model.Data) || out.Object.ETag != model.ETag || out.Object.ContentType != model.ContentType {
		t.Fatalf("GetObject(%s/%s) mismatch: got len=%d etag=%q ct=%q, want len=%d etag=%q ct=%q",
			bName, key, len(got), out.Object.ETag, out.Object.ContentType, len(model.Data), model.ETag, model.ContentType)
	}
}

func (m *coreMachine) verifyRangeGet(t *rapid.T, bName, key string, model CoreObject) {
	if len(model.Data) == 0 {
		br := storage.ByteRange{Start: 0, End: 0}
		_, err := m.inst.Backend.GetObject(m.inst.Ctx, storage.GetObjectInput{Bucket: bName, Key: key, Range: &br})
		AssertErrIs(t, err, storage.ErrInvalidRange, "0-byte range GET")
		return
	}
	start := rapid.Int64Range(0, int64(len(model.Data)-1)).Draw(t, "start")
	end := rapid.Int64Range(start, int64(len(model.Data)-1)).Draw(t, "end")
	br := storage.ByteRange{Start: start, End: end}
	out, err := m.inst.Backend.GetObject(m.inst.Ctx, storage.GetObjectInput{Bucket: bName, Key: key, Range: &br})
	if err != nil {
		t.Fatalf("Range GET(%s/%s, %d-%d): %v", bName, key, start, end, err)
	}
	if out.StatusCode != http.StatusPartialContent || out.ContentRange == nil {
		t.Fatalf("Range GET(%s/%s) status=%d contentRange=%v", bName, key, out.StatusCode, out.ContentRange)
	}
	got := readRapidBody(t, out.Body)
	if !bytes.Equal(got, model.Data[start:end+1]) {
		t.Fatalf("Range GET(%s/%s, %d-%d) byte mismatch", bName, key, start, end)
	}
}

func (m *coreMachine) DeleteObject(t *rapid.T) {
	bName, mb, ok := m.pickBucket(t, "bucket")
	if !ok {
		return
	}
	key := m.pickKey(t, "key")
	_, err := m.inst.Backend.DeleteObject(m.inst.Ctx, storage.DeleteObjectInput{Bucket: bName, Key: key})
	if m.hasConflict(mb, key) {
		AssertErrIs(t, err, storage.ErrConflict, "DeleteObject conflict")
		return
	}
	if err != nil {
		t.Fatalf("DeleteObject(%s/%s): %v", bName, key, err)
	}
	delete(mb.Objects, key)
}

func (m *coreMachine) CopyObject(t *rapid.T) {
	srcBName, srcBkt, ok := m.pickBucket(t, "srcBucket")
	if !ok {
		return
	}
	dstBName, dstBkt, _ := m.pickBucket(t, "dstBucket")
	srcKey := m.pickKey(t, "srcKey")
	dstKey := m.pickKey(t, "dstKey")
	replaceMeta := rapid.Bool().Draw(t, "replaceMeta")
	ct := drawCoreContentType(t)
	rawMeta := drawCoreUserMeta(t)

	src, srcOK := srcBkt.Objects[srcKey]
	sameObj := srcBName == dstBName && srcKey == dstKey
	wantErr := m.expectedCopyErr(srcOK, sameObj, src, dstBkt, dstKey)

	copied, err := m.inst.Backend.CopyObject(m.inst.Ctx, storage.CopyObjectInput{
		SourceBucket:    srcBName,
		SourceKey:       srcKey,
		DestBucket:      dstBName,
		DestKey:         dstKey,
		ReplaceMetadata: replaceMeta,
		ContentType:     ct,
		UserMetadata:    rawMeta,
	})
	if wantErr != nil {
		AssertErrIs(t, err, wantErr, "CopyObject")
		return
	}
	if err != nil {
		t.Fatalf("CopyObject(%s/%s -> %s/%s): %v", srcBName, srcKey, dstBName, dstKey, err)
	}

	wantETag := src.ETag
	if m.hooks.CopyRecomputesETag && !sameObj {
		wantETag = MD5Hex(src.Data)
	}
	newCT, newMeta := resolveCopiedMeta(src, replaceMeta, ct, rawMeta)
	if copied.ETag != wantETag || copied.Size != int64(len(src.Data)) || copied.ContentType != newCT {
		t.Fatalf("CopyObject metadata mismatch: got=%+v want=(size=%d etag=%q ct=%q)", copied, len(src.Data), wantETag, newCT)
	}
	dstBkt.Objects[dstKey] = CoreObject{
		Data:        slices.Clone(src.Data),
		ETag:        wantETag,
		ContentType: newCT,
		Meta:        newMeta,
	}
}

func (m *coreMachine) expectedCopyErr(srcOK, sameObj bool, src CoreObject, dstBkt *CoreBucket, dstKey string) error {
	if !srcOK {
		return storage.ErrNoSuchKey
	}
	if !sameObj && m.hasConflict(dstBkt, dstKey) {
		return storage.ErrConflict
	}
	dstObj, dstExists := dstBkt.Objects[dstKey]
	if !dstExists && dstBkt.MaxObjects > 0 && int64(len(dstBkt.Objects))+1 > dstBkt.MaxObjects {
		return storage.ErrQuotaExceeded
	}
	if dstBkt.MaxBytes > 0 && dstBkt.LogicalBytes(m.model.Uploads)-int64(len(dstObj.Data))+int64(len(src.Data)) > dstBkt.MaxBytes {
		return storage.ErrQuotaExceeded
	}
	return nil
}

func resolveCopiedMeta(src CoreObject, replace bool, ct string, rawMeta map[string]string) (string, map[string]string) {
	if !replace {
		return src.ContentType, maps.Clone(src.Meta)
	}
	normMeta, _ := storage.NormalizeAndValidateUserMetadata(rawMeta)
	return storage.NormalizeContentType(ct), normMeta
}

func (m *coreMachine) RenameObject(t *rapid.T) {
	bName, mb, ok := m.pickBucket(t, "bucket")
	if !ok {
		return
	}
	srcKey := m.pickKey(t, "srcKey")
	dstKey := m.pickKey(t, "dstKey")

	src, exists := mb.Objects[srcKey]
	renamed, err := m.inst.Backend.RenameObject(m.inst.Ctx, storage.RenameObjectInput{
		Bucket:    bName,
		SourceKey: srcKey,
		DestKey:   dstKey,
	})
	if !exists {
		AssertErrIs(t, err, storage.ErrNoSuchKey, "RenameObject missing")
		return
	}
	if srcKey != dstKey && m.hasConflict(mb, dstKey) {
		AssertErrIs(t, err, storage.ErrConflict, "RenameObject conflict")
		return
	}
	if err != nil {
		t.Fatalf("RenameObject(%s: %s -> %s): %v", bName, srcKey, dstKey, err)
	}
	if renamed.Key != dstKey || renamed.ETag != src.ETag {
		t.Fatalf("RenameObject mismatch: got=%+v want key=%q etag=%q", renamed, dstKey, src.ETag)
	}
	if srcKey != dstKey {
		delete(mb.Objects, srcKey)
		mb.Objects[dstKey] = src
	}
}

func (m *coreMachine) CreateMultipartUpload(t *rapid.T) {
	if len(m.model.Uploads) >= 6 {
		return
	}
	bName, mb, ok := m.pickBucket(t, "bucket")
	if !ok {
		return
	}
	key := m.pickKey(t, "key")
	ct := drawCoreContentType(t)
	rawMeta := drawCoreUserMeta(t)

	up, err := m.inst.Backend.CreateMultipartUpload(m.inst.Ctx, storage.CreateMultipartUploadInput{
		Bucket:       bName,
		Key:          key,
		ContentType:  ct,
		UserMetadata: rawMeta,
	})
	if m.hasConflict(mb, key) {
		AssertErrIs(t, err, storage.ErrConflict, "CreateMultipartUpload conflict")
		return
	}
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%s/%s): %v", bName, key, err)
	}
	normMeta, _ := storage.NormalizeAndValidateUserMetadata(rawMeta)
	m.model.Uploads[up.UploadID] = &CoreUpload{
		UploadID:    up.UploadID,
		Bucket:      bName,
		Key:         key,
		ContentType: storage.NormalizeContentType(ct),
		Meta:        normMeta,
		Parts:       make(map[int]CorePart),
	}
}

func (m *coreMachine) UploadPart(t *rapid.T) {
	if len(m.model.Uploads) == 0 {
		return
	}
	up := m.pickUpload(t)
	mb := m.model.Buckets[up.Bucket]
	partNum := rapid.IntRange(1, 4).Draw(t, "partNum")

	payload := m.drawPartPayload(t)
	newSize := int64(len(payload))
	oldSize := int64(len(up.Parts[partNum].Data))
	wantErr := m.expectedUploadPartErr(mb, oldSize, newSize)

	part, err := m.inst.Backend.UploadPart(m.inst.Ctx, storage.UploadPartInput{
		Bucket:        up.Bucket,
		Key:           up.Key,
		UploadID:      up.UploadID,
		PartNumber:    partNum,
		ContentLength: newSize,
		Body:          bytes.NewReader(payload),
	})
	if wantErr != nil {
		AssertErrIs(t, err, wantErr, "UploadPart")
		return
	}
	if err != nil {
		t.Fatalf("UploadPart(%s #%d): %v", up.UploadID, partNum, err)
	}
	up.Parts[partNum] = CorePart{Data: slices.Clone(payload), ETag: part.ETag}
}

func (m *coreMachine) drawPartPayload(t *rapid.T) []byte {
	if rapid.IntRange(0, 4).Draw(t, "useLarge") == 0 {
		return rapid.SampledFrom(m.largePool).Draw(t, "largePayload")
	}
	return m.drawSmallPayload(t)
}

func (m *coreMachine) expectedUploadPartErr(mb *CoreBucket, oldSize, newSize int64) error {
	if m.exceedsGlobalMem(newSize) {
		return storage.ErrQuotaExceeded
	}
	if mb.MaxBytes > 0 && mb.LogicalBytes(m.model.Uploads)-oldSize+newSize > mb.MaxBytes {
		return storage.ErrQuotaExceeded
	}
	return nil
}

func (m *coreMachine) UploadPartCopy(t *rapid.T) {
	if len(m.model.Uploads) == 0 {
		return
	}
	up := m.pickUpload(t)
	dstBkt := m.model.Buckets[up.Bucket]
	srcBName, srcBkt, ok := m.pickBucket(t, "srcBucket")
	if !ok {
		return
	}
	srcKey := m.pickKey(t, "srcKey")
	partNum := rapid.IntRange(1, 4).Draw(t, "partNum")

	src, srcOK := srcBkt.Objects[srcKey]
	copyRange, sliceData, invalidRange := drawCopyRange(t, src.Data, srcOK)

	oldSize := int64(len(up.Parts[partNum].Data))
	wantErr := m.expectedUploadPartCopyErr(srcOK, invalidRange, dstBkt, oldSize, int64(len(sliceData)))

	part, err := m.inst.Backend.UploadPartCopy(m.inst.Ctx, storage.UploadPartCopyInput{
		SourceBucket:    srcBName,
		SourceKey:       srcKey,
		DestBucket:      up.Bucket,
		DestKey:         up.Key,
		UploadID:        up.UploadID,
		PartNumber:      partNum,
		CopySourceRange: copyRange,
	})
	if wantErr != nil {
		AssertErrIs(t, err, wantErr, "UploadPartCopy")
		return
	}
	if err != nil {
		t.Fatalf("UploadPartCopy(%s/%s -> %s #%d): %v", srcBName, srcKey, up.UploadID, partNum, err)
	}
	if part.Size != int64(len(sliceData)) {
		t.Fatalf("UploadPartCopy size = %d, want %d", part.Size, len(sliceData))
	}
	up.Parts[partNum] = CorePart{Data: slices.Clone(sliceData), ETag: part.ETag}
}

func drawCopyRange(t *rapid.T, data []byte, srcOK bool) (*storage.ByteRange, []byte, bool) {
	if !srcOK {
		return nil, nil, false
	}
	if !rapid.Bool().Draw(t, "subRange") {
		return nil, data, false
	}
	if len(data) == 0 {
		return &storage.ByteRange{Start: 0, End: 0}, nil, true
	}
	start := rapid.Int64Range(0, int64(len(data)-1)).Draw(t, "copyStart")
	end := rapid.Int64Range(start, int64(len(data)-1)).Draw(t, "copyEnd")
	return &storage.ByteRange{Start: start, End: end}, data[start : end+1], false
}

func (m *coreMachine) expectedUploadPartCopyErr(srcOK, invalidRange bool, dstBkt *CoreBucket, oldSize, newSize int64) error {
	if !srcOK {
		return storage.ErrNoSuchKey
	}
	if invalidRange {
		return storage.ErrInvalidRange
	}
	if dstBkt.MaxBytes > 0 && dstBkt.LogicalBytes(m.model.Uploads)-oldSize+newSize > dstBkt.MaxBytes {
		return storage.ErrQuotaExceeded
	}
	return nil
}

func (m *coreMachine) CompleteMultipartUpload(t *rapid.T) {
	if len(m.model.Uploads) == 0 {
		return
	}
	up := m.pickUpload(t)
	if len(up.Parts) == 0 {
		return
	}
	mb := m.model.Buckets[up.Bucket]
	reqParts, partETags, assembled, tooSmall := buildCompleteParts(t, up, m.hooks.MinPartSize)
	wantErr := m.expectedCompleteErr(mb, up, int64(len(assembled)), tooSmall)

	obj, err := m.inst.Backend.CompleteMultipartUpload(m.inst.Ctx, storage.CompleteMultipartUploadInput{
		Bucket:   up.Bucket,
		Key:      up.Key,
		UploadID: up.UploadID,
		Parts:    reqParts,
	})
	if wantErr != nil {
		AssertErrIs(t, err, wantErr, "CompleteMultipartUpload")
		return
	}
	if err != nil {
		t.Fatalf("CompleteMultipartUpload(%s): %v", up.UploadID, err)
	}

	wantETag, err := storage.ComputeMultipartETag(partETags)
	if err != nil {
		t.Fatalf("ComputeMultipartETag: %v", err)
	}
	if obj.ETag != wantETag || obj.Size != int64(len(assembled)) {
		t.Fatalf("CompleteMultipartUpload mismatch: got (%d, %q), want (%d, %q)", obj.Size, obj.ETag, len(assembled), wantETag)
	}
	mb.Objects[up.Key] = CoreObject{
		Data:        assembled,
		ETag:        wantETag,
		ContentType: up.ContentType,
		Meta:        maps.Clone(up.Meta),
	}
	delete(m.model.Uploads, up.UploadID)
}

func buildCompleteParts(t *rapid.T, up *CoreUpload, minPartSize int64) ([]storage.CompletePart, []string, []byte, bool) {
	partNums := slices.Sorted(maps.Keys(up.Parts))
	if len(partNums) > 1 && rapid.Bool().Draw(t, "dropPart") {
		dropIdx := rapid.IntRange(0, len(partNums)-1).Draw(t, "dropIdx")
		partNums = append(partNums[:dropIdx], partNums[dropIdx+1:]...)
	}

	reqParts := make([]storage.CompletePart, 0, len(partNums))
	partETags := make([]string, 0, len(partNums))
	var assembled []byte
	tooSmall := false
	for i, pn := range partNums {
		p := up.Parts[pn]
		reqParts = append(reqParts, storage.CompletePart{PartNumber: pn, ETag: p.ETag})
		partETags = append(partETags, p.ETag)
		assembled = append(assembled, p.Data...)
		if i < len(partNums)-1 && int64(len(p.Data)) < minPartSize {
			tooSmall = true
		}
	}
	return reqParts, partETags, assembled, tooSmall
}

func (m *coreMachine) expectedCompleteErr(mb *CoreBucket, up *CoreUpload, assembledSize int64, tooSmall bool) error {
	if tooSmall {
		return storage.ErrEntityTooSmall
	}
	if m.hasConflict(mb, up.Key) {
		return storage.ErrConflict
	}
	existing, exists := mb.Objects[up.Key]
	if !exists && mb.MaxObjects > 0 && int64(len(mb.Objects))+1 > mb.MaxObjects {
		return storage.ErrQuotaExceeded
	}
	if mb.MaxBytes > 0 && mb.LogicalBytes(m.model.Uploads)-up.StagedBytes()-int64(len(existing.Data))+assembledSize > mb.MaxBytes {
		return storage.ErrQuotaExceeded
	}
	return nil
}

func (m *coreMachine) AbortMultipartUpload(t *rapid.T) {
	if len(m.model.Uploads) == 0 {
		return
	}
	up := m.pickUpload(t)
	if err := m.inst.Backend.AbortMultipartUpload(m.inst.Ctx, storage.AbortMultipartUploadInput{
		Bucket:   up.Bucket,
		Key:      up.Key,
		UploadID: up.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload(%s): %v", up.UploadID, err)
	}
	delete(m.model.Uploads, up.UploadID)
}

func (m *coreMachine) ListObjectsV2(t *rapid.T) {
	bName, mb, ok := m.pickBucket(t, "bucket")
	if !ok {
		return
	}
	prefix := rapid.SampledFrom(m.hooks.ListPrefixes).Draw(t, "prefix")
	delimiter := rapid.SampledFrom([]string{"", "/"}).Draw(t, "delimiter")
	maxKeys := rapid.IntRange(1, 3).Draw(t, "maxKeys")

	gotKeys, gotPrefixes := collectListObjectsV2(t, m.inst.Ctx, m.inst.Backend, bName, prefix, delimiter, maxKeys)
	wantKeys, wantPrefixes := expectedListObjectsV2(mb.Objects, prefix, delimiter)

	if !slices.Equal(gotKeys, wantKeys) || !slices.Equal(gotPrefixes, wantPrefixes) {
		t.Fatalf("ListObjectsV2(%s, prefix=%q delim=%q): gotKeys=%v wantKeys=%v gotCP=%v wantCP=%v",
			bName, prefix, delimiter, gotKeys, wantKeys, gotPrefixes, wantPrefixes)
	}
}

func collectListObjectsV2(t *rapid.T, ctx context.Context, be storage.CoreBackend, bucket, prefix, delimiter string, maxKeys int) ([]string, []string) {
	var gotKeys, gotPrefixes []string
	token := ""
	for pages := 0; ; pages++ {
		if pages > 100 {
			t.Fatal("ListObjectsV2 pagination exceeded 100 pages")
		}
		out, err := be.ListObjectsV2(ctx, storage.ListObjectsInput{
			Bucket:            bucket,
			Prefix:            prefix,
			Delimiter:         delimiter,
			ContinuationToken: token,
			MaxKeys:           &maxKeys,
		})
		if err != nil {
			t.Fatalf("ListObjectsV2(%s): %v", bucket, err)
		}
		for _, obj := range out.Contents {
			gotKeys = append(gotKeys, obj.Key)
		}
		for _, cp := range out.CommonPrefixes {
			gotPrefixes = append(gotPrefixes, cp.Prefix)
		}
		if !out.IsTruncated {
			return gotKeys, gotPrefixes
		}
		if out.NextContinuationToken == "" {
			t.Fatal("truncated ListObjectsV2 returned empty NextContinuationToken")
		}
		token = out.NextContinuationToken
	}
}

func expectedListObjectsV2(objs map[string]CoreObject, prefix, delimiter string) ([]string, []string) {
	var wantKeys []string
	cpSet := make(map[string]struct{})
	for _, k := range slices.Sorted(maps.Keys(objs)) {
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
	return wantKeys, slices.Sorted(maps.Keys(cpSet))
}

func (m *coreMachine) Check(t *rapid.T) {
	m.checkFast(t)
	m.checkSteps++
	if m.checkSteps%RapidFullCheckInterval == 0 {
		m.checkFullBody(t)
	}
}

func (m *coreMachine) checkFast(t *rapid.T) {
	if m.inst.Quota != nil {
		c, b, mem := m.inst.Quota.InFlightBytes()
		if c != 0 || b != 0 || mem != 0 {
			t.Fatalf("leaked in-flight bytes: (%d, %d, %d)", c, b, mem)
		}
	}
	for _, bName := range slices.Sorted(maps.Keys(m.model.Buckets)) {
		mb := m.model.Buckets[bName]
		bRow, err := m.inst.Backend.GetBucket(m.inst.Ctx, bName)
		if err != nil {
			t.Fatalf("GetBucket(%s): %v", bName, err)
		}
		wantBytes := mb.LogicalBytes(m.model.Uploads)
		wantCount := int64(len(mb.Objects))
		if bRow.LogicalBytes != wantBytes || bRow.ObjectCount != wantCount {
			t.Fatalf("bucket %s counters = (%d, %d), want (%d, %d)", bName, bRow.LogicalBytes, bRow.ObjectCount, wantBytes, wantCount)
		}
	}
	if m.inst.CheckFast != nil {
		m.inst.CheckFast(t, m.model)
	}
}

func (m *coreMachine) checkFull(t *rapid.T) {
	m.checkFast(t)
	m.checkFullBody(t)
}

func (m *coreMachine) checkFullBody(t *rapid.T) {
	for _, bName := range slices.Sorted(maps.Keys(m.model.Buckets)) {
		mb := m.model.Buckets[bName]
		for key, want := range mb.Objects {
			m.verifyObjectParity(t, bName, key, want)
		}
	}
	if m.inst.CheckFull != nil {
		m.inst.CheckFull(t, m.model)
	}
}

func (m *coreMachine) verifyObjectParity(t *rapid.T, bName, key string, want CoreObject) {
	head, err := m.inst.Backend.HeadObject(m.inst.Ctx, storage.HeadObjectInput{Bucket: bName, Key: key})
	if err != nil {
		t.Fatalf("HeadObject(%s/%s): %v", bName, key, err)
	}
	if head.Size != int64(len(want.Data)) || head.ETag != want.ETag || head.ContentType != want.ContentType {
		t.Fatalf("HeadObject(%s/%s) mismatch: got (%d, %q, %q), want (%d, %q, %q)",
			bName, key, head.Size, head.ETag, head.ContentType, len(want.Data), want.ETag, want.ContentType)
	}
	gotOut, err := m.inst.Backend.GetObject(m.inst.Ctx, storage.GetObjectInput{Bucket: bName, Key: key})
	if err != nil {
		t.Fatalf("GetObject(%s/%s): %v", bName, key, err)
	}
	gotBytes := readRapidBody(t, gotOut.Body)
	if !bytes.Equal(gotBytes, want.Data) {
		t.Fatalf("byte-for-byte mismatch on %s/%s: got %dB, want %dB", bName, key, len(gotBytes), len(want.Data))
	}
}

func readRapidBody(t *rapid.T, rc io.ReadCloser) []byte {
	t.Helper()
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	return data
}

func coreObjPtr(obj CoreObject, ok bool) *storage.Object {
	if !ok {
		return nil
	}
	return &storage.Object{
		ETag:        obj.ETag,
		ContentType: obj.ContentType,
		Size:        int64(len(obj.Data)),
	}
}
