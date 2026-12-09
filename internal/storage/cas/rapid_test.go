package cas_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type modelObject struct {
	data        []byte
	etag        string
	contentType string
	meta        map[string]string
}

type modelPart struct {
	data []byte
	etag string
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

type casMachine struct {
	ctx     context.Context
	dirs    layout.Dirs
	quota   *quota.Manager
	backend *cas.Backend
	cleanup func()

	buckets []string
	objects map[string]map[string]modelObject // bucket -> key -> modelObject
	uploads map[string]*modelUpload           // uploadID -> *modelUpload

	dedupPool [][]byte
	largePool [][]byte // >= 5 MiB payloads for multi-part completion tests
}

func createMigratedTemplateDB(t *testing.T) []byte {
	t.Helper()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve(template): %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure(template): %v", err)
	}

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		t.Fatalf("laravel.New(template): %v", err)
	}

	ctx := app.Context(context.Background())
	if err := app.Call(ctx, console.New(nil, io.Discard, io.Discard), "migrate", "--force"); err != nil {
		_ = app.Close()
		t.Fatalf("migrate(template): %v", err)
	}
	if _, err := db.Exec(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		_ = app.Close()
		t.Fatalf("wal_checkpoint(template): %v", err)
	}
	if err := app.Close(); err != nil {
		t.Fatalf("app.Close(template): %v", err)
	}

	raw, err := os.ReadFile(dirs.DBPath())
	if err != nil {
		t.Fatalf("ReadFile(template db): %v", err)
	}
	return raw
}

func newCasMachine(t *rapid.T, templateDB []byte, largePool [][]byte) *casMachine {
	dataDir, err := os.MkdirTemp("", "snowy-cas-rapid-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}

	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		_ = os.RemoveAll(dataDir)
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		_ = os.RemoveAll(dataDir)
		t.Fatalf("dirs.Ensure: %v", err)
	}
	if err := os.WriteFile(dirs.DBPath(), templateDB, 0o600); err != nil {
		_ = os.RemoveAll(dataDir)
		t.Fatalf("WriteFile(template db): %v", err)
	}

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		_ = os.RemoveAll(dataDir)
		t.Fatalf("laravel.New: %v", err)
	}

	ctx := app.Context(context.Background())

	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})
	be, err := cas.New(cas.Config{
		Dirs:    dirs,
		Gate:    gate,
		Quota:   qm,
		DevMode: true,
	})
	if err != nil {
		_ = app.Close()
		_ = os.RemoveAll(dataDir)
		t.Fatalf("cas.New: %v", err)
	}

	buckets := []string{"alpha", "beta"}
	objects := make(map[string]map[string]modelObject, len(buckets))
	for _, b := range buckets {
		if _, err := be.CreateBucket(ctx, storage.CreateBucketInput{
			Name:        b,
			StorageType: storage.StorageCAS,
		}); err != nil {
			_ = app.Close()
			_ = os.RemoveAll(dataDir)
			t.Fatalf("CreateBucket(%q): %v", b, err)
		}
		objects[b] = make(map[string]modelObject)
	}

	m := &casMachine{
		ctx:     ctx,
		dirs:    dirs,
		quota:   qm,
		backend: be,
		cleanup: func() {
			_ = app.Close()
			_ = os.RemoveAll(dataDir)
		},
		buckets: buckets,
		objects: objects,
		uploads: make(map[string]*modelUpload),
		dedupPool: [][]byte{
			{},
			[]byte("shared-small"),
			bytes.Repeat([]byte("xet-xorb-"), 32),
		},
		largePool: largePool,
	}
	t.Cleanup(m.cleanup)
	return m
}

func genBucket(m *casMachine) *rapid.Generator[string] {
	return rapid.SampledFrom(m.buckets)
}

func genKey() *rapid.Generator[string] {
	return rapid.SampledFrom([]string{
		"a",
		"a/1",
		"a/2",
		"a0",
		"b/c.txt",
		"empty",
		"percent%k_1",
		"Z-top",
	})
}

func genSmallPayload(m *casMachine) *rapid.Generator[[]byte] {
	return rapid.OneOf(
		rapid.SampledFrom(m.dedupPool),
		rapid.SliceOfN(rapid.Byte(), 0, 256),
	)
}

func genContentType() *rapid.Generator[string] {
	return rapid.SampledFrom([]string{"", "text/plain", "application/octet-stream", "application/json"})
}

func genUserMeta() *rapid.Generator[map[string]string] {
	return rapid.SampledFrom([]map[string]string{
		nil,
		{"X-Amz-Meta-Tag": "one"},
		{"env": "prod", "owner": "rapid"},
	})
}

func (m *casMachine) PutObject(t *rapid.T) {
	bucket := genBucket(m).Draw(t, "bucket")
	key := genKey().Draw(t, "key")
	payload := genSmallPayload(m).Draw(t, "payload")
	ct := genContentType().Draw(t, "contentType")
	rawMeta := genUserMeta().Draw(t, "meta")
	unknownLen := rapid.Bool().Draw(t, "unknownLen")
	condMode := rapid.IntRange(0, 3).Draw(t, "condMode") // 0: none, 1: IfNoneMatch:*, 2: IfMatch:current, 3: IfMatch:wrong

	var cond storage.Preconditions
	existing, exists := m.objects[bucket][key]
	switch condMode {
	case 1:
		cond.IfNoneMatch = "*"
	case 2:
		if exists {
			cond.IfMatch = `"` + existing.etag + `"`
		} else {
			cond.IfMatch = `"00000000000000000000000000000000"`
		}
	case 3:
		cond.IfMatch = `"ffffffffffffffffffffffffffffffff"`
	}

	contentLen := int64(len(payload))
	if unknownLen {
		contentLen = -1
	}

	obj, err := m.backend.PutObject(m.ctx, storage.PutObjectInput{
		Bucket:        bucket,
		Key:           key,
		ContentLength: contentLen,
		Body:          bytes.NewReader(payload),
		ContentType:   ct,
		UserMetadata:  rawMeta,
		Preconditions: cond,
	})

	wantErr := storage.EvaluatePreconditions(modelPtr(existing, exists), cond, true)
	if wantErr != nil {
		if !errors.Is(err, wantErr) {
			t.Fatalf("PutObject(%s/%s) err = %v, want %v", bucket, key, err, wantErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("PutObject(%s/%s) unexpected err: %v", bucket, key, err)
	}

	normMeta, _ := storage.NormalizeAndValidateUserMetadata(rawMeta)
	wantETag := md5HexBytes(payload)
	if obj.ETag != wantETag || obj.Size != int64(len(payload)) {
		t.Fatalf("PutObject returned size=%d etag=%q, want size=%d etag=%q", obj.Size, obj.ETag, len(payload), wantETag)
	}

	m.objects[bucket][key] = modelObject{
		data:        slices.Clone(payload),
		etag:        wantETag,
		contentType: storage.NormalizeContentType(ct),
		meta:        normMeta,
	}
}

func (m *casMachine) GetObjectAndRange(t *rapid.T) {
	bucket := genBucket(m).Draw(t, "bucket")
	key := genKey().Draw(t, "key")
	useRange := rapid.Bool().Draw(t, "useRange")

	model, exists := m.objects[bucket][key]
	if !exists {
		if _, err := m.backend.GetObject(m.ctx, storage.GetObjectInput{Bucket: bucket, Key: key}); !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("GetObject missing(%s/%s) err = %v, want ErrNoSuchKey", bucket, key, err)
		}
		return
	}

	if !useRange {
		out, err := m.backend.GetObject(m.ctx, storage.GetObjectInput{Bucket: bucket, Key: key})
		if err != nil {
			t.Fatalf("GetObject(%s/%s): %v", bucket, key, err)
		}
		defer func() { _ = out.Body.Close() }()
		got, err := io.ReadAll(out.Body)
		if err != nil {
			t.Fatalf("ReadAll(%s/%s): %v", bucket, key, err)
		}
		if !bytes.Equal(got, model.data) {
			t.Fatalf("GetObject(%s/%s) data mismatch: got %d bytes, want %d bytes", bucket, key, len(got), len(model.data))
		}
		return
	}

	if len(model.data) == 0 {
		br := storage.ByteRange{Start: 0, End: 0}
		if _, err := m.backend.GetObject(m.ctx, storage.GetObjectInput{Bucket: bucket, Key: key, Range: &br}); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("GetObject 0-byte range err = %v, want ErrInvalidRange", err)
		}
		return
	}

	start := rapid.Int64Range(0, int64(len(model.data)-1)).Draw(t, "start")
	end := rapid.Int64Range(start, int64(len(model.data)-1)).Draw(t, "end")
	br := storage.ByteRange{Start: start, End: end}
	out, err := m.backend.GetObject(m.ctx, storage.GetObjectInput{Bucket: bucket, Key: key, Range: &br})
	if err != nil {
		t.Fatalf("GetObject range(%s/%s, %+v): %v", bucket, key, br, err)
	}
	defer func() { _ = out.Body.Close() }()
	got, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatalf("ReadAll range(%s/%s): %v", bucket, key, err)
	}
	want := model.data[start : end+1]
	if !bytes.Equal(got, want) {
		t.Fatalf("GetObject range(%s/%s, %d-%d) mismatch: got %dB, want %dB", bucket, key, start, end, len(got), len(want))
	}
}

func (m *casMachine) DeleteObject(t *rapid.T) {
	bucket := genBucket(m).Draw(t, "bucket")
	key := genKey().Draw(t, "key")

	if _, err := m.backend.DeleteObject(m.ctx, storage.DeleteObjectInput{Bucket: bucket, Key: key}); err != nil {
		t.Fatalf("DeleteObject(%s/%s): %v", bucket, key, err)
	}
	delete(m.objects[bucket], key)
}

func (m *casMachine) CopyObject(t *rapid.T) {
	srcBucket := genBucket(m).Draw(t, "srcBucket")
	srcKey := genKey().Draw(t, "srcKey")
	dstBucket := genBucket(m).Draw(t, "dstBucket")
	dstKey := genKey().Draw(t, "dstKey")
	replaceMeta := rapid.Bool().Draw(t, "replaceMeta")
	ct := genContentType().Draw(t, "ct")
	rawMeta := genUserMeta().Draw(t, "meta")

	src, ok := m.objects[srcBucket][srcKey]
	if !ok {
		if _, err := m.backend.CopyObject(m.ctx, storage.CopyObjectInput{
			SourceBucket: srcBucket,
			SourceKey:    srcKey,
			DestBucket:   dstBucket,
			DestKey:      dstKey,
		}); !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("CopyObject missing(%s/%s) err = %v, want ErrNoSuchKey", srcBucket, srcKey, err)
		}
		return
	}

	copied, err := m.backend.CopyObject(m.ctx, storage.CopyObjectInput{
		SourceBucket:    srcBucket,
		SourceKey:       srcKey,
		DestBucket:      dstBucket,
		DestKey:         dstKey,
		ReplaceMetadata: replaceMeta,
		ContentType:     ct,
		UserMetadata:    rawMeta,
	})
	if err != nil {
		t.Fatalf("CopyObject(%s/%s -> %s/%s): %v", srcBucket, srcKey, dstBucket, dstKey, err)
	}

	newCT := src.contentType
	newMeta := maps.Clone(src.meta)
	if replaceMeta {
		newCT = storage.NormalizeContentType(ct)
		newMeta, _ = storage.NormalizeAndValidateUserMetadata(rawMeta)
	}
	if copied.ETag != src.etag || copied.Size != int64(len(src.data)) || copied.ContentType != newCT {
		t.Fatalf("CopyObject metadata mismatch: got %+v", copied)
	}

	m.objects[dstBucket][dstKey] = modelObject{
		data:        slices.Clone(src.data),
		etag:        src.etag,
		contentType: newCT,
		meta:        newMeta,
	}
}

func (m *casMachine) RenameObject(t *rapid.T) {
	bucket := genBucket(m).Draw(t, "bucket")
	srcKey := genKey().Draw(t, "srcKey")
	dstKey := genKey().Draw(t, "dstKey")

	src, ok := m.objects[bucket][srcKey]
	if !ok {
		if _, err := m.backend.RenameObject(m.ctx, storage.RenameObjectInput{
			Bucket:    bucket,
			SourceKey: srcKey,
			DestKey:   dstKey,
		}); !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("RenameObject missing(%s/%s) err = %v, want ErrNoSuchKey", bucket, srcKey, err)
		}
		return
	}

	renamed, err := m.backend.RenameObject(m.ctx, storage.RenameObjectInput{
		Bucket:    bucket,
		SourceKey: srcKey,
		DestKey:   dstKey,
	})
	if err != nil {
		t.Fatalf("RenameObject(%s: %s -> %s): %v", bucket, srcKey, dstKey, err)
	}
	if renamed.Key != dstKey || renamed.ETag != src.etag {
		t.Fatalf("RenameObject result mismatch: %+v", renamed)
	}
	if srcKey != dstKey {
		delete(m.objects[bucket], srcKey)
		m.objects[bucket][dstKey] = src
	}
}

func (m *casMachine) CreateMultipartUpload(t *rapid.T) {
	if len(m.uploads) >= 6 {
		return
	}
	bucket := genBucket(m).Draw(t, "bucket")
	key := genKey().Draw(t, "key")
	ct := genContentType().Draw(t, "ct")
	rawMeta := genUserMeta().Draw(t, "meta")

	up, err := m.backend.CreateMultipartUpload(m.ctx, storage.CreateMultipartUploadInput{
		Bucket:       bucket,
		Key:          key,
		ContentType:  ct,
		UserMetadata: rawMeta,
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%s/%s): %v", bucket, key, err)
	}
	normMeta, _ := storage.NormalizeAndValidateUserMetadata(rawMeta)
	m.uploads[up.UploadID] = &modelUpload{
		uploadID:    up.UploadID,
		bucket:      bucket,
		key:         key,
		contentType: storage.NormalizeContentType(ct),
		meta:        normMeta,
		parts:       make(map[int]modelPart),
	}
}

func (m *casMachine) UploadPart(t *rapid.T) {
	if len(m.uploads) == 0 {
		return
	}
	up := m.pickUpload(t)
	partNum := rapid.IntRange(1, 4).Draw(t, "partNum")
	useLarge := rapid.IntRange(0, 5).Draw(t, "useLarge") == 0

	var payload []byte
	if useLarge {
		payload = rapid.SampledFrom(m.largePool).Draw(t, "largePayload")
	} else {
		payload = genSmallPayload(m).Draw(t, "smallPayload")
	}

	part, err := m.backend.UploadPart(m.ctx, storage.UploadPartInput{
		Bucket:        up.bucket,
		Key:           up.key,
		UploadID:      up.uploadID,
		PartNumber:    partNum,
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("UploadPart(%s #%d): %v", up.uploadID, partNum, err)
	}
	up.parts[partNum] = modelPart{
		data: slices.Clone(payload),
		etag: part.ETag,
	}
}

func (m *casMachine) UploadPartCopy(t *rapid.T) {
	if len(m.uploads) == 0 {
		return
	}
	up := m.pickUpload(t)
	srcBucket := genBucket(m).Draw(t, "srcBucket")
	srcKey := genKey().Draw(t, "srcKey")
	partNum := rapid.IntRange(1, 4).Draw(t, "partNum")

	src, ok := m.objects[srcBucket][srcKey]
	if !ok {
		return
	}

	var copyRange *storage.ByteRange
	var sliceData []byte
	if len(src.data) > 0 && rapid.Bool().Draw(t, "subRange") {
		start := rapid.Int64Range(0, int64(len(src.data)-1)).Draw(t, "start")
		end := rapid.Int64Range(start, int64(len(src.data)-1)).Draw(t, "end")
		copyRange = &storage.ByteRange{Start: start, End: end}
		sliceData = src.data[start : end+1]
	} else {
		sliceData = src.data
	}

	part, err := m.backend.UploadPartCopy(m.ctx, storage.UploadPartCopyInput{
		SourceBucket:    srcBucket,
		SourceKey:       srcKey,
		DestBucket:      up.bucket,
		DestKey:         up.key,
		UploadID:        up.uploadID,
		PartNumber:      partNum,
		CopySourceRange: copyRange,
	})
	if err != nil {
		t.Fatalf("UploadPartCopy(%s/%s -> %s #%d): %v", srcBucket, srcKey, up.uploadID, partNum, err)
	}
	if part.Size != int64(len(sliceData)) {
		t.Fatalf("UploadPartCopy size = %d, want %d", part.Size, len(sliceData))
	}
	up.parts[partNum] = modelPart{
		data: slices.Clone(sliceData),
		etag: part.ETag,
	}
}

func (m *casMachine) CompleteMultipartUpload(t *rapid.T) {
	if len(m.uploads) == 0 {
		return
	}
	up := m.pickUpload(t)
	if len(up.parts) == 0 {
		return
	}

	partNums := make([]int, 0, len(up.parts))
	for pn := range up.parts {
		partNums = append(partNums, pn)
	}
	slices.Sort(partNums)

	// Optionally omit one part to exercise unused-part eager unlink.
	if len(partNums) > 1 && rapid.Bool().Draw(t, "dropLastOrFirst") {
		dropIdx := rapid.IntRange(0, len(partNums)-1).Draw(t, "dropIdx")
		partNums = append(partNums[:dropIdx], partNums[dropIdx+1:]...)
	}

	reqParts := make([]storage.CompletePart, 0, len(partNums))
	partETags := make([]string, 0, len(partNums))
	var expectedSize int
	tooSmall := false
	for i, pn := range partNums {
		p := up.parts[pn]
		reqParts = append(reqParts, storage.CompletePart{PartNumber: pn, ETag: p.etag})
		partETags = append(partETags, p.etag)
		expectedSize += len(p.data)
		if i < len(partNums)-1 && len(p.data) < storage.MinMultipartPartSize {
			tooSmall = true
		}
	}

	obj, err := m.backend.CompleteMultipartUpload(m.ctx, storage.CompleteMultipartUploadInput{
		Bucket:   up.bucket,
		Key:      up.key,
		UploadID: up.uploadID,
		Parts:    reqParts,
	})
	if tooSmall {
		if !errors.Is(err, storage.ErrEntityTooSmall) {
			t.Fatalf("CompleteMultipartUpload small non-final part err = %v, want ErrEntityTooSmall", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CompleteMultipartUpload(%s): %v", up.uploadID, err)
	}

	assembled := make([]byte, 0, expectedSize)
	for _, pn := range partNums {
		assembled = append(assembled, up.parts[pn].data...)
	}
	wantETag, err := storage.ComputeMultipartETag(partETags)
	if err != nil {
		t.Fatalf("ComputeMultipartETag: %v", err)
	}
	if obj.ETag != wantETag || obj.Size != int64(len(assembled)) {
		t.Fatalf("CompleteMultipartUpload object mismatch: got size=%d etag=%q, want size=%d etag=%q", obj.Size, obj.ETag, len(assembled), wantETag)
	}

	m.objects[up.bucket][up.key] = modelObject{
		data:        assembled,
		etag:        wantETag,
		contentType: up.contentType,
		meta:        maps.Clone(up.meta),
	}
	delete(m.uploads, up.uploadID)
}

func (m *casMachine) AbortMultipartUpload(t *rapid.T) {
	if len(m.uploads) == 0 {
		return
	}
	up := m.pickUpload(t)
	if err := m.backend.AbortMultipartUpload(m.ctx, storage.AbortMultipartUploadInput{
		Bucket:   up.bucket,
		Key:      up.key,
		UploadID: up.uploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload(%s): %v", up.uploadID, err)
	}
	delete(m.uploads, up.uploadID)
}

func (m *casMachine) ListObjects(t *rapid.T) {
	bucket := genBucket(m).Draw(t, "bucket")
	delimiter := rapid.SampledFrom([]string{"", "/"}).Draw(t, "delimiter")
	prefix := rapid.SampledFrom([]string{"", "a/", "percent%"}).Draw(t, "prefix")
	maxKeys := rapid.IntRange(1, 3).Draw(t, "maxKeys")

	var gotKeys []string
	var gotPrefixes []string
	token := ""
	for {
		out, err := m.backend.ListObjectsV2(m.ctx, storage.ListObjectsInput{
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
			break
		}
		if out.NextContinuationToken == "" {
			t.Fatal("truncated ListObjectsV2 returned empty NextContinuationToken")
		}
		token = out.NextContinuationToken
	}

	var wantKeys []string
	cpSet := make(map[string]struct{})
	for k := range m.objects[bucket] {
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
	slices.Sort(wantKeys)
	wantPrefixes := make([]string, 0, len(cpSet))
	for cp := range cpSet {
		wantPrefixes = append(wantPrefixes, cp)
	}
	slices.Sort(wantPrefixes)

	if !slices.Equal(gotKeys, wantKeys) || !slices.Equal(gotPrefixes, wantPrefixes) {
		t.Fatalf("ListObjectsV2 mismatch (prefix=%q delim=%q): gotKeys=%v wantKeys=%v gotCP=%v wantCP=%v",
			prefix, delimiter, gotKeys, wantKeys, gotPrefixes, wantPrefixes)
	}
}

func (m *casMachine) Check(t *rapid.T) {
	// 1. In-flight quota counters must be 0.
	c, b, mem := m.quota.InFlightBytes()
	if c != 0 || b != 0 || mem != 0 {
		t.Fatalf("leaked in-flight bytes: (%d, %d, %d)", c, b, mem)
	}

	// 2. Staging directory must be completely empty (zero leaked staging files).
	stagingEntries, err := os.ReadDir(m.dirs.CASStagingDir())
	if err != nil {
		t.Fatalf("ReadDir(staging): %v", err)
	}
	if len(stagingEntries) != 0 {
		t.Fatalf("leaked staging files: %d", len(stagingEntries))
	}

	// 3. Bucket logical_bytes & object_count parity.
	for _, bName := range m.buckets {
		bRow, err := m.backend.GetBucket(m.ctx, bName)
		if err != nil {
			t.Fatalf("GetBucket(%s): %v", bName, err)
		}
		var wantBytes int64
		for _, obj := range m.objects[bName] {
			wantBytes += int64(len(obj.data))
		}
		for _, up := range m.uploads {
			if up.bucket == bName {
				wantBytes += up.stagedBytes()
			}
		}
		wantCount := int64(len(m.objects[bName]))
		if bRow.LogicalBytes != wantBytes || bRow.ObjectCount != wantCount {
			t.Fatalf("bucket %s counters = (%d, %d), want (%d, %d)", bName, bRow.LogicalBytes, bRow.ObjectCount, wantBytes, wantCount)
		}
	}

	// 4. Zero leaked blobs: disk files == SQLite blobs rows == refcounted live blobs.
	diskBlobs := make(map[string]struct{})
	if err := filepath.WalkDir(m.dirs.CASBlobsDir(), func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if runtime.GOOS != "windows" {
			info, infoErr := d.Info()
			if infoErr != nil {
				return infoErr
			}
			if info.Mode().Perm() != 0o444 {
				return fmt.Errorf("blob %s mode = %o, want 0444", path, info.Mode().Perm())
			}
		}
		rel, err := filepath.Rel(m.dirs.CASBlobsDir(), path)
		if err != nil {
			return err
		}
		diskBlobs[filepath.ToSlash(rel)] = struct{}{}
		return nil
	}); err != nil {
		t.Fatalf("walk cas/blobs: %v", err)
	}

	type dbBlobRow struct {
		ID         int64  `db:"id"`
		StorageKey string `db:"storage_key"`
	}
	dbRows, err := db.Select[dbBlobRow](m.ctx, "SELECT id, storage_key FROM blobs")
	if err != nil {
		t.Fatalf("select blobs: %v", err)
	}
	dbBlobsByKey := make(map[string]int64, len(dbRows))
	dbBlobsByID := make(map[int64]string, len(dbRows))
	for _, r := range dbRows {
		dbBlobsByKey[r.StorageKey] = r.ID
		dbBlobsByID[r.ID] = r.StorageKey
		if _, onDisk := diskBlobs[r.StorageKey]; !onDisk {
			t.Fatalf("blobs row id=%d storage_key=%s missing on disk", r.ID, r.StorageKey)
		}
	}
	for k := range diskBlobs {
		if _, inDB := dbBlobsByKey[k]; !inDB {
			t.Fatalf("orphan disk blob %s has no SQLite blobs row", k)
		}
	}

	refIDs, err := db.Select[int64](m.ctx, `
		SELECT blob_id FROM object_segments
		UNION
		SELECT blob_id FROM multipart_part_segments
		UNION
		SELECT blob_id FROM multipart_parts WHERE blob_id IS NOT NULL
	`)
	if err != nil {
		t.Fatalf("select referenced blob_ids: %v", err)
	}
	refSet := make(map[int64]struct{}, len(refIDs))
	for _, id := range refIDs {
		refSet[id] = struct{}{}
	}
	for id, sk := range dbBlobsByID {
		if _, referenced := refSet[id]; !referenced {
			t.Fatalf("unreferenced leaked blob id=%d storage_key=%s", id, sk)
		}
	}

	// 5. Byte-for-byte parity on all live objects.
	for _, bName := range m.buckets {
		for key, want := range m.objects[bName] {
			head, err := m.backend.HeadObject(m.ctx, storage.HeadObjectInput{Bucket: bName, Key: key})
			if err != nil {
				t.Fatalf("HeadObject(%s/%s): %v", bName, key, err)
			}
			if head.Size != int64(len(want.data)) || head.ETag != want.etag || head.ContentType != want.contentType {
				t.Fatalf("HeadObject(%s/%s) mismatch: got (%d, %q, %q), want (%d, %q, %q)",
					bName, key, head.Size, head.ETag, head.ContentType, len(want.data), want.etag, want.contentType)
			}

			gotOut, err := m.backend.GetObject(m.ctx, storage.GetObjectInput{Bucket: bName, Key: key})
			if err != nil {
				t.Fatalf("GetObject(%s/%s): %v", bName, key, err)
			}
			gotBytes, readErr := io.ReadAll(gotOut.Body)
			_ = gotOut.Body.Close()
			if readErr != nil {
				t.Fatalf("ReadAll(%s/%s): %v", bName, key, readErr)
			}
			if !bytes.Equal(gotBytes, want.data) {
				t.Fatalf("byte-for-byte mismatch on %s/%s: got %dB, want %dB", bName, key, len(gotBytes), len(want.data))
			}
		}
	}
}

func (m *casMachine) pickUpload(t *rapid.T) *modelUpload {
	ids := make([]string, 0, len(m.uploads))
	for id := range m.uploads {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	chosen := rapid.SampledFrom(ids).Draw(t, "uploadID")
	return m.uploads[chosen]
}

func modelPtr(obj modelObject, ok bool) *storage.Object {
	if !ok {
		return nil
	}
	return &storage.Object{
		ETag:        obj.etag,
		ContentType: obj.contentType,
		Size:        int64(len(obj.data)),
	}
}

func TestCasBackendStateMachine(t *testing.T) {
	t.Parallel()
	templateDB := createMigratedTemplateDB(t)
	largePool := [][]byte{
		bytes.Repeat([]byte("L"), storage.MinMultipartPartSize),
		bytes.Repeat([]byte("M"), storage.MinMultipartPartSize+17),
	}
	rapid.Check(t, func(t *rapid.T) {
		m := newCasMachine(t, templateDB, largePool)
		t.Repeat(rapid.StateMachineActions(m))
	})
}
