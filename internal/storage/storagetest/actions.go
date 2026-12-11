package storagetest

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: S3 ETag specification requires MD5
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

// Actions wraps a storage.CoreBackend with fatal-on-error helpers that keep
// test functions flat and low-complexity.
type Actions struct {
	T       testing.TB
	Ctx     context.Context
	Backend storage.CoreBackend
}

// NewActions constructs an Actions helper bound to t, ctx, and backend.
func NewActions(t testing.TB, ctx context.Context, backend storage.CoreBackend) Actions {
	return Actions{T: t, Ctx: ctx, Backend: backend}
}

// WithContext returns a shallow copy of a using ctx (useful after virtual clock travel).
func (a Actions) WithContext(ctx context.Context) Actions {
	a.Ctx = ctx
	return a
}

// MustCreateBucket creates a bucket or fails the test.
func (a Actions) MustCreateBucket(name string, kind storage.StorageType, opts ...func(*storage.CreateBucketInput)) storage.Bucket {
	a.T.Helper()
	in := storage.CreateBucketInput{Name: name, StorageType: kind}
	for _, opt := range opts {
		opt(&in)
	}
	b, err := a.Backend.CreateBucket(a.Ctx, in)
	if err != nil {
		a.T.Fatalf("CreateBucket(%q, %s): %v", name, kind, err)
	}
	return b
}

// MustPut writes an object with the given body or fails the test.
func (a Actions) MustPut(bucket, key string, body []byte, opts ...func(*storage.PutObjectInput)) storage.Object {
	a.T.Helper()
	in := storage.PutObjectInput{
		Bucket:        bucket,
		Key:           key,
		ContentLength: int64(len(body)),
		Body:          bytes.NewReader(body),
	}
	for _, opt := range opts {
		opt(&in)
	}
	obj, err := a.Backend.PutObject(a.Ctx, in)
	if err != nil {
		a.T.Fatalf("PutObject(%s/%s): %v", bucket, key, err)
	}
	return obj
}

// MustGet fetches an object, reads its full body, closes the reader, and returns both.
func (a Actions) MustGet(bucket, key string, opts ...func(*storage.GetObjectInput)) ([]byte, storage.GetObjectOutput) {
	a.T.Helper()
	in := storage.GetObjectInput{Bucket: bucket, Key: key}
	for _, opt := range opts {
		opt(&in)
	}
	out, err := a.Backend.GetObject(a.Ctx, in)
	if err != nil {
		a.T.Fatalf("GetObject(%s/%s): %v", bucket, key, err)
	}
	data := ReadAllAndClose(a.T, out.Body)
	return data, out
}

// MustHead returns object metadata or fails the test.
func (a Actions) MustHead(bucket, key string, versionID ...string) storage.Object {
	a.T.Helper()
	in := storage.HeadObjectInput{Bucket: bucket, Key: key}
	if len(versionID) > 0 {
		in.VersionID = versionID[0]
	}
	obj, err := a.Backend.HeadObject(a.Ctx, in)
	if err != nil {
		a.T.Fatalf("HeadObject(%s/%s): %v", bucket, key, err)
	}
	return obj
}

// MustDelete deletes an object or fails the test.
func (a Actions) MustDelete(bucket, key string, opts ...func(*storage.DeleteObjectInput)) storage.DeleteObjectOutput {
	a.T.Helper()
	in := storage.DeleteObjectInput{Bucket: bucket, Key: key}
	for _, opt := range opts {
		opt(&in)
	}
	out, err := a.Backend.DeleteObject(a.Ctx, in)
	if err != nil {
		a.T.Fatalf("DeleteObject(%s/%s): %v", bucket, key, err)
	}
	return out
}

// MustCopy copies an object or fails the test.
func (a Actions) MustCopy(srcBucket, srcKey, dstBucket, dstKey string, opts ...func(*storage.CopyObjectInput)) storage.Object {
	a.T.Helper()
	in := storage.CopyObjectInput{
		SourceBucket: srcBucket,
		SourceKey:    srcKey,
		DestBucket:   dstBucket,
		DestKey:      dstKey,
	}
	for _, opt := range opts {
		opt(&in)
	}
	obj, err := a.Backend.CopyObject(a.Ctx, in)
	if err != nil {
		a.T.Fatalf("CopyObject(%s/%s -> %s/%s): %v", srcBucket, srcKey, dstBucket, dstKey, err)
	}
	return obj
}

// MustCompleteMultipart creates, uploads parts 1..N, and completes a multipart upload.
func (a Actions) MustCompleteMultipart(bucket, key string, parts [][]byte, opts ...func(*storage.CreateMultipartUploadInput)) storage.Object {
	a.T.Helper()
	createIn := storage.CreateMultipartUploadInput{Bucket: bucket, Key: key}
	for _, opt := range opts {
		opt(&createIn)
	}
	up, err := a.Backend.CreateMultipartUpload(a.Ctx, createIn)
	if err != nil {
		a.T.Fatalf("CreateMultipartUpload(%s/%s): %v", bucket, key, err)
	}
	completeParts := make([]storage.CompletePart, 0, len(parts))
	for i, body := range parts {
		partNum := i + 1
		p, err := a.Backend.UploadPart(a.Ctx, storage.UploadPartInput{
			Bucket:        bucket,
			Key:           key,
			UploadID:      up.UploadID,
			PartNumber:    partNum,
			ContentLength: int64(len(body)),
			Body:          bytes.NewReader(body),
		})
		if err != nil {
			a.T.Fatalf("UploadPart(%s/%s #%d): %v", bucket, key, partNum, err)
		}
		completeParts = append(completeParts, storage.CompletePart{PartNumber: partNum, ETag: p.ETag})
	}
	obj, err := a.Backend.CompleteMultipartUpload(a.Ctx, storage.CompleteMultipartUploadInput{
		Bucket:   bucket,
		Key:      key,
		UploadID: up.UploadID,
		Parts:    completeParts,
	})
	if err != nil {
		a.T.Fatalf("CompleteMultipartUpload(%s/%s): %v", bucket, key, err)
	}
	return obj
}

// ReadAllAndClose drains rc and closes it, failing t on read or close errors.
func ReadAllAndClose(t testing.TB, rc io.ReadCloser) []byte {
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

// Fataler is satisfied by *testing.T, *testing.B, testing.TB, and *rapid.T.
type Fataler interface {
	Helper()
	Fatalf(format string, args ...any)
}

// AssertErrIs fails t if !errors.Is(err, want).
func AssertErrIs(t Fataler, err, want error, msg string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: err = %v, want %v", msg, err, want)
	}
}

// DeterministicBytes generates n deterministic non-trivial bytes seeded by seed.
func DeterministicBytes(n int, seed byte) []byte {
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = seed + byte(i*31+i/251)
	}
	return buf
}

// MD5Hex returns the lowercase hex MD5 digest matching single-part S3 ETags.
func MD5Hex(data []byte) string {
	sum := md5.Sum(data) //nolint:gosec // G401: S3 ETag specification requires MD5
	return hex.EncodeToString(sum[:])
}
