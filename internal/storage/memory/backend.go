package memory

import (
	"context"
	"maps"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.laravel.com/date"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

const defaultMultipartTTL = 7 * 24 * time.Hour

// Backend implements the composed storage backend capability interfaces purely in RAM,
// optionally persisting only bucket definitions to SQLite when constructed with a non-nil WriterGate.
type Backend struct {
	gate                 *sqlitex.WriterGate
	qm                   *quota.Manager
	keyRing              *sse.KeyRing
	multipartTTL         time.Duration
	minMultipartPartSize int64

	mu            sync.Mutex
	nextBucketID  int64
	nextObjID     int64
	nextUploadID  int64
	nextPartID    int64
	buckets       map[string]*memBucket
	blobs         map[string]*memBlob
	globalMemUsed int64
}

var (
	_ storage.CoreBackend          = (*Backend)(nil)
	_ storage.BucketConfigBackend  = (*Backend)(nil)
	_ storage.VersionedBackend     = (*Backend)(nil)
	_ storage.LockableBackend      = (*Backend)(nil)
	_ storage.EncryptedBackend     = (*Backend)(nil)
	_ storage.MultipartReaper      = (*Backend)(nil)
	_ storage.PurgeableBackend     = (*Backend)(nil)
	_ storage.WriterGateProvider   = (*Backend)(nil)
	_ storage.BucketConfigObserver = (*Backend)(nil)
)

type memBucket struct {
	bucket   storage.Bucket
	deleting bool
	tags     map[string]string
	objects  map[string][]*memObject // ordered newest-first; index 0 is always IsLatest=true
	uploads  map[string]*memUpload
}

type memBlob struct {
	sha256            string
	data              []byte
	size              int64
	storedSize        int64
	encoding          storage.BlobEncoding
	wrappedDEK        string
	chunkSize         int
	noncePrefix       []byte
	sseCustomerKeyMD5 string
	refCount          int64
}

type memSegment struct {
	blob       *memBlob
	blobOffset int64
	size       int64
}

type memObject struct {
	obj      storage.Object
	tags     map[string]string
	segments []memSegment
	parts    []storage.ObjectPart
}

type memUpload struct {
	upload storage.MultipartUpload
	parts  map[int]*memPart
}

type memPart struct {
	part     storage.MultipartPart
	segments []memSegment
}

// New constructs a MemoryBackend. If gate is nil, buckets are kept solely in RAM;
// if qm is nil, a default unlimited quota.Manager is used.
func New(gate *sqlitex.WriterGate, qm *quota.Manager, opts ...Option) *Backend {
	return NewWithTTL(gate, qm, defaultMultipartTTL, opts...)
}

// NewWithTTL constructs a MemoryBackend with an explicit multipart upload TTL
// and an ephemeral in-memory SSE KeyRing.
func NewWithTTL(gate *sqlitex.WriterGate, qm *quota.Manager, multipartTTL time.Duration, opts ...Option) *Backend {
	kr, _ := sse.NewEphemeralKeyRing()
	return NewWithOptions(gate, qm, multipartTTL, kr, opts...)
}

// Option configures optional construction-time parameters on NewWithOptions.
type Option func(*Backend)

// WithMinMultipartPartSize overrides storage.MinMultipartPartSize at backend
// construction time when n > 0 (test-only; never expose via CLI flags or env vars).
func WithMinMultipartPartSize(n int64) Option {
	return func(b *Backend) {
		if n > 0 {
			b.minMultipartPartSize = n
		}
	}
}

// NewWithOptions constructs a MemoryBackend with explicit multipart TTL, SSE
// KeyRing, and optional construction-time options.
func NewWithOptions(gate *sqlitex.WriterGate, qm *quota.Manager, multipartTTL time.Duration, keyRing *sse.KeyRing, opts ...Option) *Backend {
	if qm == nil {
		qm = quota.NewManager(quota.Config{})
	}
	if multipartTTL <= 0 {
		multipartTTL = defaultMultipartTTL
	}
	if keyRing == nil {
		keyRing, _ = sse.NewKeyRing(false, "")
	}
	b := &Backend{
		gate:                 gate,
		qm:                   qm,
		keyRing:              keyRing,
		multipartTTL:         multipartTTL,
		minMultipartPartSize: storage.MinMultipartPartSize,
		buckets:              make(map[string]*memBucket),
		blobs:                make(map[string]*memBlob),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// Kind returns storage.StorageMemory.
func (b *Backend) Kind() storage.StorageType {
	return storage.StorageMemory
}

// SupportsVersioning reports that memory buckets support S3 bucket versioning.
func (b *Backend) SupportsVersioning() bool {
	return true
}

// CanEncrypt reports whether the configured SSE KeyRing can encrypt/decrypt SSE-S3 objects.
func (b *Backend) CanEncrypt() bool {
	return b.keyRing != nil && b.keyRing.CanEncrypt()
}

// WriterGate exposes the attached SQLite WriterGate (or nil for standalone pure-RAM instances).
func (b *Backend) WriterGate() *sqlitex.WriterGate {
	if b == nil {
		return nil
	}
	return b.gate
}

// CommittedMemoryBytes returns total committed RAM bytes currently held by memory bucket blobs.
func (b *Backend) CommittedMemoryBytes() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.globalMemUsed
}

func (b *Backend) snapshotFn(bucketName string) func(context.Context) (quota.Snapshot, error) {
	return func(context.Context) (quota.Snapshot, error) {
		b.mu.Lock()
		defer b.mu.Unlock()

		mb, exists := b.buckets[bucketName]
		if !exists || mb.deleting {
			return quota.Snapshot{}, storage.ErrNoSuchBucket
		}
		return quota.Snapshot{
			BucketMaxBytes:   mb.bucket.MaxBytes,
			BucketMaxObjects: mb.bucket.MaxObjects,
			CommittedBytes:   mb.bucket.LogicalBytes,
			CommittedObjects: mb.bucket.ObjectCount,
			GlobalMemUsed:    b.globalMemUsed,
		}, nil
	}
}

func validateKey(key string) error {
	if key == "" || !utf8.ValidString(key) || strings.ContainsRune(key, '\x00') {
		return storage.ErrInvalidKey
	}
	return nil
}

func nowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}

func cloneBucket(bkt storage.Bucket) storage.Bucket {
	bkt.OwnerID = cloneInt64Ptr(bkt.OwnerID)
	bkt.ObjectLockDefault = storage.CloneObjectLockDefault(bkt.ObjectLockDefault)
	bkt.PublicAccessBlock = bkt.PublicAccessBlock.Clone()
	bkt.WebsiteConfig = bkt.WebsiteConfig.Clone()
	return bkt
}

func cloneObject(obj storage.Object) storage.Object {
	obj.NoncurrentSince = cloneTimePtr(obj.NoncurrentSince)
	obj.SHA256 = cloneStringPtr(obj.SHA256)
	obj.FileMtimeNs = cloneInt64Ptr(obj.FileMtimeNs)
	obj.CorruptedAt = cloneTimePtr(obj.CorruptedAt)
	obj.LastVerifiedAt = cloneTimePtr(obj.LastVerifiedAt)
	obj.UserMetadata = cloneMap(obj.UserMetadata)
	obj.Retention = storage.CloneObjectRetention(obj.Retention)
	if obj.PartRange != nil {
		pr := *obj.PartRange
		obj.PartRange = &pr
	}
	return obj
}

func cloneMultipartUpload(up storage.MultipartUpload) storage.MultipartUpload {
	up.UserMetadata = cloneMap(up.UserMetadata)
	up.Tags = cloneMap(up.Tags)
	up.Retention = storage.CloneObjectRetention(up.Retention)
	return up
}

func cloneMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return map[string]string{}
	}
	return maps.Clone(m)
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
