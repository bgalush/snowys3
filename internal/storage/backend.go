package storage

import (
	"context"
	"io"

	"github.com/bgalush/snowys3/internal/sqlitex"
)

// BlobStore provides lock-free byte-range reads over immutable content-addressed blobs.
type BlobStore interface {
	OpenRange(ctx context.Context, blob Blob, offset, length int64) (io.ReadCloser, error)
}

// MultipartReaper is optionally implemented by storage backends to abort expired multipart uploads.
type MultipartReaper interface {
	ReapExpiredMultipartUploads(ctx context.Context) (int, error)
}

// PurgeableBackend is optionally implemented by storage backends that can atomically
// validate Object Lock immutability and purge all objects, multiparts, and the bucket row.
type PurgeableBackend interface {
	PurgeBucket(ctx context.Context, name string, bypassGovernance bool) error
}

// VersionedBackend is optionally implemented by storage backends that support S3 bucket versioning.
type VersionedBackend interface {
	SupportsVersioning() bool
}

// LockableBackend is optionally implemented by storage backends that support S3 Object Lock
// (WORM retention and legal holds).
type LockableBackend interface {
	GetObjectRetention(ctx context.Context, in GetObjectRetentionInput) (ObjectRetention, error)
	PutObjectRetention(ctx context.Context, in PutObjectRetentionInput) error
	GetObjectLegalHold(ctx context.Context, in GetObjectLegalHoldInput) (ObjectLegalHold, error)
	PutObjectLegalHold(ctx context.Context, in PutObjectLegalHoldInput) error
}

// EncryptedBackend is optionally implemented by storage backends that support server-side
// encryption (SSE-S3 / SSE-C). CanEncrypt reports whether a persistent or dev master key is active.
type EncryptedBackend interface {
	CanEncrypt() bool
}

// WriterGateProvider is optionally implemented by SQLite-backed storage backends to expose
// their shared serialized SQLite WriterGate to storage.Store's centralized bucket-config store.
type WriterGateProvider interface {
	WriterGate() *sqlitex.WriterGate
}

// BucketConfigObserver is optionally implemented by storage backends (such as SQLite-attached
// memory.Backend) that mirror bucket configuration metadata in RAM and must refresh when the
// centralized SQLite bucket-config store mutates a bucket row.
type BucketConfigObserver interface {
	OnBucketConfigChanged(bucket Bucket, tags map[string]string, tagsChanged bool)
}

// CoreBackend implements bucket lifecycle, object CRUD, multipart upload, object tagging,
// and lifecycle object-page scanning for a single StorageType.
type CoreBackend interface {
	Kind() StorageType

	CreateBucket(ctx context.Context, in CreateBucketInput) (Bucket, error)
	GetBucket(ctx context.Context, name string) (Bucket, error)
	ListBuckets(ctx context.Context) ([]Bucket, error)
	UpdateBucket(ctx context.Context, in UpdateBucketInput) (Bucket, error)
	DeleteBucket(ctx context.Context, name string) error

	PutObject(ctx context.Context, in PutObjectInput) (Object, error)
	GetObject(ctx context.Context, in GetObjectInput) (GetObjectOutput, error)
	HeadObject(ctx context.Context, in HeadObjectInput) (Object, error)
	ListObjectParts(ctx context.Context, in ListObjectPartsInput) (ListObjectPartsOutput, error)
	DeleteObject(ctx context.Context, in DeleteObjectInput) (DeleteObjectOutput, error)
	ListObjectsV2(ctx context.Context, in ListObjectsInput) (ListObjectsOutput, error)
	ListObjectVersions(ctx context.Context, in ListObjectVersionsInput) (ListObjectVersionsOutput, error)

	CopyObject(ctx context.Context, in CopyObjectInput) (Object, error)
	RenameObject(ctx context.Context, in RenameObjectInput) (Object, error)

	CreateMultipartUpload(ctx context.Context, in CreateMultipartUploadInput) (MultipartUpload, error)
	UploadPart(ctx context.Context, in UploadPartInput) (MultipartPart, error)
	UploadPartCopy(ctx context.Context, in UploadPartCopyInput) (MultipartPart, error)
	CompleteMultipartUpload(ctx context.Context, in CompleteMultipartUploadInput) (Object, error)
	AbortMultipartUpload(ctx context.Context, in AbortMultipartUploadInput) error
	ListMultipartUploads(ctx context.Context, in ListMultipartUploadsInput) (ListMultipartUploadsOutput, error)
	ListParts(ctx context.Context, in ListPartsInput) (ListPartsOutput, error)

	GetObjectTagging(ctx context.Context, in GetObjectTaggingInput) (ObjectTaggingOutput, error)
	PutObjectTagging(ctx context.Context, in PutObjectTaggingInput) (ObjectTaggingOutput, error)
	DeleteObjectTagging(ctx context.Context, in DeleteObjectTaggingInput) (ObjectTaggingOutput, error)

	ListLifecycleObjectPage(ctx context.Context, in ListLifecycleObjectPageInput) (ListLifecycleObjectPageOutput, error)
}

// BucketConfigBackend implements bucket-level configuration subresources (versioning,
// tagging, lifecycle, Object Lock config, default SSE, Public Access Block, website,
// and event notifications). Implemented centrally by storage.Store via SQLite and by
// standalone gate-less memory.Backend for pure in-RAM unit tests.
type BucketConfigBackend interface {
	SetBucketVersioning(ctx context.Context, bucket string, status VersioningStatus) error

	GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error)
	PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) error
	DeleteBucketTagging(ctx context.Context, bucket string) error

	GetBucketLifecycle(ctx context.Context, bucket string) (string, error)
	PutBucketLifecycle(ctx context.Context, bucket string, lifecycleJSON string) error
	DeleteBucketLifecycle(ctx context.Context, bucket string) error

	GetObjectLockConfiguration(ctx context.Context, bucket string) (ObjectLockConfig, error)
	PutObjectLockConfiguration(ctx context.Context, bucket string, cfg ObjectLockConfig) error

	GetBucketEncryption(ctx context.Context, bucket string) (SSEAlgorithm, error)
	PutBucketEncryption(ctx context.Context, bucket string, algorithm SSEAlgorithm) error
	DeleteBucketEncryption(ctx context.Context, bucket string) error

	GetPublicAccessBlock(ctx context.Context, bucket string) (PublicAccessBlock, error)
	PutPublicAccessBlock(ctx context.Context, bucket string, cfg PublicAccessBlock) error
	DeletePublicAccessBlock(ctx context.Context, bucket string) error

	GetBucketWebsite(ctx context.Context, bucket string) (WebsiteConfig, error)
	PutBucketWebsite(ctx context.Context, bucket string, cfg WebsiteConfig) error
	DeleteBucketWebsite(ctx context.Context, bucket string) error

	GetBucketNotification(ctx context.Context, bucket string) (NotificationConfig, error)
	PutBucketNotification(ctx context.Context, bucket string, cfg NotificationConfig) error
	DeleteBucketNotification(ctx context.Context, bucket string) error

	GetBucketOwnershipControls(ctx context.Context, bucket string) (string, error)
	PutBucketOwnershipControls(ctx context.Context, bucket string, ownership string) error
	DeleteBucketOwnershipControls(ctx context.Context, bucket string) error
}

// Backend is the full storage surface composed of CoreBackend, BucketConfigBackend,
// and LockableBackend. Satisfied by *Store.
type Backend interface {
	CoreBackend
	BucketConfigBackend
	LockableBackend
}
