package storage

import (
	"context"
	"io"
)

// BlobStore provides lock-free byte-range reads over immutable content-addressed blobs.
type BlobStore interface {
	OpenRange(ctx context.Context, blob Blob, offset, length int64) (io.ReadCloser, error)
}

// Backend implements bucket, object, and multipart storage operations for a single StorageType.
type Backend interface {
	Kind() StorageType

	CreateBucket(ctx context.Context, in CreateBucketInput) (Bucket, error)
	GetBucket(ctx context.Context, name string) (Bucket, error)
	ListBuckets(ctx context.Context) ([]Bucket, error)
	UpdateBucket(ctx context.Context, in UpdateBucketInput) (Bucket, error)
	DeleteBucket(ctx context.Context, name string) error
	SetBucketVersioning(ctx context.Context, bucket string, status string) error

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

	GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error)
	PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) error
	DeleteBucketTagging(ctx context.Context, bucket string) error

	GetBucketLifecycle(ctx context.Context, bucket string) (string, error)
	PutBucketLifecycle(ctx context.Context, bucket string, lifecycleJSON string) error
	DeleteBucketLifecycle(ctx context.Context, bucket string) error
	ListLifecycleObjectPage(ctx context.Context, in ListLifecycleObjectPageInput) (ListLifecycleObjectPageOutput, error)

	GetObjectLockConfiguration(ctx context.Context, bucket string) (ObjectLockConfig, error)
	PutObjectLockConfiguration(ctx context.Context, bucket string, cfg ObjectLockConfig) error
	GetObjectRetention(ctx context.Context, in GetObjectRetentionInput) (ObjectRetention, error)
	PutObjectRetention(ctx context.Context, in PutObjectRetentionInput) error
	GetObjectLegalHold(ctx context.Context, in GetObjectLegalHoldInput) (ObjectLegalHold, error)
	PutObjectLegalHold(ctx context.Context, in PutObjectLegalHoldInput) error

	GetBucketEncryption(ctx context.Context, bucket string) (string, error)
	PutBucketEncryption(ctx context.Context, bucket string, algorithm string) error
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
}
