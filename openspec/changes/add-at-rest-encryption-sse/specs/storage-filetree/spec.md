# Spec Delta

## ADDED Requirements

### Requirement: Filetree Server-Side Encryption Rejection
`filetree` buckets MUST reject `PutBucketEncryption` and any upload request carrying `x-amz-server-side-encryption*` headers (`SSE-S3` or `SSE-C`) with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`), preserving human-readable plain POSIX files at `buckets/{bucket}/{key}` for direct local access, `--watch`, and `bucket scan`.

#### Scenario: PutBucketEncryption rejected on filetree bucket
- **WHEN** an owner or admin sends `PUT /{bucket}?encryption` targeting a `filetree` bucket
- **THEN** the server responds with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`) and leaves the bucket unencrypted

#### Scenario: SSE-S3 and SSE-C uploads rejected on filetree bucket without writing files
- **WHEN** a client sends `PutObject`, `CopyObject`, `CreateMultipartUpload`, or browser `POST` with `x-amz-server-side-encryption: AES256` or `x-amz-server-side-encryption-customer-*` headers targeting a `filetree` bucket
- **THEN** the server rejects the request with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`) and writes zero files to `buckets/{bucket}/`
