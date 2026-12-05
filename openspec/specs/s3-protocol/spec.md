# S3 Protocol Specification

## Purpose

Defines SnowyS3's S3 HTTP protocol surface, strict subresource routing safety, path-style and virtual-hosted addressing modes, extended operations (`RenameObject`, SigV4 `POST` uploads), and automated compatibility test gates.

## Requirements

### Requirement: Closed Subresource Routing Allowlist
S3 bucket and object dispatchers MUST match query subresources against an explicit allowlist of implemented operations and MUST return HTTP `501 NotImplemented` for any unrecognized S3 subresource query parameter rather than falling through to `CreateBucket`, `DeleteBucket`, `ListObjects`, or `PutObject`.

#### Scenario: Unsupported bucket subresource delete does not delete bucket
- **WHEN** an S3 client sends `DELETE /{bucket}?encryption` or `DELETE /{bucket}?lifecycle`
- **THEN** the server responds with `501 NotImplemented` and leaves `{bucket}` and its objects completely intact

#### Scenario: Unsupported bucket subresource GET does not return ListBucketResult
- **WHEN** an S3 client sends `GET /{bucket}?accelerate` or `GET /{bucket}?requestPayment`
- **THEN** the server responds with `501 NotImplemented` (or the implemented subresource XML) and never falls through to `ListObjects`

### Requirement: Path-Style and Virtual-Hosted-Style Addressing
The S3 router SHALL always accept path-style requests (`/{bucket}/{key}`) and, when `SNOWY_SERVER_S3_DOMAIN` (`--s3-domain`) is configured, SHALL also extract the bucket name from `<bucket>.<s3-domain>` `Host` headers for virtual-hosted-style requests while keeping SigV4 canonicalization accurate for both styles.

#### Scenario: Virtual-hosted S3 request resolves bucket from Host header
- **WHEN** `--s3-domain s3.example.test` is configured and a client sends a SigV4-signed `GET /models/weights.bin` with `Host: xet-cache.s3.example.test`
- **THEN** SigV4 verifies against `Host: xet-cache.s3.example.test` and the router serves key `models/weights.bin` from bucket `xet-cache`

### Requirement: Atomic RenameObject Operation
The S3 data plane SHALL implement `PUT /{bucket}/{dstKey}?renameObject` with `x-amz-rename-source` (including `If-Match` / `If-None-Match` preconditions) as an atomic within-bucket key rename across `cas`, `filetree`, and `memory` buckets without copying payload bytes.

#### Scenario: RenameObject moves key atomically without copying blob
- **WHEN** a client sends `PUT /data/final.parquet?renameObject` with `x-amz-rename-source: staging.parquet`
- **THEN** `final.parquet` points to the original object's payload/metadata, `HeadObject` on `staging.parquet` returns `404 NoSuchKey`, and zero payload bytes are duplicated

### Requirement: SigV4 Browser POST Object Uploads
The S3 data plane SHALL support `POST /{bucket}` multipart/form-data uploads authenticated with SigV4 POST policies (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `policy`, `X-Amz-Signature`), enforcing policy expiration, content-length-range, and field conditions.

#### Scenario: Presigned POST form upload succeeds within policy bounds
- **WHEN** an HTTP client submits a `multipart/form-data` `POST /{bucket}` matching a valid, non-expired SigV4 POST policy and `content-length-range`
- **THEN** the server streams and commits the uploaded object and returns the configured success status (`204`, `201`, or redirect)

### Requirement: Dual S3 Conformance Verification Gates
Protocol compatibility SHALL be verified continuously against the pure-Go Tigris S3 API compatibility suite on pull requests and against the Ceph `s3-tests` suite (`boto3`/`pytest` with documented out-of-scope exclusions such as multi-grantee ACLs and versioning) as the deep conformance suite.

#### Scenario: Pull request CI catches S3 compatibility regressions
- **WHEN** a pull request modifies S3 routing, authentication, or storage handlers
- **THEN** GitHub Actions boots an ephemeral `snowy serve --dev` instance and executes the Go S3 compatibility suite against it
