# Spec Delta

## MODIFIED Requirements

### Requirement: Closed Subresource Routing Allowlist
S3 MUST allowlist implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `object-lock`, `retention`, `legal-hold`, `encryption`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `attributes`, `renameObject`), list params (`prefix`, `delimiter`, `marker`, `continuation-token`, `start-after`, `fetch-owner`, `*-marker`, `max-*`, `encoding-type`), `response-*`, `X-Amz-*`, `x-id`; else `501`.

#### Scenario: Unsupported bucket subresource delete does not delete bucket
- **WHEN** an S3 client sends `DELETE /{bucket}?replication` or `DELETE /{bucket}?website`
- **THEN** the server responds with `501 NotImplemented` and leaves `{bucket}` and its objects completely intact

#### Scenario: Unsupported bucket subresource GET does not return ListBucketResult
- **WHEN** an S3 client sends `GET /{bucket}?accelerate` or `GET /{bucket}?requestPayment`
- **THEN** the server responds with `501 NotImplemented` and never falls through to `ListObjects`

#### Scenario: Tagging, versions, and lifecycle subresources dispatch cleanly
- **WHEN** an authorized client sends requests using `?tagging`, `?versions`, `?versionId=...`, or `?lifecycle`
- **THEN** the S3 dispatcher routes them to their respective handlers rather than returning `501 NotImplemented`

#### Scenario: Attributes and completed-object partNumber subresources dispatch cleanly
- **WHEN** an authorized client sends `GET /{bucket}/{key}?attributes` or `GET`/`HEAD /{bucket}/{key}?partNumber=1` (without `uploadId`) versus `PUT /{bucket}/{key}?partNumber=1` (without `uploadId`)
- **THEN** `GET`/`HEAD` route to `GetObjectAttributes` and completed-object part retrieval while `PUT ?partNumber` without `uploadId` still fails validation

#### Scenario: Object Lock subresources dispatch cleanly
- **WHEN** an authorized client sends requests using `/{bucket}?object-lock`, `/{bucket}/{key}?retention`, or `/{bucket}/{key}?legal-hold` (with optional `&versionId=...`)
- **THEN** the S3 dispatcher routes them to the Object Lock bucket configuration, retention, and legal-hold handlers rather than returning `501 NotImplemented`

#### Scenario: Bucket encryption subresource dispatches cleanly
- **WHEN** an authorized client sends `GET`, `PUT`, or `DELETE /{bucket}?encryption`
- **THEN** the S3 dispatcher routes the request to `GetBucketEncryption`, `PutBucketEncryption`, or `DeleteBucketEncryption` rather than returning `501 NotImplemented`

### Requirement: Dual S3 Conformance Verification Gates
Protocol compatibility SHALL be verified continuously against the pure-Go Tigris S3 API compatibility suite on pull requests and against the Ceph `s3-tests` suite (`boto3`/`pytest`, covering versioning, Object Lock, and `SSE-S3`/`SSE-C` encryption on `cas`, plus tagging, lifecycle, HTTP headers, flexible checksums, `?partNumber`, `GetObjectAttributes`, and `ListBuckets` pagination alongside documented exclusions) as the deep conformance suite.

#### Scenario: Pull request CI catches S3 compatibility regressions
- **WHEN** a pull request modifies S3 routing, authentication, or storage handlers
- **THEN** GitHub Actions boots an ephemeral `snowy serve --dev` instance and executes the Go S3 compatibility suite against it

#### Scenario: Ceph s3-tests verifies versioning, tagging, and lifecycle conformance
- **WHEN** the Ceph `s3-tests` conformance workflow runs against `cas` and `filetree` backends
- **THEN** versioning tests pass on `cas`, tagging, lifecycle, and persisted HTTP header tests pass on both `cas` and `filetree`, and bucket cleanup tears down versioned buckets cleanly

#### Scenario: Ceph s3-tests verifies checksums, part retrieval, attributes, and pagination conformance
- **WHEN** the Ceph `s3-tests` conformance workflow runs against `cas` and `filetree` backends
- **THEN** flexible checksum, completed-object `?partNumber`, `GetObjectAttributes`, and `ListBuckets` pagination suites pass on both `cas` and `filetree`

#### Scenario: Ceph s3-tests verifies Object Lock conformance on cas and cleans up locked buckets
- **WHEN** the Ceph `s3-tests` conformance workflow runs against `cas` and `filetree` backends
- **THEN** Object Lock, retention, legal hold, and governance-bypass tests pass on `cas` (and are automatically excluded on `filetree` alongside versioning), and teardown clears legal holds and passes `BypassGovernanceRetention=True` to purge locked test buckets cleanly

#### Scenario: Ceph s3-tests and Tigris verify SSE-S3 and SSE-C conformance on cas
- **WHEN** the Tigris compatibility suite and Ceph `s3-tests` conformance workflow run against `cas` and `filetree` backends
- **THEN** `SSE-S3`, `SSE-C`, and bucket default encryption tests pass on `cas` (with `aws:kms` tests excluded and SSE tests automatically excluded on `filetree`), and the ratcheted Tigris passlist passes cleanly

## ADDED Requirements

### Requirement: Bucket Default Server-Side Encryption API
On `cas` and `memory` buckets, S3 SHALL implement `GetBucketEncryption` (`404 ServerSideEncryptionConfigurationNotFoundError` when unset), `PutBucketEncryption` (`AES256`, rejecting `aws:kms` and `aws:kms:dsse` with `501 NotImplemented`), and `DeleteBucketEncryption` (`204 No Content`), restricted to `admin` and bucket owner (`403 AccessDenied`). `filetree` MUST reject `PutBucketEncryption` with `400 InvalidBucketState`.

#### Scenario: Bucket owner configures, reads, and deletes default AES256 bucket encryption
- **WHEN** a bucket owner calls `PutBucketEncryption` with `SSEAlgorithm=AES256` on a `cas` or `memory` bucket, calls `GetBucketEncryption`, calls `DeleteBucketEncryption`, and calls `GetBucketEncryption` again
- **THEN** `PutBucketEncryption` succeeds, the first `GetBucketEncryption` returns `<SSEAlgorithm>AES256</SSEAlgorithm>`, `DeleteBucketEncryption` returns `204 No Content`, and the final `GetBucketEncryption` returns `404 ServerSideEncryptionConfigurationNotFoundError`

#### Scenario: KMS bucket encryption rejected with 501 NotImplemented
- **WHEN** a bucket owner submits `PutBucketEncryption` with `<SSEAlgorithm>aws:kms</SSEAlgorithm>` or `<SSEAlgorithm>aws:kms:dsse</SSEAlgorithm>`
- **THEN** the server rejects the request with `501 NotImplemented` without modifying bucket encryption configuration

#### Scenario: Non-owner caller denied bucket encryption management
- **WHEN** a non-admin caller who is not the bucket owner calls `GetBucketEncryption`, `PutBucketEncryption`, or `DeleteBucketEncryption`
- **THEN** the server responds with `403 AccessDenied`

#### Scenario: PutBucketEncryption rejected on filetree buckets
- **WHEN** a bucket owner calls `PutBucketEncryption` on a `filetree` bucket
- **THEN** the server rejects the request with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`)

### Requirement: Object and Multipart SSE-S3 and SSE-C Protocol Semantics
On `cas` and `memory` buckets, object, multipart, copy, browser `POST`, `GetObject`, `HeadObject`, and `GetObjectAttributes` ops SHALL support `SSE-S3` (`AES256` or bucket default) and `SSE-C` (`x-amz-server-side-encryption-customer-*` and `x-amz-copy-source-*`), rejecting simultaneous `SSE-S3`+`SSE-C` or bad keys/MD5 (`400 InvalidArgument`), `aws:kms` (`501 NotImplemented`), and `filetree` SSE headers (`400 InvalidBucketState`).

#### Scenario: Explicit SSE-S3 and bucket default encryption emit AES256 response headers
- **WHEN** a client uploads an object with `x-amz-server-side-encryption: AES256` (or omits SSE headers on a bucket with default `AES256` encryption) and later calls `HeadObject` and `GetObject`
- **THEN** the write response, `HeadObject`, and `GetObject` return `x-amz-server-side-encryption: AES256`, compute ETag from plaintext bytes, and stream decrypted plaintext bytes on `GetObject`

#### Scenario: SSE-C enforces customer key validation on writes and reads
- **WHEN** a client uploads an object with valid `x-amz-server-side-encryption-customer-algorithm: AES256`, a base64 32-byte key, and its matching base64 MD5, and later sends `GetObject`/`HeadObject` without customer headers, with a mismatched customer key, and with the matching customer key
- **THEN** the write and matching read succeed emitting `x-amz-server-side-encryption-customer-algorithm: AES256` and `x-amz-server-side-encryption-customer-key-MD5`, missing customer headers return `400 BadRequest`, and a wrong customer key returns `403 AccessDenied`

#### Scenario: SSE-C multipart upload validates matching customer key on every part
- **WHEN** a client initiates an `SSE-C` multipart upload via `CreateMultipartUpload` and uploads parts via `UploadPart` or `UploadPartCopy` with matching versus mismatched customer keys before calling `CompleteMultipartUpload`
- **THEN** mismatched or missing customer keys on `UploadPart`/`UploadPartCopy` fail with `400 InvalidArgument` or `403 AccessDenied`, while matching parts complete zero-copy and decrypt cleanly on `GetObject`

#### Scenario: CopyObject and UploadPartCopy handle source SSE-C headers and mode transitions
- **WHEN** a client copies an `SSE-C` object by supplying `x-amz-copy-source-server-side-encryption-customer-*` headers into an unencrypted, `SSE-S3`, or differently keyed `SSE-C` destination
- **THEN** the server decrypts the source with the copy-source customer key, writes the destination under the target encryption mode, and returns the destination's encryption headers

#### Scenario: Conflicting or malformed SSE headers and KMS object headers rejected
- **WHEN** a client supplies simultaneous `SSE-S3` and `SSE-C` headers, a non-32-byte or mismatched-MD5 `SSE-C` key, or `x-amz-server-side-encryption: aws:kms`
- **THEN** conflicting or malformed headers fail with `400 InvalidArgument` and `aws:kms` fails with `501 NotImplemented`

### Requirement: Fail-Closed Production SSE Transport and KEK Guards
In production (non-`--dev`), `SSE-C` requests MUST arrive over HTTPS (`r.TLS != nil`, trusted `X-Forwarded-Proto: https` from `--trusted-proxies`, or `https://` `--public-url`), rejecting plaintext HTTP with `400 InvalidRequest`, and `SSE-S3` MUST require a persistent `--secret-key` (failing closed when unset). In `--dev` mode, plaintext HTTP `SSE-C` SHALL be allowed and an ephemeral random 32-byte KEK SHALL be generated at boot.

#### Scenario: Plaintext HTTP SSE-C rejected in production and permitted in dev mode
- **WHEN** a client sends an `SSE-C` request over plaintext HTTP without a trusted HTTPS proxy or `https://` `--public-url` to a production server versus a `--dev` server
- **THEN** the production server rejects the request with `400 InvalidRequest` (`"Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection."`), while `--dev` processes the request normally

#### Scenario: Trusted proxy X-Forwarded-Proto https satisfies production SSE-C guard
- **WHEN** a production server receives an `SSE-C` request with `X-Forwarded-Proto: https` from a peer inside `--trusted-proxies` versus from an untrusted peer
- **THEN** the request from `--trusted-proxies` passes the transport guard, whereas the untrusted peer's `X-Forwarded-Proto` header is ignored and rejected with `400 InvalidRequest`

#### Scenario: Production SSE-S3 fails closed without persistent secret key while dev uses ephemeral KEK
- **WHEN** a client calls `PutBucketEncryption` or uploads an `SSE-S3` object against a production server started without `--secret-key` versus a `--dev` server
- **THEN** the production server fails closed (`400 InvalidRequest` or `500 InternalError`) without writing unencrypted data, whereas `--dev` encrypts and decrypts cleanly using its boot-time ephemeral KEK
