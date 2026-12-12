# S3 Protocol Specification

## Purpose

Defines SnowyS3's S3 HTTP protocol surface, strict subresource routing safety, path-style and virtual-hosted addressing modes, extended operations (`RenameObject`, SigV4 `POST` uploads), and automated compatibility test gates.

## Requirements

### Requirement: Closed Subresource Routing Allowlist
S3 MUST allowlist implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `object-lock`, `retention`, `legal-hold`, `encryption`, `publicAccessBlock`, `policyStatus`, `website`, `notification`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `attributes`, `renameObject`), standard listing and `response-*` params, `X-Amz-*`, and `x-id`; all others MUST return `501 NotImplemented`.

#### Scenario: Unsupported bucket subresource delete does not delete bucket
- **WHEN** an S3 client sends `DELETE /{bucket}?replication` or `DELETE /{bucket}?logging`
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

#### Scenario: Bucket publicAccessBlock and policyStatus subresources dispatch cleanly
- **WHEN** an authorized client sends `GET`, `PUT`, or `DELETE /{bucket}?publicAccessBlock` or `GET /{bucket}?policyStatus`
- **THEN** the S3 dispatcher routes the request to `GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, or `GetBucketPolicyStatus` rather than returning `501 NotImplemented`

#### Scenario: Bucket website subresource dispatches cleanly
- **WHEN** an authorized client sends `GET`, `PUT`, or `DELETE /{bucket}?website`
- **THEN** the S3 dispatcher routes the request to `GetBucketWebsite`, `PutBucketWebsite`, or `DeleteBucketWebsite` rather than returning `501 NotImplemented`

#### Scenario: Bucket notification subresource dispatches cleanly
- **WHEN** an authorized client sends `GET` or `PUT /{bucket}?notification` versus `DELETE /{bucket}?notification`
- **THEN** `GET` and `PUT` route to `GetBucketNotificationConfiguration` and `PutBucketNotificationConfiguration`, while `DELETE` returns `405 MethodNotAllowed` without modifying the bucket

### Requirement: Path-Style and Virtual-Hosted-Style Addressing
The S3 router SHALL accept path-style requests (`/{bucket}/{key}`) and, with `--s3-domain`, strip `:port` from `Host`, extract `<bucket>` via `.<s3-domain>` suffix (including dotted names), route virtual-hosted `GET /` to `ListObjects`, resolve virtual-hosted `Location` schemes via `RequestScheme(r)`, and verify SigV4 `host` against raw `Host`.

#### Scenario: Virtual-hosted S3 request resolves bucket from Host header
- **WHEN** `--s3-domain s3.example.test` is configured and a client sends a SigV4-signed `GET /models/weights.bin` with `Host: xet-cache.s3.example.test`
- **THEN** SigV4 verifies against `Host: xet-cache.s3.example.test` and the router serves key `models/weights.bin` from bucket `xet-cache`

#### Scenario: Virtual-hosted Location scheme honors trusted X-Forwarded-Proto
- **WHEN** `--s3-domain s3.example.test` is configured and a virtual-hosted `CompleteMultipartUpload` or browser `POST` upload arrives over HTTP with `X-Forwarded-Proto: https` from a peer in `--trusted-proxies` versus an untrusted peer
- **THEN** the trusted-proxy response emits an `https://<bucket>.s3.example.test/...` `Location`, whereas the untrusted peer's `X-Forwarded-Proto` is ignored and yields `http://<bucket>.s3.example.test/...`

### Requirement: Atomic RenameObject Operation
The S3 data plane SHALL implement `PUT /{bucket}/{dstKey}?renameObject` with URL-decoded literal same-bucket `x-amz-rename-source` keys (treating any leading `/` as part of the key, rejecting `?versionId=`, and treating self-rename as a precondition-checked no-op) and `If-Match`/`If-None-Match` preconditions atomically without copying bytes across unversioned buckets, rejecting `Enabled` or `Suspended` buckets with `400 InvalidBucketState`.

#### Scenario: RenameObject moves key atomically without copying blob
- **WHEN** a client sends `PUT /data/final.parquet?renameObject` with `x-amz-rename-source: staging.parquet` on an unversioned bucket
- **THEN** `final.parquet` points to the original object's payload/metadata, `HeadObject` on `staging.parquet` returns `404 NoSuchKey`, and zero payload bytes are duplicated

#### Scenario: RenameObject treats leading slash in x-amz-rename-source as a literal key
- **WHEN** a client sends `PUT /data/dst?renameObject` with `x-amz-rename-source: /missing-literal-src` on an unversioned `cas` or `memory` bucket
- **THEN** the server looks up literal key `/missing-literal-src` in bucket `data` and responds with `404 NoSuchKey` rather than parsing `/bucket/key`

#### Scenario: RenameObject rejected on versioned bucket
- **WHEN** a client sends `PUT /versioned/dst?renameObject` with `x-amz-rename-source: src` on a bucket whose versioning status is `Enabled` or `Suspended`
- **THEN** the server rejects the request with `400 InvalidBucketState` and leaves both keys unchanged

### Requirement: Bucket Ownership Controls Protocol Semantics
Across `cas`, `filetree`, and `memory`, S3 SHALL default buckets to `BucketOwnerEnforced` and implement `GET`/`PUT`/`DELETE /{bucket}?ownershipControls`. `Put`/`Delete` MUST require `admin`/owner RBAC (`403`). `Put` MUST accept only `BucketOwnerEnforced` (`501` for `BucketOwnerPreferred`/`ObjectWriter`, `400 MalformedXML` otherwise); `Delete` MUST clear config idempotently (`204`) so `Get` returns `404 OwnershipControlsNotFoundError` while ACLs stay disabled.

#### Scenario: Owner reads, deletes, and restores BucketOwnerEnforced ownership controls
- **WHEN** a bucket owner calls `GetBucketOwnershipControls` on a new bucket, calls `DeleteBucketOwnershipControls` twice, calls `GetBucketOwnershipControls` again, and then calls `PutBucketOwnershipControls` with `BucketOwnerEnforced`
- **THEN** the initial `GetBucketOwnershipControls` returns `200 OK` with `BucketOwnerEnforced`, both deletes return `204 No Content`, the post-delete `GetBucketOwnershipControls` returns `404 OwnershipControlsNotFoundError` (while non-private `PutBucketAcl` still returns `400 AccessControlListNotSupported`), and `PutBucketOwnershipControls` restores `200 OK` with `BucketOwnerEnforced`

#### Scenario: Unsupported ownership modes and unauthorized mutations rejected
- **WHEN** a bucket owner submits `BucketOwnerPreferred` or `ObjectWriter` to `PutBucketOwnershipControls`, or a non-owner collaborator calls `PutBucketOwnershipControls` or `DeleteBucketOwnershipControls`
- **THEN** unsupported ACL-enabling modes fail with `501 NotImplemented` and unauthorized callers receive `403 AccessDenied`

### Requirement: Idempotent CompleteMultipartUpload Retries
Across `cas`, `filetree`, and `memory`, `CompleteMultipartUpload` SHALL support bounded in-memory idempotent retries when a recently completed `UploadId` is re-submitted with identical bucket, key, parts, checksum headers, and preconditions, returning `200 OK` with matching `ETag`, `VersionId`, and checksums without re-emitting notifications. Retries MUST validate `SSE-C` keys, return `404 NoSuchUpload` on mismatches, and invalidate on object or bucket mutation.

#### Scenario: Identical CompleteMultipartUpload retry returns matching ETag and checksum without duplicate notification
- **WHEN** a client completes a multipart upload with a SHA-256 checksum and immediately retries `CompleteMultipartUpload` with the same `UploadId`, parts, and checksum headers
- **THEN** the retry returns `200 OK` with the exact same `ETag` and `ChecksumSHA256` without duplicating storage writes or firing a second `s3:ObjectCreated:CompleteMultipartUpload` notification

#### Scenario: Mismatched or post-delete CompleteMultipartUpload retry fails with 404 NoSuchUpload
- **WHEN** a client retries a completed `UploadId` with a different part ETag, or retries after `DeleteObject` removes the completed object
- **THEN** the server rejects the retry with `404 NoSuchUpload`

### Requirement: SigV4 Browser POST Object Uploads
The S3 data plane SHALL support `POST /{bucket}` multipart/form-data uploads authenticated with SigV4 POST policies (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `policy`, `X-Amz-Signature`), enforcing policy expiration, content-length-range, and field conditions. In `--audit-mode=strict`, `POST /{bucket}` MUST authenticate and parse the target key before emitting `StageIntent` and MUST emit an `S3Authenticate` (`control`) failure audit event if POST policy authentication fails.

#### Scenario: Presigned POST form upload succeeds within policy bounds
- **WHEN** an HTTP client submits a `multipart/form-data` `POST /{bucket}` matching a valid, non-expired SigV4 POST policy and `content-length-range`
- **THEN** the server streams and commits the uploaded object and returns the configured success status (`204`, `201`, or redirect)

#### Scenario: Browser POST upload audits auth failure and emits strict-mode intent with resolved actor and key
- **WHEN** a client submits a `POST /{bucket}` upload with an invalid signature versus a valid signed policy under `--audit-mode=strict`
- **THEN** the invalid upload emits an `S3Authenticate` (`control`) failure audit record, while the valid upload emits pre-commit `stage="intent"` carrying the authenticated actor and parsed object `key` before committing the object (failing closed with `503 ServiceUnavailable` if all strict audit sinks fail)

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
- **THEN** `SSE-S3`, `SSE-C`, and bucket default encryption tests pass on `cas` (with `aws:kms` and documented upstream behavioral exclusions in `ceph_s3_tests_exclusions.txt` deselected, SSE tests automatically excluded on `filetree`, and minimum executed-test floors enforced), and the ratcheted Tigris passlist passes cleanly

### Requirement: Raw Request Path Preservation and Reserved /snowy S3 Errors
The HTTP entrypoint MUST dispatch S3 requests without Go `http.ServeMux` path cleaning so keys containing `//`, `.`, or `..` segments do not trigger `301` redirects and preserve exact SigV4 canonical URIs. Non-browser S3 methods (`PUT`, `DELETE`, `POST`), `HEAD` with S3/non-HTML semantics, or SigV4-authenticated requests targeting `/snowy` MUST return S3 XML `400 InvalidBucketName` (with empty body on `HEAD`).

#### Scenario: Object key with double slash does not 301 redirect
- **WHEN** an S3 client sends a signed `PUT /data/a//b.txt` and `GET /data/a//b.txt`
- **THEN** the server does not emit `301 Moved Permanently` and verifies SigV4 against `/data/a//b.txt`

#### Scenario: PUT /snowy returns S3 XML InvalidBucketName
- **WHEN** an S3 client sends a signed `PUT /snowy` (`CreateBucket`)
- **THEN** the server responds with `400 Bad Request` and S3 `<Error><Code>InvalidBucketName</Code>...</Error>` XML

### Requirement: Streaming SigV4 Browser POST Policy Bounds
`POST /{bucket}` multipart/form-data uploads MUST enforce bounded pre-`file` form parsing (`policy`, `X-Amz-Signature`, conditions `eq`, `starts-with`, `content-length-range`, `${filename}`, and optional `X-Amz-Security-Token`), rejecting missing or invalid policies before reading the `file` part and streaming `file` directly under `min(policy.maxContentLength, remaining_bucket_quota)`.

#### Scenario: POST upload missing policy before file part fails without buffering file
- **WHEN** a client submits `multipart/form-data` `POST /{bucket}` with the `file` part appearing before `policy` or `X-Amz-Signature`
- **THEN** the server rejects the request with `400 InvalidPolicyDocument` before staging the `file` payload

### Requirement: S3 Object HTTP Header Persistence
The S3 data plane SHALL persist `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, and `Expires` across `PutObject`, multipart uploads, and `CopyObject` (`MetadataDirective` `COPY`|`REPLACE`) across all three bucket kinds—stripping `aws-chunked` from persisted `Content-Encoding` on streaming and non-streaming `PutObject`—and return them on `HeadObject`/`GetObject` (`response-*` overrides win on `GetObject`).

#### Scenario: PutObject and CompleteMultipartUpload persist standard HTTP headers
- **WHEN** a client uploads an object with `Cache-Control: max-age=3600`, `Content-Disposition: attachment; filename="a.bin"`, `Content-Encoding: gzip`, `Content-Language: en-US`, and `Expires`
- **THEN** subsequent `HeadObject` and `GetObject` responses return those exact HTTP header values

#### Scenario: Non-streaming PutObject strips aws-chunked from persisted Content-Encoding
- **WHEN** a client sends a non-streaming `PutObject` with `Content-Encoding: aws-chunked, gzip` or `Content-Encoding: aws-chunked`
- **THEN** the server strips `aws-chunked` before persisting `Content-Encoding`, returning `gzip` (or omitting `Content-Encoding` when empty) on subsequent `HeadObject` and `GetObject` calls

#### Scenario: CopyObject respects MetadataDirective COPY and REPLACE for HTTP headers
- **WHEN** a client copies an object with `x-amz-metadata-directive: COPY` versus `REPLACE`
- **THEN** `COPY` preserves the source object's persisted HTTP headers while `REPLACE` applies only the HTTP headers supplied on the `CopyObject` request

#### Scenario: GetObject response query parameters override persisted HTTP headers
- **WHEN** a client calls `GetObject` with `response-cache-control=no-store` on an object whose persisted `Cache-Control` is `max-age=3600`
- **THEN** the `GetObject` response emits `Cache-Control: no-store` while leaving the stored `Cache-Control` unchanged

### Requirement: Object Tagging API and Header Semantics
The S3 data plane SHALL implement `Get/Put/DeleteObjectTagging` (`?tagging`, `?versionId=`), `x-amz-tagging` on `PutObject`, `CreateMultipartUpload`, `CopyObject`, and `POST` (accepting bare keys without `=` as empty values), `x-amz-tagging-directive` (`COPY`|`REPLACE`), and `x-amz-tagging-count` on `Get`/`HeadObject` when tagged. Tags MUST enforce max 10 unique keys (`1..128`, value `0..256`, S3 charset; `400 InvalidTag`) with `read`/`write` RBAC.

#### Scenario: PutObject with x-amz-tagging returns x-amz-tagging-count on HeadObject
- **WHEN** a client uploads an object with `x-amz-tagging: env=prod&team=ml`
- **THEN** `GetObjectTagging` returns both tags and `HeadObject`/`GetObject` include `x-amz-tagging-count: 2`

#### Scenario: PutObject x-amz-tagging accepts bare key without equals sign
- **WHEN** a client uploads an object with `x-amz-tagging: foo=bar&bar`
- **THEN** the server persists `foo` as `"bar"` and `bar` as `""` and `GetObjectTagging` returns both tags

#### Scenario: Invalid or excess object tags rejected with 400 InvalidTag
- **WHEN** a client sends `PutObjectTagging` with 11 tags, duplicate keys, a key longer than 128 characters, or disallowed characters
- **THEN** the server rejects the request with `400 InvalidTag` and leaves existing tags unchanged

#### Scenario: CopyObject respects x-amz-tagging-directive COPY and REPLACE
- **WHEN** a client calls `CopyObject` with default/`COPY` versus `x-amz-tagging-directive: REPLACE`
- **THEN** `COPY` copies the source object's tags onto the destination while `REPLACE` sets only the tags from the copy request's `x-amz-tagging` header

#### Scenario: Object tagging on a delete marker returns 405 MethodNotAllowed
- **WHEN** a client calls `GetObjectTagging`, `PutObjectTagging`, or `DeleteObjectTagging` targeting a delete marker version
- **THEN** the server responds with `405 MethodNotAllowed` and includes `x-amz-delete-marker: true`

### Requirement: Bucket Tagging API
The S3 data plane SHALL implement `GetBucketTagging` (returning `404 NoSuchTagSet` when no tags exist), `PutBucketTagging`, and `DeleteBucketTagging` (`/{bucket}?tagging`) across all three bucket kinds, enforcing at most 50 unique tags (key `1..128`, value `0..256`, S3 charset; `400 InvalidTag`) and restricting all bucket tagging operations to `admin` and the bucket owner (`403 AccessDenied`).

#### Scenario: Bucket owner sets, reads, and deletes bucket tags
- **WHEN** a bucket owner calls `PutBucketTagging`, then `GetBucketTagging`, then `DeleteBucketTagging`, and calls `GetBucketTagging` again
- **THEN** the first `GetBucketTagging` returns the stored tag set, `DeleteBucketTagging` returns `204 No Content`, and the final `GetBucketTagging` returns `404 NoSuchTagSet`

#### Scenario: Non-owner caller denied bucket tagging access
- **WHEN** a non-admin user who is not the bucket owner calls `GetBucketTagging` or `PutBucketTagging`
- **THEN** the server responds with `403 AccessDenied`

#### Scenario: Bucket tagging rejects more than 50 tags
- **WHEN** a bucket owner calls `PutBucketTagging` with 51 tags
- **THEN** the server rejects the request with `400 InvalidTag` and leaves existing bucket tags unchanged

### Requirement: Object Versioning Protocol Semantics
On `cas` and `memory` buckets, the S3 data plane SHALL implement `Get/PutBucketVersioning` (`Enabled`|`Suspended`, `admin`/owner only; `<MfaDelete>Disabled</MfaDelete>` accepted, `Enabled` `501`; `Suspended` `409 InvalidBucketState` once Object Lock is enabled), `ListObjectVersions` (`?versions`), and version-aware ops. Unversioned `DeleteObject` MUST insert a delete marker; reading one returns `404` without `?versionId=` and `405` with `?versionId=`.

#### Scenario: Overwriting and deleting an object on an Enabled bucket preserves history
- **WHEN** a client enables versioning on a `cas` bucket, uploads `doc.txt` twice, and calls `DeleteObject` without `?versionId=`
- **THEN** each `PutObject` returns a distinct `x-amz-version-id`, `DeleteObject` returns `x-amz-delete-marker: true` with a marker `x-amz-version-id`, `GetObject` without `?versionId=` returns `404 NoSuchKey` with `x-amz-delete-marker: true`, and `GetObject` with an earlier `?versionId=` still returns that version's payload

#### Scenario: PutBucketVersioning accepts MfaDelete Disabled and rejects Enabled
- **WHEN** a bucket owner calls `PutBucketVersioning` with `<Status>Enabled</Status><MfaDelete>Disabled</MfaDelete>` versus `<MfaDelete>Enabled</MfaDelete>`
- **THEN** `<MfaDelete>Disabled</MfaDelete>` succeeds with `200 OK` while `<MfaDelete>Enabled</MfaDelete>` fails with `501 NotImplemented`

#### Scenario: Suspending versioning rejected once Object Lock is enabled
- **WHEN** a bucket owner calls `PutBucketVersioning` with `<Status>Suspended</Status>` on a `cas` or `memory` bucket that has Object Lock enabled
- **THEN** the server rejects the request with `409 InvalidBucketState` and leaves versioning `Enabled`

#### Scenario: Targeting a delete marker with versionId returns 405 MethodNotAllowed
- **WHEN** a client sends `GetObject` or `HeadObject` with `?versionId=<markerId>` targeting a delete marker
- **THEN** the server responds with `405 MethodNotAllowed`, `x-amz-delete-marker: true`, and `x-amz-version-id: <markerId>`

#### Scenario: Permanent delete of latest version promotes the next newest version
- **WHEN** a client sends `DeleteObject` with `?versionId=<latestId>` (or deletes a latest delete marker)
- **THEN** that specific version row is permanently removed and the next newest remaining version for that key becomes current

#### Scenario: ListObjectVersions returns versions and delete markers newest-first per key
- **WHEN** a client calls `GET /{bucket}?versions` with optional `prefix`, `delimiter`, `key-marker`, `version-id-marker`, `max-keys`, and `encoding-type=url`
- **THEN** the response lists all versions and delete markers ordered by key ascending and newest-first within each key, with accurate `IsLatest` flags and pagination markers

#### Scenario: ListObjectsV2 hides noncurrent versions and delete markers
- **WHEN** a versioned bucket contains multiple versions and keys whose latest entry is a delete marker
- **THEN** `ListObjects` and `ListObjectsV2` return only current non-delete-marker object versions

### Requirement: Bucket Lifecycle Configuration API
The S3 data plane SHALL implement `Get/Put/DeleteBucketLifecycleConfiguration` (`/{bucket}?lifecycle`, `admin`/owner only; `404 NoSuchLifecycleConfiguration` when unset) across all bucket kinds, allowing up to 1,000 rules (`Filter`, `Expiration`, `NoncurrentVersionExpiration`, `AbortIncompleteMultipartUpload`) and rejecting `Transition` actions with `501`. On Object Lock buckets, `NoncurrentVersionExpiration` MUST skip locked noncurrent versions without failing sweeps.

#### Scenario: Owner configures, reads, and deletes a valid lifecycle policy
- **WHEN** a bucket owner submits valid v2 lifecycle XML via `PutBucketLifecycleConfiguration`, fetches it via `GetBucketLifecycleConfiguration`, and deletes it via `DeleteBucketLifecycle`
- **THEN** the stored rules round-trip cleanly and a subsequent `GetBucketLifecycleConfiguration` returns `404 NoSuchLifecycleConfiguration`

#### Scenario: Storage-class transitions rejected with 501 NotImplemented
- **WHEN** a client calls `PutBucketLifecycleConfiguration` containing a `Transition` or `NoncurrentVersionTransition` action
- **THEN** the server responds with `501 NotImplemented` without modifying the bucket's lifecycle configuration

#### Scenario: Invalid filter and action combinations rejected with 400 MalformedXML
- **WHEN** a client calls `PutBucketLifecycleConfiguration` combining `ExpiredObjectDeleteMarker` with `Days`/`Date` or with tag/size filters, combining `AbortIncompleteMultipartUpload` with tag/size filters, or supplying duplicate rule IDs or more than 1,000 rules
- **THEN** the server rejects the request with `400 MalformedXML` (or `400 InvalidArgument`) without saving the configuration

#### Scenario: Lifecycle NoncurrentVersionExpiration skips locked noncurrent versions without failing sweep
- **WHEN** a `NoncurrentVersionExpiration` rule evaluates an Object Lock-enabled bucket containing both expired unlocked noncurrent versions and noncurrent versions protected by active `GOVERNANCE`, active `COMPLIANCE`, or `LegalHold: ON`
- **THEN** the lifecycle evaluator deletes the expired unlocked noncurrent versions, skips every actively locked noncurrent version without aborting the sweep, and counts the skipped versions in `SkippedLockedVersions`

### Requirement: Dynamic Lifecycle Expiration Response Header
Across `cas`, `filetree`, and `memory`, `PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, and browser `POST` responses MUST dynamically emit `x-amz-expiration` (`expiry-date="<RFC1123 UTC midnight>", rule-id="<url-encoded-id>"`) for current non-delete-marker objects matching an `Enabled` `<Expiration>` rule (`Days` rounded to next-day UTC midnight or `Date`; earliest match wins), while keeping `GET`/`HEAD` write-free on SQLite.

#### Scenario: Matching current objects emit dynamic x-amz-expiration across write and read operations
- **WHEN** a bucket has an `Enabled` current-object `<Expiration>` rule (`Days` or `Date`, optionally filtered by prefix, size bounds, or tags) and a client executes `PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, or browser `POST` on a matching current object
- **THEN** the response includes `x-amz-expiration` formatted with the earliest matching UTC-midnight `expiry-date` and URL-encoded `rule-id`, `GET` and `HEAD` perform zero SQLite writes (skipping parsing when unconfigured and using lazy read-only tag lookup only when required), and disabled, noncurrent-only, delete-marker-only rules or noncurrent versions queried via `?versionId=` omit `x-amz-expiration`

### Requirement: Persisted Flexible S3 Additional Checksums
The S3 data plane SHALL persist `CRC32`, `CRC32C`, `SHA1`, `SHA256`, and `CRC64NVME` checksums (`FULL_OBJECT` and `COMPOSITE`) across `PutObject`, `CopyObject`, and multipart uploads (`CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `ListParts`, `CompleteMultipartUpload`) on `cas`, `filetree`, and `memory`. `GetObject` and `HeadObject` MUST emit `x-amz-checksum-<alg>` and `x-amz-checksum-type` strictly when `x-amz-checksum-mode: ENABLED` is supplied.

#### Scenario: Single-part upload persists checksum and returns it only under ChecksumMode ENABLED
- **WHEN** a client uploads an object with `x-amz-checksum-algorithm: CRC32C` (or via `aws-chunked` trailers) and sends `HeadObject` without and with `x-amz-checksum-mode: ENABLED`
- **THEN** the first `HeadObject` omits `x-amz-checksum-crc32c` and `x-amz-checksum-type`, while the second returns `x-amz-checksum-crc32c` and `x-amz-checksum-type: FULL_OBJECT`

#### Scenario: CopyObject preserves source checksum or computes explicitly requested algorithm
- **WHEN** a client calls `CopyObject` without `x-amz-checksum-algorithm` versus with an explicit `x-amz-checksum-algorithm: SHA256`
- **THEN** zero-copy intra-store copies (`cas`/`memory` and `filetree` same-key) preserve the source's stored checksum metadata (`FULL_OBJECT` or `COMPOSITE`, plus `object_parts` when multipart), byte-copy single-part paths (`filetree` cross-key and cross-backend copies) preserve the source's checksum algorithm and persist a `FULL_OBJECT` digest over the copied single-part payload, and an explicit target algorithm computes and persists the requested `FULL_OBJECT` checksum on the destination

#### Scenario: Multipart upload enforces algorithm and checksum-type compatibility
- **WHEN** a client initiates a `CRC64NVME` multipart upload with `x-amz-checksum-type: COMPOSITE` or a `SHA1`/`SHA256` upload with `x-amz-checksum-type: FULL_OBJECT`
- **THEN** `CreateMultipartUpload` rejects the request with `400 InvalidRequest`, while valid `COMPOSITE` (`<base64(alg(concat(raw_part_digests)))>-<N>`) and `FULL_OBJECT` (`CRC32`, `CRC32C`, `CRC64NVME`) uploads persist matching checksums across `ListParts`, `CompleteMultipartUpload`, and `GetObject`/`HeadObject` under `x-amz-checksum-mode: ENABLED`

#### Scenario: CompleteMultipartUpload rejects mismatched part or top-level checksum
- **WHEN** a client submits a `<Part><Checksum*>` value or top-level `x-amz-checksum-<alg>` header on `CompleteMultipartUpload` that does not match stored part digests
- **THEN** the server rejects completion with `400 InvalidDigest` (or `400 BadDigest`) without committing the object

### Requirement: Completed-Object PartNumber Retrieval
The S3 data plane SHALL support `GET` and `HEAD /{bucket}/{key}?partNumber=N` (with optional `?versionId=`) across `cas`, `filetree`, and `memory`, rejecting simultaneous `Range`+`?partNumber` with `400 InvalidRequest`, non-integer or out-of-range (`1..10000`) values with `400 InvalidArgument`, and `partNumber` exceeding part count with `416 InvalidRange`, returning `206` (or `200` for 0-byte), `Content-Range`, `x-amz-mp-parts-count`, and part checksums under `ChecksumMode=ENABLED`.

#### Scenario: GET and HEAD ?partNumber=N return exact multipart slice and parts count
- **WHEN** a client completes a 3-part multipart upload and sends `HEAD` and `GET /{bucket}/{key}?partNumber=2` with `x-amz-checksum-mode: ENABLED`
- **THEN** the server responds with `206 Partial Content`, `Content-Range` covering part 2's exact byte offset and length, `Content-Length: <part2Size>`, `x-amz-mp-parts-count: 3`, part 2's checksum header, and on `GET` streams only part 2's bytes

#### Scenario: Single-part object supports partNumber=1 and rejects partNumber>1
- **WHEN** a client sends `GET /{bucket}/{key}?partNumber=1` versus `?partNumber=2` on a non-empty single-part object
- **THEN** `partNumber=1` returns `206 Partial Content` with `Content-Range: bytes 0-(size-1)/size` (`200 OK` on 0-byte objects) while `partNumber=2` returns `416 InvalidRange`

#### Scenario: Simultaneous Range and partNumber headers rejected with 400 InvalidRequest
- **WHEN** a client sends `GET /{bucket}/{key}?partNumber=1` with `Range: bytes=0-10`
- **THEN** the server responds with `400 InvalidRequest`

### Requirement: GetObjectAttributes API
The S3 data plane SHALL implement `GET /{bucket}/{key}?attributes` (`?versionId=`) across `cas`, `filetree`, and `memory` with `read` RBAC (auth required for `?versionId=`) and delete-marker `404`/`405` headers. Requests MUST supply valid `x-amz-object-attributes` (`ETag`, `Checksum`, `ObjectParts`, `StorageClass`, `ObjectSize`; `400 InvalidArgument` otherwise), returning `Last-Modified`, `x-amz-version-id`, and paginated `<ObjectParts>` (`x-amz-max-parts`, `x-amz-part-number-marker`).

#### Scenario: GetObjectAttributes returns requested fields and paginated ObjectParts
- **WHEN** an authorized client sends `GET /{bucket}/{key}?attributes` with `x-amz-object-attributes: ETag,Checksum,ObjectParts,ObjectSize,StorageClass` and `x-amz-max-parts: 2` on a 3-part object
- **THEN** the server returns `200 OK` with `Last-Modified`, `<ETag>`, `<Checksum>`, `<ObjectSize>`, `<StorageClass>`, and `<ObjectParts>` containing `TotalPartsCount=3`, `MaxParts=2`, `IsTruncated=true`, `NextPartNumberMarker=2`, and parts 1 and 2 with sizes and per-part checksums

#### Scenario: Missing or unknown x-amz-object-attributes rejected with 400 InvalidArgument
- **WHEN** a client sends `GET /{bucket}/{key}?attributes` without `x-amz-object-attributes` or with an unknown attribute name
- **THEN** the server responds with `400 InvalidArgument`

#### Scenario: GetObjectAttributes on delete marker returns 404 or 405 with delete-marker header
- **WHEN** a client sends `GET /{bucket}/{key}?attributes` targeting a current delete marker versus `?attributes&versionId=<markerId>`
- **THEN** the unversioned request returns `404 NoSuchKey` and the explicit `?versionId=` request returns `405 MethodNotAllowed`, both carrying `x-amz-delete-marker: true`

### Requirement: ListBuckets Pagination and Prefix Filtering
`ListBuckets` (`GET /`) SHALL accept optional `max-buckets` (`1..10000`, rejecting invalid values with `400 InvalidArgument`), `prefix`, and opaque `continuation-token` query parameters, filtering authorized buckets in ascending ASCII name order and emitting `<ContinuationToken>` (when truncated) and `<Prefix>` (when provided) inside `<ListAllMyBucketsResult>`.

#### Scenario: ListBuckets paginates prefix-filtered buckets with continuation token
- **WHEN** an authorized caller owns buckets `app-a`, `app-b`, `app-c`, and `logs` and sends `GET /?prefix=app-&max-buckets=2` followed by `GET /?prefix=app-&max-buckets=2&continuation-token=<token>`
- **THEN** the first response returns `app-a` and `app-b` with `<Prefix>app-</Prefix>` and `<ContinuationToken>`, and the second response returns `app-c` with no `<ContinuationToken>`

#### Scenario: Invalid max-buckets rejected with 400 InvalidArgument
- **WHEN** a caller sends `GET /?max-buckets=0` or `GET /?max-buckets=10001`
- **THEN** the server responds with `400 InvalidArgument`

### Requirement: Object Lock Bucket Configuration and Dual-Path Enablement
On `cas` and `memory` buckets, S3 SHALL enable Object Lock at creation (`CreateBucket` with `x-amz-bucket-object-lock-enabled: true`, auto-enabling versioning) or on existing `Enabled` versioned buckets via `PutObjectLockConfiguration` (`PUT /{bucket}?object-lock`, rejecting unversioned/suspended buckets with `InvalidBucketState` and `filetree` with `400 InvalidBucketState`). `GetObjectLockConfiguration` returns `404 ObjectLockConfigurationNotFoundError` when unset.

#### Scenario: CreateBucket with x-amz-bucket-object-lock-enabled enables Object Lock and versioning
- **WHEN** an authorized caller sends `CreateBucket` on a `cas` or `memory` bucket with `x-amz-bucket-object-lock-enabled: true`
- **THEN** the bucket is created with Object Lock enabled and versioning `Enabled`, and `GetObjectLockConfiguration` returns `<ObjectLockEnabled>Enabled</ObjectLockEnabled>`

#### Scenario: PutObjectLockConfiguration enables Object Lock on existing Enabled bucket and rejects unversioned bucket
- **WHEN** a bucket owner calls `PutObjectLockConfiguration` on an existing `cas` bucket with versioning `Enabled` versus an unversioned or `Suspended` `cas` bucket
- **THEN** the `Enabled` bucket activates Object Lock (and stores any `<Rule><DefaultRetention>`), while the unversioned or `Suspended` bucket fails with `InvalidBucketState` (`400` or `409`)

#### Scenario: Object Lock rejected on filetree buckets
- **WHEN** a client sends `CreateBucket` with `x-amz-bucket-object-lock-enabled: true` targeting a `filetree` bucket or calls `PutObjectLockConfiguration` on an existing `filetree` bucket
- **THEN** the server rejects the request with `400 InvalidBucketState` without enabling Object Lock

#### Scenario: GetObjectLockConfiguration returns 404 when Object Lock is not enabled
- **WHEN** a bucket owner calls `GET /{bucket}?object-lock` on a bucket that does not have Object Lock enabled
- **THEN** the server responds with `404 Not Found` (`ObjectLockConfigurationNotFoundError`)

#### Scenario: DefaultRetention rejects simultaneous Days and Years or non-positive values
- **WHEN** a bucket owner submits `PutObjectLockConfiguration` specifying both `<Days>` and `<Years>`, a non-positive value, or an invalid `<Mode>`
- **THEN** the server rejects the request with `400 MalformedXML` or `400 InvalidRetentionPeriod` (for non-positive `Days`/`Years`) without modifying bucket configuration

### Requirement: Object Lock Write-Time Headers and Default Retention
On Object Lock-enabled `cas` and `memory` buckets, `PutObject`, `CopyObject`, `CreateMultipartUpload` -> `CompleteMultipartUpload`, and browser `POST` SHALL validate `x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`, and `x-amz-object-lock-legal-hold`, and apply bucket `<DefaultRetention>` at commit time when explicit retention headers are omitted. `CopyObject` MUST NOT implicitly copy source lock state; authenticated `GetObject`/`HeadObject` emit lock headers.

#### Scenario: Write-time headers and DefaultRetention stamp object locks at commit time without CopyObject inheritance
- **WHEN** a client uploads an object without explicit retention headers to a bucket with `<DefaultRetention>` (`GOVERNANCE`, `30` days), and later calls `CopyObject` from that locked version into another Object Lock-enabled bucket without `<DefaultRetention>` and without explicit lock headers
- **THEN** the original upload receives `GOVERNANCE` retention computed from commit time (`now + 30 days` UTC), while the copied destination object receives no implicit retention or legal hold from the source

#### Scenario: Invalid write-time Object Lock headers rejected with 400
- **WHEN** a client sends `PutObject` with `x-amz-object-lock-mode` without `x-amz-object-lock-retain-until-date` (or with a past timestamp), or sends any `x-amz-object-lock-*` header to a bucket without Object Lock enabled
- **THEN** the server rejects the request with `400 InvalidArgument` (for unpaired/invalid mode or past date) or `400 InvalidRequest` (when Object Lock is not enabled on the bucket)

### Requirement: Object Retention, Legal Hold, and WORM Immutability
On Object Lock-enabled buckets, S3 SHALL implement `Get/PutObjectRetention` (`?retention`) and `Get/PutObjectLegalHold` (`?legal-hold`). `COMPLIANCE` MUST block delete, shortening, and downgrade for all callers until `RetainUntilDate` (UTC); `GOVERNANCE` MUST block delete or shortening without authorized `x-amz-bypass-governance-retention: true`; `LegalHold: ON` MUST block all permanent delete until set `OFF`. Unversioned `DeleteObject` MUST still insert delete markers.

#### Scenario: COMPLIANCE retention blocks deletion and shortening until RetainUntilDate passes
- **WHEN** an object version is locked with `COMPLIANCE` retention expiring in the future and even an `admin` sends `DeleteObject` with `?versionId=` and `x-amz-bypass-governance-retention: true`, or sends `PutObjectRetention` attempting to shorten `RetainUntilDate` or switch to `GOVERNANCE`
- **THEN** every such request fails with `403 AccessDenied` and the version remains immutable, whereas extending `RetainUntilDate` further into the future succeeds

#### Scenario: GOVERNANCE retention enforces bypass header for deletion, shortening, or mode change
- **WHEN** an object version is locked with active `GOVERNANCE` retention and the bucket owner attempts `DeleteObject` with `?versionId=` or `PutObjectRetention` shortening `RetainUntilDate` or changing mode to `COMPLIANCE` without versus with `x-amz-bypass-governance-retention: true`
- **THEN** the request without the bypass header fails with `403 AccessDenied`, while the authorized request with `x-amz-bypass-governance-retention: true` succeeds (and extending `RetainUntilDate` forward in `GOVERNANCE` mode succeeds without bypass)

#### Scenario: LegalHold ON blocks permanent deletion independently of retention and bypass headers
- **WHEN** an object version has `LegalHold: ON` and an `admin` sends `DeleteObject` with `?versionId=` and `x-amz-bypass-governance-retention: true`
- **THEN** the server rejects deletion with `403 AccessDenied` until an `admin` or bucket owner explicitly calls `PutObjectLegalHold` with `<Status>OFF</Status>`

#### Scenario: Unversioned DeleteObject inserts delete marker while preserving locked versions
- **WHEN** a client sends `DeleteObject` without `?versionId=` targeting a key whose current version is under active `COMPLIANCE` retention or `LegalHold: ON`
- **THEN** the server inserts a delete marker (`x-amz-delete-marker: true`), leaves the locked version intact and readable by `?versionId=`, and permits permanently deleting the delete marker itself by its `?versionId=`

#### Scenario: Object Lock operations targeting a delete marker return 405 MethodNotAllowed
- **WHEN** a client sends `GetObjectRetention`, `PutObjectRetention`, `GetObjectLegalHold`, or `PutObjectLegalHold` targeting a delete marker version
- **THEN** the server responds with `405 MethodNotAllowed` and includes `x-amz-delete-marker: true`

### Requirement: Backup-Safe Object Lock RBAC and Integrity Headers
`Get/PutObjectLockConfiguration`, `PutObjectLegalHold`, and any `x-amz-bypass-governance-retention: true` call MUST be restricted strictly to `admin` and bucket owner (`403 AccessDenied`). Non-bypass `PutObjectRetention` requires bucket `write`; `GetObjectRetention`/`GetObjectLegalHold` require authenticated `read` (anonymous `Get`/`HeadObject` omit lock headers). Locked `PutObject` and Object Lock XML `PUT` bodies MUST require `Content-MD5` or `x-amz-checksum-*` (`400 InvalidRequest`).

#### Scenario: Compromised backup key can lock objects but cannot bypass governance or lift legal hold
- **WHEN** a non-owner delegated S3 key with `read,write,delete` bucket grants uploads an object with `GOVERNANCE` retention, extends its `RetainUntilDate` forward via `PutObjectRetention`, and then attempts `DeleteObject` or `PutObjectRetention` with `x-amz-bypass-governance-retention: true` or `PutObjectLegalHold` (`OFF`)
- **THEN** the upload and forward extension succeed, whereas every governance-bypass or legal-hold mutation fails with `403 AccessDenied`

#### Scenario: Anonymous callers cannot read lock metadata
- **WHEN** an anonymous client targets a `download` or `public` Object Lock-enabled bucket using `GetObjectRetention`, `GetObjectLegalHold`, or `GetObject`/`HeadObject`
- **THEN** `GetObjectRetention` and `GetObjectLegalHold` return `403 AccessDenied`, and `GetObject`/`HeadObject` omit `x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`, and `x-amz-object-lock-legal-hold` headers

#### Scenario: Missing Content-MD5 and x-amz-checksum headers rejected on locked writes and lock XML mutations
- **WHEN** a client sends `PutObject` with `x-amz-object-lock-mode` (or targeting a bucket with `<DefaultRetention>`), `PutObjectLockConfiguration`, `PutObjectRetention`, or `PutObjectLegalHold` without either `Content-MD5` or an `x-amz-checksum-*` header/trailer
- **THEN** the server rejects the request with `400 InvalidRequest` (and rejects invalid/mismatched digests with `400 InvalidDigest` or `400 BadDigest`)

#### Scenario: DeleteObjects reports per-key AccessDenied for locked versions while deleting unlocked versions
- **WHEN** a client sends `POST /{bucket}?delete` containing one unlocked object version and one actively locked object version (without authorized bypass)
- **THEN** the server deletes the unlocked version, keeps the locked version intact, and returns `<Deleted>` for the unlocked entry alongside `<Error><Code>AccessDenied</Code>...</Error>` for the locked entry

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

#### Scenario: SSE-C multipart upload validates matching customer key on every part and protects CompleteMultipartUpload MD5
- **WHEN** a client initiates an `SSE-C` multipart upload via `CreateMultipartUpload` and uploads parts via `UploadPart` or `UploadPartCopy` with matching versus mismatched customer keys before calling `CompleteMultipartUpload` (with or without optional customer key headers)
- **THEN** mismatched or missing customer keys on `UploadPart`/`UploadPartCopy` fail with `400 InvalidArgument` or `403 AccessDenied`, `CompleteMultipartUpload` validates any supplied SSE-C headers (`400 InvalidArgument` on non-SSE-C uploads or malformed triples, `403 AccessDenied` on mismatched keys) while permitting omitted SSE-C headers for AWS S3 compatibility, and `CompleteMultipartUpload` NEVER echoes `x-amz-server-side-encryption-customer-key-MD5` unless the caller supplied the matching customer key

#### Scenario: GetObjectAcl and PutObjectAcl succeed on SSE-C objects without customer key headers
- **WHEN** an authorized client calls `GetObjectAcl` or `PutObjectAcl` on an `SSE-C` encrypted object without supplying `x-amz-server-side-encryption-customer-*` headers
- **THEN** the server responds with `200 OK` without requiring the customer encryption key

#### Scenario: CopyObject and UploadPartCopy handle source SSE-C headers and mode transitions
- **WHEN** a client copies an `SSE-C` object by supplying `x-amz-copy-source-server-side-encryption-customer-*` headers into an unencrypted, `SSE-S3`, or differently keyed `SSE-C` destination
- **THEN** the server decrypts the source with the copy-source customer key, writes the destination under the target encryption mode, and returns the destination's encryption headers

#### Scenario: Conflicting or malformed SSE headers and KMS object headers rejected
- **WHEN** a client supplies simultaneous `SSE-S3` and `SSE-C` headers, a non-32-byte or mismatched-MD5 `SSE-C` key, or `x-amz-server-side-encryption: aws:kms`
- **THEN** conflicting or malformed headers fail with `400 InvalidArgument` and `aws:kms` fails with `501 NotImplemented`

### Requirement: Fail-Closed Production SSE Transport and KEK Guards
In production (non-`--dev`), `SSE-C` requests MUST arrive over HTTPS (`RequestScheme(r) == "https"`, i.e. `r.TLS != nil` or trusted `X-Forwarded-Proto: https`; `--public-url=https://...` MUST NOT bypass this check), rejecting plaintext HTTP with `400 InvalidRequest`, and `SSE-S3` MUST require a persistent `--master-key`. In `--dev`, HTTP `SSE-C` is allowed with an ephemeral KEK.

#### Scenario: Plaintext HTTP SSE-C rejected in production and permitted in dev mode
- **WHEN** a client sends an `SSE-C` request over plaintext HTTP without TLS or a trusted `X-Forwarded-Proto: https` header to a production server (including when `--public-url=https://...` is configured) versus a `--dev` server
- **THEN** the production server rejects the request with `400 InvalidRequest` (`"Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection."`), while `--dev` processes the request normally

#### Scenario: Trusted proxy X-Forwarded-Proto https satisfies production SSE-C guard
- **WHEN** a production server receives an `SSE-C` request with `X-Forwarded-Proto: https` from a peer inside `--trusted-proxies` versus from an untrusted peer
- **THEN** the request from `--trusted-proxies` passes the transport guard, whereas the untrusted peer's `X-Forwarded-Proto` header is ignored and rejected with `400 InvalidRequest`

#### Scenario: Production SSE-S3 fails closed without persistent secret key while dev uses ephemeral KEK
- **WHEN** a client calls `PutBucketEncryption` or uploads an `SSE-S3` object against a production server started without `--master-key` versus a `--dev` server
- **THEN** the production server fails closed (`400 InvalidRequest` or `500 InternalError`) without writing unencrypted data, whereas `--dev` encrypts and decrypts cleanly using its boot-time ephemeral KEK

### Requirement: Bucket Public Access Block and Policy Status Protocol Semantics
Across `cas`, `filetree`, and `memory`, S3 SHALL implement `?publicAccessBlock` (`Get`/`Put`/`DeletePublicAccessBlock`, `404 NoSuchPublicAccessBlockConfiguration` when unset, strict 64 KiB XML) and `?policyStatus` (`404 NoSuchBucketPolicy` when private, else `IsPublic=true`), limited to `admin`/owner (`403 AccessDenied`). `BlockPublicPolicy` MUST reject public `PutBucketPolicy`, and `RestrictPublicBuckets` MUST block anonymous S3 access (`403 AccessDenied`).

#### Scenario: Owner configures, inspects, and deletes Public Access Block
- **WHEN** a bucket owner or `admin` calls `GetPublicAccessBlock` on a new bucket, calls `PutPublicAccessBlock`, calls `GetPublicAccessBlock` again, calls `DeletePublicAccessBlock` twice, and calls `GetPublicAccessBlock` once more
- **THEN** the initial `GetPublicAccessBlock` returns `404 NoSuchPublicAccessBlockConfiguration`, `PutPublicAccessBlock` returns `200 OK`, the second `GetPublicAccessBlock` returns all four configured boolean flags, both `DeletePublicAccessBlock` calls return `204 No Content`, and the final `GetPublicAccessBlock` returns `404 NoSuchPublicAccessBlockConfiguration`

#### Scenario: BlockPublicPolicy rejects public PutBucketPolicy and RestrictPublicBuckets blocks anonymous reads
- **WHEN** a bucket owner enables `BlockPublicPolicy=true` and attempts `PutBucketPolicy`, or enables `RestrictPublicBuckets=true` on a `public` bucket while an anonymous caller and an authenticated owner/collaborator invoke `GetObject`, `HeadObject`, `ListObjectsV2`, `GetBucketLocation`, and `GetObjectAttributes`
- **THEN** `PutBucketPolicy` fails with `403 AccessDenied` under `BlockPublicPolicy=true`, all anonymous calls fail with `403 AccessDenied` under `RestrictPublicBuckets=true`, and authenticated owners, `admin`s, and explicitly granted collaborators remain completely unaffected

#### Scenario: GetBucketPolicyStatus reflects bucket policy public status and RBAC
- **WHEN** a bucket owner calls `GetBucketPolicyStatus` on a `private` bucket versus a `download`/`public` bucket (with or without `RestrictPublicBuckets=true`), and a non-owner collaborator calls `GetBucketPolicyStatus` or `?publicAccessBlock`
- **THEN** the `private` bucket returns `404 NoSuchBucketPolicy`, the `download`/`public` bucket returns `200 OK` with `<IsPublic>true</IsPublic>`, and the non-owner collaborator receives `403 AccessDenied`

#### Scenario: Malformed Public Access Block XML rejected with 400 MalformedXML
- **WHEN** an authorized client sends `PutPublicAccessBlock` with malformed XML, unknown elements, duplicate flags, invalid boolean text, or a body exceeding 64 KiB
- **THEN** the server rejects the request with `400 MalformedXML` without mutating bucket configuration

### Requirement: Static Website Hosting Configuration and Per-Object Redirect Headers
Across `cas`, `filetree`, and `memory`, S3 SHALL implement `?website` (`Get`/`Put`/`DeleteBucketWebsite`, `404 NoSuchWebsiteConfiguration` when unset, strict 64 KiB XML, CRLF-safe, max 50 rules, `admin`/owner RBAC). Per-object `x-amz-website-redirect-location` (prefix `/`, `http://`, or `https://`; max 2 KiB; CRLF-safe) SHALL persist across `PutObject`, multipart, `CopyObject`, and `POST`, and echo on REST `GetObject`/`HeadObject`.

#### Scenario: Owner manages bucket website configuration and invalid inputs are rejected
- **WHEN** a bucket owner or `admin` calls `GetBucketWebsite` on an unconfigured bucket, calls `PutBucketWebsite` with `IndexDocument`, `ErrorDocument`, and `RoutingRules` (including empty `ReplaceKeyPrefixWith`), switches to `RedirectAllRequestsTo`, attempts invalid XML/CRLF/`/` in suffix, and calls `DeleteBucketWebsite` twice, while a non-owner collaborator attempts `?website` calls
- **THEN** initial `GetBucketWebsite` returns `404 NoSuchWebsiteConfiguration`, valid configurations round-trip faithfully, invalid inputs fail with `400`, both `DeleteBucketWebsite` calls return `204 No Content`, and collaborators receive `403 AccessDenied`

#### Scenario: Per-object x-amz-website-redirect-location persists across upload and copy paths
- **WHEN** a client sets `x-amz-website-redirect-location` via `PutObject`, `CreateMultipartUpload` -> `CompleteMultipartUpload`, `CopyObject` (`COPY`, `COPY` + override, `REPLACE`, self-copy), or browser `POST`, and reads the object via REST `GetObject`/`HeadObject`
- **THEN** valid redirect locations persist and echo as `x-amz-website-redirect-location` on REST `GetObject`/`HeadObject` across `cas`, `filetree`, and `memory`, while invalid prefixes, CRLF, or values exceeding 2 KiB fail with `400 InvalidArgument`

### Requirement: Single-Port Live Static Website HTTP Serving and Isolation
Single-port HTTP routing MUST enforce 4-tier host precedence isolating `--website-domain`, `--website-custom-domains`, and exact-FQDN website hosts from `/snowy*` Control-Plane routes. The Website Handler MUST accept unauthenticated `GET`/`HEAD` only (`405` otherwise), enforce `anonymous_access` and `RestrictPublicBuckets` before redirects or `ErrorDocument`, honor redirects/rules/index/error docs, decrypt `SSE-S3` (`400` on `SSE-C`), and perform zero SQLite writes.

#### Scenario: Website host serves static site semantics and isolates /snowy endpoints
- **WHEN** an anonymous client sends `GET`/`HEAD` requests to `<bucket>.<website-domain>` or an exact-FQDN custom domain bucket for `/`, `/docs/`, `/docs?v=1`, redirect objects, routing rules, missing keys, `Range`/`If-None-Match`, `SSE-S3` and `SSE-C` objects, and `/snowy/healthz` / `/snowy/metrics` / `/snowy/api/v1/status`
- **THEN** website semantics (`200`, `301`, `302`, `206`, `304`, `404` with `ErrorDocument`, `405` for `POST`/`PUT`/`DELETE`, transparent `SSE-S3` decrypt, `400` on `SSE-C`, zero SQLite writes) are honored across `cas`, `filetree`, and `memory`, and every `/snowy*` path is handled strictly by the Website Handler (never reaching the Control Plane)

#### Scenario: Private or RestrictPublicBuckets website bucket returns 403 HTML without leaks
- **WHEN** an anonymous or credential-bearing request arrives at a website host whose bucket has `anonymous_access == private` or `PublicAccessBlock.RestrictPublicBuckets == true`
- **THEN** the Website Handler immediately returns `403 Forbidden` HTML without executing redirects or serving private objects or private error documents

### Requirement: Static Website On-the-Fly HTTP Compression
When enabled, Static Website Hosting `GET` and `HEAD` responses for normal objects and custom `ErrorDocument` objects SHALL negotiate `zstd` or `gzip` via RFC 9110 `Accept-Encoding` quality values (breaking ties by configured server encoding order) for compressible MIME types at or above the minimum byte threshold without persisted `Content-Encoding` or active `206` `Range`, keeping S3 REST endpoints and literal key lookups untouched.

#### Scenario: Negotiating zstd and gzip via Accept-Encoding quality values and tie-break order
- **WHEN** website compression is configured with default `zstd,gzip` and clients send `GET` for a compressible `text/html` object (`>= 1 KiB`) with `Accept-Encoding: gzip, zstd`, `Accept-Encoding: zstd;q=0.5, gzip;q=0.9`, `Accept-Encoding: zstd;q=0, gzip`, and `Accept-Encoding: identity`
- **THEN** the server responds with `Content-Encoding: zstd` on equal quality values, `Content-Encoding: gzip` when `gzip` has higher quality or `zstd` is rejected with `q=0`, and uncompressed bytes with no `Content-Encoding` for `identity`, and every compressed payload decompresses byte-for-byte to the stored object

#### Scenario: Skipping compression for pre-encoded, ranged, small, or non-compressible website objects
- **WHEN** a client sends `GET` with `Accept-Encoding: zstd, gzip` to a website host for (a) a `text/javascript` object uploaded with persisted `Content-Encoding: br`, (b) a `text/html` object with a `Range: bytes=0-63` header, (c) a `text/plain` object smaller than the configured minimum byte threshold or `0` bytes, or (d) an `image/png` or `application/octet-stream` object
- **THEN** the server serves each response uncompressed without re-encoding, preserving persisted `Content-Encoding: br` on (a), serving `206 Partial Content` on (b), and omitting `Content-Encoding` and `Vary: Accept-Encoding` on (b), (c), and (d)

#### Scenario: Custom ErrorDocument inherits website compression while S3 REST GetObject remains uncompressed
- **WHEN** a website bucket has a compressible `404.html` `ErrorDocument` (`>= 1 KiB`) and clients send `Accept-Encoding: zstd, gzip` to a missing website path versus sending `GET /{bucket}/index.html` to the S3 REST endpoint
- **THEN** the missing website path returns `404 Not Found` with compressed `404.html` (`Content-Encoding: zstd`, `Vary: Accept-Encoding`, weak `ETag`), synthetic fallback error HTML without an `ErrorDocument` remains uncompressed, and S3 REST `GetObject` returns uncompressed raw bytes with strong `ETag`, exact `Content-Length`, and no server-added `Content-Encoding`

#### Scenario: SSE-S3 website objects compress transparently across storage backends without sibling probing
- **WHEN** a client requests a compressible `SSE-S3`-encrypted `text/css` object from a `cas` or `memory` website bucket (or a plain object from a `filetree` website bucket) alongside an unrelated sibling key `app.css.gz`
- **THEN** the website endpoint resolves only the literal requested key, transparently decrypts `SSE-S3` bytes in memory before compressing on the fly, and serves a valid compressed response with zero SQLite writes

### Requirement: Static Website Compressed Validator, Caching, and HEAD/304 Parity
Compression-eligible non-`Range` website responses MUST emit `Vary: Accept-Encoding` even when uncompressed. Compressed responses MUST emit `Content-Encoding` and weak `ETag` (`W/"<etag>"`), match `HEAD` and `GET` headers (omitting `Content-Length` on `HEAD` and streamed `GET`s; exact `Content-Length` on buffered `<= 64 KiB` `GET`s), and mirror `ETag`, `Vary`, `Cache-Control`, and `Expires` on `304 Not Modified`.

#### Scenario: Eligible website responses emit Vary and weak ETag with HEAD/GET parity
- **WHEN** clients send `HEAD` and `GET` with `Accept-Encoding: zstd` for both a `4 KiB` and a `128 KiB` compressible `application/json` object, and also send `GET` without `Accept-Encoding`
- **THEN** both compressed `HEAD` and `GET` responses emit `Content-Encoding: zstd`, `ETag: W/"<etag>"`, and `Vary: Accept-Encoding`, the `4 KiB` `GET` emits the exact compressed `Content-Length` (always honoring the negotiated encoding even if incompressible), the `128 KiB` `GET` and both `HEAD` responses omit `Content-Length` (streaming chunked on `GET` with zero disk reads on `HEAD`), and the no-`Accept-Encoding` `GET` serves uncompressed bytes with strong `ETag`, exact `Content-Length`, and `Vary: Accept-Encoding`

#### Scenario: Conditional revalidation with weak ETag returns RFC-compliant 304 Not Modified
- **WHEN** a browser caches a compressed website response (`ETag: W/"<etag>"`, `Cache-Control: max-age=300`) and revalidates with `If-None-Match: W/"<etag>"` and `Accept-Encoding: zstd`, versus sending `If-Match: W/"<etag>"`
- **THEN** `If-None-Match` returns `304 Not Modified` with empty body, `ETag: W/"<etag>"`, `Last-Modified`, `Vary: Accept-Encoding`, `Cache-Control: max-age=300`, and any persisted `Expires`, while strong `If-Match` with a weak ETag fails with `412 Precondition Failed`

#### Scenario: Disabling website compression omits Vary and serves uncompressed responses
- **WHEN** the server starts with `--website-compression=off` and a client sends `GET` with `Accept-Encoding: zstd, gzip` for a `4 KiB` `text/html` object
- **THEN** the server responds with `200 OK`, uncompressed bytes, strong `ETag`, exact `Content-Length`, no `Content-Encoding`, and no `Vary: Accept-Encoding`

### Requirement: S3 Bucket Event Notifications Subresource and Mutation Event Hooks
Across `cas`, `filetree`, and `memory`, S3 SHALL implement `GET`/`PUT /{bucket}?notification` (`<TopicConfiguration>` targeting enabled `arn:snowy:webhook::<name>` targets, `prefix`/`suffix` filters, empty `<NotificationConfiguration/>` clear, `400 InvalidArgument` on unsupported blocks or disabled/unknown targets, `admin`/owner RBAC, `control` audit) and emit post-commit S3 and lifecycle events with zero overhead when unset.

#### Scenario: S3 ?notification XML CRUD validates targets and emits matching events across backends
- **WHEN** an owner or `admin` configures `<TopicConfiguration>` rules via `PutBucketNotificationConfiguration` across `cas`, `filetree`, and `memory` and performs `PutObject`, `POST`, `CopyObject`, `CompleteMultipartUpload`, `DeleteObject`, `DeleteObjects`, `Put/DeleteObjectTagging`, `RenameObject`, and Lifecycle expirations (plus non-matching keys and unsupported `<QueueConfiguration>` or disabled targets)
- **THEN** unsupported configs and disabled/missing targets fail with `400 InvalidArgument`, matching mutations deliver AWS S3 Event Notification JSON with CloudEvents v1.0 Binary headers and Standard Webhooks HMAC signatures, non-matching keys emit nothing, and empty `<NotificationConfiguration/>` clears rules

### Requirement: S3 Boundary Tracing, Request ID Correlation, and Full-Scope Audit
The S3 and Static Website HTTP boundary SHALL propagate `x-amz-request-id` into `r.Context()` for structured `slog` correlation, emit OpenTelemetry spans carrying operation, bucket, HTTP status, and `request_id` when tracing is enabled, and audit `OPTIONS` preflight requests as well as malformed/unrouted S3 requests when `--audit-level=all`.

#### Scenario: S3 OPTIONS preflight and malformed requests audited at --audit-level=all
- **WHEN** `--audit-level=all` is enabled and clients send an S3 CORS `OPTIONS` preflight or a malformed/unrouted S3 request (e.g., unsupported method or invalid subresource)
- **THEN** the server emits a `data_read` audit record carrying the matching `request_id`, status code, and error code (when applicable), while omitting those records at `--audit-level=mutations`

#### Scenario: S3 boundary propagates request_id and OTel trace context into logs and notifications
- **WHEN** an S3 request executes with tracing enabled or triggers an internal error or outbound bucket notification
- **THEN** diagnostic `slog` records carry the request's `x-amz-request-id` as `request_id` (plus `trace_id`/`span_id` when a span is active), and enqueued bucket notification deliveries propagate the originating `request_id`

### Requirement: S3 REST Browser Security Headers and Website Isolation
Every S3 REST response (path-style and virtual-hosted `<bucket>.<s3-domain>`, including reads, listings, `OPTIONS`, `304`, and XML errors) MUST emit `X-Content-Type-Options: nosniff`. Every S3 REST `GetObject` and `HeadObject` response (`200` and `206`) MUST also emit `Content-Security-Policy: sandbox` without altering `Content-Type` or `Content-Disposition`. Static Website Hosting MUST NOT emit `Content-Security-Policy: sandbox`.

#### Scenario: Path-style and virtual-hosted S3 REST object reads emit nosniff and sandbox CSP
- **WHEN** authenticated and anonymous clients send `GetObject` and `HeadObject` (including `Range`, `?partNumber=1`, `?versionId=`, and `response-content-type=text/html` overrides) targeting HTML, SVG, PDF, and plain-text objects over both path-style and virtual-hosted `<bucket>.<s3-domain>` endpoints
- **THEN** every `200 OK` and `206 Partial Content` response includes `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`, preserves stored `Content-Type` and `Content-Disposition` (honoring `response-*` overrides), and omits `Cross-Origin-Resource-Policy: same-origin` so cross-origin media embeds remain unaffected

#### Scenario: Non-object S3 REST responses emit nosniff and Static Website Hosting stays unsandboxed
- **WHEN** clients send S3 REST `ListObjectsV2`, `OPTIONS` preflight, conditional `304 Not Modified`, and error-producing requests (such as `403 AccessDenied` or `404 NoSuchKey`), and an anonymous browser requests an HTML or PDF object via Static Website Hosting (`<bucket>.<website-domain>` or a custom website domain)
- **THEN** every S3 REST response emits `X-Content-Type-Options: nosniff`, while the Static Website Hosting response omits `Content-Security-Policy: sandbox` so interactive static sites and browser-native PDF rendering continue working on their isolated origins
