# Spec Delta

## MODIFIED Requirements

### Requirement: Closed Subresource Routing Allowlist
S3 dispatchers MUST allowlist only implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `object-lock`, `retention`, `legal-hold`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `attributes`, `renameObject`), listing params (`prefix`, `delimiter`, `marker`, `continuation-token`, `start-after`, `fetch-owner`, `*-marker`, `max-*`, `encoding-type`), `response-*`, `X-Amz-*`, `x-id`; else `501`.

#### Scenario: Unsupported bucket subresource delete does not delete bucket
- **WHEN** an S3 client sends `DELETE /{bucket}?encryption` or `DELETE /{bucket}?replication`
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

### Requirement: Dual S3 Conformance Verification Gates
Protocol compatibility SHALL be verified continuously against the pure-Go Tigris S3 API compatibility suite on pull requests and against the Ceph `s3-tests` suite (`boto3`/`pytest`, covering versioning and Object Lock on `cas`, tagging, lifecycle, HTTP headers, flexible checksums, `?partNumber`, `GetObjectAttributes`, and `ListBuckets` pagination alongside documented exclusions) as the deep conformance suite.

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

## ADDED Requirements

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
