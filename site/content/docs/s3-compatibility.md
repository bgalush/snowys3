---
title: S3 Compatibility & Conformance
weight: 7
---

SnowyS3 implements a practical, rigorously tested S3 HTTP protocol surface designed for standard SDKs (`aws-sdk-go-v2`, `boto3`, `rclone`, `restic`, `xet-core`, and browser uploads).

## Addressing Modes & Path Handling

- **Path-Style (Always Enabled):** `https://s3.example.com/{bucket}/{key}` works out of the box with zero DNS setup.
- **Virtual-Hosted-Style (Opt-In):** Configure `--s3-domain s3.example.com` (`SNOWY_SERVER_S3_DOMAIN`). Requests with `Host: my-bucket.s3.example.com` (including dotted bucket names and optional `:port`) route directly to `my-bucket`, with SigV4 verified against the raw `Host` header.
- **Raw Request Path Preservation:** SnowyS3 dispatches S3 requests directly on raw `net/http` without `http.ServeMux` path cleaning, so keys containing `//`, `.`, or `..` segments never trigger `301 Moved Permanently` redirects and preserve exact SigV4 canonical URIs.
- **Reserved `/snowy` Namespace:** On non-virtual-hosted requests, `/snowy` is the sole reserved top-level path. Non-browser S3 methods (`PUT`, `DELETE`, `POST`), S3 `HEAD`, or SigV4-authenticated requests targeting `/snowy` return S3 XML `400 InvalidBucketName`.

---

## Supported S3 API Surface

### Service & Bucket Operations

- **`ListBuckets` with Pagination (`GET /`):** Filtered to buckets the credential can access in ascending ASCII name order, supporting optional `?max-buckets` (`1..10000`, `400 InvalidArgument` otherwise), `?prefix`, and opaque `?continuation-token` pagination with `<ContinuationToken>` and `<Prefix>` in `<ListAllMyBucketsResult>` XML
- `CreateBucket`, `HeadBucket`, `DeleteBucket`, `GetBucketLocation`
- `ListObjects` (v1), `ListObjectsV2`, and `ListObjectVersions` (`GET /{bucket}?versions`, newest-first per key with `prefix`, `delimiter`, `key-marker`, `version-id-marker`, `max-keys`, `encoding-type=url`)
- **Object Versioning (`cas` & `memory`):** `GetBucketVersioning` and `PutBucketVersioning` (`Unversioned` → `Enabled` ↔ `Suspended`, `admin`/owner only; accepts `<MfaDelete>Disabled</MfaDelete>` while rejecting `<MfaDelete>Enabled</MfaDelete>` with `501 NotImplemented`; once Object Lock is enabled, `PutBucketVersioning(Suspended)` fails with `409 InvalidBucketState`; `filetree` buckets intentionally reject `PutBucketVersioning` with `400 InvalidBucketState` to preserve pure POSIX paths)
- **Object Lock / WORM (`cas` & `memory`):** `GetObjectLockConfiguration` (`404 ObjectLockConfigurationNotFoundError` when unset) and `PutObjectLockConfiguration` (`?object-lock`, `admin`/owner only) with modern AWS dual-path enablement: at creation (`CreateBucket` with `x-amz-bucket-object-lock-enabled: true`, auto-enabling versioning) or post-creation on an existing `Enabled` versioned bucket (rejecting unversioned/suspended buckets with `409 InvalidBucketState` and `filetree` buckets with `400 InvalidBucketState`). Supports bucket `<DefaultRetention>` (`GOVERNANCE` | `COMPLIANCE` with mutually exclusive positive `<Days>` or `<Years>`, returning `400 InvalidRetentionPeriod` for non-positive values, stamped from UTC commit time when explicit write retention headers are omitted).
- **Bucket Tagging (`cas`, `filetree`, `memory`):** `GetBucketTagging` (`404 NoSuchTagSet` when unset), `PutBucketTagging`, `DeleteBucketTagging` (up to 50 unique tags, `admin`/owner only)
- **Bucket Lifecycle Rules (`cas`, `filetree`, `memory`):** `GetBucketLifecycleConfiguration` (`404 NoSuchLifecycleConfiguration` when unset), `PutBucketLifecycleConfiguration`, `DeleteBucketLifecycle` (`admin`/owner only; up to 1,000 v2/v1 rules supporting `Prefix`, `Tag`/`And`, `ObjectSizeGreaterThan`/`ObjectSizeLessThan`, `Expiration` (`Days`, `Date`, `ExpiredObjectDeleteMarker`), `NoncurrentVersionExpiration` (`NoncurrentDays`, `NewerNoncurrentVersions`, skipping actively locked versions on Object Lock buckets without aborting sweeps), and `AbortIncompleteMultipartUpload` (`DaysAfterInitiation`); storage-class `Transition`/`NoncurrentVersionTransition` return `501 NotImplemented`)
- `GetBucketPolicy`, `PutBucketPolicy`, `DeleteBucketPolicy` (strict adapter mapping `Principal: "*"` read/list policies to `download` / `public`)
- `GetBucketCors`, `PutBucketCors`, `DeleteBucketCors`, plus unauthenticated `OPTIONS` CORS preflight
- `GetBucketOwnershipControls` (returns `BucketOwnerEnforced`)
- `GetBucketAcl` / `PutBucketAcl` / `GetObjectAcl` / `PutObjectAcl` (enforces `BucketOwnerEnforced`; rejects non-`private` ACLs with `400 AccessControlListNotSupported`)

### Object & Multipart Operations

- `PutObject`, `GetObject`, `HeadObject`, `DeleteObject`, `DeleteObjects` (batch XML delete with `<VersionId>`, optional `x-amz-bypass-governance-retention: true`, and per-key RBAC and Object Lock `<Error><Code>AccessDenied</Code></Error>` evaluation)
- **Version-Aware Object Semantics (`cas` & `memory`):** Unique opaque `x-amz-version-id` when `Enabled` (`"null"` overwrite semantics when `Suspended`), `?versionId=` targeting on `GetObject`/`HeadObject`/`GetObjectAttributes`/`CopyObject`/`DeleteObject`/`DeleteObjects`/tagging/retention/legal-hold, delete markers (`x-amz-delete-marker: true`, returning `404 NoSuchKey` without `?versionId=` and `405 MethodNotAllowed` with `?versionId=`), and automatic promotion of the next newest remaining version when permanently deleting the latest version or delete marker
- **Object Lock Retention & Legal Hold (`cas` & `memory`):**
  - `GetObjectRetention` / `PutObjectRetention` (`?retention`) and `GetObjectLegalHold` (`ON` | `OFF`) / `PutObjectLegalHold` (`?legal-hold`), version-aware via `?versionId=` (`405 MethodNotAllowed` with `x-amz-delete-marker: true` on delete markers).
  - **WORM Modes & Immutability:** `COMPLIANCE` blocks permanent deletion, shortening `RetainUntilDate`, and downgrading to `GOVERNANCE` for every caller (including `admin` and `x-amz-bypass-governance-retention: true`) until `RetainUntilDate` passes (UTC); extending `RetainUntilDate` forward is permitted. `GOVERNANCE` blocks permanent deletion, shortening, clearing (`<Retention/>`), and changing mode to `COMPLIANCE` without an authorized, SigV4-signed `x-amz-bypass-governance-retention: true` header (`admin` and bucket owner only), while allowing forward `RetainUntilDate` extensions in `GOVERNANCE` mode without bypass. `LegalHold: ON` blocks permanent deletion independently of retention and bypass headers until explicitly set `OFF`. Unversioned `DeleteObject` remains allowed (inserting a delete marker without destroying locked historical versions).
  - **Write-Time Headers, `<DefaultRetention>` & Copy Semantics:** Validates paired `x-amz-object-lock-mode` + future UTC `x-amz-object-lock-retain-until-date` and `x-amz-object-lock-legal-hold` across `PutObject`, `CopyObject`, `CreateMultipartUpload` → `CompleteMultipartUpload`, and browser `POST` (`400 InvalidArgument` on unpaired/invalid values; `400 InvalidRequest` if Object Lock is disabled on the bucket). Applies bucket `<DefaultRetention>` at commit time when explicit retention headers are omitted. `CopyObject` never implicitly inherits source lock state (applying only explicit copy headers or destination `<DefaultRetention>`). Authenticated `GetObject`/`HeadObject` emit `x-amz-object-lock-*` headers; anonymous reads omit them.
  - **AWS Integrity Header Enforcement:** Requires `Content-MD5`, an upfront `x-amz-checksum-*` digest value, or a verified SigV4 streaming checksum trailer (`x-amz-trailer`) on `PutObject` requests with explicit Object Lock headers or targeting a bucket with `<DefaultRetention>` (enforced both pre-stream and atomically at commit time), and on `PutObjectLockConfiguration`, `PutObjectRetention`, and `PutObjectLegalHold` XML bodies (`400 InvalidRequest` when absent or algorithm-only; `400 InvalidDigest` / `BadDigest` on mismatch).
- **Object Tagging (`cas`, `filetree`, `memory`):** `GetObjectTagging`, `PutObjectTagging`, `DeleteObjectTagging` (`?tagging`, version-aware via `?versionId=`, `405 MethodNotAllowed` on delete markers), `x-amz-tagging` on `PutObject`/`CreateMultipartUpload`/`CopyObject`/browser `POST` (accepting bare keys without `=` such as `foo=bar&bar` -> `bar=""`), `x-amz-tagging-directive` (`COPY` default | `REPLACE`), `x-amz-tagging-count` on `Get`/`HeadObject` when tags exist (up to 10 unique tags; `read` to get, `write` to put/delete)
- **Persisted S3 Object HTTP Headers (`cas`, `filetree`, `memory`):** `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, and `Expires` persisted across `PutObject`, `CreateMultipartUpload`/`CompleteMultipartUpload`, and `CopyObject` (`x-amz-metadata-directive`: `COPY` default | `REPLACE`), stripping `aws-chunked` from persisted `Content-Encoding` on both streaming and non-streaming `PutObject` requests, returned on `HeadObject` and `GetObject`, with `response-*` query overrides taking precedence on `GetObject`
- `CopyObject` (zero-copy within same `cas`/`memory` store including explicit `?versionId=` sources and multipart `object_parts`/checksum preservation; streamed across backends)
- `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads`
- **Persisted Flexible S3 Checksums (`cas`, `filetree`, `memory`):** `Content-MD5` plus all 5 AWS S3 Additional Checksum algorithms (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME`), including `aws-chunked` streaming trailers:
  - **Single-Part `PutObject` & `CopyObject`:** Persists `FULL_OBJECT` checksums when requested via `x-amz-checksum-algorithm` or `x-amz-checksum-<alg>`; `CopyObject` preserves source checksums on zero-copy copies or computes an explicitly requested target algorithm.
  - **Multipart (`COMPOSITE` + Zero-Copy Algebraic `FULL_OBJECT`):** `CreateMultipartUpload` validates the AWS algorithm/type matrix (`COMPOSITE` default for `CRC32`/`CRC32C`/`SHA1`/`SHA256`; `FULL_OBJECT` required for `CRC64NVME` and allowed for `CRC32`/`CRC32C`; rejects `FULL_OBJECT` with `SHA1`/`SHA256` and `COMPOSITE` with `CRC64NVME` with `400 InvalidRequest`). `UploadPart`/`UploadPartCopy` verify and persist per-part digests; `ListParts` emits `<ChecksumAlgorithm>` and per-part `<Checksum*>`; `CompleteMultipartUpload` validates submitted `<Part><Checksum*>` XML and top-level `x-amz-checksum-*` headers (`400 InvalidDigest` / `BadDigest` on mismatch), computes `<base64(alg(concat(raw_part_digests)))>-<N>` for `COMPOSITE`, and uses O(1)-per-part GF(2) algebraic CRC-combine for `FULL_OBJECT` (`CRC32`, `CRC32C`, `CRC64NVME`) without re-reading part blobs on `cas`/`memory`.
  - **Retrieval Gating:** `GetObject` and `HeadObject` return `x-amz-checksum-<alg>` and `x-amz-checksum-type` (`FULL_OBJECT` | `COMPOSITE`) strictly when `x-amz-checksum-mode: ENABLED` is supplied.
- **Completed-Object Part Retrieval (`GET`/`HEAD ?partNumber=N`):** Supported across `cas`, `filetree`, and `memory` (with optional `?versionId=`). Rejects simultaneous `Range` + `?partNumber=N` with `400 InvalidRequest`, non-integer or out-of-range (`1..10000`) values with `400 InvalidArgument`, and `partNumber` exceeding part count with `416 InvalidRange`. Returns `206 Partial Content` (`200 OK` on 0-byte objects), `Content-Range`, `Content-Length`, `x-amz-mp-parts-count`, and the part's checksum header when `x-amz-checksum-mode: ENABLED`.
- **`GetObjectAttributes` (`GET /{bucket}/{key}?attributes`):** Supported across `cas`, `filetree`, and `memory` with optional `?versionId=`, `read` RBAC (authentication required for `?versionId=`), and delete-marker `404`/`405` responses carrying `x-amz-delete-marker: true`. Requires `x-amz-object-attributes` (`ETag`, `Checksum`, `ObjectParts`, `StorageClass`, `ObjectSize`; `400 InvalidArgument` on missing or unknown attributes), emits `Last-Modified` and `x-amz-version-id`, and paginates `<ObjectParts>` via `x-amz-max-parts` (`1..1000`, default `1000`) and `x-amz-part-number-marker`.
- HTTP `Range` GETs (`206 Partial Content`, `416 InvalidRange`), conditional headers (`If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`), and `response-*` query overrides
- **Authentication:** SigV4 `Authorization` header (`AWS4-HMAC-SHA256`), SigV4 query-string presigned URLs, and streaming **SigV4 Browser `POST /{bucket}`** `multipart/form-data` policy uploads (`eq`, `starts-with`, `content-length-range`, `${filename}`, `X-Amz-Security-Token`, `tagging`)

### Extended Operation: Atomic `RenameObject`

SnowyS3 implements `PUT /{bucket}/{dstKey}?renameObject` with URL-decoded `x-amz-rename-source` (within the same bucket) and source/destination `If-Match` / `If-None-Match` preconditions across unversioned `cas`, `filetree`, and `memory` buckets without copying payload bytes. On `Enabled` or `Suspended` buckets, `RenameObject` returns `400 InvalidBucketState`; `snowy s3 mv` automatically falls back to `CopyObject` + `DeleteObject` when moving objects inside a versioned bucket.

### Closed Subresource Allowlist (`501 NotImplemented`)

To prevent accidental destructive fallthrough (such as `DELETE /{bucket}?encryption` deleting the bucket itself), SnowyS3 maintains a strict allowlist of implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `object-lock`, `retention`, `legal-hold`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `attributes`, `renameObject`). `?partNumber` without `uploadId` is permitted only on `GET`/`HEAD` for completed-object part retrieval (still requiring `uploadId` on `PUT`). Any unrecognized query subresource (e.g., `?encryption`, `?replication`, `?accelerate`, `?requestPayment`) immediately returns `501 NotImplemented`.

---

## Automated Conformance & Fuzz Testing

SnowyS3 verifies S3 protocol correctness continuously with three layers of automated testing:

1. **Tigris S3 API Compatibility Suite (Every PR — `.github/workflows/ci.yml`):** GitHub Actions runs `tests/conformance/run_tigris.sh` against an ephemeral `snowy serve --dev` (`SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas`) and enforces the committed monotonic pass-list ratchet (`tests/conformance/tigris_passlist.txt`, **`88 / 88`** required operations in `v0.4.0`, including all 13 Object Lock operations) so passing operations can never regress.
2. **Ceph `s3-tests` Suite (Weekly Sunday 04:00 UTC & Manual `workflow_dispatch` — `.github/workflows/s3-tests.yml`):** Runs `tests/conformance/run_ceph_s3tests.sh` with pinned `ceph/s3-tests` (`s3tests/functional`, commit `5b3987116eca0b4b8fa57d6b10f3db57bab196b6`) across both `cas` (`304` executed tests, including `39 / 39` Object Lock / WORM tests alongside Object Versioning, Tagging, Lifecycle, persisted HTTP headers, Flexible Checksums, completed-object `?partNumber`, `GetObjectAttributes`, and `ListBuckets` pagination) and `filetree` (`227` executed tests — all of the above except versioning and Object Lock, excluded per `filetree`'s unversioned contract) using the committed exclusion manifest (`tests/conformance/ceph_s3_tests_exclusions.txt`) for documented non-goals, failing on any unexcluded regression.
3. **Go Native Fuzzing:** Committed fuzz targets (`FuzzSafePath`, SigV4, `aws-chunked`, `POST` policy, `Range`, copy/rename-source, S3 XML, tag headers/XML, lifecycle XML, Object Lock configuration/retention/legal-hold XML, `GetObjectAttributes` headers, `ListBuckets` continuation tokens, trusted-proxy) replay corpus seeds in `go test -race ./...` and run continuously in `.github/workflows/fuzz.yml`.

---

## Documented `v0.4.0` Non-Goals

The following AWS S3 features remain intentionally out of scope for `v0.4.0`:

- Object Versioning and Object Lock / WORM on `filetree` buckets (`PutBucketVersioning`, `CreateBucket` with `x-amz-bucket-object-lock-enabled: true`, and `PutObjectLockConfiguration` return `400 InvalidBucketState` to preserve pure POSIX paths; use `cas` or `memory` for versioned or WORM buckets)
- MFA Delete (`<MfaDelete>Disabled</MfaDelete>` is accepted; `<MfaDelete>Enabled</MfaDelete>` returns `501 NotImplemented`)
- Multi-grantee S3 ACLs (SnowyS3 enforces `BucketOwnerEnforced`)
- Storage-class Lifecycle Transitions & Glacier / Archival tiers (`Transition` and `NoncurrentVersionTransition` return `501 NotImplemented`)
- Cross-Region / Bucket Replication and Event Notifications
- Server-Side Encryption headers (`SSE-S3`, `SSE-KMS`, `SSE-C`) — S3 *credential secrets* are encrypted at rest with `--secret-key`, while object blob encryption is deferred
- S3 Select, Website Hosting, Torrent, Request Payment, and Transfer Acceleration
- Full AWS IAM Policy JSON evaluation (replaced by SnowyS3's simpler `bucket_grants` and prefix-scoped capability grants)
- Multi-node clustering / distributed consensus (SnowyS3 is single-node by design)
- Browser SPA Admin UI (`/snowy` serves a minimal static HTML status page; all management is via `snowy` CLI and `/snowy/api/v1/*`)
