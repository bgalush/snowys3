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

- `ListBuckets` (`GET /`, filtered to buckets the credential can access)
- `CreateBucket`, `HeadBucket`, `DeleteBucket`, `GetBucketLocation`
- `ListObjects` (v1), `ListObjectsV2`, and `ListObjectVersions` (`GET /{bucket}?versions`, newest-first per key with `prefix`, `delimiter`, `key-marker`, `version-id-marker`, `max-keys`, `encoding-type=url`)
- **Object Versioning (`cas` & `memory`):** `GetBucketVersioning` and `PutBucketVersioning` (`Unversioned` → `Enabled` ↔ `Suspended`, `admin`/owner only; `filetree` buckets intentionally reject `PutBucketVersioning` with `400 InvalidBucketState` to preserve pure POSIX paths)
- **Bucket Tagging (`cas`, `filetree`, `memory`):** `GetBucketTagging` (`404 NoSuchTagSet` when unset), `PutBucketTagging`, `DeleteBucketTagging` (up to 50 unique tags, `admin`/owner only)
- **Bucket Lifecycle Rules (`cas`, `filetree`, `memory`):** `GetBucketLifecycleConfiguration` (`404 NoSuchLifecycleConfiguration` when unset), `PutBucketLifecycleConfiguration`, `DeleteBucketLifecycle` (`admin`/owner only; up to 1,000 v2/v1 rules supporting `Prefix`, `Tag`/`And`, `ObjectSizeGreaterThan`/`ObjectSizeLessThan`, `Expiration` (`Days`, `Date`, `ExpiredObjectDeleteMarker`), `NoncurrentVersionExpiration` (`NoncurrentDays`, `NewerNoncurrentVersions`), and `AbortIncompleteMultipartUpload` (`DaysAfterInitiation`); storage-class `Transition`/`NoncurrentVersionTransition` return `501 NotImplemented`)
- `GetBucketPolicy`, `PutBucketPolicy`, `DeleteBucketPolicy` (strict adapter mapping `Principal: "*"` read/list policies to `download` / `public`)
- `GetBucketCors`, `PutBucketCors`, `DeleteBucketCors`, plus unauthenticated `OPTIONS` CORS preflight
- `GetBucketOwnershipControls` (returns `BucketOwnerEnforced`)
- `GetBucketAcl` / `PutBucketAcl` / `GetObjectAcl` / `PutObjectAcl` (enforces `BucketOwnerEnforced`; rejects non-`private` ACLs with `400 AccessControlListNotSupported`)

### Object & Multipart Operations

- `PutObject`, `GetObject`, `HeadObject`, `DeleteObject`, `DeleteObjects` (batch XML delete with `<VersionId>` and per-key RBAC evaluation)
- **Version-Aware Object Semantics (`cas` & `memory`):** Unique opaque `x-amz-version-id` when `Enabled` (`"null"` overwrite semantics when `Suspended`), `?versionId=` targeting on `GetObject`/`HeadObject`/`CopyObject`/`DeleteObject`/`DeleteObjects`/tagging, delete markers (`x-amz-delete-marker: true`, returning `404 NoSuchKey` without `?versionId=` and `405 MethodNotAllowed` with `?versionId=`), and automatic promotion of the next newest remaining version when permanently deleting the latest version or delete marker
- **Object Tagging (`cas`, `filetree`, `memory`):** `GetObjectTagging`, `PutObjectTagging`, `DeleteObjectTagging` (`?tagging`, version-aware via `?versionId=`, `405 MethodNotAllowed` on delete markers), `x-amz-tagging` on `PutObject`/`CreateMultipartUpload`/`CopyObject`/browser `POST`, `x-amz-tagging-directive` (`COPY` default | `REPLACE`), `x-amz-tagging-count` on `Get`/`HeadObject` when tags exist (up to 10 unique tags; `read` to get, `write` to put/delete)
- **Persisted S3 Object HTTP Headers (`cas`, `filetree`, `memory`):** `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, and `Expires` persisted across `PutObject`, `CreateMultipartUpload`/`CompleteMultipartUpload`, and `CopyObject` (`x-amz-metadata-directive`: `COPY` default | `REPLACE`), returned on `HeadObject` and `GetObject`, with `response-*` query overrides taking precedence on `GetObject`
- `CopyObject` (zero-copy within same `cas`/`memory` store including explicit `?versionId=` sources; streamed across backends)
- `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads`
- HTTP `Range` GETs (`206 Partial Content`, `416 InvalidRange`), conditional headers (`If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`), and `response-*` query overrides
- **End-to-End Checksums:** `Content-MD5` plus S3 Additional Checksums (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME`), including `aws-chunked` streaming trailers
- **Authentication:** SigV4 `Authorization` header (`AWS4-HMAC-SHA256`), SigV4 query-string presigned URLs, and streaming **SigV4 Browser `POST /{bucket}`** `multipart/form-data` policy uploads (`eq`, `starts-with`, `content-length-range`, `${filename}`, `X-Amz-Security-Token`, `tagging`)

### Extended Operation: Atomic `RenameObject`

SnowyS3 implements `PUT /{bucket}/{dstKey}?renameObject` with URL-decoded `x-amz-rename-source` (within the same bucket) and source/destination `If-Match` / `If-None-Match` preconditions across unversioned `cas`, `filetree`, and `memory` buckets without copying payload bytes. On `Enabled` or `Suspended` buckets, `RenameObject` returns `400 InvalidBucketState`; `snowy s3 mv` automatically falls back to `CopyObject` + `DeleteObject` when moving objects inside a versioned bucket.

### Closed Subresource Allowlist (`501 NotImplemented`)

To prevent accidental destructive fallthrough (such as `DELETE /{bucket}?encryption` deleting the bucket itself), SnowyS3 maintains a strict allowlist of implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `renameObject`). Any unrecognized query subresource (e.g., `?encryption`, `?replication`, `?accelerate`, `?requestPayment`, `?object-lock`) immediately returns `501 NotImplemented`.

---

## Automated Conformance & Fuzz Testing

SnowyS3 verifies S3 protocol correctness continuously with three layers of automated testing:

1. **Tigris S3 API Compatibility Suite (Every PR — `.github/workflows/ci.yml`):** GitHub Actions runs `tests/conformance/run_tigris.sh` against an ephemeral `snowy serve --dev` (`SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas`) and enforces the committed monotonic pass-list ratchet (`tests/conformance/tigris_passlist.txt`, 75 required operations in `v0.2.0`) so passing operations can never regress.
2. **Ceph `s3-tests` Suite (Weekly Sunday 04:00 UTC & Manual `workflow_dispatch` — `.github/workflows/s3-tests.yml`):** Runs `tests/conformance/run_ceph_s3tests.sh` with pinned `ceph/s3-tests` (`s3tests/functional`, commit `5b3987116eca0b4b8fa57d6b10f3db57bab196b6`) across both `cas` (including Object Versioning, Tagging, Lifecycle, and persisted HTTP headers) and `filetree` (Tagging, Lifecycle, and persisted HTTP headers, with versioning tests excluded per `filetree`'s unversioned contract) using the committed exclusion manifest (`tests/conformance/ceph_s3_tests_exclusions.txt`) for documented non-goals, failing on any unexcluded regression.
3. **Go Native Fuzzing:** Committed fuzz targets (`FuzzSafePath`, SigV4, `aws-chunked`, `POST` policy, `Range`, copy/rename-source, S3 XML, tag headers/XML, lifecycle XML, trusted-proxy) replay corpus seeds in `go test -race ./...` and run continuously in `.github/workflows/fuzz.yml`.

---

## Documented `v0.2.0` Non-Goals

The following AWS S3 features remain intentionally out of scope for `v0.2.0`:

- Object Versioning on `filetree` buckets (`PutBucketVersioning` returns `400 InvalidBucketState` to preserve pure POSIX paths; use `cas` or `memory` for versioned buckets)
- Object Lock / WORM Legal Hold & Retention (and MFA Delete)
- Multi-grantee S3 ACLs (SnowyS3 enforces `BucketOwnerEnforced`)
- Storage-class Lifecycle Transitions & Glacier / Archival tiers (`Transition` and `NoncurrentVersionTransition` return `501 NotImplemented`)
- Cross-Region / Bucket Replication and Event Notifications
- Server-Side Encryption headers (`SSE-S3`, `SSE-KMS`, `SSE-C`) — S3 *credential secrets* are encrypted at rest with `--secret-key`, while object blob encryption is deferred
- S3 Select, Website Hosting, Torrent, Request Payment, and Transfer Acceleration
- Full AWS IAM Policy JSON evaluation (replaced by SnowyS3's simpler `bucket_grants` and prefix-scoped capability grants)
- Multi-node clustering / distributed consensus (SnowyS3 is single-node by design)
- Browser SPA Admin UI (`/snowy` serves a minimal static HTML status page; all management is via `snowy` CLI and `/snowy/api/v1/*`)
