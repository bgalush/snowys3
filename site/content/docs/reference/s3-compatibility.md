---
title: S3 Compatibility
weight: 3
aliases:
  - /docs/s3-compatibility/
---

SnowyS3 implements a practical, conformance-tested S3 HTTP surface built for standard SDKs and tools—including `aws-sdk-go-v2`, `boto3`, `rclone`, `restic`, `litestream`, `xet-core`, and SigV4 browser uploads.

## Addressing and path handling

- **Path-style (always on):** `https://s3.example.com/{bucket}/{key}` works out of the box with no DNS setup.
- **Virtual-hosted-style (opt-in):** Set `--s3-domain s3.example.com` to route `my-bucket.s3.example.com` (including dotted bucket names and ports) directly to `my-bucket`.
- **Static websites (opt-in):** Set `--website-domain` or `--website-custom-domains` to serve static sites on the same port with strict four-tier host precedence (see [Static Websites](../../guides/static-websites/)).
- **Raw path preservation:** S3 requests bypass `http.ServeMux` path cleaning so keys containing `//`, `.`, or `..` never trigger `301` redirects and always match SigV4 canonical URIs.
- **Reserved `/snowy` prefix:** On path-style requests, `/snowy` is the sole reserved top-level path; S3 calls targeting `/snowy` return `400 InvalidBucketName`.

---

## Supported S3 API surface

### Service and bucket operations

| Capability | Operations & notes |
| :--- | :--- |
| **Buckets** | `ListBuckets` (with `?max-buckets`, `?prefix`, `?continuation-token`), `CreateBucket`, `HeadBucket`, `DeleteBucket`, `GetBucketLocation` |
| **Listing** | `ListObjects` (v1), `ListObjectsV2`, `ListObjectVersions` (`?versions`, newest-first with `prefix`, `delimiter`, markers, `encoding-type=url`) |
| **Versioning** | `GetBucketVersioning`, `PutBucketVersioning` (`cas` & `memory`; rejects `MfaDelete=Enabled` with `501` and `filetree` with `400`) |
| **Object Lock** | `GetObjectLockConfiguration`, `PutObjectLockConfiguration` (`cas` & `memory`; creation-time or post-creation on versioned buckets, `<DefaultRetention>` in `Days` or `Years`) |
| **Default encryption** | `GetBucketEncryption`, `PutBucketEncryption`, `DeleteBucketEncryption` (`AES256` on `cas` & `memory`; `aws:kms` returns `501`) |
| **Public Access Block** | `GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, `GetBucketPolicyStatus` (enabled by default server-wide) |
| **Policies & CORS** | `Get/Put/DeleteBucketPolicy` (`Principal: "*"` read/list adapter), `Get/Put/DeleteBucketCors`, unauthenticated `OPTIONS` preflight |
| **Static websites** | `Get/Put/DeleteBucketWebsite` (`IndexDocument`, `ErrorDocument`, `RedirectAllRequestsTo`, up to 50 `RoutingRules`) |
| **Event notifications** | `Get/PutBucketNotificationConfiguration` (`<TopicConfiguration>` targeting `arn:snowy:webhook::<name>`, prefix/suffix filters) |
| **Tagging & Lifecycle** | `Get/Put/DeleteBucketTagging` (up to 50 tags), `Get/Put/DeleteBucketLifecycleConfiguration` (up to 1,000 rules, dynamic `x-amz-expiration` header) |
| **Ownership & ACLs** | `Get/Put/DeleteBucketOwnershipControls` (`BucketOwnerEnforced` default), `Get/PutBucketAcl`, `Get/PutObjectAcl` (rejects non-`private` ACLs with `400`) |

### Object and multipart operations

| Capability | Operations & notes |
| :--- | :--- |
| **Core CRUD** | `PutObject`, `GetObject`, `HeadObject`, `DeleteObject`, `DeleteObjects` (batch XML with `<VersionId>` and governance bypass), `CopyObject` |
| **Multipart** | `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload` (with bounded idempotent retries), `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads` |
| **Part & attribute reads** | Completed-object `GET`/`HEAD ?partNumber=N` (`206 Partial Content`), `GetObjectAttributes` (`?attributes` with paginated `ObjectParts`) |
| **Flexible checksums** | `Content-MD5` plus `CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME` (`COMPOSITE` and algebraic zero-copy `FULL_OBJECT`, including `aws-chunked` trailers; returned when `x-amz-checksum-mode: ENABLED`) |
| **Encryption** | `SSE-S3` (`AES256`) and zero-persistence `SSE-C` across `cas` & `memory`, including encrypted multipart uploads and transparent re-encryption on copy |
| **Object Lock** | `Get/PutObjectRetention`, `Get/PutObjectLegalHold`, write-time lock headers, `COMPLIANCE`/`GOVERNANCE` enforcement, SigV4-signed governance bypass, integrity header enforcement |
| **Tagging & headers** | `Get/Put/DeleteObjectTagging` (up to 10 tags, version-aware), persisted `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`, `x-amz-website-redirect-location`, and `response-*` query overrides |
| **Ranges & conditionals** | HTTP `Range` (`206`/`416`), `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` |
| **Auth & browser POST** | SigV4 header auth, SigV4 presigned URLs, streaming SigV4 browser `POST /{bucket}` multipart policy uploads |
| **Atomic rename** | Extended `PUT /{bucket}/{dstKey}?renameObject` with literal same-bucket `x-amz-rename-source` on unversioned buckets (no bytes copied) |

### Closed subresource allowlist

To prevent an unimplemented query parameter from falling through to a destructive bucket or object operation (for example, `DELETE /{bucket}?replication` deleting the bucket), SnowyS3 maintains a strict subresource allowlist (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `object-lock`, `retention`, `legal-hold`, `encryption`, `publicAccessBlock`, `policyStatus`, `website`, `notification`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `attributes`, `renameObject`). Any other query subresource returns `501 NotImplemented` immediately.

### Browser security headers

Every S3 REST response—path-style and virtual-hosted `<bucket>.<s3-domain>`, including object reads, listings, `OPTIONS` preflight, `304`, and XML errors—emits `X-Content-Type-Options: nosniff`. Every S3 REST `GetObject` and `HeadObject` response (`200` and `206`) also emits `Content-Security-Policy: sandbox` without altering stored `Content-Type` or `Content-Disposition` headers or `response-*` query overrides, and without adding `Cross-Origin-Resource-Policy: same-origin` so cross-origin media embeds (`<img>`, `<video>`, `<audio>`) and CORS `fetch()` clients remain unaffected.

Because direct browser navigation to a raw S3 REST object URL runs inside a sandboxed opaque origin, inline scripts in HTML or SVG and Chromium's built-in PDF viewer are blocked. Use [Static Websites](../../guides/static-websites/) (`--website-domain` or `--website-custom-domains`), which serve from isolated origins without `Content-Security-Policy: sandbox`, whenever browsers need interactive HTML, JavaScript, or direct native PDF rendering.

---

## Automated conformance and fuzzing

S3 behavior is verified continuously across four test layers:

- **Tigris S3 API Compatibility Suite (every PR):** Runs against `snowy serve --dev` (`cas`) and enforces a committed monotonic pass-list ratchet (`98 / 98` pass-listed operations passing out of `124` upstream tests).
- **Litestream replication & restore E2E suite (every PR):** Runs `python3 -m snowy_conformance litestream` (`mise run conformance:litestream`), replicating a persistent `snowy serve` node (`cas` with `SSE-S3` and versioning, `filetree`, and `vectors/vectors.sqlite`) via Litestream `v0.5+` to a second `snowy serve --dev` S3 target and verifying LTX compaction, clean exit-0 shutdown under WAL locks, `litestream restore` → `snowy restore` drift recovery, TXID point-in-time rollback/resume, and lazy `vectors.sqlite` pickup.
- **Ceph `s3-tests` (weekly & on demand):** Runs pinned upstream `ceph/s3-tests` against both `cas` (`362` executed tests) and `filetree` (`240` executed tests), using a committed exclusion manifest for documented non-goals and failing on any unexcluded regression.
- **Go native fuzzing:** Committed fuzz targets cover path safety, SigV4, `aws-chunked`, browser `POST` policies, `Range`, copy/rename headers, S3 XML parsers, encryption headers, `GetObjectAttributes`, `ListBuckets` tokens, and trusted proxies.

---

## Documented non-goals

The following AWS S3 features are intentionally out of scope:

- **Versioning, Object Lock, and encryption on `filetree` buckets:** Rejected with `400 InvalidBucketState` to keep `filetree` directories plain and directly readable on disk; use `cas` or `memory` instead.
- **KMS (`aws:kms`, `aws:kms:dsse`) and external HSM/Vault Transit:** Returns `501 NotImplemented`; use `SSE-S3` or `SSE-C`.
- **Convergent encryption / deduplicating encrypted blobs:** Excluded intentionally to prevent plaintext confirmation or cross-tenant equality leaks.
- **MFA Delete:** `<MfaDelete>Disabled</MfaDelete>` is accepted; `Enabled` returns `501 NotImplemented`.
- **Multi-grantee ACLs:** Enforces `BucketOwnerEnforced`.
- **Storage-class transitions & Glacier/archival tiers:** Lifecycle `Transition` rules return `501 NotImplemented`.
- **Replication, S3 Select, Torrent, Request Payment, Transfer Acceleration:** Return `501 NotImplemented`.
- **SQS / Lambda / EventBridge notification targets:** Return `400 InvalidArgument`; use `<TopicConfiguration>` with `arn:snowy:webhook::<name>`.
- **Full AWS IAM Policy JSON:** Replaced by SnowyS3's simpler bucket grants and prefix-scoped S3 keys.
- **Multi-node clustering:** SnowyS3 is single-node by design.
- **SPA Admin Web UI:** `/snowy` serves a minimal static HTML status page; all management happens through `snowy` and `/snowy/api/v1/*`.
