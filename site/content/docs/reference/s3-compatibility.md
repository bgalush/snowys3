---
title: S3 Compatibility
weight: 3
aliases:
  - /docs/s3-compatibility/
---

SnowyS3 implements a practical, conformance-tested S3 HTTP surface built for standard SDKs and tools—including `aws-sdk-go-v2`, `boto3`, `rclone`, `restic`, `litestream`, `xet-core`, and SigV4 browser uploads.

## Addressing and path handling

- **Path-style:** Always enabled; `https://s3.example.com/{bucket}/{key}` works out of the box with no DNS setup.
- **Virtual-hosted-style:** Opt in with `--s3-domain s3.example.com` to route `my-bucket.s3.example.com`, including dotted bucket names and ports, directly to `my-bucket`.
- **Static websites:** Opt in with `--website-domain` or `--website-custom-domains` to serve static sites on the same port with strict four-tier host precedence. See [Static Websites](../../guides/static-websites/).
- **Raw path preservation:** S3 requests bypass standard HTTP path cleaning so keys containing `//`, `.`, or `..` never trigger 301 redirects and always match SigV4 canonical URIs.
- **Reserved prefix:** On path-style requests, `/snowy` is the sole reserved top-level path; S3 calls targeting `/snowy` fail with 400 InvalidBucketName.

---

## Supported S3 API surface

### Service and bucket operations

| Capability | Operations & notes |
| :--- | :--- |
| **Buckets** | `ListBuckets` with pagination and prefix filtering, `CreateBucket`, `HeadBucket`, `DeleteBucket`, `GetBucketLocation` |
| **Listing** | `ListObjects` v1, `ListObjectsV2`, `ListObjectVersions` newest-first with prefix, delimiter, markers, and URL encoding |
| **Versioning** | `GetBucketVersioning`, `PutBucketVersioning` on CAS and memory; rejects MFA delete with 501 and filetree with 400 |
| **Object Lock** | `GetObjectLockConfiguration`, `PutObjectLockConfiguration` on CAS and memory, at creation or on versioned buckets, with default retention in days or years |
| **Default encryption** | `GetBucketEncryption`, `PutBucketEncryption`, `DeleteBucketEncryption` with `AES256` on CAS and memory; `aws:kms` returns 501 |
| **Public Access Block** | `GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, `GetBucketPolicyStatus`, enabled by default server-wide |
| **Policies & CORS** | `Get/Put/DeleteBucketPolicy` for `Principal: "*"` read/list policies, `Get/Put/DeleteBucketCors`, unauthenticated `OPTIONS` preflight |
| **Static websites** | `Get/Put/DeleteBucketWebsite` with index, error, redirect-all, and up to 50 routing rules |
| **Event notifications** | `Get/PutBucketNotificationConfiguration` using `<TopicConfiguration>` targeting `arn:snowy:webhook::<name>` with prefix/suffix filters |
| **Tagging & Lifecycle** | `Get/Put/DeleteBucketTagging` up to 50 tags, `Get/Put/DeleteBucketLifecycleConfiguration` up to 1,000 rules with dynamic `x-amz-expiration` header |
| **Ownership & ACLs** | `Get/Put/DeleteBucketOwnershipControls` defaulting to `BucketOwnerEnforced`, `Get/PutBucketAcl`, `Get/PutObjectAcl`; rejects non-private ACLs with 400 |

### Object and multipart operations

| Capability | Operations & notes |
| :--- | :--- |
| **Core CRUD** | `PutObject`, `GetObject`, `HeadObject`, `DeleteObject`, `DeleteObjects` batch XML with version ID and governance bypass, `CopyObject` |
| **Multipart** | `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload` with bounded idempotent retries, `AbortMultipartUpload`, `ListParts`, `ListMultipartUploads` |
| **Part & attribute reads** | Completed-object `GET`/`HEAD ?partNumber=N` returning 206 Partial Content, `GetObjectAttributes` with paginated `ObjectParts` |
| **Flexible checksums** | `Content-MD5` plus `CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME` in composite and zero-copy full-object modes, including `aws-chunked` trailers |
| **Encryption** | SSE-S3 and zero-persistence SSE-C across CAS and memory, including encrypted multipart uploads and transparent re-encryption on copy |
| **Object Lock** | `Get/PutObjectRetention`, `Get/PutObjectLegalHold`, write-time lock headers, Compliance and Governance enforcement, SigV4-signed governance bypass, integrity checks |
| **Tagging & headers** | `Get/Put/DeleteObjectTagging` up to 10 tags, persisted `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`, redirects, and `response-*` overrides |
| **Ranges & conditionals** | HTTP `Range` 206/416, `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` |
| **Auth & browser POST** | SigV4 header auth, SigV4 presigned URLs, streaming SigV4 browser `POST /{bucket}` multipart policy uploads |
| **Atomic rename** | Extended `PUT /{bucket}/{dstKey}?renameObject` with literal same-bucket `x-amz-rename-source` on unversioned buckets with zero bytes copied |

### Closed subresource allowlist

To prevent an unimplemented query parameter from falling through to a destructive bucket or object operation—for example, `DELETE /{bucket}?replication` deleting the bucket—SnowyS3 enforces a strict subresource allowlist. Any other query subresource returns 501 NotImplemented immediately:

<!-- BEGIN GENERATED: s3-subresources -->
```text
acl, attributes, cors, delete, encryption, legal-hold, lifecycle,
list-type, location, notification, object-lock, ownershipControls,
partNumber, policy, policyStatus, publicAccessBlock, renameObject,
retention, tagging, uploadId, uploads, versioning, versions, website
```
<!-- END GENERATED: s3-subresources -->

Non-subresource query parameters—including `versionId`, listing pagination parameters, `response-*` overrides, `x-id`, and `x-amz-*` signing parameters—are allowed separately alongside these subresources.

### Browser security headers

Every S3 REST response—path-style and virtual-hosted `<bucket>.<s3-domain>`, including object reads, listings, `OPTIONS` preflight, `304`, and XML errors—emits `X-Content-Type-Options: nosniff`. Every S3 REST `GetObject` and `HeadObject` response (`200` and `206`) also emits `Content-Security-Policy: sandbox` without altering stored `Content-Type` or `Content-Disposition` headers or `response-*` query overrides, and without adding `Cross-Origin-Resource-Policy: same-origin` so cross-origin media embeds (`<img>`, `<video>`, `<audio>`) and CORS `fetch()` clients remain unaffected.

Because direct browser navigation to a raw S3 REST object URL runs inside a sandboxed opaque origin, inline scripts in HTML or SVG and Chromium's built-in PDF viewer are blocked. Use [Static Websites](../../guides/static-websites/) (`--website-domain` or `--website-custom-domains`), which serve from isolated origins without `Content-Security-Policy: sandbox`, whenever browsers need interactive HTML, JavaScript, or direct native PDF rendering.

---

## Automated conformance and fuzzing

S3 behavior is verified continuously across four test layers:

- **Tigris S3 API Compatibility Suite:** Runs on every PR against dev-mode CAS and enforces a committed monotonic pass-list ratchet.
- **Litestream replication and restore E2E suite:** Runs on every PR via `mise run conformance:litestream`, replicating a persistent server—covering encrypted versioned CAS, filetree, and `vectors.sqlite`—via Litestream v0.5+ to a second SnowyS3 node and verifying LTX compaction, clean shutdown under WAL locks, drift recovery through `snowy restore`, TXID point-in-time rollback, and lazy vector database pickup.
- **Ceph s3-tests:** Runs weekly and on demand against pinned upstream `ceph/s3-tests` for both CAS and filetree, using a committed exclusion manifest for documented non-goals and failing on any unexcluded regression.
- **Go native fuzzing:** Committed fuzz targets cover path safety, SigV4, `aws-chunked`, browser POST policies, HTTP ranges, copy and rename headers, S3 XML parsers, encryption headers, `GetObjectAttributes`, `ListBuckets` tokens, and trusted proxies.

### Tigris S3 API compatibility matrix

<!-- BEGIN GENERATED: s3-tigris-matrix -->
SnowyS3 ratchets **98** verified S3 API operations in `tests/conformance/tigris_passlist.txt`:

| Category | Verified operations | Count |
| :--- | :--- | ---: |
| **Buckets** | `CreateBucket`, `DeleteBucket`, `GetBucketLocation`, `HeadBucket`, `HeadBucket_NoSuchBucket`, `ListBuckets` | 6 |
| **Listing** | `ListObjects`, `ListObjectsV2`, `ListObjectsV2_Delimiter`, `ListObjectsV2_Pagination`, `ListObjectsV2_StartAfter` | 5 |
| **Objects** | `CopyObject`, `CopyObject_IfMatch`, `CopyObject_MetadataDirective`, `DeleteObject`, `DeleteObjects`, `DeleteObjects_Quiet`, `GetObject`, `GetObject_IfMatch`, `GetObject_IfModifiedSince`, `GetObject_IfNoneMatch`, `GetObject_IfUnmodifiedSince`, `GetObject_NoSuchKey`, `GetObject_Range`, `HeadObject`, `PutObject`, `PutObject_BadChecksumSHA256`, `PutObject_ChecksumSHA256`, `PutObject_IfMatch`, `PutObject_IfNoneMatch`, `PutObject_Metadata`, `RenameObject`, `RenameObject_IfNoneMatch`, `RenameObject_SourceIsLiteralKey` | 23 |
| **Multipart uploads** | `AbortMultipartUpload`, `CompleteMultipartUpload`, `CompleteMultipartUpload_InvalidPartOrder`, `CopyObject_MultipartSource`, `CreateMultipartUpload`, `ListMultipartUploads`, `ListParts`, `UploadPart`, `UploadPartCopy` | 9 |
| **Presigned URLs** | `PresignDeleteObject`, `PresignGetObject`, `PresignHeadObject`, `PresignPostObject`, `PresignPutObject`, `PresignUploadPart` | 6 |
| **Versioning and Object Lock** | `DeleteObject_BypassGovernance`, `DeleteObject_LegalHold`, `DeleteObject_LockedVersion`, `DeleteObject_VersionId`, `DeleteObjects_LockedVersion`, `GetBucketVersioning`, `GetObjectLockConfiguration`, `GetObjectLockConfiguration_NotConfigured`, `GetObject_VersionId`, `HeadObject_VersionId`, `ListObjectVersions`, `PutBucketVersioning`, `PutBucketVersioning_Idempotent`, `PutObjectLegalHold`, `PutObjectLockConfiguration_DefaultRetention`, `PutObjectRetention`, `PutObjectRetention_NoLockBucket`, `PutObjectRetention_PastDate`, `PutObjectRetention_ShortenNeedsBypass`, `PutObject_LockHeaders`, `PutObject_Versioned` | 21 |
| **Encryption** | `DeleteBucketEncryption`, `GetBucketEncryption`, `PutBucketEncryption`, `PutObject_SSE_S3` | 4 |
| **Tagging** | `DeleteBucketTagging`, `DeleteObjectTagging`, `DeleteObjectTagging_VersionId`, `GetBucketTagging`, `GetObjectTagging`, `GetObjectTagging_VersionId`, `PutBucketTagging`, `PutObjectTagging`, `PutObjectTagging_VersionId` | 9 |
| **Lifecycle** | `DeleteBucketLifecycle`, `GetBucketLifecycle`, `PutBucketLifecycle` | 3 |
| **Access control, CORS, and ownership** | `DeleteBucketCors`, `DeleteBucketOwnershipControls`, `GetBucketAcl`, `GetBucketCors`, `GetBucketOwnershipControls`, `GetObjectAcl`, `PutBucketAcl`, `PutBucketCors`, `PutBucketOwnershipControls`, `PutObjectAcl` | 10 |
| **Event notifications** | `GetBucketNotificationConfiguration`, `PutBucketNotificationConfiguration` | 2 |
<!-- END GENERATED: s3-tigris-matrix -->

---

## Documented non-goals

The following AWS S3 features are intentionally out of scope:

- **Versioning, Object Lock, and encryption on filetree buckets:** Rejected with 400 InvalidBucketState to keep filetree directories plain and directly readable on disk; use CAS or memory instead.
- **KMS and external HSM or Vault Transit:** `aws:kms` and `aws:kms:dsse` return 501 NotImplemented; use SSE-S3 or SSE-C.
- **Convergent encryption:** Encrypted blobs are never deduplicated, preventing plaintext confirmation or cross-tenant equality leaks.
- **MFA Delete:** Disabled MFA Delete is accepted; enabling it returns 501 NotImplemented.
- **Multi-grantee ACLs:** Enforces `BucketOwnerEnforced`.
- **Storage-class transitions and Glacier tiers:** Lifecycle transition rules return 501 NotImplemented.
- **Replication, S3 Select, Torrent, Request Payment, and Transfer Acceleration:** Return 501 NotImplemented.
- **SQS, Lambda, and EventBridge notification targets:** Return 400 InvalidArgument; use `<TopicConfiguration>` with `arn:snowy:webhook::<name>`.
- **Full AWS IAM Policy JSON:** Replaced by SnowyS3's simpler bucket grants and prefix-scoped S3 keys.
- **Multi-node clustering:** SnowyS3 is single-node by design.
- **SPA Admin Web UI:** `/snowy` serves a minimal static HTML landing page; all management happens through `snowy` and `/snowy/api/v1/*`.

### Ceph s3-tests exclusion manifest

<!-- BEGIN GENERATED: s3-non-goals -->
Synced from `tests/conformance/ceph_s3_tests_exclusions.txt` (pinned `ceph/s3-tests` commit `5b3987116eca`, **116** active exclusion patterns across **11** categories):

| Exclusion category | Scope and rationale | Patterns |
| :--- | :--- | ---: |
| **MFA Delete (Object Versioning itself is SUPPORTED on cas)** | Object Versioning (PutBucketVersioning Enabled/Suspended, including MFADelete=Disabled, ?versions, ?versionId=, delete markers, versioned copy/multipart/delete) is active on cas (and deselected on unversioned filetree by `snowy_conformance ceph`). MFA Delete (MFADelete=Enabled) remains out of scope (501 NotImplemented). | 2 |
| **Legacy Multi-Grantee ACLs & Canned Public/Grant ACLs** | SnowyS3 enforces BucketOwnerEnforced (private canned ACL only); cross-account ACL grants, public-read/write canned ACLs, and x-amz-grant-* headers are rejected by design. | 15 |
| **Full IAM Bucket Policies, STS & IAM Management APIs** | PutBucketPolicy strictly maps anonymous read-only policies (AccessDownload / AccessPublic); Deny, Condition, NotPrincipal/NotAction, user ARNs, write policies, key-prefix policies, IAM, and STS are out of scope. Bucket Public Access Block (?publicAccessBlock: Put/Get/DeletePublicAccessBlock, BlockPublicPolicy, RestrictPublicBuckets) is SUPPORTED and active across both cas and filetree (test_get_undefined_public_block, test_put_public_block, test_block_public_policy, test_block_public_restrict_public_buckets, test_put_get_delete_public_block). Excluded: policy_status: upstream Ceph RGW tests assert 200 IsPublic=false with no bucket policy (AWS S3 & SnowyS3 return 404 NoSuchBucketPolicy) or rely on public ACLs / s3:ListBucket-only policies / Condition / IAM principal ARNs. test_get_public_block_deny_bucket_policy: requires Effect=Deny bucket policy. test_block_public_policy_with_principal: requires IAM principal ARN policy. | 14 |
| **Bucket Lifecycle Transitions & RGW Debug-Interval Execution** | Bucket Lifecycle Configuration CRUD, validation, and dynamic `x-amz-expiration` response headers (?lifecycle: Expiration, NoncurrentVersionExpiration, ExpiredObjectDeleteMarker, AbortIncompleteMultipartUpload, prefix/tag/size filters, and per-request `x-amz-expiration` headers across Put/Head/Get/Copy/CompleteMultipartUpload/POST) are SUPPORTED and active across both cas and filetree. Excluded: transition: storage-class transitions (501 NotImplemented by design). RGW debug-interval lifecycle execution tests: upstream Ceph s3-tests sleep expecting Ceph RGW's `rgw_lc_debug_interval` (1 lifecycle day == 10s) to trigger server-side expiration during the test; SnowyS3 lifecycle execution is verified via deterministic time-travel integration tests instead. test_lifecycle_get / test_lifecycle_get_no_id: assert legacy S3 v1 top-level `<Prefix>` in GetBucketLifecycleConfiguration XML whereas SnowyS3 normalizes rules to canonical S3 v2 `<Filter><Prefix>`. | 16 |
| **Server-Side Encryption: SSE-KMS (SSE-S3, SSE-C & ?encryption are SUPPORTED on cas)** | SSE-S3 (AES256), SSE-C (customer-provided AES-256 keys), and Bucket Default Encryption (?encryption) are active on cas (and automatically excluded on filetree by `snowy_conformance ceph` because filetree rejects SSE with 400 InvalidBucketState). SSE-KMS (aws:kms / aws:kms:dsse) remains out of scope (501 NotImplemented). | 2 |
| **Logging (?logging), RGW PubSub Notifications & Replication (?replication)** | Logging and replication are not in the closed subresource allowlist (501 NotImplemented). Standard S3 ?notification (&lt;TopicConfiguration&gt;) is supported across cas/filetree/memory and ratcheted in Tigris; upstream Ceph s3-tests pubsub/topic/notification tests target Ceph RGW pubsub extensions. | 5 |
| **Glacier/Restore, Storage Classes, Tiering, Analytics & ACL Ownership Modes** | Storage class transitions, Glacier restore, inventory, analytics, metrics, accelerate, and requestPayment are out of scope (501 NotImplemented). Put/Get/DeleteBucketOwnershipControls is SUPPORTED for BucketOwnerEnforced (new buckets default to BucketOwnerEnforced per post-2023 AWS S3; test_bucket_create_delete_bucket_ownership stays active across cas/filetree). Excluded: test_create_bucket_no_ownership_controls: asserts pre-2023 AWS 404 default. test_put_bucket_ownership_bucket_owner_enforced: requires public-read ACL. test_put_bucket_ownership_bucket_owner_preferred / object_writer: ACL modes return 501 NotImplemented by design. | 19 |
| **S3 Select, BitTorrent, Append & Directory Buckets** | Not in the closed subresource allowlist (returns 501 NotImplemented). (GetObjectAttributes / ?attributes is supported and active in v0.3.0.) | 5 |
| **Legacy SigV2 Authentication & Virtual-Hosted Subdomain DNS Tests** | SnowyS3 requires AWS Signature Version 4 (no SigV2), and CI runs path-style against 127.0.0.1 without wildcard DNS records. | 9 |
| **Ceph RGW-Specific Extensions & Vendor-Only Tests** | Tests targeting Ceph RADOS Gateway internals (Swift, tenants, Lua, multi-site, resharding, RGW rate limits, deduplication). | 9 |
| **Documented Upstream Suite, Botocore & Go net/http Behavioral Differences** | Covers 8 itemized per-test behavioral differences documented in the exclusion manifest. | 20 |
<!-- END GENERATED: s3-non-goals -->
