# Bucket Public Access Block (`?publicAccessBlock`) & Policy Status (`?policyStatus`) Security Boundaries

Status: Accepted

Related: [S3 Protocol](../../openspec/specs/s3-protocol/spec.md), [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [CLI and Config](../../openspec/specs/cli-and-config/spec.md), [Bucket Public Access Block Archive](../../openspec/changes/archive/2026-12-08-bucket-public-access-block/proposal.md)

## Problem Statement

Self-hosted S3 deployments and modern S3 SDKs/tools (such as Terraform, AWS SDKs, and backup agents) rely on S3 Bucket Public Access Block (`?publicAccessBlock`) and Bucket Policy Status (`?policyStatus`) as defense-in-depth guardrails against accidental anonymous bucket exposure. Introducing Public Access Block into SnowyS3 requires reconciling four security and compatibility boundaries:

1. **Backwards Compatibility & Conformance vs. Secure-by-Default Deployments:** AWS S3 switched new buckets to enable Public Access Block by default in 2023, whereas existing SnowyS3 installations, Control-Plane bucket creation workflows (`snowy bucket create --access public`), and Ceph `s3-tests` expect newly created buckets to start with no Public Access Block configuration (`404 NoSuchPublicAccessBlockConfiguration`) unless configured.
2. **S3 vs. Control-Plane Policy Enforcement:** SnowyS3 allows modifying `anonymous_access` through both S3 `PutBucketPolicy` and Control-Plane `POST/PATCH /snowy/api/v1/buckets`. Enforcing `BlockPublicPolicy` only at the S3 HTTP layer would leave a privilege-bypass path through the Control Plane or concurrent writer races.
3. **Anonymous Override Semantics vs. Authenticated Access (`RestrictPublicBuckets`):** Enabling `RestrictPublicBuckets` on an already-public bucket must instantaneously deny all anonymous S3 operations (and future anonymous static website requests) without disrupting authenticated bucket owners, `admin`s, or collaborators holding explicit `bucket_grants`, and without mutating the underlying `anonymous_access` policy state.
4. **Delegation Boundary & `GetBucketPolicyStatus` Semantics:** Collaborators holding a `manage` grant can edit CORS/bucket policies, whereas security guardrails like Public Access Block must remain strictly under `admin` and bucket owner control (`owner_id`), matching bucket encryption, Object Lock, and `bucket_grants` boundaries. Meanwhile, `GetBucketPolicyStatus` must remain faithful to AWS S3 (`404 NoSuchBucketPolicy` when private, `IsPublic=true` whenever the bucket's policy itself grants anonymous access) rather than mutating based on `RestrictPublicBuckets`.

## Context

- SnowyS3 enforces `BucketOwnerEnforced` across all buckets (rejecting non-`private` canned ACLs and `x-amz-grant-*` headers with `400 AccessControlListNotSupported`), so public access is controlled solely through `buckets.anonymous_access` (`private` | `download` | `public`).
- Every anonymous S3 data-plane request flows through a single authorization chokepoint: `s3auth.AuthorizeAnonymous(bucket, opAnonymousLevel)`.
- Unlike Object Versioning, Object Lock, and Server-Side Encryption (which are `cas`/`memory`-only to keep `filetree` buckets plain POSIX), Public Access Block is purely bucket-level access control metadata stored on the `buckets` table and applies uniformly across `cas`, `filetree`, and `memory` buckets.
- Account-level S3 Control (`s3control`) Public Access Block APIs and full IAM JSON policies (`Deny`, `Condition`, specific IAM principal ARNs) remain out of scope for SnowyS3's single-node RBAC architecture.

## Options Considered

1. **Enable all four Public Access Block flags unconditionally on every new bucket (no opt-in flag):** Rejected because it breaks backwards compatibility for existing scripts (`snowy bucket create --access public`) and breaks upstream S3 conformance expectations unless tests explicitly call `DeletePublicAccessBlock` first.
2. **Enforce `BlockPublicPolicy` only in S3 `handlePutBucketPolicy`:** Rejected because callers could still flip `anonymous_access` to `download`/`public` via Control-Plane `PATCH /snowy/api/v1/buckets/{bucket}` or race with concurrent `PutPublicAccessBlock` writes.
3. **Mutate `buckets.anonymous_access` to `private` when `RestrictPublicBuckets` is enabled:** Rejected because AWS S3 treats Public Access Block as an overlay guardrail; disabling `RestrictPublicBuckets` must restore the pre-existing bucket policy without forcing operators to recreate policies, and `GetBucketPolicyStatus` must continue reporting the policy's own public status.
4. **Return `200 OK` `<IsPublic>false</IsPublic>` for `GetBucketPolicyStatus` on private buckets (Ceph RGW behavior):** Rejected in favor of AWS S3's canonical `404 NoSuchBucketPolicy` when no bucket policy is attached (`anonymous_access == private`), keeping `GetBucketPolicy` and `GetBucketPolicyStatus` strictly consistent.
5. **Unset default with opt-in `--default-block-public-access`, atomic storage-level `BlockPublicPolicy` enforcement, chokepoint `RestrictPublicBuckets` in `s3auth.AuthorizeAnonymous`, and `admin`/owner RBAC:** Balances backwards compatibility, zero-bypass security across S3 and Control Plane, clean `cas`/`filetree`/`memory` parity, and strict AWS S3 wire semantics.

## Decision

SnowyS3 adopts the following Bucket Public Access Block and Policy Status boundaries:

1. **Additive Persistence Across All Storage Kinds (`cas`, `filetree`, `memory`):**
   - Migration `0008` adds `buckets.public_access_block_config TEXT NOT NULL DEFAULT ''`. Empty string (`""`) represents unset (`nil` in Go, `404 NoSuchPublicAccessBlockConfiguration` on S3, `404` on Control Plane); non-empty rows store compact JSON with `block_public_acls`, `ignore_public_acls`, `block_public_policy`, and `restrict_public_buckets`.
   - All three storage backends (`cas`, `filetree`, and `memory`) persist and honor Public Access Block uniformly.
2. **Unset by Default with Opt-In Server-Wide Secure Default:**
   - Newly created buckets default to unset Public Access Block (`public_access_block_config = ''`).
   - `snowy serve --default-block-public-access` (`SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`, default `false`) atomically persists all four flags as `true` on every newly created bucket across both S3 `CreateBucket` and Control-Plane `POST /snowy/api/v1/buckets` (rejecting Control-Plane creation requests with `anonymous_access` `download` or `public` with `403 Forbidden`).
3. **Defense-in-Depth Enforcement Across S3, Control Plane, and Storage Transactions:**
   - **`BlockPublicPolicy`:** Enforced in S3 `PutBucketPolicy` (`403 AccessDenied`), Control-Plane `POST/PATCH /snowy/api/v1/buckets` (`403 Forbidden`), AND atomically inside every storage backend's `CreateBucket` / `UpdateBucket` write transaction (`storage.ErrPublicPolicyBlocked`) so concurrent mutations cannot bypass the check.
   - **`RestrictPublicBuckets`:** Enforced centrally inside `s3auth.AuthorizeAnonymous`, immediately denying every anonymous S3 operation (`GetObject`, `HeadObject`, `GetObjectAttributes`, `ListObjects`, `ListObjectsV2`, `HeadBucket`, `GetBucketLocation`, and future static website serving) with `403 AccessDenied` while leaving authenticated `admin`, owner, and explicitly granted collaborator requests unaffected.
   - **`BlockPublicAcls` / `IgnorePublicAcls`:** Persisted and returned faithfully across S3 XML and Control-Plane JSON while `BucketOwnerEnforced` continues rejecting all non-`private` ACLs.
4. **Strict RBAC, Audit & AWS-Aligned Policy Status:**
   - S3 `?publicAccessBlock` (`Get`/`Put`/`DeletePublicAccessBlock`) and `?policyStatus` (`GetBucketPolicyStatus`) require `admin` or bucket owner (`s3auth.CanManageBucketConfig`), denying anonymous callers and delegated collaborators (even with `manage`) with `403 AccessDenied`.
   - Control-Plane `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/public-access-block` grants `admin` and bucket owner full CRUD and `auditor` read-only `GET`, with OpenAPI 3.1 parity, `control`-category audit events (including fail-closed `strict` mode `503`), and bounded Prometheus `S3Op*` metrics.
   - `GetBucketPolicyStatus` returns `404 NoSuchBucketPolicy` when `anonymous_access == private` and `200 OK` `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>` when `anonymous_access` is `download` or `public`.

## Consequences

- **Zero-Bypass Guardrails:** Operators can lock down individual buckets—or every newly created bucket server-wide via `--default-block-public-access`—knowing neither S3 `PutBucketPolicy` nor Control-Plane `PATCH` can expose a guarded bucket, and toggling `RestrictPublicBuckets` cuts off anonymous traffic immediately across all backends.
- **Clean Conformance Ratchet:** Un-excludes five bucket Public Access Block tests in Ceph `s3-tests` across both `cas` and `filetree`, while keeping Ceph RGW's non-AWS `policy_status` tests and out-of-scope IAM/ACL/account tests explicitly documented in `tests/conformance/ceph_s3_tests_exclusions.txt`.
- **Reusable Foundation for Static Website Hosting:** Enforcing `RestrictPublicBuckets` inside `s3auth.AuthorizeAnonymous` guarantees that future anonymous HTTP serving planes (such as Static Website Hosting) inherit Public Access Block enforcement automatically.
