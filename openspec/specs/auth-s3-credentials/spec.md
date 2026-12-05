# Auth S3 Credentials Specification

## Purpose

Defines user-owned S3 SigV4 credentials, STS/encryption-ready secret seams, structured capability grants (`read`, `write`, `delete`, `list`, `manage`) with key-prefix scoping, filtered bucket listing, and anonymous bucket access controls.

## Requirements

### Requirement: User-Owned S3 Credentials with STS and Encryption Seams
Every S3 credential SHALL belong to a `users` principal (`user_id`), store its secret with an explicit format prefix (`plain:<secret>` in v1 for post-1.0 encryption compatibility), support optional `expires_at` and `default_bucket_type`, and verify `X-Amz-Security-Token` when `session_token` is populated on the credential.

#### Scenario: Expired S3 credential rejected
- **WHEN** an S3 request authenticates via SigV4 or presigned URL using a credential whose `expires_at` is in the past
- **THEN** the system rejects the request with `403 AccessDenied` (`ExpiredToken` / `InvalidAccessKeyId`) and background cleanup reaps expired rows

#### Scenario: Temporary session credential verifies X-Amz-Security-Token
- **WHEN** a credential row has a non-null `session_token` and an S3 client signs a request
- **THEN** SigV4 verification succeeds only when `X-Amz-Security-Token` matches `session_token` in constant time

### Requirement: Structured Capability Grants Bounded by Owner Access
An S3 credential SHALL either `inherit` its owning principal's S3 permissions or specify one or more capability grants `{ bucket: "*" | <bucket_name>, key_prefix: <optional>, actions: subset of [read, write, delete, list, manage] }`. Effective access MUST always equal `owner_s3_access ∩ credential_grants`—a credential MUST NEVER widen its owner's permissions.

#### Scenario: Prefix-scoped Restic backup credential allows lock deletion only
- **WHEN** a credential has grant `{ bucket: "backups", key_prefix: "", actions: [read, write, list] }` and grant `{ bucket: "backups", key_prefix: "locks/", actions: [delete] }`
- **THEN** the credential can upload/overwrite objects anywhere in `backups` and delete keys under `locks/*`, while `DeleteObject` on `snapshots/snap1` is rejected with `403 AccessDenied`

#### Scenario: Standard S3 write allows create and overwrite without delete
- **WHEN** a credential granted `write` (without `delete`) uploads a key via `PutObject` and retries or updates the same key
- **THEN** both the initial write and the overwrite succeed, while `DeleteObject` and `DeleteObjects` return `403 AccessDenied`

#### Scenario: Prefix-scoped ListObjects requires matching prefix
- **WHEN** a credential only has `list` permission under `key_prefix = "team-a/"` on bucket `shared`
- **THEN** `ListObjectsV2` with `prefix=team-a/` (or `prefix=team-a/2026/`) succeeds, whereas `ListObjectsV2` with an empty or non-matching `prefix` returns `403 AccessDenied`

### Requirement: Filtered ListBuckets for Scoped Credentials
On S3 `ListBuckets` (`GET /`), an authenticated S3 credential SHALL receive `200 OK` containing only the buckets for which that credential has effective S3 access, rather than failing with `403 AccessDenied` when restricted to specific buckets.

#### Scenario: Single-bucket credential lists root endpoint
- **WHEN** a credential scoped exclusively to bucket `photos` calls `GET /` (`ListBuckets`)
- **THEN** the response succeeds with `200 OK` and lists `photos` while omitting all other buckets on the server

### Requirement: Anonymous Bucket Access and BucketOwnerEnforced ACLs
Each bucket SHALL have an `anonymous_access` mode—`private` (default), `download` (unsigned `GetObject`/`HeadObject`), or `public` (`download` plus `ListObjects`/`HeadBucket`/`GetBucketLocation`)—with a restricted `Get/Put/DeleteBucketPolicy` adapter for `Principal: "*"` read/list policies, per-bucket CORS rules, and `BucketOwnerEnforced` ownership (no multi-grantee XML ACLs).

#### Scenario: Invalid signature never falls back to anonymous access
- **WHEN** a client sends a malformed or wrong SigV4 `Authorization` header to a `public` bucket
- **THEN** the system rejects the request with `403 SignatureDoesNotMatch` / `InvalidAccessKeyId` rather than treating the caller as anonymous

#### Scenario: Unsigned request behavior on missing versus private buckets
- **WHEN** an unsigned client sends `GET /nonexistent/file` versus `GET /private-bucket/file`
- **THEN** the missing bucket returns `404 NoSuchBucket`, the existing `private` bucket returns `403 AccessDenied`, and unsigned `GET /` (`ListBuckets`) returns `403 AccessDenied`
