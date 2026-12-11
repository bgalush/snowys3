# Auth S3 Credentials Specification

## Purpose

Defines user-owned S3 SigV4 credentials, STS/encryption-ready secret seams, structured capability grants (`read`, `write`, `delete`, `list`, `manage`) with key-prefix scoping, filtered bucket listing, and anonymous bucket access controls.

## Requirements

### Requirement: User-Owned S3 Credentials with STS and Encryption Seams
Every S3 credential SHALL belong to a `users` principal (`user_id`), enforce per-user unique key names (`409 Conflict`), expose owning `username` on Control-Plane responses, default `GET /snowy/api/v1/keys` to caller keys unless `?user=` or `?all=true` (admin/auditor) is passed, resolve `/keys/{key}` by `access_key_id` then per-user `name` (`?user=`), store secrets via `encv1:` or `plain:`, and verify `X-Amz-Security-Token` in constant time.

#### Scenario: Expired S3 credential rejected
- **WHEN** an S3 request authenticates via SigV4 or presigned URL using a credential whose `expires_at` is in the past
- **THEN** the system rejects the request with `403 AccessDenied` (`ExpiredToken` while row exists, `InvalidAccessKeyId` after reaping) and background cleanup reaps expired rows

#### Scenario: Temporary session credential verifies X-Amz-Security-Token
- **WHEN** a credential row has a non-null `session_token` (stored as `encv1:` when keyed, or `plain:` / legacy unprefixed plaintext) and an S3 client signs a header or presigned URL request
- **THEN** SigV4 verification decodes `session_token`, succeeds only when `X-Amz-Security-Token` matches in constant time, zeroes transient plaintext bytes, and fails closed if an `encv1:` token lacks a persistent key

#### Scenario: Duplicate S3 key name rejected with 409 Conflict
- **WHEN** an authorized caller calls `POST /snowy/api/v1/keys` or `PATCH /snowy/api/v1/keys/{key}` with a key `name` already owned by the same user
- **THEN** the Control Plane rejects the request with `409 Conflict`

#### Scenario: Control-Plane key listing defaults to caller keys and supports lookup by name or access key ID
- **WHEN** an `admin` creates S3 keys for both `admin` and `alice`, then calls `GET /snowy/api/v1/keys`, `GET /snowy/api/v1/keys?all=true`, `GET /snowy/api/v1/keys?user=alice`, and `GET /snowy/api/v1/keys/alice-key?user=alice`
- **THEN** bare `GET /keys` returns only `admin`'s own keys, `?all=true` returns keys across all users with each item's `username`, `?user=alice` returns only `alice`'s keys, and `GET /keys/alice-key?user=alice` resolves `alice`'s key by name while still supporting lookup by `access_key_id`

### Requirement: Fail-Closed Encrypted S3 Secret Storage
When `--master-key` is persistent, both `secret_access_key` and non-null `session_token` SHALL be encrypted at rest (`encv1:`) using distinct HKDF-SHA256 subkeys and row-bound AAD `(user_id, access_key_id)`; without a persistent key, new values use `plain:` and decoding `encv1:` MUST fail closed. Key rotation MUST upgrade legacy `plain:` (and legacy unprefixed `session_token`) rows to `encv1:`.

#### Scenario: Persistent secret key encrypts S3 secrets with encv1 and fails closed if missing
- **WHEN** the server runs with a persistent `--master-key` and stores an S3 credential (including any `session_token`), and is later restarted without `--master-key`
- **THEN** both `secret_access_key` and `session_token` use `encv1:` bound to distinct HKDF subkeys and `(user_id, access_key_id)` AAD, cross-field swapping fails authentication, and decoding either `encv1:` field without a persistent `--master-key` fails closed rather than attempting decryption with an ephemeral key

#### Scenario: Unkeyed or dev mode stores plain-prefixed S3 secrets
- **WHEN** the server runs in `--dev` mode or without a persistent `--master-key` and stores an S3 credential
- **THEN** `secret_access_key` (and any non-null `session_token`) uses the `plain:<value>` format prefix and remains readable by the SigV4 decoder

#### Scenario: Key rotation upgrades legacy plain S3 credentials and session tokens to encv1
- **WHEN** an operator adds a persistent `--master-key` to a database containing legacy `plain:` `secret_access_key` rows and `plain:` or bare unprefixed `session_token` rows and runs key rotation (`POST /snowy/api/v1/encryption/rotate` or `snowy encryption rotate --offline`)
- **THEN** all legacy `plain:` `secret_access_key` rows and `plain:`/bare `session_token` rows are upgraded in-place to `encv1:` under the current persistent key and remain valid for SigV4 authentication without `--previous-master-keys`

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
Each bucket SHALL have an `anonymous_access` mode (`private`, `download`, or `public`), a `Get/Put/DeleteBucketPolicy` adapter, per-bucket structured `storage.CORSRule` arrays (serialized as typed JSON arrays on Control-Plane responses, never `null` or JSON strings), and `BucketOwnerEnforced` (`PutBucketAcl`/`PutObjectAcl` rejects non-`private` ACLs with `400 AccessControlListNotSupported`).

#### Scenario: Invalid signature never falls back to anonymous access
- **WHEN** a client sends a malformed or wrong SigV4 `Authorization` header to a `public` bucket
- **THEN** the system rejects the request with `403 SignatureDoesNotMatch` / `InvalidAccessKeyId` rather than treating the caller as anonymous

#### Scenario: Unsigned request behavior on missing versus private buckets
- **WHEN** an unsigned client sends `GET /nonexistent/file` versus `GET /private-bucket/file`
- **THEN** the missing bucket returns `404 NoSuchBucket`, the existing `private` bucket returns `403 AccessDenied`, and unsigned `GET /` (`ListBuckets`) returns `403 AccessDenied`

### Requirement: Strict BucketPolicy Adapter Validation
`PutBucketPolicy` MUST accept only `Principal: "*"` read/list policies mapping cleanly to `download` (`GetObject`) or `public` (`GetObject` + `ListBucket` + optional `GetBucketLocation`) and MUST reject unsupported statements (`PutObject`, `Deny`, `Condition`, specific ARNs, or key prefixes) with `400 MalformedPolicy` without silent downgrades.

#### Scenario: Unsupported bucket policy rejected without silent downgrade
- **WHEN** an authorized caller calls `PutBucketPolicy` with a `PutObject` action, `Condition` block, or specific user ARN
- **THEN** the server rejects the policy with `400 MalformedPolicy` and leaves `anonymous_access` unchanged

### Requirement: S3 Operation-to-Capability Matrix
Capability evaluation MUST intersect `owner_s3_access` with `credential_grants`: `CopyObject`/`UploadPartCopy` require `read` on source and `write` on destination; `RenameObject` requires `delete` on source and `write` on destination; `ListBuckets` includes buckets with any effective action; `ListObjectsV2` requires a matching `list` `key_prefix`; and `DeleteObjects` evaluates `delete` per key with partial-failure XML.

#### Scenario: RenameObject requires both delete and write capabilities
- **WHEN** a credential holding `write` (without `delete`) on bucket `data` calls `PUT /data/dst?renameObject` with `x-amz-rename-source: src`
- **THEN** the server rejects the request with `403 AccessDenied`

### Requirement: Unauthenticated CORS Preflight Evaluation
Unauthenticated `OPTIONS` preflight requests carrying `Origin` and `Access-Control-Request-Method` MUST evaluate the target bucket's CORS configuration directly without requiring SigV4 authentication, returning `403 Forbidden` if the bucket is missing, has no CORS rules, or rejects the origin/method.

#### Scenario: Browser CORS preflight succeeds without SigV4 on private bucket with CORS rules
- **WHEN** a browser sends an unsigned `OPTIONS /private-bucket/object.bin` with allowed `Origin` and `Access-Control-Request-Method: PUT`
- **THEN** the server returns `200 OK` with `Access-Control-Allow-Origin` and `Access-Control-Allow-Methods` headers
