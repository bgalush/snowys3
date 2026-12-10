## MODIFIED Requirements

### Requirement: User-Owned S3 Credentials with STS and Encryption Seams
Every S3 credential SHALL belong to a `users` principal (`user_id`), enforce per-user unique key names (`409 Conflict` on duplicate create/rename), store secrets and non-null `session_token` via `encv1:` (persistent `--secret-key`) or `plain:` (`--dev`/unkeyed, failing closed if `encv1:` lacks a persistent key), support `expires_at` and `default_bucket_type`, and verify `X-Amz-Security-Token` in constant time when set.

#### Scenario: Expired S3 credential rejected
- **WHEN** an S3 request authenticates via SigV4 or presigned URL using a credential whose `expires_at` is in the past
- **THEN** the system rejects the request with `403 AccessDenied` (`ExpiredToken` while row exists, `InvalidAccessKeyId` after reaping) and background cleanup reaps expired rows

#### Scenario: Temporary session credential verifies X-Amz-Security-Token
- **WHEN** a credential row has a non-null `session_token` (stored as `encv1:` when keyed, or `plain:` / legacy unprefixed plaintext) and an S3 client signs a header or presigned URL request
- **THEN** SigV4 verification decodes `session_token`, succeeds only when `X-Amz-Security-Token` matches in constant time, zeroes transient plaintext bytes, and fails closed if an `encv1:` token lacks a persistent key

#### Scenario: Duplicate S3 key name rejected with 409 Conflict
- **WHEN** an authorized caller calls `POST /snowy/api/v1/keys` or `PATCH /snowy/api/v1/keys/{key}` with a key `name` already owned by the same user
- **THEN** the Control Plane rejects the request with `409 Conflict`

### Requirement: Anonymous Bucket Access and BucketOwnerEnforced ACLs
Each bucket SHALL have an `anonymous_access` mode (`private`, `download`, or `public`), a `Get/Put/DeleteBucketPolicy` adapter, per-bucket structured `storage.CORSRule` arrays (serialized as typed JSON arrays on Control-Plane responses, never `null` or JSON strings), and `BucketOwnerEnforced` (`PutBucketAcl`/`PutObjectAcl` rejects non-`private` ACLs with `400 AccessControlListNotSupported`).

#### Scenario: Invalid signature never falls back to anonymous access
- **WHEN** a client sends a malformed or wrong SigV4 `Authorization` header to a `public` bucket
- **THEN** the system rejects the request with `403 SignatureDoesNotMatch` / `InvalidAccessKeyId` rather than treating the caller as anonymous

#### Scenario: Unsigned request behavior on missing versus private buckets
- **WHEN** an unsigned client sends `GET /nonexistent/file` versus `GET /private-bucket/file`
- **THEN** the missing bucket returns `404 NoSuchBucket`, the existing `private` bucket returns `403 AccessDenied`, and unsigned `GET /` (`ListBuckets`) returns `403 AccessDenied`
