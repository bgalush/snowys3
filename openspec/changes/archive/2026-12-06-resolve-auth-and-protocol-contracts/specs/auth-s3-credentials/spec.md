# Spec Delta

## MODIFIED Requirements

### Requirement: User-Owned S3 Credentials with STS and Encryption Seams
Every S3 credential SHALL belong to a `users` principal (`user_id`), store its secret with an explicit format prefix (`plain:<secret>` in v1 for post-1.0 encryption compatibility), support optional `expires_at` and `default_bucket_type`, and verify `X-Amz-Security-Token` (header, presigned query parameter, or POST form field) in constant time when `session_token` is populated, rejecting any `X-Amz-Security-Token` sent with long-term keys.

#### Scenario: Expired S3 credential rejected
- **WHEN** an S3 request authenticates via SigV4 or presigned URL using a credential whose `expires_at` is in the past
- **THEN** the system rejects the request with `403 AccessDenied` (`ExpiredToken` while row exists, `InvalidAccessKeyId` after reaping) and background cleanup reaps expired rows

#### Scenario: Temporary session credential verifies X-Amz-Security-Token
- **WHEN** a credential row has a non-null `session_token` and an S3 client signs a header or presigned URL request
- **THEN** SigV4 verification succeeds only when `X-Amz-Security-Token` matches `session_token` in constant time

### Requirement: Anonymous Bucket Access and BucketOwnerEnforced ACLs
Each bucket SHALL have an `anonymous_access` mode—`private` (default), `download` (unsigned `GetObject`/`HeadObject`), or `public` (`download` plus `ListObjects`/`HeadBucket`/`GetBucketLocation`)—with a `Get/Put/DeleteBucketPolicy` adapter, per-bucket CORS rules, and `BucketOwnerEnforced` (`GetBucketOwnershipControls` returns `BucketOwnerEnforced`; `PutBucketAcl`/`PutObjectAcl` rejects non-`private` ACLs with `400 AccessControlListNotSupported`).

#### Scenario: Invalid signature never falls back to anonymous access
- **WHEN** a client sends a malformed or wrong SigV4 `Authorization` header to a `public` bucket
- **THEN** the system rejects the request with `403 SignatureDoesNotMatch` / `InvalidAccessKeyId` rather than treating the caller as anonymous

#### Scenario: Unsigned request behavior on missing versus private buckets
- **WHEN** an unsigned client sends `GET /nonexistent/file` versus `GET /private-bucket/file`
- **THEN** the missing bucket returns `404 NoSuchBucket`, the existing `private` bucket returns `403 AccessDenied`, and unsigned `GET /` (`ListBuckets`) returns `403 AccessDenied`

## ADDED Requirements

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
