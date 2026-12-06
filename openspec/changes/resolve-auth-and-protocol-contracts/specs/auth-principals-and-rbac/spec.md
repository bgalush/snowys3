# Spec Delta

## MODIFIED Requirements

### Requirement: Fixed Control-Plane Roles
Every principal SHALL hold one Control-Plane role: `admin` (full server, user, bucket, quota, backup, credential control, and implicit full S3 access), `member` (manages own credentials and authorized buckets), or `auditor` (read-only Control-Plane metadata and metrics visibility with zero secret visibility and zero implicit S3 object access).

#### Scenario: Auditor inspects server metadata without seeing secrets or objects
- **WHEN** an `auditor` queries `/snowy/api/buckets`, `/snowy/api/users`, and `/snowy/metrics`
- **THEN** the Control Plane returns bucket, quota, user, and Prometheus metadata with all secret material omitted, and denies S3 object access unless explicitly granted via `bucket_grants`

### Requirement: Safe First-Boot Admin Bootstrap
`snowy serve --dev` SHALL auto-seed ephemeral dev admin credentials printed to stderr, whereas production `snowy serve` with an empty `users` table MUST NEVER create silent default passwords—supporting declarative bootstrap via `SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME` and `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD` (`*_FILE`) and a hashed single-use setup token logged once at startup.

#### Scenario: First production boot without env vars requires one-time setup token
- **WHEN** `snowy serve` starts on an empty database without `--dev` and without `SNOWY_SERVER_BOOTSTRAP_ADMIN_*`
- **THEN** the server logs a single-use setup token that `snowy init` / `POST /snowy/api/bootstrap` redeems once inside a serialized transaction to create the initial `human` `admin`, invalidating the setup token and returning an initial Bearer token

#### Scenario: Bootstrap rejected once initialized
- **WHEN** a client sends `POST /snowy/api/bootstrap` after at least one user already exists
- **THEN** the server rejects the request with `409 Conflict`

## ADDED Requirements

### Requirement: Atomic Last-Human-Admin Conflict and Member Quota Bounds
Role demotion, disablement, or deletion of a principal MUST execute the last-enabled-human-admin check and mutation atomically inside one serialized database transaction returning `409 Conflict` on violation. A `member` bucket owner MAY lower a bucket's non-zero `max_bytes` or `max_objects` quota but MUST receive `403 Forbidden` if raising a limit or setting `0` (unlimited).

#### Scenario: Concurrent demotion of two remaining human admins leaves one active
- **WHEN** two concurrent requests attempt to demote different human admins while only two enabled human admins exist
- **THEN** at most one succeeds and the second fails with `409 Conflict`

### Requirement: Bearer Token Lifecycle and Constant-Time Login Throttling
Bearer tokens SHALL use `snowy_tok_<id>_<secret>` with underscore-free non-sequential `<id>` and debounced `last_used_at` updates on reads. `POST /snowy/api/login` MUST enforce constant-time password checks returning `401 Unauthorized` across unknown, disabled, and `service` accounts with dual-key `(username+ip, username, ip)` `429` throttling, while `POST /snowy/api/logout` revokes the presenting token and `PATCH /snowy/api/auth/tokens/{token}` updates mutable metadata (`name`, `expires_at`).

#### Scenario: Logout revokes only the presenting Bearer token
- **WHEN** a user holding two active Bearer tokens calls `POST /snowy/api/logout` using token A
- **THEN** token A immediately fails authentication with `401 Unauthorized` while token B remains valid

### Requirement: Bucket Grant Delegation Boundary
Only `admin` principals and a bucket's owner (`owner_id`) SHALL create, modify, or revoke `bucket_grants` rows on that bucket. A collaborator holding the `manage` grant permission MAY perform S3 bucket-level management (`PutBucketPolicy`, `PutBucketCors`, `ListBucketMultipartUploads`, `AbortMultipartUpload`) without delegating new `bucket_grants` or deleting the bucket unless they own it or hold `admin`.

#### Scenario: Collaborator with manage permission cannot grant third parties
- **WHEN** collaborator Bob holds `manage` via `bucket_grants` on Alice's bucket and calls `PUT /snowy/api/buckets/alice-bucket/grants/carol`
- **THEN** the Control Plane rejects the request with `403 Forbidden`
