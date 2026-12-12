# Auth Principals and RBAC Specification

## Purpose

Defines human and service principals, natural-key resource naming, external identity seams for post-1.0 OIDC and workload federation, Control-Plane RBAC (`admin`, `member`, `auditor`), bucket collaboration (`bucket_grants`), Bearer API tokens, and first-boot server bootstrap.

## Requirements

### Requirement: Resource Slug Naming and Natural Keys Without GUIDs
Usernames, S3 key names, API token names, and CLI profile names MUST match `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$` (`2–63` chars). Tables SHALL use compact `int64` primary keys internally in SQLite and address resources externally by natural keys (`username`, bucket `name`, `access_key_id`, and token prefix/name) rather than synthetic resource UUIDs.

#### Scenario: Invalid resource slug rejected consistently
- **WHEN** a caller attempts to create a user, key, or token named `Admin_User` or `@alice`
- **THEN** validation rejects the name with `422 Unprocessable Entity` before touching storage

### Requirement: Human and Service Principals
The `users` table SHALL represent both `human` and `service` principals via a `kind` discriminator (`'human'` | `'service'`), with nullable `password`, `disabled_at`, `created_by_id`, and a separate `user_identities` (`user_id`, `issuer`, `subject`) table for post-1.0 OIDC SSO and workload federation.

#### Scenario: Service principal rejects interactive password login
- **WHEN** an operator creates a `service` principal for a CI pipeline or AI agent
- **THEN** the `service` principal is stored with `password = NULL` and `created_by_id` recorded, and any password/session login attempt for that principal is rejected

#### Scenario: Disabled principal loses Control-Plane and S3 access immediately
- **WHEN** an administrator disables a `human` or `service` principal (`disabled_at` set)
- **THEN** all Control-Plane Bearer tokens and S3 credentials owned by that principal immediately fail authentication

### Requirement: Last-Human-Admin Lockout Protection
The system MUST guarantee at least one enabled `human` principal with `role = 'admin'` exists once initialized, rejecting any role demotion, disablement, or deletion of the last enabled `human` `admin` (regardless of how many `service` admins exist).

#### Scenario: Demoting the sole human admin fails even when a service admin exists
- **WHEN** only one enabled `human` `admin` and one `service` `admin` exist and a request attempts to demote or delete the `human` `admin`
- **THEN** the system rejects the request with a conflict error and keeps the `human` `admin` active

### Requirement: Fixed Control-Plane Roles
Every principal SHALL hold one Control-Plane role: `admin` (full server, user, bucket, quota, backup, credential control, and implicit full S3 access), `member` (manages own credentials and authorized buckets), or `auditor` (read-only Control-Plane metadata and metrics visibility with zero secret visibility and zero implicit S3 object access).

#### Scenario: Auditor inspects server metadata without seeing secrets or objects
- **WHEN** an `auditor` queries `/snowy/api/v1/buckets`, `/snowy/api/v1/users`, and `/snowy/metrics`
- **THEN** the Control Plane returns bucket, quota, user, and Prometheus metadata with all secret material omitted, and denies S3 object access unless explicitly granted via `bucket_grants`

### Requirement: Member Bucket Creation and Admin-Only Quota Ceilings
`member` principals SHALL be permitted to create new buckets (becoming `owner_id`) when `allow_member_bucket_create` is enabled (default `true`), inheriting server default bucket quotas; only `admin` principals MAY raise or remove a bucket's `max_bytes` or `max_objects` limits.

#### Scenario: Member cannot raise quota on their own bucket
- **WHEN** a `member` attempts to increase `max_bytes` or set `max_bytes = 0` (unlimited) on a bucket they own
- **THEN** the Control Plane rejects the request with `403 Forbidden`

### Requirement: Cross-Principal Bucket Collaboration Grants
Bucket owners and `admin` principals SHALL be able to grant other `human` or `service` principals access to a bucket via `bucket_grants` (`bucket_id`, `user_id`, `permissions` subset of `read`, `write`, `delete`, `list`, `manage`), allowing collaborators to mint their own S3 keys against that bucket.

#### Scenario: Service account accesses a shared bucket via bucket_grants
- **WHEN** bucket owner Alice grants `service` account `ci-runner` `read,write,list` on bucket `artifacts`
- **THEN** `ci-runner` can use its own S3 credentials to list, upload, and download objects in `artifacts` without sharing Alice's credentials

### Requirement: Hashed Control-Plane Bearer Tokens
Control-Plane API routes (`/snowy/api/v1/*`) SHALL authenticate via `Authorization: Bearer snowy_tok_<id>_<secret>` tokens whose raw secret is returned once at creation and stored exclusively as a SHA-256 digest in SQLite (with optional `expires_at` and constant-time verification). `snowy login` SHALL exchange rate-limited `human` username+password credentials for a Bearer token.

#### Scenario: Compromised database snapshot does not expose Control-Plane Bearer tokens
- **WHEN** a Bearer token is created via `POST /snowy/api/v1/auth/tokens` or minted for a `service` principal
- **THEN** only the public `<id>` prefix and SHA-256 hash are stored in SQLite, and expired tokens are rejected automatically

### Requirement: Safe First-Boot Admin Bootstrap
`snowy serve --dev` SHALL auto-seed ephemeral dev admin credentials, whereas production on an empty `users` table MUST NEVER create silent defaults—supporting declarative bootstrap (`--bootstrap-admin-username`, `--bootstrap-admin-password` / `-file`, `>= 8` chars) and a single-use setup token validated in constant time before bcrypt, with per-IP `429` (`Retry-After`) rate limiting on `POST /snowy/api/v1/bootstrap`.

#### Scenario: First production boot without env vars requires one-time setup token
- **WHEN** `snowy serve` starts on an empty database without `--dev` and without `SNOWY_SERVER_BOOTSTRAP_ADMIN_*`
- **THEN** the server logs a single-use setup token that `snowy init` / `POST /snowy/api/v1/bootstrap` redeems once inside a serialized transaction to create the initial `human` `admin`, invalidating the setup token and returning an initial Bearer token

#### Scenario: Invalid setup token rejected before password hashing
- **WHEN** an unauthenticated caller sends `POST /snowy/api/v1/bootstrap` with an invalid `setup_token`
- **THEN** the server validates the setup token in constant time and rejects the request with `401 Unauthorized` before invoking bcrypt password hashing

#### Scenario: Repeated bootstrap attempts from one IP are rate-limited
- **WHEN** a client IP exceeds the per-minute attempt budget on `POST /snowy/api/v1/bootstrap`
- **THEN** subsequent requests from that IP fail with `429 Too Many Requests` carrying a `Retry-After` header without invoking setup-token redemption or bcrypt, while another IP remains unaffected

#### Scenario: Declarative bootstrap rejects passwords shorter than 8 characters
- **WHEN** `snowy serve` or startup declarative bootstrap is configured with a `bootstrap-admin-password` shorter than 8 characters
- **THEN** validation fails before creating the initial admin user

#### Scenario: Bootstrap rejected once initialized
- **WHEN** a client sends `POST /snowy/api/v1/bootstrap` after at least one user already exists
- **THEN** the server rejects the request with `409 Conflict`

### Requirement: Atomic Last-Human-Admin Conflict and Member Quota Bounds
Role demotion, disablement, or deletion of a principal MUST execute the last-enabled-human-admin check and mutation atomically inside one serialized database transaction returning `409 Conflict` on violation. A `member` bucket owner MAY lower a bucket's non-zero `max_bytes` or `max_objects` quota but MUST receive `403 Forbidden` if raising a limit or setting `0` (unlimited).

#### Scenario: Concurrent demotion of two remaining human admins leaves one active
- **WHEN** two concurrent requests attempt to demote different human admins while only two enabled human admins exist
- **THEN** at most one succeeds and the second fails with `409 Conflict`

### Requirement: Bearer Token Lifecycle and Constant-Time Login Throttling
Bearer tokens SHALL use `snowy_tok_<id>_<secret>` with debounced `last_used_at` updates. `POST /login` MUST enforce constant-time checks (`401`) with dual-key `429` throttling and `409` on duplicate `token_name`; `POST /logout` revokes the presenting token; `GET /auth/tokens/{token}` SHALL allow `admin` or owner without exposing secrets/hashes; and `POST`/`PATCH /auth/tokens*` MUST authorize before validating (`403` before `422`) and return `409` on duplicate names.

#### Scenario: Logout revokes only the presenting Bearer token
- **WHEN** a user holding two active Bearer tokens calls `POST /snowy/api/v1/logout` using token A
- **THEN** token A immediately fails authentication with `401 Unauthorized` while token B remains valid

#### Scenario: Unprivileged callers receive 403 before 422 on token mutations
- **WHEN** an `auditor` or a `member` targeting another user's token sends an invalid payload to `POST /snowy/api/v1/auth/tokens` or `PATCH /snowy/api/v1/auth/tokens/{token}`
- **THEN** the Control Plane rejects the request with `403 Forbidden` before returning any `422 Unprocessable Entity` validation error

#### Scenario: Single-token GET allows admin or owner and denies other principals
- **WHEN** an `admin`, owning `member`, owning `auditor`, or non-owning `member`/`auditor` calls `GET /snowy/api/v1/auth/tokens/{token}` (by `token_id` or `name`)
- **THEN** the `admin` and owning principal receive `200 OK` with token metadata omitting raw secret and hash, while non-owning non-admin callers receive `403 Forbidden`

### Requirement: Bucket Grant Delegation Boundary
Only `admin` principals and a bucket's owner (`owner_id`) SHALL create, modify, or revoke `bucket_grants` rows on that bucket. A collaborator holding the `manage` grant permission MAY perform S3 bucket-level management (`PutBucketPolicy`, `PutBucketCors`, `ListBucketMultipartUploads`, `AbortMultipartUpload`) without delegating new `bucket_grants` or deleting the bucket unless they own it or hold `admin`.

#### Scenario: Collaborator with manage permission cannot grant third parties
- **WHEN** collaborator Bob holds `manage` via `bucket_grants` on Alice's bucket and calls `PUT /snowy/api/v1/buckets/alice-bucket/grants/carol`
- **THEN** the Control Plane rejects the request with `403 Forbidden`

### Requirement: Webhook Target RBAC and Non-Admin Catalog Redaction
Mutating or testing webhook targets (`POST/PATCH/DELETE /snowy/api/v1/webhooks*`, `POST /snowy/api/v1/webhooks/{webhook}/test`) SHALL be `admin`-only (`403` for `member`/`auditor`). `GET /snowy/api/v1/webhooks` and `GET /snowy/api/v1/webhooks/{webhook}` SHALL return full non-secret metadata to `admin` and a redacted catalog (`name`, `arn`, `enabled`, timestamps; omitting `url`, `has_secret`, `has_auth_token`) to non-admins; raw secrets MUST NEVER be returned.

#### Scenario: Member and auditor receive redacted webhook catalog and cannot mutate or probe targets
- **WHEN** an authenticated `member` or `auditor` calls `GET /snowy/api/v1/webhooks`, `GET /snowy/api/v1/webhooks/{webhook}`, and mutating/test webhook endpoints
- **THEN** `GET` endpoints return `200 OK` containing only `{name, arn, enabled, created_at, updated_at}` without `url`, `has_secret`, `has_auth_token`, or raw secrets, while `POST`, `PATCH`, `DELETE`, and `/test` return `403 Forbidden`

### Requirement: Bucket Event Notification and Webhook Delivery History RBAC
`GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/notifications` and S3 `GET/PUT /{bucket}?notification` SHALL allow `admin` and bucket owner (`owner_id`) to read and mutate rules binding to existing `enabled` admin-managed webhook targets, allow `auditor` read-only Control-Plane `GET`, and deny non-owner collaborators (`403`). `GET /snowy/api/v1/webhooks/{webhook}/deliveries` SHALL allow `admin` and `auditor` and deny `member` (`403`).

#### Scenario: Bucket owner configures notifications against admin targets while collaborators and members respect RBAC boundaries
- **WHEN** a bucket owner, `admin`, `auditor`, and collaborator with `manage` grant call bucket notification and webhook delivery endpoints
- **THEN** owner and `admin` can read/put/delete bucket notification rules referencing enabled targets, `auditor` can read notifications and webhook deliveries (`403` on mutations), collaborators receive `403` on bucket notifications, and `member` callers receive `403` on `/webhooks/{webhook}/deliveries`

### Requirement: Bucket Vector Index and Data RBAC
All `/snowy/api/v1/buckets/{bucket}/vectors/indexes*` endpoints MUST require Control-Plane Bearer auth (`401`) and authorize before validation (`403` before `422`): `GET /indexes*` allows `admin`, owner, `auditor`, or any grantee; `POST`/`DELETE /indexes*` require `admin`, owner, or `manage`; `/put`, `/get` & `/query`, `/items`, and `/delete` require `write`, `read`, `list`, and `delete` (`auditor` denied unless granted).

#### Scenario: Bucket grants enforce fine-grained vector index and data permissions
- **WHEN** an `admin`, bucket owner, `auditor`, collaborator with `read,list`, collaborator with `write,delete`, and collaborator with `manage` call vector index CRUD and `/put`, `/get`, `/items`, `/delete`, and `/query` endpoints
- **THEN** `admin` and owner succeed on all endpoints, `auditor` succeeds only on index metadata `GET` endpoints (`403` on `/put`, `/get`, `/items`, `/delete`, `/query`, and index mutations), `read,list` succeeds on `/get`, `/query`, and `/items` (`403` on `/put`, `/delete`, and index create/delete), `write,delete` succeeds on `/put` and `/delete` (`403` on `/query`, `/get`, `/items`, and index create/delete), and `manage` succeeds on index create/delete (`403` before `422` for all unauthorized callers)

### Requirement: Ephemeral Human-Only Browser Sessions
The Control Plane SHALL support ephemeral in-memory browser sessions for enabled `human` principals using a session cookie scoped strictly to `Path=/snowy` (`HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS). Sessions MUST reject `service` accounts, regenerate session IDs on sign-in, share constant-time dual-key login throttling, and invalidate immediately upon logout, principal disablement, password change, or server restart.

#### Scenario: Disabled or service principal cannot hold a browser session
- **WHEN** a `service` principal attempts browser sign-in, or an active `human` principal is disabled or has their password changed while holding a browser session cookie
- **THEN** the `service` login fails with `401 Unauthorized` without setting a session, and the disabled or password-changed user's next browser request invalidates the session and redirects to `/snowy/login`

#### Scenario: Session cookie is scoped strictly to /snowy
- **WHEN** an enabled `human` principal completes browser sign-in at `POST /snowy/login`
- **THEN** the response sets an `HttpOnly`, `SameSite=Lax` session cookie with `Path=/snowy` (and `Secure` over HTTPS) and regenerates the session identifier

### Requirement: Device-Code CLI Token Authorization
The system SHALL allow CLI clients to start bounded, TTL-expiring device login challenges (`device_code` + unambiguous 8-character `user_code`) and exchange an approved challenge once for a hashed `snowy_tok_<id>_<secret>` Bearer token. Approval MUST require an authenticated browser session, explicit CSRF-protected confirmation displaying the `user_code`, and immediate single-use removal of the minted token upon pickup or expiry.

#### Scenario: Returning browser user approves a CLI login in one click and picks up the token once
- **WHEN** a CLI starts a device challenge, an already-signed-in human user approves the matching `user_code` via CSRF-protected `POST /snowy/login/device`, and the CLI polls `POST /snowy/api/v1/auth/device/token` twice
- **THEN** the first poll returns `200 OK` with the user record, freshly minted `snowy_tok_*` Bearer token, and token metadata, and the second poll returns `410 Gone` because the single-use challenge was wiped on pickup

#### Scenario: Denied, expired, or colliding token-name device requests fail safely
- **WHEN** a user explicitly denies a device challenge, lets a challenge expire past its TTL, or approves a challenge whose requested `token_name` already exists for that user
- **THEN** denial causes the CLI poll to receive `403 Forbidden`, expiry returns `410 Gone`, and duplicate `token_name` returns `409 Conflict` without minting a duplicate token

### Requirement: Caller-Scoped Global Capability Derivation
The Control Plane SHALL compute each authenticated principal's global capabilities directly from its Control-Plane role (`admin`, `member`, `auditor`) and active server policy settings (`--allow-member-bucket-create`, `--metrics-public`), covering bucket creation, user listing/management, own and global S3 key and API token management, webhook catalog/management/deliveries, backups, encryption rotation, and metrics access.

#### Scenario: Global capabilities reflect admin, member, and auditor boundaries plus server flags
- **WHEN** an `admin`, a `member` (with `--allow-member-bucket-create=true` versus `false`), and an `auditor` (with `--metrics-public=false` versus `true`) query `GET /snowy/api/v1/whoami`
- **THEN** `admin` receives `true` for all capabilities; `member` receives `buckets_create` matching `--allow-member-bucket-create`, `metrics_view` matching `--metrics-public`, `true` for `keys_manage_own`, `tokens_manage_own`, and `webhooks_view`, and `false` for admin/auditor-only actions; and `auditor` receives `true` for `users_list`, `keys_list_all`, `webhooks_view`, `webhooks_deliveries`, and `metrics_view`, and `false` for all mutation capabilities

### Requirement: Per-Bucket Effective Caller Access Visibility
The Control Plane SHALL compute and expose each caller's effective access (`role`, `permissions`, `view_config`, `manage_config`, `manage_grants`, `manage_vectors`, `raise_quota`, `transfer_owner`, `scan`, `delete`) on visible buckets without relaxing `GET /snowy/api/v1/buckets/{bucket}/grants` restrictions or disclosing other principals' grants.

#### Scenario: Collaborator and auditor inspect their own effective bucket permissions without seeing other grants
- **WHEN** an `admin`, a bucket-owning `member`, a collaborator `member` granted `read,list`, a collaborator `member` granted `read,list,manage`, an `auditor` without grants, an `auditor` granted `read,list`, and an `auditor` granted `read,list,manage` inspect visible buckets via `GET /snowy/api/v1/buckets` and `GET /snowy/api/v1/buckets/{bucket}`
- **THEN** `admin` sees `role="admin"` with all five permissions and every boolean `true`; the owning `member` sees `role="owner"` with all five permissions and `raise_quota=false`, `transfer_owner=false`, and all other booleans `true`; the `read,list` collaborator sees `role="collaborator"`, `permissions=["read","list"]`, and all booleans `false`; the `manage` collaborator additionally sees `manage_vectors=true` while `view_config`, `manage_config`, `manage_grants`, `scan`, and `delete` remain `false`; and `auditor` sees `role="auditor"`, `view_config=true`, `manage_vectors` matching whether `manage` is granted, all bucket-admin mutation booleans `false`, and `permissions` equal to `[]`, `["read","list"]`, or `["read","list","manage"]` respectively, while non-owner collaborators still receive `403 Forbidden` on `GET /snowy/api/v1/buckets/{bucket}/grants`
