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
Every principal SHALL hold one Control-Plane role: `admin` (full server, user, bucket, quota, backup, and credential control), `member` (manages own credentials and authorized buckets), or `auditor` (read-only Control-Plane metadata and metrics visibility with zero secret or S3 object access).

#### Scenario: Auditor inspects server metadata without seeing secrets or objects
- **WHEN** an `auditor` queries `/snowy/api/buckets`, `/snowy/api/users`, and `/snowy/metrics`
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
Control-Plane API routes (`/snowy/api/*`) SHALL authenticate via `Authorization: Bearer snowy_tok_<id>_<secret>` tokens whose raw secret is returned once at creation and stored exclusively as a SHA-256 digest in SQLite (with optional `expires_at` and constant-time verification). `snowy login` SHALL exchange rate-limited `human` username+password credentials for a Bearer token.

#### Scenario: Compromised database snapshot does not expose Control-Plane Bearer tokens
- **WHEN** a Bearer token is created via `POST /snowy/api/auth/tokens` or minted for a `service` principal
- **THEN** only the public `<id>` prefix and SHA-256 hash are stored in SQLite, and expired tokens are rejected automatically

### Requirement: Safe First-Boot Admin Bootstrap
`snowy serve --dev` SHALL auto-seed ephemeral dev admin credentials, whereas production `snowy serve` with an empty `users` table MUST NEVER create silent default passwords—supporting declarative bootstrap via `SNOWY_SERVER_BOOTSTRAP_ADMIN_*` environment variables and a one-time setup token logged at startup.

#### Scenario: First production boot without env vars requires one-time setup token
- **WHEN** `snowy serve` starts on an empty database without `--dev` and without `SNOWY_SERVER_BOOTSTRAP_ADMIN_*`
- **THEN** the server logs a single-use setup token that `snowy init` / `POST /snowy/api/bootstrap` redeems once to create the initial `human` `admin`, invalidating the setup token thereafter
