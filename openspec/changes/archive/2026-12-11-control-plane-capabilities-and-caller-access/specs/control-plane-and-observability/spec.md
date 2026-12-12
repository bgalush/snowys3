# Spec Delta

## ADDED Requirements

### Requirement: Structured Whoami Envelope with Auth, Capabilities, and Server Defaults
`GET /snowy/api/v1/whoami` SHALL return `{user, auth, capabilities, server}` containing the authenticated `User`, active auth metadata (`auth.type` `"bearer"` with non-secret `auth.token` omitting secrets and hashes), computed global `capabilities`, and non-secret `server` defaults and feature flags (`default_bucket_type`, quota defaults, `default_block_public_access`, `encryption_available`, `dev_mode`).

#### Scenario: Authenticated caller receives structured whoami envelope without secrets
- **WHEN** an authenticated caller sends `GET /snowy/api/v1/whoami` with a valid Bearer token against a server running with persistent `--master-key` versus without `--master-key`
- **THEN** the response returns `200 OK` with top-level keys `user`, `auth`, `capabilities`, and `server`; `auth.type` is `"bearer"` and `auth.token` includes `token_id`, `name`, `expires_at`, and `last_used_at` while omitting `token_hash` and raw token secrets; `server.encryption_available` is `true` only when a persistent `--master-key` is configured; and `server` reflects configured default bucket type, quota defaults, `--default-block-public-access`, and `--dev` mode

### Requirement: Control-Plane Bucket Caller Access Payload and OpenAPI Parity
Every Control-Plane `Bucket` response (`GET /snowy/api/v1/buckets`, `GET /snowy/api/v1/buckets/{bucket}`, `POST /snowy/api/v1/buckets`, and `PATCH /snowy/api/v1/buckets/{bucket}`) SHALL include a non-null `caller_access` object with `permissions` serialized as a JSON array (never `null`), and `/snowy/api/v1/openapi.json` MUST document all `whoami` and `caller_access` schemas with full automated parity.

#### Scenario: Bucket list, detail, create, and update responses include consistent caller_access
- **WHEN** callers list, fetch, create, and update buckets across `admin`, bucket-owning `member`, collaborator `member`, and `auditor` roles and automated tests inspect `/snowy/api/v1/openapi.json`
- **THEN** every returned `Bucket` object contains a populated `caller_access` block whose `permissions` field is a JSON array in canonical order (`read`, `write`, `delete`, `list`, `manage`; `[]` when empty, never `null`), `PATCH /buckets/{bucket}` reflects post-update ownership in `caller_access`, and OpenAPI 3.1 defines `WhoamiResponse`, `WhoamiAuth`, `WhoamiCapabilities`, `WhoamiServerInfo`, `BucketCallerAccess`, and `Bucket.caller_access` matching live responses
