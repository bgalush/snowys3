## ADDED Requirements

### Requirement: Paginated Control-Plane Collection Envelopes and Strict JSON Decoding
All Control-Plane collection `GET` endpoints SHALL return `{"items": [...], "next_cursor": "..."}` (`items` always `[]`; `next_cursor` omitted on final page) with `?limit=` (`1..1000`, default `100`) and opaque `?cursor=` (`422` on invalid values). Config/run JSON endpoints MUST enforce strict decoding (`DisallowUnknownFields`, trailing-token check, `64 KiB` or `512 KiB` lifecycle cap) returning `400`, `413`, or `422` with `errors`.

#### Scenario: Paginated collection envelopes enforce deterministic cursor traversal and bounds
- **WHEN** an authorized caller queries any collection endpoint (`/users`, `/buckets`, `/keys`, `/auth/tokens`, `/backups`, `/webhooks`, `/buckets/{bucket}/grants`, `/webhooks/{webhook}/deliveries`) with `?limit=2`, follows `next_cursor` until omitted, or supplies invalid `?limit=0`, `?limit=1001`, or malformed/cross-resource `?cursor=`
- **THEN** each page returns `{"items": [...]}` (with `"items": []` when empty and `next_cursor` only when more items remain), iterating without duplicates or gaps, and invalid `limit` or `cursor` values fail with `422 Unprocessable Entity` carrying field-level `errors`

#### Scenario: Duplicate resource creation returns 409 Conflict uniformly
- **WHEN** a caller attempts to create a duplicate user (`POST /users`), S3 key name (`POST /keys`), API token name (`POST /auth/tokens`), login session token name (`POST /login`), bucket (`POST /buckets`), or webhook (`POST /webhooks`)
- **THEN** every endpoint rejects the collision with `409 Conflict`

### Requirement: Control-Plane Bucket Versioning, Lifecycle, Object Lock, and Encryption Endpoints
`/snowy/api/v1/buckets/{bucket}` SHALL expose `GET|PUT /versioning`, `GET|PUT|DELETE /lifecycle`, `GET|PUT /lock`, and `GET|PUT|DELETE /encryption` with `admin`/owner write RBAC, `auditor` read-only `GET`, and `control` audit. Optional discrete configs supporting `DELETE` (`public-access-block`, `website`, `lifecycle`, `encryption`) MUST return `404` on `GET` when unset, while always-present state/rule resources (`versioning`, `lock`, `notifications`) MUST always return `200 OK`.

#### Scenario: Control-Plane bucket versioning, lifecycle, lock, and encryption CRUD enforces invariants and audit
- **WHEN** an `admin`, bucket owner, `auditor`, or non-owner collaborator calls `GET|PUT /buckets/{bucket}/versioning`, `GET|PUT|DELETE /buckets/{bucket}/lifecycle`, `GET|PUT /buckets/{bucket}/lock`, and `GET|PUT|DELETE /buckets/{bucket}/encryption`
- **THEN** `admin` and owner can read and mutate (`404` when unset on `GET /lifecycle` and `GET /encryption`; `200` default state on `GET /versioning` and `GET /lock`; `409 Conflict` on `filetree` unsupported or versioning/Object Lock state conflicts; `422` when enabling SSE-S3 without a master key or on invalid fields with `{"message", "errors"}`; `400` on malformed/unknown JSON; `413` on oversized bodies), `auditor` holds read-only `GET` (`403` on mutations), non-owner collaborators receive `403`, and every call emits structured `control` audit events (failing closed with `503` in `strict` mode)

## MODIFIED Requirements

### Requirement: Self-Documenting OpenAPI 3.1 Specification
`GET /snowy/api/v1/openapi.json` SHALL serve an unauthenticated OpenAPI 3.1 specification (linked from `/snowy`) with `info.version` dynamically injected from the server build version, documenting `HEAD` on probes/metrics, optional anonymous `/snowy/metrics` security, `503` on audited/backup routes, distinct input vs. response rule schemas, and bidirectional parity validated by automated feature tests.

#### Scenario: OpenAPI document discovery
- **WHEN** an HTTP client or coding agent requests `GET /snowy/api/v1/openapi.json`
- **THEN** the server responds with `200 OK` and a valid OpenAPI 3.1 JSON document whose `info.version` matches the running server build version (never hardcoded `"0.1.0"`) and covers the Control-Plane API, probes, and metrics

### Requirement: Control-Plane REST Resource Endpoints and Error Envelope
`/snowy/api/v1/*` SHALL expose OpenAPI 3.1 endpoints for `bootstrap`, `login`, `logout`, `whoami`, `status`, `auth/tokens`, `users`, `keys`, `buckets` (structured `cors_rules`, `versioning`, `lifecycle`, `lock`, `encryption`, `scan`, `grants`, `public-access-block`, `website`, `notifications`, `POST /lifecycle/run` with JSON `dry_run`, `DELETE ?force=true`), `backups`, `webhooks/{webhook}`, and `POST /encryption/rotate`.

#### Scenario: Bidirectional OpenAPI coverage matches all registered Control-Plane routes
- **WHEN** automated feature tests compare registered `/snowy/api/v1/*` routes and `/snowy/{healthz,readyz,metrics}` endpoints against `/snowy/api/v1/openapi.json`
- **THEN** every registered route, HTTP method (including `HEAD` on probes and metrics), path parameter, status code, and response/error schema matches OpenAPI 3.1 with zero phantom paths

#### Scenario: Status endpoint reports audit configuration and sink health without leaking paths or secrets
- **WHEN** a client requests `GET /snowy/api/v1/status`
- **THEN** the response returns an `audit` object containing `level`, `mode`, `redact_pii`, `sinks` (safe sink names such as `["stdout"]`, `["file"]`, or `["webhook"]`, never raw paths, URLs, or secrets), `healthy`, `dropped_total`, and `sink_errors_total`, matching the OpenAPI 3.1 schema

#### Scenario: Control-Plane bucket creation with object_lock_enabled auto-enables versioning and rejects filetree
- **WHEN** an authenticated caller sends `POST /snowy/api/v1/buckets` with `"object_lock_enabled": true` for a `cas` or `memory` bucket versus a `filetree` bucket
- **THEN** the `cas`/`memory` request succeeds with `"object_lock_enabled": true`, `"versioning_status": "enabled"`, and `"cors_rules": []` (reflected on `GET /snowy/api/v1/buckets*`), while the `filetree` request fails with `422 Unprocessable Entity`

#### Scenario: Force-deleting a non-empty bucket via Control Plane
- **WHEN** an `admin` or bucket owner sends `DELETE /snowy/api/v1/buckets/{bucket}?force=true` on a bucket containing unlocked object versions, delete markers, tags, and active multipart uploads
- **THEN** the server aborts active multipart uploads, removes all versions, delete markers, and tags, deletes the bucket returning `204 No Content`, and prunes bucket Prometheus metrics (while non-force `DELETE` returns `409 Conflict`)

#### Scenario: Control-Plane force delete enforces bypass_governance and never bypasses COMPLIANCE or LegalHold
- **WHEN** an `admin` or bucket owner calls `DELETE /snowy/api/v1/buckets/{bucket}?force=true` without `bypass_governance=true` on a bucket with active `GOVERNANCE` versions, calls with `?force=true&bypass_governance=true` on active `GOVERNANCE` versus active `COMPLIANCE` or `LegalHold: ON` versions, or sends `?bypass_governance=true` without `force=true` or with an invalid boolean
- **THEN** plain `?force=true` returns `409 Conflict` on active `GOVERNANCE`, `?force=true&bypass_governance=true` deletes active `GOVERNANCE` versions (without `LegalHold: ON`) while still strictly returning `409 Conflict` if any version has active `COMPLIANCE` or `LegalHold: ON`, and invalid `bypass_governance` query usage returns `422 Unprocessable Entity`

#### Scenario: On-demand lifecycle run honors dry_run, owner/admin RBAC, and reports skipped_locked_versions
- **WHEN** a bucket owner or `admin` calls `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run` with JSON body `{"dry_run": true}` (or `{}`/empty body for live) on an Object Lock-enabled bucket with locked noncurrent versions versus a non-owner `member` or malformed JSON body
- **THEN** the owner/`admin` receives `200 OK` with a JSON breakdown including `"skipped_locked_versions"` (mutating no data under `"dry_run": true`), malformed or unknown-field JSON fails with `400 Bad Request`, and the non-owner `member` receives `403 Forbidden`

#### Scenario: Admin online encryption key rotation re-wraps envelopes and restricts non-admin callers
- **WHEN** an `admin` sends `POST /snowy/api/v1/encryption/rotate` on a server running with a persistent `--secret-key` and `--previous-secret-keys` versus a `member`/`auditor` caller, a server without a persistent `--secret-key`, or a database containing an undecryptable row alongside valid previous-key rows
- **THEN** the `admin` receives `200 OK` with `{rewrapped_blobs, rewrapped_credentials, skipped_current}` when all rows succeed, receives `422 Unprocessable Entity` containing both `message` and committed progress plus `failed_blobs`/`failed_credentials` and up to 100 sample IDs per category in `failed_blob_ids`/`failed_credential_ids` when valid rows rotated and one or more rows could not be decrypted, non-`admin` callers receive `403 Forbidden`, and unkeyed/ephemeral servers reject rotation without mutating envelopes

#### Scenario: Control-Plane public-access-block CRUD enforces RBAC, BlockPublicPolicy, and strict audit
- **WHEN** an `admin`, bucket owner, `auditor`, or non-owner collaborator calls `GET`, `PUT`, and `DELETE /snowy/api/v1/buckets/{bucket}/public-access-block`, or attempts `POST`/`PATCH /snowy/api/v1/buckets` setting `anonymous_access` to `download`/`public` while `BlockPublicPolicy=true` or `--default-block-public-access=true`
- **THEN** `admin` and owner can read/write/delete (`404` when unset on `GET`, `400` on unknown/malformed JSON, `413` on >64 KiB body, `204` on idempotent `DELETE`), `auditor` holds read-only `GET` (`403` on `PUT`/`DELETE`), non-owner collaborators receive `403`, public `anonymous_access` mutations fail with `403 Forbidden`, and all calls emit `control` audit events (failing closed with `503` in `strict` mode)

#### Scenario: Control-Plane bucket website CRUD enforces RBAC, validation, OpenAPI parity, and strict audit
- **WHEN** an `admin`, bucket owner, `auditor`, or non-owner collaborator calls `GET`, `PUT`, and `DELETE /snowy/api/v1/buckets/{bucket}/website`
- **THEN** `admin` and owner can read/write/delete (`404` when unset on `GET`, `400` on unknown/malformed JSON, `413` on >64 KiB body, `422` with `errors` map on invalid config, `204` on idempotent `DELETE`), `auditor` holds read-only `GET` (`403` on `PUT`/`DELETE`), non-owner collaborators receive `403`, OpenAPI 3.1 documents all methods and schemas, and all calls emit `control` audit events (failing closed with `503` in `strict` mode) while live `WebsiteServe` emits `data_read` (`anonymous`) with zero SQLite writes

### Requirement: Admin-Managed Webhook Targets, Encrypted Secrets, and Key Rotation
SnowyS3 SHALL persist admin-managed webhook targets in `webhooks` (`name`, ARN `arn:snowy:webhook::<name>`, `url`, `encrypted_secret`, `encrypted_auth_token`, `enabled`, timestamps) via `/snowy/api/v1/webhooks` and `/webhooks/{webhook}` with OpenAPI 3.1 parity and `control` audit. Optional credentials MUST use HKDF-SHA256 (`"snowy-webhook-secret-v1"`) AES-256-GCM encryption (`422` if unkeyed in `!Dev`, zeroed after use) and rotate in `rewrapped_webhooks`.

#### Scenario: Admin manages webhook targets, tests live signed s3:TestEvent delivery, and rotates master keys
- **WHEN** an `admin` creates a webhook target with a `whsec_` signing secret and Bearer auth token, triggers `POST /snowy/api/v1/webhooks/{webhook}/test` against healthy, `500`, `302`, and SSRF-blocked destinations, and rotates the master secret key online via `POST /snowy/api/v1/encryption/rotate` and offline via `snowy rotate-key`
- **THEN** the healthy ping delivers valid AWS S3 `s3:TestEvent` JSON with CloudEvents `ce-*` headers, Standard Webhooks HMAC signature, and Bearer token; `500`, `302`, and SSRF failures return `200 OK` with `delivered: false` and sanitized `error` (never leaking secrets or query credentials); and both online and offline rotation re-wrap `webhooks.{encrypted_secret,encrypted_auth_token}` (`rewrapped_webhooks`) so subsequent pings succeed after retiring previous keys

#### Scenario: Production server without persistent secret key rejects storing encrypted webhook credentials
- **WHEN** `snowy serve` runs without `--dev` and without `--secret-key` and an `admin` calls `POST /snowy/api/v1/webhooks` or `PATCH /snowy/api/v1/webhooks/{webhook}` supplying `secret` or `auth_token`
- **THEN** the Control Plane rejects the request with `422 Unprocessable Entity` without persisting plaintext credentials, while still allowing unauthenticated HTTPS webhook targets with empty `secret` and `auth_token`

#### Scenario: Webhook auth_token rejects control characters without echoing the token
- **WHEN** an `admin` calls `POST /snowy/api/v1/webhooks` or `PATCH /snowy/api/v1/webhooks/{webhook}` with an `auth_token` containing ASCII or Unicode control characters (`\r`, `\n`, `\x00`..`\x1f`, `\x7f`)
- **THEN** the Control Plane rejects the request with `422 Unprocessable Entity` without persisting the token or echoing its raw value in the error response

### Requirement: Synchronous Live Webhook Test Ping
`POST /snowy/api/v1/webhooks/{webhook}/test` (`admin` only) SHALL send a synchronous AWS S3 `s3:TestEvent` JSON body with CloudEvents v1.0 Binary headers (`ce-specversion`, `ce-id`, `ce-source`, `ce-type: s3.TestEvent`, `ce-time`), optional Standard Webhooks HMAC signature, and optional Bearer token via the SSRF-hardened `webhook.Client`, returning `200 OK` `{delivered, status_code, latency_ms, error}` without leaking secrets or query credentials.

#### Scenario: Live test ping validates signing, CloudEvents headers, and sanitized fault reporting
- **WHEN** an `admin` calls `POST /snowy/api/v1/webhooks/{webhook}/test` for a target pointing at a healthy receiver versus one returning `500`, `302`, or blocked by SSRF policy
- **THEN** healthy delivery returns `200 OK` with `delivered: true` and valid `s3:TestEvent`, CloudEvents, HMAC, and Bearer headers, whereas failures return `200 OK` with `delivered: false` and sanitized `error` omitting credentials and URL query strings

### Requirement: Pure In-Memory Bucket Event Dispatcher, Control-Plane Notification API, and Bounded Metrics
SnowyS3 SHALL deliver bucket event notifications via a pure in-memory dispatcher (`internal/notifications`, zero hot-path SQLite writes, `--webhook-queue-size`/`--webhook-concurrency`, graceful shutdown drain, 5-attempt exponential retries with capped `Retry-After`, fast-fail on `4xx`/`3xx`, 100-entry ring) with `/buckets/{bucket}/notifications` & paginated `/webhooks/{webhook}/deliveries`, OpenAPI 3.1 parity, `409` delete guard, and bounded webhook metrics.

#### Scenario: In-memory dispatcher handles retries, fast-fail, redirect block, read-only SQLite, graceful drain, and 409 delete guard
- **WHEN** S3 events match bucket rules targeting healthy, `500`, `429` (`Retry-After`), `400`, `302`, disabled, and read-only SQLite-backed webhook targets, an operator queries `/snowy/api/v1/webhooks/{webhook}/deliveries` and `/snowy/metrics`, attempts `DELETE /snowy/api/v1/webhooks/{webhook}` while referenced, and initiates graceful shutdown
- **THEN** dispatch performs zero SQLite writes, retries transient `500`/`429` errors to success, fast-fails `400` and blocked `302` after one attempt, skips disabled targets cleanly, drains queued deliveries on shutdown, exposes paginated ring records (`{"items": [...]}`) and Prometheus counters/gauges, and rejects deleting referenced targets with `409 Conflict` until bucket rules are cleared

#### Scenario: Webhook transport failures never disclose destination URLs in delivery history, test responses, or failure logs
- **WHEN** an outbound webhook delivery or `POST /snowy/api/v1/webhooks/{webhook}/test` encounters a transport or policy failure (DNS failure, timeout, connection refused, TLS failure, invalid URL, or dial-time SSRF block) and an `admin` or `auditor` inspects `GET /snowy/api/v1/webhooks/{webhook}/deliveries`, the `/test` response, or structured server failure logs
- **THEN** `last_error`, `/test` `error`, and failure logs report only a generic failure reason category without exposing the destination scheme, host, IP, port, path, query string, or credentials
