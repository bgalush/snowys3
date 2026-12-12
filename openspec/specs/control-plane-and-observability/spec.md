# Control Plane and Observability Specification

## Purpose

Defines the `/snowy/*` single-port namespace (landing page, health probes, OpenAPI 3.1 document, Prometheus metrics, and REST API), reverse-proxy URL resolution, and optional static TLS termination.

## Requirements

### Requirement: Unified /snowy Landing Page, Probes, and REST Namespace
All non-S3 endpoints MUST live under `/snowy` on non-virtual-hosted requests: `GET /snowy` serves a minimal HTML landing page linking to `/snowy/api/v1/openapi.json`, `GET /` redirects to `/snowy` ONLY when unauthenticated and `Accept` prefers `text/html`, `/snowy/healthz` returns `200`, `/snowy/readyz` returns `503` if SQLite (including opened `vectors.sqlite`) fails, draining, or strict audit quorum is lost, and `/snowy/api/v1/*` serves REST.

#### Scenario: Kubernetes readiness probe under /snowy
- **WHEN** an unauthenticated probe client requests `GET /snowy/healthz` and `GET /snowy/readyz` during normal operation, during graceful shutdown drain, while audit is in `strict` mode with all sinks failing versus multi-sink quorum intact, or when an initialized `vectors/vectors.sqlite` is unavailable
- **THEN** `/snowy/healthz` returns `200 OK` immediately in all states, while `/snowy/readyz` returns `200 OK` when SQLite (and `vectors.sqlite` if initialized) is responsive, the server is not draining, and strict-mode audit quorum is satisfied—returning `503 Service Unavailable` otherwise

#### Scenario: Unauthenticated GET /snowy serves minimal landing page without version or corruption disclosure
- **WHEN** an unauthenticated client requests `GET /snowy` (including while SQLite integrity records corrupted objects or blobs)
- **THEN** the server responds with `200 OK` HTML containing the SnowyS3 title and a link to `/snowy/api/v1/openapi.json` without disclosing the server version or SQLite integrity/corruption counts

#### Scenario: Unsigned non-browser GET / receives 403 AccessDenied instead of redirect
- **WHEN** an S3 client without `Accept: text/html` sends an unsigned `GET /` without query parameters
- **THEN** the server returns `403 AccessDenied` XML rather than `302 Found` to `/snowy`

### Requirement: Self-Documenting OpenAPI 3.1 Specification
`GET /snowy/api/v1/openapi.json` SHALL serve an unauthenticated OpenAPI 3.1 specification (linked from `/snowy`) with `info.version` dynamically injected from the server build version, documenting `HEAD` on probes/metrics, optional anonymous `/snowy/metrics` security, `503` on audited/backup routes, distinct input vs. response rule schemas, and bidirectional parity validated by automated feature tests.

#### Scenario: OpenAPI document discovery
- **WHEN** an HTTP client or coding agent requests `GET /snowy/api/v1/openapi.json`
- **THEN** the server responds with `200 OK` and a valid OpenAPI 3.1 JSON document whose `info.version` matches the running server build version (never hardcoded `"0.1.0"`) and covers the Control-Plane API, probes, and metrics

### Requirement: Protected Prometheus Metrics at /snowy/metrics
`GET`/`HEAD /snowy/metrics` SHALL export `snowy_*` HTTP, S3, bucket, auth, scrubber, lifecycle, audit, webhook, vector, and Go runtime metrics via OpenTelemetry Metrics SDK (`otel/sdk/metric` + `otel/exporters/prometheus` with bounded labels and deleted-bucket pruning), refreshing SQLite bucket/integrity metrics via a TTL-cached collector. Unless `--metrics-public`, it MUST share Control-Plane Bearer auth/audit helpers returning `401` unauth, `403` for `member`, and `200` for `auditor`/`admin`.

#### Scenario: Unauthenticated metrics scrape rejected by default
- **WHEN** `--metrics-public` is false and an unauthenticated caller requests `GET /snowy/metrics`
- **THEN** the server responds with `401 Unauthorized`, whereas a request carrying an `auditor` Bearer token receives `200 OK` Prometheus exposition output

#### Scenario: Member metrics scrape returns 403 Forbidden
- **WHEN** `--metrics-public` is false and a `member` Bearer token requests `GET /snowy/metrics`
- **THEN** the server responds with `403 Forbidden`

#### Scenario: Repeated metrics scrapes reuse TTL-cached SQLite bucket and integrity snapshots
- **WHEN** multiple `/snowy/metrics` scrapes occur within the integrity/bucket cache TTL window
- **THEN** the registry serves the cached bucket and integrity counts without re-executing SQLite `ListBuckets` or `QueryIntegritySummary` on every scrape, and refreshes immediately after TTL expiry or explicit invalidation

#### Scenario: Lifecycle execution increments bounded metrics and prunes on bucket delete
- **WHEN** a lifecycle run expires objects, noncurrent versions, and incomplete multipart uploads on a bucket, and the bucket is later deleted
- **THEN** `snowy_lifecycle_runs_total`, `snowy_lifecycle_expired_objects_total`, `snowy_lifecycle_expired_versions_total`, and `snowy_lifecycle_aborted_multiparts_total` increment with bounded labels and bucket-labeled series are pruned upon bucket deletion

#### Scenario: Object Lock S3 operations export bounded operation labels
- **WHEN** clients execute `GetObjectLockConfiguration`, `PutObjectLockConfiguration`, `GetObjectRetention`, `PutObjectRetention`, `GetObjectLegalHold`, and `PutObjectLegalHold`
- **THEN** `/snowy/metrics` records each call under its bounded `operation` label without emitting object key, version ID, or caller IP labels

#### Scenario: Bucket encryption S3 operations export bounded operation labels
- **WHEN** clients execute `GetBucketEncryption`, `PutBucketEncryption`, and `DeleteBucketEncryption`
- **THEN** `/snowy/metrics` records each call under its bounded `operation` label without emitting key material, customer key MD5s, object keys, or caller IP labels

#### Scenario: Public Access Block and Policy Status S3 operations export bounded operation labels
- **WHEN** clients execute `GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, and `GetBucketPolicyStatus`
- **THEN** `/snowy/metrics` records each call under its bounded `operation` label without emitting bucket names, object keys, user IDs, or caller IP labels

#### Scenario: Static Website Hosting operations export bounded operation labels
- **WHEN** clients execute `GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`, and live `WebsiteServe` requests
- **THEN** `/snowy/metrics` records each call under its bounded `operation` label without emitting hostnames, bucket names, object keys, or caller IP labels

#### Scenario: Audit operations and sink failures export strictly bounded audit metrics
- **WHEN** audited operations complete or an audit sink (`stdout`, `file`, or `webhook`) returns a write or delivery error
- **THEN** `/snowy/metrics` increments `snowy_audit_events_total{category,outcome}`, `snowy_audit_sink_errors_total{sink}`, and (when all sinks fail) `snowy_audit_dropped_total` using only bounded enum labels without emitting object keys, user IDs, client IPs, webhook URLs, or filesystem paths

#### Scenario: Vector index operations export strictly bounded vector metrics
- **WHEN** clients create vector indexes, upsert/delete vectors, run similarity queries, or overflow the async vector cleanup queue
- **THEN** `/snowy/metrics` exposes `snowy_vector_indexes_total`, `snowy_vector_items_total`, `snowy_vector_queries_total{metric}`, `snowy_vector_mutations_total{operation}`, and `snowy_vector_cleanup_dropped_total` using only bounded enum labels without emitting bucket names, index names, or vector keys

### Requirement: Trusted Reverse Proxy URL Resolution and Optional Static TLS
Base URL and client IP resolution MUST follow: (1) `--public-url`, (2) `X-Forwarded-*` ONLY from `--trusted-proxies`, (3) `Host` (explicit `TrustHosts`, never `*` in prod). `--tls-cert` and `--tls-key` MUST be paired, serving TLS 1.2+ with atomic `SIGHUP` reload (`GetCertificate`, retaining prior cert on error) and `Strict-Transport-Security: max-age=<--hsts-max-age>` ONLY over native TLS (`r.TLS != nil`, `0` disables).

#### Scenario: Untrusted remote peer cannot spoof X-Forwarded-Host
- **WHEN** `--public-url` is unset and a non-loopback client outside `--trusted-proxies` sends `X-Forwarded-Host: evil.example`
- **THEN** the server ignores `X-Forwarded-Host` and resolves the base URL from the actual `Host` header

#### Scenario: Mismatched TLS cert and key flags fail startup
- **WHEN** `snowy serve` is started with `--tls-cert` without `--tls-key`
- **THEN** the server exits non-zero before binding the listener

#### Scenario: TLS certificate hot-reloads atomically on SIGHUP and retains last valid cert on error
- **WHEN** `--tls-cert` and `--tls-key` are replaced on disk with a corrupt PEM followed by a valid rotated certificate and `ReloadTLS` (`SIGHUP`) is triggered after each replacement
- **THEN** the corrupt reload logs an error and continues serving the original certificate without dropping TLS, and the valid reload atomically switches subsequent TLS handshakes to the rotated certificate

#### Scenario: HSTS header is emitted only over native TLS unless disabled
- **WHEN** a server serves requests over native TLS with default `--hsts-max-age` (`31536000`), over native TLS with `--hsts-max-age=0`, and over plain HTTP (even with `X-Forwarded-Proto: https`)
- **THEN** native TLS emits `Strict-Transport-Security: max-age=31536000` by default, omits the header when `--hsts-max-age=0`, and plain HTTP never emits `Strict-Transport-Security`

### Requirement: Control-Plane REST Resource Endpoints and Error Envelope
`/snowy/api/v1/*` SHALL expose OpenAPI 3.1 endpoints for `bootstrap`, `login`, `logout`, `whoami`, `status`, `auth/tokens`, `users`, `keys`, `buckets` (structured `cors_rules`, `versioning`, `lifecycle`, `lock`, `encryption`, `scan`, `grants`, `public-access-block`, `website`, `notifications`, `vectors/indexes`, `POST /lifecycle/run` with JSON `dry_run`, `DELETE ?force=true`), `backups`, `webhooks/{webhook}`, and `POST /encryption/rotate`.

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
- **WHEN** an `admin` or bucket owner sends `DELETE /snowy/api/v1/buckets/{bucket}?force=true` on a bucket containing unlocked object versions, delete markers, tags, active multipart uploads, and non-empty vector indexes
- **THEN** the server aborts active multipart uploads, removes all versions, delete markers, tags, and vector indexes, deletes the bucket returning `204 No Content`, and prunes bucket Prometheus metrics (while non-force `DELETE` returns `409 Conflict`)

#### Scenario: Control-Plane force delete enforces bypass_governance and never bypasses COMPLIANCE or LegalHold
- **WHEN** an `admin` or bucket owner calls `DELETE /snowy/api/v1/buckets/{bucket}?force=true` without `bypass_governance=true` on a bucket with active `GOVERNANCE` versions, calls with `?force=true&bypass_governance=true` on active `GOVERNANCE` versus active `COMPLIANCE` or `LegalHold: ON` versions, or sends `?bypass_governance=true` without `force=true` or with an invalid boolean
- **THEN** plain `?force=true` returns `409 Conflict` on active `GOVERNANCE`, `?force=true&bypass_governance=true` deletes active `GOVERNANCE` versions (without `LegalHold: ON`) while still strictly returning `409 Conflict` if any version has active `COMPLIANCE` or `LegalHold: ON`, and invalid `bypass_governance` query usage returns `422 Unprocessable Entity`

#### Scenario: On-demand lifecycle run honors dry_run, owner/admin RBAC, and reports skipped_locked_versions
- **WHEN** a bucket owner or `admin` calls `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run` with JSON body `{"dry_run": true}` (or `{}`/empty body for live) on an Object Lock-enabled bucket with locked noncurrent versions versus a non-owner `member` or malformed JSON body
- **THEN** the owner/`admin` receives `200 OK` with a JSON breakdown including `"skipped_locked_versions"` (mutating no data under `"dry_run": true`), malformed or unknown-field JSON fails with `400 Bad Request`, and the non-owner `member` receives `403 Forbidden`

#### Scenario: Admin online encryption key rotation re-wraps envelopes and restricts non-admin callers
- **WHEN** an `admin` sends `POST /snowy/api/v1/encryption/rotate` on a server running with a persistent `--master-key` and `--previous-master-keys` versus a `member`/`auditor` caller, a server without a persistent `--master-key`, or a database containing an undecryptable row alongside valid previous-key rows
- **THEN** the `admin` receives `200 OK` with `{rewrapped_blobs, rewrapped_credentials, skipped_current}` when all rows succeed, receives `422 Unprocessable Entity` containing both `message` and committed progress plus `failed_blobs`/`failed_credentials` and up to 100 sample IDs per category in `failed_blob_ids`/`failed_credential_ids` when valid rows rotated and one or more rows could not be decrypted, non-`admin` callers receive `403 Forbidden`, and unkeyed/ephemeral servers reject rotation without mutating envelopes

#### Scenario: Control-Plane public-access-block CRUD enforces RBAC, BlockPublicPolicy, and strict audit
- **WHEN** an `admin`, bucket owner, `auditor`, or non-owner collaborator calls `GET`, `PUT`, and `DELETE /snowy/api/v1/buckets/{bucket}/public-access-block`, or attempts `POST`/`PATCH /snowy/api/v1/buckets` setting `anonymous_access` to `download`/`public` while `BlockPublicPolicy=true` or `--default-block-public-access=true`
- **THEN** `admin` and owner can read/write/delete (`404` when unset on `GET`, `400` on unknown/malformed JSON, `413` on >64 KiB body, `204` on idempotent `DELETE`), `auditor` holds read-only `GET` (`403` on `PUT`/`DELETE`), non-owner collaborators receive `403`, public `anonymous_access` mutations fail with `403 Forbidden`, and all calls emit `control` audit events (failing closed with `503` in `strict` mode)

#### Scenario: Control-Plane bucket website CRUD enforces RBAC, validation, OpenAPI parity, and strict audit
- **WHEN** an `admin`, bucket owner, `auditor`, or non-owner collaborator calls `GET`, `PUT`, and `DELETE /snowy/api/v1/buckets/{bucket}/website`
- **THEN** `admin` and owner can read/write/delete (`404` when unset on `GET`, `400` on unknown/malformed JSON, `413` on >64 KiB body, `422` with `errors` map on invalid config, `204` on idempotent `DELETE`), `auditor` holds read-only `GET` (`403` on `PUT`/`DELETE`), non-owner collaborators receive `403`, OpenAPI 3.1 documents all methods and schemas, and all calls emit `control` audit events (failing closed with `503` in `strict` mode) while live `WebsiteServe` emits `data_read` (`anonymous`) with zero SQLite writes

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

### Requirement: Zero-Downtime Previous Secret Keys Configuration
`snowy serve` SHALL accept `--previous-master-keys` (`--previous-master-keys-file`, `SNOWY_SERVER_PREVIOUS_MASTER_KEYS` / `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE`, comma-separated old master keys, redacted from logs and error responses) to decrypt existing `s3_credentials.secret_access_key` (`internal/s3auth.SecretCodec`) and `blobs.wrapped_dek` (`internal/sse.KeyRing`) rows during master key rotation while encrypting all newly created credentials and DEKs under the current `--master-key`.

#### Scenario: Server transparently decrypts previous-key credentials and SSE-S3 blobs while writing with current key
- **WHEN** a server starts with a new `--master-key` and `--previous-master-keys` containing the previous master key
- **THEN** existing SigV4 credentials and `SSE-S3` objects encrypted under the previous key remain readable without downtime, and newly created credentials and `SSE-S3` blobs are encrypted exclusively under the current `--master-key`

#### Scenario: Previous secret keys are redacted from startup errors and logs
- **WHEN** `--previous-master-keys` contains an invalid key or startup logs server configuration
- **THEN** no raw key material from `--master-key` or `--previous-master-keys` ever appears in logs or error messages

### Requirement: Twelve-Factor Structured Diagnostic Logging
SnowyS3 SHALL emit all diagnostic `slog` records strictly to `stderr` via the scoped logger (suppressing unstructured banners/notices in `json` mode), configurable via `--log-level`, `--log-format`, and opt-in `--access-log`. One unified logger MUST correlate `request_id` end-to-end across Control Plane, S3, Website, metrics, and notifications, redact secrets, and log targeted failure diagnostics across auth, SSE, storage/SQLite, website 5xx, background jobs/workflows, and shutdown.

#### Scenario: Production defaults to JSON info logs on stderr and --dev defaults to text
- **WHEN** `snowy serve` starts without `--log-format` in production (`json`) versus under `--dev` (`text`)
- **THEN** production emits strictly valid structured JSON `slog` records at `info` level to `stderr` (never `stdout`, suppressing unstructured banners and formatting bootstrap notices as valid JSON) with all secrets redacted, while `--dev` emits `text` `slog` records to `stderr`

#### Scenario: S3 and Control-Plane internal errors log structured diagnostics correlated by request_id
- **WHEN** an S3, Website, or Control-Plane request triggers a 5xx, auth lockout, CAS/SQLite/quota, SSE decrypt, metrics, or outbound notification delivery error
- **THEN** the server logs a structured `slog` record to `stderr` carrying the matching `request_id` (and `trace_id`/`span_id` when tracing is active) without exposing raw credentials, master keys, or customer keys

#### Scenario: Opt-in HTTP access logging emits structured request records when enabled
- **WHEN** `snowy serve` runs with `--access-log=true` (`SNOWY_SERVER_ACCESS_LOG=true`) versus default `--access-log=false`
- **THEN** `--access-log=true` emits one structured `slog` access record per completed HTTP request to `stderr` (`plane`, `method`, `path`, `status`, `bytes`, `duration_ms`, `request_id`, `remote_ip`), while `--access-log=false` omits routine access lines

#### Scenario: Unexpected background worker or scheduler exit logs structured error
- **WHEN** the in-process queue worker or scheduler exits with a non-context-canceled error while the server is running
- **THEN** the server logs a structured `slog` error record to the configured logger rather than silently discarding the error

### Requirement: Opt-In OpenTelemetry Tracing Across Control Plane and S3
SnowyS3 SHALL support opt-in OpenTelemetry OTLP trace export configured explicitly via `--otel-endpoint`, `--otel-service-name`, `--otel-sample-ratio`, and `--otel-headers` (`SNOWY_SERVER_OTEL_*`), sharing one tracer provider across Control-Plane routes/DB/jobs/workflows and S3/Website HTTP boundary spans with zero overhead and zero environment leakage when unset.

#### Scenario: OTel tracing remains inactive with zero overhead when unconfigured
- **WHEN** `snowy serve` runs without `--otel-endpoint` or `SNOWY_SERVER_OTEL_ENDPOINT` (even if unrelated process `OTEL_*` variables exist)
- **THEN** no OTLP exporter is initialized, no spans are exported, and HTTP/S3 requests execute with no-op tracing

#### Scenario: Opt-in OTel tracing correlates Control-Plane, S3, and Website spans with JSON logs
- **WHEN** tracing is enabled via `--otel-endpoint` (or an injected `TracerProvider`) and clients issue Control-Plane, S3, and Static Website requests
- **THEN** both Control-Plane and S3/Website handlers emit spans on the shared tracer provider carrying operation, bucket, HTTP status, and `request_id` attributes, and structured `slog` records emitted during those requests automatically include matching `trace_id` and `span_id` fields

### Requirement: Dedicated Off-SQLite Append-Only Audit Subsystem
SnowyS3 SHALL implement a dedicated append-only JSONL audit subsystem (`internal/audit/`, `schema_version: 1`, `"stream": "audit"`) that MUST NEVER write audit rows to SQLite, preserving lock-free zero-SQLite-write `GET`/`Range` reads and surviving SQLite corruption or `--db-dir` exhaustion. Audit scope SHALL be selectable via `--audit-level` (`off|control|mutations|all`, defaulting to `mutations` in prod and `off` in `--dev`, always overridable).

#### Scenario: Production mutations scope records control, client S3 writes, and system mutations without read noise
- **WHEN** a production server runs with default `--audit-level=mutations` and processes a Control-Plane login, an S3 `PutObject`, an S3 `GetObject`, and a background lifecycle expiration
- **THEN** audit JSONL records are emitted for the `control` login, the `data_mutation` `PutObject`, and the `system_mutation` lifecycle expiration, while the `GetObject` read is omitted

#### Scenario: Full all scope audits S3 reads including anonymous and presigned requests without writing to SQLite
- **WHEN** a server runs with `--audit-level=all` and serves authenticated, anonymous, and presigned `GetObject`, `HeadObject`, and `ListObjectsV2` requests
- **THEN** each read emits a `data_read` JSONL audit record with accurate `actor.auth_type` (`sigv4`, `anonymous`, or `presigned`), `bytes_out`, and `request_id`, while performing zero SQLite writes during `GET`/`Range` serving

### Requirement: Canonical Audit JSONL Schema and Trace Correlation
Every audit JSONL record SHALL emit `schema_version: 1`, `"stream": "audit"`, UTC `RFC3339Nano` `timestamp`, `stage`, `request_id`/`run_id`, `category`, `action`, `actor`, `source_ip`, bounded `user_agent`, Control-Plane target identity (`resource_type`, `resource_id`), S3 target/byte/status/error/duration fields, security flags (`bypass_governance`, `sse_mode`, `force_delete`), and optional `trace_id`/`span_id`.

#### Scenario: Canonical JSONL record captures resource, byte, status, and security context fields
- **WHEN** an audited S3 or Control-Plane mutation completes with SSE encryption, governance bypass, force bucket deletion, or a target Control-Plane resource (user, bucket, key, token, grant, backup, webhook)
- **THEN** the JSONL record carries `category` (`control|data_mutation|data_read|system_mutation`), `resource_type` and `resource_id` for Control-Plane resources, `bucket`, `key`, `version_id`, `blob_hash`, `bytes_in`, `bytes_out`, `status_code`, `error_code`, `duration_ms`, and applicable `bypass_governance`, `sse_mode`, and `force_delete` fields

#### Scenario: Control-Plane backup creation cross-links with Backup.Create audit events
- **WHEN** an `admin` invokes `POST /snowy/api/v1/backups`
- **THEN** both the `ControlPlane.CreateBackup` (`control`) and `Backup.Create` (`system_mutation`) audit records carry the shared `request_id` and `run_id` / backup `resource_id`

#### Scenario: Incoming W3C traceparent correlates audit records via trace_id and span_id
- **WHEN** an audited HTTP request includes a valid W3C `traceparent` header (or an active OpenTelemetry span context)
- **THEN** the emitted audit JSONL record populates `trace_id` and `span_id` matching that context, and omits both fields when no valid trace context is present

### Requirement: Composable Audit Sinks, Pure-Go Rotation, HTTP Webhook Delivery, and SIGHUP Reopen
Audit dispatch SHALL route through `Sink` (`stdout` default unless `--audit-log-path` `file` or `--audit-webhook-url` `webhook` is set; `--audit-stdout=true` mirrors `stdout`). `file` SHALL enforce `0750`/`0600` rotation, `SIGHUP`, and `strict` `fsync`; `webhook` SHALL batch NDJSON asynchronously under `best-effort` (queue `4096`, graceful drain, async error/health hooks), POST synchronously per event under `strict` quorum, and zero secrets on `Close()`.

#### Scenario: File and webhook sinks replace stdout by default unless --audit-stdout=true is enabled
- **WHEN** `--audit-log-path` or `--audit-webhook-url` is set with `--audit-stdout=false` versus `--audit-stdout=true`
- **THEN** `--audit-stdout=false` writes audit records solely to the configured `file` and/or `webhook` sink(s) (keeping `stdout` silent), whereas `--audit-stdout=true` mirrors records to `stdout` alongside them

#### Scenario: Rotating file sink rotates, compresses, enforces retention, and reopens on SIGHUP
- **WHEN** audit writes exceed `--audit-log-max-size`, or an external rotator renames the active audit file and triggers `Reopen()` (`SIGHUP`)
- **THEN** the sink rotates the active file with `0600` permissions, gzips rotated backups when `--audit-log-compress=true`, prunes backups beyond `--audit-log-max-backups` or `--audit-log-max-age`, and on `Reopen()` writes subsequent events to a newly opened file at `--audit-log-path`

#### Scenario: Audit webhook sink delivers signed NDJSON batches in best-effort mode and enforces strict quorum
- **WHEN** `--audit-webhook-url` is configured with a Standard Webhooks signing secret and/or Bearer token under `--audit-mode=best-effort` (healthy vs. `500` receiver) and under `--audit-mode=strict` (alone vs. paired with `--audit-log-path`)
- **THEN** `best-effort` delivers signed `application/x-ndjson` batches (and drains on graceful shutdown) while failing open on receiver `500` by incrementing `snowy_audit_sink_errors_total{sink="webhook"}` and `snowy_audit_dropped_total` and marking `audit.healthy: false`; `strict` fails closed with `503` pre-mutation when `webhook` is the sole failing sink and succeeds via quorum when paired with a healthy `file` sink

### Requirement: Shared SSRF-Hardened Outbound Webhook Engine
Outbound webhooks SHALL use `internal/webhook.Client` enforcing HTTPS-by-default (`--webhook-allow-http` or `--dev` for `http://`), dial-time DNS validation rejecting non-public/reserved/unmapped IPs unless matched by `--webhook-allowed-cidrs` (`--dev` auto-allows loopback), literal-IP dialing with TLS 1.2+ SNI, disabled redirects (`3xx` fails), `--webhook-timeout`, `64 KiB` drain, Standard Webhooks HMAC-SHA256, Bearer auth, and CloudEvents v1.0 Binary headers.

#### Scenario: Dial-time SSRF protection blocks private ranges, DNS rebinding, and redirects while honoring allowed CIDRs
- **WHEN** an outbound webhook targets a blocked IP, a hostname resolving to a private/metadata IP (including IPv4-mapped IPv6 or a DNS-rebinding second lookup), or a server responding with `302 Found` to a metadata endpoint, versus an endpoint inside `--webhook-allowed-cidrs`
- **THEN** every blocked IP, rebinding lookup, and `3xx` redirect fails closed without contacting forbidden targets, while endpoints inside `--webhook-allowed-cidrs` succeed with TLS SNI preserved and response reads capped at `64 KiB`

### Requirement: Audit Delivery Modes, Multi-Sink Quorum, and Strict Fail-Closed Guards
`--audit-mode` SHALL support `best-effort` (default, 1-stage `outcome`, fail-open) and `strict` (2-stage `intent` with file `fsync` before execution plus `outcome` after). Multi-sink quorum succeeds if at least one sink succeeds; if all fail on `intent` under `strict`, HTTP requests MUST return `503`, background/offline mutators MUST abort pre-mutation, `/snowy/readyz` MUST return `503` while quorum is lost, and `/snowy/healthz` MUST stay `200`.

#### Scenario: Best-effort sink failure preserves request availability and surfaces degraded status
- **WHEN** `--audit-mode=best-effort` is active and all configured audit sinks fail during `PutObject`
- **THEN** `PutObject` still succeeds, `snowy_audit_sink_errors_total` and `snowy_audit_dropped_total` increment, a rate-limited `slog.Error` is emitted to `stderr`, `GET /snowy/api/v1/status` reports `audit.healthy: false`, and `/snowy/readyz` remains `200 OK`

#### Scenario: Strict mode aborts audited mutations pre-execution with 503 while keeping probes reachable
- **WHEN** `--audit-mode=strict` is active and all configured audit sinks fail before an S3 `PutObject`, Control-Plane `POST /snowy/api/v1/buckets`, or background mutator run
- **THEN** the server rejects `PutObject` with `503 ServiceUnavailable` S3 XML and `POST /snowy/api/v1/buckets` with JSON `503 Service Unavailable` without creating the object or bucket, aborts strict-audited background mutations pre-execution, returns `503 Service Unavailable` from `GET /snowy/readyz` while strict quorum is lost, and keeps `GET /snowy/healthz` reachable at `200 OK`

#### Scenario: Strict mode multi-sink quorum survives single-sink outage
- **WHEN** `--audit-mode=strict` is configured with both `file` and `stdout` sinks and the `file` sink fails while `stdout` succeeds
- **THEN** audited operations continue succeeding with both `"intent"` and `"outcome"` records written to `stdout`, `/snowy/readyz` stays `200 OK`, and `snowy_audit_sink_errors_total{sink="file"}` increments

#### Scenario: Background reapers, scan workflow, declarative bootstrap, and offline rotate-key emit system_mutation audits
- **WHEN** `ReapExpiredMultipartUploads`, `ReapExpiredS3Credentials`, `ScanBucketWorkflow`, startup declarative bootstrap, or offline `snowy encryption rotate --offline` execute with auditing enabled
- **THEN** each emits structured `system_mutation` audit events (with pre-execution `intent` checks in strict mode) and surfaces any `EmitOutcome` failures via metrics and diagnostic logs

### Requirement: Hard-Coded Audit Secret Denylist and HKDF-SHA256 PII Redaction
Audit and diagnostic log scrubbing MUST enforce a hard-coded denylist excluding `Authorization`, SigV4 signatures, `X-Amz-Signature`, `X-Amz-Security-Token`, `SSE-C` keys, Bearer tokens, bare `snowy_tok_`/`snowy_setup_` tokens, cookies, passwords, master keys, and bodies. `--audit-redact-pii` (`none|hmac|omit`) SHALL govern `key` and `source_ip` via HKDF-SHA256 (`"snowys3-audit-pii-hmac-v1"`) from `--master-key`, failing startup if `hmac` lacks `--master-key`.

#### Scenario: Secrets and SSE-C keys never leak into audit logs regardless of PII setting
- **WHEN** clients send requests or internal logs/errors contain Bearer tokens, bare `snowy_tok_` or `snowy_setup_` tokens, passwords, SigV4 `Authorization` headers, presigned `X-Amz-Signature` query parameters, or `x-amz-server-side-encryption-customer-key` headers
- **THEN** none of those secret values or request/response bodies appear anywhere in emitted audit JSONL records or diagnostic logs

#### Scenario: PII redaction modes apply verbatim, deterministic HKDF-HMAC, or omission to key and source_ip
- **WHEN** identical uploads occur under `--audit-redact-pii=hmac` (with a persistent `--master-key`) versus `--audit-redact-pii=omit`
- **THEN** `hmac` replaces `key` and `source_ip` with deterministic `hmac-sha256:<hex>` digests (identical across repeated events and matching `snowy audit hash`) with zero cleartext leakage, while `omit` removes `key` and `source_ip` from the JSONL records

#### Scenario: Startup fails closed when hmac PII redaction lacks a persistent secret key
- **WHEN** `snowy serve` is configured with `--audit-redact-pii=hmac` and no persistent `--master-key` (even under `--dev`)
- **THEN** startup fails non-zero before binding the listener

### Requirement: Admin-Managed Webhook Targets, Encrypted Secrets, and Key Rotation
SnowyS3 SHALL persist admin-managed webhook targets in `webhooks` (`name`, ARN `arn:snowy:webhook::<name>`, `url`, `encrypted_secret`, `encrypted_auth_token`, `enabled`, timestamps) via `/snowy/api/v1/webhooks` and `/webhooks/{webhook}` with OpenAPI 3.1 parity and `control` audit. Optional credentials MUST use HKDF-SHA256 (`"snowy-webhook-secret-v1"`) AES-256-GCM encryption (`422` if unkeyed in `!Dev`, zeroed after use) and rotate in `rewrapped_webhooks`.

#### Scenario: Admin manages webhook targets, tests live signed s3:TestEvent delivery, and rotates master keys
- **WHEN** an `admin` creates a webhook target with a `whsec_` signing secret and Bearer auth token, triggers `POST /snowy/api/v1/webhooks/{webhook}/test` against healthy, `500`, `302`, and SSRF-blocked destinations, and rotates the master secret key online via `POST /snowy/api/v1/encryption/rotate` and offline via `snowy encryption rotate --offline`
- **THEN** the healthy ping delivers valid AWS S3 `s3:TestEvent` JSON with CloudEvents `ce-*` headers, Standard Webhooks HMAC signature, and Bearer token; `500`, `302`, and SSRF failures return `200 OK` with `delivered: false` and sanitized `error` (never leaking secrets or query credentials); and both online and offline rotation re-wrap `webhooks.{encrypted_secret,encrypted_auth_token}` (`rewrapped_webhooks`) so subsequent pings succeed after retiring previous keys

#### Scenario: Production server without persistent secret key rejects storing encrypted webhook credentials
- **WHEN** `snowy serve` runs without `--dev` and without `--master-key` and an `admin` calls `POST /snowy/api/v1/webhooks` or `PATCH /snowy/api/v1/webhooks/{webhook}` supplying `secret` or `auth_token`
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

### Requirement: Rate Limiting on Expensive Control-Plane Operations
Expensive Control-Plane mutations (`POST /snowy/api/v1/encryption/rotate`, `POST /snowy/api/v1/backups`, `POST /snowy/api/v1/webhooks/{webhook}/test`, `POST /snowy/api/v1/buckets/{bucket}/scan`, and `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run`) SHALL enforce per-actor and global rate limits via `go.laravel.com/rate` after authorization, returning `429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers when exceeded, and documenting `429` in `/snowy/api/v1/openapi.json`.

#### Scenario: Bursting expensive admin endpoints triggers 429 with Retry-After after authorization
- **WHEN** an authorized `admin` (or bucket owner for `scan` and `lifecycle/run`) exceeds the per-minute rate limit on `POST /encryption/rotate`, `POST /backups`, `POST /webhooks/{webhook}/test`, `POST /buckets/{bucket}/scan`, or `POST /buckets/{bucket}/lifecycle/run`, versus an unauthorized `member` caller
- **THEN** the unauthorized caller receives `403 Forbidden` without consuming rate-limit quota, while the bursting authorized caller receives `429 Too Many Requests` with a positive `Retry-After` header and recovers cleanly once the window elapses

### Requirement: Bounded Graceful Shutdown Drain
`snowy serve` graceful shutdown SHALL share one `--shutdown-timeout` deadline (default `10s`) across HTTP draining, bounded active HTTP handler teardown, background worker draining (`queue:work` and `schedule:work`), notification draining, and async vector cleanup draining (logging warnings instead of hanging indefinitely on stuck handlers or workers), while bounding the shutdown SQLite snapshot under `--shutdown-backup-timeout` (default `10s`) and WAL checkpointing (`<= 5s`).

#### Scenario: Background worker exceeding shutdown budget logs a warning instead of hanging forever
- **WHEN** a server receives a shutdown signal while a background worker goroutine does not exit within `--shutdown-timeout`
- **THEN** the shutdown sequence logs a structured warning and proceeds to close resources instead of blocking indefinitely

### Requirement: Control-Plane Bucket Vector Index Lifecycle Endpoints
`/snowy/api/v1/buckets/{bucket}/vectors/indexes` SHALL expose paginated `GET` and `POST` (`201 Created`, `409 Conflict` on duplicate), and `/indexes/{index}` SHALL expose `GET` (including `vector_count`) and `DELETE` (`204 No Content`). Endpoints MUST enforce strict JSON decoding, OpenAPI 3.1 parity, and `control` audit logging (failing closed with `503` in `strict` mode).

#### Scenario: Bucket vector index CRUD enforces strict decoding, conflict handling, and audit
- **WHEN** an authorized caller creates index `default` (`768`, `cosine`), fetches it, lists bucket indexes, attempts a duplicate create, and deletes it
- **THEN** creation returns `201`, duplicate returns `409`, `GET` includes `vector_count`, unknown JSON fields return `400`, invalid fields return `422` with `errors`, `DELETE` returns `204`, and `control` audit events are emitted

### Requirement: Control-Plane Bucket Vector Data and Query Endpoints
Under `/snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}`, the Control Plane SHALL expose `POST /put` (`32 MiB` body cap, `<= 500` vectors), `POST /get` (`<= 100` keys), paginated `GET /items` (`?prefix=`, `?return_metadata=`), `POST /delete` (`<= 100` keys), and `POST /query` (`top_k`, `filter`, optional `max_distance`). All routes MUST enforce strict JSON decoding, OpenAPI 3.1 parity, and `data_mutation`/`data_read` audit without logging vector or metadata bodies.

#### Scenario: End-to-end Control-Plane vector put, get, list, query, delete, and audit hygiene
- **WHEN** an authorized caller upserts vectors via `POST /put`, lists via `GET /items?limit=2`, fetches via `POST /get`, queries via `POST /query` with `filter` and `max_distance`, and removes keys via `POST /delete`
- **THEN** each route returns its OpenAPI 3.1 response schema, oversized bodies return `413`, invalid vectors or filters return `422` with `errors`, and emitted `data_mutation`/`data_read` audit records never log raw vector floats or metadata bodies

### Requirement: Minimal Browser Login and Device Approval Web Routes
The Control Plane SHALL serve minimal, server-rendered, CSRF-protected HTML routes at `/snowy/login`, `/snowy/logout`, and `/snowy/login/device` (never exposed on virtual-hosted S3 or Static Website hosts) with `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a strict Content-Security-Policy. Redirect `next` parameters MUST be restricted strictly to relative `/snowy` paths.

#### Scenario: Browser auth routes enforce security headers, CSRF, and safe relative redirects
- **WHEN** a browser requests `GET /snowy/login?next=https://evil.example`, submits `POST /snowy/login` or `POST /snowy/login/device` without a valid CSRF token, or signs in and clicks "Switch account" via `POST /snowy/logout`
- **THEN** responses carry `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and strict CSP headers, unsafe external `next` URLs fall back to `/snowy`, invalid CSRF posts fail with `403` and `X-CSRF-Error: token-mismatch`, and `POST /snowy/logout` clears the browser session

#### Scenario: Static Website and virtual-hosted S3 hosts never expose browser login routes
- **WHEN** an HTTP client requests `GET /snowy/login` or `GET /snowy/login/device` against a configured `--website-domain`, `--website-custom-domains` host, or virtual-hosted `<bucket>.<s3-domain>` host
- **THEN** the request routes to the Website or S3 handler and never serves the Control-Plane login or device approval pages

### Requirement: Device Login Control-Plane Endpoints and Strict Audit
`/snowy/api/v1/*` SHALL expose OpenAPI 3.1 endpoints `POST /snowy/api/v1/auth/device` (rate-limited, bounded sessions, resolving `verification_uri` via `--public-url` > trusted `X-Forwarded-*` > `Host`) and `POST /snowy/api/v1/auth/device/token` (`202` pending, `200` pickup, `403` denied, `410` expired/unknown, `429` slow-down). Start, terminal exchange, and browser auth mutations MUST emit `control` audit events honoring `--audit-mode=strict` while omitting `202` pending polls.

#### Scenario: Device API resolves verification URI safely and enforces polling status semantics
- **WHEN** a client calls `POST /snowy/api/v1/auth/device` behind a trusted proxy or `--public-url`, polls `POST /snowy/api/v1/auth/device/token` before approval, polls faster than the cadence, and polls with an unknown code
- **THEN** `/auth/device` returns `201 Created` with `verification_uri` derived from `--public-url` or trusted proxy headers (never spoofed untrusted headers), pending polls return `202 Accepted` without emitting audit spam, too-fast polls return `429 Too Many Requests` with `Retry-After`, unknown/expired codes return `410 Gone`, and both endpoints match `/snowy/api/v1/openapi.json`

#### Scenario: Strict audit mode fails closed on browser login and device approval without leaking secrets
- **WHEN** `--audit-mode=strict` is active with all audit sinks healthy versus all sinks failing while a user completes `POST /snowy/login`, `POST /snowy/login/device` approval, and `POST /snowy/api/v1/auth/device/token` pickup
- **THEN** healthy sinks record `control` audit events (`actor.auth_type="session"` for browser actions, `resource_type="token"` on approval/pickup) without logging raw passwords, `device_code`, or Bearer tokens, and failing sinks abort mutations pre-execution with `503 Service Unavailable`

### Requirement: Online Key Rotation Dry-Run Mode
`POST /snowy/api/v1/encryption/rotate` SHALL accept an optional JSON body `{"dry_run": true|false}` (default `false`; empty body runs live rotation). When `dry_run` is `true`, the server MUST evaluate envelopes without mutating SQLite rows, return `dry_run: true` with candidate counts (or `422` partial details if undecryptable rows exist), and document the schema in `/snowy/api/v1/openapi.json`.

#### Scenario: Admin previews online key rotation without mutating encrypted rows
- **WHEN** an `admin` calls `POST /snowy/api/v1/encryption/rotate` with `{"dry_run": true}` while legacy or previous-key encrypted credentials, blobs, or webhooks exist
- **THEN** the Control Plane responds with `200 OK` reporting `dry_run: true` and exact candidate counts (`rewrapped_blobs`, `rewrapped_credentials`, `rewrapped_webhooks`, `skipped_current`) while leaving all database rows unchanged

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
