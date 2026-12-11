# Spec Delta: Control Plane and Observability

## MODIFIED Requirements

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

### Requirement: Bounded Graceful Shutdown Drain
`snowy serve` graceful shutdown SHALL share one `--shutdown-timeout` deadline (default `10s`) across HTTP draining, bounded active HTTP handler teardown, background worker draining (`queue:work` and `schedule:work`), notification draining, and async vector cleanup draining (logging warnings instead of hanging indefinitely on stuck handlers or workers), while bounding the shutdown SQLite snapshot under `--shutdown-backup-timeout` (default `10s`) and WAL checkpointing (`<= 5s`).

#### Scenario: Background worker exceeding shutdown budget logs a warning instead of hanging forever
- **WHEN** a server receives a shutdown signal while a background worker goroutine does not exit within `--shutdown-timeout`
- **THEN** the shutdown sequence logs a structured warning and proceeds to close resources instead of blocking indefinitely

## ADDED Requirements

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
