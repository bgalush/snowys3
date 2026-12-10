## ADDED Requirements

### Requirement: Opt-In OpenTelemetry Tracing Across Control Plane and S3
SnowyS3 SHALL support opt-in OpenTelemetry OTLP trace export configured explicitly via `--otel-endpoint`, `--otel-service-name`, `--otel-sample-ratio`, and `--otel-headers` (`SNOWY_SERVER_OTEL_*`), sharing one tracer provider across Control-Plane routes/DB/jobs/workflows and S3/Website HTTP boundary spans with zero overhead and zero environment leakage when unset.

#### Scenario: OTel tracing remains inactive with zero overhead when unconfigured
- **WHEN** `snowy serve` runs without `--otel-endpoint` or `SNOWY_SERVER_OTEL_ENDPOINT` (even if unrelated process `OTEL_*` variables exist)
- **THEN** no OTLP exporter is initialized, no spans are exported, and HTTP/S3 requests execute with no-op tracing

#### Scenario: Opt-in OTel tracing correlates Control-Plane, S3, and Website spans with JSON logs
- **WHEN** tracing is enabled via `--otel-endpoint` (or an injected `TracerProvider`) and clients issue Control-Plane, S3, and Static Website requests
- **THEN** both Control-Plane and S3/Website handlers emit spans on the shared tracer provider carrying operation, bucket, HTTP status, and `request_id` attributes, and structured `slog` records emitted during those requests automatically include matching `trace_id` and `span_id` fields

## MODIFIED Requirements

### Requirement: Unified /snowy Landing Page, Probes, and REST Namespace
All non-S3 endpoints MUST live under `/snowy` on non-virtual-hosted requests: `GET /snowy` serves a minimal HTML landing page linking to `/snowy/api/v1/openapi.json` (no version or corruption counts), `GET /` redirects to `/snowy` ONLY when unauthenticated and `Accept` prefers `text/html`, `/snowy/healthz` returns `200 OK` liveness, `/snowy/readyz` returns `503` if SQLite fails, draining, or strict audit is unhealthy, and `/snowy/api/v1/*` serves REST.

#### Scenario: Kubernetes readiness probe under /snowy
- **WHEN** an unauthenticated probe client requests `GET /snowy/healthz` and `GET /snowy/readyz` during normal operation, during graceful shutdown drain, or while audit is in `strict` mode with unhealthy sinks
- **THEN** `/snowy/healthz` returns `200 OK` immediately in all states, while `/snowy/readyz` returns `200 OK` only when SQLite is responsive, the server is not draining, and strict-mode audit sinks are healthy—returning `503 Service Unavailable` otherwise

#### Scenario: Unauthenticated GET /snowy serves minimal landing page without version or corruption disclosure
- **WHEN** an unauthenticated client requests `GET /snowy` (including while SQLite integrity records corrupted objects or blobs)
- **THEN** the server responds with `200 OK` HTML containing the SnowyS3 title and a link to `/snowy/api/v1/openapi.json` without disclosing the server version or SQLite integrity/corruption counts

#### Scenario: Unsigned non-browser GET / receives 403 AccessDenied instead of redirect
- **WHEN** an S3 client without `Accept: text/html` sends an unsigned `GET /` without query parameters
- **THEN** the server returns `403 AccessDenied` XML rather than `302 Found` to `/snowy`

### Requirement: Protected Prometheus Metrics at /snowy/metrics
`GET`/`HEAD /snowy/metrics` SHALL export `snowy_*` HTTP, S3, bucket, auth, scrubber, lifecycle, audit, webhook, and Go runtime metrics via OpenTelemetry Metrics SDK (`otel/sdk/metric` + `otel/exporters/prometheus` with bounded labels and deleted-bucket pruning), refreshing SQLite bucket/integrity metrics via a TTL-cached collector. Unless `--metrics-public`, it MUST share Control-Plane Bearer auth/audit helpers returning `401` unauth, `403` for `member`, and `200` for `auditor`/`admin`.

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
- **THEN** `--access-log=true` emits one structured `slog` access record per completed HTTP request to `stderr` (`plane`, `method`, `path`, `operation`, `status`, `bytes`, `duration_ms`, `request_id`, `remote_ip`), while `--access-log=false` omits routine access lines

#### Scenario: Unexpected background worker or scheduler exit logs structured error
- **WHEN** the in-process queue worker or scheduler exits with a non-context-canceled error while the server is running
- **THEN** the server logs a structured `slog` error record to the configured logger rather than silently discarding the error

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

### Requirement: Audit Delivery Modes, Multi-Sink Quorum, and Strict Fail-Closed Guards
`--audit-mode` SHALL support `best-effort` (default, 1-stage `outcome`, fail-open) and `strict` (2-stage `intent` with file `fsync` before execution plus `outcome` after). Multi-sink quorum succeeds if at least one sink succeeds; if all fail on `intent` under `strict`, HTTP requests MUST return `503`, background/offline mutators MUST abort pre-mutation, `/snowy/readyz` MUST return `503` while unhealthy, and `/snowy/healthz` MUST stay `200`.

#### Scenario: Best-effort sink failure preserves request availability and surfaces degraded status
- **WHEN** `--audit-mode=best-effort` is active and all configured audit sinks fail during `PutObject`
- **THEN** `PutObject` still succeeds, `snowy_audit_sink_errors_total` and `snowy_audit_dropped_total` increment, a rate-limited `slog.Error` is emitted to `stderr`, `GET /snowy/api/v1/status` reports `audit.healthy: false`, and `/snowy/readyz` remains `200 OK`

#### Scenario: Strict mode aborts audited mutations pre-execution with 503 while keeping probes reachable
- **WHEN** `--audit-mode=strict` is active and all configured audit sinks fail before an S3 `PutObject`, Control-Plane `POST /snowy/api/v1/buckets`, or background mutator run
- **THEN** the server rejects `PutObject` with `503 ServiceUnavailable` S3 XML and `POST /snowy/api/v1/buckets` with JSON `503 Service Unavailable` without creating the object or bucket, aborts strict-audited background mutations pre-execution, returns `503 Service Unavailable` from `GET /snowy/readyz` while `audit.healthy == false`, and keeps `GET /snowy/healthz` reachable at `200 OK`

#### Scenario: Strict mode multi-sink quorum survives single-sink outage
- **WHEN** `--audit-mode=strict` is configured with both `file` and `stdout` sinks and the `file` sink fails while `stdout` succeeds
- **THEN** audited operations continue succeeding with both `"intent"` and `"outcome"` records written to `stdout` while `snowy_audit_sink_errors_total{sink="file"}` increments

#### Scenario: Background reapers, scan workflow, declarative bootstrap, and offline rotate-key emit system_mutation audits
- **WHEN** `ReapExpiredMultipartUploads`, `ReapExpiredS3Credentials`, `ScanBucketWorkflow`, startup declarative bootstrap, or offline `snowy rotate-key` execute with auditing enabled
- **THEN** each emits structured `system_mutation` audit events (with pre-execution `intent` checks in strict mode) and surfaces any `EmitOutcome` failures via metrics and diagnostic logs
