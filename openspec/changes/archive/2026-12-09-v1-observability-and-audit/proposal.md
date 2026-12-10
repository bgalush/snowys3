# Proposal

## Why

SnowyS3's observability and audit subsystems still carry pre-v1 architectural debt: `internal/metrics` uses a 1,483-LOC hand-rolled coarse-`RWMutex` Prometheus text encoder that runs SQLite integrity and bucket scans synchronously on every `/snowy/metrics` scrape, `handlers/metrics` duplicates Control-Plane Bearer auth and audit logic, `go.laravel.com` OpenTelemetry tracing is dormant, diagnostic logs have stream-purity and post-mortem blind spots across auth/SSE/storage/website/background tasks, Control-Plane audit events lack target resource identity (`resource_type`/`resource_id`), several mutators (`rotate-key`, reapers, scan workflow, declarative bootstrap, S3 `PostObject`/`OPTIONS`/malformed requests) have audit gaps, and `/snowy/readyz` stays `200 OK` during graceful drain or strict-mode audit failure.

## What Changes

- **OTel Metrics SDK & Unified `/snowy/metrics`**:
  - Replace the hand-rolled Prometheus text encoder in `internal/metrics/` with `go.opentelemetry.io/otel/sdk/metric` + `go.opentelemetry.io/otel/exporters/prometheus` configured to preserve all existing `snowy_*` metric names, types, help strings, and strictly bounded label allowlists alongside standard Go runtime collectors.
  - Split `internal/metrics/` cleanly by concern (`labels.go`, `instruments.go`, `exporter.go`, `integrity_cache.go`) with every function keeping `gocognit <= 35`.
  - Move SQLite integrity & bucket counts off the synchronous `/snowy/metrics` scrape path into a TTL-cached collector with singleflight/mutex deduplication and explicit cache invalidation.
  - Share Control-Plane Bearer authentication, request-ID propagation, and audit helpers with `/snowy/metrics` while preserving `--metrics-public` and `GET`/`HEAD` semantics.
- **Opt-in OpenTelemetry Tracing (OTLP)**:
  - Wire explicit opt-in OTel tracing configuration (`--otel-endpoint` / `SNOWY_SERVER_OTEL_ENDPOINT`, `--otel-service-name` / `SNOWY_SERVER_OTEL_SERVICE_NAME`, `--otel-sample-ratio` / `SNOWY_SERVER_OTEL_SAMPLE_RATIO`, `--otel-headers` / `SNOWY_SERVER_OTEL_HEADERS` + `*_FILE`) into `go.laravel.com` tracing (`lcfg.Tracing`) with zero overhead and zero env leakage when unset.
  - Instrument the S3 and Static Website HTTP boundary (`internal/server` / `internal/s3`) with OTel spans (operation, bucket, HTTP status, `request_id`) on the same tracer provider so Control-Plane and S3 spans share one pipeline and `slog` records automatically carry `trace_id` and `span_id`.
- **Diagnostic Logging, Stream Purity & Opt-in Access Logs**:
  - Suppress the unstructured startup banner in `internal/cli` when `--log-format=json`, and emit dev bootstrap password / setup token notices via structured `slog` in JSON mode while preserving readable notices in `text` mode.
  - Prevent `snowy restore` from mixing human-readable summary text with audit JSONL on `stdout` by writing the human summary to `stderr` when audit JSONL targets `stdout`.
  - Inject S3 `x-amz-request-id` into `r.Context()` so `web.LogHandler`/`slog` logs carry `request_id`, propagate originating `request_id` into webhook/notification deliveries and metrics error logs, and fill diagnostic logging blind spots across auth lockouts/failures, SSE decrypt/rotation failures, storage/SQLite retries/quotas/disk-floor/`dirty_scan`, website 5xx errors, background reapers, `ScanBucketWorkflow`, migrations, and shutdown drain timeouts.
  - Add opt-in `--access-log` (`SNOWY_SERVER_ACCESS_LOG`, default `false`) emitting structured HTTP access logs to `stderr`.
- **Audit Coverage Completeness & `/snowy/readyz` Contract**:
  - Add `resource_type` and `resource_id` (`omitempty`) fields to `audit.Event` and populate them across all Control-Plane routes/mutations.
  - Add audit + structured logging (`--log-level`, `--log-format`, `--audit-level`, `--audit-log-path`, `--audit-stdout`) to offline `snowy rotate-key`.
  - Emit `system_mutation` audit events from `ReapExpiredMultipartUploads`, `ReapExpiredS3Credentials`, `ScanBucketWorkflow`, and startup declarative bootstrap.
  - Fix S3 `POST /{bucket}` (`handlePostObject`) strict-mode intent & auth-failure audit, audit S3 `OPTIONS` preflight & malformed/unrouted S3 requests at `--audit-level=all`, cross-link `ControlPlane.CreateBackup` and `Backup.Create` via shared `request_id`/`run_id`, surface `EmitOutcome` failures via metrics/logs, and enforce strict-mode pre-execution `EmitIntent` checks in `Backups`, `Scrubber`, `Watcher`, and `Restore`.
  - Update `/snowy/readyz` to return `503 Service Unavailable` when the server is shutting down/draining OR when audit is in `strict` mode and `Audit.Status().Healthy == false` (keeping `/snowy/healthz` as lightweight `200 OK` liveness).

## Capabilities

### New Capabilities

- None (all requirements extend existing canonical capabilities).

### Modified Capabilities

- `control-plane-and-observability`: OTel Metrics SDK with cached integrity/bucket collection, opt-in OTel tracing across Control Plane & S3, stream-pure structured diagnostic logging + opt-in access logging, complete audit coverage with Control-Plane `resource_type`/`resource_id` and strict-mode background intents, and `/snowy/readyz` drain/strict-audit `503` contract.
- `s3-protocol`: S3 HTTP boundary OTel tracing & `request_id` context propagation, `POST /{bucket}` strict-mode intent and auth-failure audit ordering, and `--audit-level=all` auditing of `OPTIONS` preflight and malformed/unrouted S3 requests.
- `cli-and-config`: Opt-in `--otel-*` and `--access-log` flags/env vars on `snowy serve`, JSON-mode stderr stream purity, `snowy restore` stdout/stderr separation when audit targets stdout, and `--log-*`/`--audit-*` flags on offline `snowy rotate-key`.

## Impact

- Dependencies: adds `go.opentelemetry.io/otel/sdk/metric` and `go.opentelemetry.io/otel/exporters/prometheus` (plus `github.com/prometheus/client_golang` transitive/direct collector support) matching `go.opentelemetry.io/otel v1.47.0`.
- Packages modified: `internal/metrics/`, `handlers/metrics/`, `bootstrap/`, `internal/config/`, `internal/server/`, `internal/s3/`, `internal/audit/`, `middleware/`, `handlers/*`, `actions/`, `jobs/`, `workflows/`, `internal/backups/`, `internal/maintenance/`, `internal/watch/`, `internal/restore/`, `internal/notifications/`, `internal/sse/`, `internal/storage/`, `internal/sqlitex/`, `internal/cli/`, `services/`.
- Tests & specs: `internal/metrics/`, `internal/audit/`, `internal/server/`, `internal/s3/`, `internal/cli/`, `tests/feature/`, `tests/integration/`, and canonical `openspec/specs/{control-plane-and-observability,s3-protocol,cli-and-config}/spec.md`.
