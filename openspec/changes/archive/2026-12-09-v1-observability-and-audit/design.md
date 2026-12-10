# Design: Phase 4 — Observability Overhaul, Diagnostic Logging & Audit Completeness

## Context

Phase 4 modernizes SnowyS3's metrics, tracing, structured logging, audit coverage, and readiness probe semantics without breaking existing `snowy_*` Prometheus metrics or zero-config homelab ergonomics.

## Decisions

### 1. OTel Metrics SDK + Prometheus Exporter (`internal/metrics/`)

- **SDK & Exporter**: Replace the 1,483-LOC hand-rolled `sync.RWMutex` text encoder with `go.opentelemetry.io/otel/sdk/metric` and `go.opentelemetry.io/otel/exporters/prometheus`.
- **Clean Prometheus Compatibility**:
  - Construct a dedicated `prom.NewRegistry()` per `metrics.Registry` and register `collectors.NewGoCollector()` alongside the OTel Prometheus exporter (`prometheus.WithRegisterer(promReg)`, `prometheus.WithoutScopeInfo()`, `prometheus.WithoutTargetInfo()`, `prometheus.WithoutCounterSuffixes()`, `prometheus.WithoutUnits()`).
  - Configure an explicit histogram bucket view (`metric.WithView(...)`) for `snowy_http_request_duration_seconds` with boundaries `{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}`.
  - Use synchronous OTel counters/histograms (`Int64Counter`, `Float64Histogram`) for hot-path lock-free recording (`snowy_http_requests_total`, `snowy_http_request_duration_seconds`, `snowy_s3_operations_total`, `snowy_auth_outcomes_total`, `snowy_lifecycle_runs_total`, `snowy_audit_events_total`, `snowy_audit_dropped_total`, `snowy_audit_sink_errors_total`, `snowy_webhook_deliveries_total`, `snowy_webhook_dropped_total`).
  - Use OTel asynchronous observable instruments (`Int64ObservableGauge`, `Int64ObservableCounter`) for dynamic/prunable state (`snowy_bucket_logical_bytes`, `snowy_bucket_objects`, `snowy_lifecycle_expired_objects_total`, `snowy_lifecycle_expired_versions_total`, `snowy_lifecycle_aborted_multiparts_total`, `snowy_integrity_corrupted_objects`, `snowy_integrity_corrupted_blobs`, `snowy_integrity_unverifiable_blobs`, `snowy_scrubber_last_run_timestamp_seconds`, `snowy_webhook_queue_depth`) so `PruneBucket` immediately stops emitting deleted bucket series cleanly without retaining stale label sets.
  - Note on zero-initialized scalar gauges/counters: `snowy_audit_dropped_total`, `snowy_webhook_dropped_total`, `snowy_webhook_queue_depth`, `snowy_integrity_*`, and `snowy_scrubber_last_run_timestamp_seconds` are initialized/observed so they always appear in exposition output just like before.
- **Package Decomposition**:
  - `labels.go`: bounded enum constants, allowlists, normalization helpers, `StatusClass`, `S3StatusFromCode`.
  - `instruments.go`: `Registry` struct, OTel MeterProvider & instrument wiring, hot-path `Record*` / `Set*` / `PruneBucket` / `InstrumentHTTP` methods.
  - `exporter.go`: Prometheus gather/encode (`WritePrometheus`) and `statusRecorder` HTTP wrapper.
  - `integrity_cache.go`: `IntegritySummary`, `QueryIntegritySummary`, TTL-cached bucket + integrity refresh (`defaultRefreshTTL = 5 * time.Second`) with mutex/singleflight deduplication, `SetRefreshTTL`, and `InvalidateCache` test/mutation helpers.
- **Unified `/snowy/metrics` Auth & Audit**:
  - Extract shared Bearer token extraction, Control-Plane error code classification, and request-ID/audit helpers between `middleware/` and `handlers/metrics/` (or mount `/snowy/metrics` through shared `middleware` helpers) while preserving `--metrics-public`, `GET`/`HEAD` handling, `401`/`403` JSON envelopes, and `X-Request-Id`.

### 2. Opt-In OTel Tracing (OTLP)

- **Config Surface**: Add `OTEL` fields on `snowycfg.TelemetryConfig`: `OTELEndpoint`, `OTELServiceName`, `OTELSampleRatio` (`*float64`), `OTELHeaders` (`map[string]string`), plus test-only `TracerProvider trace.TracerProvider`.
- **Wiring into `go.laravel.com`**:
  - Because `bootstrap.New` keeps `Env: config.NewEnv(nil)` to prevent ambient `.env`/env leakage, populate `lcfg.Tracing` explicitly ONLY when `OTELEndpoint != ""` (or pass `opts.TracerProvider` when injected in tests).
  - Normalize `OTELEndpoint` (if it does not end in `/v1/traces`, append `/v1/traces` matching OTLP/HTTP convention, or accept full `/v1/traces` URLs). Default `ServiceName` to `"snowys3"` when unset, `Sampler` to `"parentbased_traceidratio"` when `OTELSampleRatio` is set (else `"parentbased_always_on"`).
  - When `OTELEndpoint == ""` and `TracerProvider == nil`, `lcfg.Tracing.Endpoint` stays `""`, so `go.laravel.com` does not allocate a tracer provider or exporter.
- **S3 & Website Boundary Spans**:
  - `s.App.Context(r.Context())` attaches `go.laravel.com`'s active tracer into context.
  - In `internal/s3` (`ServeHTTP` and `WebsiteHandler.ServeBucket`), extract incoming W3C `traceparent`/`tracestate` via `propagation.TraceContext{}.Extract(...)`, start an OTel span via `tracing.Start(ctx, ...)` (which is a zero-alloc no-op when tracing is inactive), attach `s3.operation`, `s3.bucket`, `http.request.method`, `http.response.status_code`, and `request_id`, mark span error on 5xx, and propagate the span context through `rc.r = rc.r.WithContext(ctx)` so SQLite queries, `slog.*Context` logs (`trace_id`/`span_id`), and audit events share one trace.

### 3. Diagnostic Logging, Stream Purity & Access Logging

- **JSON-Mode Stderr Purity**:
  - In `internal/cli/cli.go`, only print the human `SnowyS3 listening on ...` banner when resolved log format is `text` (JSON mode already emits `"snowys3 server started"` structured JSON via `Server.logStartupSummary`).
  - In `actions/bootstrap.go`, add `LogFormat string` to `StartupBootstrapConfig`: when `LogFormat == "json"`, emit dev admin credentials / setup token notices via structured `slog` (note: carefully avoid redacting the bootstrap password/token notice when intentionally emitted? Actually `audit.SanitizeLogAttr` redacts keys containing `"password"` / `"token"`, so either log a dedicated structured JSON record or use safe notice formatting — wait: we should check tests and security rules! Spec says secrets must never leak into logs in production, while dev/first-boot setup token is printed for the operator on first boot; in JSON mode we can emit a valid JSON line to `stderr` with `level`, `msg`, and explicit fields without raw unstructured text, OR log via a clean JSON encoder directly to `stderr` for the one-time operator bootstrap notice so `stderr` stays 100% valid JSONL!). Emitting valid JSON to `stderr` for the one-time first-boot dev password / setup token preserves operator usability AND keeps `stderr` 100% parseable JSONL without weakening `audit.SanitizeLogAttr`!
- **Pure `snowy restore` Stdout**:
  - When `cfg.AuditLevel != "off"` and (`cfg.AuditLogPath == ""` || `cfg.AuditStdout`), audit JSONL is written to `stdout`. In that case write `summary.String()` to `cmd.ErrOrStderr()` instead of `cmd.OutOrStdout()`.
- **Request-ID Context Correlation**:
  - Inject S3/Website `reqID` (`x-amz-request-id`) and metrics `reqID` into `r.Context()` via `go.laravel.com/log.With(ctx, "request_id", reqID)` so `web.LogHandler` automatically attaches `request_id` to every `slog.*Context` call.
  - Add `RequestID string` to `notifications.Event` and log it on every delivery warning/error/drop/target-resolution exhaustion log.
- **Diagnostic Logging Blind Spots**:
  - Auth (`actions/auth.go`, `actions/users.go`, `actions/keys.go`, `actions/tokens.go`): Warn on login lockout (`429`), failed login attempts, disabled account attempts, and Error on bearer DB lookup errors.
  - Encryption/SSE (`internal/sse/`, `actions/encryption.go`): Warn/Error on live SSE-S3 DEK unwrap/decrypt failures and key rotation batch/row failures (with blob/credential/webhook IDs, never key material).
  - Storage/SQLite (`internal/sqlitex/gate.go`, `internal/storage/`): Warn on SQLite busy/locked retries, quota exceeded rejections, disk-floor rejections, and `dirty_scan` flips.
  - Website (`internal/s3/website_serve.go`): Error on 5xx internal website serving errors with bucket/key/request_id.
  - Background & Lifecycle (`jobs/`, `workflows/scan_bucket.go`, `internal/notifications/dispatcher.go`, `internal/server/server.go`): Info/Warn/Error on reaper runs with errors or reaped counts, `ScanBucketWorkflow` failures, notification target-resolution exhaustion, migration start/failure, and shutdown drain timeouts.
- **Opt-In Access Logging**:
  - Add `AccessLog bool` to `TelemetryConfig`, `--access-log` / `SNOWY_SERVER_ACCESS_LOG` (default `false`).
  - When enabled, `Server` wraps dispatched requests to log one structured `InfoContext` record (`"http request"`, `plane`, `method`, `path`, `operation`, `status`, `bytes`, `duration_ms`, `request_id`, `remote_ip`) to `s.logger()` on `stderr` (never logging query strings/secrets).

### 4. Audit Completeness & `/snowy/readyz` Contract

- **Control-Plane Target Identity**:
  - Add `ResourceType string` (`json:"resource_type,omitempty"`) and `ResourceID string` (`json:"resource_id,omitempty"`) to `audit.Event` and sanitize both in `Dispatcher.prepareEventLocked`.
  - Populate `ResourceType`/`ResourceID` in `middleware/audit.go` from route path params (`user`, `bucket`, `key`, `token`, `backup`, `webhook`, `run_id`) and via `middleware.SetAuditResource(ctx, resourceType, resourceID)` in `POST` create handlers (`users`, `keys`, `tokens`, `buckets`, `backups`, `webhooks`, `bootstrap`, `login`) once the resource is created!
- **Close Remaining Audit Gaps**:
  - Offline `snowy rotate-key`: add `--log-level`, `--log-format`, `--audit-level`, `--audit-log-path`, `--audit-stdout` flags/env vars matching `snowy restore`, emit `system_mutation` `Encryption.RotateKey` audit events (`EmitIntent` + `EmitOutcome`), and keep `stdout` pure if audit writes to `stdout`.
  - Background mutators: emit `system_mutation` audit events (with strict-mode `EmitIntent` check before mutating and `EmitOutcome` after) in `ReapExpiredMultipartUploads` (`Storage.ReapMultipartUploads`), `ReapExpiredS3Credentials` (`Auth.ReapExpiredCredentials`), `ScanBucketWorkflow` (`Filetree.ScanBucket`), and `actions/bootstrap.go` declarative admin creation (`Bootstrap.DeclarativeAdmin`).
  - S3 `POST /{bucket}` (`handlePostObject`): skip top-level `emitAuditIntent()` in `ServeHTTP` for `S3OpPostObject`, authenticate & parse multipart fields first (emitting `S3Authenticate` failure audit if auth fails), then emit `rc.emitAuditIntent()` with resolved actor and key BEFORE calling `PutObject` (failing with `503 ServiceUnavailable` if strict audit fails).
  - S3 `OPTIONS` and malformed/unrouted S3 requests: when `disp.ShouldAudit(audit.CategoryDataRead)` (`--audit-level=all`), emit `data_read` outcome events for `Options`, `parseTarget` errors, `validateAndResolveSubresource` errors, and `resolveRoute` errors.
  - Cross-link `ControlPlane.CreateBackup` ↔ `Backup.Create`: propagate `request_id` and `run_id` between `handlers/backups`, `actions/backups.go`, and `internal/backups/backups.go` (setting `ResourceType: "backup"`, `ResourceID: info.Name` on Control-Plane audit state and `RequestID` on `Backup.Create` audit event).
  - Strict-mode pre-execution `EmitIntent` checks in `Backups.Create` / `Delete`, `Scrubber.Run`, `Watcher` reconciliation mutations, and `Restore.Run`; surface `EmitOutcome` errors via diagnostic logs + metrics (already counted by `Dispatcher` and logged by `Dispatcher.logSinkError`, plus log warning when strict `EmitOutcome` returns an error at call sites).
- **`/snowy/readyz` Contract**:
  - Add `draining atomic.Bool` to `Server`, set to `true` immediately when shutdown begins (`ctx.Done()` in `ServeListener` or `Close()`).
  - In `handleReadyz`, return `503 Service Unavailable` when `s.draining.Load()` OR `(s.Audit != nil && s.Audit.IsStrict() && !s.Audit.Status().Healthy)` OR SQLite `SELECT 1` fails. Keep `handleHealthz` returning `200 OK` unconditionally.
