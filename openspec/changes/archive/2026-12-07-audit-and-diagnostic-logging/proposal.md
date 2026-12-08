# Proposal

## Why

Following SnowyS3's `v0.5.0` release (at-rest `SSE-S3`/`SSE-C` encryption and master key rotation), operators running SnowyS3 in production require structured operational diagnostics and a dedicated, forensically complete security and data-plane audit trail. Currently `snowy serve` exposes no CLI log-level/format controls, leaves data-mutating server paths (S3 data plane, Control Plane, lifecycle, backups, and periodic orphan sweeps) largely unlogged, and has no structured audit subsystem—making incident response, data-loss forensics, and compliance auditing difficult.

## What Changes

- **Core Diagnostic `slog` & Audit Engine, Full Server Instrumentation, Metrics & Status (PR 8A):**
  - Wire 12-factor structured diagnostic logging (`slog` on `stderr`, `--log-level` `debug|info|warn|error` defaulting to `info`, `--log-format` `text|json` defaulting to `json` in production and `text` in `--dev`) cleanly into `bootstrap/` (`laravel.App`) and `internal/server/` using `slog.*Context(ctx, ...)` so `request_id`, `run_id`, `job_id`, `workflow_run`, and optional `trace_id`/`span_id` propagate consistently.
  - Add structured operational diagnostic logs across server boot/shutdown (strictly redacting secrets), `internal/maintenance/sweeper.go`, `internal/maintenance/scrubber.go`, `internal/lifecycle/`, `internal/backups/`, `internal/watch/`, `internal/s3/`, and Control-Plane `handlers/`.
  - Implement a dedicated, strictly off-SQLite append-only JSONL audit subsystem (`internal/audit/`, `schema_version: 1`, `"stream": "audit"`) with a pluggable `Sink` interface, `StdoutSink`, and pure-Go stdlib `RotatingFileSink` (`0600` file / `0750` parent dir perms, size/backups/age/gzip rotation, per-write `fsync` support, and `SIGHUP` reopen).
  - Support tiered audit scopes (`--audit-level`: `off` | `control` | `mutations` | `all`, defaulting to `mutations` in production and `off` in `--dev`), `stdout`-by-default vs. `--audit-log-path` exclusive file routing with opt-in `--audit-stdout=true` dual-sink redundancy, and `best-effort` (1-stage fail-open) vs. `strict` (2-stage `intent`/`outcome` synchronous fail-closed with at-least-one-sink quorum, pre-mutation `503 Service Unavailable`, `/snowy/healthz` & `/snowy/readyz` exemption, and destructive background mutator pause for orphan sweeper and lifecycle expiration).
  - Enforce an always-on hard-coded secret redaction denylist across diagnostics and audit logs, plus configurable `--audit-redact-pii` (`none` | `hmac` | `omit`) using HKDF-SHA256 key derivation from `--secret-key` (`info = "snowys3-audit-pii-hmac-v1"`) with fail-fast startup validation when `hmac` is configured without a persistent `--secret-key`.
  - Instrument all S3 data-plane operations, Control-Plane endpoints, and server-initiated data mutations (`system_mutation`: sweeper unlinks, scrubber corruption flags, lifecycle expirations, `filetree --watch` syncs/prunes) with audit events carrying canonical fields and optional W3C `traceparent` / OTel span-context `trace_id`/`span_id`.
  - Export bounded Prometheus audit metrics (`snowy_audit_events_total{category,outcome}`, `snowy_audit_dropped_total`, `snowy_audit_sink_errors_total{sink}`) at `/snowy/metrics` and expose an `audit` health/config summary on `GET /snowy/api/v1/status` with OpenAPI 3.1 parity.
- **CLI Flags, `SIGHUP` Reopen, `snowy audit hash`, `snowy status`, `snowy restore` Logging/Audit, Docs & OpenSpec Archive (PR 8B):**
  - Wire all 1:1 `snowy serve` logging and audit CLI flags & `SNOWY_SERVER_*` environment variables, startup validation (`hmac` requires persistent `--secret-key`), and `SIGHUP` signal handling calling `Server.ReopenAudit()` in `internal/cli/`.
  - Add offline host utility `snowy audit hash [value]` (`--stdin`, `--secret-key` / `SNOWY_SERVER_SECRET_KEY` / `--secret-key-file`) for computing deterministic `hmac-sha256:<hex>` lookups against `hmac`-redacted audit logs.
  - Update `snowy status` to render audit configuration and health across `table`/`json`/`yaml`, and wire structured diagnostic logging and `system_mutation` audit recording into `snowy restore`.
  - Add CLI end-to-end tests (`tests/cli/`), update Hugo documentation (`site/`: CLI reference, audit & observability guide, Docker 12-factor and systemd/`logrotate` deployment guides), sync and archive this change, and ship `v0.6.0`.

## Capabilities

### New Capabilities

### Modified Capabilities
- `control-plane-and-observability`: Add 12-factor structured diagnostic `slog` (`stderr`, unified with `laravel.App`, `request_id`/`run_id`/optional `trace_id`/`span_id`), dedicated off-SQLite append-only JSONL audit subsystem (`schema_version: 1`, `off`/`control`/`mutations`/`all` scopes, `stdout` + pure-Go rotating `file` sinks + `SIGHUP` reopen, `best-effort` vs. 2-stage `strict` multi-sink quorum fail-closed with `503` and probe exemptions, hard secret denylist + HKDF-SHA256 `hmac`/`omit` PII redaction), bounded Prometheus audit metrics, and `audit` object on `GET /snowy/api/v1/status` + OpenAPI 3.1.
- `cli-and-config`: Wire 1:1 `snowy serve` flags and `SNOWY_SERVER_*` variables for diagnostic logging (`--log-level`, `--log-format`) and audit (`--audit-level`, `--audit-mode`, `--audit-log-path`, `--audit-stdout`, `--audit-log-max-size`, `--audit-log-max-backups`, `--audit-log-max-age`, `--audit-log-compress`, `--audit-redact-pii`), `SIGHUP` audit reopen loop, `snowy audit hash` host command, `snowy status` audit output, and `snowy restore` diagnostic/audit instrumentation.
- `storage-quotas-and-integrity`: Require structured `slog` + `system_mutation` audit instrumentation (correlated by `run_id`) on orphan sweeper, bit-rot scrubber, bucket lifecycle, `filetree --watch`, online backups, and offline `snowy restore`, plus `--audit-mode=strict` pre-mutation pause/skip behavior when all audit sinks fail during destructive background sweeper or lifecycle runs.

## Impact

- `internal/audit/` (new package: `event.go`, `redact.go`, `sink.go`, `stdout_sink.go`, `file_sink.go`, `dispatcher.go`, unit & race tests)
- `internal/logging/` or `bootstrap/` (`logger.go`, `app.go`), `services/services.go`, `internal/server/` (`server.go`, `trace.go`)
- `internal/s3/` (`handler.go`, `bucket_handlers.go`, `object_handlers.go`, `multipart_handlers.go`, `post_handlers.go`, `encryption_handlers.go`, `lock_handlers.go`)
- `handlers/` (`status/status.go`, `sessions/`, `bootstrap/`, `users/`, `tokens/`, `keys/`, `buckets/`, `bucketgrants/`, `bucketscan/`, `bucketlifecycle/`, `backups/`, `encryption/`), `routes/api.go`, `internal/openapi/openapi.json`
- `internal/metrics/metrics.go`, `internal/maintenance/` (`sweeper.go`, `scrubber.go`), `internal/lifecycle/engine.go`, `internal/backups/backups.go`, `internal/watch/watcher.go`, `internal/restore/`
- `internal/cli/` (`cli.go`, `config.go`, `cmd_auth.go`, `cmd_audit.go`, `cmd_backups_profiles.go`)
- `tests/feature/`, `tests/integration/`, `tests/cli/`, `site/content/docs/`
