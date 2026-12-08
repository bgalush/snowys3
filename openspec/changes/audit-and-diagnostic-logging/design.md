# Design

## Context

See `proposal.md` for motivation. In SnowyS3 `v0.5.0`, `bootstrap/app.go` isolates `laravel.App` from host `.env` files via `config.NewEnv(nil)` and injects a single `*slog.Logger` (defaulting to `slog.Default()`), while `snowy serve` exposes no CLI controls for log level or format. `internal/s3/handler.go` already mints a 32-character uppercase hex `x-amz-request-id`, `internal/server/` resolves client IPs strictly against `--trusted-proxies`, `internal/metrics/metrics.go` exports bounded Prometheus metrics, `internal/sse/` establishes domain-separated HKDF-SHA256 subkey derivation from `--secret-key`, and `go.laravel.com@v0.2.0` already pulls `go.opentelemetry.io/otel` and propagates `request_id`/`job_id`/`workflow_run`/`trace_id`/`span_id` through `slog.*Context(ctx, ...)`. Meanwhile, S3 `GET`/`Range` reads are strictly lock-free with zero SQLite writes, and all SQLite mutations serialize through `sqlitex.WriterGate`.

Phase 8 (`v0.6.0`) delivers structured diagnostic logging and a dedicated append-only audit subsystem across two vertical-slice PRs: **PR 8A** (core `internal/audit/` engine, unified diagnostic `slog`, full server/S3/Control-Plane/background-job instrumentation, Prometheus metrics, `/snowy/api/v1/status` + OpenAPI 3.1, unit/race/feature/integration tests) and **PR 8B** (`snowy serve` flags & `SNOWY_SERVER_*` env vars, `SIGHUP` reopen loop, `snowy audit hash`, `snowy status` audit rendering, `snowy restore` logging/audit, CLI tests, Hugo docs, and OpenSpec archive).

## Goals / Non-Goals

**Goals:**
- Unify diagnostic logging (`slog` on `stderr`, `--log-level`, `--log-format`) across `laravel.App`, `internal/server/`, `internal/s3/`, Control-Plane `handlers/`, and all background data-touching workers (`sweeper`, `scrubber`, `lifecycle`, `backups`, `watch`, `restore`) with consistent `request_id`/`run_id` and optional `trace_id`/`span_id` correlation.
- Build a strictly off-SQLite, append-only JSONL audit subsystem (`internal/audit/`, `schema_version: 1`, `"stream": "audit"`) behind a pluggable `Sink` interface (`StdoutSink` and zero-dependency pure-Go `RotatingFileSink`).
- Capture 100% of control-plane changes, client S3 writes/deletes, and server-initiated data mutations by default in production (`--audit-level=mutations`, `--dev` default `off`) while allowing opt-in full read auditing (`all`) without touching SQLite.
- Support both `best-effort` (default, fail-open with bounded Prometheus drop/error counters and rate-limited error logs) and `strict` (Vault-style 2-stage `intent`/`outcome` synchronous fail-closed with at-least-one-sink quorum, pre-mutation HTTP `503 Service Unavailable`, probe exemptions, and destructive background mutator pause).
- Enforce a hard-coded non-disableable secret redaction denylist plus configurable PII redaction (`none` | `hmac` | `omit`) backed by domain-separated HKDF-SHA256 (`"snowys3-audit-pii-hmac-v1"`) and an offline `snowy audit hash` operator CLI helper.
- Keep `trace_id`/`span_id` fields and the `Sink` interface cleanly forward-compatible with future OTLP/webhook/hash-chain extensions.

**Non-Goals:**
- Full opt-in OTel tracing/export (`OTEL_EXPORTER_OTLP_*` forwarding into `laravel.App` and S3 spans) — deferred cleanly to a follow-up.
- Native OTLP Logs/Events exporter sink — deferred (both `stdout` and rotating JSONL files are already ingestible by an OTel Collector `filelog` receiver).
- Async batched HTTP audit webhook sink — deferred (pluggable via `audit.Sink` without schema changes).
- Tamper-evident per-file SHA-256 hash chaining — deferred.
- Storing audit records in SQLite or building custom file rotation for `stderr` diagnostic logs.

## Decisions

1. **Unified 12-Factor Diagnostic Logger (`stderr` Only, Shared with `laravel.App`):**
   - Construct one configured `*slog.Logger` targeting `os.Stderr` (or injected `io.Writer` in tests) honoring `--log-level` (`debug|info|warn|error`, default `info`) and `--log-format` (`text|json`, default `json` in production, `text` in `--dev`).
   - Pass this logger into `bootstrap.Config.Logger`, `laravel.App`, `services.Services`, `internal/s3.Config`, and background workers, using a custom context-aware `slog.Handler` wrapper (or `go.laravel.com` logger wiring) so `slog.*Context(ctx, ...)` automatically attaches `request_id`, `run_id`, `job_id`, `workflow_run`, and optional `trace_id`/`span_id`.
   - Emit structured boot/shutdown summaries with a strict secret scrubber so `--secret-key`, `--previous-secret-keys`, passwords, tokens, and `SSE-C` headers can never appear in diagnostic output.
   - *Alternative rejected:* Maintaining separate loggers for `laravel.App` and `internal/s3/` or rotating diagnostic log files inside the binary; dual loggers produce inconsistent formats and break correlation, while `systemd`/Docker/Kubernetes already rotate `stderr`.

2. **Dedicated Off-SQLite Audit Package (`internal/audit/`) and Canonical JSONL Schema (`schema_version: 1`):**
   - Never touch SQLite from `internal/audit/`. Define an immutable `Event` struct serialized as single-line JSONL with:
     - Envelope: `schema_version` (`1`), `stream` (`"audit"`), `timestamp` (UTC `time.RFC3339Nano`), `stage` (`"intent"` | `"outcome"`).
     - Correlation: `request_id` (HTTP `x-amz-request-id` / `X-Request-Id`), `run_id` (background/offline jobs), optional `trace_id` & `span_id` (`omitempty`, read from `trace.SpanContextFromContext(ctx)` or validated W3C `traceparent` header).
     - Classification & actor: `category` (`control` | `data_mutation` | `data_read` | `system_mutation`), `action`, `actor` (`user_id`, `access_key_id`, `auth_type`: `bearer` | `sigv4` | `presigned` | `anonymous` | `system`), `source_ip` (trusted-proxy resolved), `user_agent` (truncated to a bounded max length, e.g., 256 bytes).
     - Resource & telemetry: `bucket`, `key`, `version_id`, `blob_hash`, `bytes_in`, `bytes_out`, `status_code`, `error_code`, `duration_ms`.
     - Security context: `bypass_governance`, `sse_mode`, `force_delete` (all `omitempty` when false/empty).
   - *Alternative rejected:* Storing audit events in a SQLite table; doing so destroys zero-write `GET`/`Range` reads, increases `WriterGate` contention, and fails simultaneously with SQLite corruption or `--db-dir` exhaustion.

3. **Tiered Audit Scope Filtering (`off` | `control` | `mutations` | `all`):**
   - Scope checks run fast in memory inside `Dispatcher.ShouldAudit(category)`:
     - `off`: records nothing (no-op dispatcher).
     - `control`: `category == "control"` only.
     - `mutations` (production default): `control`, `data_mutation`, and `system_mutation`.
     - `all`: all four categories including `data_read` (`GetObject`, `HeadObject`, `ListObjects*`, `ListObjectVersions`, `ListBuckets`, `GetObjectAttributes`, `GetObjectTagging`, including anonymous & presigned URL traffic).
   - `--dev` defaults to `off` to keep local terminal output clean, while both production and `--dev` accept explicit overrides via `--audit-level` / `SNOWY_SERVER_AUDIT_LEVEL`.
   - *Alternative rejected:* Defaulting production to `off` (leaves operators blind to data loss by default) or `all` (generates excessive read-volume noise out of the box).

4. **Sink Interface, Stream Routing, and Zero-Dependency Pure-Go Rotating File Sink:**
   - Define `type Sink interface { Name() string; Write(line []byte, sync bool) error; Reopen() error; Close() error }`.
   - Routing rule:
     - If `--audit-log-path` is empty: enable `StdoutSink` (`Name() == "stdout"`).
     - If `--audit-log-path` is non-empty: enable `RotatingFileSink` (`Name() == "file"`) ONLY, unless `--audit-stdout=true` is also set, in which case both `file` and `stdout` sinks are registered.
   - `RotatingFileSink` (`internal/audit/file_sink.go`): pure Go stdlib (`os`, `compress/gzip`, `sync.Mutex`), creates parent directories with `0750` and active/rotated files with `0600`, serializes writes under a mutex, tracks current file size, rotates when `maxSize > 0 && currentSize+len(line) > maxSize` into timestamped backups (optionally gzipped when `--audit-log-compress=true`), prunes backups exceeding `--audit-log-max-backups` or `--audit-log-max-age`, calls `file.Sync()` when `sync == true` (`strict` mode), and closes/reopens the configured path cleanly on `Reopen()` (`SIGHUP`) for external `logrotate` compatibility.
   - `Server.ReopenAudit() error` delegates to `Dispatcher.Reopen()`, wired to `os/signal` `syscall.SIGHUP` in `snowy serve` (no-op on platforms without `SIGHUP`), and `Server.Close()` flushes/closes all audit sinks during graceful shutdown.
   - *Alternative rejected:* Importing `lumberjack.v2` (adds third-party dependency without native per-write `fsync` or `SIGHUP` reopen) or omitting built-in rotation (hurts zero-dependency single-VM setups).

5. **Two Delivery Modes (`best-effort` vs. 2-Stage `strict` Quorum + Background Mutator Pause):**
   - `best-effort` (default): `RecordIntent` is a no-op; `RecordOutcome` writes once (`sync = false`) to every configured sink. On sink error, increment `snowy_audit_sink_errors_total{sink}`, mark sink health degraded (`audit.healthy = false`), emit rate-limited `slog.Error`, and if all sinks fail increment `snowy_audit_dropped_total`—never returning an error to callers.
   - `strict`: `RecordIntent` writes `"stage": "intent"` synchronously (`sync = true`) to every configured sink before executing the audited action; `RecordOutcome` writes `"stage": "outcome"` (`sync = true`) after completion.
   - **Quorum rule:** A dispatch succeeds if **at least one** configured sink succeeds; it returns an error only if **all** configured sinks fail (individual sink failures still increment `snowy_audit_sink_errors_total{sink}` and emit rate-limited warnings).
   - **HTTP enforcement:** If `RecordIntent` fails across all sinks under `strict`, reject the request *before* mutating state with HTTP `503 Service Unavailable`: S3 XML `ServiceUnavailable` on `/` and uniform JSON `503` error envelope on `/snowy/api/v1/*`. `/snowy/healthz` and `/snowy/readyz` are strictly exempt from auditing so liveness/readiness probes remain reachable.
   - **Background mutator enforcement:** Orphan sweeper (`internal/maintenance/sweeper.go`) and bucket lifecycle expiration (`internal/lifecycle/engine.go`) invoke `RecordIntent` before unlinking blobs or expiring objects/versions/multiparts. Under `strict`, if `RecordIntent` fails across all sinks, the job logs a loud `slog.Error`, skips/pauses destructive work for that cycle, and retries on the next scheduled tick once a sink recovers.
   - *Alternative rejected:* Post-mutation fail-closed writes (state already changed before detecting audit failure) or halting all sinks when one of two redundant sinks fails (defeats Vault-style multi-sink redundancy).

6. **Always-On Secret Denylist + Domain-Separated HKDF-SHA256 PII Redaction:**
   - Redaction runs inside `internal/audit/` immediately prior to JSON marshaling so callers cannot bypass it:
     - Hard-coded denylist scrubs any secret-bearing headers/fields (`Authorization`, SigV4 signatures, `X-Amz-Signature`, `X-Amz-Security-Token`, `x-amz-server-side-encryption-customer-key`, Bearer tokens, session cookies, passwords, `--secret-key`, `--previous-secret-keys`) and ensures request/response bodies are never attached to audit records.
     - `--audit-redact-pii`:
       - `none` (default): emit `key` and `source_ip` verbatim.
       - `hmac`: derive a dedicated 32-byte HMAC-SHA256 key from `--secret-key` using `HKDF-SHA256(ikm=--secret-key, salt=nil, info="snowys3-audit-pii-hmac-v1")` (strictly isolated from `internal/s3auth` `"snowy-s3-credential-v1"` and `internal/sse` `"snowy-sse-s3-kek-v1"`), zeroing intermediate IKM slices with `defer clear(...)`, and replace non-empty `key` and `source_ip` with `"hmac-sha256:" + hex.EncodeToString(mac)`.
       - `omit`: clear `key` and `source_ip` so `omitempty` omits them from JSONL output.
   - Startup validation fails fast if `--audit-redact-pii=hmac` is set without a persistent `--secret-key` (even in `--dev`), preventing silent ephemeral key changes across restarts.
   - `snowy audit hash [value]` (PR 8B) reuses the exact exported `audit.DerivePIIHMACKey` / `audit.HashPII` helper from `internal/audit/` with `--stdin` and `--secret-key` / `SNOWY_SERVER_SECRET_KEY` / `--secret-key-file` so operators compute identical lookup tokens offline.
   - *Alternative rejected:* Unsalted SHA-256 (vulnerable to IPv4/dictionary preimage reversal) or reusing an existing HKDF info label (violates cryptographic domain separation).

7. **Observability Surface (`/snowy/metrics`, `GET /snowy/api/v1/status`, OpenAPI 3.1):**
   - Register three bounded Prometheus metrics in `internal/metrics/metrics.go`:
     - `snowy_audit_events_total{category,outcome}` (`category` ∈ `{control,data_mutation,data_read,system_mutation}`, `outcome` ∈ `{success,denied,error,skipped}`)
     - `snowy_audit_dropped_total` (counter)
     - `snowy_audit_sink_errors_total{sink}` (`sink` ∈ `{stdout,file}`)
   - Extend `handlers/status/status.go` `Response` and `internal/openapi/openapi.json` with an `audit` object:
     ```json
     {
       "level": "mutations",
       "mode": "best-effort",
       "redact_pii": "none",
       "sinks": ["stdout"],
       "healthy": true,
       "dropped_total": 0,
       "sink_errors_total": 0
     }
     ```
     Notice `sinks` exposes only safe sink names (`"stdout"`, `"file"`), never raw filesystem paths or key material. When `audit.healthy` is `false` (and `level != "off"`), overall `status` degrades cleanly or surfaces `audit.healthy: false` so operators and `snowy status` immediately spot sink degradation.

## Risks / Trade-offs

- **Risk:** Under `--audit-mode=strict` with a single file sink, filling the audit disk or breaking `stdout` rejects all audited S3/Control-Plane mutations with `503` and pauses orphan/lifecycle deletion → **Mitigation:** Default to `best-effort` (fail-open), support dual-sink quorum (`--audit-log-path` + `--audit-stdout=true`), keep `/snowy/healthz` and `/snowy/readyz` exempt from auditing, and document audit-volume sizing and monitoring alerts on `snowy_audit_sink_errors_total`.
- **Risk:** Synchronous `fsync` per write in `strict` mode adds disk latency on high-write workloads → **Mitigation:** Only pass `sync = true` when `--audit-mode=strict` is explicitly enabled; `best-effort` skips per-line `fsync` and keeps writes fast.
- **Risk:** Rotating `--secret-key` changes `hmac-sha256:<hex>` digests emitted under `--audit-redact-pii=hmac` → **Mitigation:** Document that PII HMAC hashes are tied to the active `--secret-key` and provide `snowy audit hash --secret-key ...` so operators can hash search terms under either current or archived master keys during investigations.
- **Risk:** Unbounded `User-Agent` or malformed W3C `traceparent` headers could bloat JSONL lines or inject bogus trace IDs → **Mitigation:** Truncate `user_agent` to a strict byte cap (e.g., 256 bytes) and strictly validate W3C `traceparent` format (`00-<32-hex-non-zero>-<16-hex-non-zero>-<2-hex>`) before populating `trace_id`/`span_id`.
- **Risk:** High-frequency sink failures under `best-effort` could flood `stderr` with error logs → **Mitigation:** Rate-limit `slog.Error` sink failure logs inside `Dispatcher` (e.g., token bucket / cooldown per sink) while incrementing `snowy_audit_sink_errors_total` and `snowy_audit_dropped_total` accurately on every failed write.

## Migration Plan

1. Deploy `v0.6.0` binary; **zero SQLite schema migrations are required** because `internal/audit/` is strictly off-SQLite.
2. Existing production deployments automatically gain structured JSON `stderr` diagnostics (`--log-level=info`, `--log-format=json`) and `mutations`-level JSONL audit output on `stdout` (`best-effort` fail-open), while `--dev` defaults to human-readable `text` on `stderr` and `--audit-level=off`.
3. Operators wanting dedicated file-backed audit logs set `--audit-log-path /var/log/snowy/audit.jsonl` (optionally pairing `--audit-stdout=true` and `--audit-mode=strict` for fail-closed redundancy, or `--audit-redact-pii=hmac` with persistent `--secret-key`).
4. Rollback: Downgrading to `v0.5.0` requires removing only the new logging/audit flags/env vars; no database or storage format changes occur.
