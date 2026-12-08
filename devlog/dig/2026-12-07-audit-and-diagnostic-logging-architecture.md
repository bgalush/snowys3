# Audit and Diagnostic Logging Architecture for a Single-Node S3 Server

Related: [SQLite Concurrency and Storage Locking](../adr/2026-12-06-sqlite-concurrency-and-storage-locking.md), [Top-Level HTTP Boundary and Proxy Isolation](../adr/2026-12-06-top-level-http-boundary-and-proxy-isolation.md), [At-Rest Envelope Encryption and SSE Boundaries](../adr/2026-12-07-at-rest-envelope-encryption-and-sse-boundaries.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [Storage Quotas and Integrity](../../openspec/specs/storage-quotas-and-integrity/spec.md), [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md)

## Question

How should SnowyS3 separate diagnostic/operational logs from security and data-plane audit logs—while honoring 12-factor container/systemd ergonomics, protecting SQLite read/write throughput, bounding log volume and rotation complexity, avoiding PII/secret leaks, and giving operators an unambiguous forensic record if data is ever lost or corrupted?

## Approach

1. Audited SnowyS3's current logging, request-ID, RBAC, encryption, and storage-layout primitives across `bootstrap/app.go`, `internal/server/server.go`, `internal/s3/handler.go`, `internal/s3/errors.go`, `internal/maintenance/sweeper.go`, `internal/maintenance/scrubber.go`, `internal/watch/watcher.go`, `internal/lifecycle/`, `internal/backup/`, `go.mod`, `openspec/specs/control-plane-and-observability/spec.md`, and `go.laravel.com@v0.2.0`'s built-in `docs/logging.md` and `docs/tracing.md`.
2. Compared production audit and access-logging architectures across four reference systems with different availability vs. compliance trade-offs: **HashiCorp Vault** (audit devices), **MinIO** (console logs vs. audit webhook + event queue), **Kubernetes `kube-apiserver`** (policy-driven auditing), and **AWS** (CloudTrail S3 data events vs. S3 server access logs), alongside the **12-Factor App** logging model and **OpenTelemetry** (`otel/log` v1, Events model, and `otelslog`).
3. Evaluated each design dimension against SnowyS3's concrete constraints: single static binary (`CGO_ENABLED=0`), single-writer SQLite `WriterGate` with lock-free `GET`/`Range` reads, split storage paths (`--db-dir`, `--cas-dir`, `--backups-dir`), and existing HKDF-SHA256 master key derivation (`--secret-key`).

## Findings

### 1. Current Baseline in SnowyS3 (`v0.5.0`)

- **No CLI log configuration (despite built-in framework support):** `bootstrap/app.go` isolates `laravel.App` from host `.env` files via `Env: config.NewEnv(nil)` (`bootstrap/app.go:125`) and passes `cfg.Logger *slog.Logger` (falling back to `slog.Default()`). `snowy serve` does not yet wire `--log-level` or `--log-format` into `laravel.App`'s built-in `LOG_*` configuration (`stderr`/`stdout`/`daily`, `text`/`json`, per-package levels, `X-Request-Id`).
- **OpenTelemetry SDK already compiled in:** `go.mod` (`lines 55–63`) already pulls `go.opentelemetry.io/otel v1.47.0` (`otel/trace`, `otel/log`, `otel/metric`, `otel/sdk`, `otlptracehttp`) transitively via `go.laravel.com@v0.2.0`. Laravel for Go already instruments Control-Plane HTTP requests, SQLite queries/transactions (with automatic SQL literal & query-string redaction), queued jobs, scheduled tasks, and workflows, and automatically injects `trace_id`/`span_id` into JSON `slog` output whenever `OTEL_EXPORTER_OTLP_*` is enabled—currently inactive only because `config.NewEnv(nil)` isolates environment variables and the raw `/` S3 data plane sits outside `laravel.App`.
- **Uneven diagnostic coverage on data-mutating paths:**
  - `internal/maintenance/scrubber.go` logs `Error` on corrupted/missing CAS blobs and `filetree` objects and `Info` on recovery.
  - `internal/watch/watcher.go` logs `Warn` on queue overflow and reconcile failures.
  - `internal/maintenance/sweeper.go` logs `Info` only on pre-boot startup orphan sweeps (`sweeper.go:128`), not on periodic background unlinks.
  - `internal/s3/handler.go` accepts `Logger *slog.Logger` (`handler.go:43`) and mints a 32-char uppercase hex `x-amz-request-id` (`handler.go:145`), yet emits virtually no request/error/mutation logs; Control-Plane `handlers/`, `internal/lifecycle/`, and `internal/backup/` emit no structured operational logs at all.
- **Reusable primitives already exist:**
  - `x-amz-request-id` generation (`internal/s3/errors.go`),
  - Trusted-proxy client IP resolution (`internal/server/`),
  - Bounded Prometheus metrics and the `auditor` RBAC role (`handlers/metrics/metrics.go`),
  - HKDF-SHA256 domain-separated key derivation from `--secret-key` (`internal/sse/`),
  - Split-volume path conventions (`--db-dir`, `--cas-dir`, `--backups-dir`).

### 2. Three Distinct Telemetry Streams (Do Not Conflate)

Production storage and security systems separate operational diagnostics from audit trails because they serve different consumers, retention policies, and failure modes. For SnowyS3, there are **three distinct streams**:

| Stream | Core Question | SnowyS3 Examples | Relative Volume | Destination Class |
| :--- | :--- | :--- | :--- | :--- |
| **Diagnostic / Operational Logs** | *"What is the server doing internally, and why did an operation fail?"* | Boot config summary, SQLite/CAS/SSE I/O errors, bit-rot scrubber findings (`corrupted_at`), orphan sweeper unlinks, lifecycle runs, `filetree` watcher syncs/overflows, backup/restore progress, panics | Low–Medium | 12-factor `slog` (`stderr`/`stdout`, `text` or `json`) |
| **Control-Plane & Security Audit** | *"Who changed identity, permissions, or bucket/security posture?"* | `login`/`logout`/auth failures, user/token/key create & revoke, grants/RBAC, bucket create/delete/`?force=true`, versioning, Object Lock, `BypassGovernanceRetention`, encryption/lifecycle/CORS/policy changes, key rotation, backup triggers | Very low (tens–thousands/day) | Structured JSONL audit sink(s) |
| **Data-Plane Access & Mutation Audit** | *"Who created, modified, deleted, or read which object?"* | `PutObject`, `DeleteObject`, `DeleteObjects`, `CopyObject`, `RenameObject`, `CompleteMultipartUpload`, `GetObject`, `HeadObject`, `List*` (including anonymous & presigned URL traffic) | High (especially reads) | Structured JSONL audit sink(s) — **never SQLite** |

### 3. The Data-Loss Forensics Lens: Mutations vs. Reads

If an operator needs to reconstruct *"what happened when object X disappeared or came back corrupted at 02:14 UTC?"*, the required forensic evidence spans **every actor that can mutate bytes or metadata**:

1. **Client data mutations:** `PutObject` (overwrite), `DeleteObject`, `DeleteObjects`, `CompleteMultipartUpload`/`AbortMultipartUpload`, `CopyObject`, `RenameObject`, `DELETE /snowy/api/v1/buckets/{bucket}?force=true`, retention/legal-hold mutations.
2. **Server-initiated data mutations:** Orphan sweeper blob unlinks, bit-rot scrubber corruption flags, lifecycle expirations, `filetree --watch` syncs/prunes, `snowy restore`.
3. **Internal errors on those exact operations:** GCM authentication tag mismatch, `EXDEV`/rename rollback, SQLite lock/busy errors, disk full.

Crucially, **capturing 100% of mutations (control-plane + data-plane writes/deletes + system background mutations) provides complete data-loss forensics at 1–5% of the log volume of logging every `GetObject`/`HeadObject` read**. Read-event logging (`GetObject`, `HeadObject`, `List*`, anonymous & presigned downloads) serves confidentiality and exfiltration compliance rather than corruption forensics, and should therefore be independently selectable via audit scope levels.

**Correlation glue:** Propagating a shared `request_id` (existing `x-amz-request-id` on S3, `X-Request-Id` on `/snowy/api/v1/*`) and `run_id` (on sweeper, scrubber, lifecycle, watcher, and backup jobs) into **both** diagnostic `slog` lines and audit records allows instant cross-stream reconstruction (including `bucket`, `version_id`, and `blob_hash`).

### 4. Industry Comparison

| System | Operational vs. Audit Split | Delivery & Failure Semantics | Rotation & Backpressure | PII & Secret Protection |
| :--- | :--- | :--- | :--- | :--- |
| **HashiCorp Vault** | Dedicated pluggable audit devices (`file`, `syslog`, `socket`) separate from server logs | **Synchronous, fail-closed:** request fails if *all* enabled audit devices fail; docs recommend >=2 redundant devices so a single broken sink does not cause an outage | External (`logrotate` + `SIGHUP` reopen); full audit disk halts the server if no fallback sink is healthy | Automatically **HMAC-SHA256 hashes** sensitive fields (tokens, secrets, payload values) with a device salt to allow correlation without cleartext |
| **MinIO** | Console logs on `stdout`; structured JSON audit logs shipped to HTTP webhook / Kafka targets | **Async, fail-open** with optional local disk-backed spill queue (`MINIO_AUDIT_EVENT_QUEUE_DIR` + `DIR_MAX_SIZE`); prioritizes storage availability | Bounded spill directory + remote collector retention | Header filter denylist (`Authorization`, `x-amz-security-token`); records `api.name`, `requestID`, `remoteHost`, `userAgent`, response status |
| **Kubernetes `kube-apiserver`** | `stderr` diagnostic logs; separate policy-driven audit backend (`log` file or `webhook`) | **Fail-open** by default (webhook supports `batch`, `blocking`, `blocking-strict`), paired with Prometheus drop counters; policy **levels** (`None`, `Metadata`, `Request`, `RequestResponse`) & **stages** (`RequestReceived`, `ResponseStarted`, `ResponseComplete`, `Panic`) | Built-in file rotation flags (`--audit-log-maxage`, `--audit-log-maxbackup`, `--audit-log-maxsize`) | `Metadata` level omits request/response bodies; secrets excluded by policy |
| **AWS (CloudTrail + S3 Server Access Logs)** | Two distinct systems: CloudTrail Data Events (JSON API/IAM identity, near real-time) + S3 Server Access Logs (flat-file HTTP telemetry, best-effort) | Both async / best-effort (CloudTrail ~5 min; Access Logs best-effort with possible lag/duplicates) | Written to a target S3 bucket with lifecycle expiration | CloudTrail captures IAM identity & API params; Access Logs capture anonymous/presigned downloads, `bytes_sent`, `turnaround_ms`, `version_id`, TLS version |

Because SnowyS3 is a single binary controlling both authentication and HTTP streaming, it can unify CloudTrail's identity/API semantics and S3 Server Access Logs' HTTP/presigned/anonymous/byte-count telemetry into **one canonical JSONL schema**.

### 5. Architectural Implications Specific to SnowyS3

1. **Keep diagnostic logs (`slog`) strictly 12-factor (`stderr`):**
   - Expose `--log-level` (`debug|info|warn|error`, default `info`) and `--log-format` (`text|json`, default `text` on TTY or `json` selectable).
   - Do not build custom file rotation for diagnostic logs; `systemd`/journald, Docker, and Kubernetes already own `stderr`/`stdout` capture and rotation.
2. **Never write audit logs to SQLite:**
   - Writing hot-path S3 audit rows to SQLite would violate SnowyS3's zero-SQLite-writes `GET`/`Range` read guarantee and contend with `WriterGate` (see [SQLite Concurrency and Storage Locking](../adr/2026-12-06-sqlite-concurrency-and-storage-locking.md)).
   - Equally important for forensics: **if SQLite itself becomes corrupted or runs out of space on `--db-dir`, an external append-only audit stream survives intact**, whereas an in-database audit table fails with the database.
3. **Composable audit sinks (12-factor default, optional local file, optional future webhook):**
   - **`stdout` sink (12-factor):** Emits versioned JSONL tagged with `"stream":"audit"` (cleanly separable from `stderr` diagnostic logs, or filterable in Vector/FluentBit/Loki/jq) with zero extra volume mounts or rotation config.
   - **File sink (`--audit-log-path`):** Aligns with SnowyS3's split-volume flags (`--db-dir`, `--cas-dir`, `--backups-dir`) so operators can isolate audit logs onto a dedicated mount. Because SnowyS3 is a single static binary, supporting **built-in size/count/age rotation** (`0600` file perms, optional gzip) **plus `SIGHUP` file reopen** serves both zero-dependency homelab installs and Linux servers using external `logrotate`.
   - **Async batched HTTP webhook sink (deferrable to a follow-up):** Bounded ring buffer + batch POST for SIEM/Loki ingestion; same event schema.
4. **Tiered audit scope levels (`--audit-level`):**
   - `off`: No audit stream (diagnostic `slog` only).
   - `control`: Auth, RBAC, users/tokens/keys, bucket/config/Object Lock/encryption/lifecycle/policy mutations, key rotation, backups.
   - `mutations`: `control` + every S3 object/version/multipart write/overwrite/delete + every server-initiated data mutation (sweeper unlink, scrubber corruption mark, lifecycle expiration, `filetree` watcher prune, `snowy restore`).
   - `all`: `mutations` + S3 reads (`GetObject`, `HeadObject`, `List*`, `GetObjectAttributes`, including anonymous and presigned URLs).
5. **Availability vs. compliance failure mode (`--audit-mode`):**
   - **Default `best-effort` (fail-open):** Never block S3 reads/writes or nightly backups if an audit sink fills up or fails; instead increment bounded Prometheus counters (`snowy_audit_dropped_total`, `snowy_audit_sink_errors_total`), emit rate-limited `slog.Error` alerts, and surface degraded status.
   - **Opt-in `strict` (Vault-style fail-closed):** Synchronous write (with optional `fsync`) before committing/responding; if *all* configured audit sinks fail, reject audited requests with `503 Service Unavailable`.
6. **Non-negotiable secret denylist + Vault-style opt-in PII pseudonymization:**
   - **Always redacted (hard-coded, cannot be disabled):** `Authorization`, SigV4 signatures, `X-Amz-Signature`, `X-Amz-Security-Token`, `x-amz-server-side-encryption-customer-key`, Bearer tokens, session cookies, passwords, `--secret-key`, `--previous-secret-keys`, and object/request bodies.
   - **Configurable PII handling (`--audit-redact-pii`: `none` | `hmac` | `omit`):** Object keys (`hr/alice-passport.pdf`), user metadata, and client IPs are PII in regulated environments. In `hmac` mode, SnowyS3 can derive a dedicated **HKDF-SHA256 subkey from `--secret-key`** (using a distinct info string such as `"snowys3-audit-pii-hmac-v1"`, following the same domain separation established in [At-Rest Envelope Encryption and SSE Boundaries](../adr/2026-12-07-at-rest-envelope-encryption-and-sse-boundaries.md)) to emit deterministic keyed hashes (`hmac-sha256:<hex>`)—removing cleartext PII from logs while preserving cross-event correlation.
7. **Canonical JSONL audit record fields (`schema_version: 1`):**
   - `schema_version`, `timestamp` (UTC RFC3339Nano), `request_id` / `run_id`, optional `trace_id` & `span_id` (populated when an active OTel span or W3C `traceparent` is present; omitted otherwise), `category` (`control` | `data_mutation` | `data_read` | `system_mutation`), `action`, `actor` (`user_id`, `access_key_id`, `auth_type`: `bearer`|`sigv4`|`presigned`|`anonymous`|`system`), `source_ip` (trusted-proxy resolved), `user_agent` (optional/bounded), `bucket`, `key`, `version_id`, `blob_hash`, `bytes_in`, `bytes_out`, `status_code`, `error_code`, `duration_ms`, and security context flags (`bypass_governance`, `sse_mode`, `force_delete`).

### 6. Relationship to OpenTelemetry and `go.laravel.com`

OpenTelemetry and audit logging are complementary layers, not substitutes:

- **What OpenTelemetry solves:** Distributed tracing (`trace_id`/`span_id` across upstream callers -> SnowyS3 S3/Control-Plane handlers -> SQLite/CAS/SSE operations), performance attribution, and unified OTLP shipping (`otel/log` v1 + `otelslog` bridge + OTel Events model) into collectors such as Grafana/Loki/Tempo/Jaeger/Sentry.
- **What OpenTelemetry does *not* replace:** OTel pipelines are explicitly built to sample, batch, drop under backpressure, and fail open so telemetry never harms availability. OTel does not provide an unsampled security/compliance contract, Vault-style `--audit-mode strict` (fail-closed) semantics, S3-specific secret redaction + HKDF-HMAC PII pseudonymization, audit scope tiers (`off`/`control`/`mutations`/`all`), or zero-collector single-VM ergonomics.
- **How to align both cleanly without premature scope creep:**
  1. **Cooperate with `go.laravel.com`'s `slog` pipeline:** Wire SnowyS3's `--log-level` / `--log-format` cleanly into `laravel.App` rather than maintaining a second conflicting logger, and consistently pass request/job/workflow `ctx` into `slog.*Context(ctx, ...)` so `request_id`, `job_id`, `workflow_run`, and active `trace_id`/`span_id` propagate automatically.
  2. **Future-proof the audit schema & sink interface now:** Include optional `trace_id`/`span_id` on audit records (read from `trace.SpanContextFromContext(ctx)` or W3C `traceparent`) and keep audit delivery behind a pluggable `Sink` interface (`stdout` and rotating local JSONL file first—both already ingestible by an OTel Collector's `filelog` receiver—with native OTLP Logs/Events and HTTP webhook sinks addable later without schema churn).
  3. **Keep full OTel tracing/export cleanly separable:** Because `go.opentelemetry.io/otel v1.47.0` is already in `go.mod`, wiring opt-in `--otel-endpoint` / `OTEL_*` forwarding (for `laravel.App` + S3 data-plane spans) adds virtually zero dependency overhead and can be delivered either as a thin opt-in slice or a dedicated follow-up without blocking core audit & diagnostic logging.

### 7. Open Design Questions for Specification (`/grill-me`)

1. **Default behavior out of the box:** Should `--audit-level` default to `off` (opt-in) or `control` / `mutations` on `stdout`?
2. **Stream separation:** Diagnostic `slog` on `stderr` + audit JSONL on `stdout`, or both on `stdout` discriminated by `"stream"`?
3. **File rotation dependency vs. stdlib:** Minimal pure-Go built-in size/count rotator vs. `gopkg.in/natefinch/lumberjack.v2` vs. `SIGHUP`-only external `logrotate`?
4. **Scope of `v0.6.0`:** Ship Diagnostic `slog` + Audit (`stdout` + rotating file + `best-effort`/`strict` + `hmac` PII + optional `trace_id`/`span_id` correlation) first and defer async HTTP webhooks / full OTLP tracing/export, or also forward opt-in `OTEL_EXPORTER_OTLP_*` tracing into `laravel.App` + S3 in the same milestone?
5. **Tamper-evidence:** Is plain append-only JSONL sufficient for v1, or is an optional per-file SHA-256 hash chain desirable for compliance deployments?

## Sources

- SnowyS3 codebase (`v0.5.0`, commit `cd242d0`): `bootstrap/app.go`, `go.mod`, `internal/server/server.go`, `internal/s3/handler.go`, `internal/s3/errors.go`, `internal/maintenance/sweeper.go`, `internal/maintenance/scrubber.go`, `internal/watch/watcher.go`, `handlers/metrics/metrics.go`
- `go.laravel.com@v0.2.0`: `docs/logging.md`, `docs/tracing.md`
- OpenTelemetry Specification — Logs & Events Data Model / Go Logs API v1 (`go.opentelemetry.io/otel/log`): https://opentelemetry.io/docs/specs/otel/logs/
- HashiCorp Vault Documentation — Audit Devices (fail-closed semantics, multi-device redundancy, HMAC-SHA256 salting): https://developer.hashicorp.com/vault/docs/audit
- Kubernetes Documentation — Auditing (stages, policy levels, log backend rotation flags, webhook backend modes): https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/
- MinIO Documentation — Audit Logging & Audit Event Queue (`MINIO_AUDIT_EVENT_QUEUE_DIR`, webhook targets, header filters): https://min.io/docs/minio/linux/operations/monitoring/collect-minio-logs-using-webhook.html
- AWS Documentation — Logging Amazon S3 API calls using AWS CloudTrail (recommended data events vs. server access logs): https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html
- AWS Documentation — Logging requests using Amazon S3 server access logging (best-effort delivery, HTTP telemetry): https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html
- The Twelve-Factor App — XI. Logs (event streams to `stdout`/`stderr`): https://12factor.net/logs
