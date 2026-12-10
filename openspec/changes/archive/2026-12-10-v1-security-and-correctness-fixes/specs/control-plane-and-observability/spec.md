## MODIFIED Requirements

### Requirement: Unified /snowy Landing Page, Probes, and REST Namespace
All non-S3 endpoints MUST live under `/snowy` on non-virtual-hosted requests so `snowy` remains the sole reserved top-level path: `GET /snowy` serves a minimal static HTML landing page linking to `/snowy/api/v1/openapi.json` (omitting version and integrity/corruption counts), `GET /` redirects to `/snowy` ONLY when unauthenticated and `Accept` prefers `text/html`, `/snowy/healthz`/`readyz` serve probes, and `/snowy/api/v1/*` serves the REST API.

#### Scenario: Kubernetes readiness probe under /snowy
- **WHEN** an unauthenticated probe client requests `GET /snowy/healthz` and `GET /snowy/readyz`
- **THEN** `/snowy/healthz` returns `200 OK` immediately and `/snowy/readyz` verifies database responsiveness before returning `200 OK`

#### Scenario: Unauthenticated GET /snowy serves minimal landing page without version or corruption disclosure
- **WHEN** an unauthenticated client requests `GET /snowy` (including while SQLite integrity records corrupted objects or blobs)
- **THEN** the server responds with `200 OK` HTML containing the SnowyS3 title and a link to `/snowy/api/v1/openapi.json` without disclosing the server version or SQLite integrity/corruption counts

#### Scenario: Unsigned non-browser GET / receives 403 AccessDenied instead of redirect
- **WHEN** an S3 client without `Accept: text/html` sends an unsigned `GET /` without query parameters
- **THEN** the server returns `403 AccessDenied` XML rather than `302 Found` to `/snowy`

### Requirement: Twelve-Factor Structured Diagnostic Logging
SnowyS3 SHALL emit all diagnostic `slog` records strictly to `stderr` via the configured scoped logger (never bypassing level/format/redaction via unscoped default `slog` calls), configurable via `--log-level` and `--log-format` (`json` in prod, `text` in `--dev`). One unified logger MUST be wired across `laravel.App`, `server`, `s3`, `actions`, `handlers`, and workers to correlate IDs, redact secrets, and log unexpected non-canceled worker/scheduler exit errors.

#### Scenario: Production defaults to JSON info logs on stderr and --dev defaults to text
- **WHEN** `snowy serve` starts without `--log-format` in production versus under `--dev`
- **THEN** production emits structured JSON `slog` records at `info` level to `stderr` (never `stdout`) with all secrets redacted, while `--dev` emits `text` `slog` records to `stderr`

#### Scenario: S3 and Control-Plane internal errors log structured diagnostics correlated by request_id
- **WHEN** an S3 or Control-Plane request triggers a 5xx, CAS, SSE, or SQLite error
- **THEN** the server logs a structured `slog` error record to `stderr` carrying the matching `request_id` (and `trace_id`/`span_id` when present) without exposing raw credentials or customer keys

#### Scenario: Unexpected background worker or scheduler exit logs structured error
- **WHEN** the in-process queue worker or scheduler exits with a non-context-canceled error while the server is running
- **THEN** the server logs a structured `slog` error record to the configured logger rather than silently discarding the error

### Requirement: Hard-Coded Audit Secret Denylist and HKDF-SHA256 PII Redaction
Audit and diagnostic log scrubbing MUST enforce a hard-coded denylist excluding `Authorization`, SigV4 signatures, `X-Amz-Signature`, `X-Amz-Security-Token`, `SSE-C` keys, Bearer tokens, bare `snowy_tok_`/`snowy_setup_` tokens, cookies, passwords, master keys, and bodies. `--audit-redact-pii` (`none|hmac|omit`) SHALL govern `key` and `source_ip` via HKDF-SHA256 (`"snowys3-audit-pii-hmac-v1"`) from `--secret-key`, failing startup if `hmac` lacks `--secret-key`.

#### Scenario: Secrets and SSE-C keys never leak into audit logs regardless of PII setting
- **WHEN** clients send requests or internal logs/errors contain Bearer tokens, bare `snowy_tok_` or `snowy_setup_` tokens, passwords, SigV4 `Authorization` headers, presigned `X-Amz-Signature` query parameters, or `x-amz-server-side-encryption-customer-key` headers
- **THEN** none of those secret values or request/response bodies appear anywhere in emitted audit JSONL records or diagnostic logs

#### Scenario: PII redaction modes apply verbatim, deterministic HKDF-HMAC, or omission to key and source_ip
- **WHEN** identical uploads occur under `--audit-redact-pii=hmac` (with a persistent `--secret-key`) versus `--audit-redact-pii=omit`
- **THEN** `hmac` replaces `key` and `source_ip` with deterministic `hmac-sha256:<hex>` digests (identical across repeated events and matching `snowy audit hash`) with zero cleartext leakage, while `omit` removes `key` and `source_ip` from the JSONL records

#### Scenario: Startup fails closed when hmac PII redaction lacks a persistent secret key
- **WHEN** `snowy serve` is configured with `--audit-redact-pii=hmac` and no persistent `--secret-key` (even under `--dev`)
- **THEN** startup fails non-zero before binding the listener
