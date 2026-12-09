# Proposal: Shared Hardened Outbound Webhook Engine & Audit HTTP Webhook Sink

## Why

Operators running SnowyS3 in security-sensitive and container-native environments need to ship canonical `schema_version: 1` NDJSON audit logs directly to SIEMs, log collectors, and HTTP receivers without mounting sidecar volumes or writing audit events to SQLite. At the same time, introducing server-initiated outbound HTTP requests requires a single fail-closed SSRF-hardened transport layer that both the audit webhook sink and future S3 bucket event notifications can share safely.

## What Changes

- Introduce the shared, zero-dependency, SSRF-hardened outbound webhook engine (`internal/webhook/`) with HTTPS-by-default URL validation, dial-time DNS resolution and literal-IP dialing (immune to TOCTOU DNS rebinding and IPv4-mapped IPv6 bypasses), disabled HTTP redirects, configurable per-delivery timeouts, bounded `64 KiB` response draining, Standard Webhooks HMAC-SHA256 signing/verification (`whsec_` + raw secrets), optional Bearer authentication, and CloudEvents v1.0 Binary Mode header helpers.
- Implement `internal/audit/webhook_sink.go` (`audit.Sink` named `"webhook"`) supporting non-blocking bounded in-memory NDJSON batching (`best-effort`) with graceful shutdown drain and async error/drop/health reporting to `audit.Dispatcher`, plus synchronous immediate 1-event NDJSON POST participation in multi-sink quorum (`strict`), zeroing secret and token bytes on `Close()`.
- Wire 1:1 `snowy serve` flags and `SNOWY_SERVER_*` / `*_FILE` environment variables (`--webhook-allowed-cidrs`, `--webhook-allow-http`, `--webhook-timeout`, `--audit-webhook-url`, `--audit-webhook-secret*`, `--audit-webhook-token*`, `--audit-webhook-batch-size`, `--audit-webhook-flush-interval`), bounded Prometheus `sink="webhook"` metrics, OpenAPI 3.1 `AuditSummary` schema parity, unit/integration/feature/CLI tests, and documentation.

## Capabilities

### Modified Capabilities

- `cli-and-config`: Adds 1:1 server webhook policy and audit webhook sink CLI flags, `SNOWY_SERVER_*` environment variables, mounted `*_FILE` secret loaders, `--dev` loopback/HTTP ergonomics, and fail-fast startup validation.
- `control-plane-and-observability`: Adds the shared SSRF-hardened outbound webhook engine contract, the composable `"webhook"` audit sink (`best-effort` batched NDJSON + `strict` synchronous quorum), safe `"webhook"` status reporting, and bounded `sink="webhook"` Prometheus error metrics.
