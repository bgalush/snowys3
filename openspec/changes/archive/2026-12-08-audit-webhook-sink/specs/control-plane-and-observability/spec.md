# Delta Specification: Control Plane and Observability

## ADDED Requirements

### Requirement: Shared SSRF-Hardened Outbound Webhook Engine and Audit Webhook Sink
SnowyS3 SHALL provide a shared SSRF-hardened outbound webhook engine (`internal/webhook/`) enforcing HTTPS-by-default in production, dial-time IP validation with literal-IP dialing and TLS 1.2+ SNI preservation, disabled HTTP redirects, bounded `64 KiB` response drains, configurable timeouts, Standard Webhooks HMAC-SHA256 signing, Bearer auth, and CloudEvents v1.0 Binary Mode headers. `internal/audit/webhook_sink.go` (`Name() == "webhook"`) SHALL deliver `application/x-ndjson` audit batches asynchronously under `best-effort` (with graceful shutdown drain and async error/drop/health reporting) and synchronously per event under `strict` multi-sink quorum, reporting safe `"webhook"` sink status and bounded `sink="webhook"` Prometheus metrics without leaking raw URLs or secrets.

#### Scenario: Audit webhook sink delivers signed NDJSON batches in best-effort mode and participates in strict quorum
- **WHEN** `--audit-webhook-url` is configured under `best-effort` (healthy vs. `500` receiver) and under `strict` (sole failing sink vs. paired with `--audit-log-path`)
- **THEN** `best-effort` batches signed NDJSON with graceful shutdown drain and fails open on receiver `500` while incrementing `snowy_audit_sink_errors_total{sink="webhook"}` and `snowy_audit_dropped_total` and marking `audit.healthy: false`; `strict` fails closed with `503` pre-mutation when all sinks fail and succeeds when paired with a healthy `file` sink
