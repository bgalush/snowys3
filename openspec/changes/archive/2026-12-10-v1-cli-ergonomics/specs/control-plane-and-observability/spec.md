# Delta Specification: control-plane-and-observability

## MODIFIED Requirements

### Requirement: Audit Delivery Modes, Multi-Sink Quorum, and Strict Fail-Closed Guards
`--audit-mode` SHALL support `best-effort` (default, 1-stage `outcome`, fail-open) and `strict` (2-stage `intent` with file `fsync` before execution plus `outcome` after). Multi-sink quorum succeeds if at least one sink succeeds; if all fail on `intent` under `strict`, HTTP requests MUST return `503`, background/offline mutators MUST abort pre-mutation, `/snowy/readyz` MUST return `503` while quorum is lost, and `/snowy/healthz` MUST stay `200`.

#### Scenario: Best-effort sink failure preserves request availability and surfaces degraded status
- **WHEN** `--audit-mode=best-effort` is active and all configured audit sinks fail during `PutObject`
- **THEN** `PutObject` still succeeds, `snowy_audit_sink_errors_total` and `snowy_audit_dropped_total` increment, a rate-limited `slog.Error` is emitted to `stderr`, `GET /snowy/api/v1/status` reports `audit.healthy: false`, and `/snowy/readyz` remains `200 OK`

#### Scenario: Strict mode aborts audited mutations pre-execution with 503 while keeping probes reachable
- **WHEN** `--audit-mode=strict` is active and all configured audit sinks fail before an S3 `PutObject`, Control-Plane `POST /snowy/api/v1/buckets`, or background mutator run
- **THEN** the server rejects `PutObject` with `503 ServiceUnavailable` S3 XML and `POST /snowy/api/v1/buckets` with JSON `503 Service Unavailable` without creating the object or bucket, aborts strict-audited background mutations pre-execution, returns `503 Service Unavailable` from `GET /snowy/readyz` while strict quorum is lost, and keeps `GET /snowy/healthz` reachable at `200 OK`

#### Scenario: Strict mode multi-sink quorum survives single-sink outage
- **WHEN** `--audit-mode=strict` is configured with both `file` and `stdout` sinks and the `file` sink fails while `stdout` succeeds
- **THEN** audited operations continue succeeding with both `"intent"` and `"outcome"` records written to `stdout`, `/snowy/readyz` stays `200 OK`, and `snowy_audit_sink_errors_total{sink="file"}` increments

#### Scenario: Background reapers, scan workflow, declarative bootstrap, and offline rotate-key emit system_mutation audits
- **WHEN** `ReapExpiredMultipartUploads`, `ReapExpiredS3Credentials`, `ScanBucketWorkflow`, startup declarative bootstrap, or offline `snowy encryption rotate --offline` execute with auditing enabled
- **THEN** each emits structured `system_mutation` audit events (with pre-execution `intent` checks in strict mode) and surfaces any `EmitOutcome` failures via metrics and diagnostic logs
