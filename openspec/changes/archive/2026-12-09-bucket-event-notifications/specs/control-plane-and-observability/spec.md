# Delta Specification: Control Plane and Observability

## ADDED Requirements

### Requirement: Pure In-Memory Bucket Event Dispatcher, Control-Plane Notification API, and Bounded Metrics
SnowyS3 SHALL deliver bucket event notifications via a pure in-memory dispatcher (`internal/notifications`, zero hot-path SQLite writes, `--webhook-queue-size`/`--webhook-concurrency`, graceful shutdown drain, 5-attempt exponential retries with capped `Retry-After`, fast-fail on non-retryable `4xx`/`3xx`, 100-entry per-target ring) with Control-Plane `/buckets/{bucket}/notifications` & `/webhooks/{name}/deliveries`, OpenAPI 3.1 parity, `409` delete guard, and bounded webhook metrics.

#### Scenario: In-memory dispatcher handles retries, fast-fail, redirect block, read-only SQLite, graceful drain, and 409 delete guard
- **WHEN** S3 events match bucket rules targeting healthy, `500`, `429` (`Retry-After`), `400`, `302`, disabled, and read-only SQLite-backed webhook targets, an operator queries `/snowy/api/v1/webhooks/{name}/deliveries` and `/snowy/metrics`, attempts `DELETE /snowy/api/v1/webhooks/{name}` while referenced, and initiates graceful shutdown
- **THEN** dispatch performs zero SQLite writes, retries transient `500`/`429` errors to success, fast-fails `400` and blocked `302` after one attempt, skips disabled targets cleanly, drains queued deliveries on shutdown, exposes bounded ring records and Prometheus counters/gauges, and rejects deleting referenced targets with `409 Conflict` until bucket rules are cleared
