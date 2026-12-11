---
title: Monitoring & Integrity
weight: 4
---

SnowyS3 includes health probes, a JSON status endpoint, Prometheus metrics, and background workers that clean up crash leftovers and detect silent disk corruption.

## Health probes and status

| Endpoint | Auth required | Purpose |
| :--- | :--- | :--- |
| `GET /snowy` | None | Minimal HTML status page showing version, OpenAPI link, and `Status: OK` or `Status: Degraded` |
| `GET /snowy/healthz` | None | Liveness probe (`200 OK` immediately) |
| `GET /snowy/readyz` | None | Readiness probe (verifies `snowy.sqlite`, plus `vectors.sqlite` when opened) |
| `GET /snowy/api/v1/status` | None | JSON status: version, bucket count, corruption counts, scrubber state, and safe audit summary |
| `GET /snowy/api/v1/openapi.json` | None | OpenAPI 3.1 specification for the Control-Plane API |
| `GET /snowy/metrics` | `admin` or `auditor` Bearer token *(unless `--metrics-public`)* | Prometheus metrics |

For distroless containers or scripts without `curl`, use the built-in probe command:

```sh
snowy healthcheck --probe readyz
```

---

## Background integrity workers

### Crash-orphan sweeper

Runs at startup and periodically to clean up artifacts left by power loss or `SIGKILL`:

- Removes stale staging files in `cas/staging/` and `buckets/*/.snowy-staging/` while leaving active in-flight uploads untouched.
- Removes unreferenced `cas` blob files on disk after confirming zero references across current versions, noncurrent versions, and active multipart uploads.

### Throttled bit-rot scrubber

Verifies stored data in the background, prioritizing the oldest unchecked items first. Tune frequency and disk I/O with `--scrubber-interval` (default `24h`; `0` disables) and `--scrubber-budget` (default `100MiB/min`; `0` = unlimited).

- **Unencrypted `cas` blobs:** Verifies SHA-256 against stored metadata and flags corruption if missing or mismatched.
- **SSE-S3 `cas` blobs:** Verifies ciphertext SHA-256, unwraps the blob's DEK using configured master keys, and authenticates every 64 KiB AES-256-GCM chunk tag. If the master key is missing or mismatched while ciphertext SHA-256 is intact, the blob is counted as *unverifiable* rather than corrupted so reads recover once key configuration is fixed.
- **SSE-C `cas` blobs:** Verifies ciphertext SHA-256 without needing the customer key, catching physical disk bit-rot on customer-encrypted objects.
- **`filetree` objects:** Flags corruption when a file's size and modification time still match SQLite while its SHA-256 mismatches (distinguishing silent bit-rot from an intentional external edit).

### What happens when corruption is detected

- **Fail-closed reads:** Reading a corrupted object returns `500 InternalError` instead of silently serving bad bytes.
- **Degraded status:** Corruption surfaces immediately on `GET /snowy` (`Status: Degraded`), `GET /snowy/api/v1/status`, `snowy status`, and Prometheus integrity gauges.
- **Self-healing (`cas`):** Re-uploading an intact copy with the same SHA-256 atomically replaces the corrupted blob on disk and clears the corruption flag.

---

## Prometheus metrics

All metric labels use strictly bounded enums or bucket names—never object keys, encryption keys, user IDs, or client IPs. Series for deleted buckets are pruned automatically. Standard Go runtime metrics (`go_*`) are also exported.

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `snowy_http_requests_total` | Counter | `method`, `plane`, `status_class` | Total HTTP requests |
| `snowy_http_request_duration_seconds` | Histogram | `method`, `plane` | HTTP request latency |
| `snowy_s3_operations_total` | Counter | `operation`, `status` | S3 API operations processed |
| `snowy_bucket_logical_bytes` | Gauge | `bucket`, `storage_type` | Logical bytes per bucket (versions + staged parts) |
| `snowy_bucket_objects` | Gauge | `bucket`, `storage_type` | Committed versions and delete markers per bucket |
| `snowy_auth_outcomes_total` | Counter | `mechanism`, `outcome` | Authentication and authorization outcomes |
| `snowy_integrity_corrupted_objects` | Gauge | — | Objects flagged corrupted or referencing corrupted blobs |
| `snowy_integrity_corrupted_blobs` | Gauge | — | CAS blobs flagged corrupted |
| `snowy_integrity_unverifiable_blobs` | Gauge | — | SSE-S3 blobs whose DEK could not be unwrapped during the last scrub |
| `snowy_scrubber_last_run_timestamp_seconds` | Gauge | — | Unix timestamp of the last completed scrubber run |
| `snowy_lifecycle_runs_total` | Counter | `outcome` | Non-dry-run lifecycle runs (`success` / `error`) |
| `snowy_lifecycle_expired_objects_total` | Counter | `bucket` | Current objects and orphaned delete markers expired |
| `snowy_lifecycle_expired_versions_total` | Counter | `bucket` | Noncurrent versions permanently expired |
| `snowy_lifecycle_aborted_multiparts_total` | Counter | `bucket` | Incomplete multipart uploads aborted by lifecycle |
| `snowy_audit_events_total` | Counter | `category`, `outcome` | Audit events recorded |
| `snowy_audit_dropped_total` | Counter | — | Audit events dropped when all sinks failed |
| `snowy_audit_sink_errors_total` | Counter | `sink` | Audit sink errors (`stdout`, `file`, `webhook`) |
| `snowy_webhook_deliveries_total` | Counter | `status` | Bucket webhook deliveries (`succeeded`, `retrying`, `failed`, `skipped`) |
| `snowy_webhook_dropped_total` | Counter | — | Bucket webhook events dropped due to full queue or shutdown |
| `snowy_webhook_queue_depth` | Gauge | — | Queued bucket webhook notifications waiting in memory |
| `snowy_vector_indexes_total` | Gauge | — | Total vector indexes across persistent and memory stores |
| `snowy_vector_items_total` | Gauge | — | Total vector items across all indexes |
| `snowy_vector_queries_total` | Counter | `metric` | Similarity queries by distance metric (`cosine`, `euclidean`) |
| `snowy_vector_mutations_total` | Counter | `operation` | Vector mutations (`create_index`, `delete_index`, `put`, `delete`) |
| `snowy_vector_cleanup_dropped_total` | Counter | — | Async object-delete vector cleanup events dropped |
