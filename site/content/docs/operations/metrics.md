---
title: Prometheus Metrics
weight: 7
aliases:
  - /docs/operations/monitoring-and-integrity/
---

SnowyS3 exposes built-in health probes, a JSON status endpoint, and Prometheus metrics on the same HTTP port as the S3 API. For background orphan sweeping and bit-rot detection, see [Data Integrity](../integrity/).

## Health probes and status

| Endpoint | Auth required | Purpose |
| :--- | :--- | :--- |
| `GET /snowy` | None | Minimal static HTML landing page showing the SnowyS3 name and OpenAPI link |
| `GET /snowy/healthz` | None | Liveness probe returning 200 OK immediately |
| `GET /snowy/readyz` | None | Readiness probe verifying `snowy.sqlite` and `vectors.sqlite` when opened; returns 503 while draining or when strict-mode audit quorum is unavailable |
| `GET /snowy/api/v1/status` | None | JSON status: version, bucket count, corruption counts, scrubber state, and safe audit summary |
| `GET /snowy/api/v1/openapi.json` | None | OpenAPI 3.1 specification for the Control-Plane API |
| `GET /snowy/metrics` | Admin or auditor token unless `--metrics-public` | Prometheus metrics |

For distroless containers or scripts without `curl`, use the built-in probe command:

```sh
snowy healthcheck --probe readyz
```

---

## Prometheus scrape configuration

All SnowyS3 metrics use strictly bounded enums or bucket names as labels—never object keys, encryption keys, user IDs, or client IPs. Series for deleted buckets are pruned automatically, and standard Go runtime `go_*` metrics are exported alongside SnowyS3 metrics.

### Authenticated scraping

By default, `GET /snowy/metrics` requires a Control-Plane Bearer token belonging to an `admin` or `auditor` principal. Create a dedicated read-only auditor service account for Prometheus:

```sh
snowy user create prometheus --kind service --role auditor
snowy token create scrape --user prometheus
```

Then configure Prometheus to send the token using `authorization`:

```yaml
scrape_configs:
  - job_name: snowys3
    metrics_path: /snowy/metrics
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/snowy-metrics.token
    static_configs:
      - targets: ["s3.example.com"]
```

### Unauthenticated metrics

On an isolated private network or local loopback where Prometheus scrapes directly without credentials, pass `--metrics-public` (or set `SNOWY_SERVER_METRICS_PUBLIC=true`) to serve `GET /snowy/metrics` without Bearer authentication.

---

## Metric reference

<!-- BEGIN GENERATED: prometheus-metrics -->
| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `snowy_http_requests_total` | Counter | `method`, `plane`, `status_class` | Total number of HTTP requests handled by SnowyS3. |
| `snowy_http_request_duration_seconds` | Histogram | `method`, `plane` | HTTP request latency in seconds. |
| `snowy_s3_operations_total` | Counter | `operation`, `status` | Total number of S3 API operations processed. |
| `snowy_bucket_logical_bytes` | Gauge | `bucket`, `storage_type` | Logical bytes stored in each bucket including active staged multipart parts. |
| `snowy_bucket_objects` | Gauge | `bucket`, `storage_type` | Number of committed objects in each bucket. |
| `snowy_auth_outcomes_total` | Counter | `mechanism`, `outcome` | Total number of authentication and authorization outcomes. |
| `snowy_integrity_corrupted_objects` | Gauge | — | Current number of latest objects flagged as corrupted or referencing corrupted blobs. |
| `snowy_integrity_corrupted_blobs` | Gauge | — | Current number of CAS blobs flagged as corrupted. |
| `snowy_integrity_unverifiable_blobs` | Gauge | — | Number of SSE-S3 CAS blobs whose DEK could not be unwrapped with configured master keys during the latest scrubber pass. |
| `snowy_scrubber_last_run_timestamp_seconds` | Gauge | — | Unix timestamp in seconds of the last completed bit-rot scrubber run (0 if never run). |
| `snowy_lifecycle_runs_total` | Counter | `outcome` | Total number of bucket lifecycle evaluation runs. |
| `snowy_lifecycle_expired_objects_total` | Counter | `bucket` | Total number of current objects and expired delete markers expired by lifecycle rules per bucket. |
| `snowy_lifecycle_expired_versions_total` | Counter | `bucket` | Total number of noncurrent object versions expired by lifecycle rules per bucket. |
| `snowy_lifecycle_aborted_multiparts_total` | Counter | `bucket` | Total number of incomplete multipart uploads aborted by lifecycle rules per bucket. |
| `snowy_audit_events_total` | Counter | `category`, `outcome` | Total number of audit events recorded by SnowyS3. |
| `snowy_audit_dropped_total` | Counter | — | Total number of audit events dropped because all configured sinks failed. |
| `snowy_audit_sink_errors_total` | Counter | `sink` | Total number of audit sink write or reopen errors by bounded sink name. |
| `snowy_webhook_deliveries_total` | Counter | `status` | Total number of outbound bucket event webhook deliveries by bounded status. |
| `snowy_webhook_dropped_total` | Counter | — | Total number of bucket event notifications dropped because the in-memory delivery queue was full or closed. |
| `snowy_webhook_queue_depth` | Gauge | — | Current number of bucket event notifications queued in memory awaiting delivery. |
| `snowy_vector_indexes_total` | Gauge | — | Current number of bucket vector indexes across persistent and ephemeral stores. |
| `snowy_vector_items_total` | Gauge | — | Current number of vector items stored across all bucket vector indexes. |
| `snowy_vector_queries_total` | Counter | `metric` | Total number of bucket vector similarity queries executed by bounded distance metric. |
| `snowy_vector_mutations_total` | Counter | `operation` | Total number of bucket vector index and item mutations by bounded operation. |
| `snowy_vector_cleanup_dropped_total` | Counter | — | Total number of async vector object-deletion cleanup events dropped because the in-memory queue was full or closed. |
<!-- END GENERATED: prometheus-metrics -->
