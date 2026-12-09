# Proposal: S3 Bucket Event Notifications & Pure In-Memory Event Dispatcher

## Why

With the SSRF-hardened outbound webhook engine (`internal/webhook/`) and admin-managed webhook targets (`webhooks`, `arn:snowy:webhook::<name>`) in place, SnowyS3 needs end-to-end S3 Bucket Event Notifications (`?notification`) that trigger downstream automation (CI pipelines, media processors, indexers, and event brokers) on object mutations and lifecycle expirations without writing hot-path event state to SQLite.

## What Changes

1. **Migration `0011` & Uniform Bucket Persistence:** Add `buckets.notification_config TEXT NOT NULL DEFAULT ''` across `cas`, `filetree`, and `memory` with upgrade/round-trip migration tests from `0010` and a `409 Conflict` delete guard on `DELETE /snowy/api/v1/webhooks/{name}` while referenced by any bucket.
2. **Pure In-Memory Event Dispatcher (`internal/notifications/`):** Bounded in-memory queue (`--webhook-queue-size`, default `4096`), worker pool (`--webhook-concurrency`, default `8`), graceful shutdown drain before closing SQLite, 5-attempt exponential in-memory retries (`0s`, `2s`, `10s`, `30s`, `2m`, honoring capped `Retry-After` on network/`408`/`429`/`5xx`, fast-failing on non-retryable `4xx` and blocked `3xx`), read-only target/secret resolution with immediate `clear(...)` zeroing, AWS S3 Event Notification JSON (`{"Records":[...]}`) + CloudEvents v1.0 Binary headers + Standard Webhooks HMAC-SHA256 + Bearer auth, 100-entry bounded in-memory recent-deliveries ring per target, and bounded Prometheus metrics (`snowy_webhook_deliveries_total{status}`, `snowy_webhook_dropped_total`, `snowy_webhook_queue_depth`, `S3OpGetBucketNotification`, `S3OpPutBucketNotification`).
3. **S3 `?notification` Subresource & All Event Emission Hooks:** Implement `GetBucketNotificationConfiguration` and `PutBucketNotificationConfiguration` (`<TopicConfiguration>` -> `arn:snowy:webhook::<name>`, case-insensitive `prefix`/`suffix` filters, empty `<NotificationConfiguration/>` clears rules, `400 InvalidArgument` on unsupported blocks or unknown/disabled targets, `405 MethodNotAllowed` on `DELETE ?notification`, `admin`/owner RBAC, `control` audit) and emit events post-commit across `cas`, `filetree`, and `memory` for `s3:ObjectCreated:*` (`Put`, `Post`, `Copy`, `CompleteMultipartUpload`), `s3:ObjectRemoved:*` (`Delete`, `DeleteMarkerCreated`), `s3:ObjectTagging:*` (`Put`, `Delete`), `s3:LifecycleExpiration:*` (`Delete`, `DeleteMarkerCreated`), and `RenameObject` (`ObjectCreated:Put` + `ObjectRemoved:Delete`).
4. **Control Plane, OpenAPI 3.1, CLI & Docs:** Add `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/notifications`, `GET /snowy/api/v1/webhooks/{name}/deliveries`, OpenAPI 3.1 parity, `snowy bucket notification get|set|delete`, `snowy webhook deliveries`, `--webhook-queue-size`/`--webhook-concurrency`, comprehensive tests, Hugo docs, and `README.md` updates.

## Impact

- **Specs synced:** `s3-protocol`, `storage-buckets`, `control-plane-and-observability`, `auth-principals-and-rbac`, `cli-and-config`.
- **Backwards compatibility:** Additive migration `0011`; existing buckets default to `notification_config = ''` and incur zero hot-path overhead.
