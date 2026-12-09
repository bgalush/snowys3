# Design: S3 Bucket Event Notifications & Pure In-Memory Event Dispatcher

## Two-Level Security Model

- **Level 1 (Admin-Managed Webhook Targets):** Admins manage outbound URLs and HKDF-SHA256 encrypted signing secrets/Bearer tokens in `webhooks` (`arn:snowy:webhook::<name>`). Deleting a target referenced by any bucket's `notification_config` fails atomically with `409 Conflict`.
- **Level 2 (Bucket Notification Rules):** Bucket owners and admins bind buckets via S3 `?notification` XML or Control-Plane JSON strictly to existing, `enabled` admin-managed targets—preventing non-admins from introducing arbitrary outbound URLs.

## Pure In-Memory Hot Path (Zero SQLite Writes)

- `storage.Bucket.NotificationConfig` carries the raw JSON string directly (`""` when unset), so unconfigured buckets short-circuit in O(1) with zero allocations.
- Matching rules enqueue jobs non-blockingly into a bounded channel (`--webhook-queue-size`, default `4096`) drained by `--webhook-concurrency` (default `8`) workers. Overflow increments `snowy_webhook_dropped_total` and logs rate-limited warnings without ever blocking S3 requests.
- Workers resolve target rows via strictly read-only SQLite `SELECT` queries, decrypt secrets via `webhook.SecretCodec`, zero plaintext bytes immediately via `defer clear(...)`, and deliver through the SSRF-hardened `webhook.Client`.
- Retries (up to 5 attempts: `0s`, `2s`, `10s`, `30s`, `2m`, respecting capped `Retry-After`) and the 100-entry per-target recent-deliveries ring live solely in RAM.
- `Server.Close()` drains queued notifications with bounded timeout **before** closing SQLite (`App.Close()`) so draining workers can still resolve target metadata read-only.

## Payload & Wire Format

- HTTP body: standard AWS S3 Event Notification JSON (`{"Records":[...]}` with `eventVersion: "2.1"`, `eventSource: "aws:s3"`, `eventName` without `s3:` prefix, `s3.configurationId`, `s3.bucket`, `s3.object`).
- Headers: CloudEvents v1.0 Binary headers (`ce-specversion`, `ce-id`, `ce-source: arn:aws:s3:::<bucket>`, `ce-type: s3.<eventName>`, `ce-time`, RFC 3986-encoded `ce-subject` preserving `/`), plus Standard Webhooks HMAC-SHA256 (`webhook-id`, `webhook-timestamp`, `webhook-signature`) and optional `Authorization: Bearer <token>`.
