# Tasks

- [x] Add Migration `0011` (`buckets.notification_config TEXT NOT NULL DEFAULT ''`) with upgrade/round-trip tests from `0010`
- [x] Implement `NotificationConfig` validation/matching and uniform persistence across `cas`, `filetree`, and `memory`
- [x] Guard `DELETE /snowy/api/v1/webhooks/{name}` with `409 Conflict` when referenced by any bucket's `notification_config`
- [x] Implement pure in-memory `internal/notifications/` dispatcher (bounded queue, worker pool, graceful drain before SQLite close, exponential retries + capped `Retry-After`, fast-fail `4xx`/`3xx`, 100-entry per-target recent-deliveries ring, read-only SQLite target resolution, AWS S3 JSON + CloudEvents v1.0 + Standard Webhooks HMAC, bounded Prometheus metrics)
- [x] Implement S3 `?notification` XML CRUD (`GetBucketNotificationConfiguration` / `PutBucketNotificationConfiguration`) and all S3 + Lifecycle event emission hooks across `cas`, `filetree`, and `memory`
- [x] Implement Control-Plane `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/notifications`, `GET /snowy/api/v1/webhooks/{name}/deliveries`, OpenAPI 3.1 parity, RBAC policies, and `control` audit (including `strict` `503`)
- [x] Add CLI flags (`--webhook-queue-size`, `--webhook-concurrency`) and commands (`snowy bucket notification get|set|delete`, `snowy webhook deliveries`)
- [x] Add comprehensive unit, `-race`, feature, `httptest.NewServer` integration (all backends, fault-injection, read-only SQLite zero-write check, lifecycle, rename), and isolated CLI tests
- [x] Update Hugo docs (`site/content/docs/`), `README.md`, canonical `openspec/specs/`, and archive change
