# Design: Admin-Managed Webhook Targets, Encrypted Secrets & Live Test Ping

## Schema & Addressing
- Migration `0010_01_01_000000_add_webhook_targets` creates `webhooks(name TEXT PRIMARY KEY, url TEXT NOT NULL, encrypted_secret TEXT NOT NULL DEFAULT '', encrypted_auth_token TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)`.
- Target names follow lowercase DNS-label slug syntax (`1-63` characters, `[a-z0-9]`, interior hyphens allowed) and map deterministically to `arn:snowy:webhook::<name>`.

## Secret Encryption & Key Rotation
- `webhook.SecretCodec` derives a 32-byte AES-256-GCM key via HKDF-SHA256 with distinct domain info `"snowy-webhook-secret-v1"` and binds each ciphertext to `webhook:v1:<name>:<field>` AAD (`secret` or `auth_token`).
- Production (`!Dev`) without `--secret-key` leaves the codec disabled so unauthenticated HTTPS targets can still be registered while any attempt to store `secret` or `auth_token` returns `422 Unprocessable Entity`. `--dev` without `--secret-key` uses an ephemeral in-process key.
- `sse.RotateDatabaseKeysWithOptions` accepts an optional `WebhookCodec` implementing `sse.WebhookRewrapper` and re-wraps `webhooks.{encrypted_secret,encrypted_auth_token}` in bounded cursor-paginated batches under `WriterGate`, tolerating pre-0010 schemas and reporting `rewrapped_webhooks`, `failed_webhooks`, and `failed_webhook_names` across both online `POST /snowy/api/v1/encryption/rotate` and offline `snowy rotate-key`.

## Control Plane, Live Test Ping & CLI
- `handlers/webhooks` implements standard CRUD (`Index`, `Store`, `Show`, `Update`, `Destroy`) and `handlers/webhooktests` implements `Store` for `POST /snowy/api/v1/webhooks/{name}/test`.
- Non-admin callers (`member`, `auditor`) receive a redacted `WebhookView` omitting `url`, `has_secret`, and `has_auth_token`; mutating and `/test` routes enforce `models.ManageWebhooks()` (`admin` only).
- `actions.TestWebhook` decrypts stored credentials (deferring `clear(...)` on plaintext byte slices), marshals an AWS S3 `s3:TestEvent` JSON payload, attaches CloudEvents v1.0 Binary headers (`ce-specversion: 1.0`, `ce-id`, `ce-source: arn:snowy:webhook::<name>`, `ce-type: s3.TestEvent`, `ce-time`), signs with Standard Webhooks HMAC-SHA256 and/or Bearer auth when configured, posts synchronously through `services.WebhookClient`, and returns `200 OK` `{delivered, status_code, latency_ms, error}` with sanitized error strings that never leak secrets or URL query parameters.
- `internal/cli/cmd_webhooks.go` registers `snowy webhook list|get|create|update|delete|test` with mutual exclusion checks on inline vs. file-backed secret/token flags, clear flags, and `--enabled`/`--disabled`.
