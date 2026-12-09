# Proposal: Admin-Managed Webhook Targets, Encrypted Secrets, Key Rotation & Live Test Ping

## Why

Before bucket owners can subscribe buckets to outbound S3 Event Notifications, SnowyS3 needs a two-level security boundary where only administrators define outbound destination URLs and credentials while non-admin principals discover approved target ARNs without inspecting URLs or secrets. Webhook signing secrets and Bearer tokens must also be encrypted at rest in SQLite with full master key rotation parity across online and offline workflows, and operators need a live `s3:TestEvent` verification endpoint to validate end-to-end connectivity, HMAC signing, CloudEvents headers, and SSRF policy before wiring production buckets.

## What Changes

- Add Migration `0010` (`database/migrations/0010_01_01_000000_add_webhook_targets.go`) creating the `webhooks` table (`name` PRIMARY KEY, `url`, `encrypted_secret`, `encrypted_auth_token`, `enabled`, `created_at`, `updated_at`) with deterministic ARN (`arn:snowy:webhook::<name>`) and strict slug validation (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).
- Add `internal/webhook/secret_codec.go` implementing AES-256-GCM encryption at rest with an HKDF-SHA256 subkey (`"snowy-webhook-secret-v1"`) derived from `--secret-key`, `--previous-secret-keys` zero-downtime decryption, row+field AAD binding, immediate plaintext byte zeroing (`clear(...)`), fail-closed `422` in production (`!Dev`) when storing secrets without a persistent `--secret-key` (ephemeral codec allowed in `--dev`), and integration into `sse.RotateDatabaseKeysWithOptions` (both online `POST /snowy/api/v1/encryption/rotate` and offline `snowy rotate-key`, reporting `rewrapped_webhooks`).
- Add Control-Plane REST endpoints (`GET/POST/PATCH/DELETE /snowy/api/v1/webhooks`, `POST /snowy/api/v1/webhooks/{name}/test`) with role-scoped visibility (`admin` sees URL and credential presence flags; authenticated `member` and `auditor` see safe catalog `{name, arn, enabled, created_at, updated_at}`; secrets are never returned), OpenAPI 3.1 parity, and `control` audit (including `strict` `503` enforcement).
- Add `snowy webhook list|get|create|update|delete|test` CLI commands with file-backed secret/token flags, update `snowy encryption rotate` and `snowy rotate-key` outputs with `rewrapped_webhooks`, add full unit/feature/integration/CLI tests, and update Hugo documentation.

## Capabilities

### Modified Capabilities

- `control-plane-and-observability`: Adds `webhooks` Migration `0010`, REST CRUD and live `s3:TestEvent` ping endpoints, HKDF-SHA256 secret encryption and master key rotation parity (`rewrapped_webhooks`), OpenAPI 3.1 schemas, and `control` audit actions.
- `auth-principals-and-rbac`: Adds admin-only mutation/test RBAC and redacted non-admin webhook catalog visibility (`{name, arn, enabled, created_at, updated_at}`).
- `cli-and-config`: Adds `snowy webhook list|get|create|update|delete|test` CLI commands and `rewrapped_webhooks` output across `snowy encryption rotate` and `snowy rotate-key`.
