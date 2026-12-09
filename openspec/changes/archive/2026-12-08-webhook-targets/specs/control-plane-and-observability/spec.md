# Delta Specification: Control Plane and Observability

## ADDED Requirements

### Requirement: Admin-Managed Webhook Targets, Encrypted Secrets, and Key Rotation
SnowyS3 SHALL persist admin-managed webhook targets in `webhooks` (Migration `0010`: slug `name`, ARN `arn:snowy:webhook::<name>`, `url`, `encrypted_secret`, `encrypted_auth_token`, `enabled`, timestamps) via `/snowy/api/v1/webhooks` with OpenAPI 3.1 parity and `control` audit. Optional credentials MUST use HKDF-SHA256 (`"snowy-webhook-secret-v1"`) AES-256-GCM encryption (`--secret-key`/`--previous-secret-keys`, `422` if unkeyed in `!Dev`, zeroed after use) and rotate in `rewrapped_webhooks`.

#### Scenario: Admin manages webhook targets, tests live signed s3:TestEvent delivery, and rotates master keys
- **WHEN** an `admin` creates a webhook target with a `whsec_` signing secret and Bearer auth token, triggers `POST /snowy/api/v1/webhooks/{name}/test` against healthy, `500`, `302`, and SSRF-blocked destinations, and rotates the master secret key online via `POST /snowy/api/v1/encryption/rotate` and offline via `snowy rotate-key`
- **THEN** the healthy ping delivers valid AWS S3 `s3:TestEvent` JSON with CloudEvents `ce-*` headers, Standard Webhooks HMAC signature, and Bearer token; `500`, `302`, and SSRF failures return `200 OK` with `delivered: false` and sanitized `error` (never leaking secrets or query credentials); and both online and offline rotation re-wrap `webhooks.{encrypted_secret,encrypted_auth_token}` (`rewrapped_webhooks`) so subsequent pings succeed after retiring previous keys

#### Scenario: Production server without persistent secret key rejects storing encrypted webhook credentials
- **WHEN** `snowy serve` runs without `--dev` and without `--secret-key` and an `admin` calls `POST /snowy/api/v1/webhooks` or `PATCH /snowy/api/v1/webhooks/{name}` supplying `secret` or `auth_token`
- **THEN** the Control Plane rejects the request with `422 Unprocessable Entity` without persisting plaintext credentials, while still allowing unauthenticated HTTPS webhook targets with empty `secret` and `auth_token`

### Requirement: Synchronous Live Webhook Test Ping
`POST /snowy/api/v1/webhooks/{name}/test` (`admin` only) SHALL send a synchronous AWS S3 `s3:TestEvent` JSON body with CloudEvents v1.0 Binary headers (`ce-specversion`, `ce-id`, `ce-source`, `ce-type: s3.TestEvent`, `ce-time`), optional Standard Webhooks HMAC signature, and optional Bearer token via the SSRF-hardened `webhook.Client`, returning `200 OK` `{delivered, status_code, latency_ms, error}` without leaking secrets or query credentials.

#### Scenario: Live test ping validates signing, CloudEvents headers, and sanitized fault reporting
- **WHEN** an `admin` calls `POST /snowy/api/v1/webhooks/{name}/test` for a target pointing at a healthy receiver versus one returning `500`, `302`, or blocked by SSRF policy
- **THEN** healthy delivery returns `200 OK` with `delivered: true` and valid `s3:TestEvent`, CloudEvents, HMAC, and Bearer headers, whereas failures return `200 OK` with `delivered: false` and sanitized `error` omitting credentials and URL query strings
