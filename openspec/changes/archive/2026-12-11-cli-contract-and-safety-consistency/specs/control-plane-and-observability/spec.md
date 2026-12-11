## MODIFIED Requirements

### Requirement: Admin-Managed Webhook Targets, Encrypted Secrets, and Key Rotation
SnowyS3 SHALL persist admin-managed webhook targets in `webhooks` (`name`, ARN `arn:snowy:webhook::<name>`, `url`, `encrypted_secret`, `encrypted_auth_token`, `enabled`, timestamps) via `/snowy/api/v1/webhooks` and `/webhooks/{webhook}` with OpenAPI 3.1 parity and `control` audit. Optional credentials MUST use HKDF-SHA256 (`"snowy-webhook-secret-v1"`) AES-256-GCM encryption (`422` if unkeyed in `!Dev`, zeroed after use) and rotate in `rewrapped_webhooks`.

#### Scenario: Admin manages webhook targets, tests live signed s3:TestEvent delivery, and rotates master keys
- **WHEN** an `admin` creates a webhook target with a `whsec_` signing secret and Bearer auth token, triggers `POST /snowy/api/v1/webhooks/{webhook}/test` against healthy, `500`, `302`, and SSRF-blocked destinations, and rotates the master secret key online via `POST /snowy/api/v1/encryption/rotate` and offline via `snowy encryption rotate --offline`
- **THEN** the healthy ping delivers valid AWS S3 `s3:TestEvent` JSON with CloudEvents `ce-*` headers, Standard Webhooks HMAC signature, and Bearer token; `500`, `302`, and SSRF failures return `200 OK` with `delivered: false` and sanitized `error` (never leaking secrets or query credentials); and both online and offline rotation re-wrap `webhooks.{encrypted_secret,encrypted_auth_token}` (`rewrapped_webhooks`) so subsequent pings succeed after retiring previous keys

#### Scenario: Production server without persistent secret key rejects storing encrypted webhook credentials
- **WHEN** `snowy serve` runs without `--dev` and without `--master-key` and an `admin` calls `POST /snowy/api/v1/webhooks` or `PATCH /snowy/api/v1/webhooks/{webhook}` supplying `secret` or `auth_token`
- **THEN** the Control Plane rejects the request with `422 Unprocessable Entity` without persisting plaintext credentials, while still allowing unauthenticated HTTPS webhook targets with empty `secret` and `auth_token`

#### Scenario: Webhook auth_token rejects control characters without echoing the token
- **WHEN** an `admin` calls `POST /snowy/api/v1/webhooks` or `PATCH /snowy/api/v1/webhooks/{webhook}` with an `auth_token` containing ASCII or Unicode control characters (`\r`, `\n`, `\x00`..`\x1f`, `\x7f`)
- **THEN** the Control Plane rejects the request with `422 Unprocessable Entity` without persisting the token or echoing its raw value in the error response
