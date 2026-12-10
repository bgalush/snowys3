# Spec Delta

## ADDED Requirements

### Requirement: Rate Limiting on Expensive Control-Plane Operations
Expensive Control-Plane mutations (`POST /snowy/api/v1/encryption/rotate`, `POST /snowy/api/v1/backups`, `POST /snowy/api/v1/webhooks/{webhook}/test`, and `POST /snowy/api/v1/buckets/{bucket}/scan`) SHALL enforce per-actor and global rate limits via `go.laravel.com/rate` after authorization, returning `429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers when exceeded, and documenting `429` in `/snowy/api/v1/openapi.json`.

#### Scenario: Bursting expensive admin endpoints triggers 429 with Retry-After after authorization
- **WHEN** an authorized `admin` (or bucket owner for `scan`) exceeds the per-minute rate limit on `POST /encryption/rotate`, `POST /backups`, `POST /webhooks/{webhook}/test`, or `POST /buckets/{bucket}/scan`, versus an unauthorized `member` caller
- **THEN** the unauthorized caller receives `403 Forbidden` without consuming rate-limit quota, while the bursting authorized caller receives `429 Too Many Requests` with a positive `Retry-After` header and recovers cleanly once the window elapses

### Requirement: Bounded Graceful Shutdown Drain
`snowy serve` graceful shutdown SHALL bound HTTP draining, in-process background worker draining (`queue:work` and `schedule:work`), WAL checkpointing, and notification draining under `--shutdown-timeout` (default `10s`, logging a warning rather than hanging indefinitely if background workers exceed budget) and bound the shutdown SQLite snapshot under `--shutdown-backup-timeout` (default `10s`).

#### Scenario: Background worker exceeding shutdown budget logs a warning instead of hanging forever
- **WHEN** a server receives a shutdown signal while a background worker goroutine does not exit within `--shutdown-timeout`
- **THEN** the shutdown sequence logs a structured warning and proceeds to close resources instead of blocking indefinitely

## MODIFIED Requirements

### Requirement: Trusted Reverse Proxy URL Resolution and Optional Static TLS
Base URL and client IP resolution MUST follow: (1) `--public-url`, (2) `X-Forwarded-*` ONLY from `--trusted-proxies`, (3) `Host` (explicit `TrustHosts`, never `*` in prod). `--tls-cert` and `--tls-key` MUST be paired, serving TLS 1.2+ with atomic `SIGHUP` reload (`GetCertificate`, retaining prior cert on error) and `Strict-Transport-Security: max-age=<--hsts-max-age>` ONLY over native TLS (`r.TLS != nil`, `0` disables).

#### Scenario: Untrusted remote peer cannot spoof X-Forwarded-Host
- **WHEN** `--public-url` is unset and a non-loopback client outside `--trusted-proxies` sends `X-Forwarded-Host: evil.example`
- **THEN** the server ignores `X-Forwarded-Host` and resolves the base URL from the actual `Host` header

#### Scenario: Mismatched TLS cert and key flags fail startup
- **WHEN** `snowy serve` is started with `--tls-cert` without `--tls-key`
- **THEN** the server exits non-zero before binding the listener

#### Scenario: TLS certificate hot-reloads atomically on SIGHUP and retains last valid cert on error
- **WHEN** `--tls-cert` and `--tls-key` are replaced on disk with a corrupt PEM followed by a valid rotated certificate and `ReloadTLS` (`SIGHUP`) is triggered after each replacement
- **THEN** the corrupt reload logs an error and continues serving the original certificate without dropping TLS, and the valid reload atomically switches subsequent TLS handshakes to the rotated certificate

#### Scenario: HSTS header is emitted only over native TLS unless disabled
- **WHEN** a server serves requests over native TLS with default `--hsts-max-age` (`31536000`), over native TLS with `--hsts-max-age=0`, and over plain HTTP (even with `X-Forwarded-Proto: https`)
- **THEN** native TLS emits `Strict-Transport-Security: max-age=31536000` by default, omits the header when `--hsts-max-age=0`, and plain HTTP never emits `Strict-Transport-Security`

### Requirement: Control-Plane REST Resource Endpoints and Error Envelope
`/snowy/api/v1/*` SHALL expose OpenAPI 3.1 endpoints for `bootstrap`, `login`, `logout`, `whoami`, `status`, `auth/tokens`, `users`, `keys`, `buckets` (structured `cors_rules`, `versioning`, `lifecycle`, `lock`, `encryption`, `scan`, `grants`, `public-access-block`, `website`, `notifications`, `POST /lifecycle/run` with JSON `dry_run`, `DELETE ?force=true`), `backups`, `webhooks/{webhook}`, and `POST /encryption/rotate`.

#### Scenario: Bidirectional OpenAPI coverage matches all registered Control-Plane routes
- **WHEN** automated feature tests compare registered `/snowy/api/v1/*` routes and `/snowy/{healthz,readyz,metrics}` endpoints against `/snowy/api/v1/openapi.json`
- **THEN** every registered route, HTTP method (including `HEAD` on probes and metrics), path parameter, status code, and response/error schema matches OpenAPI 3.1 with zero phantom paths

#### Scenario: Status endpoint reports audit configuration and sink health without leaking paths or secrets
- **WHEN** a client requests `GET /snowy/api/v1/status`
- **THEN** the response returns an `audit` object containing `level`, `mode`, `redact_pii`, `sinks` (safe sink names such as `["stdout"]`, `["file"]`, or `["webhook"]`, never raw paths, URLs, or secrets), `healthy`, `dropped_total`, and `sink_errors_total`, matching the OpenAPI 3.1 schema

#### Scenario: Control-Plane bucket creation with object_lock_enabled auto-enables versioning and rejects filetree
- **WHEN** an authenticated caller sends `POST /snowy/api/v1/buckets` with `"object_lock_enabled": true` for a `cas` or `memory` bucket versus a `filetree` bucket
- **THEN** the `cas`/`memory` request succeeds with `"object_lock_enabled": true`, `"versioning_status": "enabled"`, and `"cors_rules": []` (reflected on `GET /snowy/api/v1/buckets*`), while the `filetree` request fails with `422 Unprocessable Entity`

#### Scenario: Force-deleting a non-empty bucket via Control Plane
- **WHEN** an `admin` or bucket owner sends `DELETE /snowy/api/v1/buckets/{bucket}?force=true` on a bucket containing unlocked object versions, delete markers, tags, and active multipart uploads
- **THEN** the server aborts active multipart uploads, removes all versions, delete markers, and tags, deletes the bucket returning `204 No Content`, and prunes bucket Prometheus metrics (while non-force `DELETE` returns `409 Conflict`)

#### Scenario: Control-Plane force delete enforces bypass_governance and never bypasses COMPLIANCE or LegalHold
- **WHEN** an `admin` or bucket owner calls `DELETE /snowy/api/v1/buckets/{bucket}?force=true` without `bypass_governance=true` on a bucket with active `GOVERNANCE` versions, calls with `?force=true&bypass_governance=true` on active `GOVERNANCE` versus active `COMPLIANCE` or `LegalHold: ON` versions, or sends `?bypass_governance=true` without `force=true` or with an invalid boolean
- **THEN** plain `?force=true` returns `409 Conflict` on active `GOVERNANCE`, `?force=true&bypass_governance=true` deletes active `GOVERNANCE` versions (without `LegalHold: ON`) while still strictly returning `409 Conflict` if any version has active `COMPLIANCE` or `LegalHold: ON`, and invalid `bypass_governance` query usage returns `422 Unprocessable Entity`

#### Scenario: On-demand lifecycle run honors dry_run, owner/admin RBAC, and reports skipped_locked_versions
- **WHEN** a bucket owner or `admin` calls `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run` with JSON body `{"dry_run": true}` (or `{}`/empty body for live) on an Object Lock-enabled bucket with locked noncurrent versions versus a non-owner `member` or malformed JSON body
- **THEN** the owner/`admin` receives `200 OK` with a JSON breakdown including `"skipped_locked_versions"` (mutating no data under `"dry_run": true`), malformed or unknown-field JSON fails with `400 Bad Request`, and the non-owner `member` receives `403 Forbidden`

#### Scenario: Admin online encryption key rotation re-wraps envelopes and restricts non-admin callers
- **WHEN** an `admin` sends `POST /snowy/api/v1/encryption/rotate` on a server running with a persistent `--master-key` and `--previous-master-keys` versus a `member`/`auditor` caller, a server without a persistent `--master-key`, or a database containing an undecryptable row alongside valid previous-key rows
- **THEN** the `admin` receives `200 OK` with `{rewrapped_blobs, rewrapped_credentials, skipped_current}` when all rows succeed, receives `422 Unprocessable Entity` containing both `message` and committed progress plus `failed_blobs`/`failed_credentials` and up to 100 sample IDs per category in `failed_blob_ids`/`failed_credential_ids` when valid rows rotated and one or more rows could not be decrypted, non-`admin` callers receive `403 Forbidden`, and unkeyed/ephemeral servers reject rotation without mutating envelopes

#### Scenario: Control-Plane public-access-block CRUD enforces RBAC, BlockPublicPolicy, and strict audit
- **WHEN** an `admin`, bucket owner, `auditor`, or non-owner collaborator calls `GET`, `PUT`, and `DELETE /snowy/api/v1/buckets/{bucket}/public-access-block`, or attempts `POST`/`PATCH /snowy/api/v1/buckets` setting `anonymous_access` to `download`/`public` while `BlockPublicPolicy=true` or `--default-block-public-access=true`
- **THEN** `admin` and owner can read/write/delete (`404` when unset on `GET`, `400` on unknown/malformed JSON, `413` on >64 KiB body, `204` on idempotent `DELETE`), `auditor` holds read-only `GET` (`403` on `PUT`/`DELETE`), non-owner collaborators receive `403`, public `anonymous_access` mutations fail with `403 Forbidden`, and all calls emit `control` audit events (failing closed with `503` in `strict` mode)

#### Scenario: Control-Plane bucket website CRUD enforces RBAC, validation, OpenAPI parity, and strict audit
- **WHEN** an `admin`, bucket owner, `auditor`, or non-owner collaborator calls `GET`, `PUT`, and `DELETE /snowy/api/v1/buckets/{bucket}/website`
- **THEN** `admin` and owner can read/write/delete (`404` when unset on `GET`, `400` on unknown/malformed JSON, `413` on >64 KiB body, `422` with `errors` map on invalid config, `204` on idempotent `DELETE`), `auditor` holds read-only `GET` (`403` on `PUT`/`DELETE`), non-owner collaborators receive `403`, OpenAPI 3.1 documents all methods and schemas, and all calls emit `control` audit events (failing closed with `503` in `strict` mode) while live `WebsiteServe` emits `data_read` (`anonymous`) with zero SQLite writes

### Requirement: Zero-Downtime Previous Secret Keys Configuration
`snowy serve` SHALL accept `--previous-master-keys` (`--previous-master-keys-file`, `SNOWY_SERVER_PREVIOUS_MASTER_KEYS` / `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE`, comma-separated old master keys, redacted from logs and error responses) to decrypt existing `s3_credentials.secret_access_key` (`internal/s3auth.SecretCodec`) and `blobs.wrapped_dek` (`internal/sse.KeyRing`) rows during master key rotation while encrypting all newly created credentials and DEKs under the current `--master-key`.

#### Scenario: Server transparently decrypts previous-key credentials and SSE-S3 blobs while writing with current key
- **WHEN** a server starts with a new `--master-key` and `--previous-master-keys` containing the previous master key
- **THEN** existing SigV4 credentials and `SSE-S3` objects encrypted under the previous key remain readable without downtime, and newly created credentials and `SSE-S3` blobs are encrypted exclusively under the current `--master-key`

#### Scenario: Previous secret keys are redacted from startup errors and logs
- **WHEN** `--previous-master-keys` contains an invalid key or startup logs server configuration
- **THEN** no raw key material from `--master-key` or `--previous-master-keys` ever appears in logs or error messages

### Requirement: Hard-Coded Audit Secret Denylist and HKDF-SHA256 PII Redaction
Audit and diagnostic log scrubbing MUST enforce a hard-coded denylist excluding `Authorization`, SigV4 signatures, `X-Amz-Signature`, `X-Amz-Security-Token`, `SSE-C` keys, Bearer tokens, bare `snowy_tok_`/`snowy_setup_` tokens, cookies, passwords, master keys, and bodies. `--audit-redact-pii` (`none|hmac|omit`) SHALL govern `key` and `source_ip` via HKDF-SHA256 (`"snowys3-audit-pii-hmac-v1"`) from `--master-key`, failing startup if `hmac` lacks `--master-key`.

#### Scenario: Secrets and SSE-C keys never leak into audit logs regardless of PII setting
- **WHEN** clients send requests or internal logs/errors contain Bearer tokens, bare `snowy_tok_` or `snowy_setup_` tokens, passwords, SigV4 `Authorization` headers, presigned `X-Amz-Signature` query parameters, or `x-amz-server-side-encryption-customer-key` headers
- **THEN** none of those secret values or request/response bodies appear anywhere in emitted audit JSONL records or diagnostic logs

#### Scenario: PII redaction modes apply verbatim, deterministic HKDF-HMAC, or omission to key and source_ip
- **WHEN** identical uploads occur under `--audit-redact-pii=hmac` (with a persistent `--master-key`) versus `--audit-redact-pii=omit`
- **THEN** `hmac` replaces `key` and `source_ip` with deterministic `hmac-sha256:<hex>` digests (identical across repeated events and matching `snowy audit hash`) with zero cleartext leakage, while `omit` removes `key` and `source_ip` from the JSONL records

#### Scenario: Startup fails closed when hmac PII redaction lacks a persistent secret key
- **WHEN** `snowy serve` is configured with `--audit-redact-pii=hmac` and no persistent `--master-key` (even under `--dev`)
- **THEN** startup fails non-zero before binding the listener

### Requirement: Admin-Managed Webhook Targets, Encrypted Secrets, and Key Rotation
SnowyS3 SHALL persist admin-managed webhook targets in `webhooks` (`name`, ARN `arn:snowy:webhook::<name>`, `url`, `encrypted_secret`, `encrypted_auth_token`, `enabled`, timestamps) via `/snowy/api/v1/webhooks` and `/webhooks/{webhook}` with OpenAPI 3.1 parity and `control` audit. Optional credentials MUST use HKDF-SHA256 (`"snowy-webhook-secret-v1"`) AES-256-GCM encryption (`422` if unkeyed in `!Dev`, zeroed after use) and rotate in `rewrapped_webhooks`.

#### Scenario: Admin manages webhook targets, tests live signed s3:TestEvent delivery, and rotates master keys
- **WHEN** an `admin` creates a webhook target with a `whsec_` signing secret and Bearer auth token, triggers `POST /snowy/api/v1/webhooks/{webhook}/test` against healthy, `500`, `302`, and SSRF-blocked destinations, and rotates the master secret key online via `POST /snowy/api/v1/encryption/rotate` and offline via `snowy rotate-key`
- **THEN** the healthy ping delivers valid AWS S3 `s3:TestEvent` JSON with CloudEvents `ce-*` headers, Standard Webhooks HMAC signature, and Bearer token; `500`, `302`, and SSRF failures return `200 OK` with `delivered: false` and sanitized `error` (never leaking secrets or query credentials); and both online and offline rotation re-wrap `webhooks.{encrypted_secret,encrypted_auth_token}` (`rewrapped_webhooks`) so subsequent pings succeed after retiring previous keys

#### Scenario: Production server without persistent secret key rejects storing encrypted webhook credentials
- **WHEN** `snowy serve` runs without `--dev` and without `--master-key` and an `admin` calls `POST /snowy/api/v1/webhooks` or `PATCH /snowy/api/v1/webhooks/{webhook}` supplying `secret` or `auth_token`
- **THEN** the Control Plane rejects the request with `422 Unprocessable Entity` without persisting plaintext credentials, while still allowing unauthenticated HTTPS webhook targets with empty `secret` and `auth_token`

#### Scenario: Webhook auth_token rejects control characters without echoing the token
- **WHEN** an `admin` calls `POST /snowy/api/v1/webhooks` or `PATCH /snowy/api/v1/webhooks/{webhook}` with an `auth_token` containing ASCII or Unicode control characters (`\r`, `\n`, `\x00`..`\x1f`, `\x7f`)
- **THEN** the Control Plane rejects the request with `422 Unprocessable Entity` without persisting the token or echoing its raw value in the error response
