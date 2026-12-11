---
title: Operations, Audit, Backups & Integrity
weight: 6
---

SnowyS3 is designed for safe, low-maintenance single-node operation with 12-factor structured diagnostics, a dedicated off-SQLite append-only audit trail, built-in SQLite backups, offline disaster recovery, zero-downtime and offline master key rotation, scheduled bucket lifecycle sweeps, encryption-aware background integrity verification, and Prometheus observability.

## Diagnostic Logging & Audit Trail

SnowyS3 separates operational diagnostics from the security and data-plane audit trail using a strict **3-stream logging model**:

| Stream | Destination | Format | Purpose |
| :--- | :--- | :--- | :--- |
| **Diagnostics (`slog`)** | `stderr` (always) | `json` in prod, `text` in `--dev` (`--log-format`) | Boot/shutdown summaries, 5xx/CAS/SSE/SQLite errors, background worker cycles (`sweeper`, `scrubber`, `lifecycle`, `backups`, `watch`, `restore`), and rate-limited audit sink errors. |
| **Audit (`stdout`)** | `stdout` (default when neither `--audit-log-path` nor `--audit-webhook-url` is set, or paired with `--audit-stdout=true`) | Append-only JSONL (`"schema_version": 1`, `"stream": "audit"`) | 12-factor container/journald ingestion of security and data-plane audit events without touching SQLite. |
| **Audit (`file`)** | `--audit-log-path` (`0750` parent dir, `0600` files) | Append-only JSONL (`"schema_version": 1`, `"stream": "audit"`) | Dedicated local audit log with zero-dependency pure-Go size/backup/age/gzip rotation, per-write `fsync` under `strict`, and `SIGHUP` reopen for external `logrotate`. |
| **Audit (`webhook`)** | `--audit-webhook-url` (SSRF-hardened outbound POST) | NDJSON (`application/x-ndjson`, `"schema_version": 1`, `"stream": "audit"`) | Live SIEM/collector shipping with async in-memory batching (`best-effort`), synchronous 1-event quorum POST (`strict`), Standard Webhooks HMAC-SHA256 signing, and optional Bearer auth. |

- **Strictly Off-SQLite:** `internal/audit/` never writes to SQLite, preserving lock-free zero-SQLite-write S3 `GET`/`Range` reads and ensuring the audit trail survives SQLite corruption or `--db-dir` exhaustion.
- **Unified Correlation:** One configured `*slog.Logger` is shared across `laravel.App`, `internal/server/`, `internal/s3/`, Control-Plane `handlers/`, and background workers via `slog.*Context(ctx, ...)`, propagating `request_id` (matching `x-amz-request-id` / `X-Request-Id`), `run_id` (background workers and `snowy restore`), `job_id`, `workflow_run`, and optional W3C `traceparent` / OpenTelemetry `trace_id` and `span_id`.

### Tiered Audit Scopes (`--audit-level`)

| Level | Categories Recorded | Notes |
| :--- | :--- | :--- |
| `off` | None | Default in `--dev` mode; keeps local terminal output clean. |
| `control` | `control` | Authentication (`bootstrap`, `login`, `logout`, browser/device login, failures), users, tokens, S3 keys, grants/RBAC, bucket configuration/encryption/lock/lifecycle/policy/CORS, master key rotation, and backup APIs. |
| `mutations` | `control`, `data_mutation`, `system_mutation` | **Production default.** Captures 100% of Control-Plane changes, client S3 writes/deletes/multipart/tagging/lock mutations, and server-initiated mutations (orphan sweeper unlinks, scrubber corruption flags, lifecycle expirations, `filetree --watch` syncs/prunes, and `snowy restore`) without read-volume noise. |
| `all` | `control`, `data_mutation`, `system_mutation`, `data_read` | Adds every S3 read/list operation (`GetObject`, `HeadObject`, `ListObjects*`, `ListObjectVersions`, `ListBuckets`, `GetObjectAttributes`, `GetObjectTagging`), including anonymous and presigned URL traffic (`actor.auth_type`), with zero SQLite writes. |

### Delivery Modes: `best-effort` vs. `strict` (2-Stage Fail-Closed & Quorum)

- **`--audit-mode=best-effort` *(default)*:** Emits a single `"stage": "outcome"` JSONL record after each audited operation (`fsync` disabled). If a sink fails, SnowyS3 increments `snowy_audit_sink_errors_total{sink}`, marks `audit.healthy: false` on `GET /snowy/api/v1/status` (degrading overall `status`), emits a rate-limited `slog.Error` to `stderr`, and increments `snowy_audit_dropped_total` if all sinks fail—never blocking S3 or Control-Plane traffic.
- **`--audit-mode=strict` (Vault-Style 2-Stage Fail-Closed):**
  1. **Pre-Execution `intent`:** Synchronously writes `"stage": "intent"` (with per-write `fsync` on file sinks) *before* mutating state.
  2. **Post-Execution `outcome`:** Synchronously writes `"stage": "outcome"` (with `fsync`) after the operation completes.
  3. **Multi-Sink Quorum:** Dispatch succeeds if **at least one** configured sink succeeds. Pair `--audit-log-path` with `--audit-stdout=true` so a full audit disk fails over seamlessly to `stdout` while incrementing `snowy_audit_sink_errors_total{sink="file"}`.
  4. **Pre-Mutation `503` Rejection & Probe Exemption:** If **all** configured sinks fail during `"intent"`, SnowyS3 aborts the request *before* mutating state with `503 Service Unavailable` (S3 XML `ServiceUnavailable` on `/` or uniform JSON `503` on `/snowy/api/v1/*`). `/snowy/healthz` and `/snowy/readyz` remain exempt from auditing so orchestrator liveness/readiness probes stay reachable.
  5. **Destructive Background Mutator Pause:** Under `strict`, the orphan sweeper and bucket lifecycle expiration worker emit `"stage": "intent"` before unlinking blobs or expiring objects/versions/multiparts; if all sinks fail, they log a loud `slog.Error`, pause/skip destructive deletions for that cycle, and retry on the next tick once a sink recovers.

### Always-On Secret Denylist & PII Redaction (`hmac` / `omit`)

SnowyS3 enforces an **always-on, non-disableable secret denylist** across both diagnostic and audit logs: `Authorization`, SigV4 signatures, `X-Amz-Signature`, `X-Amz-Security-Token`, `x-amz-server-side-encryption-customer-key` (`SSE-C`), Bearer tokens, `device_code` values, session cookies, passwords, `--master-key`, `--previous-master-keys`, and request/response bodies are never logged.

For privacy/compliance environments where object keys or client IPs are considered PII, configure `--audit-redact-pii`:

- `none` *(default)*: Emits `key` and `source_ip` verbatim (after control-character sanitization).
- `hmac`: Replaces non-empty `key` and `source_ip` with deterministic `hmac-sha256:<hex>` digests derived from `--master-key` via domain-separated `HKDF-SHA256` (`info = "snowys3-audit-pii-hmac-v1"`). Requires a persistent `--master-key` at startup (fails fast otherwise, even in `--dev`).
- `omit`: Removes `key` and `source_ip` completely from emitted JSONL records.

Use the offline `snowy audit hash` host command to compute identical lookup tokens when investigating `hmac`-redacted audit logs (no network or SQLite access):

```sh
# Hash a single object key or IP address
snowy audit hash hr/alice-passport.pdf --master-key-file /etc/snowy/master-key

# Batch-hash newline-delimited values from stdin
printf "hr/alice-passport.pdf\n203.0.113.42\n" | \
  SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key snowy audit hash --stdin

# Search rotated audit logs for the resulting token
zgrep "hmac-sha256:<digest>" /var/log/snowy/audit.jsonl*
```

### Audit HTTP Webhook Sink & SSRF Hardening

Configure `--audit-webhook-url` (`SNOWY_SERVER_AUDIT_WEBHOOK_URL`) to ship canonical `schema_version: 1` NDJSON audit events (`Content-Type: application/x-ndjson`) directly to a SIEM, log collector, or custom HTTP receiver:

- **Routing & Multi-Sink Quorum:** Setting `--audit-webhook-url` switches off default `stdout` unless `--audit-stdout=true` is also set, and combines cleanly with `--audit-log-path` and/or `--audit-stdout=true` (for example, `file` + `webhook` quorum so local disk survives a collector outage under `--audit-mode=strict`).
- **Delivery Semantics:**
  - Under `--audit-mode=best-effort` *(default)*, events enqueue non-blockingly into a bounded in-memory buffer (`4096` events) flushed on `--audit-webhook-batch-size` (default `100`), `--audit-webhook-flush-interval` (default `2s`), or graceful shutdown drain. Overflow or remote HTTP failures increment `snowy_audit_sink_errors_total{sink="webhook"}` and (when all sinks fail) `snowy_audit_dropped_total`, mark `audit.healthy: false`, and log rate-limited `slog.Error` without blocking S3.
  - Under `--audit-mode=strict`, each audited event executes a synchronous immediate 1-event NDJSON POST and participates directly in multi-sink quorum (`>= 1` sink succeeds; all failing returns `503` pre-mutation).
- **Signing & Authentication:**
  - `--audit-webhook-secret` / `--audit-webhook-secret-file` (`SNOWY_SERVER_AUDIT_WEBHOOK_SECRET*`) adds Standard Webhooks HMAC-SHA256 headers: `webhook-id`, `webhook-timestamp` (Unix seconds), and `webhook-signature: v1,<base64(HMAC-SHA256(key, "<id>.<timestamp>.<body>"))>` (accepting both `whsec_<base64>` and raw byte secrets).
  - `--audit-webhook-token` / `--audit-webhook-token-file` (`SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN*`) sends `Authorization: Bearer <token>`.
- **Fail-Closed SSRF Protection:** Outbound webhook requests require `https://` in production (unless `--webhook-allow-http` is set), disable HTTP redirects (`3xx` treated as delivery failure), bound response drains to `64 KiB` and per-delivery duration to `--webhook-timeout` (default `10s`), and resolve DNS immediately before dialing to reject loopback, private RFC1918/ULA, link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT, multicast, unspecified, broadcast, IPv4-mapped IPv6, and reserved ranges. Use `--webhook-allowed-cidrs` for LAN/Docker-Compose receivers (`--dev` automatically allows `http://` and `127.0.0.0/8,::1/128`).
- **Zero Secret/URL Leakage:** `GET /snowy/api/v1/status` exposes only the safe sink name `"webhook"`, and `/snowy/metrics` records bounded `sink="webhook"` labels—never the raw webhook URL, query parameters, signing secret, or Bearer token.

```sh
# Stream NDJSON audit batches to a SIEM with Standard Webhooks HMAC + local file redundancy
SNOWY_SERVER_AUDIT_WEBHOOK_URL=https://siem.example.com/snowy/audit \
SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE=/etc/snowy/audit-webhook.secret \
SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl \
snowy serve --data-dir /var/lib/snowy --audit-level mutations
```

### Admin-Managed Webhook Targets & Live `s3:TestEvent` Ping

Administrators can pre-register named outbound webhook destinations (`arn:snowy:webhook::<name>`) via `POST /snowy/api/v1/webhooks` or `snowy webhook create` so outbound URLs and credentials stay strictly under admin control while authenticated `member` and `auditor` principals can discover available target ARNs via a safe catalog view:

- **SSRF & URL Policy:** Every create/update validates the target URL against the server's `--webhook-allow-http` and `--webhook-allowed-cidrs` policy (`--dev` auto-allows `http://` and loopback `127.0.0.0/8,::1/128`), and every delivery re-enforces dial-time DNS/IP blocking and disabled redirects (`3xx` fails closed).
- **Encrypted Credentials at Rest:** Optional Standard Webhooks HMAC signing secrets (`secret`, raw or `whsec_<base64>`) and Bearer tokens (`auth_token`) are encrypted in SQLite (`webhooks.{encrypted_secret,encrypted_auth_token}`) using AES-256-GCM with a domain-separated HKDF-SHA256 subkey (`"snowy-webhook-secret-v1"`) derived from `--master-key`. In production (`!Dev`), storing a secret or auth token without a persistent `--master-key` fails cleanly with HTTP `422` (ephemeral in-process encryption is allowed in `--dev`). Decrypted plaintext bytes are zeroed immediately after signing/dispatch, and raw secrets are never returned by any API endpoint or logged to audit trails.
- **Live Verification Ping:** `POST /snowy/api/v1/webhooks/{name}/test` (`snowy webhook test <name>`, `admin` only) sends a synchronous AWS S3 `s3:TestEvent` JSON payload with CloudEvents v1.0 Binary headers (`ce-specversion: 1.0`, `ce-id`, `ce-source: arn:snowy:webhook::<name>`, `ce-type: s3.TestEvent`, `ce-time`), optional Standard Webhooks `webhook-*` HMAC headers, and optional `Authorization: Bearer ...` header, returning `{delivered, status_code, latency_ms, error}` with sanitized transport/SSRF errors that never leak secrets or URL query parameters.

```sh
# Register a signed webhook target reading credentials from files and verify connectivity
snowy webhook create ops-alerts \
  --url https://hooks.example.com/snowy \
  --secret-file /etc/snowy/ops-webhook.secret \
  --auth-token-file /etc/snowy/ops-webhook.token

snowy webhook test ops-alerts -o json
```

### S3 Bucket Event Notifications & Pure In-Memory Delivery

Once an administrator registers an enabled webhook target (`arn:snowy:webhook::<name>`), administrators and bucket owners can bind bucket notification rules via either S3 `?notification` XML (`PutBucketNotificationConfiguration` `<TopicConfiguration>`) or the Control Plane (`PUT /snowy/api/v1/buckets/{bucket}/notifications` / `snowy bucket notification set`):

- **Zero Hot-Path SQLite Writes:** Event matching and delivery execute purely in RAM using a bounded queue (`--webhook-queue-size`, default `4096`) and worker pool (`--webhook-concurrency`, default `8`) with graceful shutdown drain. Buckets with no notification rules (`notification_config == ""`) short-circuit immediately with zero overhead, and target metadata/secrets are resolved strictly read-only from SQLite.
- **Payload & Headers:** Every delivery posts canonical AWS S3 Event Notification JSON (`{"Records":[...]}` with `eventVersion: "2.1"`, `eventSource: "aws:s3"`, `eventName`, `userIdentity`, `requestParameters`, `responseElements`, and `s3.{s3SchemaVersion, configurationId, bucket, object}`), paired with CloudEvents v1.0 Binary headers (`ce-specversion: 1.0`, `ce-id`, `ce-source: arn:aws:s3:::<bucket>`, `ce-type: s3.<eventName>`, `ce-time`, RFC 3986-safe `ce-subject`), optional Standard Webhooks HMAC-SHA256 headers, and optional `Authorization: Bearer ...` header.
- **In-Memory Retries & Delivery Ring:** Transient failures (network errors, timeouts, `408`, `429`, `5xx`) retry up to 5 attempts in memory (`0s`, `2s`, `10s`, `30s`, `2m`, honoring capped `Retry-After` headers); non-retryable `4xx` and blocked `3xx` redirects fast-fail immediately. The most recent 100 deliveries per target are held in RAM and inspectable via `GET /snowy/api/v1/webhooks/{name}/deliveries` (`snowy webhook deliveries <name>`, `admin`/`auditor`).
- **Delete Safety:** `DELETE /snowy/api/v1/webhooks/{name}` returns `409 Conflict` while any bucket still references that target, and disabled targets are skipped cleanly during dispatch.

```sh
# Bind bucket uploads matching images/*.png to ops-alerts and inspect recent deliveries
snowy bucket notification set media \
  --id img-uploads \
  --target ops-alerts \
  --event 's3:ObjectCreated:*' \
  --prefix images/ \
  --suffix .png

snowy webhook deliveries ops-alerts
```

### Built-In Audit Rotation & `SIGHUP` External `logrotate`

When `--audit-log-path` is configured, SnowyS3 creates parent directories (`0750`) and active/rotated files (`0600`) and rotates automatically using pure-Go stdlib code controlled by `--audit-log-max-size` (default `100MiB`), `--audit-log-max-backups` (default `10`), `--audit-log-max-age` (default `30d`), and `--audit-log-compress` (default `true`).

To delegate rotation to system `logrotate` instead, disable built-in size rotation (`--audit-log-max-size=0`) and send `SIGHUP` to `snowy serve` after renaming the file—SnowyS3 reopens `--audit-log-path` cleanly without dropping HTTP/S3 connections:

```text
# /etc/logrotate.d/snowy-audit
/var/log/snowy/audit.jsonl {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0600 snowy snowy
    postrotate
        systemctl kill -s HUP snowy.service
    endscript
}
```

---

## Master Key Rotation Runbook

When `--master-key` (`SNOWY_SERVER_MASTER_KEY` / `SNOWY_SERVER_MASTER_KEY_FILE`) is configured, SnowyS3 derives three domain-separated HKDF-SHA256 subkeys: one for encrypting S3 `secret_access_key` rows (`"snowy-s3-credential-v1"`), one KEK for wrapping per-blob `SSE-S3` DEKs (`"snowy-sse-s3-kek-v1"`), and one for encrypting webhook signing secrets and Bearer tokens (`"snowy-webhook-secret-v1"`). Because DEK and secret wrapping is pure envelope encryption in SQLite, rotating the master key **never rewrites a single blob file on disk**.

### Option A: Zero-Downtime Online Rotation (`--previous-master-keys` + `snowy encryption rotate`)

1. **Create a safety snapshot first:**
   ```sh
   snowy backup create
   ```
2. **Generate a new master secret key and keep the old key in `--previous-master-keys`:**
   Update your secret files (recommended via `*_FILE` env vars, or flags) so `--master-key` holds the **new** key and `--previous-master-keys` holds the **old** key (comma-separated if retiring multiple keys):
   ```sh
   # Example /etc/snowy/snowy.env (mode 0640)
   SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key-v2
   SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE=/etc/snowy/master-key-v1
   ```
   Restart `snowy serve`. All existing S3 credentials and `SSE-S3` objects remain readable immediately with zero downtime, while every newly created credential and `SSE-S3` blob is wrapped under the new key.
3. **Re-wrap existing envelopes online (`admin` only):**
   ```sh
   snowy encryption rotate -o json
   ```
   This calls `POST /snowy/api/v1/encryption/rotate`, re-wrapping every `blobs.wrapped_dek` (including active multipart upload part blobs), `encv1:` `s3_credentials.secret_access_key`, and `webhooks.{encrypted_secret,encrypted_auth_token}` encrypted under any previous key onto the current `--master-key` in bounded batches (releasing SQLite write locks between batches so live S3 traffic is never starved):
   ```json
   {
     "rewrapped_blobs": 1420,
     "rewrapped_credentials": 8,
     "rewrapped_webhooks": 3,
     "skipped_current": 12
   }
   ```
4. **Verify idempotency and retire the old key:**
   Run `snowy encryption rotate -o json` once more and confirm `"rewrapped_blobs": 0`, `"rewrapped_credentials": 0`, and `"rewrapped_webhooks": 0`. Then remove `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE` (`--previous-master-keys`), restart `snowy serve`, and securely destroy the retired key material.

### Option B: Offline / Incident Rotation (`snowy encryption rotate --offline`)

For planned maintenance windows or incident recovery where `snowy serve` is stopped, rotate directly on the host using the offline `snowy encryption rotate --offline` command:

```sh
# 1. Stop snowy serve so db/snowy.lock is released
sudo systemctl stop snowy.service

# 2. Re-wrap all DEKs, S3 credential envelopes, and webhook secrets offline (supports --data-dir / --db-dir)
SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key-v2 \
SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE=/etc/snowy/master-key-v1 \
snowy encryption rotate --offline --data-dir /var/lib/snowy -o json

# 3. Point /etc/snowy/snowy.env solely at master-key-v2 and start snowy serve
sudo systemctl start snowy.service
```

- `snowy encryption rotate --offline` acquires the exclusive `<DBDir>/snowy.lock` (failing fast if `snowy serve` is still running), runs pre-flight regular-file/symlink/permission checks before opening SQLite, requires distinct persistent `--master-key` and `--previous-master-keys` (prefer `SNOWY_SERVER_MASTER_KEY_FILE` and `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE` over argv flags to avoid exposing keys in process listings or shell history), supports `--dry-run` (opening SQLite in `query_only` mode with no row updates or file-mode changes), continues past undecryptable rows while reporting committed progress and up to 100 failed row IDs/names per category on stderr, and outputs `{rewrapped_blobs, rewrapped_credentials, rewrapped_webhooks, skipped_current}`.

{{< callout type="info" >}}
**What about `SSE-C` objects and `--audit-redact-pii=hmac`?** Because SnowyS3 never persists customer-provided keys (`wrapped_dek IS NULL`), `SSE-C` objects are unaffected by server master key rotation—rotate a customer's `SSE-C` key via S3 `CopyObject` with `--sse-c-copy-source-key-file` and `--sse-c-key-file`. Note that `--audit-redact-pii=hmac` derives its HMAC key from the active `--master-key`, so after rotating `--master-key` new audit records will hash under the new key; pass either the current or archived key to `snowy audit hash` when searching historical logs.
{{< /callout >}}

---

## Bucket Lifecycle Execution

Buckets with an S3 Lifecycle configuration (`PUT /{bucket}?lifecycle` or `snowy bucket lifecycle set`) are evaluated automatically across `cas`, `filetree`, and `memory` buckets using a shared bounded-batch engine:

- **Scheduled Sweep:** Runs in the background every `--lifecycle-interval` (`SNOWY_SERVER_LIFECYCLE_INTERVAL`, default `1h`; set to `0` to disable scheduled sweeps). Candidate scans paginate in bounded batches with short SQLite write transactions so lifecycle expirations never stall concurrent S3 traffic.
- **Supported Actions:**
  - `Expiration` (`Days`, `Date`): inserts a delete marker on versioned (`Enabled` / `Suspended`) and Object Lock buckets (preserving locked historical versions) and permanently deletes matching objects on unversioned (`cas`, `filetree`, `memory`) buckets. Matching current objects also dynamically emit the AWS S3 `x-amz-expiration` response header (`expiry-date="...", rule-id="..."`) on `PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, and browser `POST` responses (surfaced in `snowy s3 stat`).
  - `ExpiredObjectDeleteMarker`: permanently removes an orphaned latest delete marker when zero noncurrent versions remain for that key.
  - `NoncurrentVersionExpiration`: permanently deletes noncurrent versions older than `NoncurrentDays` (measured precisely from each version's `noncurrent_since` timestamp), optionally retaining the newest `NewerNoncurrentVersions`. On Object Lock buckets, any noncurrent version under active retention (`retain_until_date > now` UTC) or `LegalHold: ON` is skipped without failing the bucket sweep and counted in `SkippedLockedVersions` (`skipped_locked_versions`).
  - `AbortIncompleteMultipartUpload`: aborts incomplete multipart uploads older than `DaysAfterInitiation` and frees staged bytes/blobs.
- **On-Demand Trigger & Dry-Run (`admin` or bucket owner):** Evaluate a single bucket immediately via the Control-Plane REST API or CLI (`POST /snowy/api/v1/buckets/{bucket}/lifecycle/run`, accepting JSON body `{"dry_run": true|false}`, documented in OpenAPI 3.1):

```sh
# Preview candidate expirations without mutating storage, metadata, or metrics
snowy bucket lifecycle run artifacts --dry-run

# Execute lifecycle rules immediately on a bucket
snowy bucket lifecycle run artifacts
```

Dry-run and live runs return the exact breakdown (`expired_objects`, `expired_delete_markers`, `expired_noncurrent_versions`, `skipped_locked_versions`, `aborted_multiparts`, `bytes_reclaimed`), with dry-run mutating no data and incrementing no Prometheus lifecycle counters.

---

## Object Lock Force-Delete Guardrails (Control Plane)

Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true` enforces WORM protection atomically before modifying bucket state:

- **`?force=true` (default `bypass_governance=false`):** Refuses deletion with `409 Conflict` if any object version in the bucket is protected by active `GOVERNANCE` retention, active `COMPLIANCE` retention, or `LegalHold: ON`.
- **`?force=true&bypass_governance=true` (`admin` or bucket owner only):** Authorizes deleting active `GOVERNANCE` versions that do not have `LegalHold: ON`, while **still strictly refusing (`409 Conflict`)** if any version has active `COMPLIANCE` retention or `LegalHold: ON`.
- **Strict Query Validation:** `?bypass_governance` accepts only strict boolean values (`true` | `false`) and MUST be paired with `force=true`; invalid values or `?bypass_governance=true` without `force=true` fail with `422 Unprocessable Entity`.

```sh
# Force-delete a bucket containing only unlocked or expired versions
snowy bucket delete backups --force -y

# Force-delete a bucket bypassing active GOVERNANCE locks (COMPLIANCE & LegalHold: ON still refused)
snowy bucket delete backups --force --bypass-governance -y
```

---

## Online SQLite Backups

SnowyS3 produces standalone, consistent SQLite snapshots using `VACUUM INTO` without blocking S3 or Control-Plane readers:

1. Checks `--disk-min-free-bytes` on `BackupDir`.
2. Writes `snowy-{YYYYMMDDTHHMMSSZ}.sqlite.tmp` via `VACUUM INTO`.
3. `fsync`s the snapshot file and `BackupDir`, then atomically renames it to `.sqlite`.
4. Prunes oldest snapshots beyond `--backup-retention` (default `7`; `0` keeps all snapshots).

### When Backups Run

- **Scheduled:** Every `--backup-interval` (default `24h`; set `0` to disable).
- **Graceful Shutdown:** Production `snowy serve` runs a bounded-timeout `VACUUM INTO` snapshot on `SIGINT`/`SIGTERM` (skipped in `--dev` mode).
- **On-Demand (`admin`):** Via CLI or REST API (`/snowy/api/v1/backups`):

```sh
# Trigger an immediate online snapshot
snowy backup create

# List available snapshots
snowy backup list

# Stream a snapshot off-box over HTTPS
snowy backup download snowy-20261206T120000Z.sqlite ./offbox-backup.sqlite

# Delete an old snapshot
snowy backup delete snowy-20261201T120000Z.sqlite -y
```

---

## Offline Disaster Recovery (`snowy restore`)

If the SQLite database drive fails or you need to roll back metadata to an earlier snapshot, stop `snowy serve` and run `snowy restore`:

```sh
snowy restore /mnt/backup/snowy-20261206T120000Z.sqlite \
  --data-dir /var/lib/snowy
```

For split-volume deployments, pass the same `--db-dir`, `--cas-dir`, `--buckets-dir`, `--backup-dir`, and `--vectors-dir` flags (or `SNOWY_SERVER_*_DIR` env vars) used by `snowy serve`.

### What `snowy restore` Does

1. **Exclusive Lock:** Acquires `<DBDir>/snowy.lock` to guarantee `snowy serve` is stopped.
2. **Snapshot Validation:** Runs `PRAGMA integrity_check` on the snapshot file before touching the live database.
3. **Safe Swap:** Saves a `0600` timestamped `.pre-restore.<timestamp>.bak` copy of the prior `snowy.sqlite`, swaps the snapshot into place atomically, and removes stale `-wal` and `-shm` files.
4. **Storage Drift Reconciliation:**
   - **`cas` buckets:** Prunes dangling `objects` (across current and noncurrent versions), `blobs`, `multipart_parts`, and `multipart_uploads` rows whose backing blob files were deleted after the snapshot, promoting remaining versions as needed.
   - **`filetree` buckets:** Reconciles **bidirectionally**—prunes rows for files missing on disk, re-hashes modified files, and indexes files added after the snapshot.
   - **`memory` buckets:** Preserves bucket definitions (including versioning status, Object Lock configuration, default encryption `default_sse_algorithm`, bucket tags, and lifecycle configuration) while zeroing `logical_bytes` and `object_count` and pruning stale multipart rows.
   - **Persistent vector indexes (`vectors/vectors.sqlite`):** When `--vectors-dir` contains `vectors.sqlite`, validates `vectors/.snowy-layout-version`, reconciles `(bucket_id, bucket_name)` pairs against surviving buckets in the restored `snowy.sqlite` (dropping orphaned or mismatched indexes while preserving surviving buckets' indexes), and checkpoints WAL cleanly.
5. **Version-Aware Quota Recomputation & Audit Recording:** Recomputes all bucket `logical_bytes` and `object_count` counters accurately across current versions, noncurrent versions, and delete markers (`0` bytes / `1` object count), emits `run_id`-correlated `slog` diagnostics (`stderr`) and `system_mutation` audit records, and prints a recovery summary.

---

## Integrity: Orphan Sweeper & Bit-Rot Scrubber

### Crash-Orphan Sweeper

Runs at startup and periodically to clean up artifacts left by unclean crashes (`SIGKILL`, power loss):
- Removes pre-boot staging temp files in `cas/staging/` and `buckets/*/.snowy-staging/` while skipping active in-flight uploads tracked in `StagingRegistry`.
- Derives live CAS blob references across `object_segments` of **both current and noncurrent object versions** plus active staged multipart parts (delete markers hold zero blob references), and removes unreferenced CAS blob files on disk after verifying zero database references under per-digest locking (`digestLock`) and checking the server boot watermark.

### Throttled Bit-Rot Scrubber

Verifies stored data in the background ordered by oldest `last_verified_at`:
- Controlled by `--scrubber-interval` (default `24h`; `0` disables) and `--scrubber-budget` (default `100MiB/min`; `0` = unlimited).
- **`cas` blobs:** Checks every blob file (including blobs referenced only by noncurrent object versions) based on its encoding; delete markers carry no blob segments and are skipped without error:
  - **Unencrypted (`encoding = 'raw'`):** Verifies plaintext `SHA-256` against `blobs.sha256` and flags `corrupted_at` if missing or mismatched.
  - **`SSE-S3` (`encoding = 'aes256gcm-v1'`, `wrapped_dek IS NOT NULL`):** Verifies ciphertext `SHA-256` against `blobs.sha256`, unwraps `blobs.wrapped_dek` via the active/previous `KeyRing`, **and** authenticates every 64 KiB `AES-256-GCM` chunk tag against its nonce and per-chunk AAD (`corrupted_at` flagged if digest, structural metadata, or any chunk tag fails; transient non-EOF I/O errors do not set `corrupted_at`). If `--master-key` is unconfigured or configured keys cannot unwrap a blob's `wrapped_dek` while its ciphertext SHA-256 is intact, the scrubber leaves `blobs.corrupted_at` unset and reports the blob via `snowy_integrity_unverifiable_blobs` and `scrubber.unverifiable_blobs` on `/snowy/api/v1/status` so reads recover immediately once key configuration is fixed. Note that an authenticated `wrapped_dek` GCM unwrap failure is indistinguishable from a mismatched master key (so corrupted `wrapped_dek` bytes with intact ciphertext also classify as unverifiable rather than setting `corrupted_at`), and unverifiable blobs intentionally do not advance `last_verified_at` so they re-verify first after key repair (which can consume the per-run scrub item budget while keys remain misconfigured).
  - **`SSE-C` (`encoding = 'aes256gcm-v1'`, `wrapped_dek IS NULL`, `sse_customer_key_md5 IS NOT NULL`):** Verifies ciphertext `SHA-256` against `blobs.sha256`, detecting physical disk bit-rot on customer-encrypted blobs without needing the customer key (encrypted blobs missing both or carrying conflicting key metadata are immediately flagged corrupted).
- **`filetree` objects:** Flags `corrupted_at` if `size` and `mtime` still match SQLite while SHA-256 mismatches (indicating silent media corruption rather than an intentional out-of-band edit).
- **Fail-Closed Reads:** Corrupted objects return `500 InternalError` instead of silently serving corrupt bytes as `200 OK`.
- **Degraded Status Visibility:** Any detected corruption immediately surfaces on:
  - `GET /snowy` (HTML status page displays a `Status: Degraded` alert banner with counts)
  - `GET /snowy/api/v1/status` (`corrupted_objects`, `corrupted_blobs`, `scrubber` including `unverifiable_blobs` when nonzero)
  - `GET /snowy/metrics` (`snowy_integrity_corrupted_objects`, `snowy_integrity_corrupted_blobs`, `snowy_integrity_unverifiable_blobs`)
- **Self-Healing (`cas`):** Re-uploading an uncorrupted copy with the same SHA-256 digest atomically replaces the corrupted CAS blob on disk and clears `corrupted_at`.

---

## Observability: Probes, Status & Prometheus Metrics

### Endpoints

| Endpoint | Auth Required | Purpose |
| :--- | :--- | :--- |
| `GET /snowy` | None | Minimal static HTML status page (shows version, OpenAPI link, and `Status: OK` / `Status: Degraded`). |
| `GET /snowy/healthz` | None | Liveness probe (`200 OK` immediately). |
| `GET /snowy/readyz` | None | Readiness probe (verifies `db/snowy.sqlite`—and `vectors/vectors.sqlite` when lazily opened—before returning `200 OK`). |
| `GET /snowy/api/v1/status` | None | JSON server status, version, bucket count, corruption counts, scrubber summary, and safe `audit` summary (`enabled`, `level`, `mode`, `redact_pii`, active `sinks` names without paths, `healthy`, `dropped_total`, `sink_errors_total`). |
| `GET /snowy/api/v1/openapi.json` | None | Self-documenting OpenAPI 3.1 specification for `/snowy/api/v1/*`. |
| `GET /snowy/metrics` | `admin` or `auditor` Bearer token *(unless `--metrics-public`)* | Prometheus exposition format metrics. |

### Prometheus Metrics (`/snowy/metrics`)

All labels use strictly bounded enums or bucket names—never S3 object keys, encryption keys, customer key MD5s, user IDs, or client IPs. Deleted bucket series are pruned automatically.

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `snowy_http_requests_total` | Counter | `method`, `plane`, `status_class` | Total HTTP requests handled by SnowyS3. |
| `snowy_http_request_duration_seconds` | Histogram | `method`, `plane` | HTTP request latency in seconds. |
| `snowy_s3_operations_total` | Counter | `operation`, `status` | Total S3 API operations processed (bounded `S3Op*` labels, including Object Lock, bucket encryption, website hosting, and bucket notification operations `GetBucketNotificationConfiguration` and `PutBucketNotificationConfiguration`). |
| `snowy_bucket_logical_bytes` | Gauge | `bucket`, `storage_type` | Logical bytes stored per bucket (across current/noncurrent versions and active staged multipart parts). |
| `snowy_bucket_objects` | Gauge | `bucket`, `storage_type` | Committed object versions and delete markers per bucket. |
| `snowy_auth_outcomes_total` | Counter | `mechanism`, `outcome` | Authentication and authorization outcomes. |
| `snowy_integrity_corrupted_objects` | Gauge | — | Latest objects flagged as corrupted or referencing corrupted blobs. |
| `snowy_integrity_corrupted_blobs` | Gauge | — | CAS blobs flagged as corrupted. |
| `snowy_integrity_unverifiable_blobs` | Gauge | — | SSE-S3 CAS blobs whose DEK could not be unwrapped with configured master keys during the latest scrubber pass. |
| `snowy_scrubber_last_run_timestamp_seconds` | Gauge | — | Unix timestamp of last completed scrubber run (`0` if never run). |
| `snowy_lifecycle_runs_total` | Counter | `outcome` | Total non-dry-run bucket lifecycle evaluation runs (`success` or `error`). |
| `snowy_lifecycle_expired_objects_total` | Counter | `bucket` | Total current objects and orphaned delete markers expired by lifecycle rules per bucket. |
| `snowy_lifecycle_expired_versions_total` | Counter | `bucket` | Total noncurrent object versions permanently expired by lifecycle rules per bucket. |
| `snowy_lifecycle_aborted_multiparts_total` | Counter | `bucket` | Total incomplete multipart uploads aborted by lifecycle rules per bucket. |
| `snowy_audit_events_total` | Counter | `category`, `outcome` | Total audit events recorded (`category` ∈ `control\|data_mutation\|data_read\|system_mutation`, `outcome` ∈ `success\|denied\|error`). |
| `snowy_audit_dropped_total` | Counter | — | Total audit events dropped because all configured audit sinks failed. |
| `snowy_audit_sink_errors_total` | Counter | `sink` | Total audit sink write or reopen errors by bounded sink name (`stdout`, `file`, or `webhook`). |
| `snowy_webhook_deliveries_total` | Counter | `status` | Total outbound bucket event webhook deliveries by bounded status (`succeeded`, `retrying`, `failed`, or `skipped`). |
| `snowy_webhook_dropped_total` | Counter | — | Total bucket event notifications dropped because the bounded in-memory delivery queue was full or shutting down. |
| `snowy_webhook_queue_depth` | Gauge | — | Current number of bucket event notifications queued in RAM awaiting delivery. |
| `snowy_vector_indexes_total` | Gauge | — | Total vector indexes across persistent and ephemeral stores. |
| `snowy_vector_items_total` | Gauge | — | Total stored vector items across all indexes. |
| `snowy_vector_queries_total` | Counter | `metric` | Total similarity queries executed by distance metric (`cosine` or `euclidean`). |
| `snowy_vector_mutations_total` | Counter | `operation` | Total vector Control-Plane mutations by operation (`create_index`, `delete_index`, `put`, or `delete`). |
| `snowy_vector_cleanup_dropped_total` | Counter | — | Total async object-delete vector cleanup events dropped due to queue overflow or shutdown. |

Standard Go runtime metrics (`go_info`, `go_goroutines`, `go_threads`, `go_memstats_*`, `go_gc_duration_seconds`) are also exported.

---

## Deployment

### 12-Factor Docker / Containers & `journald`

In container and `journald` environments, leave `--audit-log-path` unset so SnowyS3 writes structured JSON diagnostics to `stderr` and append-only JSONL audit records (`"stream": "audit"`) to `stdout`. Log shippers (Fluent Bit, Vector, OpenTelemetry Collector, Promtail) can route the two streams independently by file descriptor (`stderr` vs. `stdout`) or by matching `"stream": "audit"`:

```sh
# 12-factor production container: JSON diagnostics on stderr, mutations audit JSONL on stdout
docker run --rm -p 9000:9000 \
  -v snowy-data:/data \
  -e SNOWY_SERVER_LOG_LEVEL=info \
  -e SNOWY_SERVER_AUDIT_LEVEL=mutations \
  ghcr.io/bgalush/snowys3:latest

# High-assurance dual-sink container: rotating file + stdout quorum under strict fail-closed mode
docker run --rm -p 9000:9000 \
  -v snowy-data:/data \
  -v snowy-audit:/var/log/snowy \
  -e SNOWY_SERVER_AUDIT_LEVEL=all \
  -e SNOWY_SERVER_AUDIT_MODE=strict \
  -e SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl \
  -e SNOWY_SERVER_AUDIT_STDOUT=true \
  ghcr.io/bgalush/snowys3:latest
```

### systemd (Linux)

The `.deb`, `.rpm`, `.apk`, and `archlinux` packages install `/etc/systemd/system/snowy.service` and `/etc/snowy/snowy.env` (mode `0640` to protect secrets such as `SNOWY_SERVER_MASTER_KEY`) with strict systemd hardening (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `ReadWritePaths=/var/lib/snowy`), `ExecReload=/bin/kill -HUP $MAINPID` (for zero-downtime audit log reopen and TLS certificate hot-reload via `systemctl reload snowy.service`), `LimitNOFILE=65536`, and `TimeoutStopSec=45s`.

The official GHCR container image declares `VOLUME /data` and ships a built-in distroless `HEALTHCHECK` running `snowy healthcheck` against `/snowy/readyz` (no `curl` or shell required).

```sh
# Edit environment configuration
sudoedit /etc/snowy/snowy.env

# Enable and start SnowyS3
sudo systemctl enable --now snowy.service
sudo journalctl -u snowy.service -f
```

When using split volumes (`SNOWY_SERVER_DB_DIR`, `SNOWY_SERVER_CAS_DIR`, `SNOWY_SERVER_BUCKETS_DIR`, `SNOWY_SERVER_BACKUP_DIR`) or file-backed audit logs (`SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl`), grant systemd write access via a drop-in override:

```sh
sudo systemctl edit snowy.service
```

```ini
[Service]
ReadWritePaths=/mnt/nvme/snowy-db /mnt/nas/snowy-cas /mnt/nas/snowy-buckets /mnt/backup/snowy-backups /var/log/snowy
```

### Reverse Proxy & TLS

- **Direct TLS:** Pass `--tls-cert /path/to/cert.pem --tls-key /path/to/key.pem` to serve HTTPS directly with TLS 1.2+. Send `SIGHUP` (or `systemctl reload snowy.service`) after renewing certificates on disk to hot-reload atomically without dropping active listeners (if the new files fail to load, SnowyS3 logs an error and keeps serving the previous valid certificate). Native TLS emits `Strict-Transport-Security: max-age=31536000` by default (override or disable with `--hsts-max-age=0`; never emitted over plain HTTP).
- **Behind Caddy / Nginx / Traefik:**
  - Set `--public-url https://s3.example.com` (and optionally `--s3-domain s3.example.com` for virtual-hosted-style S3 buckets, plus `--website-domain sites.example.com` and/or `--website-custom-domains www.example.com` for single-port Static Website Hosting). `--public-url` also pins the external origin used for CLI browser login `verification_uri` links.
  - Set `--trusted-proxies` to your reverse proxy CIDR/IP (defaults to `127.0.0.1/8,::1/128`) so `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` are trusted only from your proxy (ensuring `verification_uri` and `snowy_session` `Secure` cookie detection work safely behind TLS termination).
  - Set `--allowed-hosts` if accessing the Control Plane via additional hostnames or LAN IPs (e.g., `nas.local,192.168.1.50`). Website hosts (`<bucket>.<website-domain>` and `--website-custom-domains`) and virtual-hosted S3 hosts never expose `/snowy*` Control-Plane routes.
  - Preserve the raw `Host` header and disable request path normalization in your proxy so S3 SigV4 signatures and keys containing `//` remain valid.

### Browser Login & Device Auth Operations

- **Reverse Proxy `verification_uri` Resolution:** `POST /snowy/api/v1/auth/device` constructs `verification_uri` and `verification_uri_complete` using strict precedence: `--public-url` > unambiguous `X-Forwarded-*` headers from `--trusted-proxies` > request `Host` + TLS. Untrusted `X-Forwarded-*` headers are ignored so callers cannot spoof browser approval origins. (When running direct TLS with a private self-signed CA passed only to the CLI via `--ca-cert`, browsers rely on the OS/browser trust store; install the CA locally or use `snowy login --username ... --password ...` as a direct fallback.)
- **Audit Logging & `--audit-mode=strict`:**
  - Browser and device auth actions emit `control`-category audit events: `ControlPlane.StartDeviceLogin` (`POST /snowy/api/v1/auth/device`), `ControlPlane.WebLogin` (`POST /snowy/login`), `ControlPlane.WebLogout` (`POST /snowy/logout`), `ControlPlane.ApproveDeviceLogin` and `ControlPlane.DenyDeviceLogin` (`POST /snowy/login/device`), and `ControlPlane.ExchangeDeviceToken` (`POST /snowy/api/v1/auth/device/token`). Authenticated browser actions record `actor.auth_type: "session"`, and approval/pickup record `resource_type: "token"` with the minted `token_id`.
  - **Zero Pending-Poll Audit Noise:** Normal `202 Accepted` pending polls on `POST /snowy/api/v1/auth/device/token` are excluded from audit logging (and avoid inflating `4xx` HTTP metrics); `ControlPlane.ExchangeDeviceToken` fires only on terminal outcomes (`200` pickup, `403` denied, or `410` expired/unknown).
  - **Strict Fail-Closed (`503`):** Under `--audit-mode=strict`, browser auth mutations (`POST /snowy/login`, `POST /snowy/logout`, `POST /snowy/login/device`) and audited device endpoints enforce pre-execution `intent` quorum checks and abort with `503 Service Unavailable` before establishing a session or minting a token if all configured audit sinks fail.
- **Ephemeral Restart Semantics:** Both browser sessions (`memory` driver, `120m` idle timeout) and pending device challenges (`1024` max entries, `5m` TTL) are held exclusively in RAM with no SQLite tables or disk persistence. Restarting `snowy serve` clears active browser sessions and drops in-flight device codes—operators simply sign in again in the browser or re-run `snowy login` (previously minted Control-Plane Bearer tokens stored in SQLite remain unaffected).
