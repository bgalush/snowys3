---
title: Configuration Reference
weight: 2
---

SnowyS3 strictly separates **host/server configuration** (`snowy serve` / `snowy restore` / `snowy encryption rotate --offline` / `snowy audit hash`) from **client configuration** (remote Control-Plane and `snowy s3` commands):

- **Server (`snowy serve`):** Configured exclusively via CLI flags mapped 1:1 to `SNOWY_SERVER_*` environment variables (with `*_FILE` support for secrets). There is no `server.yaml` file and SnowyS3 never loads unprefixed `.env` globals.
- **Client (`snowy <cmd>` / `snowy s3`):** Configured via CLI flags, `SNOWY_*` environment variables, and `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`~/.config/snowy/profiles.yaml`).

## Precedence Rules

### Server (`snowy serve`)

Configuration resolves in strict order (highest to lowest):

1. Explicit CLI flag (`--listen`, `--master-key`, `--master-key-file`, etc.)
2. `SNOWY_SERVER_<NAME>` environment variable
3. `SNOWY_SERVER_<NAME>_FILE` environment variable (supported for secret inputs: `SNOWY_SERVER_MASTER_KEY_FILE`, `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE`, `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE`, `SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE`, and `SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN_FILE`; whitespace is trimmed)
4. Built-in default

### Client (`snowy` Control-Plane & `snowy s3`)

1. Explicit CLI flag (`--addr`, `--token`, `--profile`, `--ca-cert`, `--insecure`, `-o/--output`)
2. Environment variable (`SNOWY_*`, plus `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` fallbacks for `snowy s3`)
3. Selected profile in `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`--profile` / `SNOWY_PROFILE`, or `active_profile`)

## Value Formats

- **Byte sizes:** Plain integer bytes (`0`, `1048576`) or binary/decimal suffixes (`KiB`, `MiB`, `GiB`, `TiB`, `KB`, `MB`, `GB`, `TB`).
- **Durations:** Standard Go durations (`30s`, `15m`, `24h`, `168h`) plus day shorthand (`7d`, `30d`).
- **Byte rates:** `<size>/<unit>` such as `100MiB/min`, `10MiB/s`, or `0` for unlimited.

---

## Server Flags & `SNOWY_SERVER_*` Reference

### Core & Storage Layout

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--listen` | `SNOWY_SERVER_LISTEN` | `127.0.0.1:9000` | TCP bind address for the unified S3 + `/snowy` HTTP listener (`:9000` in OCI/systemd). |
| `--dev` | `SNOWY_SERVER_DEV` | `false` | Ephemeral dev mode: temp data dir (unless `--data-dir` set), `memory` default bucket type, auto-seeded dev admin printed to `stderr`, `text` diagnostic logs, `--audit-level=off`, ephemeral random 32-byte `SSE-S3` KEK, plaintext HTTP `SSE-C` allowed, skips `fsync` and shutdown backup. |
| `--data-dir` | `SNOWY_SERVER_DATA_DIR` | `./data` | Root data directory containing `db/`, `cas/`, `buckets/`, `backups/`, and (lazily) `vectors/`. |
| `--db-dir` | `SNOWY_SERVER_DB_DIR` | `<data-dir>/db` | Override directory for `snowy.sqlite` and `snowy.lock` (e.g., fast local NVMe). |
| `--cas-dir` | `SNOWY_SERVER_CAS_DIR` | `<data-dir>/cas` | Override directory for CAS blobs (`blobs/`) and staging (`staging/`). |
| `--buckets-dir` | `SNOWY_SERVER_BUCKETS_DIR` | `<data-dir>/buckets` | Override directory for `filetree` buckets (`<bucket>/<key>`). |
| `--backup-dir` | `SNOWY_SERVER_BACKUP_DIR` | `<data-dir>/backups` | Override directory for online SQLite `VACUUM INTO` snapshots. |
| `--vectors-dir` | `SNOWY_SERVER_VECTORS_DIR` | `<data-dir>/vectors` | Override directory for the lazily initialized persistent `vectors.sqlite` database used by `cas`/`filetree` bucket vector indexes (e.g., fast local SSD/NVMe). |
| `--default-bucket-type` | `SNOWY_SERVER_DEFAULT_BUCKET_TYPE` | `cas` (`memory` in `--dev`) | Default backend (`cas`, `filetree`, or `memory`) for S3 `CreateBucket` and Control-Plane bucket creation when unspecified. |
| `--worker-concurrency` | `SNOWY_SERVER_WORKER_CONCURRENCY` | `4` | Concurrency of the embedded background queue worker (`>= 1`). |
| `--watch` | `SNOWY_SERVER_WATCH` | *(disabled)* | Live-watch `filetree` buckets via `fsnotify`: `*` (all `filetree` buckets, auto-attaching new ones) or comma-separated bucket names (`photos,media`). |

### Security & First-Boot Bootstrap

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--master-key` / `--master-key-file` | `SNOWY_SERVER_MASTER_KEY` / `*_FILE` | *(unset)* | Persistent master encryption key (redacted from logs/errors). Derives domain-separated HKDF-SHA256 subkeys for S3 `secret_access_key` & `session_token` rows (`"snowy-s3-credential-v1"`), `SSE-S3` blob DEKs (`"snowy-sse-s3-kek-v1"`, `encv1:`), webhook credentials, and audit PII HMAC redaction (`"snowys3-audit-pii-hmac-v1"`). Optional for zero-config homelabs; required in production for `SSE-S3`, key rotation, encrypted webhook credentials, and `--audit-redact-pii=hmac`. |
| `--previous-master-keys` / `--previous-master-keys-file` | `SNOWY_SERVER_PREVIOUS_MASTER_KEYS` / `*_FILE` | *(unset)* | Comma-separated prior master keys (redacted from logs/errors) for zero-downtime decryption of existing `s3_credentials`, `blobs.wrapped_dek`, and webhook secrets during master key rotation. Requires `--master-key` (or `--master-key-file`) to be set. |
| `--bootstrap-admin-username` | `SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME` | *(unset)* | Declarative first-boot `human` `admin` username (must be paired with `--bootstrap-admin-password` or `--bootstrap-admin-password-file`). |
| `--bootstrap-admin-password` / `--bootstrap-admin-password-file` | `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD` / `*_FILE` | *(unset)* | Declarative first-boot `human` `admin` password (minimum 8 characters; must be paired with `--bootstrap-admin-username`). |
| `--allow-member-bucket-create` | `SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE` | `true` | Allow `member` principals to create buckets (becoming `owner_id` with default bucket quotas). |
| `--default-block-public-access` | `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS` | `true` | Automatically persist all four S3 Public Access Block flags (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) as `true` on every newly created bucket (via S3 `CreateBucket` or Control-Plane `POST /snowy/api/v1/buckets`), blocking public bucket creation with `403 Forbidden`. Set to `false` (or delete PAB per bucket) to opt out. |

### Quotas & Storage Limits

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--memory-max-bytes` | `SNOWY_SERVER_MEMORY_MAX_BYTES` | `512MiB` | Global RAM cap shared across unique `memory` blobs, active `memory` staging/parts, and ephemeral `memory`-bucket vector indexes (must be positive). |
| `--disk-max-bytes` | `SNOWY_SERVER_DISK_MAX_BYTES` | `0` | Global persistent disk cap across `cas/` and `buckets/` (`0` = unlimited). |
| `--disk-min-free-bytes` | `SNOWY_SERVER_DISK_MIN_FREE_BYTES` | `1GiB` | Minimum free filesystem space floor checked on `DBDir` and the target storage, backup, or `VectorsDir` volume before writes (`507 InsufficientStorage` when breached). |
| `--default-bucket-max-bytes` | `SNOWY_SERVER_DEFAULT_BUCKET_MAX_BYTES` | `0` | Default per-bucket logical byte quota assigned to new buckets (`0` = unlimited). |
| `--default-bucket-max-objects` | `SNOWY_SERVER_DEFAULT_BUCKET_MAX_OBJECTS` | `0` | Default per-bucket committed object count quota assigned to new buckets (`0` = unlimited). |
| `--multipart-ttl` | `SNOWY_SERVER_MULTIPART_TTL` | `168h` | Lifetime of incomplete multipart uploads before the background reaper aborts them and releases quota/blobs. |

### Maintenance, Lifecycle, Scrubber & Backups

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--lifecycle-interval` | `SNOWY_SERVER_LIFECYCLE_INTERVAL` | `1h` | Interval between scheduled bucket lifecycle evaluation sweeps across `cas`, `filetree`, and `memory` buckets (`0` disables scheduled sweeps; on-demand `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run` remains available). |
| `--scrubber-interval` | `SNOWY_SERVER_SCRUBBER_INTERVAL` | `24h` | Interval between background bit-rot scrubber runs (`0` disables scheduled scrubbing). |
| `--scrubber-budget` | `SNOWY_SERVER_SCRUBBER_BUDGET` | `100MiB/min` | Maximum disk read rate for the bit-rot scrubber (`0` = unlimited). |
| `--backup-interval` | `SNOWY_SERVER_BACKUP_INTERVAL` | `24h` | Interval between scheduled online `VACUUM INTO` SQLite backups (`0` disables scheduled backups). |
| `--backup-retention` | `SNOWY_SERVER_BACKUP_RETENTION` | `7` | Number of backup snapshots to retain in `BackupDir` (`0` keeps all snapshots). |

### Diagnostic Logging & Audit Trail

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--log-level` | `SNOWY_SERVER_LOG_LEVEL` | `info` | Minimum diagnostic log level emitted to `stderr`: `debug`, `info`, `warn`, or `error`. |
| `--log-format` | `SNOWY_SERVER_LOG_FORMAT` | `json` (`text` in `--dev`) | Diagnostic `slog` format on `stderr`: `json` or `text`. |
| `--audit-level` | `SNOWY_SERVER_AUDIT_LEVEL` | `mutations` (`off` in `--dev`) | Tiered audit scope: `off`, `control`, `mutations` (control + client S3 writes + background system mutations), or `all` (adds S3 `data_read` events with zero SQLite writes). |
| `--audit-mode` | `SNOWY_SERVER_AUDIT_MODE` | `best-effort` | Audit delivery mode: `best-effort` (1-stage `outcome`, fail-open) or `strict` (Vault-style 2-stage synchronous `intent` + `outcome` with file `fsync` and fail-closed `503` / destructive background mutator pause when all sinks fail). |
| `--audit-log-path` | `SNOWY_SERVER_AUDIT_LOG_PATH` | *(unset)* | File path for append-only JSONL audit records (`0750` parent dir, `0600` files, `SIGHUP` reopen). When neither `--audit-log-path` nor `--audit-webhook-url` is set, audit JSONL writes to `stdout`; setting either switches away from `stdout` unless `--audit-stdout=true` is also set. |
| `--audit-stdout` | `SNOWY_SERVER_AUDIT_STDOUT` | `false` | When `--audit-log-path` or `--audit-webhook-url` is set, also mirror audit JSONL records to `stdout` for multi-sink redundancy/quorum. |
| `--audit-log-max-size` | `SNOWY_SERVER_AUDIT_LOG_MAX_SIZE` | `100MiB` | Maximum size of the active audit log file before built-in rotation (`0` disables built-in size rotation for external `logrotate` + `SIGHUP`). |
| `--audit-log-max-backups` | `SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS` | `10` | Maximum number of rotated audit log files to retain (`0` keeps all rotated files). |
| `--audit-log-max-age` | `SNOWY_SERVER_AUDIT_LOG_MAX_AGE` | `30d` | Maximum age of rotated audit log files before pruning (`0` disables age pruning). |
| `--audit-log-compress` | `SNOWY_SERVER_AUDIT_LOG_COMPRESS` | `true` | Gzip-compress rotated audit log backups (`.gz`, mode `0600`). |
| `--audit-redact-pii` | `SNOWY_SERVER_AUDIT_REDACT_PII` | `none` | Redaction mode for `key` and `source_ip` in audit records: `none` (verbatim), `hmac` (deterministic HKDF-SHA256 `hmac-sha256:<hex>` requiring persistent `--master-key`), or `omit`. |
| `--audit-webhook-url` | `SNOWY_SERVER_AUDIT_WEBHOOK_URL` | *(unset)* | HTTP(S) webhook destination for NDJSON (`application/x-ndjson`) audit delivery. Switches away from default `stdout` unless `--audit-stdout=true` is set; combinable with `--audit-log-path` and/or `--audit-stdout=true`. Requires `https://` in production unless `--webhook-allow-http` is set. |
| `--audit-webhook-secret` / `--audit-webhook-secret-file` | `SNOWY_SERVER_AUDIT_WEBHOOK_SECRET` / `*_FILE` | *(unset)* | Optional Standard Webhooks HMAC-SHA256 signing secret (raw string or `whsec_<base64>`, always redacted; prefer `*_FILE` over argv). |
| `--audit-webhook-token` / `--audit-webhook-token-file` | `SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN` / `*_FILE` | *(unset)* | Optional Bearer token sent in `Authorization: Bearer <token>` on audit webhook POSTs (always redacted; prefer `*_FILE` over argv). |
| `--audit-webhook-batch-size` | `SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE` | `100` | Maximum NDJSON audit events per async `best-effort` webhook POST batch. |
| `--audit-webhook-flush-interval` | `SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL` | `2s` | Maximum wait before flushing a partial `best-effort` audit webhook batch. |

### Outbound Webhooks & SSRF Policy

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--webhook-allowed-cidrs` | `SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS` | *(unset; loopback in `--dev`)* | Comma-separated CIDRs permitted for outbound webhooks in addition to public IPs (e.g., `10.0.0.0/8,172.16.0.0/12` for LAN/Docker-Compose collectors). Loopback (`127.0.0.0/8,::1/128`), private, link-local/metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT, and reserved ranges are blocked at dial time by default; `--dev` automatically allows loopback. |
| `--webhook-allow-http` | `SNOWY_SERVER_WEBHOOK_ALLOW_HTTP` | `false` (`true` in `--dev`) | Allow plain `http://` outbound webhook URLs in addition to `https://` (auto-enabled in `--dev`). |
| `--webhook-timeout` | `SNOWY_SERVER_WEBHOOK_TIMEOUT` | `10s` | Per-delivery outbound webhook HTTP timeout (positive duration). |
| `--webhook-queue-size` | `SNOWY_SERVER_WEBHOOK_QUEUE_SIZE` | `4096` | Bounded in-memory queue capacity for bucket event webhook notifications (must be `>= 1`; overflows drop non-blockingly and increment `snowy_webhook_dropped_total`). |
| `--webhook-concurrency` | `SNOWY_SERVER_WEBHOOK_CONCURRENCY` | `8` | Number of concurrent worker goroutines delivering bucket event webhook notifications (must be `>= 1`). |

### Networking, Reverse Proxy, Metrics & TLS

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--s3-domain` | `SNOWY_SERVER_S3_DOMAIN` | *(unset)* | Base domain for virtual-hosted-style S3 requests (e.g., `s3.example.com` routes `photos.s3.example.com` to bucket `photos`). |
| `--website-domain` | `SNOWY_SERVER_WEBSITE_DOMAIN` | *(unset)* | Base domain for single-port Static Website Hosting (e.g., `sites.example.com` routes `docs.sites.example.com` to bucket `docs`; never serves `/snowy*` Control Plane). Cannot collide with `--s3-domain` or `--public-url` host. |
| `--website-custom-domains` | `SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS` | *(unset)* | Comma-separated exact-FQDN custom website domains (e.g., `www.acme.com,docs.acme.com`) routed directly to the bucket matching the hostname (never serves `/snowy*` Control Plane). |
| `--public-url` | `SNOWY_SERVER_PUBLIC_URL` | *(unset)* | Explicit external base URL (e.g., `https://s3.example.com`) for reverse-proxy deployments. |
| `--allowed-hosts` | `SNOWY_SERVER_ALLOWED_HOSTS` | *(unset)* | Comma-separated additional trusted Control-Plane hostnames (e.g., `nas.local,192.168.1.50`). |
| `--trusted-proxies` | `SNOWY_SERVER_TRUSTED_PROXIES` | `127.0.0.1/8,::1/128` | Comma-separated CIDRs/IPs allowed to supply `X-Forwarded-*` headers. |
| `--metrics-public` | `SNOWY_SERVER_METRICS_PUBLIC` | `false` | Expose `/snowy/metrics` without Bearer authentication (default requires `admin` or `auditor` Bearer token). |
| `--tls-cert` | `SNOWY_SERVER_TLS_CERT` | *(unset)* | Path to PEM TLS certificate file (must be paired with `--tls-key`; serves TLS 1.2+ with atomic `SIGHUP` hot-reload). |
| `--tls-key` | `SNOWY_SERVER_TLS_KEY` | *(unset)* | Path to PEM TLS private key file (must be paired with `--tls-cert`). |
| `--hsts-max-age` | `SNOWY_SERVER_HSTS_MAX_AGE` | `31536000` | `Strict-Transport-Security` `max-age` in seconds emitted ONLY when serving native TLS (`0` disables; never emitted over plain HTTP). |
| `--shutdown-timeout` | `SNOWY_SERVER_SHUTDOWN_TIMEOUT` | `10s` | Graceful shutdown timeout budget for HTTP draining, background worker draining, notification and async vector cleanup draining, and WAL checkpointing (`snowy.sqlite` and opened `vectors.sqlite`). |
| `--shutdown-backup-timeout` | `SNOWY_SERVER_SHUTDOWN_BACKUP_TIMEOUT` | `10s` | Graceful shutdown timeout budget for the final online SQLite snapshot backup. |

{{< callout type="warning" >}}
`--tls-cert` and `--tls-key` must always be configured together. Likewise, `--bootstrap-admin-username` and `--bootstrap-admin-password`/`-file` must be set together, `--previous-master-keys`/`-file` requires `--master-key`/`-file`, and `--audit-redact-pii=hmac` requires a persistent `--master-key` (even in `--dev`). Invalid combinations fail fast before binding the listener.
{{< /callout >}}

### Production Encryption Guards vs. `--dev` Mode

Outside `--dev` mode, SnowyS3 fails closed on unsafe encryption configurations:

- **`SSE-C` Requires HTTPS in Production:** Any S3 request carrying `x-amz-server-side-encryption-customer-*` or `x-amz-copy-source-server-side-encryption-customer-*` headers MUST arrive over HTTPS—either via direct TLS (`--tls-cert`/`--tls-key`) or an unambiguous `X-Forwarded-Proto: https` header from a peer inside `--trusted-proxies`. Plaintext HTTP `SSE-C` requests are rejected with `400 InvalidRequest` (`"Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection."`).
- **`SSE-S3` Requires Persistent `--master-key` in Production:** Enabling bucket default encryption (`PutBucketEncryption`) or performing `SSE-S3` writes/reads without a configured `--master-key` (`--master-key-file` / `SNOWY_SERVER_MASTER_KEY` / `*_FILE`) fails closed rather than wrapping object DEKs under an unrecoverable ephemeral key.
- **`--dev` Mode Ergonomics:** `snowy serve --dev` automatically generates an ephemeral random 32-byte `SSE-S3` KEK in memory at boot and permits plaintext HTTP `SSE-C` requests so local development, CI, Tigris, and Ceph `s3-tests` work out of the box against `http://127.0.0.1`.

---

## Offline Host Flags (`snowy restore`, `snowy encryption rotate --offline` & `snowy audit hash`)

`snowy restore` accepts the same split-volume directory flags and `SNOWY_SERVER_*_DIR` environment variables as `snowy serve` (and never inherits client `--addr`, `--token`, or `--profile` flags); `snowy encryption rotate --offline` accepts `--data-dir` and `--db-dir`:

- `--data-dir` (`SNOWY_SERVER_DATA_DIR`)
- `--db-dir` (`SNOWY_SERVER_DB_DIR`)
- `--cas-dir` (`SNOWY_SERVER_CAS_DIR`, `snowy serve` / `snowy restore`)
- `--buckets-dir` (`SNOWY_SERVER_BUCKETS_DIR`, `snowy serve` / `snowy restore`)
- `--backup-dir` (`SNOWY_SERVER_BACKUP_DIR`, `snowy serve` / `snowy restore`)
- `--vectors-dir` (`SNOWY_SERVER_VECTORS_DIR`, `snowy serve` / `snowy restore`)

Additional command-specific flags:

- **`snowy restore <snapshot-file>`:**
  - `-y`, `--yes` — Confirm restore without interactive prompt.
  - `-o`, `--output` (`table` | `json` | `yaml`, default `table`) & `-q`, `--quiet` — Structured or silent output (honors `SNOWY_OUTPUT`).
  - `--log-level` (`SNOWY_SERVER_LOG_LEVEL`, default `info`), `--log-format` (`SNOWY_SERVER_LOG_FORMAT`, default `json`) — Configure `run_id`-correlated `slog` diagnostics emitted to `stderr`.
  - `--audit-level` (`SNOWY_SERVER_AUDIT_LEVEL`, default `mutations`), `--audit-log-path` (`SNOWY_SERVER_AUDIT_LOG_PATH`), `--audit-stdout` (`SNOWY_SERVER_AUDIT_STDOUT`, default `false`) — Record the `run_id`-correlated `system_mutation` (`Restore.Run`) JSONL audit event (writes to `stdout` when `--audit-log-path` is unset, or to `--audit-log-path` when set unless `--audit-stdout=true` is also passed).
- **`snowy encryption rotate --offline`:**
  - `--offline` — Operate directly on the local SQLite database instead of calling the Control Plane (mutually exclusive with `--addr`, `--token`, `--profile`, `--ca-cert`, and `--insecure`).
  - `--master-key` / `--master-key-file` (`SNOWY_SERVER_MASTER_KEY` / `SNOWY_SERVER_MASTER_KEY_FILE`) — New persistent master key to wrap envelopes onto (required; redacted from logs/errors).
  - `--previous-master-keys` / `--previous-master-keys-file` (`SNOWY_SERVER_PREVIOUS_MASTER_KEYS` / `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE`) — Comma-separated previous master key(s) used to unwrap existing envelopes (required; redacted from logs/errors).
  - `--dry-run` — Preview rotation counts in SQLite `query_only` mode without mutating rows.
  - `-o`, `--output` (`table` | `json` | `yaml`, default `table`) & `-q`, `--quiet` — Rotation summary output format.
- **`snowy audit hash [value]`:** Strictly offline host hash utility (never accesses `--data-dir`, SQLite, or the network):
  - `--stdin` — Read newline-delimited values from `stdin` and print one `hmac-sha256:<hex>` digest per line.
  - `--master-key` (`SNOWY_SERVER_MASTER_KEY`) — Persistent master key used to derive the `"snowys3-audit-pii-hmac-v1"` HMAC key (redacted from logs/errors).
  - `--master-key-file` (`SNOWY_SERVER_MASTER_KEY_FILE`) — Path to file containing the persistent master key (whitespace trimmed).
  - `-o`, `--output` (`table` | `json` | `yaml`, default `table`, honors `SNOWY_OUTPUT`) & `-q`, `--quiet` — Format output as plain digest lines (`table`/`-q`) or structured `{value, hash}` objects (`json`/`yaml`).

---

## Client Environment Variables

| Variable | Equivalent Flag | Scope | Description |
| :--- | :--- | :--- | :--- |
| `SNOWY_ADDR` | `--addr` | Control Plane & `snowy s3` | Base URL of the SnowyS3 server (e.g., `https://s3.example.com`). |
| `SNOWY_TOKEN` | `--token` | Control Plane | Bearer API token (`snowy_tok_...`). |
| `SNOWY_PROFILE` | `--profile` | Control Plane & `snowy s3` | Named profile to load from `profiles.yaml`. |
| `SNOWY_CA_CERT` | `--ca-cert` | Control Plane & `snowy s3` | Custom CA certificate PEM file path. |
| `SNOWY_INSECURE` | `--insecure` | Control Plane & `snowy s3` | Skip TLS certificate verification (`true`/`false`). |
| `SNOWY_OUTPUT` | `-o`, `--output` | Control Plane & `snowy s3` | Output format: `table`, `json`, or `yaml`. |
| `SNOWY_ACCESS_KEY_ID` | `--access-key` | `snowy s3` | S3 Access Key ID (falls back to `AWS_ACCESS_KEY_ID` if unset). |
| `SNOWY_SECRET_ACCESS_KEY` | `--secret-key` | `snowy s3` | S3 Secret Access Key (falls back to `AWS_SECRET_ACCESS_KEY` if unset). |
| `SNOWY_SESSION_TOKEN` | `--session-token` | `snowy s3` | Optional S3 Session Token (falls back to `AWS_SESSION_TOKEN` if unset). |
| `XDG_CONFIG_HOME` | — | Client profiles | Base config directory (`$XDG_CONFIG_HOME/snowy/profiles.yaml`). Defaults to `$HOME/.config`. |
