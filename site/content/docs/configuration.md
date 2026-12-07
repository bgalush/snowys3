---
title: Configuration Reference
weight: 2
---

SnowyS3 strictly separates **server configuration** (`snowy serve` / `snowy restore`) from **client configuration** (remote Control-Plane and `snowy s3` commands):

- **Server (`snowy serve`):** Configured exclusively via CLI flags mapped 1:1 to `SNOWY_SERVER_*` environment variables (with `*_FILE` support for secrets). There is no `server.yaml` file and SnowyS3 never loads unprefixed `.env` globals.
- **Client (`snowy <cmd>` / `snowy s3`):** Configured via CLI flags, `SNOWY_*` environment variables, and `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`~/.config/snowy/profiles.yaml`).

## Precedence Rules

### Server (`snowy serve`)

Configuration resolves in strict order (highest to lowest):

1. Explicit CLI flag (`--listen`, `--secret-key`, etc.)
2. `SNOWY_SERVER_<NAME>` environment variable
3. `SNOWY_SERVER_<NAME>_FILE` environment variable (supported for secret inputs: `SNOWY_SERVER_SECRET_KEY_FILE` and `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE`; whitespace is trimmed)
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
| `--dev` | `SNOWY_SERVER_DEV` | `false` | Ephemeral dev mode: temp data dir (unless `--data-dir` set), `memory` default bucket type, auto-seeded dev admin printed to `stderr`, skips `fsync` and shutdown backup. |
| `--data-dir` | `SNOWY_SERVER_DATA_DIR` | `./data` | Root data directory containing `db/`, `cas/`, `buckets/`, and `backups/`. |
| `--db-dir` | `SNOWY_SERVER_DB_DIR` | `<data-dir>/db` | Override directory for `snowy.sqlite` and `snowy.lock` (e.g., fast local NVMe). |
| `--cas-dir` | `SNOWY_SERVER_CAS_DIR` | `<data-dir>/cas` | Override directory for CAS blobs (`blobs/`) and staging (`staging/`). |
| `--buckets-dir` | `SNOWY_SERVER_BUCKETS_DIR` | `<data-dir>/buckets` | Override directory for `filetree` buckets (`<bucket>/<key>`). |
| `--backup-dir` | `SNOWY_SERVER_BACKUP_DIR` | `<data-dir>/backups` | Override directory for online SQLite `VACUUM INTO` snapshots. |
| `--default-bucket-type` | `SNOWY_SERVER_DEFAULT_BUCKET_TYPE` | `cas` (`memory` in `--dev`) | Default backend (`cas`, `filetree`, or `memory`) for S3 `CreateBucket` and Control-Plane bucket creation when unspecified. |
| `--worker-concurrency` | `SNOWY_SERVER_WORKER_CONCURRENCY` | `4` | Concurrency of the embedded background queue worker (`>= 1`). |
| `--watch` | `SNOWY_SERVER_WATCH` | *(disabled)* | Live-watch `filetree` buckets via `fsnotify`: `*` (all `filetree` buckets, auto-attaching new ones) or comma-separated bucket names (`photos,media`). |

### Security & First-Boot Bootstrap

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--secret-key` | `SNOWY_SERVER_SECRET_KEY` / `*_FILE` | *(unset)* | Persistent server encryption key. When set, S3 `secret_access_key` rows are encrypted at rest with AES-256-GCM (`encv1:`). |
| `--bootstrap-admin-username` | `SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME` | *(unset)* | Declarative first-boot `human` `admin` username (must be paired with `--bootstrap-admin-password`). |
| `--bootstrap-admin-password` | `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD` / `*_FILE` | *(unset)* | Declarative first-boot `human` `admin` password (must be paired with `--bootstrap-admin-username`). |
| `--allow-member-bucket-create` | `SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE` | `true` | Allow `member` principals to create buckets (becoming `owner_id` with default bucket quotas). |

### Quotas & Storage Limits

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--memory-max-bytes` | `SNOWY_SERVER_MEMORY_MAX_BYTES` | `512MiB` | Global RAM cap across unique `memory` blobs and active `memory` staging/parts (must be positive). |
| `--disk-max-bytes` | `SNOWY_SERVER_DISK_MAX_BYTES` | `0` | Global persistent disk cap across `cas/` and `buckets/` (`0` = unlimited). |
| `--disk-min-free-bytes` | `SNOWY_SERVER_DISK_MIN_FREE_BYTES` | `1GiB` | Minimum free filesystem space floor checked on both `DBDir` and the target storage/backup volume before writes (`507 InsufficientStorage` when breached). |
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

### Networking, Reverse Proxy, Metrics & TLS

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--s3-domain` | `SNOWY_SERVER_S3_DOMAIN` | *(unset)* | Base domain for virtual-hosted-style S3 requests (e.g., `s3.example.com` routes `photos.s3.example.com` to bucket `photos`). |
| `--public-url` | `SNOWY_SERVER_PUBLIC_URL` | *(unset)* | Explicit external base URL (e.g., `https://s3.example.com`) for reverse-proxy deployments. |
| `--allowed-hosts` | `SNOWY_SERVER_ALLOWED_HOSTS` | *(unset)* | Comma-separated additional trusted Control-Plane hostnames (e.g., `nas.local,192.168.1.50`). |
| `--trusted-proxies` | `SNOWY_SERVER_TRUSTED_PROXIES` | `127.0.0.1/8,::1/128` | Comma-separated CIDRs/IPs allowed to supply `X-Forwarded-*` headers. |
| `--metrics-public` | `SNOWY_SERVER_METRICS_PUBLIC` | `false` | Expose `/snowy/metrics` without Bearer authentication (default requires `admin` or `auditor` Bearer token). |
| `--tls-cert` | `SNOWY_SERVER_TLS_CERT` | *(unset)* | Path to PEM TLS certificate file (must be paired with `--tls-key`; serves TLS 1.2+). |
| `--tls-key` | `SNOWY_SERVER_TLS_KEY` | *(unset)* | Path to PEM TLS private key file (must be paired with `--tls-cert`). |

{{< callout type="warning" >}}
`--tls-cert` and `--tls-key` must always be configured together. Likewise, `--bootstrap-admin-username` and `--bootstrap-admin-password` must be set together. Mismatched pairs fail fast before binding the listener.
{{< /callout >}}

---

## Offline Restore Flags (`snowy restore`)

`snowy restore <snapshot-file>` accepts the same split-volume flags and `SNOWY_SERVER_*_DIR` environment variables as `snowy serve`, plus `-y/--yes`:

- `--data-dir` (`SNOWY_SERVER_DATA_DIR`)
- `--db-dir` (`SNOWY_SERVER_DB_DIR`)
- `--cas-dir` (`SNOWY_SERVER_CAS_DIR`)
- `--buckets-dir` (`SNOWY_SERVER_BUCKETS_DIR`)
- `--backup-dir` (`SNOWY_SERVER_BACKUP_DIR`)
- `-y`, `--yes` — Confirm restore without interactive prompt.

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
| `SNOWY_ACCESS_KEY_ID` | *(profile)* | `snowy s3` | S3 Access Key ID (falls back to `AWS_ACCESS_KEY_ID` if unset). |
| `SNOWY_SECRET_ACCESS_KEY` | *(profile)* | `snowy s3` | S3 Secret Access Key (falls back to `AWS_SECRET_ACCESS_KEY` if unset). |
| `SNOWY_SESSION_TOKEN` | *(profile)* | `snowy s3` | Optional S3 Session Token (falls back to `AWS_SESSION_TOKEN` if unset). |
| `XDG_CONFIG_HOME` | — | Client profiles | Base config directory (`$XDG_CONFIG_HOME/snowy/profiles.yaml`). Defaults to `$HOME/.config`. |
