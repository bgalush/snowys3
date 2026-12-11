---
title: Configuration
weight: 2
aliases:
  - /docs/configuration/
---

SnowyS3 separates **server configuration** (`snowy serve` and offline host commands) from **client configuration** (remote Control-Plane and `snowy s3` commands). There is no `server.yaml` file and SnowyS3 never loads unprefixed `.env` files.

## Precedence and value formats

### Server precedence (`snowy serve`)

1. Explicit CLI flag (`--listen`, `--master-key`, `--master-key-file`)
2. `SNOWY_SERVER_<NAME>` environment variable
3. `SNOWY_SERVER_<NAME>_FILE` environment variable (trims surrounding whitespace; supported for secret inputs: `MASTER_KEY`, `PREVIOUS_MASTER_KEYS`, `BOOTSTRAP_ADMIN_PASSWORD`, `AUDIT_WEBHOOK_SECRET`, `AUDIT_WEBHOOK_TOKEN`, `OTEL_HEADERS`)
4. Built-in default

### Value formats

- **Byte sizes:** Plain bytes (`1048576`) or suffixes (`KiB`, `MiB`, `GiB`, `TiB`, `KB`, `MB`, `GB`, `TB`).
- **Durations:** Go durations (`30s`, `15m`, `24h`, `168h`) plus day shorthand (`7d`, `30d`).
- **Byte rates:** `<size>/<unit>` (e.g., `100MiB/min`, `10MiB/s`) or `0` for unlimited.

{{< callout type="warning" >}}
Paired flags fail fast on startup if misconfigured: `--tls-cert` and `--tls-key` must be set together; `--bootstrap-admin-username` and `--bootstrap-admin-password`/`-file` must be set together; `--previous-master-keys` requires `--master-key`; and `--audit-redact-pii=hmac` requires a persistent `--master-key` (even in `--dev`).
{{< /callout >}}

---

## Server flags (`snowy serve`)

### Core and storage layout

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--listen` | `SNOWY_SERVER_LISTEN` | `127.0.0.1:9000` | Bind address for the unified HTTP listener (`:9000` in OCI/systemd). |
| `--dev` | `SNOWY_SERVER_DEV` | `false` | Ephemeral dev mode: temp data dir, `memory` default buckets, printed dev admin, text logs, audit off, ephemeral SSE-S3 key, HTTP SSE-C allowed, skips `fsync` and shutdown backup. |
| `--data-dir` | `SNOWY_SERVER_DATA_DIR` | `./data` | Root data directory (`db/`, `cas/`, `buckets/`, `backups/`, `vectors/`). |
| `--db-dir` | `SNOWY_SERVER_DB_DIR` | `<data-dir>/db` | Directory for `snowy.sqlite` and `snowy.lock`. |
| `--cas-dir` | `SNOWY_SERVER_CAS_DIR` | `<data-dir>/cas` | Directory for CAS blobs and staging. |
| `--buckets-dir` | `SNOWY_SERVER_BUCKETS_DIR` | `<data-dir>/buckets` | Directory for `filetree` buckets. |
| `--backup-dir` | `SNOWY_SERVER_BACKUP_DIR` | `<data-dir>/backups` | Directory for online SQLite snapshots. |
| `--vectors-dir` | `SNOWY_SERVER_VECTORS_DIR` | `<data-dir>/vectors` | Directory for lazily created `vectors.sqlite`. |
| `--default-bucket-type` | `SNOWY_SERVER_DEFAULT_BUCKET_TYPE` | `cas` (`memory` in `--dev`) | Default backend (`cas`, `filetree`, `memory`) when unspecified. |
| `--worker-concurrency` | `SNOWY_SERVER_WORKER_CONCURRENCY` | `4` | Embedded background worker concurrency (`>= 1`). |
| `--watch` | `SNOWY_SERVER_WATCH` | *(off)* | Live-watch `filetree` buckets: `*` for all, or comma-separated names. |

### Security and bootstrap

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--master-key` / `--master-key-file` | `SNOWY_SERVER_MASTER_KEY` / `*_FILE` | *(unset)* | Persistent master key for S3 credentials, SSE-S3 DEKs, webhook secrets, and audit PII HMAC. Required in production for those features. |
| `--previous-master-keys` / `*-file` | `SNOWY_SERVER_PREVIOUS_MASTER_KEYS` / `*_FILE` | *(unset)* | Comma-separated prior master keys for zero-downtime decryption during rotation. |
| `--bootstrap-admin-username` | `SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME` | *(unset)* | Declarative first-boot human admin username. |
| `--bootstrap-admin-password` / `*-file` | `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD` / `*_FILE` | *(unset)* | Declarative first-boot human admin password (minimum 8 characters). |
| `--allow-member-bucket-create` | `SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE` | `true` | Allow `member` principals to create buckets. |
| `--default-block-public-access` | `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS` | `true` | Enable all four S3 Public Access Block flags on newly created buckets. |

### Quotas and limits

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--memory-max-bytes` | `SNOWY_SERVER_MEMORY_MAX_BYTES` | `512MiB` | Global RAM cap shared by `memory` buckets and their vector indexes. |
| `--disk-max-bytes` | `SNOWY_SERVER_DISK_MAX_BYTES` | `0` | Global persistent disk cap across `cas/` and `buckets/` (`0` = unlimited). |
| `--disk-min-free-bytes` | `SNOWY_SERVER_DISK_MIN_FREE_BYTES` | `1GiB` | Minimum free space floor checked on DB and target storage/backup/vector volumes (`507` when breached). |
| `--default-bucket-max-bytes` | `SNOWY_SERVER_DEFAULT_BUCKET_MAX_BYTES` | `0` | Default per-bucket byte quota (`0` = unlimited). |
| `--default-bucket-max-objects` | `SNOWY_SERVER_DEFAULT_BUCKET_MAX_OBJECTS` | `0` | Default per-bucket object count quota (`0` = unlimited). |
| `--multipart-ttl` | `SNOWY_SERVER_MULTIPART_TTL` | `168h` | Lifetime of incomplete multipart uploads before reaping. |

### Maintenance, scrubbing, and backups

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--lifecycle-interval` | `SNOWY_SERVER_LIFECYCLE_INTERVAL` | `1h` | Interval between scheduled bucket lifecycle sweeps (`0` disables). |
| `--scrubber-interval` | `SNOWY_SERVER_SCRUBBER_INTERVAL` | `24h` | Interval between background bit-rot scrubber runs (`0` disables). |
| `--scrubber-budget` | `SNOWY_SERVER_SCRUBBER_BUDGET` | `100MiB/min` | Maximum disk read rate for the bit-rot scrubber (`0` = unlimited). |
| `--backup-interval` | `SNOWY_SERVER_BACKUP_INTERVAL` | `24h` | Interval between scheduled SQLite snapshots (`0` disables). |
| `--backup-retention` | `SNOWY_SERVER_BACKUP_RETENTION` | `7` | Number of snapshots to retain (`0` keeps all). |

### Logging and audit trail

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--log-level` | `SNOWY_SERVER_LOG_LEVEL` | `info` | Minimum diagnostic log level on `stderr`: `debug`, `info`, `warn`, `error`. |
| `--log-format` | `SNOWY_SERVER_LOG_FORMAT` | `json` (`text` in `--dev`) | Diagnostic format on `stderr`: `json` or `text`. |
| `--access-log` | `SNOWY_SERVER_ACCESS_LOG` | `false` | Emit structured HTTP access logs to `stderr` for S3 and Control-Plane requests. |
| `--otel-endpoint` | `SNOWY_SERVER_OTEL_ENDPOINT` | *(unset)* | OTLP HTTP endpoint for opt-in OpenTelemetry trace export. |
| `--otel-service-name` | `SNOWY_SERVER_OTEL_SERVICE_NAME` | `snowys3` | OpenTelemetry `service.name` resource attribute. |
| `--otel-sample-ratio` | `SNOWY_SERVER_OTEL_SAMPLE_RATIO` | `1.0` | Parent-based OpenTelemetry trace sampling ratio (`0.0`–`1.0`). |
| `--otel-headers` / `*-file` | `SNOWY_SERVER_OTEL_HEADERS` / `*_FILE` | *(unset)* | Comma-separated `key=value` headers sent with OTLP trace exports. |
| `--audit-level` | `SNOWY_SERVER_AUDIT_LEVEL` | `mutations` (`off` in `--dev`) | Audit scope: `off`, `control`, `mutations`, or `all`. |
| `--audit-mode` | `SNOWY_SERVER_AUDIT_MODE` | `best-effort` | Delivery mode: `best-effort` (fail-open) or `strict` (2-stage fail-closed quorum). |
| `--audit-log-path` | `SNOWY_SERVER_AUDIT_LOG_PATH` | *(unset)* | Path for rotating `0600` JSONL audit log files (`SIGHUP` reopen). |
| `--audit-stdout` | `SNOWY_SERVER_AUDIT_STDOUT` | `false` | Mirror audit JSONL to `stdout` alongside file or webhook sinks. |
| `--audit-log-max-size` | `SNOWY_SERVER_AUDIT_LOG_MAX_SIZE` | `100MiB` | Max active audit file size before rotation (`0` disables for external `logrotate`). |
| `--audit-log-max-backups` | `SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS` | `10` | Rotated audit files to retain (`0` keeps all). |
| `--audit-log-max-age` | `SNOWY_SERVER_AUDIT_LOG_MAX_AGE` | `30d` | Max age of rotated audit files (`0` disables age pruning). |
| `--audit-log-compress` | `SNOWY_SERVER_AUDIT_LOG_COMPRESS` | `true` | Gzip-compress rotated audit files. |
| `--audit-redact-pii` | `SNOWY_SERVER_AUDIT_REDACT_PII` | `none` | Redaction for `key` and `source_ip`: `none`, `hmac` (needs `--master-key`), or `omit`. |
| `--audit-webhook-url` | `SNOWY_SERVER_AUDIT_WEBHOOK_URL` | *(unset)* | HTTP(S) webhook URL for NDJSON audit delivery. |
| `--audit-webhook-secret` / `*-file` | `SNOWY_SERVER_AUDIT_WEBHOOK_SECRET` / `*_FILE` | *(unset)* | Optional Standard Webhooks HMAC-SHA256 signing secret. |
| `--audit-webhook-token` / `*-file` | `SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN` / `*_FILE` | *(unset)* | Optional Bearer token for audit webhook POSTs. |
| `--audit-webhook-batch-size` | `SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE` | `100` | Max events per async `best-effort` audit webhook batch. |
| `--audit-webhook-flush-interval` | `SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL` | `2s` | Max wait before flushing a partial audit webhook batch. |

### Outbound webhooks

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--webhook-allowed-cidrs` | `SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS` | *(unset; loopback in `--dev`)* | Extra CIDRs allowed for outbound webhooks in addition to public IPs. |
| `--webhook-allow-http` | `SNOWY_SERVER_WEBHOOK_ALLOW_HTTP` | `false` (`true` in `--dev`) | Allow plain `http://` outbound webhook URLs. |
| `--webhook-timeout` | `SNOWY_SERVER_WEBHOOK_TIMEOUT` | `10s` | Per-delivery outbound HTTP timeout. |
| `--webhook-queue-size` | `SNOWY_SERVER_WEBHOOK_QUEUE_SIZE` | `4096` | Bounded in-memory queue size for bucket event notifications. |
| `--webhook-concurrency` | `SNOWY_SERVER_WEBHOOK_CONCURRENCY` | `8` | Concurrent worker goroutines delivering bucket event notifications. |

### Networking, TLS, and shutdown

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--s3-domain` | `SNOWY_SERVER_S3_DOMAIN` | *(unset)* | Base domain for virtual-hosted-style S3 buckets. |
| `--website-domain` | `SNOWY_SERVER_WEBSITE_DOMAIN` | *(unset)* | Base domain for single-port static website hosting. |
| `--website-custom-domains` | `SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS` | *(unset)* | Comma-separated exact-FQDN custom website domains. |
| `--public-url` | `SNOWY_SERVER_PUBLIC_URL` | *(unset)* | External base URL behind a reverse proxy. |
| `--allowed-hosts` | `SNOWY_SERVER_ALLOWED_HOSTS` | *(unset)* | Extra trusted Control-Plane hostnames or LAN IPs. |
| `--trusted-proxies` | `SNOWY_SERVER_TRUSTED_PROXIES` | `127.0.0.1/8,::1/128` | Proxy CIDRs/IPs trusted to supply `X-Forwarded-*` headers. |
| `--metrics-public` | `SNOWY_SERVER_METRICS_PUBLIC` | `false` | Expose `/snowy/metrics` without Bearer auth. |
| `--tls-cert` / `--tls-key` | `SNOWY_SERVER_TLS_CERT` / `SNOWY_SERVER_TLS_KEY` | *(unset)* | PEM certificate and private key paths (TLS 1.2+, `SIGHUP` hot-reload). |
| `--hsts-max-age` | `SNOWY_SERVER_HSTS_MAX_AGE` | `31536000` | `Strict-Transport-Security` `max-age` in seconds for native TLS (`0` disables). |
| `--shutdown-timeout` | `SNOWY_SERVER_SHUTDOWN_TIMEOUT` | `10s` | Graceful drain budget for HTTP, workers, notifications, vector cleanup, and WAL checkpoint. |
| `--shutdown-backup-timeout` | `SNOWY_SERVER_SHUTDOWN_BACKUP_TIMEOUT` | `10s` | Timeout budget for the final shutdown SQLite snapshot. |

---

## Offline host commands

Offline commands share `--data-dir`, `--db-dir`, `--cas-dir`, `--buckets-dir`, `--backup-dir`, and `--vectors-dir` (plus their `SNOWY_SERVER_*_DIR` env vars) where applicable:

- **`snowy restore <snapshot>`:** Accepts all split-volume directory flags, `-y/--yes`, `-o/--output`, `-q/--quiet`, `--log-level`, `--log-format`, `--audit-level` (defaults to `off`), `--audit-log-path`, and `--audit-stdout`.
- **`snowy encryption rotate --offline`:** Accepts `--data-dir`, `--db-dir`, `--master-key`/`-file`, `--previous-master-keys`/`-file`, `--dry-run`, `--log-level`, `--log-format`, `--audit-level` (defaults to `off`), `--audit-log-path`, `--audit-stdout`, `-o/--output`, and `-q/--quiet`. Mutually exclusive with remote client flags.
- **`snowy audit hash [value]`:** Strictly offline (no disk or network access). Accepts `--stdin`, `--master-key`/`-file`, `-o/--output`, and `-q/--quiet`.

---

## Client environment variables

| Variable | Equivalent flag | Scope | Description |
| :--- | :--- | :--- | :--- |
| `SNOWY_ADDR` | `--addr` | Control Plane & `s3` | Base URL of the SnowyS3 server |
| `SNOWY_TOKEN` | `--token` | Control Plane | Bearer API token |
| `SNOWY_PROFILE` | `--profile` | Control Plane & `s3` | Named profile from `profiles.yaml` (pass `--profile ""` to bypass active profile) |
| `SNOWY_PROFILES_FILE` | — | Profiles | Custom path to `profiles.yaml` (overrides `XDG_CONFIG_HOME` / `HOME`) |
| `SNOWY_CA_CERT` | `--ca-cert` | Control Plane, `s3`, `healthcheck` | Custom CA certificate PEM file |
| `SNOWY_INSECURE` | `--insecure` | Control Plane, `s3`, `healthcheck` | Skip TLS verification (`true`/`false`) |
| `SNOWY_OUTPUT` | `-o`, `--output` | All output commands | Output format (`table`, `json`, `yaml`) |
| `SNOWY_QUIET` | `-q`, `--quiet` | All output commands | Default quiet mode (`true`/`false`; overridden by explicit `--quiet=false`) |
| `SNOWY_ACCESS_KEY_ID` | `--access-key` | `snowy s3` | S3 Access Key ID (overrides profile; `AWS_ACCESS_KEY_ID` used only as fallback after profiles) |
| `SNOWY_SECRET_ACCESS_KEY` | `--secret-key` | `snowy s3` | S3 Secret Access Key (overrides profile; `AWS_SECRET_ACCESS_KEY` used only as fallback after profiles) |
| `SNOWY_SESSION_TOKEN` | `--session-token` | `snowy s3` | Optional session token (overrides profile; `AWS_SESSION_TOKEN` used only as fallback after profiles) |
| `XDG_CONFIG_HOME` | — | Profiles | Config root (`$XDG_CONFIG_HOME/snowy/profiles.yaml`; default `~/.config`) |
| `NO_COLOR` / `TERM=dumb` | — | Terminal output | Disables ANSI escape sequences in color detection and interactive TTY progress |
