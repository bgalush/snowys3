---
title: Configuration
weight: 2
aliases:
  - /docs/configuration/
---

SnowyS3 separates **server configuration** for `snowy serve` and offline host commands from **client configuration** for remote Control-Plane and `snowy s3` commands. There is no `server.yaml` file and SnowyS3 never loads unprefixed `.env` files.

## Precedence and value formats

### Server precedence

`snowy serve` resolves configuration in strict order:

1. Explicit CLI flag such as `--listen`, `--master-key`, or `--master-key-file`
2. `SNOWY_SERVER_<NAME>` environment variable
3. `SNOWY_SERVER_<NAME>_FILE` environment variable, trimming surrounding whitespace for secret inputs: `MASTER_KEY`, `PREVIOUS_MASTER_KEYS`, `BOOTSTRAP_ADMIN_PASSWORD`, `AUDIT_WEBHOOK_SECRET`, `AUDIT_WEBHOOK_TOKEN`, and `OTEL_HEADERS`
4. Built-in default

### Value formats

- **Byte sizes:** Plain bytes such as `1048576` or suffixes `KiB`, `MiB`, `GiB`, `TiB`, `KB`, `MB`, `GB`, `TB`.
- **Durations:** Go durations such as `30s`, `15m`, `24h`, `168h` plus day shorthand like `7d` and `30d`.
- **Byte rates:** `<size>/<unit>` such as `100MiB/min` or `10MiB/s`, or `0` for unlimited.

{{< callout type="warning" >}}
Paired flags fail fast on startup if misconfigured: `--tls-cert` and `--tls-key` must be set together; `--bootstrap-admin-username` and `--bootstrap-admin-password` or its file variant must be set together; `--previous-master-keys` requires `--master-key`; and `--audit-redact-pii=hmac` requires a persistent `--master-key`, even in dev mode.
{{< /callout >}}

---

## Server flags

All flags below apply to `snowy serve`:

<!-- BEGIN GENERATED: serve-config -->
### Core and storage layout

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--listen` | `SNOWY_SERVER_LISTEN` | `127.0.0.1:9000` | Listen address |
| `--dev` | `SNOWY_SERVER_DEV` | `false` | Run in ephemeral development mode |
| `--data-dir` | `SNOWY_SERVER_DATA_DIR` | `./data` | Root data directory |
| `--db-dir` | `SNOWY_SERVER_DB_DIR` | `<data-dir>/db` | SQLite database directory override |
| `--cas-dir` | `SNOWY_SERVER_CAS_DIR` | `<data-dir>/cas` | CAS blob directory override |
| `--buckets-dir` | `SNOWY_SERVER_BUCKETS_DIR` | `<data-dir>/buckets` | Filetree buckets directory override |
| `--backup-dir` | `SNOWY_SERVER_BACKUP_DIR` | `<data-dir>/backups` | SQLite backup directory override |
| `--vectors-dir` | `SNOWY_SERVER_VECTORS_DIR` | `<data-dir>/vectors` | Persistent vector index directory override |
| `--default-bucket-type` | `SNOWY_SERVER_DEFAULT_BUCKET_TYPE` | `cas` (`memory` in `--dev`) | Default bucket type: cas, filetree, or memory |
| `--worker-concurrency` | `SNOWY_SERVER_WORKER_CONCURRENCY` | `4` | Background queue worker concurrency |
| `--watch` | `SNOWY_SERVER_WATCH` | *(unset)* | Live-watch filetree buckets: '*', bucket name, or comma-separated names |

### Security and bootstrap

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--master-key` / `--master-key-file` | `SNOWY_SERVER_MASTER_KEY` / `SNOWY_SERVER_MASTER_KEY_FILE` | *(unset)* | Server encryption master key (prefer --master-key-file or SNOWY_SERVER_MASTER_KEY_FILE over argv to avoid process-list exposure) |
| `--previous-master-keys` / `--previous-master-keys-file` | `SNOWY_SERVER_PREVIOUS_MASTER_KEYS` / `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE` | *(unset)* | Comma-separated previous server master keys for zero-downtime key rotation (prefer --previous-master-keys-file or SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE over argv) |
| `--bootstrap-admin-username` | `SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME` | *(unset)* | Declarative first-boot admin username |
| `--bootstrap-admin-password` / `--bootstrap-admin-password-file` | `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD` / `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE` | *(unset)* | Declarative first-boot admin password (prefer --bootstrap-admin-password-file or SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE) |
| `--allow-member-bucket-create` | `SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE` | `true` | Allow member principals to create buckets |
| `--default-block-public-access` | `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS` | `true` | Auto-enable all 4 Public Access Block flags on newly created buckets |

### Quotas and limits

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--memory-max-bytes` | `SNOWY_SERVER_MEMORY_MAX_BYTES` | `512MiB` | Global RAM cap for memory buckets |
| `--disk-max-bytes` | `SNOWY_SERVER_DISK_MAX_BYTES` | `0` | Global persistent disk cap, 0 for unlimited |
| `--disk-min-free-bytes` | `SNOWY_SERVER_DISK_MIN_FREE_BYTES` | `1GiB` | Minimum free filesystem space floor |
| `--default-bucket-max-bytes` | `SNOWY_SERVER_DEFAULT_BUCKET_MAX_BYTES` | `0` | Default per-bucket byte quota, 0 for unlimited |
| `--default-bucket-max-objects` | `SNOWY_SERVER_DEFAULT_BUCKET_MAX_OBJECTS` | `0` | Default per-bucket object quota, 0 for unlimited |
| `--multipart-ttl` | `SNOWY_SERVER_MULTIPART_TTL` | `168h` | Abandoned multipart upload TTL |

### Maintenance and backups

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--lifecycle-interval` | `SNOWY_SERVER_LIFECYCLE_INTERVAL` | `1h` | Bucket lifecycle evaluation interval, 0 to disable |
| `--scrubber-interval` | `SNOWY_SERVER_SCRUBBER_INTERVAL` | `24h` | Bit-rot scrubber schedule interval |
| `--scrubber-budget` | `SNOWY_SERVER_SCRUBBER_BUDGET` | `100MiB/min` | Bit-rot scrubber I/O rate budget |
| `--backup-interval` | `SNOWY_SERVER_BACKUP_INTERVAL` | `24h` | Online SQLite snapshot interval |
| `--backup-retention` | `SNOWY_SERVER_BACKUP_RETENTION` | `7` | Number of online SQLite backups to retain |

### Logging and audit

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--log-level` | `SNOWY_SERVER_LOG_LEVEL` | `info` | Diagnostic stderr log level: debug, info, warn, or error |
| `--log-format` | `SNOWY_SERVER_LOG_FORMAT` | `json` (`text` in `--dev`) | Diagnostic stderr log format: json or text; defaults to json in prod, text in --dev |
| `--access-log` | `SNOWY_SERVER_ACCESS_LOG` | `false` | Emit structured HTTP access logs to stderr |
| `--otel-endpoint` | `SNOWY_SERVER_OTEL_ENDPOINT` | *(unset)* | Opt-in OpenTelemetry OTLP/HTTP trace endpoint URL |
| `--otel-service-name` | `SNOWY_SERVER_OTEL_SERVICE_NAME` | `snowys3` | OpenTelemetry service.name attribute when tracing is enabled |
| `--otel-sample-ratio` | `SNOWY_SERVER_OTEL_SAMPLE_RATIO` | `1.0` | OpenTelemetry trace sampling ratio in [0.0, 1.0] |
| `--otel-headers` / `--otel-headers-file` | `SNOWY_SERVER_OTEL_HEADERS` / `SNOWY_SERVER_OTEL_HEADERS_FILE` | *(unset)* | Comma-separated OTLP trace export headers key=value (prefer --otel-headers-file or SNOWY_SERVER_OTEL_HEADERS_FILE) |
| `--audit-level` | `SNOWY_SERVER_AUDIT_LEVEL` | `mutations` (`off` in `--dev`) | Audit log scope: off, control, mutations, or all; defaults to mutations in prod, off in --dev |
| `--audit-mode` | `SNOWY_SERVER_AUDIT_MODE` | `best-effort` | Audit delivery mode: best-effort or strict |
| `--audit-log-path` | `SNOWY_SERVER_AUDIT_LOG_PATH` | *(unset)* | Dedicated JSONL audit log file path; switches away from stdout unless --audit-stdout=true |
| `--audit-stdout` | `SNOWY_SERVER_AUDIT_STDOUT` | `false` | Also emit JSONL audit events to stdout when --audit-log-path or --audit-webhook-url is set |
| `--audit-log-max-size` | `SNOWY_SERVER_AUDIT_LOG_MAX_SIZE` | `100MiB` | Maximum audit log file size before rotation, 0 to disable |
| `--audit-log-max-backups` | `SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS` | `10` | Maximum number of rotated audit log backups to retain, 0 for unlimited |
| `--audit-log-max-age` | `SNOWY_SERVER_AUDIT_LOG_MAX_AGE` | `30d` | Maximum age of rotated audit log backups, 0 to disable |
| `--audit-log-compress` | `SNOWY_SERVER_AUDIT_LOG_COMPRESS` | `true` | Gzip-compress rotated audit log backups |
| `--audit-redact-pii` | `SNOWY_SERVER_AUDIT_REDACT_PII` | `none` | Audit PII redaction for key and source_ip: none, hmac, or omit |
| `--audit-webhook-url` | `SNOWY_SERVER_AUDIT_WEBHOOK_URL` | *(unset)* | HTTP(S) webhook URL for NDJSON audit log delivery; switches away from stdout unless --audit-stdout=true |
| `--audit-webhook-secret` / `--audit-webhook-secret-file` | `SNOWY_SERVER_AUDIT_WEBHOOK_SECRET` / `SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE` | *(unset)* | Standard Webhooks HMAC-SHA256 signing secret for audit webhook (prefer --audit-webhook-secret-file or SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE) |
| `--audit-webhook-token` / `--audit-webhook-token-file` | `SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN` / `SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN_FILE` | *(unset)* | Bearer auth token for audit webhook (prefer --audit-webhook-token-file or SNOWY_SERVER_AUDIT_WEBHOOK_TOKEN_FILE) |
| `--audit-webhook-batch-size` | `SNOWY_SERVER_AUDIT_WEBHOOK_BATCH_SIZE` | `100` | Maximum NDJSON audit events per best-effort webhook batch |
| `--audit-webhook-flush-interval` | `SNOWY_SERVER_AUDIT_WEBHOOK_FLUSH_INTERVAL` | `2s` | Maximum wait before flushing a partial best-effort audit webhook batch |

### Networking and TLS

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--s3-domain` | `SNOWY_SERVER_S3_DOMAIN` | *(unset)* | Base domain for virtual-hosted-style S3 requests |
| `--website-domain` | `SNOWY_SERVER_WEBSITE_DOMAIN` | *(unset)* | Base domain for &lt;bucket&gt;.&lt;website-domain&gt; Static Website Hosting |
| `--website-custom-domains` | `SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS` | *(unset)* | Comma-separated exact-FQDN hostnames authorized for Static Website Hosting |
| `--website-compression` | `SNOWY_SERVER_WEBSITE_COMPRESSION` | `zstd,gzip` | Static Website Hosting response compression: ordered subset of zstd, gzip, or off |
| `--website-compression-min-bytes` | `SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES` | `1KiB` | Minimum uncompressed object size eligible for Static Website Hosting compression |
| `--public-url` | `SNOWY_SERVER_PUBLIC_URL` | *(unset)* | Explicit external base URL |
| `--allowed-hosts` | `SNOWY_SERVER_ALLOWED_HOSTS` | *(unset)* | Comma-separated additional trusted Control-Plane hostnames |
| `--trusted-proxies` | `SNOWY_SERVER_TRUSTED_PROXIES` | `127.0.0.1/8,::1/128` | Comma-separated trusted proxy CIDRs/IPs |
| `--metrics-public` | `SNOWY_SERVER_METRICS_PUBLIC` | `false` | Expose /snowy/metrics without Bearer authentication |
| `--tls-cert` | `SNOWY_SERVER_TLS_CERT` | *(unset)* | Path to TLS certificate PEM file |
| `--tls-key` | `SNOWY_SERVER_TLS_KEY` | *(unset)* | Path to TLS private key PEM file |
| `--hsts-max-age` | `SNOWY_SERVER_HSTS_MAX_AGE` | `31536000` | Strict-Transport-Security max-age in seconds when serving native TLS, 0 to disable |
| `--shutdown-timeout` | `SNOWY_SERVER_SHUTDOWN_TIMEOUT` | `10s` | Graceful shutdown timeout budget for HTTP, workers, and WAL checkpoint |
| `--shutdown-backup-timeout` | `SNOWY_SERVER_SHUTDOWN_BACKUP_TIMEOUT` | `10s` | Graceful shutdown timeout budget for final SQLite snapshot backup |

### Webhooks and notifications

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--webhook-allowed-cidrs` | `SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS` | *(unset; loopback in `--dev`)* | Comma-separated CIDRs permitted for outbound webhooks in addition to public IPs |
| `--webhook-allow-http` | `SNOWY_SERVER_WEBHOOK_ALLOW_HTTP` | `false` (`true` in `--dev`) | Allow plain http:// outbound webhook URLs; auto-enabled in --dev |
| `--webhook-timeout` | `SNOWY_SERVER_WEBHOOK_TIMEOUT` | `10s` | Per-delivery outbound webhook HTTP timeout |
| `--webhook-queue-size` | `SNOWY_SERVER_WEBHOOK_QUEUE_SIZE` | `4096` | Bounded in-memory queue capacity for bucket event webhook notifications |
| `--webhook-concurrency` | `SNOWY_SERVER_WEBHOOK_CONCURRENCY` | `8` | Number of concurrent worker goroutines delivering bucket event webhooks |
<!-- END GENERATED: serve-config -->

---

## Offline host commands

Offline commands share the split-volume directory flags (`--data-dir`, `--db-dir`, `--cas-dir`, `--buckets-dir`, `--backup-dir`, `--vectors-dir`) and their `SNOWY_SERVER_*_DIR` environment variables where applicable:

| Command | Accepted flags |
| :--- | :--- |
| `snowy restore <snapshot>` | Split-volume directory flags, `-y`, `-o`, `-q`, `--log-level`, `--log-format`, `--audit-level` (defaults to `off`), `--audit-log-path`, `--audit-stdout` |
| `snowy encryption rotate --offline` | `--data-dir`, `--db-dir`, `--master-key` / `-file`, `--previous-master-keys` / `-file`, `--dry-run`, logging, audit, `-o`, `-q`; mutually exclusive with remote flags |
| `snowy audit hash [value]` | Strictly offline without contacting a server or opening SQLite: `--stdin`, `--master-key` / `-file`, `-o`, `-q` |

---

## Client environment variables

| Variable | Equivalent flag | Scope | Description |
| :--- | :--- | :--- | :--- |
| `SNOWY_ADDR` | `--addr` | Control Plane & `s3` | Base URL of the SnowyS3 server |
| `SNOWY_TOKEN` | `--token` | Control Plane | Bearer API token |
| `SNOWY_PROFILE` | `--profile` | Control Plane & `s3` | Named profile from `profiles.yaml`; pass `--profile ""` to bypass active profile |
| `SNOWY_PROFILES_FILE` | — | Profiles | Custom path to `profiles.yaml`, overriding `XDG_CONFIG_HOME` and `HOME` |
| `SNOWY_CA_CERT` | `--ca-cert` | Control Plane, `s3`, `healthcheck` | Custom CA certificate PEM file |
| `SNOWY_INSECURE` | `--insecure` | Control Plane, `s3`, `healthcheck` | Skip TLS verification, `true` or `false` |
| `SNOWY_OUTPUT` | `-o`, `--output` | All output commands | Output format: `table`, `json`, or `yaml` |
| `SNOWY_QUIET` | `-q`, `--quiet` | All output commands | Default quiet mode; overridden by explicit `--quiet=false` |
| `SNOWY_ACCESS_KEY_ID` | `--access-key` | `snowy s3` | S3 Access Key ID; overrides profile, with `AWS_ACCESS_KEY_ID` as final fallback |
| `SNOWY_SECRET_ACCESS_KEY` | `--secret-key` | `snowy s3` | S3 Secret Access Key; overrides profile, with `AWS_SECRET_ACCESS_KEY` as final fallback |
| `SNOWY_SESSION_TOKEN` | `--session-token` | `snowy s3` | Optional session token; overrides profile, with `AWS_SESSION_TOKEN` as final fallback |
| `XDG_CONFIG_HOME` | — | Profiles | Config root for `$XDG_CONFIG_HOME/snowy/profiles.yaml`; defaults to `~/.config` |
| `NO_COLOR` / `TERM=dumb` | — | Terminal output | Disables ANSI escape sequences in color detection and interactive TTY progress |
