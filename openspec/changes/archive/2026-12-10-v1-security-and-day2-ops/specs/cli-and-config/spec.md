# Spec Delta

## ADDED Requirements

### Requirement: Built-In Healthcheck Subcommand for Containers and Probes
`snowy healthcheck` SHALL probe a running SnowyS3 server over HTTP(S) without touching local SQLite or storage, accepting `--url`, `--probe` (`readyz`|`healthz`, default `readyz`), `--timeout` (default `5s`), `--ca-cert`, and `--insecure`. When `--url` is omitted, it MUST derive the target from `SNOWY_SERVER_LISTEN` (loopback-normalized) and `SNOWY_SERVER_TLS_CERT`, exiting `0` only on HTTP `200`.

#### Scenario: Zero-flag snowy healthcheck probes local server using server environment defaults
- **WHEN** `snowy healthcheck` runs without `--url` in a container with `SNOWY_SERVER_LISTEN=:9000` (and optionally `SNOWY_SERVER_TLS_CERT`) against a healthy versus unhealthy/draining server
- **THEN** it probes `http://127.0.0.1:9000/snowy/readyz` (or `https://` when `SNOWY_SERVER_TLS_CERT` is set), exiting `0` on HTTP `200` and non-zero on `503` or connection failure

#### Scenario: Explicit flags select probe endpoint, timeout, and TLS verification
- **WHEN** an operator invokes `snowy healthcheck --url https://127.0.0.1:9443 --probe healthz --timeout 2s --ca-cert ./ca.pem` (or with an invalid `--probe` or non-positive `--timeout`)
- **THEN** valid flags probe `/snowy/healthz` with the configured CA and timeout returning exit `0` on HTTP `200`, while invalid flags fail fast with a non-zero exit code

## MODIFIED Requirements

### Requirement: Strict Host versus Client Command Boundary
`snowy serve`, `snowy restore`, and `snowy rotate-key` SHALL be the sole commands that accept `--data-dir` (or split-volume `SNOWY_SERVER_*_DIR`) or access local SQLite/storage, and MUST NOT advertise `--addr`/`--token`/`--profile`. `snowy audit hash` SHALL act strictly as an offline host hash helper (no `--data-dir`, SQLite, or client flags). All other commands (including `snowy healthcheck`) SHALL act strictly as remote HTTP/S3 clients with no `--local` bypass.

#### Scenario: Client command runs without touching local server files
- **WHEN** a user runs `snowy bucket list` or `snowy user list` in a directory containing server data
- **THEN** the CLI communicates exclusively over HTTP with `SNOWY_ADDR` and never opens local SQLite files

#### Scenario: Offline snowy rotate-key operates locally under exclusive database lock
- **WHEN** an operator runs `snowy rotate-key --data-dir /var/lib/snowy --master-key <new> --previous-master-keys <old>` while `snowy serve` is stopped versus while `snowy serve` is running
- **THEN** when stopped, `snowy rotate-key` acquires the exclusive `db/snowy.lock`, re-wraps previous-key envelopes onto `--master-key`, and prints the rotation summary; when `snowy serve` holds the lock, `snowy rotate-key` fails fast without corrupting SQLite

#### Scenario: Offline snowy audit hash runs locally without network or SQLite access
- **WHEN** an operator runs `snowy audit hash hr/alice-passport.pdf --master-key <key>`
- **THEN** the CLI computes and prints the deterministic `hmac-sha256:<hex>` digest locally without contacting `SNOWY_ADDR` or opening any local SQLite database

### Requirement: YAML-Free 1:1 Server Flag and Environment Configuration
`snowy serve` SHALL NOT load a `server.yaml` file; every server flag `--<flag-name>` MUST map 1:1 to `SNOWY_SERVER_<FLAG_NAME>` (flag overrides env var, which overrides defaults), and secret-bearing server variables MUST also accept symmetric `--<flag-name>-file` flags and `*_FILE` path variants for mounted secrets.

#### Scenario: Secret loaded from mounted file via _FILE variable
- **WHEN** `--bootstrap-admin-password-file`, `--master-key-file`, `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE`, or `SNOWY_SERVER_MASTER_KEY_FILE` points to a readable secret file and the plaintext CLI flag is omitted
- **THEN** `snowy serve` reads and trims the secret from that file without requiring plaintext credentials in process env vars or argv

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional args MUST name the target resource (`<user>`, `<bucket>`, `<key>`), while flags supply attributes. Commands SHALL cover `serve`, `restore`, `rotate-key`, `healthcheck`, `audit`, `init`, `login`, `logout`, `whoami`, `status`, `version` (`-v`), `completion`, `encryption`, `user`, `bucket` (`create`, `delete`, `scan`, `grant*`, `versioning`, `lifecycle`, `lock`, `encryption`, `public-access-block`, `website`), `key`, `token`, `backup`, and `profile`.

#### Scenario: Resource updates use uniform positional subject and attribute flags
- **WHEN** an admin changes user `alice`'s role and deletes S3 key `SNOWYABC123`
- **THEN** the admin runs `snowy user update alice --role admin` and `snowy key delete SNOWYABC123 -y` rather than bespoke verb subcommands

#### Scenario: S3 key saved into active profile or updated manually
- **WHEN** a user runs `snowy key create ci-key --grants=inherit --save` or edits a profile via `snowy profile update default --ca-cert /path/to/ca.pem`
- **THEN** `profiles.yaml` is atomically updated (`0600`) so subsequent `snowy s3` commands use the stored credentials and TLS settings

#### Scenario: Global --version flag and bucket versioning/lifecycle subcommands
- **WHEN** a user runs `snowy --version`, `snowy bucket versioning enable artifacts`, and `snowy bucket lifecycle run artifacts --dry-run`
- **THEN** `snowy --version` prints version metadata matching `snowy version`, `bucket versioning enable` activates versioning on `artifacts`, and `bucket lifecycle run --dry-run` reports candidate expirations without mutating data

#### Scenario: Bucket Object Lock creation, enablement, default retention, and governance-bypass delete
- **WHEN** an operator runs `snowy bucket create backups --object-lock`, `snowy bucket lock set-default backups --mode GOVERNANCE --days 30`, `snowy bucket lock get backups`, `snowy bucket lock enable existing-versioned`, and `snowy bucket delete backups --force --bypass-governance -y`
- **THEN** `create --object-lock` provisions an Object Lock-enabled bucket, `lock set-default`/`get`/`enable` manage S3 Object Lock configuration, and `delete --force --bypass-governance` sends `?force=true&bypass_governance=true` to the Control Plane

#### Scenario: Online encryption rotate and bucket encryption subcommands manage SSE
- **WHEN** an admin runs `snowy bucket encryption enable vault`, `snowy bucket encryption get vault`, `snowy bucket encryption delete vault -y`, and `snowy encryption rotate -o json`
- **THEN** the `bucket encryption` commands manage S3 default `AES256` encryption on `vault` (`delete` requires confirmation or `-y`), and `snowy encryption rotate` invokes `POST /snowy/api/v1/encryption/rotate` and prints `{rewrapped_blobs, rewrapped_credentials, skipped_current}` in `table`/`json`/`yaml` (and surfaces partial progress and `failed_*` counts/IDs on stderr when `422` reports undecryptable rows)

#### Scenario: snowy status renders audit configuration and health across table, json, and yaml
- **WHEN** an operator runs `snowy status` and `snowy status -o json` against a running server
- **THEN** `table`, `json`, and `yaml` outputs display the server's audit level, mode, PII redaction setting, active sink names, health boolean, and drop/error counters

#### Scenario: Bucket public-access-block CLI subcommands manage PAB flags via Control Plane
- **WHEN** an operator runs `snowy bucket public-access-block set <bucket> --all`, `snowy bucket public-access-block set <bucket> --block-public-policy=false --restrict-public-buckets=true`, `snowy bucket public-access-block get <bucket> -o json`, and `snowy bucket public-access-block delete <bucket> -y`
- **THEN** `set` and `get` manage the four flags across `table`/`json`/`yaml` via `/snowy/api/v1/buckets/{bucket}/public-access-block`, and `delete` requires confirmation or `-y` before removing the configuration

#### Scenario: Bucket website CLI subcommands manage static website configuration via Control Plane
- **WHEN** an operator runs `snowy bucket website set <bucket> --index index.html --error 404.html`, `snowy bucket website set <bucket> --redirect-all-host docs.example --redirect-all-protocol https`, `snowy bucket website set <bucket> --file website.json`, `snowy bucket website get <bucket> -o json|yaml`, and `snowy bucket website delete <bucket> -y`
- **THEN** `set` and `get` manage the bucket's static website configuration across `table`/`json`/`yaml` via `/snowy/api/v1/buckets/{bucket}/website`, and `delete` requires confirmation or `-y` before removing the configuration

### Requirement: Auth Bootstrap and Secret Configuration Flags
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--master-key` (`--master-key-file` / `*_FILE`), `--previous-master-keys` (`--previous-master-keys-file` / `*_FILE`, comma-separated old keys, redacted), `--bootstrap-admin-username` (unset), `--bootstrap-admin-password` (`--bootstrap-admin-password-file` / `*_FILE`, unset), `--allow-member-bucket-create` (`true`), and `--default-block-public-access` (`true`).

#### Scenario: Bootstrap admin password loaded via mounted secret file
- **WHEN** `SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME=admin` and `--bootstrap-admin-password-file` or `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE` point to a secret file
- **THEN** `snowy serve` seeds the initial admin using the trimmed secret file contents

#### Scenario: Previous secret keys loaded via mounted secret file
- **WHEN** `--previous-master-keys-file` or `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE` points to a file containing comma-separated prior master keys
- **THEN** `snowy serve` reads and trims the keys for zero-downtime decryption of existing credentials and `SSE-S3` DEKs without printing key material to logs

#### Scenario: Default block public access flag auto-protects newly created buckets
- **WHEN** `snowy serve` runs with default settings versus `--default-block-public-access=false` (or `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS=false`) and a client creates a new bucket via S3 `CreateBucket` or Control-Plane `POST /snowy/api/v1/buckets`
- **THEN** by default newly created buckets automatically persist all four Public Access Block flags as `true`, whereas setting `--default-block-public-access=false` (with explicit CLI flags overriding `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`) leaves newly created buckets' Public Access Block unset

### Requirement: Server HTTP, Proxy, Metrics, and TLS Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--s3-domain` (unset), `--website-domain` (unset), `--website-custom-domains` (unset, comma-separated), `--public-url` (unset), `--allowed-hosts` (unset), `--trusted-proxies` (`127.0.0.1/8,::1/128`), `--metrics-public` (`false`), `--tls-cert` (unset), `--tls-key` (unset), `--hsts-max-age` (`31536000`, `0` disables), `--shutdown-timeout` (`10s`), and `--shutdown-backup-timeout` (`10s`).

#### Scenario: Metrics public flag overrides default Bearer auth requirement
- **WHEN** `SNOWY_SERVER_METRICS_PUBLIC=true` is set on `snowy serve`
- **THEN** `/snowy/metrics` serves Prometheus metrics without requiring a Bearer token

#### Scenario: Website domain flags map 1:1 to environment variables and reject collisions
- **WHEN** `snowy serve` runs with `--website-domain` / `SNOWY_SERVER_WEBSITE_DOMAIN` and `--website-custom-domains` / `SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS`, or with `--website-domain` colliding with `--s3-domain`
- **THEN** explicit CLI flags override env vars, and domain collisions fail fast at startup before binding the listener

#### Scenario: HSTS and shutdown timeout flags validate bounds and honor env/flag precedence
- **WHEN** `snowy serve` resolves `--hsts-max-age`, `--shutdown-timeout`, and `--shutdown-backup-timeout` from CLI flags, `SNOWY_SERVER_*` env vars, or invalid values (negative HSTS max-age or non-positive shutdown timeout)
- **THEN** valid values resolve with CLI flag > env > default (`31536000`, `10s`, `10s`), and invalid values fail startup before binding the listener

### Requirement: Offline Restore Flag Surface and Client Output Schemas
`snowy restore <snapshot-file>` and `snowy rotate-key` MUST accept `--data-dir`, split-dir `--*-dir`, `--log-*`, and `--audit-*` (`-y` on `restore`; `--master-key`/`--previous-master-keys` + `--*-file`/`*_FILE` on `rotate-key`). When audit JSONL targets `stdout`, summaries MUST NOT mix into `stdout` (`stderr` in `text`; JSON `slog` only in `json`). `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`0700`/`0600`) MUST store profiles, and `-o json|yaml` MUST emit `snake_case`.

#### Scenario: Profile creation writes restricted permissions and snake_case JSON
- **WHEN** `snowy login` stores a profile and `snowy bucket list -o json` runs against an empty server
- **THEN** `profiles.yaml` is created with `0600` permissions inside a `0700` directory and `snowy bucket list -o json` prints `[]` to stdout

#### Scenario: snowy restore keeps stdout pure JSONL when audit targets stdout
- **WHEN** an operator runs `snowy restore <snapshot> -y --audit-level=mutations` without `--audit-log-path` (audit JSONL targeting `stdout`, in `text` vs `json` log format) versus with `--audit-log-path <file>`
- **THEN** when audit JSONL targets `stdout`, `stdout` contains only valid audit JSONL records, while `stderr` receives the human-readable summary in `--log-format=text` mode and structured JSON `slog` records only in `--log-format=json` mode (keeping `stderr` pure JSON); when audit writes exclusively to a file (or is `off`), the human summary is written to `stdout`

#### Scenario: Offline snowy rotate-key requires persistent keys, pre-flight checks, and exclusive DB lock
- **WHEN** an operator invokes `snowy rotate-key` without `--master-key`/`--master-key-file`, without `--previous-master-keys`/`--previous-master-keys-file`, with `--master-key` matching a previous key, or against a symlink SQLite file/sidecar, versus with valid distinct keys and optional `--log-*`/`--audit-*` flags
- **THEN** invalid invocations fail validation in pre-flight without modifying SQLite, whereas valid invocations support `--dry-run` (executing SQLite in `query_only` mode with no row updates or file-mode changes), re-wrap decryptable envelopes onto `--master-key`, emit structured `slog` logs and `system_mutation` audit events when enabled, warn rather than failing on post-commit permission/close errors after a committed rotation, and print a deterministic rotation summary (including partial progress, exact failure totals, and up to 100 failed row IDs per category on stderr if any row cannot be decrypted)

### Requirement: Server Diagnostic Logging and Audit Configuration Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--log-{level,format}`, `--access-log`, `--otel-{endpoint,service-name,sample-ratio,headers}` (`*_FILE`), `--audit-{level,mode,log-path,stdout,log-max-*,log-compress,redact-pii,webhook-*}`, and `--webhook-{allowed-cidrs,allow-http,timeout}` (`SIGHUP` reloads audit sinks and TLS certs; `--dev` auto-allows HTTP/loopback; JSON mode suppresses stderr banners).

#### Scenario: Logging and audit environment variables map 1:1 with CLI flag precedence
- **WHEN** `SNOWY_SERVER_LOG_LEVEL=debug`, `SNOWY_SERVER_ACCESS_LOG=true`, `SNOWY_SERVER_OTEL_ENDPOINT=http://127.0.0.1:4318`, `SNOWY_SERVER_OTEL_SERVICE_NAME=snowy-prod`, `SNOWY_SERVER_OTEL_SAMPLE_RATIO=0.25`, `SNOWY_SERVER_AUDIT_LEVEL=all`, `SNOWY_SERVER_AUDIT_MODE=strict`, and `SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl` are set and `--audit-stdout=true` is passed as a CLI flag
- **THEN** `snowy serve` resolves all logging, OTel, access-log, and audit settings cleanly with CLI flags overriding environment variables and environment variables overriding defaults

#### Scenario: SIGHUP triggers audit file sink reopen without interrupting serving
- **WHEN** an operator rotates `--audit-log-path` externally and/or replaces `--tls-cert`/`--tls-key` on disk and sends `SIGHUP` to the running `snowy serve` process
- **THEN** `snowy serve` reopens audit sinks and atomically reloads the TLS certificate without dropping listeners (retaining the previous valid certificate if TLS reload fails)

#### Scenario: Invalid logging/audit options or unkeyed hmac mode fail startup
- **WHEN** `snowy serve` receives an invalid enum/size/duration value, invalid `--otel-endpoint` URL, out-of-range `--otel-sample-ratio` (`< 0` or `> 1`), malformed `--otel-headers`, or `--audit-redact-pii=hmac` without a persistent `--master-key`
- **THEN** startup fails fast with a non-zero exit code before binding the listener

#### Scenario: Audit webhook and outbound webhook policy flags resolve secrets from files and fail fast on unsafe URLs
- **WHEN** `snowy serve` runs with `--audit-webhook-url` plus `--audit-webhook-secret-file` / `--audit-webhook-token-file` (or `SNOWY_SERVER_AUDIT_WEBHOOK_*_FILE`), versus an `http://` URL in production without `--webhook-allow-http`, invalid `--webhook-allowed-cidrs`, or a missing secret/token file
- **THEN** valid configurations trim and load mounted secrets cleanly (and `--dev` auto-allows `http://` and loopback `127.0.0.0/8,::1/128`), while invalid CIDRs, unsafe URLs, or unreadable secret files fail startup before binding the listener

### Requirement: Offline Audit PII Hash Helper Command
`snowy audit hash [value]` SHALL compute deterministic `hmac-sha256:<hex>` digests matching `--audit-redact-pii=hmac` (`HKDF-SHA256`, `info="snowys3-audit-pii-hmac-v1"`), accepting positional input or `--stdin` and resolving keys via `--master-key`, `--master-key-file`, `SNOWY_SERVER_MASTER_KEY`, or `SNOWY_SERVER_MASTER_KEY_FILE`. It MUST fail non-zero without printing key material when unkeyed.

#### Scenario: Operator hashes object keys and IPs via positional argument and stdin
- **WHEN** an operator invokes `snowy audit hash hr/alice-passport.pdf --master-key-file ./master.key` and pipes newline-delimited values to `snowy audit hash --stdin` with `SNOWY_SERVER_MASTER_KEY` set
- **THEN** `snowy audit hash` prints matching `hmac-sha256:<hex>` digests to stdout identical to those emitted by `snowy serve --audit-redact-pii=hmac`
