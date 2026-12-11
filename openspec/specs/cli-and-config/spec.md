# CLI and Config Specification

## Purpose

Defines the Vault-style boundary between host commands (`snowy serve`, `snowy restore`, `snowy encryption rotate --offline`, `snowy audit hash`) and remote client commands, YAML-free `SNOWY_SERVER_*` configuration, the complete grouped `<noun> <verb>` and `snowy s3` command surface, shell completions, structured exit codes, and deterministic table/JSON/YAML output rules.

## Requirements

### Requirement: Strict Host versus Client Command Boundary
`snowy serve` and `snowy restore` SHALL be strictly host-only commands accepting `--data-dir` (or `SNOWY_SERVER_*_DIR`) without client connection flags. `snowy encryption rotate` SHALL run online by default and locally only with `--offline`, rejecting mixed flags. `snowy audit hash` SHALL stay offline-only without `--data-dir` or client flags. All other commands (including `snowy healthcheck`) SHALL act strictly as remote HTTP/S3 clients.

#### Scenario: Client command runs without touching local server files
- **WHEN** a user runs `snowy bucket list` or `snowy user list` in a directory containing server data
- **THEN** the CLI communicates exclusively over HTTP with `SNOWY_ADDR` and never opens local SQLite files

#### Scenario: Offline snowy rotate-key operates locally under exclusive database lock
- **WHEN** an operator runs `snowy encryption rotate --offline --data-dir /var/lib/snowy --master-key <new> --previous-master-keys <old>` while `snowy serve` is stopped versus running, or mixes `--offline` with `--addr`
- **THEN** when stopped, `snowy encryption rotate --offline` acquires `db/snowy.lock`, re-wraps previous-key envelopes onto `--master-key`, and prints the rotation summary; when `snowy serve` holds the lock, it fails fast with exit code `5`; mixing `--offline` and online flags fails fast with exit code `2`

#### Scenario: Offline snowy audit hash runs locally without network or SQLite access
- **WHEN** an operator runs `snowy audit hash hr/alice-passport.pdf --master-key <key>`
- **THEN** the CLI computes and prints the deterministic `hmac-sha256:<hex>` digest locally without contacting `SNOWY_ADDR` or opening any local SQLite database

### Requirement: YAML-Free 1:1 Server Flag and Environment Configuration
`snowy serve` SHALL NOT load a `server.yaml` file; every server flag `--<flag-name>` MUST map 1:1 to `SNOWY_SERVER_<FLAG_NAME>` (flag overrides env var, which overrides defaults), and secret-bearing server variables MUST also accept symmetric `--<flag-name>-file` flags and `*_FILE` path variants for mounted secrets.

#### Scenario: Secret loaded from mounted file via _FILE variable
- **WHEN** `--bootstrap-admin-password-file`, `--master-key-file`, `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE`, or `SNOWY_SERVER_MASTER_KEY_FILE` points to a readable secret file and the plaintext CLI flag is omitted
- **THEN** `snowy serve` reads and trims the secret from that file without requiring plaintext credentials in process env vars or argv

### Requirement: Distinct Client Profile and Environment Variables
Remote client commands SHALL resolve target server and credentials in precedence: (1) CLI flags (`--addr`, `--token`, `--profile`, `--ca-cert`, `--insecure`, plus `--access-key`/`--secret-key`/`--session-token` on `s3`), (2) `SNOWY_*` (and `AWS_*` for `s3`) env vars, (3) active profile in `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`0700`/`0600`, `ValidResourceSlug`). `snowy init` and `snowy login` MUST NOT persist one-off `--insecure` or `--ca-cert` flags unless `--save-tls` is passed.

#### Scenario: Server and client env vars coexist in one shell without collision
- **WHEN** a shell exports both `SNOWY_SERVER_LISTEN=127.0.0.1:9000` and `SNOWY_ADDR=http://127.0.0.1:9000`
- **THEN** `snowy serve` reads only `SNOWY_SERVER_*` and `snowy status` reads only `SNOWY_ADDR` / `SNOWY_TOKEN` / `SNOWY_PROFILE`

#### Scenario: One-off login TLS flags do not silently persist into profiles.yaml
- **WHEN** a user runs `snowy login --addr https://127.0.0.1:9443 --insecure --username admin --password secret` without `--save-tls` versus with `--save-tls`
- **THEN** without `--save-tls`, `profiles.yaml` records `addr` and `token` without persisting `insecure: true` (preserving any pre-existing TLS settings); with `--save-tls`, `insecure` and `ca_cert` are explicitly persisted

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional args MUST name target resources while flags supply attributes. Top-level commands SHALL use Cobra help groups (`Server & Maintenance`, `Auth & Profiles`, `Control Plane`, `S3 Data Plane`, `Utilities`), with every `snowy bucket` subcommand using Control-Plane Bearer auth. Every `delete` command SHALL alias `rm` (`bucket encryption disable` aliases `delete`/`rm`; `s3 rm` and `s3 tag rm` alias `delete`). Every command MUST provide `Long`/`Example` help text and normalized `Use` strings.

#### Scenario: Resource updates use uniform positional subject and attribute flags
- **WHEN** an admin runs `snowy user update alice --role admin --enabled`, `snowy token get <token>`, `snowy bucket scan status <bucket> <run-id>`, `snowy bucket grant list|set|delete <bucket> ...`, and `snowy key delete SNOWYABC123 -y`
- **THEN** each resource command operates via uniform positional subjects, attribute flags, nested subresource groups, and `rm` delete aliases

#### Scenario: S3 key saved into active profile or updated manually
- **WHEN** a user runs `snowy key create ci-key --grants=inherit --save`, `snowy profile create prod --addr https://s3.example --access-key AKIA... --secret-key SECRET...`, or `snowy profile update prod --ca-cert /path/to/ca.pem --clear-session-token`
- **THEN** `profiles.yaml` is atomically updated (`0600`), `profile create` fails with exit `5` if already present, `profile update` fails with exit `4` if missing, and `--clear-*` flags unset targeted fields cleanly

#### Scenario: Global --version flag and bucket versioning/lifecycle subcommands
- **WHEN** a user runs `snowy --version`, `snowy bucket versioning enable artifacts`, `snowy bucket lifecycle set artifacts -f rules.json`, and `snowy bucket lifecycle run artifacts --dry-run` using a Control-Plane Bearer token
- **THEN** `snowy --version` matches `snowy version`, `bucket versioning` and `bucket lifecycle` call `/snowy/api/v1/buckets/{bucket}/{versioning,lifecycle}` (`lifecycle set -f` accepts JSON or S3 XML; `lifecycle get` supports `table|json|yaml|xml`), and `lifecycle run --dry-run` reports candidate expirations without mutating data

#### Scenario: Bucket Object Lock creation, enablement, default retention, and governance-bypass delete
- **WHEN** an operator runs `snowy bucket create backups --object-lock`, `snowy bucket lock set-default backups --mode GOVERNANCE --days 30`, `snowy bucket lock get backups`, `snowy bucket lock enable existing-versioned`, and `snowy bucket delete backups --force --bypass-governance -y` with a Control-Plane Bearer token
- **THEN** `create --object-lock` provisions an Object Lock-enabled bucket, `lock get|enable|set-default` call `/snowy/api/v1/buckets/{bucket}/lock`, and `delete --force --bypass-governance` sends `?force=true&bypass_governance=true`

#### Scenario: Online encryption rotate and bucket encryption subcommands manage SSE
- **WHEN** an admin runs `snowy bucket encryption enable vault`, `snowy bucket encryption get vault`, `snowy bucket encryption disable vault -y` (or `delete`/`rm` alias), and `snowy encryption rotate -o json`
- **THEN** `bucket encryption` calls `/snowy/api/v1/buckets/{bucket}/encryption` (`disable` requires confirmation or `-y`), and `snowy encryption rotate` invokes `POST /snowy/api/v1/encryption/rotate` printing `{rewrapped_blobs, rewrapped_credentials, rewrapped_webhooks, skipped_current}` (and partial progress/`failed_*` details on stderr for `422`)

#### Scenario: snowy status renders audit configuration and health across table, json, and yaml
- **WHEN** an operator runs `snowy status` and `snowy status -o json` against a running server
- **THEN** `table`, `json`, and `yaml` outputs display the server's audit level, mode, PII redaction setting, active sink names, health boolean, and drop/error counters

#### Scenario: Bucket public-access-block CLI subcommands manage PAB flags via Control Plane
- **WHEN** an operator runs `snowy bucket public-access-block set <bucket> --all`, `snowy bucket public-access-block set <bucket> --block-public-policy=false --restrict-public-buckets=true`, `snowy bucket public-access-block get <bucket> -o json`, and `snowy bucket public-access-block delete <bucket> -y`
- **THEN** `set` and `get` manage the four flags across `table`/`json`/`yaml` via `/snowy/api/v1/buckets/{bucket}/public-access-block`, and `delete` requires confirmation or `-y` before removing the configuration

#### Scenario: Bucket website CLI subcommands manage static website configuration via Control Plane
- **WHEN** an operator runs `snowy bucket website set <bucket> --index index.html --error 404.html`, `snowy bucket website set <bucket> --redirect-all-host docs.example --redirect-all-protocol https`, `snowy bucket website set <bucket> -f website.json`, `snowy bucket website get <bucket> -o json|yaml`, and `snowy bucket website delete <bucket> -y`
- **THEN** `set` and `get` manage the bucket's static website configuration across `table`/`json`/`yaml` via `/snowy/api/v1/buckets/{bucket}/website`, and `delete` requires confirmation or `-y` before removing the configuration

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
The `snowy` CLI SHALL group S3 commands under `snowy s3`—strictly scoped to `ls`, `cp`, `mv`, `stat`, `rm`, `tag`, `lock`, and `presign`—using `s3://` URIs, `--access-key`/`--secret-key`/`--session-token` flags, uniform `-o/--output` (`table|json|yaml`) and `-q/--quiet`, and dynamic shell completion.

#### Scenario: Uploading and presigning an object via snowy s3
- **WHEN** an operator runs `snowy s3 cp ./guide.pdf s3://docs/guide.pdf` followed by `snowy s3 presign s3://docs/guide.pdf --ttl 15m` (and with `-o json`)
- **THEN** `snowy` streams `./guide.pdf` to `docs/guide.pdf`, prints a valid SigV4 presigned URL to stdout in `table` mode, and emits structured `snake_case` JSON for both commands under `-o json`

#### Scenario: snowy s3 cp with checksum-algorithm and snowy s3 stat output
- **WHEN** an operator runs `snowy s3 cp --checksum-algorithm CRC32C ./guide.pdf s3://docs/guide.pdf` and then `snowy s3 stat s3://docs/guide.pdf` in `table` and `-o json`
- **THEN** `cp` uploads with `CRC32C` checksum verification and persistence, and `stat` sends `x-amz-checksum-mode: ENABLED` and prints `UPPER_SNAKE_CASE` keys in `table` output and deterministic `snake_case` fields in `json`/`yaml`

#### Scenario: snowy s3 stat displays dynamic lifecycle expiration when present
- **WHEN** an operator runs `snowy s3 stat` in `table`, `json`, or `yaml` output against an object matched by an enabled bucket lifecycle `<Expiration>` rule versus an unmatched object
- **THEN** `stat` displays `EXPIRATION` in `table` output and `expiration` in `json`/`yaml` for the matched object and omits the field when no lifecycle expiration header is returned

#### Scenario: snowy s3 cp --website-redirect and snowy s3 stat display WebsiteRedirectLocation
- **WHEN** an operator uploads or copies an object with `snowy s3 cp --website-redirect /target.html` and inspects it with `snowy s3 stat` in `table`, `json`, or `yaml`
- **THEN** `cp` validates and sends `x-amz-website-redirect-location`, and `stat` prints `WEBSITE_REDIRECT_LOCATION` in `table` and `website_redirect_location` in `json`/`yaml`

#### Scenario: snowy s3 mv falls back cleanly on versioned buckets
- **WHEN** an operator runs `snowy s3 mv s3://versioned/a.txt s3://versioned/b.txt` and the server rejects `RenameObject` with `400 InvalidBucketState`
- **THEN** `snowy s3 mv` automatically falls back to `CopyObject` followed by `DeleteObject` so the move succeeds cleanly

#### Scenario: snowy s3 tag and version flags operate on specific versions
- **WHEN** an operator runs `snowy s3 ls --versions s3://versioned/`, `snowy s3 tag set s3://versioned/a.txt env=prod --version-id <id>`, and `snowy s3 stat s3://versioned/a.txt --version-id <id>`
- **THEN** `ls --versions` displays version IDs, latest flags, and delete markers, `tag set` updates the targeted version's tags, and `stat` reports metadata for that version

#### Scenario: snowy s3 cp, stat, lock, and rm manage Object Lock retention and legal holds
- **WHEN** an operator uploads via `snowy s3 cp --lock-mode GOVERNANCE --lock-retain-until <rfc3339> --lock-legal-hold ON ./snap.tar s3://backups/snap.tar`, inspects it with `snowy s3 stat s3://backups/snap.tar -o json` and `snowy s3 lock get s3://backups/snap.tar`, updates it with `snowy s3 lock set-legal-hold` / `snowy s3 lock set-retention --bypass-governance`, and deletes a version via `snowy s3 rm --version-id <id> --bypass-governance`
- **THEN** `stat` displays `OBJECT_LOCK_MODE`, `OBJECT_LOCK_RETAIN_UNTIL`, and `OBJECT_LOCK_LEGAL_HOLD` in `table` (`object_lock_mode`, `object_lock_retain_until_date`, and `object_lock_legal_hold_status` in `json`/`yaml`), `lock` subcommands read and mutate retention and legal holds, and `rm --bypass-governance` passes `BypassGovernanceRetention` cleanly

#### Scenario: snowy s3 cp and stat support SSE-S3 and SSE-C flags and metadata
- **WHEN** an operator uploads with `snowy s3 cp --sse AES256 ./a.bin s3://vault/a.bin` and with `snowy s3 cp --sse-c-key-file ./key.bin ./b.bin s3://vault/b.bin`, copies S3→S3 with `--sse-c-copy-source-key-file`, and inspects both with `snowy s3 stat` (`--sse-c-key-file ./key.bin` for `b.bin`)
- **THEN** `cp` validates that `--sse` requires an `s3://` destination, `--sse` and `--sse-c-key*` are mutually exclusive, and `--sse-c-copy-source-key*` requires S3→S3 URIs, sends the corresponding `SSE-S3` or `SSE-C` headers (computing base64 key and MD5 automatically without logging raw key material), downloads decrypt cleanly when matching `--sse-c-key*` is supplied, and `stat` prints `UPPER_SNAKE_CASE` SSE labels (`SSE_ALGORITHM`, `SSE_CUSTOMER_ALGORITHM`, `SSE_CUSTOMER_KEY_MD5`) in `table` and `snake_case` SSE fields in `json`/`yaml`

### Requirement: Deterministic Table Columns and Explicit Structured Output
Output format SHALL default to `table` (`text/tabwriter`, no borders; ANSI stripped when `!isatty` or `NO_COLOR`), switching to `json` or `yaml` via `-o/--output` or `SNOWY_OUTPUT`. `-q/--quiet` SHALL suppress empty notices, headers, and detail/mutation tables (emitting bare IDs on `list`, bare values on scalar/secret outputs, and `<access_key_id>\t<secret_access_key>` on `key create`). `list` tables MUST order identifier, state/kind, IEC bytes, and UTC `RFC3339` `CREATED`.

#### Scenario: Piped list stays grep-friendly while empty list keeps stdout clean
- **WHEN** `snowy bucket list | grep backups` runs on a populated server and `snowy bucket list` or `snowy bucket notification get empty-bucket` runs on an empty resource
- **THEN** piped output remains plain tab-aligned `table` lines (not auto-JSON), empty `table` lists write `No <resources> found.` to stderr with empty stdout (`-o json` emits `[]` or `{"bucket":...,"rules":[]}` on stdout), and `-q` suppresses stderr notices and prints bare primary IDs on non-empty lists

#### Scenario: Version, restore, healthcheck, and s3 mutations honor -o json and -q
- **WHEN** an operator runs `snowy version -o json`, `snowy version -q`, `snowy healthcheck -o json`, `snowy restore <snap> -y -o json`, and `snowy s3 cp -q` / `-o json`
- **THEN** `-o json` emits valid `snake_case` JSON on stdout (preserving audit-to-stdout purity on `restore`), and `-q` suppresses human progress/summary chatter

### Requirement: Prompt versus Destructive Flag Separation
`-y`/`--yes` SHALL answer stderr confirmation prompts (`* delete`, `bucket scan --prune`, `s3 rm --recursive|--all-versions`, `restore`; non-TTY without `-y` exits non-zero), whereas `--force` and `--bypass-governance` enable explicit destructive overrides (`bucket delete --force --bypass-governance`, `s3 rm`/`s3 lock set-retention --bypass-governance`). `snowy s3` MUST format SDK errors as single sentences while disabling `~/.aws/*` and EC2 IMDS.

#### Scenario: Non-TTY delete without -y fails immediately without hanging
- **WHEN** a non-interactive script runs `snowy bucket delete logs` or `snowy s3 rm --all-versions s3://versioned/a.txt` without `-y`
- **THEN** `snowy` writes an error naming `-y` to stderr and exits non-zero without reading stdin

#### Scenario: snowy s3 ignores local AWS credentials and IMDS
- **WHEN** `~/.aws/credentials` exists with unrelated keys and `SNOWY_ACCESS_KEY_ID` is unset
- **THEN** `snowy s3 ls` does not read `~/.aws/credentials` or query EC2 IMDS

### Requirement: Core Server Directory and Auth Configuration Catalog
`snowy serve` MUST wire 1:1 `--<flag>` and `SNOWY_SERVER_<FLAG>` controls for `--listen` (`127.0.0.1:9000`), `--dev` (`false`), `--data-dir` (`./data`), `--db-dir`, `--cas-dir`, `--buckets-dir`, `--backup-dir`, `--vectors-dir` (`<data-dir>/vectors`), `--default-bucket-type` (`cas`, or `memory` under `--dev`), `--worker-concurrency` (`4`), and `--watch` (`*` or comma-separated `filetree` bucket names, unset by default).

#### Scenario: Server honors SNOWY_SERVER_DEV and split-volume environment overrides
- **WHEN** `SNOWY_SERVER_DEV=true`, `SNOWY_SERVER_DB_DIR=/nvme/db`, and `SNOWY_SERVER_VECTORS_DIR=/nvme/vectors` are set without CLI flags
- **THEN** `snowy serve` starts in dev mode while placing SQLite inside `/nvme/db` and persistent vector storage inside `/nvme/vectors`

### Requirement: Auth Bootstrap and Secret Configuration Flags
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` vars for `--master-key`/`-file` (`*_FILE`), `--previous-master-keys`/`-file` (`*_FILE`, redacted), `--bootstrap-admin-username`, `--bootstrap-admin-password`/`-file` (`*_FILE`), `--allow-member-bucket-create` (`true`), and `--default-block-public-access` (`true`), failing fast if legacy `SNOWY_SERVER_SECRET_KEY*` or `SNOWY_SERVER_PREVIOUS_SECRET_KEYS*` env vars are set.

#### Scenario: Legacy secret-key environment variables fail fast with rename guidance
- **WHEN** `snowy serve`, `snowy encryption rotate --offline`, or `snowy audit hash` runs with non-empty legacy `SNOWY_SERVER_SECRET_KEY`, `SNOWY_SERVER_SECRET_KEY_FILE`, `SNOWY_SERVER_PREVIOUS_SECRET_KEYS`, or `SNOWY_SERVER_PREVIOUS_SECRET_KEYS_FILE`
- **THEN** the command fails fast before opening SQLite or binding listeners with an error directing the operator to the renamed `SNOWY_SERVER_MASTER_KEY*` / `SNOWY_SERVER_PREVIOUS_MASTER_KEYS*` variable without echoing secret values

#### Scenario: Bootstrap admin password loaded via mounted secret file
- **WHEN** `SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME=admin` and `--bootstrap-admin-password-file` or `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE` point to a secret file
- **THEN** `snowy serve` seeds the initial admin using the trimmed secret file contents

#### Scenario: Previous secret keys loaded via mounted secret file
- **WHEN** `--previous-master-keys-file` or `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE` points to a file containing comma-separated prior master keys
- **THEN** `snowy serve` reads and trims the keys for zero-downtime decryption of existing credentials and `SSE-S3` DEKs without printing key material to logs

#### Scenario: Default block public access flag auto-protects newly created buckets
- **WHEN** `snowy serve` runs with default settings versus `--default-block-public-access=false` (or `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS=false`) and a client creates a new bucket via S3 `CreateBucket` or Control-Plane `POST /snowy/api/v1/buckets`
- **THEN** by default newly created buckets automatically persist all four Public Access Block flags as `true`, whereas setting `--default-block-public-access=false` (with explicit CLI flags overriding `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`) leaves newly created buckets' Public Access Block unset

### Requirement: Storage Capacity and Maintenance Server Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--memory-max-bytes` (`512MiB`), `--disk-max-bytes` (`0`), `--disk-min-free-bytes` (`1GiB`), `--default-bucket-max-bytes` (`0`), `--default-bucket-max-objects` (`0`), `--multipart-ttl` (`168h`), `--scrubber-interval` (`24h`), `--scrubber-budget` (`100MiB/min`), `--backup-interval` (`24h`), `--backup-retention` (`7`), and `--lifecycle-interval` (`1h`, `0` disables).

#### Scenario: Storage floor and multipart TTL defaults apply when unconfigured
- **WHEN** `snowy serve` starts without storage capacity or maintenance overrides
- **THEN** the server enforces `512MiB` memory cap, `1GiB` free-space floor, `168h` multipart TTL, `24h` scrubber/backup intervals, `7` backup retention, and `1h` lifecycle interval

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
`snowy restore <snapshot-file>` MUST accept `--data-dir`, split-dir `--*-dir` (including `--vectors-dir`), `-y`, `--log-*`, `--audit-*`, `-o`, and `-q`. `snowy encryption rotate --offline` MUST accept `--data-dir`, `--db-dir`, `--master-key{,-file}`, `--previous-master-keys{,-file}`, `--dry-run`, `--log-*`, `--audit-*`, `-o`, and `-q`. When audit targets `stdout`, summaries MUST NOT mix into `stdout`. `profiles.yaml` (`0700`/`0600`) MUST store profiles and `-o json|yaml` MUST emit `snake_case`.

#### Scenario: Profile creation writes restricted permissions and snake_case JSON
- **WHEN** `snowy login` stores a profile and `snowy bucket list -o json` runs against an empty server
- **THEN** `profiles.yaml` is created with `0600` permissions inside a `0700` directory and `snowy bucket list -o json` prints `[]` to stdout

#### Scenario: snowy restore keeps stdout pure JSONL when audit targets stdout
- **WHEN** an operator runs `snowy restore <snapshot> -y --audit-level=mutations` without `--audit-log-path` (audit JSONL targeting `stdout`, in `text` vs `json` log format) versus with `--audit-log-path <file>`
- **THEN** when audit JSONL targets `stdout`, `stdout` contains only valid audit JSONL records, while `stderr` receives the human-readable summary in `--log-format=text` mode and structured JSON `slog` records only in `--log-format=json` mode (keeping `stderr` pure JSON); when audit writes exclusively to a file (or is `off`), the summary (in `table`, `json`, or `yaml`) is written to `stdout`

#### Scenario: Offline snowy rotate-key requires persistent keys, pre-flight checks, and exclusive DB lock
- **WHEN** an operator invokes `snowy encryption rotate --offline` without `--master-key`/`--master-key-file`, without `--previous-master-keys`/`--previous-master-keys-file`, with `--master-key` matching a previous key, or against a symlink SQLite file/sidecar, versus with valid distinct keys and optional `--log-*`/`--audit-*` flags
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
`snowy audit hash [value]` SHALL compute deterministic `hmac-sha256:<hex>` digests matching `--audit-redact-pii=hmac` (`HKDF-SHA256`, `info="snowys3-audit-pii-hmac-v1"`), accepting positional input or `--stdin`, resolving keys via `--master-key{,-file}` or `SNOWY_SERVER_MASTER_KEY{,_FILE}`, and supporting `-o/--output` (`table|json|yaml`, honoring `SNOWY_OUTPUT`) and `-q/--quiet`. It MUST fail non-zero without printing key material when unkeyed.

#### Scenario: Operator hashes object keys and IPs via positional argument and stdin
- **WHEN** an operator invokes `snowy audit hash hr/alice-passport.pdf --master-key-file ./master.key`, pipes newline-delimited values to `snowy audit hash --stdin` with `SNOWY_SERVER_MASTER_KEY` set, and passes `-o json` or `SNOWY_OUTPUT=json`
- **THEN** `snowy audit hash` prints matching `hmac-sha256:<hex>` digests in `table` mode and `{value, hash}` JSON objects under `-o json` / `SNOWY_OUTPUT=json` identical to those emitted by `snowy serve --audit-redact-pii=hmac`

### Requirement: Webhook Target CLI Management and Rotation Output Parity
The CLI MUST provide `snowy webhook list|get|create|update|delete|test` with `--url`, `--secret`/`--secret-file`, `--auth-token`/`--auth-token-file`, `--clear-secret`, `--clear-auth-token`, `--enabled`/`--disabled`, `-y/--yes`, and `-o/--output` (`table|json|yaml`). Both online `snowy encryption rotate` and `snowy encryption rotate --offline` MUST report `rewrapped_webhooks` (and partial `failed_webhooks`/`failed_webhook_names` when applicable).

#### Scenario: Operator manages webhook targets via CLI with file-backed secrets and rotates keys
- **WHEN** an `admin` runs `snowy webhook create` with `--secret-file` and `--auth-token-file`, tests delivery via `snowy webhook test`, updates/clears credentials via `snowy webhook update`, deletes with `-y`, and runs online `snowy encryption rotate` and `snowy encryption rotate --offline`
- **THEN** credentials are loaded from files without leaking raw secrets to stdout, non-admin callers see only the redacted catalog columns, and both rotation modes report `rewrapped_webhooks` accurately in table and JSON/YAML output

### Requirement: Bucket Notification CLI, Webhook Deliveries Inspection, and Dispatcher Serve Flags
`snowy serve` MUST support `--webhook-queue-size` (`SNOWY_SERVER_WEBHOOK_QUEUE_SIZE`, default `4096`, `>= 1`) and `--webhook-concurrency` (`SNOWY_SERVER_WEBHOOK_CONCURRENCY`, default `8`, `>= 1`). The CLI MUST provide `snowy bucket notification get|set|delete <bucket>` (supporting inline `--target`/`--event`/`--id`/`--prefix`/`--suffix` and `-f`/`--file <path|->`, plus `-y/--yes` on delete) and `snowy webhook deliveries <name>` with `-o/--output` (`table|json|yaml`).

#### Scenario: Operator configures bucket notifications and inspects recent deliveries via CLI
- **WHEN** an operator sets notification rules via `snowy bucket notification set` (inline flags and `-f`/`--file`), uploads a matching object, inspects `snowy webhook deliveries <name>`, and clears rules via `snowy bucket notification delete -y`
- **THEN** inline and file configurations persist accurately, `snowy webhook deliveries` renders the in-memory delivery history in table/JSON/YAML formats, deleting a referenced webhook target fails until rules are cleared, and invalid `--webhook-queue-size`/`--webhook-concurrency` values fail startup validation

### Requirement: Built-In Healthcheck Subcommand for Containers and Probes
`snowy healthcheck` SHALL probe a running SnowyS3 server over HTTP(S) without touching local SQLite or storage, accepting `--url`, `--probe` (`readyz`|`healthz`, default `readyz`), `--timeout` (default `5s`), `--ca-cert`, `--insecure`, `-o/--output` (`table|json|yaml`), and `-q/--quiet`. When `--url` is omitted, it MUST derive the target from `SNOWY_SERVER_LISTEN` (loopback-normalized) and `SNOWY_SERVER_TLS_CERT`, exiting `0` only on HTTP `200`.

#### Scenario: Zero-flag snowy healthcheck probes local server using server environment defaults
- **WHEN** `snowy healthcheck` runs without `--url` in a container with `SNOWY_SERVER_LISTEN=:9000` (and optionally `SNOWY_SERVER_TLS_CERT`) against a healthy versus unhealthy/draining server
- **THEN** it probes `http://127.0.0.1:9000/snowy/readyz` (or `https://` when `SNOWY_SERVER_TLS_CERT` is set), exiting `0` on HTTP `200` (emitting structured status under `-o json|yaml`) and non-zero on `503` or connection failure

#### Scenario: Explicit flags select probe endpoint, timeout, and TLS verification
- **WHEN** an operator invokes `snowy healthcheck --url https://127.0.0.1:9443 --probe healthz --timeout 2s --ca-cert ./ca.pem` (or with an invalid `--probe` or non-positive `--timeout`)
- **THEN** valid flags probe `/snowy/healthz` with the configured CA and timeout returning exit `0` on HTTP `200`, while invalid flags fail fast with exit code `2`

### Requirement: Structured Exit Codes and JSON Error Envelope
`snowy` SHALL return deterministic exit codes: `0` (ok), `1` (runtime/server 5xx), `2` (usage/validation/400/422), `3` (auth/forbidden/401/403), `4` (not-found/404), and `5` (conflict/precondition/409/412). When `-o json` (including combined shorthands like `-qo json` / `-qojson`) or `SNOWY_OUTPUT=json` is active, errors MUST emit a single JSON document `{"error": {"code", "status", "message", "errors", "details"}}` to stderr.

#### Scenario: CLI returns distinct structured exit codes and JSON error envelopes
- **WHEN** a user invokes commands that trigger validation errors (missing required flag or `422`), auth failures (`401`/`403`), missing resources (`404`), conflicts (`409` or duplicate `profile create`), and server errors (`500`) with and without `-o json`
- **THEN** the CLI exits with codes `2`, `3`, `4`, `5`, and `1` respectively, emitting plain `Error: ...` on stderr by default and valid `{"error": {"code": ..., "status": ..., "message": ...}}` JSON on stderr when `-o json` or `SNOWY_OUTPUT=json` is set

### Requirement: Dynamic Resource and Enum Flag Shell Completions
The CLI SHALL register timeout-bounded `ValidArgsFunction` completions for profiles, buckets, users, keys, tokens, webhooks, backups, and bucket vector indexes (failing silently without hanging the shell) and `RegisterFlagCompletionFunc` for all enum and profile flags (`-o/--output`, `--profile`, `--type`, `--default-bucket-type`, `--access`, `--kind`, `--role`, `--method`, `--log-*`, `--audit-*`, `--permissions`, `--probe`, `--metric`, and lock/SSE/checksum flags).

#### Scenario: Shell completion suggests local profiles, remote resources, and enum flag values
- **WHEN** a shell invokes `snowy __complete` for `profile use`, `bucket get`, `bucket vectors index get`, `--output`, `--profile`, `--type`, `--role`, `--probe`, `--metric`, or `s3 presign --method`
- **THEN** `snowy` returns matching local profiles, remote Control-Plane resource names (when authenticated and reachable within the completion timeout), and valid enum flag candidates with `ShellCompDirectiveNoFileComp`

### Requirement: Bucket Vector Index and Query CLI Subcommands
The CLI MUST provide `snowy bucket vectors` (Control-Plane Bearer auth) with `index create|list|get|delete` (`rm` alias, `-y` confirmation) and data commands `put` (`-f` JSON/JSONL or `-`), `get`, `list`, `delete` (`rm`), and `query` (`--vector`, `--top-k`, `--max-distance`, `--filter`) targeting `<bucket>` with `--index` defaulting to `default`, supporting `-o` (`table|json|yaml`), `-q`, and structured exit codes.

#### Scenario: Operator manages vector indexes and queries vectors via snowy bucket vectors
- **WHEN** an operator runs `snowy bucket vectors index create docs --dimension 768 --metric cosine`, `snowy bucket vectors index list docs`, `snowy bucket vectors put docs -f vectors.jsonl`, `snowy bucket vectors query docs --vector '[...]' --top-k 5 --max-distance 0.5 --filter '{"category":"tax"}' -o json`, `snowy bucket vectors delete docs --key doc-1#0`, and `snowy bucket vectors index delete docs -y`
- **THEN** each command targets `/snowy/api/v1/buckets/docs/vectors/indexes/default*`, prints deterministic `table`, `json`, or `yaml` output (`-q` printing bare names/keys on lists), requires `-y` on non-TTY index deletion, and maps API errors to SnowyS3's structured exit codes

### Requirement: Interactive Browser Device Login and Profile Short-Circuiting
`snowy login` without `--username`/`--password` SHALL default to browser device polling, short-circuiting via `/whoami` when the target profile already holds a valid token for the same `--addr` unless `--force`, `--no-save`, `--token-name`, or `--expires` is set. It MUST support `--force` and `--no-browser`, fail with exit `2` on non-TTY without `--no-browser` or credentials, write interactive prompts only to stderr, and preserve direct password login.

#### Scenario: Already-valid profile token short-circuits unless --force is passed
- **WHEN** a profile already stores a valid Bearer token for the resolved `--addr` and the user runs `snowy login` without `--force` versus `snowy login --force --no-browser`
- **THEN** `snowy login` verifies `/whoami`, exits `0` immediately reporting the active principal without starting a device session (emitting pure JSON/YAML under `-o json|yaml` and the active token under `-q`), whereas `--force` bypasses the short-circuit and mints a fresh token

#### Scenario: Browser device flow saves profile cleanly and keeps stdout pure
- **WHEN** a user runs `snowy login --addr https://s3.example` (interactive TTY) or `snowy login --addr https://s3.example --no-browser -o json` (including non-TTY or SSH sessions) and approves the displayed `user_code` in the browser
- **THEN** `snowy` writes the verification URL and `user_code` strictly to stderr, launches the browser only when interactive without `--no-browser` or SSH, saves the minted token atomically into `profiles.yaml` (`0600`, respecting `--save-tls`/`--no-save`), and emits only the formatted session output on stdout

#### Scenario: Non-TTY bare snowy login fails fast while explicit credentials keep direct login
- **WHEN** a non-interactive script runs bare `snowy login --addr https://s3.example` (with no valid saved token and no `--no-browser`) versus `snowy login --addr https://s3.example --username admin --password secret`
- **THEN** bare non-TTY `snowy login` exits immediately with exit code `2` guiding the caller to `--username`/`--password` or `--no-browser` without polling, while explicit `--username`/`--password` authenticates directly via `POST /snowy/api/v1/login`

#### Scenario: Denied or expired browser approval exits with auth error code 3
- **WHEN** a user denies a pending device login request in the browser or lets it expire before approving
- **THEN** `snowy login` stops polling immediately, leaves `profiles.yaml` unchanged, reports the denial or expiry on stderr (or JSON error envelope under `-o json`), and exits with code `3`
