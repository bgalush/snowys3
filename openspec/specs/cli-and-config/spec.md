# CLI and Config Specification

## Purpose

Defines the Vault-style boundary between host commands (`snowy serve`, `snowy restore`, `snowy encryption rotate --offline`, `snowy audit hash`) and remote client commands, YAML-free `SNOWY_SERVER_*` configuration, the complete grouped `<noun> <verb>` and `snowy s3` command surface, shell completions, structured exit codes, and deterministic table/JSON/YAML output rules.

## Requirements

### Requirement: Strict Host versus Client Command Boundary
`snowy serve` and `snowy restore` SHALL be strictly host-only commands accepting `--data-dir` (or `SNOWY_SERVER_*_DIR`) without client flags. `snowy encryption rotate` SHALL run online by default and locally only with `--offline`, rejecting mixed flags. `snowy audit hash` SHALL stay offline-only without `--data-dir` or client flags. All other commands (including `snowy healthcheck`) SHALL act as remote HTTP/S3 clients. `snowy init` and `snowy login` MUST NOT advertise or forward `--token`.

#### Scenario: Client command runs without touching local server files
- **WHEN** a user runs `snowy bucket list` or `snowy user list` in a directory containing server data
- **THEN** the CLI communicates exclusively over HTTP with `SNOWY_ADDR` and never opens local SQLite files

#### Scenario: Offline snowy rotate-key operates locally under exclusive database lock
- **WHEN** an operator runs `snowy encryption rotate --offline --data-dir /var/lib/snowy --master-key <new> --previous-master-keys <old>` while `snowy serve` is stopped versus running, or mixes `--offline` with `--addr`
- **THEN** when stopped, `snowy encryption rotate --offline` acquires `db/snowy.lock`, re-wraps previous-key envelopes onto `--master-key`, and prints the rotation summary; when `snowy serve` holds the lock, it fails fast with exit code `5`; mixing `--offline` and online flags fails fast with exit code `2`

#### Scenario: Offline snowy audit hash runs locally without network or SQLite access
- **WHEN** an operator runs `snowy audit hash hr/alice-passport.pdf --master-key <key>`
- **THEN** the CLI computes and prints the deterministic `hmac-sha256:<hex>` digest locally without contacting `SNOWY_ADDR` or opening any local SQLite database

#### Scenario: Bootstrap init and login omit Bearer token flags
- **WHEN** a user runs `snowy init --help` or `snowy login --help`, or invokes `snowy init` in a shell where `SNOWY_TOKEN` is exported
- **THEN** neither command advertises `--token`, and `snowy init` never sends `Authorization: Bearer` on `POST /snowy/api/v1/bootstrap`

### Requirement: YAML-Free 1:1 Server Flag and Environment Configuration
`snowy serve` SHALL NOT load a `server.yaml` file; every server flag `--<flag-name>` MUST map 1:1 to `SNOWY_SERVER_<FLAG_NAME>` (flag overrides env var, which overrides defaults), and secret-bearing server variables MUST also accept symmetric `--<flag-name>-file` flags and `*_FILE` path variants for mounted secrets.

#### Scenario: Secret loaded from mounted file via _FILE variable
- **WHEN** `--bootstrap-admin-password-file`, `--master-key-file`, `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE`, or `SNOWY_SERVER_MASTER_KEY_FILE` points to a readable secret file and the plaintext CLI flag is omitted
- **THEN** `snowy serve` reads and trims the secret from that file without requiring plaintext credentials in process env vars or argv

### Requirement: Distinct Client Profile and Environment Variables
Remote client commands SHALL resolve connection and credentials in precedence: (1) CLI flags, (2) `SNOWY_*` env vars, (3) explicit `--profile` or active profile in `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`0700`/`0600`), and (4) `AWS_*` env vars strictly as final fallback for `snowy s3`. `snowy init` and `snowy login` MUST NOT persist `--insecure`/`--ca-cert` unless `--save-tls` is passed, and MUST print the minted `TOKEN` in `table` output when `--no-save` is used.

#### Scenario: Server and client env vars coexist in one shell without collision
- **WHEN** a shell exports both `SNOWY_SERVER_LISTEN=127.0.0.1:9000` and `SNOWY_ADDR=http://127.0.0.1:9000`
- **THEN** `snowy serve` reads only `SNOWY_SERVER_*` and `snowy status` reads only `SNOWY_ADDR` / `SNOWY_TOKEN` / `SNOWY_PROFILE`

#### Scenario: One-off login TLS flags do not silently persist into profiles.yaml
- **WHEN** a user runs `snowy login --addr https://127.0.0.1:9443 --insecure --username admin --password secret` without `--save-tls`, versus with `--save-tls` (including when already logged in), versus with `--no-save` in default `table` mode
- **THEN** without `--save-tls`, `profiles.yaml` records `addr` and `token` without persisting `insecure: true`; with `--save-tls`, `insecure` and `ca_cert` are persisted even on login short-circuit; and with `--no-save` in default `table` mode, stdout prints the minted `TOKEN` value

#### Scenario: Ambient AWS credentials do not override an explicit or active SnowyS3 profile
- **WHEN** a shell exports `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` and the user runs `snowy s3 ls --profile prod` where `prod` configures SnowyS3 keys
- **THEN** `snowy s3 ls` authenticates with profile `prod`'s credentials rather than ambient `AWS_*` env vars, falling back to `AWS_*` only when no flags, `SNOWY_*` vars, or profile keys exist

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional args MUST name target resources while flags supply attributes. Top-level commands SHALL use Cobra help groups, with every `delete` aliasing `rm` (`bucket encryption disable` aliases `delete`/`rm`; `s3 rm` and `s3 tag rm` alias `delete`). Bucket scans SHALL use `snowy bucket scan run <bucket>` and `status <bucket> <run-id>`. Clearing optional fields on `update` commands MUST use `--clear-<field>`. Every command MUST provide `Long`/`Example` help text and normalized `Use` strings.

#### Scenario: Resource updates use uniform positional subject and attribute flags
- **WHEN** an admin runs `snowy user update alice --role admin --enabled`, `snowy token get <token-id>`, `snowy bucket scan run status`, `snowy bucket scan status status <run-id>`, `snowy bucket update docs --clear-owner --clear-cors`, `snowy bucket grant list|set|delete <bucket> ...`, and `snowy key delete ci-key -y`
- **THEN** each resource command operates via uniform positional subjects, attribute/`--clear-*` flags, nested subresource groups, `rm` delete aliases, and non-shadowed `bucket scan run`

#### Scenario: S3 key saved into active profile or updated manually
- **WHEN** a user runs `snowy key create ci-key --grants=inherit --save`, `snowy key list` / `snowy key list --all` / `snowy key get ci-key`, `snowy profile create prod --addr https://s3.example --access-key AKIA... --secret-key SECRET...`, or `snowy profile update prod --ca-cert /path/to/ca.pem --clear-session-token`
- **THEN** `profiles.yaml` is atomically updated (`0600`), `key list` defaults to caller keys (`--all` shows `USER` and `LAST_USED`), `key get`/`update`/`delete` resolve by name or ID, `profile create` fails with exit `5` if present, `profile update` fails with exit `4` if missing, and `--clear-*` flags unset targeted fields

#### Scenario: Global --version flag and bucket versioning/lifecycle subcommands
- **WHEN** a user runs `snowy --version`, `snowy bucket versioning enable artifacts`, `snowy bucket lifecycle get artifacts --ca-cert=""`, `snowy bucket lifecycle set artifacts -f rules.json`, and `snowy bucket lifecycle run artifacts --dry-run` using a Control-Plane Bearer token
- **THEN** `snowy --version` matches `snowy version`, `bucket lifecycle get` honors explicit empty CLI flag overrides alongside `-o table|json|yaml|xml`, `lifecycle set -f` accepts JSON or S3 XML, and `lifecycle run --dry-run` reports candidate expirations without mutating data

#### Scenario: Bucket Object Lock creation, enablement, default retention, and governance-bypass delete
- **WHEN** an operator runs `snowy bucket create backups --object-lock`, `snowy bucket lock set-default backups --mode GOVERNANCE --days 30`, `snowy bucket lock get backups`, `snowy bucket lock enable backups`, `snowy bucket lock clear-default backups`, and `snowy bucket delete backups --force --bypass-governance -y`
- **THEN** `lock enable` preserves any existing `default_retention` instead of silently wiping it, `lock clear-default` explicitly clears `default_retention`, and `delete --force --bypass-governance` sends `?force=true&bypass_governance=true`

#### Scenario: Online encryption rotate and bucket encryption subcommands manage SSE
- **WHEN** an admin runs `snowy bucket encryption enable vault`, `snowy bucket encryption get vault`, `snowy bucket encryption disable vault -y` (and unauthenticated without `-y`), and `snowy encryption rotate -o json`
- **THEN** `bucket encryption disable` verifies authentication before prompting for confirmation, calls `/snowy/api/v1/buckets/{bucket}/encryption`, and `snowy encryption rotate` invokes `POST /snowy/api/v1/encryption/rotate` reporting `{rewrapped_blobs, rewrapped_credentials, rewrapped_webhooks, skipped_current}`

#### Scenario: snowy status renders audit configuration and health across table, json, and yaml
- **WHEN** an operator runs `snowy status` and `snowy status -o json` against a running server
- **THEN** `table`, `json`, and `yaml` outputs display `AUDIT_ENABLED`, `LARAVEL_VERSION`, audit level, mode, PII redaction setting, active sink names, health boolean, and drop/error counters

#### Scenario: Bucket public-access-block CLI subcommands manage PAB flags via Control Plane
- **WHEN** an operator runs `snowy bucket public-access-block set <bucket> --all`, `snowy bucket public-access-block set <bucket> --block-public-policy=false`, `snowy bucket public-access-block get <bucket> -o json`, and `snowy bucket public-access-block delete <bucket> -y`
- **THEN** partial `set` without `--all` performs read-modify-write preserving unspecified flags instead of resetting them to `false`, and `delete` requires confirmation or `-y`

#### Scenario: Bucket website CLI subcommands manage static website configuration via Control Plane
- **WHEN** an operator runs `snowy bucket website set <bucket> --index index.html --error 404.html`, `snowy bucket website set <bucket> --redirect-all-host docs.example --redirect-all-protocol https`, `snowy bucket website set <bucket> -f website.json`, `snowy bucket website get <bucket> -o json|yaml`, and `snowy bucket website delete <bucket> -y`
- **THEN** `set` and `get` manage the bucket's static website configuration across `table`/`json`/`yaml` via `/snowy/api/v1/buckets/{bucket}/website`, and `delete` requires confirmation or `-y` before removing the configuration

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
`snowy s3` SHALL cover `ls`, `cp`, `mv`, `sync`, `cat`, `stat`, `rm`, `mb`, `rb`, `tag`, `lock`, `multipart`, and `presign` using `s3://` URIs, S3 auth flags, `-o`/`-q`, and dynamic completion. `cp`/`mv` MUST support HTTP headers, `--metadata`, MIME detection, SSE/SSE-C, lock, tags, checksums, and `--concurrency`/`--dry-run`; `tag` MUST support bucket URIs and `add`/`unset`; `presign` MUST support `GET|PUT|HEAD|DELETE`.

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

#### Scenario: Uploading static site files infers MIME types and persists HTTP headers and metadata
- **WHEN** an operator runs `snowy s3 cp ./site/ s3://docs/ -r --cache-control "max-age=3600" --metadata env=prod`, `snowy s3 stat s3://docs/index.html`, and `snowy s3 mv s3://docs/index.html s3://archive/index.html --sse-c-key-file ./key.bin`
- **THEN** `index.html` is stored with `Content-Type: text/html` (unless `--no-guess-mime-type` or `--content-type` is given), `Cache-Control: max-age=3600`, and `x-amz-meta-env: prod`, and `s3 mv` supports full transfer flags via `CopyObject + DeleteObject` when destination modifiers are supplied

#### Scenario: Operator inspects and aborts abandoned multipart uploads and manages bucket tags
- **WHEN** an operator runs `snowy s3 multipart list s3://uploads/`, `snowy s3 multipart parts s3://uploads/big.bin --upload-id <id>`, `snowy s3 multipart abort s3://uploads/big.bin --upload-id <id>`, and `snowy s3 tag set s3://uploads team=infra` / `snowy s3 tag add s3://uploads/a.txt tier=hot`
- **THEN** multipart commands call `ListMultipartUploads`, `ListParts`, and `AbortMultipartUpload` (with `--all -y` cleanup), bucket-only `s3 tag` URIs call `Get/Put/DeleteBucketTagging`, and `s3 tag add`/`unset` mutate tags incrementally via client-side read-modify-write (last-writer-wins)

#### Scenario: Operator syncs directories, streams via cat, and manages buckets with S3-only credentials
- **WHEN** an S3-only credential holder runs `snowy s3 mb s3://scratch --type cas`, `snowy s3 sync ./local s3://scratch/ --delete --dry-run`, `snowy s3 cat s3://scratch/notes.txt --range bytes=0-63`, `snowy s3 presign s3://scratch/notes.txt --method HEAD --response-content-disposition attachment`, and `snowy s3 rb s3://scratch -y`
- **THEN** each command runs exclusively over S3 SigV4 endpoints without a Bearer token, `sync --dry-run` previews changes without mutating, `cat` streams bytes to stdout, and `presign` signs the requested method and response overrides

### Requirement: Deterministic Table Columns and Explicit Structured Output
Output SHALL default to `table` (`text/tabwriter`, no borders, ANSI escapes sanitized unconditionally) with `true`/`false` booleans, `-` empty cells, UTC `RFC3339` timestamps, and complete server fields. `-q` SHALL emit IDs on `list`, created ID/token on `create`, primary value on `get`, and nothing on mutations. `-o json|yaml` MUST emit matching `snake_case`, uniform `{"deleted": true, ...}`, and unified `login` envelopes.

#### Scenario: Piped list stays grep-friendly while empty list keeps stdout clean
- **WHEN** `snowy bucket list | grep backups` runs on a populated server and `snowy bucket list` or `snowy bucket notification get empty-bucket` runs on an empty resource
- **THEN** piped output remains plain tab-aligned `table` lines (not auto-JSON), empty `table` lists write `No <resources> found.` to stderr with empty stdout (`-o json` emits `[]` or `{"bucket":...,"rules":[]}` on stdout), and `-q` suppresses stderr notices and prints bare primary IDs on non-empty lists

#### Scenario: Version, restore, healthcheck, and s3 mutations honor -o json and -q
- **WHEN** an operator runs `snowy version -o json`, `snowy version -q`, `snowy healthcheck` / `-q` / `-o json`, `snowy restore <snap> -y -o json` / `-o yaml`, `snowy s3 cp ./a.txt s3://docs/a.txt` / `-q`, `snowy s3 lock get s3://docs/a.txt -q`, `snowy webhook create hook --url https://example.com -q`, and `snowy user update alice --role admin -q`
- **THEN** default `s3 cp`/`mv` emits concise transfer output (stderr when `dst` is `-`) suppressed by `-q`, default `healthcheck` emits status output suppressed by `-q`, `s3 lock get -q` honors `-q`, `webhook create -q` prints `hook`, `user update -q` prints nothing, and `-o json`/`-o yaml` emit matching `snake_case` keys

#### Scenario: Structured YAML matches JSON snake_case and delete/login JSON envelopes are uniform
- **WHEN** an operator runs `snowy restore <snap> -y -o yaml`, `snowy bucket lifecycle get <bucket> -o yaml`, `snowy bucket get <bucket> -o yaml`, `snowy bucket delete <bucket> -y -o json`, `snowy s3 rm s3://b/k -o json`, and `snowy login -o json` (fresh and cached)
- **THEN** YAML keys match JSON keys without `null` noise for omitted fields (`snake_case` across CLI responses, with nested S3-schema `cors_rules` preserving their identical JSON field names across both JSON and YAML), every delete emits boolean `"deleted": true`, and both fresh and cached `login -o json` responses share `status`, `user`, `profile`, and `addr`

#### Scenario: Complete table fields and unconditional TTY ANSI sanitization
- **WHEN** an operator inspects `s3 stat`, `bucket scan status`, `bucket get`, `restore`, `user get`, and a `webhook test` returning ANSI escape sequences on a TTY
- **THEN** `s3 stat` displays all 5 persisted HTTP headers in table/JSON/YAML, `bucket scan status` displays `PROGRESS`/`ERROR`/`DISK_FILES`/`UPDATED`, `bucket get` displays `CORS_RULES`, `restore` renders a KV table with `RUN_ID`, and `WriteTable` strips all ANSI/control escapes unconditionally

### Requirement: Prompt versus Destructive Flag Separation
`-y`/`--yes` SHALL answer stderr confirmation prompts (`* delete`, `bucket vector delete`, `bucket scan run --prune`, `s3 rm --recursive|--all-versions`, `s3 rm --version-id --bypass-governance`, `s3 tag rm`, `COMPLIANCE` Object Lock retention mutations, and `restore`; non-TTY without `-y` exits `2`), whereas `--force` and `--bypass-governance` enable destructive overrides. `snowy s3` MUST format SDK errors as single sentences while disabling `~/.aws/*` and EC2 IMDS.

#### Scenario: Non-TTY delete without -y fails immediately without hanging
- **WHEN** a non-interactive script runs `snowy bucket delete logs`, `snowy bucket vector delete docs key-1`, `snowy s3 tag rm s3://docs/a.txt`, `snowy s3 rm --all-versions s3://versioned/a.txt`, `snowy s3 rm --version-id <id> --bypass-governance s3://backups/a.txt`, or `snowy bucket lock set-default backups --mode COMPLIANCE --days 30` without `-y`
- **THEN** `snowy` writes an error naming `-y` to stderr and exits with code `2` without reading stdin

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

### Requirement: Static Website Compression Server Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` environment variables for `--website-compression` (default `zstd,gzip`; accepts `off` or a non-empty deduplicated ordered subset of `zstd` and `gzip`) and `--website-compression-min-bytes` (default `1KiB`, non-negative byte size), rejecting invalid values at startup before binding the listener and registering shell completions for both flags.

#### Scenario: Website compression flags resolve with CLI > env > default precedence
- **WHEN** `snowy serve` starts with default flags, versus with `SNOWY_SERVER_WEBSITE_COMPRESSION=gzip` and `SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES=4KiB`, versus overriding via `--website-compression=gzip,zstd` and `--website-compression-min-bytes=512`
- **THEN** defaults resolve to ordered encodings `[zstd, gzip]` and `1024` bytes, environment variables apply when flags are unset, explicit CLI flags override environment variables while preserving configured encoding order, and `--website-compression=off` disables website compression

#### Scenario: Invalid website compression flags fail fast before binding the listener
- **WHEN** `snowy serve` receives `--website-compression=br`, `--website-compression=zstd,zstd`, `--website-compression=off,gzip`, `--website-compression=""` (explicit empty value), or a negative/malformed `--website-compression-min-bytes` value
- **THEN** startup fails immediately with exit code `2` and a descriptive validation error before binding the HTTP listener

### Requirement: Offline Restore Flag Surface and Client Output Schemas
`snowy restore <snapshot-file>` MUST accept `--data-dir`, split-dir flags, `-y`, `--log-*`, `--audit-*`, `-o`, and `-q`, defaulting `--audit-level` to `off` unless explicitly configured. `snowy encryption rotate --offline` MUST accept key, dir, `--dry-run`, `--log-*`, `--audit-*`, `-o`, and `-q` flags. Both MUST honor `SNOWY_SERVER_AUDIT_LOG_*` settings and reject combining `-o json|yaml` with stdout audit logs (`exit 2`).

#### Scenario: Profile creation writes restricted permissions and snake_case JSON
- **WHEN** `snowy login` stores a profile and `snowy bucket list -o json` runs against an empty server
- **THEN** `profiles.yaml` is created with `0600` permissions inside a `0700` directory and `snowy bucket list -o json` prints `[]` to stdout

#### Scenario: snowy restore keeps stdout pure JSONL when audit targets stdout
- **WHEN** an operator runs `snowy restore <snapshot> -y -o json` with default flags, versus `--audit-level=mutations` without `--audit-log-path` (text vs `-o json`), versus with `--audit-log-path <file>`
- **THEN** default `restore -y -o json` writes the complete `snake_case` restore summary (with `run_id`) to `stdout`; `--audit-level=mutations` without `--audit-log-path` keeps `stdout` pure JSONL in table/text mode and rejects explicit `-o json|yaml` with exit code `2` directing the caller to `--audit-log-path`

#### Scenario: Offline snowy rotate-key requires persistent keys, pre-flight checks, and exclusive DB lock
- **WHEN** an operator invokes `snowy encryption rotate --offline` with invalid keys or symlink SQLite files versus valid distinct keys (including undecryptable rows)
- **THEN** invalid invocations fail pre-flight with exit code `2` without modifying SQLite, valid runs support `--dry-run` (`query_only`) and re-wrap decryptable envelopes, and partial undecryptable rotations exit with code `2` and structured partial failure details (matching online rotation)

### Requirement: Server Diagnostic Logging and Audit Configuration Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` vars for `--log-{level,format}`, `--access-log`, `--otel-{endpoint,service-name,sample-ratio,headers}` (with symmetric `--otel-headers-file` / `*_FILE` mutual-exclusion and non-empty validation), `--audit-{level,mode,log-path,stdout,log-max-*,log-compress,redact-pii,webhook-*}`, and `--webhook-{allowed-cidrs,allow-http,timeout}` (`SIGHUP` reloads sinks/TLS).

#### Scenario: Logging and audit environment variables map 1:1 with CLI flag precedence
- **WHEN** `SNOWY_SERVER_LOG_LEVEL=debug`, `SNOWY_SERVER_ACCESS_LOG=true`, `SNOWY_SERVER_OTEL_ENDPOINT=http://127.0.0.1:4318`, `SNOWY_SERVER_OTEL_SERVICE_NAME=snowy-prod`, `SNOWY_SERVER_OTEL_SAMPLE_RATIO=0.25`, `SNOWY_SERVER_AUDIT_LEVEL=all`, `SNOWY_SERVER_AUDIT_MODE=strict`, and `SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl` are set and `--audit-stdout=true` is passed as a CLI flag
- **THEN** `snowy serve` resolves all logging, OTel, access-log, and audit settings cleanly with CLI flags overriding environment variables and environment variables overriding defaults

#### Scenario: SIGHUP triggers audit file sink reopen without interrupting serving
- **WHEN** an operator rotates `--audit-log-path` externally and/or replaces `--tls-cert`/`--tls-key` on disk and sends `SIGHUP` to the running `snowy serve` process
- **THEN** `snowy serve` reopens audit sinks and atomically reloads the TLS certificate without dropping listeners (retaining the previous valid certificate if TLS reload fails)

#### Scenario: Invalid logging/audit options or unkeyed hmac mode fail startup
- **WHEN** `snowy serve` receives an invalid enum/size/duration value, invalid `--otel-endpoint` URL, out-of-range `--otel-sample-ratio` (`< 0` or `> 1`), malformed `--otel-headers`, empty `--otel-headers-file`, both `--otel-headers` and `--otel-headers-file`, or `--audit-redact-pii=hmac` without a persistent `--master-key`
- **THEN** startup fails fast with exit code `2` before binding the listener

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
`snowy` SHALL return deterministic exit codes: `0` (ok), `1` (5xx/runtime), `2` (usage/validation/400/422, including S3 arg validation, `--sse-c-key-file`, partial rotate), `3` (auth/401/403), `4` (404), and `5` (conflict/409/412). Under `-o json|yaml` or `SNOWY_OUTPUT=json|yaml`, errors MUST emit one structured `{"error": ...}` document to stderr without duplicated 422 text or dual streams.

#### Scenario: CLI returns distinct structured exit codes and JSON error envelopes
- **WHEN** a user triggers `422` validation, `401`/`403` (including S3 `SignatureDoesNotMatch`), `404`, `409` scan conflict, invalid `--sse-c-key-file`, failed `webhook test`, and `500` errors with `-o json` and `-o yaml`
- **THEN** the CLI exits with codes `2`, `3`, `4`, `5`, `2`, `1`, and `1` respectively, emits a single valid JSON or YAML error envelope on stderr (with `run_id` / `s3_code` in `error.details`, S3 auth errors coded `"unauthorized"`, and non-duplicated 422 `message`), and never writes a competing document to stdout

### Requirement: Dynamic Resource and Enum Flag Shell Completions
The CLI SHALL register single-page timeout-bounded `ValidArgsFunction` completions with `\t` descriptions for profiles, buckets, users, grant users, keys, tokens (`--user`-aware), webhooks, backups, vector indexes/keys, and S3 URIs (protocol-safe, `NoSpace` only on `/` prefixes). Enum and dynamic flags MUST prefix-filter valid values (`--audit-redact-pii`: `none|hmac|omit`), with dir/file/no-file directives and `bash|zsh|fish|powershell`.

#### Scenario: Shell completion suggests local profiles, remote resources, and enum flag values
- **WHEN** a shell invokes `snowy __complete` for `profile use`, `bucket get`, `bucket vector index get`, `--output`, `--profile`, `--type`, `--role`, `--probe`, `--metric`, or `s3 presign --method`
- **THEN** `snowy` returns matching local profiles, bounded single-page remote Control-Plane resource names with `\t` descriptions (when authenticated and reachable within the completion timeout), and prefix-filtered enum flag candidates with `ShellCompDirectiveNoFileComp`

#### Scenario: Shell completion emits exact valid enums, descriptions, and proper directives
- **WHEN** a shell invokes `snowy __complete` for `serve --audit-redact-pii ""`, `s3 cp --lock-mode gov`, `s3 cp s3://alpha/docs/hello.txt` vs `s3://alpha/docs/`, `token delete --user alice ""`, `bucket notification set bkt --event ""`, `serve --data-dir ""`, `bucket list ""`, and `completion powershell`
- **THEN** `--audit-redact-pii` emits exact values `none`, `hmac`, `omit` (never `mask`), `--lock-mode` prefix-filters to `GOVERNANCE`, S3 leaf keys omit `NoSpace` while `/` prefixes keep `NoSpace`, `token delete` queries `alice`'s tokens with descriptions, `--event` suggests all 14 `s3:*` patterns, `--data-dir` returns directory-only completion, `bucket list` returns `NoFileComp`, and `completion powershell` outputs a valid script

### Requirement: Automatic Shell Completion Installation and Uninstallation
The CLI SHALL provide `snowy completion install|uninstall [bash|zsh|fish|powershell]` alongside `snowy completion <shell>` (bare `snowy completion` displays help) without client or server flags. Omitting `[shell]` MUST detect the shell from `POWERSHELL_DISTRIBUTION_CHANNEL`, `$SHELL`, or Windows `PSModulePath` (exiting `2` if unknown). Both MUST support `--dry-run`, `-f`/`--file`, `-o`, `-q`, and `--no-descriptions` (`install`), managing fenced blocks or Fish autoload files idempotently.

#### Scenario: Operator installs, updates, and uninstalls completions for their active shell
- **WHEN** a user runs `snowy completion`, `snowy completion install --dry-run`, `snowy completion install`, a second `snowy completion install`, `snowy completion install --no-descriptions`, and `snowy completion uninstall` (across `bash`, `zsh`, `fish`, and `powershell`, including symlinked dotfiles, mixed line endings, and `-o json|yaml` / `-q`)
- **THEN** bare `snowy completion` prints help and exits `0`, `--dry-run` previews without creating or modifying files, `install` writes an idempotent guarded completion block (or managed `snowy.fish` autoload file) preserving symlinks, permissions, per-line endings, and existing lines, re-running `install` is a no-op (`unchanged`), toggling `--no-descriptions` updates in place (`updated`), and `uninstall` removes only the managed block (deleting regular `snowy.fish` files and clearing symlinked ones without deleting the symlink)

#### Scenario: Existing manual hooks, malformed markers, concurrent edits, and read-only configs are handled safely
- **WHEN** a target shell file already contains an unmanaged `snowy completion <shell>` line, malformed start/end markers, a concurrent external edit, or read-only permissions
- **THEN** manual hooks are left untouched without duplication (`unchanged`), malformed markers fail safely without modifying the file (while allowing fallback candidates during `uninstall`), concurrent edits fail with exit `5` instead of clobbering, and read-only targets return an actionable error tailored to `install` or `uninstall`

### Requirement: Bucket Vector Index and Query CLI Subcommands
The CLI MUST provide `snowy bucket vector` (alias `vectors`, Bearer auth) with `index create|list|get|delete <bucket> [index]` (`rm`, `-y`) and data commands `put` (`-f` JSON/JSONL or `-`), `get`, `list`, `delete` (`rm`, `-y`), and `query` (`--vector`, `--vector-file`, `--top-k`, `--max-distance`, `--filter`, `--return-*`). Tables MUST omit disabled `DISTANCE`/`METADATA` columns and render `VERSION_ID`/`CONTENT_HASH`.

#### Scenario: Operator manages vector indexes and queries vectors via snowy bucket vectors
- **WHEN** an operator runs `snowy bucket vector index create docs images --dimension 768 --metric cosine`, `snowy bucket vectors index list docs`, `snowy bucket vector put docs -f vectors.jsonl`, `snowy bucket vector query docs --vector '[...]' --return-metadata=false --return-distance=false`, `snowy bucket vector delete docs doc-1 -y`, and `snowy bucket vector index delete docs images -y`
- **THEN** both `bucket vector` and the `bucket vectors` alias work identically, `index create` accepts positional `[index]`, `query` omits disabled `DISTANCE`/`METADATA` columns, and `delete` enforces `-y` confirmation on non-TTY stdin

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

### Requirement: Grouped Help Organization, Ergonomic Aliases, and Flag Metadata
`snowy bucket` SHALL group subcommands and `snowy serve` SHALL group flags into logical sections in `--help`. Control-Plane `list` commands SHALL alias `ls`, `s3 ls` SHALL alias `list`, `s3 stat` SHALL alias `head`, and `bucket public-access-block` SHALL alias `pab`. Commands MUST keep `Short <= 60` chars, omit raw REST paths from `Long`, avoid 1-space help collisions, and use Cobra flag constraints keeping exit `2`.

#### Scenario: Help output is grouped, aligned, and aliases resolve identically
- **WHEN** a user runs `snowy bucket --help`, `snowy serve --help`, `snowy bucket ls`, `snowy s3 list`, `snowy s3 head s3://docs/a.txt`, and `snowy bucket pab get docs`
- **THEN** `bucket --help` and `serve --help` display grouped sections with clean padding and concise descriptions, and every alias dispatches identically to its primary command

### Requirement: Live TTY Progress and Actionable Error Context
Slow or bulk CLI operations (`bucket scan`, `s3 cp`/`mv`, `backup download`, `bucket vector put -f`, and `login` device wait) SHALL render progress strictly to `stderr` only on an interactive non-quiet `table` TTY. `snowy whoami` table output SHALL include active `PROFILE` and `ADDR`. Control-Plane HTTP `401` errors MUST include a re-authentication hint naming `snowy login` and target context, and unknown profile names MUST suggest the closest configured profile when available.

#### Scenario: Interactive progress stays off stdout and errors include actionable hints
- **WHEN** an interactive user runs `snowy bucket scan run <bucket>` or `snowy s3 cp -r ./dir s3://docs/` on a TTY versus piped or with `-q`/`-o json`, or triggers a Control-Plane HTTP `401` or `--profile prd` when `prod` exists
- **THEN** live progress renders only on `stderr` on interactive non-quiet table runs (zero bytes on non-TTY/`-q`/`-o json`), Control-Plane HTTP `401` errors direct the caller to `snowy login` with target context, and missing profile errors suggest `Did you mean "prod"?`

### Requirement: Uniform Control-Plane List Pagination Flags
Every paginated Control-Plane collection command (`user`, `key`, `token`, `bucket`, `bucket grant`, `backup`, `webhook list|deliveries`, `bucket vector [index] list`) SHALL accept `--limit` and `--cursor`. Omitting both flags MUST auto-paginate all pages (bare JSON/YAML array); passing either flag MUST fetch one page and emit `{"items": [...], "next_cursor": ...}` in JSON/YAML.

#### Scenario: Operator pages through webhook deliveries and buckets with --limit and --cursor
- **WHEN** an operator runs `snowy webhook deliveries alerts --limit 10 -o json` and follows `next_cursor` with `--cursor <token>`
- **THEN** the CLI fetches a single page of up to 10 records and emits `{"items": [...], "next_cursor": "..."}` rather than draining the entire collection

### Requirement: Control-Plane Metrics, OpenAPI, Profile Ergonomics, and Incremental Notifications
The CLI SHALL provide `snowy metrics` (`/snowy/metrics`) and `snowy openapi` (`/snowy/api/v1/openapi.json`) with profile/TLS/Bearer auth, `snowy profile get [name]` (defaulting to active profile), `snowy profile current`, `snowy profile env [--format aws|snowy]`, `SNOWY_PROFILES_FILE`/`SNOWY_QUIET`/`--profile ""` bypass, and incremental `snowy bucket notification add` / `remove <id>`.

#### Scenario: Operator exports profile credentials for external tools and inspects Prometheus metrics
- **WHEN** an operator runs `snowy profile get`, `snowy profile current`, `snowy profile env --format aws`, `snowy metrics`, and `snowy bucket notification add uploads --id on-put --target alerts --event s3:ObjectCreated:*`
- **THEN** `profile get`/`current` resolve the active profile cleanly, `profile env` outputs shell-safe `AWS_*` exports, `snowy metrics` authenticates via Bearer token and custom CA settings, and `bucket notification add` updates rule `on-put` without wiping existing rules via client-side read-modify-write (last-writer-wins)

### Requirement: Non-Argv Secret Input Parity and Online Encryption Rotate Dry Run
Human password commands (`user create|update`, `init`, `login`) SHALL support `--password-stdin` and `--password-file` (plus TTY `promptSecret` on `user create --kind human` and `--setup-token-file` on `init`). Inline JSON flags (`--cors`, `--filter`, `--metadata`) SHALL accept `@<path>`/`@-`, `backup download` SHALL accept `-` (stdout), `bucket vector delete` SHALL accept `-f/--file`, and online `snowy encryption rotate` SHALL support `--dry-run`.

#### Scenario: Operator creates a human user without argv passwords and previews online key rotation
- **WHEN** an admin pipes a password into `snowy user create alice --kind human --password-stdin`, streams `snowy backup download <id> -`, and runs `snowy encryption rotate --dry-run -o json`
- **THEN** the password is never exposed in process arguments, backup bytes stream cleanly to stdout, and online `encryption rotate --dry-run` reports candidate counts with `dry_run: true` without mutating stored envelopes

### Requirement: CLI Whoami Envelope and Login Short-Circuit Decoding
`snowy whoami` SHALL decode the `{user, auth, capabilities, server}` envelope, render `TOKEN` and `TOKEN_EXPIRES` alongside user identity, `PROFILE`, and `ADDR` in `table` output, print only the username under `-q`, and emit the full envelope under `-o json|yaml`. `snowy login` short-circuiting SHALL extract `user` from the envelope without altering its existing output shape.

#### Scenario: snowy whoami and snowy login short-circuit consume the structured whoami envelope
- **WHEN** an authenticated user runs `snowy whoami`, `snowy whoami -q`, `snowy whoami -o json`, `snowy whoami -o yaml`, and `snowy login` (short-circuit with a valid saved token)
- **THEN** `whoami` table output includes `TOKEN` and `TOKEN_EXPIRES` (`-` when non-expiring) alongside identity, `PROFILE`, and `ADDR`; `whoami -q` prints only the username; `whoami -o json|yaml` emits `{user, auth, capabilities, server}`; and `snowy login` short-circuit preserves its `already_logged_in` output shape

### Requirement: CLI Bucket Caller Access Display
`snowy bucket get` SHALL render `YOUR_ROLE` and `YOUR_PERMISSIONS` (`-` when empty) in `table` output, and both `snowy bucket get` and `snowy bucket list` SHALL preserve `caller_access` in `-o json|yaml` output.

#### Scenario: snowy bucket get and list expose caller_access across table and structured formats
- **WHEN** a collaborator holding `read,list` on `shared` runs `snowy bucket get shared`, `snowy bucket get shared -o json`, and `snowy bucket list -o json`
- **THEN** `bucket get` table output includes `YOUR_ROLE` (`collaborator`) and `YOUR_PERMISSIONS` (`read,list`), and both `-o json` outputs include the populated `caller_access` object

### Requirement: Caller-Permission-Filtered S3 Key Grant Completions
Dynamic shell completion for `snowy key create|update --grants <bucket>:<permissions>` SHALL use `caller_access.permissions` returned by `GET /snowy/api/v1/buckets` when minting or updating keys for the caller's own principal, omitting buckets where the caller holds no data permissions and suggesting only permissions the caller holds on the selected bucket.

#### Scenario: Collaborator and auditor receive filtered --grants completions while admin --user stays unrestricted
- **WHEN** a collaborator holding `read,list` on `shared`, an `auditor` holding no grants on `private-bkt`, and an `admin` passing `--user bob` invoke `snowy __complete key create my-key --grants` for bucket names and `<bucket>:` permission suffixes
- **THEN** the collaborator's `shared:` completion suggests only `read` and `list`, the ungranted `auditor` sees no `private-bkt:` candidate, and the `admin` targeting `--user bob` continues receiving full bucket and permission candidates
