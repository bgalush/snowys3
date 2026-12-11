## MODIFIED Requirements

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
- **THEN** YAML keys match JSON `snake_case` without `null` noise for omitted fields, every delete emits boolean `"deleted": true`, and both fresh and cached `login -o json` responses share `status`, `user`, `profile`, and `addr`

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

### Requirement: Structured Exit Codes and JSON Error Envelope
`snowy` SHALL return deterministic exit codes: `0` (ok), `1` (5xx/runtime), `2` (usage/validation/400/422, including S3 arg validation, `--sse-c-key-file`, partial rotate), `3` (auth/401/403), `4` (404), and `5` (conflict/409/412). Under `-o json|yaml` or `SNOWY_OUTPUT=json|yaml`, errors MUST emit one structured `{"error": ...}` document to stderr without duplicated 422 text or dual streams.

#### Scenario: CLI returns distinct structured exit codes and JSON error envelopes
- **WHEN** a user triggers `422` validation, `401`/`403` (including S3 `SignatureDoesNotMatch`), `404`, `409` scan conflict, invalid `--sse-c-key-file`, failed `webhook test`, and `500` errors with `-o json` and `-o yaml`
- **THEN** the CLI exits with codes `2`, `3`, `4`, `5`, `2`, `1`, and `1` respectively, emits a single valid JSON or YAML error envelope on stderr (with `run_id` / `s3_code` in `error.details`, S3 auth errors coded `"unauthorized"`, and non-duplicated 422 `message`), and never writes a competing document to stdout

### Requirement: Bucket Vector Index and Query CLI Subcommands
The CLI MUST provide `snowy bucket vector` (alias `vectors`, Bearer auth) with `index create|list|get|delete <bucket> [index]` (`rm`, `-y`) and data commands `put` (`-f` JSON/JSONL or `-`), `get`, `list`, `delete` (`rm`, `-y`), and `query` (`--vector`, `--vector-file`, `--top-k`, `--max-distance`, `--filter`, `--return-*`). Tables MUST omit disabled `DISTANCE`/`METADATA` columns and render `VERSION_ID`/`CONTENT_HASH`.

#### Scenario: Operator manages vector indexes and queries vectors via snowy bucket vectors
- **WHEN** an operator runs `snowy bucket vector index create docs images --dimension 768 --metric cosine`, `snowy bucket vectors index list docs`, `snowy bucket vector put docs -f vectors.jsonl`, `snowy bucket vector query docs --vector '[...]' --return-metadata=false --return-distance=false`, `snowy bucket vector delete docs doc-1 -y`, and `snowy bucket vector index delete docs images -y`
- **THEN** both `bucket vector` and the `bucket vectors` alias work identically, `index create` accepts positional `[index]`, `query` omits disabled `DISTANCE`/`METADATA` columns, and `delete` enforces `-y` confirmation on non-TTY stdin
