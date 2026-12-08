# Spec Delta

## MODIFIED Requirements

### Requirement: Strict Host versus Client Command Boundary
`snowy serve`, `snowy restore`, and `snowy rotate-key` SHALL be the sole commands that accept `--data-dir` (or split-volume `SNOWY_SERVER_*_DIR`) or access local SQLite/storage, and MUST NOT advertise `--addr`/`--token`/`--profile`. `snowy audit hash` SHALL act strictly as an offline host hash helper (no `--data-dir`, SQLite, or client flags). All other commands SHALL act strictly as remote HTTP/S3 clients with no `--local` bypass.

#### Scenario: Client command runs without touching local server files
- **WHEN** a user runs `snowy bucket list` or `snowy user list` in a directory containing server data
- **THEN** the CLI communicates exclusively over HTTP with `SNOWY_ADDR` and never opens local SQLite files

#### Scenario: Offline snowy rotate-key operates locally under exclusive database lock
- **WHEN** an operator runs `snowy rotate-key --data-dir /var/lib/snowy --secret-key <new> --previous-secret-keys <old>` while `snowy serve` is stopped versus while `snowy serve` is running
- **THEN** when stopped, `snowy rotate-key` acquires the exclusive `db/snowy.lock`, re-wraps previous-key envelopes onto `--secret-key`, and prints the rotation summary; when `snowy serve` holds the lock, `snowy rotate-key` fails fast without corrupting SQLite

#### Scenario: Offline snowy audit hash runs locally without network or SQLite access
- **WHEN** an operator runs `snowy audit hash hr/alice-passport.pdf --secret-key <key>`
- **THEN** the CLI computes and prints the deterministic `hmac-sha256:<hex>` digest locally without contacting `SNOWY_ADDR` or opening any local SQLite database

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional args MUST name the target resource (`<user>`, `<bucket>`, `<key>`), while flags supply attributes. Commands SHALL be: `serve`, `restore <snapshot>`, `rotate-key`, `audit` (`hash`), `init`, `login`, `logout`, `whoami`, `status` (with audit summary), `version` (`--version`/`-v`), `completion`, `encryption` (`rotate`), `user`, `bucket` (`create`, `delete`, `scan`, `grant*`, `versioning`, `lifecycle`, `lock`, `encryption`), `key`, `token`, `backup`, and `profile`.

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
- **WHEN** an admin runs `snowy bucket encryption enable vault`, `snowy bucket encryption get vault`, `snowy bucket encryption delete vault`, and `snowy encryption rotate -o json`
- **THEN** the `bucket encryption` commands manage S3 default `AES256` encryption on `vault`, and `snowy encryption rotate` invokes `POST /snowy/api/v1/encryption/rotate` and prints `{rewrapped_blobs, rewrapped_credentials, skipped_current}` in `table`/`json`/`yaml`

#### Scenario: snowy status renders audit configuration and health across table, json, and yaml
- **WHEN** an operator runs `snowy status` and `snowy status -o json` against a running server
- **THEN** `table`, `json`, and `yaml` outputs display the server's audit level, mode, PII redaction setting, active sink names, health boolean, and drop/error counters

## ADDED Requirements

### Requirement: Server Diagnostic Logging and Audit Configuration Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--log-level` (`info`), `--log-format` (`json`, `text` in `--dev`), `--audit-level` (`mutations`, `off` in `--dev`), `--audit-mode` (`best-effort`), `--audit-log-path`, `--audit-stdout` (`false`), `--audit-log-max-size` (`100MiB`, `0` disables), `--audit-log-max-backups` (`10`), `--audit-log-max-age` (`30d`), `--audit-log-compress` (`true`), and `--audit-redact-pii` (`none`), plus `SIGHUP` reopen.

#### Scenario: Logging and audit environment variables map 1:1 with CLI flag precedence
- **WHEN** `SNOWY_SERVER_LOG_LEVEL=debug`, `SNOWY_SERVER_AUDIT_LEVEL=all`, `SNOWY_SERVER_AUDIT_MODE=strict`, and `SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl` are set and `--audit-stdout=true` is passed as a CLI flag
- **THEN** `snowy serve` resolves all logging and audit settings cleanly with CLI flags overriding environment variables and environment variables overriding defaults

#### Scenario: SIGHUP triggers audit file sink reopen without interrupting serving
- **WHEN** an operator rotates the file at `--audit-log-path` externally and sends `SIGHUP` to the running `snowy serve` process
- **THEN** `snowy serve` reopens the audit log file cleanly and continues serving HTTP/S3 traffic without dropping listeners

#### Scenario: Invalid logging/audit options or unkeyed hmac mode fail startup
- **WHEN** `snowy serve` receives an invalid enum/size/duration value or `--audit-redact-pii=hmac` without a persistent `--secret-key`
- **THEN** startup fails fast with a non-zero exit code before binding the listener

### Requirement: Offline Audit PII Hash Helper Command
`snowy audit hash [value]` SHALL compute deterministic `hmac-sha256:<hex>` digests matching `--audit-redact-pii=hmac` (`HKDF-SHA256`, `info="snowys3-audit-pii-hmac-v1"`), accepting positional input or `--stdin` and resolving keys via `--secret-key`, `--secret-key-file`, `SNOWY_SERVER_SECRET_KEY`, or `SNOWY_SERVER_SECRET_KEY_FILE`. It MUST fail non-zero without printing key material when unkeyed.

#### Scenario: Operator hashes object keys and IPs via positional argument and stdin
- **WHEN** an operator invokes `snowy audit hash hr/alice-passport.pdf --secret-key-file ./master.key` and pipes newline-delimited values to `snowy audit hash --stdin` with `SNOWY_SERVER_SECRET_KEY` set
- **THEN** `snowy audit hash` prints matching `hmac-sha256:<hex>` digests to stdout identical to those emitted by `snowy serve --audit-redact-pii=hmac`
