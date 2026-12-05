# CLI and Config Specification

## Purpose

Defines the Vault-style boundary between host commands (`snowy serve`, `snowy restore`) and remote client commands, YAML-free `SNOWY_SERVER_*` configuration, the complete `<noun> <verb>` and top-level S3 command surface, and deterministic table/JSON output rules.

## Requirements

### Requirement: Strict Host versus Client Command Boundary
`snowy serve` and `snowy restore` SHALL be the sole commands that accept `--data-dir` or access local SQLite and storage directories (and MUST NOT advertise `--addr`, `--token`, or `--profile`). Every other command SHALL act strictly as a remote HTTP/S3 client with no `--local` database bypass mode.

#### Scenario: Client command runs without touching local server files
- **WHEN** a user runs `snowy bucket list` or `snowy user list` in a directory containing server data
- **THEN** the CLI communicates exclusively over HTTP with `SNOWY_ADDR` and never opens local SQLite files

### Requirement: YAML-Free 1:1 Server Flag and Environment Configuration
`snowy serve` SHALL NOT load a `server.yaml` file; every server flag `--<flag-name>` MUST map 1:1 to `SNOWY_SERVER_<FLAG_NAME>` (flag overrides env var, which overrides defaults), and secret-bearing server variables MUST also accept a `*_FILE` path variant for mounted secrets.

#### Scenario: Secret loaded from mounted file via _FILE variable
- **WHEN** `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE` points to a readable secret file and `--bootstrap-admin-password` is omitted
- **THEN** `snowy serve` reads and trims the secret from that file without requiring plaintext credentials in process env vars

### Requirement: Distinct Client Profile and Environment Variables
Remote client commands SHALL resolve target server and credentials in order: (1) CLI flags (`--addr`, `--token`, `--profile`), (2) client env vars (`SNOWY_ADDR`, `SNOWY_TOKEN`, `SNOWY_PROFILE`, plus `SNOWY_ACCESS_KEY_ID` / `SNOWY_SECRET_ACCESS_KEY` or `AWS_*` fallbacks for `snowy s3`), (3) active profile in `~/.config/snowy/profiles.yaml` (`XDG_CONFIG_HOME` aware).

#### Scenario: Server and client env vars coexist in one shell without collision
- **WHEN** a shell exports both `SNOWY_SERVER_LISTEN=127.0.0.1:9000` and `SNOWY_ADDR=http://127.0.0.1:9000`
- **THEN** `snowy serve` reads only `SNOWY_SERVER_*` and `snowy status` reads only `SNOWY_ADDR` / `SNOWY_TOKEN` / `SNOWY_PROFILE`

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional arguments MUST identify the target resource (`<user>`, `<bucket>`, `<key>`), while flags supply attributes and modifiers. Control-Plane and session commands SHALL be: `serve`, `restore <snapshot>`, `init`, `login`, `logout`, `whoami`, `status`, `version`, `completion`, and `user`, `bucket` (+ `scan`, `grant`, `ungrant`, `grants`), `key`, `token`, `backup` (`list|create|download|delete`), and `profile` (`list|get|use|delete`) using `list|get|create|update|delete`.

#### Scenario: Resource updates use uniform positional subject and attribute flags
- **WHEN** an admin changes user `alice`'s role and deletes S3 key `SNOWYABC123`
- **THEN** the admin runs `snowy user update alice --role admin` and `snowy key delete SNOWYABC123 -y` rather than bespoke verb subcommands

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
The `snowy` CLI SHALL group all S3 data-plane operations under `snowy s3`—`snowy s3 ls [s3://<bucket>[/<prefix>]]`, `snowy s3 cp` (local↔S3, `-` stream, S3→S3 `CopyObject`), `snowy s3 stat`, `snowy s3 rm`, and `snowy s3 presign`—using explicit `s3://<bucket>/<key>` URIs with no stateful active-bucket mode, and providing dynamic shell tab-completion for bucket names and key prefixes.

#### Scenario: Uploading and presigning an object via snowy s3
- **WHEN** an operator runs `snowy s3 cp ./guide.pdf s3://docs/guide.pdf` followed by `snowy s3 presign s3://docs/guide.pdf --ttl 15m`
- **THEN** `snowy` streams `./guide.pdf` to `docs/guide.pdf` and prints a valid SigV4 presigned URL to stdout

### Requirement: Deterministic Table Columns and Explicit Structured Output
Output format SHALL always default to `table` (`text/tabwriter`, no ASCII borders; ANSI stripped when `!isatty` or `NO_COLOR` is set)—including when stdout is piped—switching to `json` or `yaml` only via `-o json|yaml` or `SNOWY_OUTPUT` (supported on `list`, `get`, and mutations). `list` tables MUST place primary identifier first (`NAME`/`ACCESS_KEY`), state/kind second, IEC byte counts (`MiB`/`GiB`, `-` when unset) in the middle, and UTC `RFC3339` `CREATED` last.

#### Scenario: Piped list stays grep-friendly while empty list keeps stdout clean
- **WHEN** `snowy bucket list | grep backups` runs on a populated server and `snowy bucket list` runs on an empty server
- **THEN** the piped output remains plain tab-aligned `table` lines (not auto-JSON), and an empty `table` list writes `No buckets found.` to stderr with empty stdout (`-o json` emits `[]` on stdout)

### Requirement: Prompt versus Destructive Flag Separation
`-y`/`--yes` SHALL strictly answer confirmation prompts (written to stderr; non-TTY without `-y` exits non-zero), whereas `--force` SHALL strictly enable destructive overrides (such as `bucket delete --force` purging a non-empty bucket). S3 SDK errors MUST be formatted as single-sentence messages without reading `~/.aws/*` or IMDS.

#### Scenario: Non-TTY delete without -y fails immediately without hanging
- **WHEN** a non-interactive script runs `snowy bucket delete logs` without `-y`
- **THEN** `snowy` writes an error naming `-y` to stderr and exits non-zero without reading stdin
