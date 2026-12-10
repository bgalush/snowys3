# Design — Phase 6: CLI v1 Ergonomics (`v1-cli-ergonomics`)

## Context

Phases 0–5 stabilized SnowyS3's storage internals, SQLite durability baseline, Control-Plane REST v1 API (including bucket-config endpoints for versioning, lifecycle, Object Lock, and encryption plus `GET /auth/tokens/{token}`), observability, and security defaults. Phase 6 aligns the `snowy` CLI (`internal/cli/`) with those v1 APIs and locks a clean pre-v1 command, flag, output, completion, and exit-code contract.

## Goals / Non-Goals

### Goals
- Group top-level commands in `snowy --help` via Cobra `AddGroup`.
- Unify every `snowy bucket` subcommand onto Control-Plane Bearer auth and fold `snowy rotate-key` into `snowy encryption rotate --offline`.
- Achieve verb, flag, and alias symmetry across all resource commands while keeping `snowy s3` focused on its 8 verbs.
- Provide uniform `-o/--output` (`table|json|yaml`), `-q/--quiet`, structured exit codes (`0`–`5`), JSON stderr error envelopes under `-o json`, practical `Long`/`Example` help text, and rich dynamic/enum shell completions.
- Eliminate dead code, duplicate formatters, and all `gocognit > 35` hotspots in `internal/cli/`.

### Non-Goals
- Do not add `sync`, `du`, or rclone-like verbs to `snowy s3`.
- Do not introduce a `server.yaml` file or weaken the host vs. client separation on `snowy serve` and `snowy restore`.
- Do not alter server HTTP API routes or schemas (already finalized in Phase 3).

## Decisions

### 1. Cobra Command Grouping & Flag Persistence
- Register 5 Cobra groups on root (`server`, `auth`, `control`, `s3`, `utilities`) and assign Cobra's built-in `help` command to `utilities` via `SetHelpCommandGroupID("utilities")`.
- Do NOT put `--addr`/`--token`/`--profile`/`-o` on `root.PersistentFlags()` so host-only `serve` and `completion` never advertise client flags.
- Bind `clientFlagValues` (including `-o/--output` and `-q/--quiet`) via `PersistentFlags()` on parent Control-Plane commands (`bucket`, `user`, `key`, `token`, `backup`, `webhook`) and locally on standalone Control-Plane commands (`init`, `login`, `logout`, `whoami`, `status`, `encryption rotate`).
- Bind `s3FlagValues` (adding `--session-token` and `-q/--quiet`) via `PersistentFlags()` on `s3`.
- Bind `-o/--output` and `-q/--quiet` via `PersistentFlags()` on `profile` and locally on `version`, `restore`, `healthcheck`, and `audit hash`.

### 2. Unified `snowy encryption rotate` (Online + `--offline`)
- `snowy encryption rotate` defaults to online Control-Plane rotation (`POST /snowy/api/v1/encryption/rotate`).
- Passing `--offline` switches to local SQLite rotation using `--data-dir`, `--db-dir`, `--master-key{,-file}`, `--previous-master-keys{,-file}`, `--dry-run`, `--log-level`, `--log-format`, `--audit-level`, `--audit-log-path`, `--audit-stdout`, `-o/--output`, and `-q/--quiet`.
- Unused directory flags (`--cas-dir`, `--buckets-dir`, `--backup-dir`) are removed.
- Strict mutual-exclusion validation rejects online client flags when `--offline` is set and rejects offline-only flags when `--offline` is omitted (returning `ExitUsage`).

### 3. 100% Control-Plane Bearer Auth on `snowy bucket`
- `bucket versioning get|enable|suspend` -> `GET|PUT /snowy/api/v1/buckets/{bucket}/versioning`.
- `bucket lifecycle get|set|delete|run` -> `GET|PUT|DELETE /snowy/api/v1/buckets/{bucket}/lifecycle` and `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run`.
  - `bucket lifecycle set -f <path|->` accepts both Control-Plane JSON (`{"rules":[...]}`) and S3 Lifecycle XML (`<LifecycleConfiguration>...`), auto-detecting XML by leading `<` and parsing via `s3.ParseLifecycleConfigurationXML` before posting canonical JSON to the Control Plane.
  - `bucket lifecycle get` supports `-o table|json|yaml` plus `-o xml` (rendered via `s3.MarshalLifecycleConfigurationXML`).
- `bucket lock get|enable|set-default` -> `GET|PUT /snowy/api/v1/buckets/{bucket}/lock`.
- `bucket encryption get|enable|disable` (aliases `delete`, `rm`) -> `GET|PUT|DELETE /snowy/api/v1/buckets/{bucket}/encryption`.
- `bucket grant list|set|delete` (alias `rm`, `-y/--yes` confirmation) -> `GET /grants`, `PUT|DELETE /grants/{user}`.
- `bucket scan status <bucket> <run-id>` -> `GET /snowy/api/v1/buckets/{bucket}/scan/{run_id}` (with optional `--wait`).

### 4. Structured Exit Codes & JSON Error Envelope
- Define typed CLI error wrappers in `internal/cli/errors.go`:
  - `ExitOK = 0`
  - `ExitGeneral = 1` (`runtime_error` — network, IO, HTTP 5xx, unexpected failures)
  - `ExitUsage = 2` (`invalid_argument` / `validation_error` — Cobra arg/flag errors, client validation, non-TTY missing `-y`, HTTP 400/422, S3 400)
  - `ExitAuth = 3` (`unauthorized` / `forbidden` — missing token/S3 credentials, HTTP 401/403, S3 401/403)
  - `ExitNotFound = 4` (`not_found` — missing profile/snapshot/resource, HTTP 404, S3 404)
  - `ExitConflict = 5` (`conflict` / `precondition_failed` — duplicate profile/resource, DB lock held, HTTP 409/412, S3 409/412)
- Preserve S3 HTTP status and error code inside `s3CLIError` (returned by `formatS3ErrorValue`) while keeping `Error()` as a single clean sentence.
- In `ExecuteContext`, detect JSON output mode via the executed command's `-o/--output` flag, argv scan fallback (for pre-execution parse errors), or `SNOWY_OUTPUT=json`, and write `{"error":{"code":...,"status":...,"message":...,"errors":...}}` to stderr instead of plain `Error: ...`.

### 5. Uniform Output & Quiet Mode (`-q/--quiet`)
- All tables route through `WriteTable` / `WriteKeyValueTable` / `WriteEmptyList` in `internal/cli/output.go`.
- `s3 stat` table keys normalize to `UPPER_SNAKE_CASE` (`BUCKET`, `KEY`, `VERSION_ID`, `SIZE`, `ETAG`, `CONTENT_TYPE`, `LAST_MODIFIED`, `EXPIRATION`, `WEBSITE_REDIRECT_LOCATION`, `CHECKSUM_ALGORITHM`, `CHECKSUM_TYPE`, `CHECKSUM_VALUE`, `PARTS_COUNT`, `TAG_COUNT`, `OBJECT_LOCK_MODE`, `OBJECT_LOCK_RETAIN_UNTIL`, `OBJECT_LOCK_LEGAL_HOLD`, `SSE_ALGORITHM`, `SSE_CUSTOMER_ALGORITHM`, `SSE_CUSTOMER_KEY_MD5`, `METADATA_<KEY>`).
- `bucket notification get` uses `WriteEmptyList` (stderr) when empty in `table` mode.
- `-q/--quiet`:
  - Suppresses confirmation chatter (`Deleted ...`, `Logged out.`, `Switched active profile...`, `Saved S3 credentials...`), empty-list stderr notices, `s3 cp|mv|rm` progress lines, and `restore` human summary.
  - On `version`, prints bare `<version>`.
  - On `list` commands in `table` mode, prints one primary identifier per line without headers.
  - On `-o json|yaml`, keeps stdout structured data intact while suppressing stderr chatter.

### 6. Profile Safety & Aligned Flags
- `profile create <name>` fails with `ExitConflict` if `<name>` exists; `profile update <name>` fails with `ExitNotFound` if `<name>` does not exist.
- Both `profile create|update` and `s3` use `--access-key`, `--secret-key`, and `--session-token`.
- `profile update` adds `--clear-addr`, `--clear-token`, `--clear-access-key`, `--clear-secret-key`, `--clear-session-token`, and `--clear-ca-cert`.
- `init` and `login` preserve existing profile `ca_cert`/`insecure` fields and do NOT persist one-off `--ca-cert`/`--insecure` flags unless `--save-tls` is explicitly passed.

### 7. Dynamic & Enum Shell Completions
- `internal/cli/complete.go` implements timeout-bounded (`1s`) silent completions:
  - Local: profile names from `profiles.yaml` for `profile get|use|update|delete` and `--profile`.
  - Control-Plane: buckets, users, keys, tokens, webhooks, and backups using resolved client credentials (returning `ShellCompDirectiveNoFileComp` silently on missing creds or network errors).
  - Enum flag completions registered for `-o/--output`, `--profile`, `--type`, `--default-bucket-type`, `--access`, `--kind`, `--role`, `--method`, `--log-level`, `--log-format`, `--audit-level`, `--audit-mode`, `--audit-redact-pii`, `--permissions`, `--probe`, `--redirect-all-protocol`, plus existing S3/lock/SSE enums.

### 8. Complexity Refactors
- Decompose `newRestoreCmd` (40 -> `<= 25`), `runOfflineRotateKey` (45 -> `<= 25`), and `runS3Transfer` (36 -> `<= 25`) into cohesive helper functions so `golangci-lint -c .golangci-complexity.yml ./internal/cli/...` passes with 0 warnings.
