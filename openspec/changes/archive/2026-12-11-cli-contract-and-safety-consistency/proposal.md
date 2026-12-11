# Proposal

## Why

A comprehensive pre-v1.0 CLI consistency audit of SnowyS3 (currently v0.10.0) uncovered critical correctness bugs, data/security footguns, broken `-o yaml` serialization, inconsistent JSON/`-q` output contracts, missing server fields in table output, and command-tree naming collisions. Fixing these before v1.0.0 locks in a clean, predictable, script-safe CLI contract without carrying legacy inconsistencies into v1.0.

## What Changes

- **Correctness & Safety Fixes**
  - Print the minted Bearer `TOKEN` in default `table` output on `snowy login --no-save` and `snowy init --no-save` so freshly minted tokens are never permanently lost.
  - Stop binding `--token` on `snowy init` and `snowy login` (and clear `cfg.Token` before `POST /bootstrap`); honor `--save-tls` even when `snowy login` short-circuits via `/whoami`.
  - Switch `snowy bucket public-access-block set` to read-modify-write (`GET` → merge changed flags → `PUT`) when partial flags are provided without `--all` so unspecified protections are never silently reset to `false`.
  - Guard `snowy bucket lock enable` against wiping an existing `default_retention` on already-locked buckets, and add `snowy bucket lock clear-default <bucket>`.
  - Fix `snowy s3` credential precedence so ambient `AWS_*` environment variables act as a fallback after configured profiles (`flags > SNOWY_* > explicit --profile > active profile > AWS_*`).
  - Bind `--otel-headers-file` on `snowy serve` and unify all 6 secret flags onto `resolveOptionalSecretFlag` (1:1 `--*-file`/`*_FILE` symmetry, mutual-exclusion, empty-file validation).
  - Align `snowy restore` default `--audit-level` to `off` (matching `snowy encryption rotate --offline`) unless `--audit-log-path`/`--audit-stdout`/`SNOWY_SERVER_AUDIT_LEVEL` is set, reject combining explicit `-o json|yaml` with audit-to-stdout rather than silently dropping summaries, and honor `SNOWY_SERVER_AUDIT_LOG_*` rotation/mode/PII settings in offline audit dispatchers.
  - Fix `snowy bucket encryption disable` to verify authentication before prompting `ConfirmDestructive`, and parameterize `ResolveClientConfig` for `bucket lifecycle get` (`xml` format) instead of shadowing persistent `-o/--output` and bypassing `FlagSet.Changed`.
  - Sanitize control characters and ANSI escape sequences unconditionally on data cells in `WriteTable` (closing raw TTY ANSI passthrough) and sanitize remote webhook URLs/errors.
- **Pre-1.0 Command Tree, Flag & Guardrail Harmonization**
  - **BREAKING:** Split `snowy bucket scan <bucket>` into `snowy bucket scan run <bucket>` and `snowy bucket scan status <bucket> <run-id>` so buckets named `status` are no longer shadowed.
  - **BREAKING:** Rename `snowy bucket vectors` to singular `snowy bucket vector` (retaining `vectors` as an alias) and allow optional positional `[index]` on `snowy bucket vector index create <bucket> [index]`.
  - **BREAKING:** Standardize optional field clearing on `--clear-<field>` flags across `bucket update`, `key update`, `token update`, `profile update`, and `webhook update`.
  - **BREAKING:** Require TTY confirmation or `-y/--yes` on `snowy bucket vector delete`, `snowy s3 tag rm`, `snowy s3 rm --version-id --bypass-governance`, and irreversible `COMPLIANCE` WORM lock mutations (`bucket lock set-default --mode COMPLIANCE`, `s3 lock set-retention --mode COMPLIANCE`).
- **Output Completeness, Formatting, `-q`, JSON/YAML & Error Contracts**
  - Add matching `yaml:` struct tags on `restore.Summary` and `internal/lifecycle` types and align `CORSRule` JSON/YAML key casing.
  - Decode and render all 5 persisted HTTP headers (`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`) in `snowy s3 stat` across `table`, `json`, and `yaml`.
  - **BREAKING:** Align `snowy key` with `snowy token`: default `key list` to caller's own keys (adding `--all` alongside `--user`, plus a `USER` column when multi-user and `LAST_USED`/`UPDATED` fields) and support lookup by unambiguous key name or `access_key_id` on `key get`/`update`/`delete`.
  - Surface dropped server fields in table views (`bucket scan` progress/error/disk files/updated/prune, `bucket get` `CORS_RULES`, `bucket vector` dynamic `--return-*` columns/`VERSION_ID`/`CONTENT_HASH`, `status` `AUDIT_ENABLED`/`LARAVEL_VERSION`, `restore` KV table + `RUN_ID`, `user get` `DISABLED_AT`, `bucket grant set` `UPDATED`, `webhook deliveries` `CREATED`, `s3 cp`/`mv` `ETag`/`VersionID`/`Bytes`, `s3 ls` checksum fields in JSON).
  - Standardize human booleans (`true`/`false`), empty cells (`-`, including `s3 ls` `PRE` rows and `FormatTimestamp`), column labels, and delete confirmation messages.
  - **BREAKING:** Enforce a single canonical `-q/--quiet` contract (`list` → 1 ID/line; `create` → created ID/token; `get` → primary value/ID; `update`/`set`/`delete` → silent), fixing `s3 lock get -q`, `webhook create -q`, and `user update -q`.
  - Emit concise transfer lines/summary on `snowy s3 cp`/`mv` (to stderr when `dst` is `-`, suppressed by `-q`) and status output on `snowy healthcheck` unless `-q`.
  - **BREAKING:** Harmonize `-o json` schemas: uniform `{"deleted": true, ...}` across all delete commands, unified `login -o json` shape (`status`, `user`, `profile`, `addr`, plus `token`/`token_info` on fresh login), and uniform `{"items": [...], "next_cursor": ...}` envelope whenever `--limit`/`--cursor` pagination is active.
  - Emit structured YAML error envelopes on stderr for `-o yaml`, fix `ExitGeneral (1)` → `ExitUsage (2)` validation misclassifications (`s3 cp`/`mv`, `--sse-c-key-file`, offline partial rotate), deduplicate 422 validation errors in `error.message`, surface `run_id` and `s3_code` in `error.details`, map S3 auth errors to `"unauthorized"`, and eliminate dual-stream JSON/corrupted YAML stderr on logical failures.
- **Docs & Contract Guardrail Tests**
  - Document the 5 missing `serve` flags (`--access-log` + OTel) and 5 offline rotate flags in `site/content/docs/reference/configuration.md`, update `site/content/docs/reference/cli.md`, update stale `snowy rotate-key` OpenSpec references, and add automated CLI contract tests.

## Capabilities

### New Capabilities
- *(none)*

### Modified Capabilities
- `cli-and-config`: Update command grammar (`bucket scan run`, `bucket vector`, `--clear-*`, `--otel-headers-file`), credential precedence, partial-update PAB & lock safety, destructive `-y` guardrails, canonical `-q`/`table`/`json`/`yaml` output & error schemas, and stale `snowy rotate-key` scenarios.
- `auth-s3-credentials`: Support resolving S3 credentials by `access_key_id` or per-user key `name` on Control-Plane key endpoints, include owner `username` on key responses, and align default `GET /snowy/api/v1/keys` scoping with `tokens` (`?user=` / `?all=true`).
- `control-plane-and-observability`: Update stale `snowy rotate-key` reference in webhook/rotation scenario to `snowy encryption rotate --offline`.

## Impact

- **CLI (`internal/cli/`):** `cli.go`, `config.go`, `profiles.go`, `s3_client.go`, `output.go`, `errors.go`, `client.go`, and command files (`cmd_auth.go`, `cmd_buckets.go`, `cmd_bucket_lock.go`, `cmd_bucket_public_access_block.go`, `cmd_bucket_encryption.go`, `cmd_bucket_versioning_lifecycle.go`, `cmd_bucket_vectors.go`, `cmd_encryption.go`, `cmd_rotate_key.go`, `cmd_healthcheck.go`, `cmd_keys_tokens.go`, `cmd_users.go`, `cmd_webhooks.go`, `cmd_backups_profiles.go`, `cmd_s3.go`, `cmd_s3_transfer.go`, `cmd_s3_tag.go`, `cmd_s3_lock.go`, `cmd_s3_sse.go`).
- **Control Plane / Domain Types:** `actions/keys.go`, `handlers/keys/keys.go`, `models/s3_credential.go`, `internal/restore/restore.go`, `internal/lifecycle/types.go`, `internal/storage/cors.go`.
- **Docs & Tests:** `site/content/docs/reference/{configuration,cli}.md`, `internal/cli/*_test.go`, `tests/cli/`, `tests/feature/`.
