# Proposal

## Why

SnowyS3's pre-v1 CLI accumulated organic command and flag asymmetries across earlier phases—including a flat 20-command root help output with zero `Long`/`Example` guidance, a split between top-level `snowy rotate-key` and `snowy encryption rotate`, flat `bucket grants|grant|ungrant` alongside nested `bucket` subresources, mixed S3 SigV4 vs. Control-Plane Bearer authentication across `snowy bucket` subcommands, inconsistent output/quiet handling, binary `0`/`1` exit codes, and sparse tab completion. Normalizing the CLI contract before `v1.0.0` ensures operators and developers get a calm, predictable, Vault-grade interface with a single auth model per command plane and machine-friendly automation guarantees.

## What Changes

- **Root Help Groups**: Organize top-level Cobra commands into five groups (`Server & Maintenance`, `Auth & Profiles`, `Control Plane`, `S3 Data Plane`, `Utilities`).
- **BREAKING — Unified Command Tree & Verb Symmetry**:
  - Fold top-level `snowy rotate-key` (and drop its 3 unused `--cas-dir`/`--buckets-dir`/`--backup-dir` flags) into `snowy encryption rotate --offline`, enforcing strict mutual exclusion between online Control-Plane flags and `--offline` local flags.
  - Replace flat `snowy bucket grants`, `snowy bucket grant`, and `snowy bucket ungrant` with nested `snowy bucket grant list <bucket>`, `snowy bucket grant set <bucket> <user>`, and `snowy bucket grant delete <bucket> <user>` (aliased `rm`, guarded by `-y/--yes`).
  - Switch `snowy bucket versioning`, `snowy bucket lifecycle`, `snowy bucket lock`, and `snowy bucket encryption` from S3 SigV4 to the Phase 3 Control-Plane Bearer REST endpoints (`/snowy/api/v1/buckets/{bucket}/{versioning,lifecycle,lock,encryption}`), unifying all of `snowy bucket` on Control-Plane Bearer auth while keeping `snowy s3` on S3 SigV4.
  - Rename `snowy bucket encryption delete` to `snowy bucket encryption disable` (aliased `delete`, `rm`).
  - Split `snowy profile create <name>` (fails on existing) from `snowy profile update <name>` (fails on missing, adds `--clear-*` flags).
  - Add `snowy token get <token>` and `snowy bucket scan status <bucket> <run-id>`.
  - Add uniform `rm` aliases on all `delete` subcommands and `delete` aliases on `s3 rm` and `s3 tag rm`, while keeping `snowy s3` strictly scoped to its 8 verbs (`ls`, `cp`, `mv`, `stat`, `rm`, `tag`, `lock`, `presign`).
- **BREAKING — Flag & Profile Hygiene**:
  - Bind Control-Plane client flags persistently on parent resource commands instead of repeating local bindings across leaf subcommands.
  - Align S3 credential flags across `s3` and `profile` (`--access-key`, `--secret-key`, `--session-token`; replaces `--access-key-id` and `--secret-access-key` on `profile`).
  - Add consistent `-f, --file` shorthand across `bucket lifecycle set`, `bucket website set`, and `bucket notification set`.
  - Add consistent `--enabled` / `--disabled` booleans across `webhook` and `user update`.
  - Fix `init` and `login` (`saveSessionProfile`) so one-off `--insecure` or `--ca-cert` flags do not silently persist into `profiles.yaml` unless `--save-tls` is passed (preserving any TLS settings already stored in the profile).
  - Remove dead `ResolveProfileForS3` and duplicate `cmd_s3.go` IEC/YAML helpers; refactor remaining CLI cognitive complexity hotspots (`newRestoreCmd`, `runOfflineRotateKey`, `runS3Transfer`) to `<= 35`.
- **BREAKING — Uniform Output, Quiet Mode, Exit Codes, JSON Errors, Help Text & Completions**:
  - Author concise, practical `Long:` and `Example:` blocks on every command and normalize `Use:` strings (removing embedded flags, fixing `completion <bash|zsh|fish>`, unifying `s3://<bucket>[/<prefix>]` and `<placeholder>` syntax).
  - Support `-o/--output` (`table|json|yaml`, respecting `SNOWY_OUTPUT`) and `-q/--quiet` uniformly on every output-producing command including `s3 cp|mv|rm|presign`, `version`, `restore`, `healthcheck`, and `audit hash` (dropping `audit hash --json` and `text` format).
  - Unify table rendering onto `WriteTable` / `WriteKeyValueTable` / `WriteEmptyList` (normalizing `s3 stat` table keys to `UPPER_SNAKE_CASE` and routing empty `bucket notification get` table notice to stderr).
  - Return structured exit codes (`0` ok, `1` general/runtime/5xx, `2` usage/validation/400/422, `3` auth/forbidden/401/403, `4` not-found/404, `5` conflict/precondition/409/412) and emit structured JSON error envelopes (`{"error": {"code", "status", "message", "errors"}}`) to stderr when `-o json` or `SNOWY_OUTPUT=json` is active.
  - Add dynamic `ValidArgsFunction` completions for profiles, buckets, users, keys, tokens, webhooks, and backups, plus `RegisterFlagCompletionFunc` for all enum flags.

## Capabilities

### New Capabilities

(None — all behavior belongs to existing capabilities.)

### Modified Capabilities

- `cli-and-config`: Update command boundary, grouped help tree, unified Control-Plane bucket subcommands, `encryption rotate --offline`, `bucket grant`, `bucket scan status`, `token get`, `profile create`/`update`, aligned flags, uniform `-o`/`-q`, structured exit codes, JSON error envelope, and shell completions.
- `auth-s3-credentials`: Update offline key rotation command reference from `snowy rotate-key` to `snowy encryption rotate --offline`.
- `control-plane-and-observability`: Update offline key rotation audit reference from `snowy rotate-key` to `snowy encryption rotate --offline`.
- `storage-quotas-and-integrity`: Update layout version check reference from `snowy rotate-key` to `snowy encryption rotate --offline`.

## Impact

- `internal/cli/` — Command tree, persistent flags, Control-Plane bucket subcommands, offline rotation integration, error classification & JSON envelope, output/quiet helpers, dynamic completions, `Long`/`Example` help text, complexity refactors, and unit tests.
- `tests/cli/` — `resolveWorkArgs` path allowlists and all `.txtar` end-to-end test scripts.
- `site/content/docs/` — `cli-reference.md` and CLI command snippets across documentation pages.
- `openspec/specs/` — Canonical specification updates for `cli-and-config`, `auth-s3-credentials`, `control-plane-and-observability`, and `storage-quotas-and-integrity`.
