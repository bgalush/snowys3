# Proposal

## Why

The CLI audit revealed high-impact shell completion bugs (including `--audit-redact-pii` suggesting invalid `"mask"`, four unfiltered enum completers, S3 leaf-object `NoSpace` glitches, unbounded pagination timeouts, and pervasive local-file fallback spam), ungrouped help walls (`bucket` 15 commands; `serve` 71 flags), and missed interactive ergonomics (silent progress on long operations, missing actionable hints on auth/profile errors). Addressing these makes day-to-day SnowyS3 CLI usage fast, discoverable, and pleasant across bash, zsh, fish, and PowerShell.

## What Changes

- **Shell Completions Overhaul**
  - Fix `serve --audit-redact-pii` completion to emit `none`, `hmac`, `omit` (removing invalid `"mask"`).
  - Replace all four unfiltered enum completers (`--mode`, `--status`/`--lock-legal-hold`, `--sse`, `--checksum-algorithm`) with `completeEnum(...)`.
  - Fix S3 object completion: emit `NoSpace` only when matches end in `/`, sanitize `\t`/`\n`/`\r`, deduplicate folder markers between `CommonPrefixes` and `Contents`, and fix `completeS3OrLocal` arg-1 logic (require `s3://` when `args[0]` is local; suggest `s3://`).
  - Fix `completeTokens` to honor `--user`, switch `bucket grant delete` arg 1 to query `/buckets/{bucket}/grants`, filter `bucket scan` completions to `filetree` buckets, and suppress `bucket vector index` arg-1 completion when `--index` is already set.
  - Replace unbounded `listAllPages` with single bounded page fetches (`limit=100`–`200`) across Control-Plane completers.
  - Add missing dynamic & flag completions: `bucket notification set --event` (all 14 `s3:*` patterns), `bucket vector get|delete` `[key...]` and `--key`, `s3 * --version-id` (via `ListObjectVersions`), `s3 tag set` key prefixes, and `key --grants`.
  - Register `MarkFlagDirname` on all 14 `--*-dir` flags, `MarkFlagFilename` on typed file flags, and `cobra.NoFileCompletions` on all `NoArgs`/`create` commands and non-path flags.
  - Add `value\tdescription` hints across all dynamic and enum completers (profiles, keys, tokens, buckets, users, backups, vector indexes, S3 objects, versions).
  - Enhance `snowy completion`: add `powershell`, `--no-descriptions`, arg-1+ `NoFileComp`, and align zsh install guidance between `--help` and `site/content/docs/reference/cli.md`.
- **Help-Text & Command Organization Polish**
  - Group `snowy bucket` subcommands into logical Cobra command groups (`Bucket Management`, `Bucket Policies & Features`) and organize `snowy serve`'s 71 flags into logical sections in `--help`.
  - Add `ls` alias across all Control-Plane `list` commands, `list` alias on `s3 ls`, `head` alias on `s3 stat`, and `pab` alias on `bucket public-access-block`.
  - Fix 1-space command/description collisions, remove redundant `(defaults to 'default') (default "default")` on vector `--index`, cap `Short` descriptions at ≤60 chars, standardize `get` verbs on `"Show ..."`, remove raw `/snowy/api/v1/...` paths from `Long`, rename misleading `<token>`/`<key>` placeholders to `<token-id>`/`<access-key-id>`, unify shared-flag wording (`--addr`, `--profile`, `--ca-cert`), and adopt Cobra flag constraint annotations (`MarkFlagRequired`, `MarkFlagsMutuallyExclusive`, updating `isCobraUsageError`).
- **Live TTY Progress & Actionable UX**
  - Render stderr-only live TTY progress (suppressed on non-TTY / `-q` / `-o json|yaml`) during `bucket scan` polling (`run.Phase`/`run.Progress`), `s3 cp`/`mv` & `backup download` transfers, `bucket vector put -f` batches, and `login` device-flow expiry countdown (`startResp.ExpiresIn`).
  - Add actionable error hints (HTTP 401 appends `Run 'snowy login' to re-authenticate` with active profile/addr; missing profile names suggest closest match via Levenshtein distance), include active `PROFILE` and `ADDR` in `snowy whoami` table output, standardize unauthenticated/unconfigured error phrasing across `client.go` and `s3_client.go`, and extend the hardcoded 30s Control-Plane HTTP timeout for long sync RPCs (`backup create`, online `encryption rotate`).
- **Automated Completion & Help Guardrails**
  - Add exact enum-completion-vs-parser contract tests, shell completion syntax checks (`bash -n`/`zsh -n`/`fish -n`), and `Example` command-tree validation tests.

## Capabilities

### New Capabilities
- *(none)*

### Modified Capabilities
- `cli-and-config`: Expand shell completion requirements (dynamic completers, descriptions, bounded paging, `powershell`, directory/file/no-file directives), add grouped help/aliases (`ls`, `list`, `head`, `pab`) and Cobra constraint metadata, and define stderr-only TTY progress and actionable error-hint ergonomics.

## Impact

- **CLI (`internal/cli/`):** `complete.go`, `cmd_s3_complete.go`, `cli.go`, `config.go`, `profiles.go`, `client.go`, `s3_client.go`, `errors.go`, `output.go`, and command definitions (`cmd_auth.go`, `cmd_buckets.go`, `cmd_bucket_*.go`, `cmd_keys_tokens.go`, `cmd_users.go`, `cmd_webhooks.go`, `cmd_backups_profiles.go`, `cmd_s3*.go`).
- **Docs & Tests:** `site/content/docs/reference/cli.md`, `internal/cli/v1_ergonomics_test.go`, `internal/cli/cli_test.go`, `internal/cli/s3_test.go`.
