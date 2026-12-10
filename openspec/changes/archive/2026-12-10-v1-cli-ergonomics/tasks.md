# Tasks — Phase 6 (`v1-cli-ergonomics`)

## 1. Root Help Groups, Command Tree & Auth Unification
- [x] 1.1 Add Cobra root help groups (`Server & Maintenance`, `Auth & Profiles`, `Control Plane`, `S3 Data Plane`, `Utilities`) in `internal/cli/cli.go`.
- [x] 1.2 Fold `snowy rotate-key` into `snowy encryption rotate --offline`, drop unused `--cas-dir`/`--buckets-dir`/`--backup-dir` flags, enforce mutual exclusion between online and `--offline` flags, and remove top-level `rotate-key`.
- [x] 1.3 Replace flat `bucket grants`/`grant`/`ungrant` with nested `snowy bucket grant list|set|delete` (`rm` alias, `-y/--yes` confirmation).
- [x] 1.4 Switch `snowy bucket versioning`, `bucket lifecycle`, `bucket lock`, and `bucket encryption` to Phase 3 Control-Plane Bearer endpoints; rename `bucket encryption delete` to `disable` (aliased `delete`, `rm`).
- [x] 1.5 Add `snowy profile create <name>`, decouple `profile update <name>` with `--clear-*` flags, add `snowy token get <token>`, and add `snowy bucket scan status <bucket> <run-id>`.
- [x] 1.6 Add consistent `rm` aliases on all `delete` subcommands and `delete` aliases on `s3 rm` and `s3 tag rm`.

## 2. Flags, Profiles & Code Hygiene
- [x] 2.1 Bind Control-Plane client flags (`--addr`, `--token`, `--profile`, `--ca-cert`, `--insecure`, `-o`, `-q`) persistently on parent Control-Plane commands (`bucket`, `user`, `key`, `token`, `backup`, `webhook`) and `-o`/`-q` persistently on `profile`.
- [x] 2.2 Align S3 credential flags across `s3` and `profile` (`--access-key`, `--secret-key`, `--session-token`), add `-f/--file` shorthand on `bucket website set` and `bucket notification set`, and add `--enabled`/`--disabled` symmetry on `user update`.
- [x] 2.3 Fix `saveSessionProfile` in `cmd_auth.go` so one-off `--insecure`/`--ca-cert` flags do not silently overwrite `profiles.yaml` unless `--save-tls` is explicitly set.
- [x] 2.4 Delete dead `ResolveProfileForS3` (`profiles.go`) and duplicate IEC/YAML helpers (`cmd_s3.go`), routing all structured/table formatting through `output.go`.
- [x] 2.5 Refactor `newRestoreCmd`, `runOfflineRotateKey`, and `runS3Transfer` so `internal/cli/` has zero `gocognit > 35` warnings.

## 3. Output, Quiet Mode, Exit Codes, Help Text & Completions
- [x] 3.1 Implement structured exit codes (`0`–`5`) and `-o json` / `SNOWY_OUTPUT=json` stderr JSON error envelope in `internal/cli/errors.go` and `ExecuteContext`.
- [x] 3.2 Support uniform `-o/--output` (`table|json|yaml`, honoring `SNOWY_OUTPUT`) and `-q/--quiet` across all output-producing commands (`version`, `restore`, `healthcheck`, `audit hash`, `s3 cp|mv|rm|presign`, Control-Plane, and `profile`), fixing `s3 stat` `UPPER_SNAKE_CASE` keys and `bucket notification get` stderr empty notice.
- [x] 3.3 Author crisp `Long:` and `Example:` help text on every command and normalize all `Use:` strings.
- [x] 3.4 Add `ValidArgsFunction` completions for profiles, buckets, users, keys, tokens, webhooks, and backups, plus `RegisterFlagCompletionFunc` for all enum flags.

## 4. Tests, Documentation & OpenSpec Finalization
- [x] 4.1 Update `tests/cli/cli_test.go` (`resolveWorkArgs`), all `.txtar` scripts, and `internal/cli/*_test.go` with comprehensive coverage for v1 commands, exit codes, JSON errors, completions, `-o`, and `-q`.
- [x] 4.2 Update `site/content/docs/cli-reference.md` and CLI snippets across `site/content/docs/`.
- [x] 4.3 Sync delta specs into canonical `openspec/specs/` and archive `v1-cli-ergonomics` cleanly.
- [x] 4.4 Run all verification gates (`fmt:check`, `go vet`, `golangci-lint`, complexity lint, `openspec validate --all --strict`, targeted `-race` tests, full `go test -p 2 ./...`, `mise run build`, `mise run docs:build`).
