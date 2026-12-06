# Design

## Context

See `proposal.md` for motivation. Currently `cmd/snowy/main.go` owns the Cobra command tree directly and exits via `os.Exit(1)`, `packaging/generate-completions.sh` depends on `snowy completion` which does not yet exist, and `.github/workflows/ci.yml` lacks the Tigris S3 compatibility ratchet.

## Goals / Non-Goals

**Goals:**
- Refactor Cobra command construction into `internal/cli` with a testable `Execute(args, in, out, errOut) int` entrypoint so `tests/cli/` (`rogpeppe/go-internal/testscript`) can execute under `-race` with isolated `HOME`/`XDG_CONFIG_HOME`.
- Freeze the complete `SNOWY_SERVER_*` / `*_FILE` server config catalog, `profiles.yaml` schema, `snowy s3` flags (`mv`, stdin `-` streaming, IMDS/AWS file isolation), and structured output formats.
- Wire both public S3 conformance gates (Tigris S3 compatibility ratchet on PRs + Ceph `s3-tests` scheduled/pre-release with documented exclusions) and full fuzz target coverage.

**Non-Goals:**
- Implementing interactive TUI dashboards or reading `~/.aws/*` shared config files.

## Decisions

1. **Testable `internal/cli` Package Boundary:** Keep `cmd/snowy/main.go` as a minimal wrapper calling `os.Exit(cli.Execute(...))`. `tests/cli/` invokes `cli.Execute` in-process via `testscript.Main` for fast `-race` CLI coverage and compiles the `snowy` binary in `TestMain` only for daemon/signal tests (`serve`, `restore`).
2. **Explicit `SNOWY_SERVER_*` + `*_FILE` Resolution:** Resolve every server setting in strict order `flag > SNOWY_SERVER_<NAME> > SNOWY_SERVER_<NAME>_FILE > default`, failing fast at startup on invalid sizes (`memory_max_bytes`, `disk_min_free_bytes`), missing `_FILE` paths, or malformed duration strings (`7d` / Go durations).
3. **Explicit `cas` Override for PR Conformance Ratchet:** Because `snowy serve --dev` defaults new buckets to `memory`, `.github/workflows/ci.yml` MUST pass `SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas` when booting the ephemeral server for the Tigris S3 compatibility ratchet.

## Risks / Trade-offs

- **Risk:** `aws-sdk-go-v2` silently falls back to `~/.aws/credentials` or EC2 IMDS → **Mitigation:** Construct SDK configs with `config.WithSharedConfigFiles(nil)`, `config.WithSharedCredentialsFiles(nil)`, and `config.WithEC2IMDSClientEnableState(imds.ClientDisabled)`.
- **Risk:** Dynamic `snowy s3` tab-completion hangs shell prompt if server is unreachable → **Mitigation:** Apply a `1s` context timeout and return `ShellCompDirectiveNoFileComp` silently on error.
