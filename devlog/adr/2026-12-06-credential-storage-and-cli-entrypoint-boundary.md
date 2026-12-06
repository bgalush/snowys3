# Dual Credential Storage Model and Testable CLI Entrypoint Boundary

Status: Accepted

Related: [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md), [Auth S3 Credentials](../../openspec/specs/auth-s3-credentials/spec.md), [CLI and Config](../../openspec/specs/cli-and-config/spec.md), [Testing and Quality](../../openspec/specs/testing-and-quality/spec.md)

## Problem Statement

SnowyS3 must reconcile two conflicting credential requirements—one-way hashed Control-Plane Bearer tokens (`snowy_tok_<id>_<secret>`) versus recoverable S3 SigV4 secret keys (`plain:<secret>` in v1 with an encryption seam)—and must expose the Cobra CLI command tree (`serve`, `restore`, Control-Plane CRUD, `snowy s3`) in a form testable via `rogpeppe/go-internal/testscript` under `-race` without mutating user `~/.config/snowy` state.

## Context

- AWS SigV4 computes HMAC-SHA256 signing keys dynamically from the raw `secret_access_key` on each request, preventing one-way hashing of S3 secrets, whereas Bearer tokens and bootstrap setup tokens only require equality verification.
- `bootstrap/app.go` currently generates an ephemeral `SecretKey` (`APP_KEY`) when `SNOWY_SERVER_SECRET_KEY` is empty, which would render `go.laravel.com/crypt`-encrypted secrets unreadable across restarts if enabled without key persistence.
- `cmd/snowy/main.go` currently builds Cobra commands directly inside `package main` and exits via `os.Exit(1)`, preventing in-process `testscript` execution.

## Options Considered

1. **Keep Cobra commands in `cmd/snowy/main.go` and shell out only:** Slower test runs and prevents `-race` instrumentation across CLI command logic unless compiled into a custom `TestMain` binary; `main()` calling `os.Exit` directly cannot be invoked in-process.
2. **Move CLI wiring to `internal/cli` with explicit `Execute(args, in, out, errOut) int` and separate credential encoding seams:** Keeps `cmd/snowy/main.go` minimal while enabling deterministic `testscript` execution with isolated `HOME`/`XDG_CONFIG_HOME`, and cleanly isolates Bearer hashing from S3 secret encoding.

## Decision

1. **Credential Storage & Secret Key Persistence Boundary:**
   - Control-Plane Bearer tokens (`snowy_tok_<id>_<secret>`) and first-boot setup tokens store only SHA-256 digests (`<id>` underscore-free and non-sequential) verified in constant time; `last_used_at` updates are debounced to avoid SQLite write serialization on read calls.
   - S3 credentials store `plain:<secret>` in v1 through a `DecodeSecret` seam (`plain:` / `encv1:`) paired with strict `0700`/`0600` data/backup permissions, model log/JSON redaction, and `admin`-only backup download access. Enabling `encv1:` via `go.laravel.com/crypt` post-1.0 MUST require a persistent `SNOWY_SERVER_SECRET_KEY` (`*_FILE`) rather than an ephemeral startup key.
2. **Testable `internal/cli` Boundary & SDK Isolation:**
   - All Cobra command construction, `SNOWY_SERVER_*` / `*_FILE` resolution, `profiles.yaml` handling (`0700`/`0600`), output formatting (`table`/`json`/`yaml`), and `snowy s3` subcommands live in `internal/cli` behind a testable `Execute` function returning an exit code, leaving `cmd/snowy/main.go` as a thin `os.Exit(cli.Execute(...))` entrypoint.
   - `snowy s3` explicitly disables `~/.aws/*` shared config/credentials files and EC2 IMDS in `aws-sdk-go-v2` configuration and translates SDK errors into single-sentence stderr diagnostics.

## Consequences

- `tests/cli/` `.txtar` scripts can run fast, `-race`-enabled end-to-end tests against `internal/cli` (plus compiled-binary subprocess tests for `serve`/`restore` signal handling) with complete `HOME`/`XDG_CONFIG_HOME` isolation.
- Database/backup compromise risk for v1 `plain:<secret>` S3 keys is explicitly bounded by filesystem permissions and `admin`-only backup RBAC while preserving a clean upgrade path to `encv1:`.
