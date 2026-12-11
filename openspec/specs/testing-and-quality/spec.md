# Testing and Quality Specification

## Purpose

Defines SnowyS3's mandatory five-tier automated test strategy, native Go fuzzing targets, stateful property-based storage verification, static analysis, and continuous security scanning.

## Requirements

### Requirement: Stateful Property-Based Storage Model Tests
Storage backends (`cas`, `filetree`, and `memory`) MUST be verified by `pgregory.net/rapid` state-machine tests executing randomized interleaved `PutObject`, multi-part `Multipart`, `CopyObject`, `RenameObject`, `DeleteObject`, `Range GET`, delimiter-paginated `ListObjectsV2`, and conditional `If-Match`/`If-None-Match` operations against an in-memory model, asserting byte parity, zero leaked blobs or staging files, and exact quota counters.

#### Scenario: Randomized operation sequence preserves storage invariants
- **WHEN** `rapid` executes interleaved uploads, overwrites, multipart aborts, and deletes against `CasBackend`
- **THEN** final object listings and byte ranges match the reference map, unreferenced blobs equal zero, and bucket `logical_bytes` equals the sum of live objects and active parts

#### Scenario: Filetree rapid state machine achieves multipart and copy/rename parity
- **WHEN** `rapid` executes interleaved single-part puts, multi-part completions with compact test part thresholds, `UploadPartCopy`, cross-bucket and replace-metadata `CopyObject`, `RenameObject`, `DeleteObject`, and delimiter-paginated listings against `FiletreeBackend`
- **THEN** on-disk files, SQLite rows, `.snowy-staging` active parts, and bucket counters match the reference model with zero leaked temp files

### Requirement: Un-Tagged Black-Box S3 Integration Suite
Black-box S3 integration tests (`tests/integration/`) SHALL drive an in-process `127.0.0.1:0` server via real `aws-sdk-go-v2` clients and MUST NOT be hidden behind optional `//go:build` tags so `go test -race ./...` always executes them alongside `tests/feature/` Control-Plane tests.

#### Scenario: Plain go test runs both Control-Plane and S3 SDK integration suites
- **WHEN** a developer or CI job runs `go test -race ./...` without extra `-tags` flags
- **THEN** unit, `rapid` property, `laraveltest` Control-Plane, and `aws-sdk-go-v2` integration tests all execute

### Requirement: Isolated End-to-End CLI Binary Tests via testscript
The CLI command surface (`tests/cli/`) SHALL be verified end-to-end via `rogpeppe/go-internal/testscript` (`.txtar`) against both the testable `internal/cli` entrypoint under `-race` and compiled `snowy` binary subprocesses for `serve`/`restore`, isolating `HOME`, `XDG_CONFIG_HOME`, and data directories while asserting exit codes, stderr prompts, piped `table` output, `-o json|yaml` schemas, and `snowy restore` recovery.

#### Scenario: CLI testscript verifies isolated login, upload, and JSON output
- **WHEN** `go test ./tests/cli` runs `.txtar` scripts against `internal/cli` or the compiled `snowy` binary
- **THEN** each script executes with isolated config/data paths without touching the host user's `~/.config/snowy` directory

### Requirement: Monotonic S3 Conformance Ratchet
Pull request CI SHALL boot `snowy serve --dev` with `SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas` (overriding `--dev`'s `memory` default) and run the Go Tigris S3 compatibility suite against a committed pass-list ratchet that fails if any previously passing test regresses, while scheduled/pre-release CI runs Ceph `s3-tests` across both `cas` and `filetree` buckets with a committed v1 exclusion manifest.

#### Scenario: Regression in a previously passing Tigris S3 test fails CI
- **WHEN** a change breaks an S3 operation listed in the committed conformance pass-list on `cas`
- **THEN** the PR compatibility gate exits non-zero and names the regressed test

### Requirement: Litestream SQLite Replication and Restore End-to-End Verification
Pull request CI SHALL run `python3 -m snowy_conformance litestream` (`mise run conformance:litestream`) against the compiled `snowy` binary with pinned `litestream` (`mise.toml`) and a second `snowy serve --dev` S3 target, verifying live `snowy.sqlite`/`vectors.sqlite` replication, `VACUUM INTO` coexistence, exit-0 shutdown under WAL locks, `litestream restore` → `snowy restore` reconciliation, TXID PITR rollback/resume, and lazy `vectors.sqlite` pickup.

#### Scenario: Litestream replicates SnowyS3 to SnowyS3 and restores through snowy restore
- **WHEN** `python3 -m snowy_conformance litestream` replicates a persistent `snowy serve` node (`cas` with `SSE-S3` and versioning, `filetree`, and `vectors`) to a second `snowy serve --dev` target, wipes the primary SQLite databases with simulated `filetree` drift, restores via `litestream restore -integrity-check full` into `snowy restore`, and verifies TXID PITR rollback plus lazy `vectors/vectors.sqlite` pickup
- **THEN** all three end-to-end scenarios pass with isolated `HOME`/`XDG_CONFIG_HOME` directories and clean exit-0 server shutdowns under active Litestream WAL locks

### Requirement: Mandatory Fuzz Targets and Scheduled Fuzzing
Security-critical parsers and recovery entrypoints—naming, `SafePath`, SigV4/`aws-chunked`, `Range`, copy/rename sources, `X-Forwarded-*`, S3 XML/POST policies, `internal/restore`, `internal/filetreescan`, `internal/webhook`, and `internal/vectors` filter SQL compilation—MUST have native Go `FuzzXxx(f *testing.F)` targets whose seeds run on `go test ./...` and execute under scheduled CI fuzzing (`set -o pipefail` with crasher upload).

#### Scenario: Seed corpus runs on every PR while nightly CI explores new inputs
- **WHEN** `go test ./...` runs on a pull request versus the scheduled fuzz workflow
- **THEN** the PR replays deterministic `testdata/fuzz/` seeds in milliseconds and the scheduled workflow fuzzes each target without masking package compile errors

#### Scenario: Restore, filetreescan, webhook, and vector-filter fuzz targets never panic or bypass safety invariants
- **WHEN** native Go fuzzers feed arbitrary bytes, crafted paths, malformed URLs, malformed HMAC signatures, or adversarial filter JSON into `internal/restore`, `internal/filetreescan`, `internal/webhook`, and `internal/vectors`
- **THEN** no target panics, `internal/filetreescan` never escapes the bucket root, `internal/webhook` never bypasses SSRF IP blocking or accepts invalid signatures, and `internal/vectors` compiles valid filters into parameterized SQL without unparameterized user string interpolation

### Requirement: Static Analysis and Vulnerability Scanning
Pull request and scheduled CI workflows SHALL enforce `golangci-lint` v2 (including `gosec`, `exhaustive`, `errorlint`, `bodyclose`, `sqlclosecheck`, and a blocking `gocognit` ceiling of `35` with an advisory `.golangci-complexity.yml` threshold of `25`), pinned Python `ruff` (format, lint, complexity) and `ty` checks plus unit tests (`mise run py:check`), `govulncheck ./...`, and GitHub CodeQL + Secret Scanning.

#### Scenario: Vulnerable dependency call path or gosec violation blocks merge
- **WHEN** code introduces a reachable vulnerability flagged by `govulncheck` or an unchecked security lint in `golangci-lint`
- **THEN** the pull request check fails before merge

#### Scenario: Production or test function exceeding cognitive complexity 35 fails lint
- **WHEN** any production or test Go function has cognitive complexity greater than `35`
- **THEN** `golangci-lint run` fails the check and blocks merge while `.golangci-complexity.yml` reports advisory warnings above `25` across both production and test files

#### Scenario: Python conformance tooling enforces formatting, complexity, typing, and unit tests
- **WHEN** `mise run py:check` or pull request CI runs against `tests/conformance/`
- **THEN** `ruff format --check`, `ruff check` (enforcing `pyproject.toml` complexity ceilings), `ty check`, and `unittest` all pass or block merge on violation

### Requirement: Subprocess SIGKILL Crash-Durability Verification
Storage staging, SQLite backup, and offline restore MUST be verified by real subprocess `SIGKILL` crash-recovery tests (`TestHelperProcess` pattern, compiling cleanly on all supported OS targets) covering mid-write CAS staging, mid-write filetree staging, and mid-backup/mid-restore atomic staging.

#### Scenario: SIGKILL during CAS or filetree staging leaves committed data intact and cleans orphans
- **WHEN** a child helper process is terminated with `SIGKILL` mid-write while staging CAS or filetree object payloads
- **THEN** previously committed objects remain intact, no partial filetree object is visible at the target path, and subsequent startup/cleanup removes orphaned staging files while keeping bucket quota counters consistent

#### Scenario: SIGKILL during backup or restore never corrupts live SQLite or existing backups
- **WHEN** a child helper process is terminated with `SIGKILL` mid-backup or mid-restore before atomic rename
- **THEN** `snowy.sqlite` and prior backup snapshots remain intact and pass integrity checks, and a subsequent startup or restore completes cleanly

### Requirement: Deterministic Watcher Synchronization and Unified Test Harness
`internal/watch` tests MUST synchronize with watcher state transitions deterministically without hardcoded `time.Sleep` waits (while remaining serial to avoid Linux inotify queue overflows), and shared Control-Plane/server test harnesses in `tests/tests.go` SHALL provide reusable functional configuration options and admin login/bootstrap helpers alongside safe `t.Parallel()` usage across isolated unit packages.

#### Scenario: Watcher tests pass deterministically under repeated race runs without time.Sleep
- **WHEN** `go test -race -count=5 ./internal/watch/...` executes
- **THEN** all watcher tests pass using deterministic synchronization hooks/channels with zero `time.Sleep` calls in `internal/watch/watcher_test.go`

#### Scenario: Shared test harness options eliminate duplicated server boot boilerplate
- **WHEN** feature tests require customized master keys, audit, backups, webhooks, public URL, or admin authentication
- **THEN** they construct servers and obtain admin tokens via shared helpers in `tests/tests.go` rather than duplicating `server.Config` defaults and login helpers
