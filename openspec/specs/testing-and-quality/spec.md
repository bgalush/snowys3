# Testing and Quality Specification

## Purpose

Defines SnowyS3's mandatory five-tier automated test strategy, native Go fuzzing targets, stateful property-based storage verification, static analysis, and continuous security scanning.

## Requirements

### Requirement: Stateful Property-Based Storage Model Tests
Storage backends (`cas`, `filetree`, and `memory`) MUST be verified by `pgregory.net/rapid` state-machine tests executing randomized interleaved sequences of `PutObject`, `Multipart`, `CopyObject`, `RenameObject`, `DeleteObject`, `Range GET`, and conditional `If-Match`/`If-None-Match` operations against an in-memory reference model, asserting byte-for-byte parity, zero leaked blobs, and exact quota counters.

#### Scenario: Randomized operation sequence preserves storage invariants
- **WHEN** `rapid` executes interleaved uploads, overwrites, multipart aborts, and deletes against `CasBackend`
- **THEN** final object listings and byte ranges match the reference map, unreferenced blobs equal zero, and bucket `logical_bytes` equals the sum of live objects and active parts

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

### Requirement: Mandatory Fuzz Targets and Scheduled Fuzzing
Security-critical parsers—`ValidBucketName`/`ValidResourceSlug`, `SafePath`, SigV4 header/presigned/`aws-chunked` parsers, HTTP `Range` headers, copy/rename-source validators, trusted proxy `X-Forwarded-*` parsers, and S3 XML / POST policy decoders—MUST have native Go `FuzzXxx(f *testing.F)` targets whose `testdata/fuzz/` seeds run on `go test ./...` and execute with `-fuzztime` on a scheduled GitHub Actions workflow (`set -o pipefail` and crasher artifact upload).

#### Scenario: Seed corpus runs on every PR while nightly CI explores new inputs
- **WHEN** `go test ./...` runs on a pull request versus the scheduled fuzz workflow
- **THEN** the PR replays deterministic `testdata/fuzz/` seeds in milliseconds and the scheduled workflow fuzzes each target without masking package compile errors

### Requirement: Static Analysis and Vulnerability Scanning
Pull request and scheduled CI workflows SHALL enforce `golangci-lint` v2 (including `gosec`, `exhaustive`, `errorlint`, `bodyclose`, and `sqlclosecheck`), `govulncheck ./...` call-graph CVE checks, and GitHub CodeQL + Secret Scanning.

#### Scenario: Vulnerable dependency call path or gosec violation blocks merge
- **WHEN** code introduces a reachable vulnerability flagged by `govulncheck` or an unchecked security lint in `golangci-lint`
- **THEN** the pull request check fails before merge
