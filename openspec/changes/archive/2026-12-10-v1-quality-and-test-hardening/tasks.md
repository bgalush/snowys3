# Tasks

## 1. Cognitive Complexity Hard Gate (`<= 35`)

- [x] 1.1 Refactor `(*Engine).evaluateNoncurrent` in `internal/lifecycle/engine.go` into focused helpers (`<= 35` cognitive complexity) and verify `go test -race ./internal/lifecycle/...` passes
- [x] 1.2 Tighten `.golangci.yml` `gocognit.min-complexity` to `35`, tighten `.golangci-complexity.yml` to `25`, update `mise.toml` `complexity` task description, and verify `GOMEMLIMIT=2GiB GOMAXPROCS=2 golangci-lint run --concurrency=2 ./...` reports 0 issues

## 2. Unified Test Harness and Safe Parallelism

- [x] 2.1 Extend `tests/tests.go` with functional `ServerOption` helpers (`StartServer`, `TryNewServer`, `WithMasterKey`, `WithAudit`, `WithBackups`, `WithWebhooks`, `WithPublicURL`, `WithDefaultBlockPublicAccess`, etc.) and shared admin login/bootstrap helpers (`LoginAdmin`, `BootstrapServerAdmin`)
- [x] 2.2 Migrate bypassing server-boot tests and duplicated `loginServerAdmin`/`loginEncAdmin`/`bootstrapTestServerAdmin` helpers across `tests/feature/` and `internal/server/server_test.go` onto `tests/tests.go` helpers and verify `go test -race ./tests/feature/... ./internal/server/...` passes
- [x] 2.3 Add `t.Parallel()` to remaining safe isolated unit test files (excluding serial live `fsnotify` watcher tests) and verify those packages pass under `-race`

## 3. Deterministic Watcher Synchronization

- [x] 3.1 Add internal test synchronization hooks to `internal/watch/watcher.go` and eliminate all `time.Sleep` calls in `internal/watch/watcher_test.go`
- [x] 3.2 Verify deterministic watcher execution with `GOMEMLIMIT=2GiB GOMAXPROCS=2 go test -p 2 -race -count=5 ./internal/watch/...` and confirm `grep -n time.Sleep internal/watch/watcher_test.go` returns no matches

## 4. Subprocess `SIGKILL` Crash-Durability Tests

- [x] 4.1 Add cross-platform `TestHelperProcess` `SIGKILL` mid-write staging crash-recovery test for `internal/storage/cas` and verify `go test -race ./internal/storage/cas/...` passes
- [x] 4.2 Add cross-platform `TestHelperProcess` `SIGKILL` mid-write staging crash-recovery test for `internal/storage/filetree` and verify `go test -race ./internal/storage/filetree/...` passes
- [x] 4.3 Add cross-platform `TestHelperProcess` `SIGKILL` mid-backup and mid-restore crash-recovery tests in `internal/restore` and verify `go test -race ./internal/restore/...` passes

## 5. Expanded Fuzz Targets and `filetree` `rapid` Parity

- [x] 5.1 Add `FuzzValidateStagedSnapshot` in `internal/restore/validate_fuzz_test.go` and verify `-fuzz=^FuzzValidateStagedSnapshot$ -fuzztime=5s` passes
- [x] 5.2 Add `FuzzSanitizeAndScanPaths` in `internal/filetreescan/scan_fuzz_test.go` and verify `-fuzz=^FuzzSanitizeAndScanPaths$ -fuzztime=5s` passes
- [x] 5.3 Add `FuzzValidateURLAndCheckIP` and `FuzzVerifySignature` in `internal/webhook/webhook_fuzz_test.go` and verify both pass `-fuzztime=5s`
- [x] 5.4 Upgrade `internal/storage/filetree/rapid_test.go` to multi-bucket, multi-part (compact `MinMultipartPartSize`), `ReplaceMetadata`, delimiter-paginated `ListObjectsV2`, and `HeadObject` parity with `cas`, and verify `go test -race ./internal/storage/filetree/...` passes

## 6. CI OpenCode Review Hardening and Full Verification

- [x] 6.1 Fix `.github/workflows/opencode-review.yml` (move `concurrency` to the `review` job scoped by `github.event_name`, deny file edits in `opencode.json`, configure bot git identity, add read-only review prompt on `issue_comment`) and delete promoted GAP file `devlog/gap/2026-12-10-opencode-review-concurrency-and-identity.md`
- [x] 6.2 Run full Phase 7 verification (`mise run fmt:check`, `go vet ./...`, `GOMEMLIMIT=2GiB GOMAXPROCS=2 golangci-lint run --concurrency=2`, `openspec validate --all --strict`, targeted `-race` suites, `-fuzztime=5s` on all new fuzzers, full `GOMEMLIMIT=2GiB GOMAXPROCS=2 go test -p 2 ./...`, `mise run build`, and `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c` compile check on crash-test packages)

## Workflow follow-up

- Sync delta specs into canonical `openspec/specs/testing-and-quality/spec.md` and `openspec/specs/ci-and-releases/spec.md` and archive `v1-quality-and-test-hardening` into `openspec/changes/archive/`.
- Push `feat/v1-phase7-quality-and-tests` and open a non-draft PR targeting `project_retrospective_v1`.
