# Proposal: v1 Quality Gate and Test Hardening

## Why

Before tagging SnowyS3 `v1.0.0`, the codebase needs a strict, enforceable cognitive complexity ceiling (`gocognit <= 35`), deterministic and unified test harnesses, real subprocess `SIGKILL` crash-durability verification across storage and backup/restore paths, expanded fuzzing and stateful property coverage, and reliable CI PR review automation without race-cancellation or git-identity failures. Completing Phase 7 locks in long-term maintainability and empirically proves SnowyS3's crash-safety and parser hardening invariants.

## What Changes

- **Cognitive Complexity Hard Gate (`<= 35`)**:
  - Refactor `(*Engine).evaluateNoncurrent` in `internal/lifecycle/engine.go` (currently complexity 55, the sole remaining production function above 35) to cognitive complexity `<= 35`.
  - Lower the blocking `gocognit` ceiling in `.golangci.yml` from `60` to `35` and lower the non-blocking advisory threshold in `.golangci-complexity.yml` (and `mise.toml` `complexity` task description) from `35` to `25`.
- **Unified Test Harness and Safe Parallelism**:
  - Extend `tests/tests.go` (`tests.NewServer` and shared functional server-config options plus shared admin login/bootstrap helpers) so feature and server tests stop duplicating `server.Config` wiring and `loginServerAdmin` helpers across dozens of test functions.
  - Add `t.Parallel()` across remaining safe isolated unit test packages while keeping live `fsnotify` watcher tests serial to avoid Linux inotify queue overflow.
- **Deterministic Watcher Tests**:
  - Eliminate all hardcoded `time.Sleep` waits in `internal/watch/watcher_test.go` by introducing deterministic watcher test synchronization (channel/hook/polling signals).
- **Subprocess `SIGKILL` Crash-Durability Tests**:
  - Add cross-platform-building `TestHelperProcess` subprocess `SIGKILL` crash-recovery tests verifying:
    1. Mid-write CAS staging/orphan recovery (staged temp files removed, committed objects intact, quotas consistent).
    2. Mid-write filetree staging recovery (no partial file visible at target path, staged temps cleaned up).
    3. Mid-backup and mid-restore `SIGKILL` recovery (atomic staging never corrupts live `snowy.sqlite` or existing backups, subsequent startup/restore succeeds cleanly).
- **Expanded Fuzz Targets and `filetree` `rapid` Parity**:
  - Add native Go `Fuzz*` targets for `internal/restore` (corrupt/truncated/crafted SQLite snapshots), `internal/filetreescan` (crafted paths/keys/metadata without panics or bucket-root escape), and `internal/webhook` (URL SSRF validation + Standard Webhooks HMAC signature parsing/verification).
  - Expand `internal/storage/filetree/rapid_test.go` to full multipart (including multi-part completion with compact `MinMultipartPartSize` + `ErrEntityTooSmall` + part replacement/omission), cross-bucket/replace-metadata copy, rename, delimiter-paginated listing, and concurrent-like state-machine parity with `cas`.
- **CI OpenCode Review Hardening**:
  - Fix `.github/workflows/opencode-review.yml` so concurrency is job-scoped and separated by event name (preventing skipped `pull_request: synchronize` runs from cancelling active reviews), and ensure `issue_comment` on-demand reviews run strictly read-only with file edits denied in `opencode.json` and a configured bot git identity on `alvo-gvisor`.

## Capabilities

### New Capabilities
<!-- None; all changes extend existing canonical testing and CI capabilities. -->

### Modified Capabilities
- `testing-and-quality`: Require `gocognit <= 35` hard blocking lint gate (`<= 25` advisory), subprocess `SIGKILL` crash-durability tests for CAS/filetree/backup/restore, expanded native fuzz targets (`internal/restore`, `internal/filetreescan`, `internal/webhook`), full `rapid` state-machine parity for `filetree`, and deterministic `internal/watch` test synchronization without hardcoded `time.Sleep`.
- `ci-and-releases`: Require `.github/workflows/opencode-review.yml` to isolate concurrency so skipped `pull_request: synchronize` runs never cancel active reviews, and run on-demand `issue_comment` reviews in read-only mode without git author identity errors on `alvo-gvisor`.

## Impact

- `.golangci.yml`, `.golangci-complexity.yml`, `mise.toml`
- `internal/lifecycle/engine.go`
- `tests/tests.go`, `tests/feature/*_test.go`, `internal/server/server_test.go`, and isolated unit `*_test.go` files
- `internal/watch/watcher.go`, `internal/watch/watcher_test.go`
- New crash-durability tests under `internal/storage/cas/`, `internal/storage/filetree/`, and `internal/restore/` (or `internal/backups/`)
- New fuzz tests under `internal/restore/`, `internal/filetreescan/`, and `internal/webhook/`
- `internal/storage/filetree/rapid_test.go`
- `.github/workflows/opencode-review.yml`
- `openspec/specs/testing-and-quality/spec.md`, `openspec/specs/ci-and-releases/spec.md`
