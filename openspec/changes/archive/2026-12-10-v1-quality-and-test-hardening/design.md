# Design: v1 Quality Gate and Test Hardening

## Context

See `proposal.md` for motivation. Only one production function (`(*Engine).evaluateNoncurrent` in `internal/lifecycle/engine.go`, complexity 55) remains above cognitive complexity 35. Meanwhile, `tests/feature/` contains ~40 direct `tests.NewServer` / `bootstrap.New` call sites with repeated config wiring and duplicated `loginServerAdmin` helpers, `internal/watch/watcher_test.go` relies on 11 `time.Sleep` calls, crash durability lacks real OS `SIGKILL` subprocess coverage, three critical packages (`internal/restore`, `internal/filetreescan`, `internal/webhook`) lack native Go fuzz targets, `filetree/rapid_test.go` trails `cas/rapid_test.go` in multipart/cross-bucket/delimiter coverage, and `.github/workflows/opencode-review.yml` has workflow-level concurrency cancellation and read-only comment git-identity failures.

## Goals / Non-Goals

**Goals:**
- Enforce `gocognit <= 35` as a hard CI blocking gate and `<= 25` as the advisory warning threshold.
- Provide ergonomic functional `ServerOption` helpers and shared admin login/bootstrap helpers in `tests/tests.go` while preserving fast template-DB cloning and per-test isolation.
- Eliminate all `time.Sleep` calls in `internal/watch/watcher_test.go` using internal test hooks and barrier/channel synchronization without changing watcher production semantics.
- Verify real `SIGKILL` crash durability via Go's `TestHelperProcess` pattern across CAS staging, filetree staging, backups, and restore, compiling cleanly on Linux, macOS, and Windows.
- Add fast, high-signal fuzz targets for `internal/restore`, `internal/filetreescan`, and `internal/webhook` (automatically discovered by `.github/workflows/fuzz.yml`).
- Bring `internal/storage/filetree/rapid_test.go` to full multipart, cross-bucket/replace-metadata copy, rename, and delimiter-paginated listing parity with `cas` without slowing CI.
- Harden `.github/workflows/opencode-review.yml` concurrency and read-only on-demand comment execution.

**Non-Goals:**
- Altering production S3/Control-Plane/CLI behavior or weakening production security defaults.
- Parallelizing live `fsnotify` watcher tests in `internal/watch` (kept serial to prevent Linux inotify event queue overflow).
- Rewriting `tests/integration` to share a single server across tests (per-test isolation remains intact).

## Decisions

### 1. Refactoring `(*Engine).evaluateNoncurrent` (`internal/lifecycle/engine.go`)
- Split `evaluateNoncurrent` into focused private helpers:
  - `collectExpiredNoncurrent(noncurrent, rules, now) map[string]struct{}` to deduplicate matching version IDs across rules.
  - `expireNoncurrentVersion(ctx, bkt, key, v, now, opts, res) (bool, error)` to handle lock checks, dry-run accounting, intent/delete/outcome audit emission, and notification emission for a single version.
- This keeps behavior identical while dropping `evaluateNoncurrent` well below complexity 20.

### 2. Unified `tests/tests.go` Functional Server Options & Helpers
- Keep `tests.New(t, ...laraveltest.Option)` and `tests.NewServer(t, ctx, cfg)` backwards-compatible while adding:
  - `ServerOption func(*server.Config)` plus composable options: `WithDataDir`, `WithDev`, `WithMasterKey`, `WithPreviousMasterKeys`, `WithBootstrapAdmin`, `WithBootstrapStderr`, `WithAudit`, `WithBackups`, `WithWebhooks`, `WithPublicURL`, `WithTrustedProxies`, `WithDefaultBlockPublicAccess`, `WithDefaultBucketType`, `WithTelemetry`, `WithMetricsPublic`, `WithLogger`, `WithLogOutput`, `WithConfig`.
  - `tests.StartServer(t, opts...) *server.Server` (auto-assigns `t.TempDir()` when `DataDir` is empty, applies fast test defaults, registers `t.Cleanup(func() { _ = srv.Close() })`, fails test on error) and `tests.TryNewServer(t, opts...) (*server.Server, error)` for negative config validation tests.
  - `tests.LoginAdmin(t, srv, username, password) string` and `tests.BootstrapServerAdmin(t, srv, bootBuf) (string, string)` to replace duplicated `loginServerAdmin`, `loginEncAdmin`, and `bootstrapTestServerAdmin` helpers across `tests/feature/` and `internal/server/server_test.go`.
- Migrate the bypassing feature tests in `tests/feature/` onto `tests.StartServer`/`tests.TryNewServer`/`tests.LoginAdmin` (keeping tests that intentionally test `bootstrap.New` or custom error assertions clean and concise).

### 3. Deterministic `internal/watch/watcher_test.go` Synchronization
- Add unexported, zero-cost-when-nil test hooks on `Watcher` (`onEventHandled func(fsnotify.Event)`, `onDirWatched func(bucket, absDir string)`, `onTimerScheduled func(debounceKey)`, `onWorkDrained func()`), guarded cleanly under `w.mu` or called at deterministic points.
- Replace every `time.Sleep` in `internal/watch/watcher_test.go`:
  - Negative assertions ("unwatched bucket ignored", "ignored staging/symlink paths", "no duplicate trailing syncs", "canceled after OnBucketDeleted"): instead of sleeping 150–250ms, synchronize using a deterministic sentinel event (write a sentinel file in a watched bucket or inspect `pendingTimers`/channel barrier after `onEventHandled`/`onWorkDrained`) and/or a short-debounce + `waitFor` barrier so we prove the watcher processed subsequent events without triggering any unwanted sync.
  - Burst-write coalescing: use a deterministic channel/hook (`onTimerScheduled`) to confirm the debounce timer is rescheduled across writes without fixed sleeps, and verify final count after `onWorkDrained` + zero pending timers.
  - Waiting for `isDirWatched`: wait on `onDirWatched` channel notification instead of a `time.Sleep(15ms)` polling loop.
  - Goroutine-leak stabilization: replace `time.Sleep` polling with `runtime.Gosched()` + short `time.NewTicker` / `<-t.C` loop (zero `time.Sleep` calls) and wait for `onTimerScheduled` before calling `Close()` in the pending-timers subtest.

### 4. Subprocess `SIGKILL` Crash-Durability Tests
- Use Go's standard `TestHelperProcess` pattern (`exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")` with `GO_WANT_HELPER_PROCESS=1` and mode/path env vars).
- Synchronize exact crash timing deterministically via a pipe or marker file/stdout readiness line: the child helper performs real staging writes (or enters an active backup/restore staging step via an internal hook/slow reader), writes `"READY\n"` to stdout once staging bytes are on disk and the write/backup/restore is mid-flight, and blocks waiting on stdin; the parent reads `"READY\n"`, sends `cmd.Process.Kill()` (`SIGKILL` on Unix, `TerminateProcess` on Windows), waits for exit, and then runs the real recovery/startup/verification path in the parent!
- Because Go's `cmd.Process.Kill()` works natively on Unix (`SIGKILL`) and Windows (`TerminateProcess`), the tests compile cleanly on every OS without platform-only build failures (using `runtime.GOOS` only if checking POSIX-specific permissions/exit signal details).
- Three concrete crash-recovery scenarios:
  1. **CAS mid-write staging crash** (`internal/storage/cas/crash_test.go`): commit an initial object, spawn child staging a new object (streaming payload into `cas/staging/` and blocking mid-body), `Kill()` child, assert staged temp file exists on disk, then run `cas.Backend` orphan staging sweep / fresh `cas.New` + scrub/reconciliation and verify staged temps are cleaned, committed object reads back byte-for-byte, and bucket `logical_bytes`/`object_count` match.
  2. **Filetree mid-write staging crash** (`internal/storage/filetree/crash_test.go`): commit an initial object, spawn child overwriting that key and writing a new key (blocking mid-body while staging under `.snowy-staging/`), `Kill()` child, verify the existing target file still holds original bytes intact and the new target path does NOT exist (no partial file visible!), then run staging sweep and verify staged temps are removed and bucket counters match.
  3. **Backup & Restore mid-operation crash** (`internal/restore/crash_test.go`):
     - Mid-backup `SIGKILL` while writing a backup temp file (`.tmp`) -> verify live `snowy.sqlite` and prior backup snapshot pass `PRAGMA integrity_check`, no partial `.sqlite` backup is promoted, and subsequent backup succeeds cleanly.
     - Mid-restore `SIGKILL` after staging/reconciling temp DB copy before atomic swap -> verify live `snowy.sqlite` is completely untouched with original rows intact, and subsequent `restore.Run` succeeds cleanly and removes stale temp files.

### 5. Fuzzing & `filetree` `rapid` Parity
- `.github/workflows/fuzz.yml` automatically discovers every `^Fuzz` target across `go list ./...`, so adding `Fuzz*` functions in `internal/restore`, `internal/filetreescan`, and `internal/webhook` automatically includes them in nightly scheduled fuzzing with zero manual list drift.
- New fuzz targets:
  - `internal/restore/validate_fuzz_test.go`: `FuzzValidateStagedSnapshot` writes fuzzed bytes to a temp file and calls `validateStagedSnapshot` (plus `validateOptions` / `sqliteReadOnlyDSN`), asserting no panic and valid rejection of non-SQLite/corrupt inputs.
  - `internal/filetreescan/scan_fuzz_test.go`: `FuzzSanitizeAndScanPaths` fuzzes `sanitizeAndDedupKeys`, `inferContentType`, `shouldDescendDir`, and `lstatNoSymlinkPath` / `DeletePath` key inputs under a real `os.Root` bucket dir, asserting no panic, every accepted key passes `filetree.SafePath`, and never escapes the bucket root.
  - `internal/webhook/webhook_fuzz_test.go`: `FuzzValidateURLAndCheckIP` (fuzzing URLs, IPv4/IPv6/mapped/zoned literals, CIDR lists; asserting that without matching `AllowedCIDRs`, any parsed loopback/private/link-local/unspecified/multicast/reserved literal IP is NEVER allowed!) and `FuzzVerifySignature` (fuzzing secrets, delivery IDs, timestamps, signatures, bodies; asserting no panic and round-trip `SignHeaders` -> `VerifySignature` always succeeds for valid inputs while tampered bodies fail).
- `internal/storage/filetree/rapid_test.go` parity upgrades:
  - Use two filetree buckets (`alpha`, `beta`) to test cross-bucket `CopyObject` and `UploadPartCopy` alongside same-bucket operations.
  - Configure compact `MinMultipartPartSize: 64 << 10` (matching `cas/rapid_test.go`) with a `largePool` so multi-part completions (2–3 parts), part replacement, unused-part omission, and `ErrEntityTooSmall` are all exercised cleanly and quickly.
  - Add `ReplaceMetadata` (`ContentType` + `UserMetadata`) on `CopyObject`, delimiter-paginated `ListObjectsV2` (with `Delimiter: "/"` and `CommonPrefixes` verification), and `HeadObject` checks in `checkFullBody`.

### 6. `.github/workflows/opencode-review.yml` Hardening
- Move `concurrency:` from top-level workflow to the `review` job, with:
  ```yaml
  concurrency:
    group: opencode-review-${{ github.event_name }}-${{ github.event.pull_request.number || github.event.issue.number }}
    cancel-in-progress: true
  ```
  Job-level concurrency is only evaluated when the job's `if:` passes, so skipped `pull_request: synchronize` runs on feature PRs never cancel anything, and separating `${{ github.event_name }}` ensures `pull_request` events never cancel `issue_comment` (`/oc`) runs.
- In `Configure headless OpenCode permissions`, deny file edits (`"edit": "deny"` alongside `"external_directory": "deny"`) AND configure a local git bot identity (`github-actions[bot]` / `41898282+github-actions[bot]@users.noreply.github.com`) right after checkout, AND add a concise read-only review `prompt:` on `Run OpenCode On-Demand Comment` explicitly reminding OpenCode that the review workflow has read-only `contents: read` permissions and must not edit or commit files.

## Risks / Trade-offs

- **Subprocess `SIGKILL` tests under `-race`:** Spawning 3–4 short-lived child helper processes adds ~1–2s under `-race`. Keeping helpers minimal (no full `server.New` boot when testing storage/restore directly) keeps execution well under 2 seconds even with `-race`.
- **Fuzzing SQLite files in `internal/restore`:** Calling `sql.Open` + `PRAGMA integrity_check` on temp files inside a fuzz loop does filesystem I/O. Cap input length (e.g., `<= 256 KiB`) and reuse a single `f.TempDir()` with fixed overwrite filename so `-fuzztime=5s` runs thousands of executions cleanly without filling `/tmp`.
- **`filetree` `rapid` with 64 KiB `largePool`:** Matching `cas/rapid_test.go`'s 1-in-6 `useLarge` probability and `rapidFullCheckInterval = 12` keeps `TestFiletreeBackendStateMachine` fast while achieving full multi-part coverage.
