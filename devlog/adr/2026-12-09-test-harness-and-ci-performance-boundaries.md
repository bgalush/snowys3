# Test Harness, Property-Testing, and gVisor CI Performance Boundaries

Status: Accepted

Related: [Testing and Quality](../../openspec/specs/testing-and-quality/spec.md), [CI and Releases](../../openspec/specs/ci-and-releases/spec.md), [SQLite Concurrency and Storage Locking](./2026-12-06-sqlite-concurrency-and-storage-locking.md), [Laravel Go SQLite and Routing Constraints](../dig/2026-12-06-laravel-go-sqlite-and-routing-constraints.md)

## Problem Statement

Running the full Go test suite under the race detector (`go test -race ./...`) took over **4–5+ minutes locally** on a 6-core laptop (even with `/tmp` already mounted on `tmpfs`) and several minutes across parallel pods on the self-hosted `alvo-gvisor` Kubernetes ARC runners. Profiling revealed that runtime was dominated not by genuine test complexity, but by five coupled harness and infrastructure choices:

1. **Repeated Pure-Go SQLite Migrations Under `-race`:** Because `modernc.org/sqlite` is transpiled C-to-Go, `-race` instruments every memory access inside the SQLite VM. Running all 11 migrations (tables, indexes, triggers) from scratch cost ~0.5–1.5s of CPU per database—repeated 500+ times across `tests/feature` (74.0s), `tests/integration` (69.9s), `internal/storage` (63.0s), `internal/lifecycle` (34.9s), `internal/server` (21.2s), `internal/s3` (19.8s), and others.
2. **$O(N^2)$ `rapid` State-Machine Sweeps Over 5 MiB Payloads:** `internal/storage/cas` exceeded 3 minutes alone because `TestCasBackendStateMachine` uploaded 5 MiB multipart payloads (`storage.MinMultipartPartSize`), opened a fresh `laravel.App` + SQLite DB on every iteration (100×), and ran `filepath.WalkDir` plus byte-for-byte `GetObject` reads of *every* live object inside `Check()` after *every single action*.
3. **Production Server Side Effects Inside Ephemeral Test Harnesses:** `tests/integration` (74 `startTestServer` calls) and `internal/cli` booted servers with `Dev: false` and background workers enabled by default, starting `queue:work` + `schedule:work` goroutines and executing a full SQLite `VACUUM INTO` + `fsync` graceful-shutdown backup on every test teardown.
4. **Excessive `-race` Subprocess Forks & Bcrypt-12 in `tests/cli`:** `tests/cli` (85.6s) spawned 269 `exec snowy` OS subprocesses, 33 `snowy serve` instances (each running migrations and production bcrypt cost 12), and `sh -c` readiness loops invoking `snowy status` every 100ms. Every exit-0 `-race` test-binary subprocess carried ~1s of runtime/teardown overhead.
5. **Serial Test Packages & gVisor CI Amplification:** Over 240 isolated unit tests omitted `t.Parallel()`. On `alvo-gvisor` CI, the workflow fanned out 4 separate Go test pods (each cold-booting with `minRunners: 0`, downloading `GOMODCACHE`+`GOCACHE` over WAN, and independently compiling `-race` dependencies) while executing all `t.TempDir()` SQLite and CAS/filetree writes over gVisor's host-backed Gofer IPC boundary instead of in-memory tmpfs.

## Context

- SnowyS3 requires all five test tiers (`unit`, `rapid`, `feature`, `integration`, `cli`) to run un-tagged under plain `go test -race ./...` ([Testing and Quality](../../openspec/specs/testing-and-quality/spec.md)).
- Production security and durability invariants—default `bcrypt` cost 12, `5 MiB` minimum non-final multipart part size, `VACUUM INTO` + `fsync` graceful shutdown backups, and strict isolation of `HOME`/`XDG_CONFIG_HOME`—must never be weakened or exposed as production CLI flags or environment variables.
- In `go.laravel.com@v0.2.0`, `laraveltest.RefreshDatabase` unconditionally rewrites any `sqlite:` `DATABASE_URL` to `sqlite::memory:` and re-runs every migration inside `db.Migrator.Migrate` for each `laraveltest.New(t, ...)` call.
- In `rogpeppe/go-internal/testscript`, commands registered via `testscript.Main` are installed into `scriptCmds` with higher dispatch precedence than `testscript.Params.Cmds`, meaning any `snowy` invocation ran as an OS subprocess even when registered in `Params.Cmds`.
- The self-hosted `alvo-gvisor` ARC runner pods run under `RuntimeClass/gvisor` (`runsc`), where filesystem syscalls against host-backed `emptyDir` volumes cross the 9P/lisafs Gofer proxy, whereas `emptyDir: { medium: Memory }` mounts are served directly inside the Sentry in RAM.

## Options Considered

1. **Gate slow `rapid`, integration, or CLI suites behind `-short` or `//go:build` tags:** Rejected. Violates SnowyS3's un-tagged `go test -race ./...` contract and creates blind spots where local developers stop running the tests that catch storage and CLI regressions.
2. **Keep `laraveltest.RefreshDatabase` with a committed SQLite schema dump (`sqlite-schema.sql`):** Rejected as primary mechanism. A schema dump still parses and executes every `CREATE TABLE`/`CREATE INDEX`/`CREATE TRIGGER` statement inside `modernc.org/sqlite` under `-race` on every test, whereas byte-copying a pre-migrated SQLite file takes <0.2ms and avoids committing a second generated schema artifact that can drift from migrations.
3. **Share a single live server instance across all `tests/integration` tests:** Deferred/unnecessary. Fixing the `startTestServer` defaults (template DB, `synchronous=OFF`, opt-in workers/shutdown backup, 2ms ready poll) already cut `tests/integration` from 69.9s to 8.4s isolated (~20s under full `./...` load) without sacrificing per-test server isolation or risking cross-test `ListBuckets`/username collisions.
4. **Delete most `tests/cli` `.txtar` scripts in favor of `internal/cli` unit tests:** Rejected. Keeping all 13 `.txtar` scripts while executing short-lived client assertions in-process preserves readable end-to-end CLI regression coverage and real OS-subprocess testing for `snowy serve`, stdin pipes, and version smoke checks.
5. **Keep 4 split Go test jobs in `.github/workflows/ci.yml`:** Rejected. Splitting Go tests across 4 pods originally compensated for a 3+ minute `test-cas` job and an 85s `test-cli` job; once the full suite runs in ~65s locally, 4 separate pods only add cold-start latency, duplicate WAN cache transfers, duplicate `-race` builds of heavy dependencies (`modernc.org/sqlite`, `aws-sdk-go-v2`, `go.laravel.com`), and CPU oversubscription on `alvo`.

## Decision

SnowyS3 adopts six lasting test-harness and CI performance boundaries:

1. **Process-Wide Pre-Migrated SQLite Template Cloning (`internal/testutil`):**
   - `internal/testutil` builds a single migrated, `PRAGMA wal_checkpoint(TRUNCATE)`-flushed SQLite file once per test binary (`sync.Once`) and clones its bytes into each test's isolated `t.TempDir()` opened with `?_pragma=synchronous(0)`.
   - `tests/tests.go` (`tests.New`) replaces `laraveltest.RefreshDatabase` with a cloned per-test template database in `t.TempDir()`, retaining full per-test isolation and every `laraveltest.Client` capability (`Travel`, `Attempt`, `ActingAs`, `AssertDatabaseHas`, subsystem fakes) while eliminating 74 redundant migration runs. (Because `tests/feature` creates inline fixtures via factories rather than `client.Seed()`, the enclosing transaction is unnecessary; dedicated migration tests in `database/migrations/` continue running `db.Migrator` directly.)
   - `bootstrap.New` and `server.New` support struct-only `TemplateDB` and `SQLiteSyncOff` fields that atomically seed (via shared `sqlitex.SeedDBIfEmpty` temp-file + rename) only when the target SQLite file is absent or zero bytes, preserving restart tests against existing data directories, while `testutil.SeedSQLiteDB` / `OpenMigratedApp` atomically overwrite with a fresh template copy so reusing a path across subtests never inherits mutated state.

2. **Struct-Only / Test-Binary-Only Speed Knobs (Zero Production Surface):**
   - Test accelerations—`bootstrap.Config.{HashingRounds, SQLiteSyncOff, TemplateDB}`, `server.Config.DisableShutdownBackup`, `cas.Config.MinMultipartPartSize`, `filetree.Config.MinMultipartPartSize`, and `cli.SetTestServerDefaults`—exist strictly as Go struct fields or test-binary hooks (never CLI flags, production environment variables, or build tags).
   - Production defaults remain fail-closed (`bcrypt` cost 12, `5 MiB` multipart part floor, graceful shutdown backups, `synchronous` intact), and dedicated tests (`TestDefaultHashingRoundsPreservesProductionCost`, `TestServerGracefulShutdownBackupProductionVsDev`, and non-rapid multipart tests) explicitly exercise those production paths.

3. **Two-Tier `rapid` Property Checks & Compact Test Multipart Threshold:**
   - Stateful `rapid` suites (`internal/storage/cas/*rapid_test.go`, `internal/storage/filetree/rapid_test.go`) reuse a single migrated DB/app across iterations (truncating storage tables, wiping temp directories, and recreating the cheap `cas.Backend` + `quota.Manager` between iterations so in-memory staging/pin registries start clean).
   - Per-step `Check()` enforces fast O(1)/bounded invariants on every step (in-flight quota counters, empty staging dir, bucket `logical_bytes`/`object_count` parity) while running the full check periodically (every 12 steps) AND once at the end of every iteration (`checkFull()`) to verify full `WalkDir` disk-vs-SQLite parity, blob permissions, zero unreferenced blobs, paginated `ListObjectVersions`, object lock metadata, and byte-for-byte `GetObject` equality—keeping `rapid` shrinking effective for transient leaks without O(N²) per-step overhead.
   - `TestCasBackendStateMachine` configures `MinMultipartPartSize: 64 KiB` (80× smaller than 5 MiB) so multipart completion, segment flattening, and `ErrEntityTooSmall` invariants run at full iteration depth under `-race` without multi-gigabyte copy amplification.

4. **Hybrid In-Process + Subprocess `testscript` & Context-Scoped CLI Env Lookup:**
   - `internal/cli` exposes `cli.WithEnvLookup(ctx, lookup)` and routes command env reads through `lookupEnv(cmd)` (defaulting to `os.LookupEnv` in production), enabling parallel in-process CLI execution without mutating process globals; `ProfilesPath` refuses to fall back to host `os.UserConfigDir()` when given an isolated lookup with empty `HOME`/`XDG_CONFIG_HOME`.
   - `tests/cli` registers the real OS subprocess binary in `testscript.Main` as `snowy-bin` (preserving real OS process tests for background `snowy serve ... &` lifecycle/signals, `stdin` pipes, and binary `version` smoke checks) while registering an in-process `snowy` builtin (resolving only explicitly known path-valued flags and positional arguments against `ts.MkAbs(".")` so non-existent relative paths stay inside `$WORK` and non-path args never collide with `$WORK` files) and an in-process HTTP `waitready` builtin in `testscript.Params.Cmds`.
   - `tests/cli` seeds a single pre-migrated SQLite template file in `TestCLI` and injects fast server defaults (`HashingRounds: MinRounds`, `SQLiteSyncOff`, `DisableShutdownBackup`, `DisableBackgroundWorkers`, `TemplateDB`) into `snowy-bin` strictly inside `tests/cli/cli_test.go`'s `TestMain`.

5. **Parallelism Discipline & `fsnotify` Serialization:**
   - Isolated unit tests across `internal/storage`, `internal/storage/filetree`, `internal/storage/memory`, `internal/lifecycle`, `internal/s3`, `internal/restore`, `internal/filetreescan`, `internal/maintenance`, `internal/backups`, `internal/sse`, `bootstrap`, and `database/migrations` run with `t.Parallel()`.
   - Live `fsnotify`-based tests in `internal/watch/watcher_test.go` intentionally remain serial so concurrent packages do not trigger Linux inotify event-queue overflows (`op:overflow`).
   - `mise.toml` retains `mise run test` (`go test -race ./...`) as the canonical verification task and adds `mise run test:fast` (`go test ./...`) for rapid local inner-loop iteration (~12.8s uncached).

6. **Consolidated CI Race Job, Pre-Baked Runner Image, and gVisor In-Memory `/tmp`:**
   - `.github/workflows/ci.yml` consolidates the four Go test jobs into one `test` (`Test (Go Race)`) job running `go test -race ./...`, sets `TMPDIR=/tmp` and `GOTMPDIR=/tmp` (keeping Go's default disk-backed `GOCACHE` off the 3 GiB `/tmp` tmpfs so parallel test temp dirs never breach SnowyS3's 1 GiB disk floor), and uses job-scoped `GOCACHE` keys.
   - `docker/actions-runner/Dockerfile` (rebuilt by `.github/workflows/runner-image.yml` when runner files, `mise.toml`, `go.mod`/`go.sum`, or `run_tigris.sh` change) pre-downloads `GOMODCACHE` and pre-builds the pinned `tigris-s3-compat` conformance binary alongside a ref stamp file so `tests/conformance/run_tigris.sh` skips `git fetch` + `go run` when the pinned SHA matches (falling back cleanly otherwise).
   - The `alvo-gvisor` ARC runner manifest (`homelab/kube`: `alvo/configs/arc-runners/values.yaml`) mounts a `3Gi` `emptyDir: { medium: Memory }` at `/tmp` (raising pod memory limit to `8Gi`), sets `minRunners: 1`, and uses `imagePullPolicy: Always` so gVisor serves all `t.TempDir()` SQLite/blob I/O purely in RAM without colliding with the `-race` build cache.

## Consequences

- **Empirical Local Speedup (6-core laptop, `-count=1`, all 62 packages):**
  - Full `go test -race ./...` dropped from **>4–5m+ (killed still running)** to **65.6s** (`tests/feature`: 74.0s → 3.4s isolated / 10.0s full; `tests/cli`: 85.6s → 5.2s isolated / 12.4s full; `tests/integration`: 69.9s → 8.4s isolated / 20.3s full; `internal/storage/cas`: >3m → 31.3s isolated; `internal/storage/filetree`: 63.0s → 13.8s isolated).
  - Uncached `mise run test:fast` (no `-race`) completes all 62 packages in **12.8s**.
- **CI & gVisor Overhead Eliminated:** Consolidating 4 test pods into 1, eliminating 242 `-race` `fork/exec` spawns in `tests/cli`, pre-baking `GOMODCACHE` + `tigris-s3-compat`, and moving `/tmp` onto gVisor in-memory `tmpfs` remove the dominant WAN, compilation, and Gofer IPC bottlenecks on `alvo-gvisor`.
- **Intentional Trade-Offs & Guardrails:**
  - `tests.New(t)` no longer wraps feature tests in an enclosing transaction, so `laraveltest.Client.Seed()` cannot be used with `tests.New(t)` (consistent with the codebase's inline-factory convention).
  - Repository branch protection rules referencing the previous split job names (`Test (Unit)`, `Test (CAS & Property)`, `Test (Feature & Integration)`, `Test (CLI)`) must be updated to `Test (Go Race)`.
  - Future tests verifying real migration execution, production bcrypt cost 12, graceful shutdown backups, or `5 MiB` multipart enforcement must explicitly opt out of the fast harness defaults (as existing dedicated tests already do).
