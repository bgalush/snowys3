# Test Suite Audit, Methodology Review, and Cognitive Complexity Sweep

Related: [Test Harness, Property-Testing, and gVisor CI Performance Boundaries](../adr/2026-12-09-test-harness-and-ci-performance-boundaries.md), [Testing and Quality](../../openspec/specs/testing-and-quality/spec.md), [CI and Releases](../../openspec/specs/ci-and-releases/spec.md)

## Question

At `v0.9.0` (and after [PR #73](https://github.com/bgalush/snowys3/pull/73)), SnowyS3's Go test suite had grown past 1:1 parity with production code (**96,740 LOC** across 178 `*_test.go` + `tests/tests.go` files vs. ~95k LOC of production Go), while `gocognit` was excluded on `*_test.go` in `.golangci.yml` and `.golangci-complexity.yml`. This investigation asked:

1. How much of the test suite is redundant unit/mock duplication of behaviors already covered by black-box S3 integration tests (`tests/integration/`), Control-Plane HTTP feature tests (`tests/feature/`), stateful `rapid` property tests, and CLI `.txtar` end-to-end scripts (`tests/cli/`)?
2. What is the cognitive complexity distribution (`gocognit`) across test code, and what structural patterns drive extreme complexity scores?
3. Where is test helper code under-abstracted (copy-pasted boilerplate) versus over-abstracted (unnecessary fakes, thin wrappers, artificial package splits)?
4. What silent bugs, OpenSpec/ADR violations, and genuine end-to-end/CLI/fuzz testing gaps exist beneath the high test line count?
5. Can we cut >20% of test code net, shift weight toward integration/E2E/CLI coverage, eliminate every test function above `gocognit > 25`, and permanently enforce `gocognit` on `*_test.go` in CI?

## Approach

1. **Baseline Inventory & Complexity Measurement:** Audited all 178 Go test/harness files and 16 CLI `.txtar` scripts across four domains (`internal/storage/` + `filetreescan`/`watch`/`maintenance`; `internal/{s3,sigv4,s3auth,sse}` + `tests/integration/`; `tests/feature/` + `internal/cli/` + `tests/cli/` + `internal/server/` + `database/migrations/` + small Control-Plane packages; `internal/{lifecycle,restore,vectors,audit,metrics,webhook,notifications,backups}`). Ran `golangci-lint` with `gocognit` enabled on `*_test.go` (thresholds `> 20`, `> 25`, `> 35`, `> 50`).
2. **Cross-Layer Redundancy Mapping:** Mapped unit tests against existing black-box coverage in `tests/integration/`, `tests/feature/`, `tests/cli/testdata/script/*.txtar`, `rapid` state machines, and `tests/conformance/` (Tigris & Ceph), preserving every mandatory requirement in [Testing and Quality](../../openspec/specs/testing-and-quality/spec.md) and production-default boundary test in [Test Harness, Property-Testing, and gVisor CI Performance Boundaries](../adr/2026-12-09-test-harness-and-ci-performance-boundaries.md).
3. **Shared Foundations & Refactoring:** Introduced minimal, acyclic test abstractions (`internal/testutil`, `tests/tests.go`, `internal/storage/storagetest`, suite-local `s3_helpers_test.go` / `helpers_test.go` / `harness_test.go`), cut redundant unit/mock suites, migrated unique edge cases up to black-box suites, closed identified E2E/CLI/crash/fuzz gaps, and removed the `_test.go` exemption from `gocognit` in `.golangci.yml`, `.golangci-complexity.yml`, and `lefthook.yml`.
4. **Reproducible Verification:**
   ```sh
   mise run check
   mise run complexity
   go test -race -count=5 ./internal/watch/...
   go test -run '^Fuzz' ./...
   ```

## Findings

### 1. Quantitative Before / After Impact (vs. `origin/main` at `f49cd38`)

| Metric | Baseline (`origin/main`) | Post-Sweep | Delta |
| :--- | ---: | ---: | ---: |
| `*_test.go` + `tests/tests.go` LOC | 96,740 (178 files) | **56,236** (171 files) | **-40,504 (-41.9%)** |
| All test + test-helper Go LOC *(incl. `storagetest/`, `testutil/`)* | 96,905 (179 files) | **58,899** (180 files) | **-38,006 (-39.2%)** |
| CLI E2E `.txtar` scripts (`tests/cli/testdata/script/`) | 1,365 (16 scripts) | **1,612** (18 scripts) | **+247 (+18.1%)** |
| Native Go Fuzz targets (`Fuzz*`) | 29 | **30** | **+1** *(all 29 original preserved)* |
| Test functions `gocognit > 50` | 79 *(peak 267)* | **0** | **-100%** |
| Test functions `gocognit > 35` *(blocking CI gate)* | 144 | **0** | **-100%** |
| Test functions `gocognit > 25` *(advisory threshold)* | 262 | **0** *(peak 25)* | **-100%** |
| `time.Sleep` calls in `internal/watch/watcher_test.go` | 1 *(spec violation)* | **0** | **Fixed** |

The test pyramid inverted in the desired direction: black-box `tests/integration/` (10,213 LOC) is now the single largest Go test suite, `tests/cli/` `.txtar` E2E coverage expanded (+18.1%), and heavy unit/mock layers dropped 42%–72%.

#### Per-Subsystem Reduction Summary

| Subsystem | Baseline LOC | Post-Sweep LOC | Delta | % Change |
| :--- | ---: | ---: | ---: | ---: |
| `internal/storage/` *(incl. `cas`, `filetree`, `memory`, `layout`, `quota`, `storagetest/`)* | 20,324 | 10,107 | -10,217 | -50.3% |
| `internal/cli/` | 11,245 | 5,539 | -5,706 | -50.7% |
| `internal/s3/` | 9,229 | 3,758 | -5,471 | -59.3% |
| `tests/integration/` | 13,683 | 10,213 | -3,470 | -25.4% |
| `tests/feature/` | 12,254 | 9,533 | -2,721 | -22.2% |
| `internal/lifecycle/` | 3,006 | 1,193 | -1,813 | -60.3% |
| `internal/vectors/` | 2,487 | 1,393 | -1,094 | -44.0% |
| `database/migrations/` | 1,348 | 384 | -964 | -71.5% |
| `internal/restore/` | 2,552 | 1,628 | -924 | -36.2% |
| `internal/server/` | 3,333 | 2,435 | -898 | -26.9% |
| `internal/audit/` | 1,929 | 1,125 | -804 | -41.7% |
| `internal/metrics/` | 1,256 | 693 | -563 | -44.8% |
| `internal/filetreescan/` | 1,130 | 637 | -493 | -43.6% |
| `internal/watch/` | 1,630 | 1,154 | -476 | -29.2% |
| `internal/notifications/` | 841 | 438 | -403 | -47.9% |
| `internal/maintenance/` | 1,042 | 652 | -390 | -37.4% |
| `actions/` + `middleware/` + `internal/openapi/` | 628 | 79 | -549 | -87.4% |
| `internal/webhook/` + `sse/` + `sigv4/` + `s3auth/` + `backups/` | 6,033 | 4,815 | -1,218 | -20.2% |
| `bootstrap/` + `commands/` + `services/` + `sqlitex/` + `deviceauth/` + `apireq/` + `naming/` | 1,699 | 1,564 | -135 | -7.9% |
| `tests/tests.go` + `tests/cli/cli_test.go` + `internal/testutil/` | 1,256 | 1,559 | +303 | +24.1% |

### 2. Root Causes of Test Redundancy and High Cognitive Complexity

1. **Vertical duplication across test tiers:** S3 CRUD, checksums, headers/tags, versioning, Object Lock, PAB, website hosting, notifications, and lifecycle rules were tested up to four separate times—in per-backend `backend_test.go`, root `internal/storage/*_test.go`, `internal/s3/*_test.go` (including 3 fake `httptest.NewServer` `Test*AWSSDKv2WireInterop` unit tests), and black-box `tests/integration/`. Similarly, almost every CLI subcommand had both a live `.txtar` script and a 200–1,087 LOC `httptest` mock-server test in `internal/cli/` (e.g., `internal/cli/bucket_vectors_test.go` at 1,087 LOC of mocks).
2. **Horizontal 3-way copy-paste across storage backends:** Seven stateful `rapid` files across `cas/`, `filetree/`, and `memory/` totaled 3,723 LOC of near-identical state machines; unifying them into `internal/storage/storagetest` while retaining package-internal white-box invariant hooks cut >2,100 LOC net.
3. **Nested multi-backend god-tests drove almost every `gocognit > 35` hotspot:** Top complexity scores (`267`, `245`, `197`, `197`, `193`, `191`, `177`, `140`, `133`, `130`, `126`, `116`, `114`) came from placing 200–500 LOC sequential flows inside `for _, kind := range backends { t.Run(..., func(t *testing.T) { ... }) }` with 30–60 inline `if err != nil { t.Fatalf(...) }` branches (+3/+4 cognitive complexity per check) or bundling 5–10 unrelated `t.Run` blocks into one function. Introducing `Must*` action helpers (`s3Helper`, `storagetest.Actions`) and extracted `verify*` phase functions flattened every test function to `gocognit <= 25`.
4. **Duplicated parser/schema/middleware checks:** Eight `internal/s3/*_xml_test.go` files repeated identical `DecodeXML` security vectors even though all 13 parsers funnel through `s3.DecodeXML`; six `tests/feature/` files independently re-tested strict-audit `503` middleware; two `database/migrations/` files mirrored ~120 column names of one squashed v1 migration.

### 3. Abstraction Mismatches Identified and Corrected

- **Under-abstracted boilerplate promoted to shared harnesses:**
  - `internal/testutil/`: `SyncBuffer` (replaced 6+ copies), `SpawnAndKillAtReady` (replaced 4× 55-line `SIGKILL` subprocess runners), `AssertValidPrometheus` (replaced a 232-line hand-rolled Prometheus text parser in `internal/metrics/metrics_test.go` using `github.com/prometheus/common/expfmt`, already in `go.mod`).
  - `tests/tests.go`: automatic `VectorCleaner`/`Vectors` cleanup in `tests.New`, `NewWithEnv`, `DoServerJSON`/`JSONResp`, and exported `ExtractSetupToken`.
  - `internal/storage/storagetest/` (strictly acyclic): `NewDBEnv` (replaced 9 copy-pasted DB/layout/gate/quota setups), flat `Actions` (`Must*` helpers), and unified `RunCoreStateMachine` / `RunVersioningStateMachine` / `RunObjectLockStateMachine`.
  - Suite-local helpers: `tests/integration/s3_helpers_test.go` (`s3Helper`, `checksumFields`, `forEachBackend`) + consolidated `harness_test.go` (`doBrowserPost`, `doRawHTTP`, `doHostHTTP`, `doSignedRawS3`, `createMember`, `recordingAuditSink`), `tests/feature/helpers_test.go`, `internal/cli/harness_test.go`, `internal/s3/testhelpers_test.go`, and `internal/restore/helpers_test.go`.
- **Over-abstraction & anti-patterns removed:**
  - Collapsed 27 one-line `with*` option wrappers in `tests/integration/harness_test.go` to 9 core options + `withConfig`.
  - Deleted unnecessary in-memory fakes (`fakeMemoryQuota`, `fakeMetrics`, `fakeMetricsPruner`) where real lightweight structs exist, `newBucketsTestClient` (3-line wrapper), `versioning_plan_test.go` (1-line switch helpers), and `factories.*` self-tests in `internal/s3auth/auth_test.go`.
  - Unified `internal/cli/*_test.go` onto `package cli` (eliminating 5× duplication of home-isolation and server harnesses caused by an artificial `package cli_test` split, since true black-box CLI coverage lives in `tests/cli/`).

### 4. Methodology Bugs, Spec/ADR Violations & Genuine Testing Gaps Fixed

- **Silent coverage bug in `memory` rapid suite:** `internal/storage/memory/rapid_test.go` previously enforced the 5 MiB `storage.MinMultipartPartSize` while generating payloads ≤ 4 KiB, so multi-part (`> 1` part) completion never succeeded on `memory`. Fixed by adding construction-time test-only `memory.WithMinMultipartPartSize` option on `memory.NewWithOptions` (matching `cas` and `filetree`) and running unified 64 KiB multipart rapid tests across all three backends.
- **OpenSpec & ADR violations corrected:**
  - Eliminated `time.Sleep(10ms)` (replaced with stack-frame-filtered `assertNoWatchGoroutines`) and removed `t.Parallel()` on two live `fsnotify` tests in `internal/watch/watcher_test.go`.
  - Removed the stray `SKIP_RAPID=1` env gate in CAS versioning rapid tests.
  - Replaced un-templated full SQLite migrations in `quota_test.go`, `memory/backend_test.go`, `tls_hsts_test.go`, and `openapi_test.go` with `testutil.OpenMigratedApp` / `tests.StartServer`.
  - Replaced flaky `time.Sleep` waits with virtual-clock `Travel`, channel barriers, or deterministic `Close(ctx)` drains across `headers_tagging_test.go`, `quota_test.go`, `vectors/{manager,cleaner}_test.go`, and `notifications/dispatcher_test.go`.
  - Fixed 9 unchecked `io.ReadAll` error discards in `tests/integration/encryption_test.go`, hand-coded fake `CREATE TABLE webhooks` DDL in `internal/notifications/dispatcher_test.go`, a dead no-op `watch.New` block and misplaced unit test in `tests/feature/observability_audit_test.go`, duplicate `[!exec:sh] skip` in `s3_checksums.txtar`, and parallel `golangci-lint` lock contention in `lefthook.yml`.
- **High-value E2E, CLI, crash, and fuzz gaps closed:**
  - **S3 integration (`tests/integration/`):** Cross-part byte-range `GetObject` spanning multipart part boundaries (including SSE-S3 & SSE-C); concurrent same-bucket/key S3 operations under `-race`; presigned `HeadObject`/`DeleteObject`/`UploadPart` + expired/tampered `403` rejections; cross-kind encrypted `CopyObject`/`UploadPartCopy`; lifecycle expiration × Object Lock interaction; black-box `GetObjectAttributes`/`?partNumber=2` after out-of-band filetree scan; end-to-end `X-Forwarded-Proto: https` virtual-hosted multipart `<Location>`; 0-byte SSE-C; zero-SQLite-writes notification dispatch (`PRAGMA data_version`); and `expfmt` validation of live `/snowy/metrics` scrapes.
  - **CLI `.txtar` (`tests/cli/testdata/script/`):** Added `backup_and_scan.txtar` (durable `bucket scan` + `backup create|list|download|delete` + `restore` with real CAS/filetree objects & vectors) and `init_and_notifications.txtar` (production-mode `snowy init` setup-token redemption + `bucket notification` CRUD + live `webhook deliveries`); expanded `versioning_tagging_lifecycle.txtar` (live past-UTC-Date lifecycle expiration), `control_plane_cli.txtar` (`token`/`key` `update|delete`), and `website.txtar`.
  - **Fuzz, crash & edge security:** Added `FuzzCompileFilter` (`internal/vectors/filter_fuzz_test.go`) verifying untrusted JSON metadata filter → SQL compilation never panics, executes cleanly on SQLite, and never interpolates user strings unparameterized; added `SIGKILL`-during-overwrite checks in `cas/crash_test.go` and `filetree/crash_test.go`; added `validateOptionalVectorsDB` symlink checks, `installVectorsFn` post-swap failure test, `FiletreeReconciler` missing-file/deleted-bucket test, and `parseRetryAfter` HTTP-date / SSRF fast-fail tests.
- **Permanent Complexity Ratchet:** Removed `gocognit` from the `_test.go` exclusion rules in `.golangci.yml`, `.golangci-complexity.yml`, and `lefthook.yml`, and synced [Testing and Quality](../../openspec/specs/testing-and-quality/spec.md) so blocking (`> 35`) and advisory (`> 25`) cognitive complexity ceilings now govern both production and test Go code.

## Sources

- [Testing and Quality Specification](../../openspec/specs/testing-and-quality/spec.md)
- [Test Harness, Property-Testing, and gVisor CI Performance Boundaries](../adr/2026-12-09-test-harness-and-ci-performance-boundaries.md)
- [`.golangci.yml`](../../.golangci.yml) and [`.golangci-complexity.yml`](../../.golangci-complexity.yml)
- [Pull Request CI Workflow](../../.github/workflows/ci.yml) and [Scheduled Fuzz Workflow](../../.github/workflows/fuzz.yml)
