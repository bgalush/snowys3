# Proposal

## Why

The `v0.8.0` storage layer and server wiring accumulated ~15.5k LOC across three monolithic `backend.go` files (`cas`, `filetree`, `memory`), 3× duplicated SQLite bucket-configuration CRUD, a 49-method monolithic `storage.Backend` interface with stub rejections and ad-hoc type assertions, 6× flat copies of 44–70 configuration fields across `cli`/`server`/`bootstrap`/`services`/tests, dual S3 error tables with order-dependent `DeleteMarkerError.Unwrap()`, bare-string domain enums, and 11 `gocognit > 35` complexity hotspots in storage/S3/server code. Refactoring these internal foundations first gives Phases 2–7 clean, decoupled seams without altering any externally observable v0.8.0/v1 behavior.

## What Changes

- **Centralized SQLite bucket-configuration store**: Move the 20 bucket-configuration CRUD operations (`SetBucketVersioning`, `Get/Put/DeleteBucket{Tagging,Lifecycle,Encryption,Website,Notification}`, `Get/Put/DeletePublicAccessBlock`, `Get/PutObjectLockConfiguration`) into a single SQLite bucket-config store orchestrated by `storage.Store` (with a lightweight in-RAM adapter on `memory.Backend` solely for standalone gate-less unit tests and a `BucketConfigObserver` sync hook for SQLite-attached memory buckets).
- **Shared SQLite helpers (`internal/storage/sqlitecommon`)**: Deduplicate `BucketRow`, `ObjectHTTPHeaders`, user-metadata codecs, nullable string helpers, `object_parts` select/count/batch-insert SQL, object tagging SQL, and `VersionListAcc` across `cas`, `filetree`, and `memory`.
- **Composed capability interfaces (`internal/storage/backend.go`)**: Decompose `storage.Backend` into `CoreBackend` plus focused optional capabilities (`BucketConfigBackend`, `VersionedBackend`, `LockableBackend`, `EncryptedBackend`, `MultipartReaper`, `BlobStore`, `PurgeableBackend`, `WriterGateProvider`, `BucketConfigObserver`), eliminating `filetree` stub methods and unexported router type assertions.
- **Domain file decomposition & complexity reduction**: Split `cas/backend.go` (6,067L), `memory/backend.go` (4,970L), `filetree/backend.go` (4,428L), `s3/object_handlers.go` (1,050L), and `s3/bucket_handlers.go` (1,030L) into focused domain files (< ~800 LOC target), and refactor all 11 `gocognit > 35` functions in `internal/storage`, `internal/s3`, and `internal/server` to `<= 35`.
- **Single-source-of-truth S3 error table & typed domain enums**: Unify `internal/storage/errors.go` and `internal/s3/errors.go` around one canonical storage error metadata table with explicit `DeleteMarkerError` handling (removing slice-order fragility), and introduce typed enums (`VersioningStatus`, `LockMode`, `LegalHoldStatus`, `BlobEncoding`, `SSEMode`, `SSEAlgorithm`) preserving exact wire/JSON/SQL string values.
- **Explicit state-transition helpers**: Centralize versioning/delete-marker/noncurrent promotion transitions in `internal/storage` and refactor `internal/watch/watcher.go` lifecycle/recovery/debounce state transitions into explicit state helpers.
- **Cohesive nested configuration structs (`internal/config`)**: Replace the 6 flat 44–70 field config copies across `internal/cli`, `internal/server`, `bootstrap`, `services`, and `tests/integration/harness_test.go` with shared nested structs (`StorageConfig`, `HTTPConfig`, `SecurityConfig`, `AuditConfig`, `MaintenanceConfig`, `TelemetryConfig`).

## Capabilities

### New Capabilities

<!-- Pure internal architecture refactor; zero external or spec-level behavioral changes (`skip_specs: true`). -->

### Modified Capabilities

<!-- None: all canonical S3, Control-Plane, CLI, SQLite schema, and storage behavioral requirements remain unchanged. -->

## Impact

- **Internal packages**: `internal/storage/`, `internal/storage/sqlitecommon/` (new), `internal/storage/cas/`, `internal/storage/filetree/`, `internal/storage/memory/`, `internal/s3/`, `internal/watch/`, `internal/config/` (new), `internal/server/`, `internal/cli/`.
- **Wiring & tests**: `bootstrap/`, `services/`, `actions/`, `handlers/`, `tests/integration/harness_test.go`, and unit/rapid tests updated for typed enums, composed interfaces, and nested configs.
- **Compatibility**: Zero breaking changes to CLI flags, env vars, HTTP/S3 wire formats, SQLite schema, or on-disk storage layout.
