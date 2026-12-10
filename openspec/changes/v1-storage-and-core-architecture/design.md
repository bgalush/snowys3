# Design

## Context

SnowyS3's storage engine evolved across ten phases from a single CAS prototype to three full backends (`cas`, `filetree`, `memory`) supporting versioning, Object Lock, SSE-S3/SSE-C, checksums, lifecycle, tags, Public Access Block, static websites, and event notifications. All methods landed in three monolithic `backend.go` files totaling 15,465 LOC, with `storage.Backend` growing to 49 methods, bucket configuration CRUD duplicated 3×, and configuration structs flat-copied across 6 layers (`cli` → `server` → `bootstrap` → `services.Options` → `services.Services` → `tests/integration`).

## Goals / Non-Goals

**Goals:**
- Keep 100% behavioral, wire, SQLite, and CLI compatibility verified by `mise run check`.
- Eliminate 3× duplicated SQLite bucket-config CRUD and `filetree` stub methods.
- Decompose storage and S3 mega-files into cohesive domain files targeting `< ~800` LOC per file.
- Reduce every `gocognit > 35` function in `internal/storage`, `internal/s3`, and `internal/server` to `<= 35`.
- Eliminate error-table drift between `internal/storage` and `internal/s3` and remove slice-order coupling in `DeleteMarkerError.Unwrap()`.
- Replace bare-string storage state constants with typed Go enums while preserving wire/SQL/JSON strings.
- Make versioning/noncurrent promotion and `watch.Watcher` lifecycle state transitions explicit.
- Consolidate the 6 flat config structs onto shared cohesive nested structs in `internal/config`.

**Non-Goals:**
- Changing SQLite schema or migrations (Phase 2).
- Changing Control-Plane REST routes or CLI flags/names (Phases 3, 5, 6).
- Tightening `.golangci.yml` repo-wide to `<= 35` (Phase 7; Phase 1 clears all hotspots in touched packages).

## Decisions

### 1. Composed Capability Interfaces & Centralized SQLite Bucket-Config Store
- `internal/storage/backend.go` defines:
  - `CoreBackend`: bucket lifecycle (`Kind`, `CreateBucket`, `GetBucket`, `ListBuckets`, `UpdateBucket`, `DeleteBucket`), object CRUD (`PutObject`, `GetObject`, `HeadObject`, `ListObjectParts`, `DeleteObject`, `ListObjectsV2`, `CopyObject`, `RenameObject`), multipart (`CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListMultipartUploads`, `ListParts`), object tagging (`Get/Put/DeleteObjectTagging`), and `ListLifecycleObjectPage`.
  - Optional capability interfaces:
    - `VersionedBackend`: `ListObjectVersions(ctx, in)` (versioning capability marker; `cas` & `memory` implement it, `filetree` does not—for `filetree`, `Store.ListObjectVersions` delegates cleanly via `filetree`'s unversioned listing or `ListObjectVersions` on `CoreBackend` while `VersionedBackend` gates `SetBucketVersioning`). Specifically: keeping `ListObjectVersions` on `CoreBackend` (since AWS S3 allows `ListObjectVersions` on unversioned/filetree buckets returning single `"null"` versions) and defining `VersionedBackend` (`SupportsVersioning() bool` or `VersioningCapability`) + `LockableBackend` (`GetObjectRetention`, `PutObjectRetention`, `GetObjectLegalHold`, `PutObjectLegalHold`) + `EncryptedBackend` (`CanEncrypt() bool`) + `BucketConfigBackend` (20 bucket-config CRUD methods) + `MultipartReaper` + `BlobStore` + `PurgeableBackend` + `WriterGateProvider` (`WriterGate() *sqlitex.WriterGate`) + `BucketConfigObserver` (`OnBucketConfigChanged(bkt Bucket)`).
  - `Backend` embeds `CoreBackend`, `BucketConfigBackend`, and `LockableBackend` and continues to be implemented by `*storage.Store`.
- `internal/storage/bucket_config.go` implements the single SQLite `buckets` table CRUD store (`sqliteBucketConfigStore`) backed by `WriterGate` discovered from configured backends (`cas`, `filetree`, or SQLite-attached `memory`).
  - `Store` enforces backend capability guards centrally:
    - `SetBucketVersioning`: requires `VersionedBackend` (rejects `filetree` with `400 InvalidBucketState`), enforces Object Lock non-suspension (`409 InvalidBucketState`).
    - `Get/PutObjectLockConfiguration`: requires `LockableBackend` (`Get` returns `ErrObjectLockConfigurationNotFound` on `filetree`, `Put` rejects `filetree` with `400 InvalidBucketState`, requires `VersioningEnabled` with `409 InvalidBucketState`).
    - `Get/Put/DeleteBucketEncryption`: requires `EncryptedBackend` (`Get` returns `ErrServerSideEncryptionConfigurationNotFound` on `filetree`, `Put` rejects `filetree` with `400 InvalidBucketState`, checks `eb.CanEncrypt()` returning `ErrSSENotConfigured`, `Delete` is idempotent after bucket existence check).
    - `Get/Put/DeleteObjectRetention` & `Get/Put/DeleteObjectLegalHold`: routed to `LockableBackend`; non-lockable backends (`filetree`) validate key/syntax, verify bucket exists, and return `400 InvalidRequest: Bucket is missing ObjectLockConfiguration`.
    - `Get/Put/DeleteBucket{Tagging,Lifecycle,Website,Notification}` and `Get/Put/DeletePublicAccessBlock`: execute directly against SQLite `buckets` table in one place!
  - After every SQLite bucket-config mutation, if the target backend implements `BucketConfigObserver` (`memory.Backend`), `Store` pushes the updated `Bucket` snapshot (and tags if changed) so RAM mirrors stay strictly consistent.
  - Standalone gate-less `memory.Backend` (unit tests with `gate == nil` and `cas == nil && filetree == nil`) implements `BucketConfigBackend` in pure RAM without any SQLite code.

### 2. Shared SQLite Helpers (`internal/storage/sqlitecommon`)
- `internal/storage/bucket_row.go` defines canonical `SQLiteBucketRow` + `SelectBucketRow` + `ListBucketRows` in package `storage` so `router.go`, `bucket_config.go`, and `sqlitecommon` share one exact definition with zero import cycles.
- `internal/storage/sqlitecommon` (importing `internal/storage`) provides shared SQL/row helpers for `cas`, `filetree`, and `memory`:
  - `SelectBucketByName`, `SelectBucketByNameAndKind`
  - `ObjectHTTPHeaders` (6 standard HTTP header columns + normalization/hydration)
  - `EncodeUserMetadata` / `DecodeUserMetadata`
  - `OptionalStringPtr` / `DerefString` / `NowUTC`
  - `ObjectParts`: `SelectObjectPartsPage`, `SelectObjectPart`, `CountObjectParts`, `InsertObjectPartsBatch`
  - `ObjectTagging`: `DecodeObjectTags`, `EncodeObjectTags`
  - `VersionListAcc`: unified version/delete-marker/common-prefix listing accumulator for `ListObjectVersions`

### 3. Unified Single-Source-of-Truth Error Table & Typed Enums
- `internal/storage/errors.go` holds the canonical `ErrorDescriptor` (`HTTPStatus`, `Code`, `DefaultMessage`) for every storage sentinel and exports `LookupError(err error) (ErrorDescriptor, bool)` (handling `*S3Error`, `*DeleteMarkerError`, `*NotModifiedError`, and sentinel mappings explicitly without slice-order reliance).
  - Specifically, `LookupError` inspects `errors.As(err, &dmErr)` explicitly first: `MethodNotAllowed == true` → `405 MethodNotAllowed`, `MethodNotAllowed == false` → `404 NoSuchKey`. `DeleteMarkerError.Unwrap()` remains backward-compatible for `errors.Is` callers while no longer relying on slice order in any mapping loop.
- `internal/s3/errors.go` delegates all `storage.*` error resolution directly to `storage.LookupError` and keeps only `sigv4`, `s3auth`, and S3-protocol-specific (`MalformedXML`, `MalformedPolicy`, etc.) sentinels.
- Typed enums in `internal/storage`:
  - `VersioningStatus` (`VersioningUnversioned`, `VersioningEnabled`, `VersioningSuspended`)
  - `LockMode` (`RetentionModeGovernance`, `RetentionModeCompliance`)
  - `LegalHoldStatus` (`LegalHoldOn`, `LegalHoldOff`)
  - `BlobEncoding` (`BlobEncodingRaw`, `BlobEncodingAES256GCMV1`)
  - `SSEMode` (`SSEModeNone`, `SSEModeSSES3`, `SSEModeSSEC`)
  - `SSEAlgorithm` (`SSEAlgorithmNone`, `SSEAlgorithmAES256`)
  - Each enum preserves exact wire/JSON/SQL string representation and implements `Valid()` / `String()` where helpful.

### 4. Storage, S3 & Watcher File Decomposition + Explicit State Helpers
- `internal/storage/cas/`: split `backend.go` into `backend.go`, `buckets.go`, `objects.go`, `copy_rename.go`, `listing.go`, `multipart.go`, `versioning.go`, `lock.go`, `tags.go`, `blobs.go`, `rows.go`.
- `internal/storage/filetree/`: split `backend.go` into `backend.go`, `buckets.go`, `objects.go`, `copy_rename.go`, `listing.go`, `multipart.go`, `tags.go`, `rows.go`.
- `internal/storage/memory/`: split `backend.go` into `backend.go`, `buckets.go`, `bucket_config.go`, `objects.go`, `copy_rename.go`, `listing.go`, `multipart.go`, `versioning.go`, `lock.go`, `tags.go`, `blobs.go`.
- `internal/s3/`: split `object_handlers.go` (`object_read.go`, `object_write.go`, `object_delete.go`, `object_tagging.go`) and `bucket_handlers.go` (`bucket_handlers.go`, `bucket_config_handlers.go`, `bucket_listing_handlers.go`) where cohesive.
- `internal/storage/versioning.go`: explicit state-transition helpers for versioning status transitions, write-version planning (unversioned overwrite vs enabled new version vs suspended null overwrite), delete-marker insertion, and noncurrent-version promotion.
- `internal/watch/watcher.go`: explicit `watcherLifecycleState` enum (`stateIdle`, `stateRunning`, `stateStopping`, `stateClosed`) with explicit transition/queue helper methods (`transitionToRunning`, `transitionToStopping`, `markClosed`, `scheduleDebounceLocked`, `enqueueOverflowLocked`, `enqueueBucketRecoveryLocked`, `popNextWorkLocked`).

### 5. Cohesive Nested Config Structs (`internal/config`)
- Introduce `internal/config` defining:
  - `StorageConfig`: directories, `DefaultBucketType`, quotas, `MultipartTTL`
  - `HTTPConfig`: listen/public/S3/website domains, allowed hosts, trusted proxies, TLS paths, shutdown timeouts
  - `SecurityConfig`: master keys, bootstrap admin credentials, `AllowMemberBucketCreate`, `DefaultBlockPublicAccess`, `HashingRounds`
  - `AuditConfig`: level, mode, file rotation settings, PII redaction, audit webhook settings
  - `MaintenanceConfig`: worker concurrency, scrubber/backup/lifecycle intervals, watch spec/debounce, `DisableBackgroundWorkers`
  - `TelemetryConfig`: log level/format, `MetricsPublic`, webhook delivery transport settings
- `cli.ServeConfig`, `server.Config`, `bootstrap.Config`, `services.Options`, `services.Services`, and `tests/integration/harness_test.go` compose these shared structs directly (eliminating 6× field-by-field forwarding). Applied right after rebasing onto Phase 0.

## Risks / Trade-offs

- **Large refactor blast radius**: Mitigated by landing each vertical slice sequentially and running `go test -race` after every slice before moving to the next.
- **Phase 0 merge coordination**: All storage/S3/watcher/error/enum work is cleanly disjoint from Phase 0 (`encryption_handlers.go`, `s3/handler.go`, `actions/bootstrap.go`, `handlers/tokens/`, `routes/web.go`, `bootstrap/app.go`, `services/services.go`, `internal/server/server.go`). Config nesting and `server.dispatch` refactoring are sequenced after rebasing onto Phase 0 so there are zero merge conflicts.
- **SQLite-attached `memory` bucket config sync**: Handled via `BucketConfigObserver` invoked inside `Store` after SQLite commits, and covered by existing `router_test.go`, `object_lock_test.go`, `lifecycle_test.go`, and `versioning_test.go`.
