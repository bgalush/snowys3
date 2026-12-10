## 1. Error Table & Typed Domain Enums

- [x] 1.1 Unify storage error metadata in `internal/storage/errors.go` (`ErrorDescriptor`, `LookupError`, explicit `DeleteMarkerError` handling without slice-order fragility) and deduplicate `internal/s3/errors.go` to delegate storage errors to `storage.LookupError`
- [x] 1.2 Introduce typed domain enums (`VersioningStatus`, `LockMode`, `LegalHoldStatus`, `BlobEncoding`, `SSEMode`, `SSEAlgorithm`) in `internal/storage` and update callers across the repository while preserving exact wire/JSON/SQL strings
- [x] 1.3 Refactor `storage.NormalizeAndValidateNotificationConfig` (`gocognit <= 35`) and add explicit versioning/delete-marker/noncurrent promotion state-transition helpers in `internal/storage/versioning.go`

## 2. Shared SQLite Helpers, Composed Interfaces & Centralized Bucket-Config CRUD

- [x] 2.1 Add canonical `SQLiteBucketRow` helpers in `internal/storage/bucket_row.go` and extract `internal/storage/sqlitecommon` (`SelectBucketByName`, `ObjectHTTPHeaders`, user-metadata codecs, nullable string helpers, `object_parts` SQL helpers, object tagging helpers, `VersionListAcc`)
- [x] 2.2 Decompose `internal/storage/backend.go` into `CoreBackend` + optional capability interfaces (`BucketConfigBackend`, `VersionedBackend`, `LockableBackend`, `EncryptedBackend`, `MultipartReaper`, `BlobStore`, `PurgeableBackend`, `WriterGateProvider`, `BucketConfigObserver`)
- [x] 2.3 Implement centralized SQLite bucket-config CRUD in `internal/storage/bucket_config.go` and wire `storage.Store` capability checks + `BucketConfigObserver` RAM sync

## 3. Storage Backend Mega-File Decomposition & Complexity Reduction

- [x] 3.1 Split `internal/storage/cas/backend.go` (6,067L) into focused domain files (< ~800 LOC target), adopt `sqlitecommon` and centralized bucket-config CRUD, and refactor `ListObjectsV2`, `RenameObject`, `commitUploadPartUnderDigestLock`, and `ListMultipartUploads` to `gocognit <= 35`
- [x] 3.2 Split `internal/storage/filetree/backend.go` (4,428L) into focused domain files (< ~800 LOC target), adopt `sqlitecommon`, remove stub methods and duplicated bucket-config CRUD, and refactor `CopyObject`, `commitStagedObjectWithRoot`, and `ListObjectsV2` to `gocognit <= 35`
- [x] 3.3 Split `internal/storage/memory/backend.go` (4,970L) into focused domain files (< ~800 LOC target), replace SQLite bucket-config duplication with standalone gate-less adapter + `OnBucketConfigChanged` sync, adopt shared versioning helpers, and refactor `CompleteMultipartUpload` and `ListMultipartUploads` to `gocognit <= 35`

## 4. S3 Handlers Split & Watcher State Machine

- [x] 4.1 Split `internal/s3/object_handlers.go` (1,050L) and `internal/s3/bucket_handlers.go` (1,030L) into cohesive logical handler files
- [x] 4.2 Refactor `internal/watch/watcher.go` lifecycle, debounce, overflow, and bucket recovery state transitions into explicit state-machine types and helpers

## 5. Post-Phase-0 Rebase, Nested Config Structs & Verification

- [ ] 5.1 Fetch and rebase onto `origin/project_retrospective_v1` once Phase 0 merges
- [ ] 5.2 Create `internal/config` with cohesive nested config structs (`StorageConfig`, `HTTPConfig`, `SecurityConfig`, `AuditConfig`, `MaintenanceConfig`, `TelemetryConfig`) and migrate `cli.ServeConfig`, `server.Config`, `bootstrap.Config`, `services.Options`, `services.Services`, and `tests/integration/harness_test.go`
- [ ] 5.3 Refactor `internal/server.Server.dispatch` to `gocognit <= 35`
- [ ] 5.4 Run `mise run check` (`fmt:check`, `vet`, `lint`, `spec:validate`, `test -race`, `build`) and verify zero `gocognit > 35` issues across all touched packages
- [ ] 5.5 Archive `openspec/changes/v1-storage-and-core-architecture` into `openspec/changes/archive/` and open PR targeting `project_retrospective_v1`
