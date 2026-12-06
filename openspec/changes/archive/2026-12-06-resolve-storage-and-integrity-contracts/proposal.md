# Proposal

## Why

Inspecting the four storage specifications against `bootstrap/app.go`, `go.laravel.com@v0.2.0`'s `db/sqlite` driver, and cross-platform POSIX/Windows constraints revealed an immediate SQLite path-resolution defect and several underspecified concurrency, schema, and recovery contracts. Resolving these storage invariants before implementation prevents data loss, blob leaks, and `SQLITE_BUSY` pool starvation.

## What Changes

- Fix the `storage-buckets` layout contract (`db/snowy.sqlite` + `db/snowy.lock` + absolute `filepath.Abs` resolution), clarify `memory_max_bytes` rejection (no LRU eviction), freeze canonical SQLite schema & metadata limits (`Content-Type`, 2 KiB `x-amz-meta-*`), and cover conditional `GetObject`/`HeadObject`/`CopyObject` headers.
- Resolve `storage-cas` `object_segments` (`blob_offset` for zero-copy `UploadPartCopy`), 0-byte objects, multipart S3 limits (`EntityTooSmall`, `1..10000`, unused part cleanup), per-digest locking + Windows `0444` unlink + corrupted blob healing, and active-staging sweeper protection.
- Specify `storage-filetree` `os.Root` kernel containment, POSIX file/directory collisions (`409 Conflict`), multipart concatenation + ETag, `RenameObject` failure rollback, and chunked `StartOnce` scan workflows.
- Clarify `storage-quotas-and-integrity` overwrite/`RenameObject` quota math, split-volume `disk_min_free_bytes` checks, `.tmp`-staged `VACUUM INTO` backups, and `snowy restore` split-dir + `db/snowy.lock` reconciliation.

## Capabilities

### New Capabilities

### Modified Capabilities
- `storage-buckets`: Clarify `memory_max_bytes` hard rejection, absolute `db/snowy.sqlite` + `db/snowy.lock` layout, canonical metadata limits, and conditional read/copy headers.
- `storage-cas`: Add `blob_offset` for `UploadPartCopy`, multipart rules, 0-byte objects, per-digest locking with corrupted-blob healing, Windows `0444` cleanup, and active-staging protection.
- `storage-filetree`: Specify `os.Root` containment, POSIX file/dir collisions, multipart concatenation, `RenameObject` rollback, and chunked `StartOnce` scan workflows.
- `storage-quotas-and-integrity`: Clarify overwrite/`RenameObject` quota math, split-volume disk floor checks, `.tmp` `VACUUM INTO` staging, and `snowy restore` split-dir + advisory lock recovery.

## Impact

- `bootstrap/app.go`, `database/migrations/`, future `internal/storage/` (`cas`, `filetree`, `memory`, quotas, scrubber, backup/restore)
- `pgregory.net/rapid` stateful property suites, `FuzzSafePath`/`FuzzParseRangeHeader`, and `tests/integration/`.
