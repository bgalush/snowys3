# Storage Quotas and Integrity Specification

## Purpose

Defines storage quota reservations, global memory and disk exhaustion guards, write durability (`fsync`), S3 checksum verification, background bit-rot scrubbing, online SQLite snapshots, and offline `snowy restore` recovery.

## Requirements

### Requirement: Per-Bucket Logical Quotas with In-Flight Reservations
The system SHALL enforce optional per-bucket `max_bytes` (logical bytes including active staged multipart parts, unaffected by cross-bucket CAS dedup) and `max_objects` (committed objects only) across all three bucket kinds using in-flight reservations acquired before streaming `PutObject` or `UploadPart` payloads; overwrites and `RenameObject` MUST NOT reject due to `max_objects` when net object count does not increase.

#### Scenario: Concurrent uploads cannot race past bucket max_bytes
- **WHEN** a bucket has `max_bytes = 100 MiB` (`current = 0`) and two concurrent `60 MiB` `PutObject` streams arrive simultaneously
- **THEN** the first acquires a `60 MiB` reservation and the second is immediately rejected with HTTP `403 QuotaExceeded` before streaming payload bytes

#### Scenario: Chunked upload exceeding remaining reservation aborts mid-stream
- **WHEN** a streaming upload without an upfront length writes past the bucket's remaining `max_bytes` allowance
- **THEN** the bounded reader aborts the stream, removes staged temp data, releases the reservation, and returns `403 QuotaExceeded`

#### Scenario: Overwriting existing key succeeds at max_objects ceiling
- **WHEN** a bucket has `max_objects = 10` and `object_count = 10` and a client overwrites an existing key
- **THEN** the overwrite succeeds and `object_count` remains `10`

### Requirement: Global Memory Cap and Disk Free-Space Floor
The system SHALL enforce `memory_max_bytes` across unique RAM blobs (plus active `memory` staging/parts), an optional `disk_max_bytes` cap across persistent storage (`cas/` + `buckets/`), and a mandatory `disk_min_free_bytes` floor checked across BOTH `DBDir` and the target backend volume (plus `BackupDir` before snapshots) so writes fail cleanly before `ENOSPC` starves SQLite WAL operations.

#### Scenario: Disk free-space floor protects SQLite from ENOSPC
- **WHEN** free space on the database or storage filesystem drops at or below `disk_min_free_bytes`
- **THEN** `PutObject` and `UploadPart` reject writes with `507 InsufficientStorage` while SQLite control-plane queries and `DeleteObject` operations continue working

### Requirement: Abandoned Multipart Upload TTL Reaper
Incomplete multipart uploads SHALL count toward bucket `max_bytes` while active and MUST be automatically aborted by a scheduled background job once older than a configurable multipart TTL (default `7d`), releasing quota and unreferenced part blobs.

#### Scenario: Abandoned multipart upload reaped after TTL
- **WHEN** an incomplete multipart upload exceeds the multipart TTL without completing or aborting
- **THEN** the scheduled reaper aborts the upload, releases its bucket byte quota, and eagerly unlinks part blobs with zero remaining references

### Requirement: Write Durability and End-to-End Checksum Verification
Every `PutObject` and `UploadPart` SHALL compute `SHA-256` (and `MD5` when needed for `ETag`) and verify `Content-MD5` plus S3 Additional Checksums (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME`, including `aws-chunked` trailers). Outside `--dev` mode, disk writes MUST `fsync` both the file and parent directory before committing in SQLite.

#### Scenario: Corrupted upload rejected via trailing checksum
- **WHEN** a client streams an `aws-chunked` `PutObject` whose trailing `x-amz-checksum-crc32c` mismatches the payload
- **THEN** the system deletes the staged temp file, commits no SQLite row, and returns HTTP `400 BadRequest` (`BadDigest`)

### Requirement: Throttled Background Bit-Rot Scrubber
A scheduled background job SHALL verify stored objects ordered by oldest `last_verified_at` within an I/O budget—flagging any `cas` blob whose `SHA-256` mismatches or is missing, and any `filetree` object whose `size` and `mtime` match SQLite while its `SHA-256` mismatches. Corrupted objects MUST return `500 InternalError` rather than `200 OK` and surface in `/snowy`, `/snowy/api/v1/status`, and `/snowy/metrics`.

#### Scenario: Scrubber detects silent bit-rot in a CAS blob
- **WHEN** storage media corrupts bytes in `cas/blobs/ab/<sha256>` and the background scrubber checks that blob
- **THEN** the scrubber marks the blob corrupted, increments degraded-integrity metrics/status, logs an error, and prevents `GetObject` from serving corrupt bytes as `200 OK`

### Requirement: Online SQLite Snapshots and Off-Box Download
The system SHALL write standalone online SQLite snapshots to `backups/snowy-{YYYYMMDDTHHMMSSZ}.sqlite.tmp` via `VACUUM INTO`, `fsync` file and directory, and atomically rename to `.sqlite` in `SNOWY_SERVER_BACKUP_DIR` on schedule, graceful shutdown, and `snowy backup create`, exposing `list`, streaming `download`, and `delete` (validating snapshot filenames against traversal) to `admin` callers while pruning old snapshots.

#### Scenario: Scheduled online backup and remote download
- **WHEN** `snowy backup create` or a scheduled snapshot runs during active traffic and an admin runs `snowy backup download <name> ./offbox.sqlite`
- **THEN** SQLite produces a consistent snapshot via `VACUUM INTO` without blocking readers and streams it over HTTPS to the client

### Requirement: Offline Snapshot Restore and Drift Reconciliation
`snowy restore <snapshot-file>` (honoring `--data-dir` and split-dir overrides `--db-dir`, `--cas-dir`, `--buckets-dir`, `--backup-dir`) SHALL acquire an exclusive advisory lock on `db/snowy.lock` to verify `snowy serve` is stopped, replace `db/snowy.sqlite` (removing stale `-wal`/`-shm` files), prune dangling `objects`/`blobs`/`multipart_parts`/`multipart_uploads` rows whose files are missing, reconcile `filetree` buckets and quota counters, and print a recovery summary.

#### Scenario: Restoring an older snapshot after SSD replacement cleans post-snapshot deletes
- **WHEN** an operator replaces a failed `db/` drive and runs `snowy restore backups/snowy-20261205T140000Z.sqlite --data-dir /var/lib/snowy` after some CAS blobs were deleted post-snapshot
- **THEN** `snowy restore` installs the snapshot, removes stale WAL files, prunes dangling CAS pointer rows for missing blobs, reconciles `filetree` buckets, and leaves the data directory consistent for `snowy serve`
