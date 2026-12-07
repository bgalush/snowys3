# Storage Quotas and Integrity Specification

## Purpose

Defines storage quota reservations, global memory and disk exhaustion guards, write durability (`fsync`), S3 checksum verification, background bit-rot scrubbing, online SQLite snapshots, and offline `snowy restore` recovery.

## Requirements

### Requirement: Per-Bucket Logical Quotas with In-Flight Reservations
The system SHALL enforce per-bucket `max_bytes` (logical bytes across current/noncurrent versions and staged multipart parts, unaffected by CAS dedup) and `max_objects` (counting every committed object version and delete marker as `1`, with delete markers at `0` bytes) across all three bucket kinds via upfront in-flight reservations. Non-force `DeleteBucket` MUST reject buckets with any version, delete marker, or active multipart upload (`409 BucketNotEmpty`).

#### Scenario: Concurrent uploads cannot race past bucket max_bytes
- **WHEN** a bucket has `max_bytes = 100 MiB` (`current = 0`) and two concurrent `60 MiB` `PutObject` streams arrive simultaneously
- **THEN** the first acquires a `60 MiB` reservation and the second is immediately rejected with HTTP `403 QuotaExceeded` before streaming payload bytes

#### Scenario: Chunked upload exceeding remaining reservation aborts mid-stream
- **WHEN** a streaming upload without an upfront length writes past the bucket's remaining `max_bytes` allowance
- **THEN** the bounded reader aborts the stream, removes staged temp data, releases the reservation, and returns `403 QuotaExceeded`

#### Scenario: Overwriting existing key succeeds at max_objects ceiling
- **WHEN** an unversioned bucket has `max_objects = 10` and `object_count = 10` and a client overwrites an existing key
- **THEN** the overwrite succeeds and `object_count` remains `10`

#### Scenario: Noncurrent versions and delete markers count against bucket quotas
- **WHEN** a client overwrites a key and then creates a delete marker on an `Enabled` bucket
- **THEN** both the current and noncurrent versions count toward `logical_bytes` and `object_count`, the delete marker adds `0` to `logical_bytes` and `1` to `object_count`, and non-force `DeleteBucket` returns `409 BucketNotEmpty` until every version and delete marker is permanently removed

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
A scheduled background job SHALL verify stored objects ordered by oldest `last_verified_at` within an I/O budget—flagging missing or mismatched `cas` blobs (including blobs held only by noncurrent versions), skipping delete markers, and flagging `filetree` files whose `SHA-256` mismatches while `size`/`mtime` match SQLite. Corrupted objects MUST return `500 InternalError` rather than `200 OK` and surface in `/snowy`, `/snowy/api/v1/status`, and `/snowy/metrics`.

#### Scenario: Scrubber detects silent bit-rot in a CAS blob
- **WHEN** storage media corrupts bytes in `cas/blobs/ab/<sha256>` (whether referenced by a current or noncurrent object version) and the background scrubber checks that blob
- **THEN** the scrubber marks the blob corrupted, increments degraded-integrity metrics/status, logs an error, and prevents `GetObject` from serving corrupt bytes as `200 OK`

#### Scenario: Scrubber skips delete markers without error
- **WHEN** a versioned `cas` bucket contains delete markers with zero blob segments and the background scrubber runs
- **THEN** the scrubber skips the delete markers without flagging integrity errors

### Requirement: Online SQLite Snapshots and Off-Box Download
The system SHALL write standalone online SQLite snapshots to `backups/snowy-{YYYYMMDDTHHMMSSZ}.sqlite.tmp` via `VACUUM INTO`, `fsync` file and directory, and atomically rename to `.sqlite` in `SNOWY_SERVER_BACKUP_DIR` on schedule, graceful shutdown, and `snowy backup create`, exposing `list`, streaming `download`, and `delete` (validating snapshot filenames against traversal) to `admin` callers while pruning old snapshots.

#### Scenario: Scheduled online backup and remote download
- **WHEN** `snowy backup create` or a scheduled snapshot runs during active traffic and an admin runs `snowy backup download <name> ./offbox.sqlite`
- **THEN** SQLite produces a consistent snapshot via `VACUUM INTO` without blocking readers and streams it over HTTPS to the client

### Requirement: Offline Snapshot Restore and Drift Reconciliation
`snowy restore <snapshot-file>` (honoring `--data-dir` and split-dir overrides) SHALL acquire an exclusive advisory lock on `db/snowy.lock` to verify `snowy serve` is stopped, replace `db/snowy.sqlite` (removing stale `-wal`/`-shm`), prune dangling `objects`/`blobs`/`multipart_*` rows for missing files, reconcile `filetree` buckets and version-aware quota counters (including noncurrent versions and delete markers), and print a recovery summary.

#### Scenario: Restoring an older snapshot after SSD replacement cleans post-snapshot deletes
- **WHEN** an operator replaces a failed `db/` drive and runs `snowy restore backups/snowy-20261205T140000Z.sqlite --data-dir /var/lib/snowy` after some CAS blobs were deleted post-snapshot
- **THEN** `snowy restore` installs the snapshot, removes stale WAL files, prunes dangling CAS pointer rows for missing blobs, reconciles `filetree` buckets and version-aware counters, and leaves the data directory consistent for `snowy serve`
