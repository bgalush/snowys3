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
A scheduled background job SHALL verify objects by oldest `last_verified_at` within an I/O budget: plaintext SHA-256 on `'raw'` `cas` blobs, ciphertext SHA-256 + DEK unwrap + every AES-256-GCM chunk tag on `SSE-S3` blobs, ciphertext SHA-256 on `SSE-C` blobs (`wrapped_dek IS NULL`), skipping delete markers, and checking `filetree` SHA-256 when `size`/`mtime` match. Corrupted objects MUST return `500 InternalError` and surface in `/snowy`, `/snowy/api/v1/status`, and `/snowy/metrics`.

#### Scenario: Scrubber detects silent bit-rot in a CAS blob
- **WHEN** storage media corrupts bytes in `cas/blobs/ab/<sha256>` (whether referenced by a current or noncurrent object version) and the background scrubber checks that blob
- **THEN** the scrubber marks the blob corrupted, increments degraded-integrity metrics/status, logs an error, and prevents `GetObject` from serving corrupt bytes as `200 OK`

#### Scenario: Scrubber skips delete markers without error
- **WHEN** a versioned `cas` bucket contains delete markers with zero blob segments and the background scrubber runs
- **THEN** the scrubber skips the delete markers without flagging integrity errors

#### Scenario: Scrubber verifies ciphertext SHA-256 and GCM chunk tags on SSE-S3 blobs
- **WHEN** the background scrubber checks an `SSE-S3` `'aes256gcm-v1'` CAS blob whose ciphertext or wrapped DEK has been corrupted on disk or in metadata
- **THEN** the scrubber verifies `sha256(ciphertext)` against `blobs.sha256`, unwraps `blobs.wrapped_dek` via the active/previous `KeyRing`, authenticates every 64 KiB AES-256-GCM chunk tag, and marks the blob corrupted if any digest, unwrap, or chunk authentication check fails

#### Scenario: Scrubber verifies ciphertext SHA-256 on SSE-C blobs without customer key
- **WHEN** the background scrubber checks an `SSE-C` `'aes256gcm-v1'` CAS blob (`wrapped_dek IS NULL`)
- **THEN** the scrubber hashes the ciphertext file against `blobs.sha256` without requiring the customer key, marking the blob valid when intact and corrupted when physical bit-rot alters ciphertext bytes

### Requirement: Online SQLite Snapshots and Off-Box Download
The system SHALL write standalone online SQLite snapshots to `backups/snowy-{YYYYMMDDTHHMMSSZ}.sqlite.tmp` via `VACUUM INTO`, `fsync` file and directory, and atomically rename to `.sqlite` in `SNOWY_SERVER_BACKUP_DIR` on schedule, graceful shutdown, and `snowy backup create`, exposing `list`, streaming `download`, and `delete` (validating snapshot filenames against traversal) to `admin` callers while pruning old snapshots.

#### Scenario: Scheduled online backup and remote download
- **WHEN** `snowy backup create` or a scheduled snapshot runs during active traffic and an admin runs `snowy backup download <name> ./offbox.sqlite`
- **THEN** SQLite produces a consistent snapshot via `VACUUM INTO` without blocking readers and streams it over HTTPS to the client

### Requirement: Offline Snapshot Restore and Drift Reconciliation
`snowy restore <snapshot-file>` (honoring `--data-dir` and split-dir overrides) SHALL acquire an exclusive lock on `db/snowy.lock` to verify `snowy serve` is stopped, replace `db/snowy.sqlite` (removing stale `-wal`/`-shm`), prune dangling `objects`/`blobs`/`multipart_*` rows, reconcile `filetree` buckets and version-aware quotas, emit `run_id`-correlated `slog` and `system_mutation` audit records, and print a recovery summary.

#### Scenario: Restoring an older snapshot after SSD replacement cleans post-snapshot deletes
- **WHEN** an operator replaces a failed `db/` drive and runs `snowy restore backups/snowy-20261205T140000Z.sqlite --data-dir /var/lib/snowy` after some CAS blobs were deleted post-snapshot
- **THEN** `snowy restore` installs the snapshot, removes stale WAL files, prunes dangling CAS pointer rows for missing blobs, reconciles `filetree` buckets and version-aware counters, emits structured `slog` and `system_mutation` audit records carrying a shared `run_id`, and leaves the data directory consistent for `snowy serve`

### Requirement: Scheduled and On-Demand Bucket Lifecycle Execution
A scheduled background job (`--lifecycle-interval`, default `1h`, `0` disables) and on-demand evaluator SHALL run enabled lifecycle rules across `cas`, `filetree`, and `memory` buckets in bounded batches, executing `Expiration` (`Days`, `Date`, `ExpiredObjectDeleteMarker`), `NoncurrentVersionExpiration` (`NoncurrentDays`, `NewerNoncurrentVersions`), and `AbortIncompleteMultipartUpload` across `Prefix`/tag/size filters, with side-effect-free dry-run support.

#### Scenario: Expiration inserts delete marker on versioned bucket and permanently deletes on unversioned bucket
- **WHEN** a lifecycle `Expiration` `Days` rule matches an aged current object in both an `Enabled` `cas` bucket and an unversioned `filetree` bucket
- **THEN** the evaluator inserts a delete marker in the `Enabled` `cas` bucket (making the prior version noncurrent) and permanently removes the object from the unversioned `filetree` bucket

#### Scenario: NoncurrentVersionExpiration honors NoncurrentDays and NewerNoncurrentVersions
- **WHEN** a key has four noncurrent versions older than `NoncurrentDays` and the rule specifies `NewerNoncurrentVersions = 2`
- **THEN** the evaluator permanently deletes only the two oldest noncurrent versions while retaining the two newest noncurrent versions

#### Scenario: ExpiredObjectDeleteMarker cleans orphaned latest delete marker
- **WHEN** a key's latest entry is a delete marker with zero remaining noncurrent versions and an enabled `ExpiredObjectDeleteMarker` rule matches its prefix
- **THEN** the evaluator permanently removes the orphaned delete marker and decrements `object_count`

#### Scenario: Dry-run lifecycle evaluation mutates no storage or metadata
- **WHEN** an operator triggers lifecycle evaluation in dry-run mode on a bucket with expired objects and incomplete multipart uploads
- **THEN** the evaluator returns exact candidate counts without deleting any objects, versions, delete markers, or multipart uploads

### Requirement: Background Storage Mutator Diagnostics and Audit Instrumentation
Orphan sweeper, bit-rot scrubber, bucket lifecycle, `filetree --watch`, and online SQLite backup workers SHALL emit structured `slog.*Context` diagnostic logs correlated by `run_id`, and SHALL emit `system_mutation` audit events (when enabled by `--audit-level`: `mutations` or `all`) recording unlinked blobs, corruption detections/recoveries, expired objects/versions/multiparts, skipped locked versions, and watcher syncs/prunes.

#### Scenario: Background sweeper, scrubber, lifecycle, watch, and backup runs emit correlated logs and system_mutation audit events
- **WHEN** the server executes a periodic orphan sweep, bit-rot scrub finding, lifecycle expiration, `filetree --watch` sync/prune, or online SQLite backup under `--audit-level=mutations`
- **THEN** diagnostic `slog` records on `stderr` and `system_mutation` JSONL audit records share the execution's `run_id` and capture relevant bucket, key, blob hash, and mutation counts

### Requirement: Strict-Mode Audit Pause for Destructive Background Mutators
Under `--audit-mode=strict`, destructive background mutators (orphan sweeper and bucket lifecycle expiration) MUST synchronously emit `"stage": "intent"` before deleting blobs or expiring objects/versions/multiparts. If all configured audit sinks fail, the mutator MUST pause and skip destructive deletions for that cycle, log a `slog.Error`, and retry on the next cycle once a sink recovers.

#### Scenario: Strict mode pauses destructive sweeper and lifecycle deletions when all audit sinks fail
- **WHEN** `--audit-mode=strict` is enabled and all configured audit sinks fail before a scheduled orphan sweep or lifecycle expiration cycle
- **THEN** the sweeper and lifecycle worker fail the `"intent"` audit check, skip deleting any blobs or expiring any objects/versions/multiparts, emit a loud `slog.Error`, and successfully resume deletion on the next cycle once an audit sink recovers
