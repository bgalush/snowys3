# Storage Quotas and Integrity Specification

## Purpose

Defines storage quota reservations, global memory and disk exhaustion guards, write durability (`fsync`), S3 checksum verification, background bit-rot scrubbing, online SQLite snapshots, and offline `snowy restore` recovery.

## Requirements

### Requirement: Per-Bucket Logical Quotas with In-Flight Reservations
The system SHALL enforce per-bucket `max_bytes` (plaintext logical bytes across all versions and staged parts, unaffected by CAS dedup or AES-GCM overhead) and `max_objects` (each version and delete marker = `1`, delete markers = `0` bytes) across all bucket kinds via upfront in-flight reservations. Non-force `DeleteBucket` MUST reject non-empty buckets (`409 BucketNotEmpty`).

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
The system SHALL enforce `memory_max_bytes` across unique RAM blobs (plus active `memory` staging/parts) and optional `disk_max_bytes` across `cas/`+`buckets/` using physical ciphertext bytes for encrypted writes, plus a mandatory `disk_min_free_bytes` floor across `DBDir`, the target storage volume, and `BackupDir` so writes fail cleanly before `ENOSPC`.

#### Scenario: Encrypted uploads charge plaintext to bucket max_bytes and ciphertext to global caps
- **WHEN** a client uploads an `SSE-S3` or `SSE-C` object whose plaintext fits the bucket's `max_bytes` but whose chunked AES-GCM ciphertext (`plaintext + 16 B/chunk`) exceeds `disk_max_bytes` or `memory_max_bytes`
- **THEN** per-bucket `logical_bytes` tracks plaintext bytes while global `disk_max_bytes` / `memory_max_bytes` enforce physical ciphertext bytes and reject the over-cap upload cleanly with `403 QuotaExceeded` without leaking reservations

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
A scheduled job SHALL verify oldest `last_verified_at` items within an I/O budget: plaintext SHA-256 on `'raw'` `cas`, ciphertext SHA-256 + DEK unwrap + GCM tags on `SSE-S3`, ciphertext SHA-256 on `SSE-C`, skipping delete markers, and checking `filetree` SHA-256. Corrupted items MUST return `500` and surface in status/metrics; missing/mismatched keys MUST surface as unverifiable without setting `corrupted_at`; transient I/O errors MUST NOT mark corruption.

#### Scenario: Scrubber detects silent bit-rot in a CAS blob
- **WHEN** storage media corrupts bytes in `cas/blobs/ab/<sha256>` (whether referenced by a current or noncurrent object version) and the background scrubber checks that blob
- **THEN** the scrubber marks the blob corrupted, increments degraded-integrity metrics/status, logs an error, and prevents `GetObject` from serving corrupt bytes as `200 OK`

#### Scenario: Scrubber skips delete markers without error
- **WHEN** a versioned `cas` bucket contains delete markers with zero blob segments and the background scrubber runs
- **THEN** the scrubber skips the delete markers without flagging integrity errors

#### Scenario: Scrubber verifies ciphertext SHA-256 and GCM chunk tags on SSE-S3 blobs
- **WHEN** the background scrubber checks an `SSE-S3` `'aes256gcm-v1'` CAS blob whose ciphertext has been corrupted on disk or whose metadata is structurally invalid
- **THEN** the scrubber verifies `sha256(ciphertext)` against `blobs.sha256`, unwraps `blobs.wrapped_dek` via the active/previous `KeyRing`, authenticates every 64 KiB AES-256-GCM chunk tag, and marks the blob corrupted if any digest, structural metadata, or chunk authentication check fails (while propagating transient non-EOF I/O errors without setting `corrupted_at`)

#### Scenario: Scrubber treats unconfigured or mismatched master keys as unverifiable without durable corruption
- **WHEN** the background scrubber checks an `SSE-S3` CAS blob whose on-disk ciphertext matches `blobs.sha256` while no `--secret-key` is configured or `blobs.wrapped_dek` fails decryption under `--secret-key` / `--previous-secret-keys` (note: an authenticated DEK unwrap failure is cryptographically indistinguishable from a mismatched master key, so corrupted `wrapped_dek` bytes with intact ciphertext follow the same unverifiable classification to avoid false-positive durable corruption during key misconfiguration)
- **THEN** the scrubber leaves `blobs.corrupted_at` NULL and `last_verified_at` unchanged, records the blob as unverifiable in `snowy_integrity_unverifiable_blobs` and `/snowy/api/v1/status` (`scrubber.unverifiable_blobs`), and allows immediate reads once the operator fixes key configuration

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
