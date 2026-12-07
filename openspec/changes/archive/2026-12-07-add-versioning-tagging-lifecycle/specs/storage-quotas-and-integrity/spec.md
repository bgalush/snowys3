# Spec Delta

## MODIFIED Requirements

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

### Requirement: Throttled Background Bit-Rot Scrubber
A scheduled background job SHALL verify stored objects ordered by oldest `last_verified_at` within an I/O budget—flagging missing or mismatched `cas` blobs (including blobs held only by noncurrent versions), skipping delete markers, and flagging `filetree` files whose `SHA-256` mismatches while `size`/`mtime` match SQLite. Corrupted objects MUST return `500 InternalError` rather than `200 OK` and surface in `/snowy`, `/snowy/api/v1/status`, and `/snowy/metrics`.

#### Scenario: Scrubber detects silent bit-rot in a CAS blob
- **WHEN** storage media corrupts bytes in `cas/blobs/ab/<sha256>` (whether referenced by a current or noncurrent object version) and the background scrubber checks that blob
- **THEN** the scrubber marks the blob corrupted, increments degraded-integrity metrics/status, logs an error, and prevents `GetObject` from serving corrupt bytes as `200 OK`

#### Scenario: Scrubber skips delete markers without error
- **WHEN** a versioned `cas` bucket contains delete markers with zero blob segments and the background scrubber runs
- **THEN** the scrubber skips the delete markers without flagging integrity errors

### Requirement: Offline Snapshot Restore and Drift Reconciliation
`snowy restore <snapshot-file>` (honoring `--data-dir` and split-dir overrides) SHALL acquire an exclusive advisory lock on `db/snowy.lock` to verify `snowy serve` is stopped, replace `db/snowy.sqlite` (removing stale `-wal`/`-shm`), prune dangling `objects`/`blobs`/`multipart_*` rows for missing files, reconcile `filetree` buckets and version-aware quota counters (including noncurrent versions and delete markers), and print a recovery summary.

#### Scenario: Restoring an older snapshot after SSD replacement cleans post-snapshot deletes
- **WHEN** an operator replaces a failed `db/` drive and runs `snowy restore backups/snowy-20261205T140000Z.sqlite --data-dir /var/lib/snowy` after some CAS blobs were deleted post-snapshot
- **THEN** `snowy restore` installs the snapshot, removes stale WAL files, prunes dangling CAS pointer rows for missing blobs, reconciles `filetree` buckets and version-aware counters, and leaves the data directory consistent for `snowy serve`

## ADDED Requirements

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
