# Spec Delta: Storage Quotas and Integrity

## MODIFIED Requirements

### Requirement: Per-Bucket Logical Quotas with In-Flight Reservations
The system SHALL enforce per-bucket `max_bytes` (plaintext logical bytes across versions and staged parts, excluding persistent vector storage) and `max_objects` (each version/delete marker = `1`, excluding vector items) via upfront reservations. Non-force `DeleteBucket` MUST reject buckets with objects, multiparts, or any vector index holding `> 0` vectors (`409 BucketNotEmpty`), while auto-dropping empty (`0`-vector) indexes.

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

#### Scenario: Non-force DeleteBucket rejects non-empty vector indexes and auto-drops empty ones
- **WHEN** a bucket has zero S3 objects and a vector index containing 1 vector, versus a bucket with zero S3 objects and an empty vector index (`0` vectors)
- **THEN** non-force `DeleteBucket` (S3 or Control Plane) rejects the bucket with `> 0` vectors returning `409 BucketNotEmpty`, while non-force `DeleteBucket` on the bucket with only empty vector indexes drops those empty indexes and deletes the bucket cleanly (and Control-Plane `DELETE ?force=true` drops all non-empty vector indexes)

### Requirement: Global Memory Cap and Disk Free-Space Floor
The system SHALL enforce `memory_max_bytes` across unique RAM blobs (plus active `memory` staging/parts and ephemeral `memory` bucket vector items) and optional `disk_max_bytes` across `cas/`+`buckets/` using physical ciphertext bytes for encrypted writes, plus a mandatory `disk_min_free_bytes` floor across `DBDir`, the target storage volume, `BackupDir`, and `VectorsDir` so writes fail cleanly before `ENOSPC`.

#### Scenario: Encrypted uploads charge plaintext to bucket max_bytes and ciphertext to global caps
- **WHEN** a client uploads an `SSE-S3` or `SSE-C` object whose plaintext fits the bucket's `max_bytes` but whose chunked AES-GCM ciphertext (`plaintext + 16 B/chunk`) exceeds `disk_max_bytes` or `memory_max_bytes`
- **THEN** per-bucket `logical_bytes` tracks plaintext bytes while global `disk_max_bytes` / `memory_max_bytes` enforce physical ciphertext bytes and reject the over-cap upload cleanly with `403 QuotaExceeded` without leaking reservations

#### Scenario: Disk free-space floor protects SQLite from ENOSPC
- **WHEN** free space on the database or storage filesystem drops at or below `disk_min_free_bytes`
- **THEN** `PutObject` and `UploadPart` reject writes with `507 InsufficientStorage` while SQLite control-plane queries and `DeleteObject` operations continue working

#### Scenario: Disk free-space floor guards persistent vector upserts
- **WHEN** free space on the `VectorsDir` filesystem drops at or below `disk_min_free_bytes`
- **THEN** persistent vector upserts fail with `507 InsufficientStorage` while vector queries and deletes continue working

### Requirement: Offline Snapshot Restore and Drift Reconciliation
`snowy restore <snapshot-file>` SHALL validate layout versions, lock `db/snowy.lock`, verify integrity, schema version, and `PRAGMA foreign_key_check`, reconcile `memory`/`cas`/`filetree`, stale jobs/workflows, quotas, and WAL `TRUNCATE` on the staged copy before backing up live DB and swapping, and prune orphaned `(bucket_id, bucket_name)` indexes in `vectors/vectors.sqlite`, emitting `run_id`-correlated logs/audit.

#### Scenario: Restoring an older snapshot after SSD replacement cleans post-snapshot deletes
- **WHEN** an operator replaces a failed `db/` drive and runs `snowy restore backups/snowy-20261205T140000Z.sqlite --data-dir /var/lib/snowy` after some CAS blobs were deleted post-snapshot and the snapshot contains stale queued `jobs` and `workflow_runs`
- **THEN** `snowy restore` validates, reconciles (pruning dangling CAS pointer rows, scanning `filetree` buckets via `filetreescan`, clearing stale `jobs` and `workflow_runs`, and recomputing version-aware counters), and checkpoints the staged copy before atomically swapping it into `db/snowy.sqlite`, removes stale WAL files, emits structured `slog` and `system_mutation` audit records carrying a shared `run_id`, and leaves the data directory consistent for `snowy serve`

#### Scenario: Restoring a snapshot prunes orphaned vector indexes without dropping surviving buckets' indexes
- **WHEN** `vectors/vectors.sqlite` holds indexes for bucket `(id=1, name="surviving")` and bucket `(id=2, name="post-snapshot")` and `snowy restore` restores an older `db/snowy.sqlite` snapshot containing only `(id=1, name="surviving")`
- **THEN** `snowy restore` drops the orphaned index tables for `(id=2, name="post-snapshot")` in `vectors/vectors.sqlite`, preserves the index for `(id=1, name="surviving")`, and logs the reconciled counts under the restore `run_id`

#### Scenario: Restore rejects newer schema version or foreign-key violations without touching live DB
- **WHEN** `snowy restore` is given a snapshot whose `PRAGMA user_version` exceeds the binary's schema version or whose tables fail `PRAGMA foreign_key_check`
- **THEN** restore fails fast with a clear error and leaves live `db/snowy.sqlite` and its sidecars completely untouched

#### Scenario: Reconciliation failure on staged copy leaves live DB untouched
- **WHEN** snapshot validation passes but reconciliation fails on the staged copy (for example due to an unreadable or symlinked `filetree` bucket root)
- **THEN** restore aborts before modifying live `db/snowy.sqlite`, cleans up the staged temporary files, and leaves the live database completely unchanged

#### Scenario: Raw fallback backup on corrupted live DB preserves WAL and SHM sidecars
- **WHEN** the live `db/snowy.sqlite` is corrupted so `VACUUM INTO` fails while `-wal` and `-shm` sidecars are present
- **THEN** `snowy restore` copies `snowy.sqlite`, `snowy.sqlite-wal`, and `snowy.sqlite-shm` to `0600` pre-restore backup files before replacing live files

### Requirement: Versioned On-Disk Layout and SQLite v1 Schema Contract
SnowyS3 SHALL initialize a squashed v1 SQLite baseline (`PRAGMA user_version = 1`) enforcing `UNIQUE(bucket_id, key) WHERE is_latest = 1` on `objects`, `CHECK (enabled IN (0, 1))` on `webhooks`, operational indexes, and omitting `cache` tables and `users.remember_token`. Active directories (and `vectors/` once lazily created) MUST carry `0600` `.snowy-layout-version` (`{"version":1}`), failing fast on unsupported layout (`> 1`) or schema versions.

#### Scenario: Fresh initialization stamps v1 layout markers and SQLite schema version
- **WHEN** SnowyS3 initializes a new data directory (unified or split-volume) and runs baseline migrations
- **THEN** each active storage directory contains `.snowy-layout-version` with `{"version":1}` and mode `0600`, `PRAGMA user_version` equals `1`, the `objects` table enforces at most one `is_latest = 1` row per `(bucket_id, key)`, operational indexes exist on `objects(noncurrent_since)`, `objects(corrupted_at)`, `objects(retain_until_date)`, and `blobs(corrupted_at)`, and unused `cache` tables and `users.remember_token` do not exist

#### Scenario: Unsupported future on-disk layout version fails fast
- **WHEN** a storage directory (including `vectors/`) contains `.snowy-layout-version` with `{"version":2}` and `snowy serve`, `snowy restore`, or `snowy encryption rotate --offline` starts against it
- **THEN** the command fails immediately with a clear unsupported-layout-version error before modifying SQLite or storage files

#### Scenario: Pre-v1 or future SQLite schema fails fast before stamping layout markers
- **WHEN** `snowy serve` or `snowy encryption rotate --offline` targets an existing populated SQLite database with `PRAGMA user_version = 0` (such as a pre-v1 0.x database or missing/unknown `migrations` rows) or `PRAGMA user_version > 1`
- **THEN** the command fails immediately with an unsupported-schema-version error before stamping `.snowy-layout-version` markers or running migrations

### Requirement: Clean Shutdown WAL Checkpoint Hygiene
On clean `snowy serve` shutdown (after draining HTTP requests, background workers, shutdown backup, notifications, and async vector cleanup, and before closing SQLite and releasing `db/snowy.lock`), the server MUST execute `PRAGMA wal_checkpoint(TRUNCATE)` on `db/snowy.sqlite` and on `vectors/vectors.sqlite` (when initialized) so offline file copies are self-contained without `-wal`/`-shm` sidecars.

#### Scenario: Clean server stop leaves snowy.sqlite self-contained without WAL sidecars
- **WHEN** a client writes buckets and objects to `snowy serve` and the operator stops the server cleanly
- **THEN** the server runs `PRAGMA wal_checkpoint(TRUNCATE)` before closing SQLite and releasing `db/snowy.lock`, leaving all committed rows inside `db/snowy.sqlite` alone so copying `snowy.sqlite` without `-wal`/`-shm` preserves every committed write

#### Scenario: Clean server stop checkpoints vectors.sqlite WAL when initialized
- **WHEN** a client creates persistent vector indexes and upserts vectors before stopping `snowy serve` cleanly
- **THEN** the server drains async vector cleanup and runs `PRAGMA wal_checkpoint(TRUNCATE)` on `vectors/vectors.sqlite` before closing it, leaving committed vector data self-contained inside `vectors/vectors.sqlite`
