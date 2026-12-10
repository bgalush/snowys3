## ADDED Requirements

### Requirement: Versioned On-Disk Layout and SQLite v1 Schema Contract
SnowyS3 SHALL initialize a squashed v1 SQLite baseline (`PRAGMA user_version = 1`) enforcing `UNIQUE(bucket_id, key) WHERE is_latest = 1` on `objects`, `CHECK (enabled IN (0, 1))` on `webhooks`, operational indexes on `objects` and `blobs`, and omitting unused `cache` tables and `users.remember_token`. Active storage directories MUST carry atomic `0600` `.snowy-layout-version` markers (`{"version":1}`), and commands MUST fail fast on unsupported versions (`> 1`).

#### Scenario: Fresh initialization stamps v1 layout markers and SQLite schema version
- **WHEN** SnowyS3 initializes a new data directory (unified or split-volume) and runs baseline migrations
- **THEN** each active storage directory contains `.snowy-layout-version` with `{"version":1}` and mode `0600`, `PRAGMA user_version` equals `1`, the `objects` table enforces at most one `is_latest = 1` row per `(bucket_id, key)`, operational indexes exist on `objects(noncurrent_since)`, `objects(corrupted_at)`, `objects(retain_until_date)`, and `blobs(corrupted_at)`, and unused `cache` tables and `users.remember_token` do not exist

#### Scenario: Unsupported future on-disk layout version fails fast
- **WHEN** a storage directory contains `.snowy-layout-version` with `{"version":2}` and `snowy serve`, `snowy restore`, or `snowy rotate-key` starts against it
- **THEN** the command fails immediately with a clear unsupported-layout-version error before modifying SQLite or storage files

### Requirement: Clean Shutdown WAL Checkpoint Hygiene
On clean `snowy serve` shutdown (after draining HTTP requests, background workers, shutdown backup, and notifications, and before closing SQLite and releasing `db/snowy.lock`), the server MUST execute `PRAGMA wal_checkpoint(TRUNCATE)` so offline file copies of `db/snowy.sqlite` taken after stopping the server are self-contained without uncheckpointed `-wal`/`-shm` sidecars.

#### Scenario: Clean server stop leaves snowy.sqlite self-contained without WAL sidecars
- **WHEN** a client writes buckets and objects to `snowy serve` and the operator stops the server cleanly
- **THEN** the server runs `PRAGMA wal_checkpoint(TRUNCATE)` before closing SQLite and releasing `snowy.lock`, leaving all committed rows inside `db/snowy.sqlite` alone so copying `snowy.sqlite` without `-wal`/`-shm` preserves every committed write

## MODIFIED Requirements

### Requirement: Offline Snapshot Restore and Drift Reconciliation
`snowy restore <snapshot-file>` SHALL validate layout versions, lock `db/snowy.lock`, verify integrity, schema version (`user_version` downgrade guard + migrate older snapshots), and `PRAGMA foreign_key_check`, and reconcile `memory`/`cas`/`filetree` (via `filetreescan`), stale `jobs`/`workflow_runs`, quotas, and WAL `TRUNCATE` on the staged copy *before* backing up live DB (with `-wal`/`-shm` on fallback) and atomically swapping, emitting `run_id`-correlated logs/audit.

#### Scenario: Restoring an older snapshot after SSD replacement cleans post-snapshot deletes
- **WHEN** an operator replaces a failed `db/` drive and runs `snowy restore backups/snowy-20261205T140000Z.sqlite --data-dir /var/lib/snowy` after some CAS blobs were deleted post-snapshot and the snapshot contains stale queued `jobs` and `workflow_runs`
- **THEN** `snowy restore` validates, reconciles (pruning dangling CAS pointer rows, scanning `filetree` buckets via `filetreescan`, clearing stale `jobs` and `workflow_runs`, and recomputing version-aware counters), and checkpoints the staged copy before atomically swapping it into `db/snowy.sqlite`, removes stale WAL files, emits structured `slog` and `system_mutation` audit records carrying a shared `run_id`, and leaves the data directory consistent for `snowy serve`

#### Scenario: Restore rejects newer schema version or foreign-key violations without touching live DB
- **WHEN** `snowy restore` is given a snapshot whose `PRAGMA user_version` exceeds the binary's schema version or whose tables fail `PRAGMA foreign_key_check`
- **THEN** restore fails fast with a clear error and leaves live `db/snowy.sqlite` and its sidecars completely untouched

#### Scenario: Reconciliation failure on staged copy leaves live DB untouched
- **WHEN** snapshot validation passes but reconciliation fails on the staged copy (for example due to an unreadable or symlinked `filetree` bucket root)
- **THEN** restore aborts before modifying live `db/snowy.sqlite`, cleans up the staged temporary files, and leaves the live database completely unchanged

#### Scenario: Raw fallback backup on corrupted live DB preserves WAL and SHM sidecars
- **WHEN** the live `db/snowy.sqlite` is corrupted so `VACUUM INTO` fails while `-wal` and `-shm` sidecars are present
- **THEN** `snowy restore` copies `snowy.sqlite`, `snowy.sqlite-wal`, and `snowy.sqlite-shm` to `0600` pre-restore backup files before replacing live files
