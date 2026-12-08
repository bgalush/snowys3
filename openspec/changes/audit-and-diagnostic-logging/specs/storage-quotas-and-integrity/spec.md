# Spec Delta

## MODIFIED Requirements

### Requirement: Offline Snapshot Restore and Drift Reconciliation
`snowy restore <snapshot-file>` (honoring `--data-dir` and split-dir overrides) SHALL acquire an exclusive lock on `db/snowy.lock` to verify `snowy serve` is stopped, replace `db/snowy.sqlite` (removing stale `-wal`/`-shm`), prune dangling `objects`/`blobs`/`multipart_*` rows, reconcile `filetree` buckets and version-aware quotas, emit `run_id`-correlated `slog` and `system_mutation` audit records, and print a recovery summary.

#### Scenario: Restoring an older snapshot after SSD replacement cleans post-snapshot deletes
- **WHEN** an operator replaces a failed `db/` drive and runs `snowy restore backups/snowy-20261205T140000Z.sqlite --data-dir /var/lib/snowy` after some CAS blobs were deleted post-snapshot
- **THEN** `snowy restore` installs the snapshot, removes stale WAL files, prunes dangling CAS pointer rows for missing blobs, reconciles `filetree` buckets and version-aware counters, emits structured `slog` and `system_mutation` audit records carrying a shared `run_id`, and leaves the data directory consistent for `snowy serve`

## ADDED Requirements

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
