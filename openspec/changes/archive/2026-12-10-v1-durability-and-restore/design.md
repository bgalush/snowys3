# Design

## Context

SnowyS3 is preparing for its `v1.0.0` release with clean-slate pre-v1 breaking changes approved for the on-disk storage layout and SQLite schema baseline. The codebase uses pure-Go SQLite (`CGO_ENABLED=0`) embedded via `go.laravel.com` (`v0.2.0`), with `internal/storage/layout` managing directories and advisory locks, `internal/s3auth` and `internal/sse` managing at-rest encryption and key rotation, `internal/filetreescan` performing bounded-memory filetree discovery/indexing, and `internal/restore` performing offline SQLite snapshot recovery.

## Goals / Non-Goals

- **Goals:**
  - Establish a single clean v1 SQLite baseline migration (`SchemaVersion = 1`, `PRAGMA user_version = 1`) with schema-enforced invariants and operational indexes.
  - Stamp and validate explicit `.snowy-layout-version` markers across unified and split-volume directories, failing fast on unsupported future versions (`> 1`).
  - Encrypt `s3_credentials.session_token` at rest when a persistent master key is configured and upgrade legacy `plain:` credential rows (`secret_access_key` and `session_token`) during key rotation.
  - Truncate the SQLite WAL cleanly during `snowy serve` shutdown so offline copies of `snowy.sqlite` are self-contained.
  - Make `snowy restore` atomic and drift-free by reusing `internal/filetreescan`, enforcing schema version and FK checks, migrating older snapshots, preserving WAL/SHM on raw fallback backups, clearing stale jobs/workflows, and running all reconciliation on the staged copy *before* atomically swapping into live `snowy.sqlite`.
- **Non-Goals:**
  - Migrating pre-1.0 development SQLite databases in-place across the squashed v1 baseline (operators export/re-import or re-initialize pre-v1 dev databases).
  - Renaming CLI flags or Control-Plane REST endpoints (covered in Phases 3/5/6).

## Decisions

### 1. Squashed SQLite v1 Baseline (`database/migrations/0001_v1_baseline.go`)
- Export `migrations.SchemaVersion = 1` and replace `0001`–`0011` with `0001_v1_baseline.go` (`Name: "0001_v1_baseline"`).
- Omit unused `cache`/`cache_locks` tables (`lcfg.Cache.Store = "memory"` everywhere) and omit `users.remember_token` (also removing `RememberToken` from `models.User`, since SnowyS3 uses Bearer token auth via `auth.Via` and never instantiates `auth.ModelUsers`).
- Create `users` before `buckets` so `buckets.owner_id` declares `REFERENCES users(id) ON DELETE RESTRICT` inline without an `ALTER TABLE`.
- Add `CHECK (enabled IN (0, 1))` on `webhooks`.
- Add partial unique index `idx_objects_bucket_key_latest ON objects(bucket_id, key) WHERE is_latest = 1`. Verified all CAS/filetree write paths demote or delete any prior latest row before inserting/updating `is_latest = 1`.
- Add operational indexes: `idx_objects_noncurrent_since ON objects(noncurrent_since)`, `idx_objects_corrupted_at ON objects(corrupted_at)`, `idx_objects_retain_until_date ON objects(retain_until_date)`, and `idx_blobs_corrupted_at ON blobs(corrupted_at)`.
- Execute `PRAGMA user_version = 1` at the end of `v1Baseline` so freshly migrated DBs and `internal/testutil` template DBs automatically carry `user_version = 1`.

### 2. On-Disk Layout Version Markers (`internal/storage/layout/version.go`)
- Use `.snowy-layout-version` containing `{"version":1}\n` written atomically via `os.OpenRoot(dir)` exclusive temp file (`0600`) -> `Sync` -> `Close` -> `Rename` -> `SyncDir(dir)`. Using the reserved `.snowy*` prefix guarantees zero collision with S3 bucket names inside `BucketsDir`.
- Export `CurrentVersion = 1`, `VersionMarkerFile = ".snowy-layout-version"`, `ErrUnsupportedLayoutVersion`, `ErrInvalidLayoutVersion`, `EnsureDirVersion(dir)`, `ValidateDirVersion(dir)`, `(Dirs) EnsureVersion()`, and `(Dirs) ValidateVersion()`.
- `VersionMarkerDirs()` covers `DBDir`, `CASDir`, `BucketsDir`, plus `DataDir` when `DataDir` is non-empty and either already exists or is an ancestor of at least one configured storage subdirectory (preventing spurious creation of unused `./data` when all subdirectories are overridden).
- `Ensure()` and `EnsureDBDir()` validate existing markers (failing fast on version `!= 1`, symlinks, or malformed JSON) and atomically initialize missing markers to version `1`.
- Read-only paths (such as `rotate-key --dry-run` and preflight checks in `server.New` / `restore.Run`) call `ValidateVersion()` so dry-run stays side-effect-free while still failing fast on unsupported layout versions (`> 1`).

### 3. S3 Session Token Encryption & Legacy `plain:` Upgrade (`internal/s3auth/`, `internal/sse/`)
- Derive a separate HKDF-SHA256 AES-256-GCM AEAD subkey (`s3SessionTokenHKDFInfo = "snowy-s3-session-token-v1"`) and row/field-bound AAD (`"s3cred:session_token:v1:<userID>:<accessKeyID>"`) in `s3auth.SecretCodec`, preventing cross-field or cross-row ciphertext substitution.
- Add `EncodeSessionToken`, `DecodeSessionToken`, and `ReencodeSessionToken` to `s3auth.SecretCodec`. Update `Credential.VerifySessionToken` to decode via `DecodeSessionToken`, compare in constant time, and `defer clear(decoded)`. Map codec errors in `internal/sigv4/errors.go` to `ErrAccessDenied` (fail-closed).
- Update `ReencodeSecret` and `ReencodeSessionToken` so `plain:<raw>` values are encrypted to `encv1:` under the current persistent key and returned with `rotated = true`.
- Update `sse.CredentialRewrapper` and `rotateCredentialBatchLoop` to scan all `s3_credentials` rows (`id > ?`, no `LIKE 'encv1:%'` filter), re-encoding both `secret_access_key` and non-null `session_token` with optimistic concurrency (`WHERE id = ? AND secret_access_key = ? AND session_token IS ?`).

### 4. Clean Shutdown WAL Hygiene (`bootstrap/app.go`, `internal/server/server.go`)
- Add `bootstrap.CheckpointWAL(ctx, app)` executing `PRAGMA wal_checkpoint(TRUNCATE)`.
- Invoke it during `Server.Close()` after draining HTTP handlers (`reqWG.Wait()`), background workers (`bgWG.Wait()`), shutdown backup (`runShutdownBackup()`), and in-memory notifications (`Notifications.Close`), immediately before `App.Close()` and `lock.Release()`. Ignore `sql.ErrClosed` if an earlier caller already closed `App`; log warnings on other errors without skipping `App.Close()` or `lock.Release()`.

### 5. Atomic Staged Restore & `filetreescan` Reuse (`internal/restore/restore.go`)
- Sequence inside `restore.Run`:
  1. Validate options and `opts.Dirs.ValidateVersion()` (fail fast on unsupported layout versions).
  2. `opts.Dirs.EnsureDBDir()` and acquire `snowy.lock` (unless `LockHeld`).
  3. Stage snapshot into `dbRoot` as an exclusive temp file (`0600`), cleaning up temp + `-wal`/`-shm` sidecars on any failure.
  4. Validate staged snapshot read-only: `PRAGMA integrity_check`, required tables (`buckets`, `objects`, `blobs`, `users`), schema version gate (`PRAGMA user_version > current` or unknown future migrations fail fast with `ErrUnsupportedSchemaVersion`), and `PRAGMA foreign_key_check` (fail fast with `ErrForeignKeyViolation`).
  5. If staged `user_version < current`, run `bootstrap.MigrateSQLiteFile(ctx, tmpPath)` on the staged copy before reconciliation.
  6. Open the staged copy via `go.laravel.com/db.Open` (`MaxConnections: 1`, `PRAGMA foreign_keys = ON`) and reconcile *on the staged copy*:
     - Memory buckets reset
     - CAS missing blobs/objects/version promotion/multipart pruning
     - Filetree buckets via `filetreescan.ScanBucket(dbCtx, dirs, gate, bucket.ID, bucket.Name, true)` + `.snowy-staging/` multipart upload pruning (removing the duplicated filetree walk/hash/upsert and unbounded map)
     - Clear stale `jobs`, `job_batches`, `job_batch_jobs`, `workflow_runs`, `workflow_steps`, `workflow_waits`, `workflow_resumes`, `workflow_attributes` rows (checking table existence)
     - Recompute bucket quotas (`logical_bytes`, `object_count`, `dirty_scan = 0`)
     - Re-run `PRAGMA foreign_key_check` and run `PRAGMA wal_checkpoint(TRUNCATE)`, then close and remove staged `-wal`/`-shm`.
  7. Back up existing live `snowy.sqlite` via `VACUUM INTO`; on failure (damaged live DB), fall back to copying `snowy.sqlite` plus any existing `-wal` and `-shm` sidecars with `0600` perms and `fsync`.
  8. Atomically install staged file over `snowy.sqlite` (removing stale live `-wal`/`-shm`, syncing file and `DBDir`). Any error returned after backup creation includes `summary.BackupPath`.
- Keep all functions in `internal/restore` well below cognitive complexity `<= 35`.

## Risks / Trade-offs

- **Pre-v1 schema squash:** Existing 0.x databases cannot run `0001_v1_baseline` in-place. Mitigated by pre-v1 clean-slate policy and explicit `user_version` / migration checks that fail cleanly rather than corrupting state.
- **Test fixtures storing raw `SessionToken`:** Existing unit tests constructing `models.S3Credential` with bare strings in `SessionToken` must encode them via `SecretCodec.EncodeSessionToken`. Audited all occurrences (`internal/s3auth/auth_test.go`, `internal/sigv4/sigv4_test.go`).
- **Layout marker file in `CASDir`/`BucketsDir`:** Audited every `ReadDir`/`WalkDir` in the repo; only `internal/storage/memory/backend_test.go` counts all files under `CASDir`/`BucketsDir` and will exclude `layout.VersionMarkerFile`.
