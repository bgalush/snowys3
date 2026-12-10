# Proposal

## Why

Before tagging SnowyS3 `v1.0.0`, the on-disk storage format, SQLite schema, credential encryption coverage, clean shutdown WAL state, and offline restore safety must be locked into a clean, durable v1 contract. Today's 0.x layout lacks an explicit format version marker and `PRAGMA user_version`, carries 11 incremental migrations with unused tables/columns and missing schema invariants/indexes, leaves `s3_credentials.session_token` unencrypted and legacy `plain:` credentials unupgraded during key rotation, skips WAL truncation on shutdown, and `snowy restore` overwrites live `snowy.sqlite` before reconciling while duplicating `filetreescan` with stale-checksum and unbounded-memory bugs.

## What Changes

- **BREAKING**: Squash 0.x migrations (`0001`–`0011`) into a clean v1 SQLite baseline (`0001_v1_baseline.go`) that sets `PRAGMA user_version = 1`, drops unused `cache`/`cache_locks` tables and `users.remember_token`, adds `CHECK (enabled IN (0, 1))` on `webhooks`, adds partial unique index `UNIQUE(bucket_id, key) WHERE is_latest = 1` on `objects`, and adds operational indexes on `objects(noncurrent_since)`, `objects(corrupted_at)`, `objects(retain_until_date)`, and `blobs(corrupted_at)`.
- **BREAKING**: Introduce explicit on-disk layout versioning via atomic `.snowy-layout-version` (`{"version":1}`, mode `0600` + directory `fsync`) markers in storage directories (`DataDir`, `DBDir`, `CASDir`, `BucketsDir`), validated on startup, restore, and offline key rotation with fail-fast rejection of unsupported future versions (`> 1`).
- Encrypt `s3_credentials.session_token` at rest with domain-separated HKDF-SHA256 / AES-256-GCM (`encv1:`) whenever a persistent master secret key is configured (keeping `plain:` / nullable fallback when unkeyed), and extend key rotation (`sse.RotateDatabaseKeys*`) to upgrade legacy `plain:` `secret_access_key` and `session_token` rows to `encv1:`.
- Run `PRAGMA wal_checkpoint(TRUNCATE)` on clean `snowy serve` shutdown (after draining HTTP handlers, background workers, notifications, and shutdown backup, before closing SQLite and releasing `snowy.lock`) so offline copies of `snowy.sqlite` after clean stop do not require `-wal`/`-shm` sidecars.
- Harden offline `snowy restore`:
  - Reuse `internal/filetreescan` directly during restore (eliminating duplicated walk/hash/upsert, clearing stale `checksum_*` and `object_parts` on modified files, and removing the unbounded in-memory key map).
  - Gate snapshots on `PRAGMA user_version` and `migrations` (fail fast on newer downgrade snapshots; run `bootstrap.Migrate` on older snapshots before reconciliation) and validate `PRAGMA foreign_key_check`.
  - Back up `-wal` and `-shm` alongside `snowy.sqlite` when `VACUUM INTO` fails on a damaged live database.
  - Perform migration, reconciliation (memory/CAS/filetree/quotas, clearing stale `jobs` and `workflow_runs`), `PRAGMA foreign_key_check`, and `PRAGMA wal_checkpoint(TRUNCATE)` on the staged copy *before* atomically swapping into live `snowy.sqlite`, keeping the live database untouched on failure and including `BackupPath` in post-backup errors.

## Capabilities

### New Capabilities

### Modified Capabilities
- `storage-cas`: Extend key rotation requirement to cover `s3_credentials.session_token` and legacy `plain:` credential upgrades alongside `blobs.wrapped_dek` and `s3_credentials.secret_access_key`.
- `storage-filetree`: Require offline `snowy restore` (alongside `bucket scan` and `--watch`) to reuse `filetreescan` so out-of-band file modifications clear stale `checksum_*` and `object_parts` metadata in bounded memory.
- `storage-quotas-and-integrity`: Add v1 SQLite baseline invariants (`PRAGMA user_version`, partial unique latest-version index, operational indexes), on-disk `.snowy-layout-version` markers, clean shutdown `PRAGMA wal_checkpoint(TRUNCATE)` hygiene, and atomic staged restore hardening (downgrade guard, auto-migration of older snapshots, `PRAGMA foreign_key_check`, WAL/SHM fallback backup, clearing stale jobs/workflows, and reconcile-before-swap atomicity).
- `auth-s3-credentials`: Extend at-rest credential encryption and rotation requirements to cover `s3_credentials.session_token` with domain-separated HKDF/AAD and upgrading legacy `plain:` rows to `encv1:`.

## Impact

- `database/migrations/` (`0001_v1_baseline.go`, `migrations.go`, `migrations_test.go`, `auth_migrations_test.go`), `models/user.go`, `internal/testutil/db.go`
- `internal/storage/layout/` (version marker initialization/validation + tests)
- `internal/s3auth/` (`codec.go`, `auth.go`, `auth_test.go`), `internal/sigv4/` (`errors.go`, `sigv4_test.go`), `internal/sse/` (`rotate.go`, `rotate_test.go`), `tests/feature/`
- `bootstrap/app.go`, `internal/server/server.go`, `internal/server/server_test.go`
- `internal/restore/` (`restore.go`, `restore_test.go`), `internal/cli/cmd_rotate_key.go`
- Canonical OpenSpec specifications under `openspec/specs/` (`storage-cas`, `storage-filetree`, `storage-quotas-and-integrity`, `auth-s3-credentials`)
