# Tasks

## 1. Squashed SQLite v1 Baseline Migration
- [x] 1.1 Replace `0001`–`0011` with `database/migrations/0001_v1_baseline.go` and export `migrations.SchemaVersion = 1` in `database/migrations/migrations.go`.
- [x] 1.2 Drop unused `cache`/`cache_locks` tables and `users.remember_token` (and remove `RememberToken` from `models/user.go`).
- [x] 1.3 Add `CHECK (enabled IN (0, 1))` on `webhooks`, partial unique index `idx_objects_bucket_key_latest ON objects(bucket_id, key) WHERE is_latest = 1`, operational indexes `objects(noncurrent_since)`, `objects(corrupted_at)`, `objects(retain_until_date)`, and `blobs(corrupted_at)`, and set `PRAGMA user_version = 1`.
- [x] 1.4 Update `database/migrations/migrations_test.go`, `database/migrations/auth_migrations_test.go`, and verify `internal/testutil/db.go` template generation.

## 2. Explicit On-Disk Layout Versioning
- [x] 2.1 Implement atomic `.snowy-layout-version` (`{"version":1}`, `0600` + dir fsync) initialization and validation in `internal/storage/layout/version.go` supporting unified and split-volume directories.
- [x] 2.2 Wire layout version validation into `Dirs.Ensure()`, `Dirs.EnsureDBDir()`, `internal/server/server.go`, `internal/restore/restore.go`, and `internal/cli/cmd_rotate_key.go`.
- [x] 2.3 Add thorough unit tests in `internal/storage/layout/layout_test.go` (fresh init, split overrides, idempotent re-check, unsupported future version `> 1`, invalid JSON/symlink rejection) and update `internal/storage/memory/backend_test.go` file-count helper.

## 3. S3 Credential Encryption Completeness & Legacy Upgrade
- [x] 3.1 Add domain-separated `EncodeSessionToken`, `DecodeSessionToken`, and `ReencodeSessionToken` to `internal/s3auth/codec.go`, update `ReencodeSecret` to upgrade `plain:` rows to `encv1:`, and update `Credential.VerifySessionToken` in `internal/s3auth/auth.go` (plus `internal/sigv4/errors.go` mapping).
- [x] 3.2 Update `internal/sse/rotate.go` (`CredentialRewrapper`, `rotateCredentialBatchLoop`, `prepareCredentialUpdates`, `applyCredentialUpdates`) to rotate and upgrade both `secret_access_key` and `session_token` (including legacy `plain:` rows).
- [x] 3.3 Add thorough unit and feature tests in `internal/s3auth/auth_test.go`, `internal/sigv4/sigv4_test.go`, `internal/sse/rotate_test.go`, and `tests/feature/encryption_test.go`.

## 4. Clean Shutdown WAL Hygiene
- [x] 4.1 Add `bootstrap.CheckpointWAL` in `bootstrap/app.go` and run `PRAGMA wal_checkpoint(TRUNCATE)` on clean shutdown in `internal/server/server.go` before closing SQLite and releasing `snowy.lock`.
- [x] 4.2 Add regression test in `internal/server/server_test.go` verifying offline copy of `snowy.sqlite` without `-wal`/`-shm` after clean shutdown retains all committed writes.

## 5. Harden `internal/restore/` and Reuse `internal/filetreescan`
- [x] 5.1 Add `bootstrap.MigrateSQLiteFile` in `bootstrap/app.go` for migrating older staged snapshots before reconciliation.
- [x] 5.2 Refactor `internal/restore/restore.go` to validate schema version (`PRAGMA user_version` + `migrations` downgrade guard), validate `PRAGMA foreign_key_check`, migrate older snapshots, reconcile on the staged copy (reusing `filetreescan.ScanBucket`, clearing stale `jobs`/`workflow_runs`, recomputing quotas, running `PRAGMA foreign_key_check` and `PRAGMA wal_checkpoint(TRUNCATE)`) *before* atomic swap, preserve `-wal`/`-shm` during raw fallback backups, include `BackupPath` in post-backup errors, and keep cognitive complexity `<= 35`.
- [x] 5.3 Add comprehensive unit tests in `internal/restore/restore_test.go` covering downgrade guard, auto-migration of older snapshots, FK violation rejection, stale checksum/`object_parts` clearing, stale `jobs`/`workflow_runs` clearing, WAL/SHM fallback backup, and live DB untouched on reconciliation failure.

## 6. Verification & OpenSpec Archive
- [x] 6.1 Run `mise run fmt:check`, `go vet ./...`, `golangci-lint run --concurrency=2`, `golangci-lint run -c .golangci-complexity.yml --concurrency=2 ./internal/restore/...`, `openspec validate --all --strict`, targeted `-race` tests, full `go test -p 2 ./...`, and `mise run build`.
- [x] 6.2 Sync delta specs to canonical `openspec/specs/` and archive `v1-durability-and-restore` cleanly into `openspec/changes/archive/`.
