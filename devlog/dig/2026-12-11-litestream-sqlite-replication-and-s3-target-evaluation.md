# Litestream Continuous SQLite Replication and S3 Target Compatibility

Related: [SQLite Concurrency and Storage Locking](../adr/2026-12-06-sqlite-concurrency-and-storage-locking.md), [Bucket Vector Indexes and sqlite-vec](../adr/2026-12-10-bucket-vector-indexes-and-sqlite-vec.md), [Storage Quotas and Integrity](../../openspec/specs/storage-quotas-and-integrity/spec.md), [Testing and Quality](../../openspec/specs/testing-and-quality/spec.md), [CI and Releases](../../openspec/specs/ci-and-releases/spec.md)

## Question

Is [Litestream](https://litestream.io/) a practical, reliable complement to SnowyS3's built-in `VACUUM INTO` backups—and does SnowyS3 itself work cleanly as an S3-compatible Litestream replica target? Specifically:

1. How does Litestream `v0.5.x` (LTX storage format) interact with SnowyS3's SQLite configuration (`db/snowy.sqlite` and lazy `vectors/vectors.sqlite`), `0700`/`0600` file permissions, online `VACUUM INTO` snapshots, and clean-shutdown `PRAGMA wal_checkpoint(TRUNCATE)`?
2. What is the exact recovery boundary between Litestream and SnowyS3's offline `snowy restore`, including point-in-time recovery (PITR) and resuming replication after a restore?
3. Can we test SnowyS3-to-SnowyS3 replication (`snowy serve` → `litestream` → `snowy serve --dev`) end-to-end in CI without requiring Docker-in-Docker?

## Approach

1. Audited SnowyS3's SQLite connection setup (`go.laravel.com/db/sqlite` for `db/snowy.sqlite`, `internal/vectors/store.go` for `vectors/vectors.sqlite`), directory/file permission tightening (`internal/storage/layout/perms_unix.go`), online backups (`internal/backups/backups.go`), clean-shutdown WAL checkpointing (`bootstrap/app.go`, `internal/server/server.go`), and offline restore reconciliation (`internal/restore/`).
2. Installed `litestream@0.5.20` via `mise` and ran live isolated end-to-end experiments replicating a persistent primary `snowy serve` instance (`cas` with `SSE-S3` + versioning, `filetree`, persistent `vectors/vectors.sqlite`, and persistent `--master-key`) to a second ephemeral `snowy serve --dev` instance using a least-privilege scoped S3 key (`read,write,delete,list`).
3. Exercised live write bursts alongside `snowy backup create` (`VACUUM INTO`), graceful shutdown ordering (`snowy serve` stopped while Litestream remained active), total DB/vectors wipe with simulated `filetree` drift, TXID-targeted PITR rollback with `.snowy.sqlite-litestream/` preserved, post-restore replication resume, and lazy `vectors/vectors.sqlite` creation under an already-running Litestream daemon.
4. Automated the verified scenarios as `tests/conformance/run_litestream.sh` (`mise run conformance:litestream`).

## Findings

### 1. SnowyS3 Works Cleanly as a Litestream v0.5 S3 Target

- Litestream `0.5.20` replicated LTX files across compaction levels (`0000`–`0009`) directly into a SnowyS3 bucket using `endpoint`, `region: us-east-1`, `force-path-style: true`, and a least-privilege S3 access key scoped to `bucket:read,write,delete,list`.
- No S3 protocol gaps, SigV4 signing errors, or `ListObjectsV2` / `PutObject` / `GetObject` / `DeleteObject` incompatibilities surfaced during initial snapshots, incremental LTX uploads, compaction, retention checks, or `litestream restore -integrity-check full`.
- This validates SnowyS3 both for replicating a primary SnowyS3 node to a secondary SnowyS3 node and for homelab users backing up external SQLite applications (Forgejo, Vaultwarden, PocketBase, etc.) to SnowyS3.

### 2. SQLite Compatibility and Sharp Edges Discovered

- **WAL & `busy_timeout`:** Both `db/snowy.sqlite` and `vectors/vectors.sqlite` already run in WAL mode with `PRAGMA busy_timeout = 5000`. Live write bursts, versioned `SSE-S3` uploads, vector upserts, and on-demand `snowy backup create` (`VACUUM INTO`, read-only on the live database) all ran alongside active Litestream replication with zero `SQLITE_BUSY` errors.
- **Strict permissions (`0700`/`0600`):** `internal/storage/layout/perms_unix.go` enforces `0700` on `db/` and `vectors/` and `0600` on SQLite files and `-wal`/`-shm` sidecars. Litestream must run as the same Unix UID as `snowy serve`.
- **Lazy `vectors/vectors.sqlite`:** Litestream `0.5.20` starts cleanly when `vectors/vectors.sqlite` does not yet exist on disk and begins replicating it automatically as soon as SnowyS3 lazily initializes the first persistent vector index.
- **Shutdown WAL checkpoint defect uncovered and fixed:** Stopping `snowy serve` before Litestream (the recommended shutdown order—and the exact sequence used by `litestream replicate -exec`) exposes Litestream's long-lived WAL read lock to SnowyS3's shutdown `PRAGMA wal_checkpoint(TRUNCATE)`. Prior to this investigation:
  - Both `db/snowy.sqlite` and `vectors/vectors.sqlite` inherited `PRAGMA busy_timeout = 5000`, stalling clean shutdown by ~10 seconds total before hitting the 5-second context deadline.
  - `internal/vectors/store.go` propagated that timeout error out of `Manager.Close()` into `Server.closeWithDeadline()`, causing `snowy serve` to exit non-zero (`Error: vectors wal_checkpoint(TRUNCATE): context deadline exceeded`) even though `bootstrap.CheckpointWAL` on `snowy.sqlite` was already warn-only.
  - Introducing `sqlitex.CheckpointWALTruncate` with a bounded `250ms` `busy_timeout` (restored before returning the connection to the pool) and making busy checkpoint results non-fatal warnings in `vectors/store.go` reduced shutdown time under active Litestream from ~10s (exit non-zero) to <1s (clean exit `0`), while keeping full `TRUNCATE` hygiene intact whenever no external reader holds a WAL lock.

### 3. Recovery Boundary: Litestream Complements `snowy restore`, Never Replaces It

- **Metadata-only scope:** `db/snowy.sqlite` contains principals, encrypted S3 credentials, bucket policies/config, object metadata, CAS blob references, and wrapped `SSE-S3` DEKs—not `cas/blobs/`, `buckets/`, or `--master-key`. Operators must still back up `cas/` and `buckets/` at the storage/filesystem layer and retain `--master-key` securely off-box, and must never point Litestream back at the same SnowyS3 node.
- **Mandatory `litestream restore` → `snowy restore` workflow:** Restoring Litestream's output directly over `db/snowy.sqlite` skips drift reconciliation against `cas/`, `buckets/`, and `vectors/`. Restoring to a temporary path (`litestream restore -integrity-check full -o /tmp/snowy-recovered.sqlite ...`) and passing that file to `snowy restore` preserves encrypted credentials, `SSE-S3` DEKs, and version history while reconciling CAS/filetree drift, clearing stale jobs/workflows, reconciling `vectors/vectors.sqlite`, and recomputing quotas.
- **PITR and post-restore resume:** Rolling back to an earlier transaction ID via `litestream restore -txid <hex>` → `snowy restore` cleanly reverted post-TXID buckets and objects. Restarting Litestream `0.5.20` afterward—both when `.snowy.sqlite-litestream/` had been wiped and when it was left intact—automatically reconciled with the replica and continued streaming subsequent writes cleanly.

### 4. Native Mise-Based E2E Testing Without Docker

Because `litestream` distributes as a single static binary in `mise` and `docker/actions-runner/Dockerfile` already pre-bakes every tool pinned in root `mise.toml`, pinning `litestream = "0.5.20"` enables native SnowyS3 → Litestream → SnowyS3 E2E verification (`mise run conformance:litestream`) locally and on `alvo-gvisor` CI pods with zero Docker-in-Docker dependency. All three scenarios execute in ~9 seconds after `target/snowy` builds.

## Sources

- Litestream Documentation: https://litestream.io/
- Litestream S3 Replica Reference: https://litestream.io/reference/config/#s3-replica
- Litestream v0.5 LTX Architecture & Guides: https://litestream.io/how-it-works/
- Reproducible E2E Suite: `tests/conformance/run_litestream.sh` (`mise run conformance:litestream`)
