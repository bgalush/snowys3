# SQLite Concurrency, CAS Per-Digest Locking, and Filetree Containment

Status: Accepted

Related: [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Storage CAS](../../openspec/specs/storage-cas/spec.md), [Storage Filetree](../../openspec/specs/storage-filetree/spec.md), [Storage Quotas and Integrity](../../openspec/specs/storage-quotas-and-integrity/spec.md), [Laravel Go Constraints](../dig/2026-12-06-laravel-go-sqlite-and-routing-constraints.md)

## Problem Statement

SnowyS3 shares a single pure-Go SQLite database (`modernc.org/sqlite` via `go.laravel.com/db/sqlite`) across high-concurrency S3 reads/writes, `queue:work` (`WorkerConcurrency: 4`), `schedule:work`, durable workflows, and online backups, while requiring zero-leak CAS reference counting, linearizable conditional writes, and TOCTOU-safe POSIX containment on `filetree` buckets across Linux, macOS, and Windows.

## Context

- `go.laravel.com/db/sqlite` uses WAL mode, `_txlock=immediate`, `busy_timeout(5000)`, `foreign_keys(1)`, and a default `MaxOpenConns = 10` pool.
- `laraveltest.RefreshDatabase` wraps feature tests in an in-memory rolled-back transaction on `db.From(ctx)`.
- In `cas` buckets, concurrent `PutObject`/`UploadPart` deduplication races with eager unlink and crash-orphan sweepers unless blob reference checks and file mutations share synchronization.
- In `filetree` buckets, path-string checks (`filepath.EvalSymlinks`) are vulnerable to symlink-swap TOCTOU races, and `os.Rename` occurs outside SQLite transactions.

## Options Considered

1. **Direct SQLite transactions wrapping filesystem I/O and naive path-string checks:** Rejected because `fsync`/streaming inside `BEGIN IMMEDIATE` stalls all writers and `queue:work`, `MaxOpenConns=10` can starve `Range GET` readers during bursts, and path-string checks permit symlink TOCTOU escapes and conditional-overwrite races on disk.
2. **External sidecar SQLite driver outside `go.laravel.com`:** Rejected because bypassing `db.From(ctx)` breaks `laraveltest.RefreshDatabase` isolation and splits transaction/migration ownership.
3. **Metadata-only `db.From(ctx)` transactions + in-process locking (`digestLock`, per-key `filetree` lock, `os.Root`):** Keeps all storage queries inside `go.laravel.com`'s `db.From(ctx)` while isolating slow filesystem I/O outside SQLite transactions and closing race windows with fine-grained Go locks and kernel-enforced `os.Root`.

## Decision

SnowyS3 will adopt the following storage concurrency and containment architecture:

1. **SQLite Access Discipline (`db.From(ctx)`):** All storage and Control-Plane queries execute through `db.From(ctx)` so `laraveltest.RefreshDatabase` works seamlessly. Storage write transactions contain **only** metadata SQL (never file I/O, hashing, or streaming), execute behind an in-process writer gate paired with `db.TransactionWithAttempts(ctx, 3, ...)` to prevent `sql.DB` pool exhaustion, and close `*sql.Rows` before `BlobStore.OpenRange` streams HTTP bodies.
2. **CAS Per-Digest Synchronization & Healing:** A striped/keyed `digestLock(sha256)` guards both staging-to-blob commit (`os.Rename` + `syncDir` + `blobs` insert/heal) and eager-unlink / crash-orphan sweep (`SELECT` zero-ref verification + `blobs` delete + `unlink`). Re-uploading valid bytes matching a `corrupted_at != NULL` blob heals the file and clears `corrupted_at`. Crash-orphan sweeping skips active staging entries registered in memory and temp files newer than the server boot watermark.
3. **`filetree` Kernel Containment & Conditional Locking:** All `filetree` filesystem operations execute through Go's `os.Root` anchored at `buckets/{bucket}` (after `SafePath` validation rejecting `..`, null bytes, and `.snowy*`). Linearizable `If-Match` / `If-None-Match` and `RenameObject` on `filetree` acquire a per-`(bucket_id, key)` lock before `os.Rename` and hold it through SQLite commit.
4. **OS-Portable Durability & Lock Coordination:** `syncDir` and `disk_min_free_bytes` (`Statfs`/`GetDiskFreeSpaceExW`) use OS build tags (`_unix.go`/`_windows.go`), CAS blob unlink clears read-only attributes (`Chmod(0o600)`) before `os.Remove` on Windows, and `snowy serve` / `snowy restore` coordinate mutual exclusion via an advisory lock on `<DBDir>/snowy.lock`.

## Consequences

- Lock-free `Range GET` streams never hold SQLite write locks or long-lived WAL read marks, supporting high-concurrency Xet workloads without `SQLITE_BUSY`.
- CAS deduplication, eager unlink, and `filetree` conditional writes remain linearizable under concurrent loads and crash-safe across restarts.
- `os.Root` requires Go 1.24+ (satisfied by `go 1.27` in `go.mod`) and careful cross-platform testing on Windows for `0444` cleanup and `syncDir` no-op behavior.
