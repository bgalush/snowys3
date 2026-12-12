---
title: Storage Backends
weight: 1
aliases:
  - /docs/storage-backends/
---

SnowyS3 lets you mix three storage backends on the same server. You pick a backend per bucket when creating it:

```sh
snowy bucket create photos --type filetree
snowy bucket create backups --type cas
snowy bucket create cache --type memory
```

## Choosing a backend

| Feature | Content-Addressable | Filetree | Memory |
| :--- | :--- | :--- | :--- |
| **Bucket type flag** | `cas` | `filetree` | `memory` |
| **Persistence** | Disk, default | Disk | RAM only |
| **On-disk layout** | Deduplicated blobs | Plain directories and files | None |
| **Deduplication** | Cross-bucket, unencrypted | None | Cross-bucket, unencrypted |
| **Zero-copy multipart & copy** | Yes | No, streamed | Yes |
| **Versioning & Object Lock** | Yes | No | Yes |
| **Server-side encryption** | Yes | No | Yes |
| **Checksums, tags & lifecycle** | Yes | Yes | Yes |
| **Direct filesystem access** | No | Yes, scan and watch | No |

---

## Content-addressable storage

Content-addressable storage (`cas`) is the default production backend, built for deduplicated backups, software artifacts, encrypted workloads, and high-concurrency HTTP range reads.

{{< storage-diagram "cas" >}}

- **Lock-free reads:** Downloads, HTTP range requests, and `?partNumber=N` reads query SQLite without acquiring write locks and stream directly from immutable blobs on disk.
- **Zero-copy copies and checksums:** Same-store copies clone metadata without copying bytes for unencrypted-to-unencrypted and SSE-S3-to-SSE-S3 copies (SSE-C copies always stream and re-encrypt), and full-object multipart CRC32, CRC32C, and CRC64NVME checksums are combined algebraically from per-part checksums.
- **Reference-counted cleanup:** Deleting or overwriting objects eagerly unlinks unreferenced blobs once nothing points to them.
- **Self-healing:** If the background scrubber flags a blob as corrupted, re-uploading valid bytes with the same SHA-256 replaces the damaged file atomically and clears the flag.

See [Encryption at Rest](../encryption/) and [Versioning & Object Lock](../versioning-and-object-lock/) for details on at-rest encryption, versioning, and WORM retention.

---

## Filetree

Filetree buckets (`filetree`) store objects as plain POSIX files at `buckets/{bucket}/{key}` with no hidden sidecars or hardlinks. Use this backend when you want to browse buckets in a file manager, share them over SMB or NFS, or back them up directly with `rsync` or `restic`.

{{< storage-diagram "filetree" >}}

- **Strict path containment:** Keys containing `..`, null bytes, or `.snowy` path segments are rejected, and all file access is anchored at the bucket directory to prevent symlink escapes.
- **File and directory collisions:** Creating key `a/b` when a file named `a` exists—or vice versa—fails with HTTP 409 Conflict without touching existing data.
- **Plain files only:** Filetree buckets reject versioning, Object Lock, and server-side encryption so files on disk stay plain and readable by external tools.

### Importing out-of-band files

Files copied onto disk outside S3 are not exposed automatically on startup. Use `snowy bucket scan run` to index additions, edits, or deletions without stopping the server:

```sh
# Preview changes without writing to SQLite
snowy bucket scan run photos --dry-run

# Index new and modified files
snowy bucket scan run photos

# Also remove database records for files deleted on disk
snowy bucket scan run photos --prune -y

# Start asynchronously and check progress later
snowy bucket scan run photos --no-wait
snowy bucket scan status photos <run-id> --wait
```

Scanning requires admin or bucket-owner permissions. When a file edited outside S3 is re-hashed, SnowyS3 preserves its object tags and HTTP headers while clearing stale part-boundary and checksum metadata. If external files push a bucket over its quota, they are still indexed so clients can read or delete them, while new S3 uploads fail with 403 QuotaExceeded until usage drops below the limit.

### Watching directories live

To index external file changes automatically in near real time, enable the filesystem watcher when starting the server:

```sh
# Watch every filetree bucket, including newly created ones
snowy serve --data-dir /var/lib/snowy --watch '*'

# Watch specific buckets only
snowy serve --data-dir /var/lib/snowy --watch photos,media
```

At startup, SnowyS3 verifies that any explicitly named buckets exist and use the filetree backend, then runs an initial catch-up scan. During operation it debounces filesystem events by roughly 500 ms, skips symlinks and `.snowy*` paths, avoids re-hashing unchanged files whose size and modification time match SQLite, and falls back to a catch-up scan if the OS watch queue overflows.

---

## Memory

Memory buckets (`memory`) run the same content-addressed engine as CAS in RAM under `--memory-max-bytes`, which defaults to 512 MiB. They are designed for CI pipelines, automated tests, and ephemeral caches that need full S3 feature parity without disk I/O.

{{< storage-diagram "memory" >}}

- **Ephemeral object bytes:** Object data is discarded when the server stops and usage counters reset to zero on boot.
- **Persistent bucket definitions:** Versioning, Object Lock settings, default encryption, tags, and lifecycle rules remain in SQLite across restarts and after a `snowy restore`.

---

## Quotas, reservations, and durability

- **Per-bucket quotas:** Set optional `--max-bytes` and `--max-objects` limits per bucket. Byte quotas count logical bytes across current versions, noncurrent versions, and staged multipart parts regardless of cross-bucket deduplication, and SnowyS3 reserves space in flight before streaming so concurrent uploads cannot race past limits.
- **Version-aware accounting:** Noncurrent versions count toward both byte and object quotas. Delete markers count as 0 bytes and 1 object so delete-marker churn cannot bypass object limits.
- **Global safety floors:** `--memory-max-bytes` caps RAM buckets, `--disk-max-bytes` optionally caps persistent storage, and `--disk-min-free-bytes` (1 GiB by default) checks both `--db-dir` and `--cas-dir` or `--buckets-dir` for object writes, `--backup-dir` for snapshots, and `--vectors-dir` for persistent vector writes—returning 507 InsufficientStorage before a full disk can disrupt SQLite.
- **Multipart bounds:** Part numbers must fall between 1 and 10,000, non-final parts must be at least 5 MiB, and incomplete uploads are automatically reaped after `--multipart-ttl`, which defaults to 168 hours.
- **Write durability:** Outside dev mode, persistent file writes flush both the file and parent directory before committing SQLite metadata.
- **Non-empty bucket deletion:** Standard bucket deletion requires an empty bucket. Pass `--force` to abort active uploads and remove unlocked objects, or add `--bypass-governance` as an admin or bucket owner to override active Governance locks; Compliance locks and active Legal Holds are always refused.

For placing SQLite, vector indexes, CAS blobs, filetree buckets, and backups on separate volumes or tiered storage hardware, see [Storage Tiering](../../operations/storage-tiering/).
