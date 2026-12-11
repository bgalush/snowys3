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

| Feature | Content-Addressable (`cas`) | Filetree (`filetree`) | Memory (`memory`) |
| :--- | :--- | :--- | :--- |
| **Persistence** | Disk (default) | Disk | RAM only |
| **On-disk layout** | Deduplicated blobs | Plain directories and files | None |
| **Deduplication** | Cross-bucket (unencrypted) | None | Cross-bucket (unencrypted) |
| **Zero-copy multipart & copy** | Yes | No (streamed) | Yes |
| **Versioning & Object Lock** | Yes | No | Yes |
| **Server-side encryption** | Yes | No | Yes |
| **Checksums, tags & lifecycle** | Yes | Yes | Yes |
| **Direct filesystem access** | No | Yes (`scan` and `--watch`) | No |

---

## Content-addressable storage (`cas`)

Content-addressable storage is the default production backend. It is built for deduplicated backups, software artifacts, encrypted workloads, and high-concurrency HTTP range reads.

### How it stores data

- **Immutable blobs:** Every unencrypted upload streams to a staging file, computes its SHA-256 digest, flushes to disk (outside `--dev`), and commits as a read-only (`0444`) blob under `cas/blobs/{aa}/{sha256}`.
- **Cross-bucket deduplication:** Identical unencrypted objects across different `cas` buckets share a single physical file on disk while keeping separate bucket metadata and logical quota accounting.
- **Zero-copy multipart and copies:** Completing a multipart upload links each part's immutable blob into an ordered manifest without copying or re-reading bytes. Full-object multipart CRC checksums (`CRC32`, `CRC32C`, `CRC64NVME`) are combined algebraically from per-part checksums. Same-store copies clone metadata zero-copy when the encryption mode does not change.
- **Lock-free reads:** Downloads, HTTP range requests, and part reads (`?partNumber=N`) read SQLite metadata without acquiring write locks and stream directly from disk.
- **Reference-counted cleanup:** Deleting or overwriting objects eagerly unlinks blobs once nothing references them.
- **Self-healing:** If the background scrubber flags a blob as corrupted, re-uploading valid bytes with the same SHA-256 replaces the damaged file atomically and clears the flag.

See [Encryption & Object Lock](../encryption-and-object-lock/) for details on `cas` at-rest encryption, versioning, and WORM retention.

---

## Filetree (`filetree`)

Filetree buckets store objects as plain POSIX files at `buckets/{bucket}/{key}` with no hidden sidecars or hardlinks. Use this backend when you want to browse buckets in a file manager, share them over SMB or NFS, or back them up directly with `rsync` or `restic`.

### Safety guarantees

- **Per-bucket staging:** In-flight uploads stage inside `buckets/{bucket}/.snowy-staging/` (hidden from S3 listings), so individual buckets can live on separate mount points without cross-device rename errors.
- **Strict path containment:** Keys containing `..`, null bytes, or `.snowy` path segments are rejected. All file access runs through a kernel-enforced `os.Root` handle anchored at the bucket directory to prevent symlink escapes.
- **File and directory collisions:** Creating key `a/b` when a file named `a` exists (or vice versa) fails with `409 Conflict` without touching existing data.
- **Zero on-disk sidecars:** Checksums, multipart part boundaries, object tags, custom HTTP headers, and lifecycle rules live entirely in SQLite.
- **Why versioning, locking, and encryption are disabled:** Filetree buckets reject versioning, Object Lock, and server-side encryption with `400 InvalidBucketState` (or `422` on the Control Plane) so files on disk stay plain and readable by external tools.

### Importing out-of-band files (`snowy bucket scan run`)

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

Scanning requires admin or bucket-owner permissions. When a file edited outside S3 is re-hashed, SnowyS3 preserves its object tags and HTTP headers while clearing stale part-boundary and checksum metadata. If external files push a bucket over its quota, they are still indexed so clients can read or delete them, while new S3 uploads return `403 QuotaExceeded` until usage drops below the limit.

### Watching directories live (`--watch`)

To index external file changes automatically in near real time, enable the filesystem watcher when starting the server:

```sh
# Watch every filetree bucket (including newly created ones)
snowy serve --data-dir /var/lib/snowy --watch '*'

# Watch specific buckets only
snowy serve --data-dir /var/lib/snowy --watch photos,media
```

At startup, SnowyS3 verifies that any explicitly named buckets exist and use the `filetree` backend, then runs an initial catch-up scan. During operation it debounces filesystem events (~500 ms), skips symlinks and `.snowy*` paths, avoids re-hashing unchanged files whose size and modification time match SQLite, and falls back to a catch-up scan if the OS watch queue overflows.

---

## Memory (`memory`)

Memory buckets run the same content-addressed engine as `cas`, keeping all blobs and metadata in RAM under `--memory-max-bytes` (default `512MiB`). They support versioning, Object Lock, server-side encryption, checksums, tagging, and lifecycle rules.

- Object data is discarded when the server stops.
- Bucket definitions (versioning, Object Lock settings, default encryption, tags, and lifecycle rules) remain in SQLite; after `snowy restore`, memory buckets stay defined with usage counters reset to zero.

---

## Split-volume directory layout

By default, everything lives under `--data-dir`:

```text
<data-dir>/
├── db/
│   ├── snowy.sqlite       # SQLite metadata (WAL mode)
│   └── snowy.lock         # Exclusive process advisory lock
├── cas/
│   ├── blobs/{aa}/{sha256}
│   └── staging/
├── buckets/
│   └── <bucket>/
│       ├── .snowy-staging/
│       └── <key>
├── backups/
│   └── snowy-YYYYMMDDTHHMMSSZ.sqlite
└── vectors/               # Created lazily on first persistent vector index
    ├── .snowy-layout-version
    └── vectors.sqlite
```

For tiered hardware—such as NVMe for SQLite and vector indexes with spinning disks or a NAS for bulk objects—override any path independently:

```sh
snowy serve \
  --db-dir /mnt/nvme/snowy-db \
  --vectors-dir /mnt/nvme/snowy-vectors \
  --cas-dir /mnt/hdd/snowy-cas \
  --buckets-dir /mnt/hdd/snowy-buckets \
  --backup-dir /mnt/backup/snowy-backups
```

---

## Quotas, reservations, and durability

- **Per-bucket quotas:** Set optional `--max-bytes` (logical bytes across current versions, noncurrent versions, and staged multipart parts—unaffected by cross-bucket deduplication) and `--max-objects` (committed versions plus delete markers). SnowyS3 reserves space in flight before streaming so concurrent uploads cannot race past limits.
- **Version-aware accounting:** Noncurrent versions count toward both byte and object quotas. Delete markers count as `0` bytes and `1` object so delete-marker churn cannot bypass object limits.
- **Global safety floors:** `--memory-max-bytes` caps RAM buckets, `--disk-max-bytes` optionally caps persistent storage, and `--disk-min-free-bytes` (default `1GiB`) checks both the database volume and the target storage, backup, or vector volume—returning `507 InsufficientStorage` before a full disk can disrupt SQLite.
- **Multipart bounds:** Part numbers must be in `1..10000`, non-final parts must be at least `5 MiB`, and incomplete uploads are automatically reaped after `--multipart-ttl` (default `168h`).
- **Write durability:** Outside `--dev` mode, persistent file writes flush both the file and parent directory before committing SQLite metadata.
- **Non-empty bucket deletion:** Standard S3 `DeleteBucket` and `snowy bucket delete` require an empty bucket. Pass `--force` to abort active uploads and remove unlocked objects, or `--force --bypass-governance` (admin or owner only) to override active Governance locks; Compliance locks and active Legal Holds are always refused.
