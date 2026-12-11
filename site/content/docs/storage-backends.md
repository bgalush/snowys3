---
title: Storage Backends
weight: 4
---

SnowyS3 lets you mix three storage backends on the same server, chosen per bucket at creation time (`--type cas|filetree|memory`).

## Backend Comparison

| Backend | Persistence | On-Disk Layout | Deduplication | Object Versioning | Object Lock / WORM | At-Rest Encryption (`SSE-S3` & `SSE-C`) | Checksums, `object_parts`, Tagging & Lifecycle | Zero-Copy Multipart & Copy | External Disk Access (`scan` / `--watch`) | Best For |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`cas`** *(default)* | Persistent | `cas/blobs/{aa}/{sha256}` (`0444`) | Cross-bucket SHA-256 (`raw` blobs only) | Yes (`Enabled` / `Suspended`) | Yes (`GOVERNANCE`, `COMPLIANCE`, `LegalHold`, `<DefaultRetention>`) | Yes (64 KiB seekable `aes256gcm-v1`) | Yes (SQLite metadata + GF(2) `FULL_OBJECT` CRC-combine) | Yes (Part-Manifest) | No (managed exclusively by SnowyS3) | General object storage, encrypted & immutable WORM backups, AI/ML weights, high-concurrency `Range` GETs |
| **`filetree`** | Persistent | `buckets/{bucket}/{key}` | None (plain files) | No (`400 InvalidBucketState`) | No (`400 InvalidBucketState` / Control Plane `422`) | No (`400 InvalidBucketState`) | Yes (SQLite metadata, zero on-disk sidecars) | No (streamed) | Yes (`snowy bucket scan`, `--watch`) | Homelab/NAS shares, Samba/NFS/rsync coexistence, direct browsing |
| **`memory`** | Ephemeral RAM | In-process RAM blobs | Cross-bucket SHA-256 (`raw` blobs only) | Yes (`Enabled` / `Suspended`) | Yes (`GOVERNANCE`, `COMPLIANCE`, `LegalHold`, `<DefaultRetention>`) | Yes (64 KiB seekable `aes256gcm-v1`) | Yes (in-RAM metadata + GF(2) `FULL_OBJECT` CRC-combine) | Yes (Part-Manifest) | No | CI/testing, `--dev` mode, ephemeral scratch caches |

---

## `cas` (Content-Addressed Storage)

`cas` is the default production backend, engineered for deduplication and lock-free high-concurrency HTTP `Range` GET workloads (such as Xet `xet-core` xorb reads).

### How It Works

- **Immutable Blobs:** Every unencrypted (`encoding = 'raw'`) single-part `PutObject` and `UploadPart` streams its payload into `cas/staging/put-{uuid}.tmp`, computes `SHA-256` (and `MD5` when needed for `ETag`), `fsync`s the file and directory (outside `--dev`), and commits it as an immutable `0444` blob at `cas/blobs/{aa}/{sha256}`.
- **Cross-Bucket Deduplication (Unencrypted Blobs):** Identical unencrypted (`encoding = 'raw'`) payloads uploaded to different `cas` buckets share one physical blob on disk while maintaining independent `objects`, `object_segments`, and logical bucket quota accounting.
- **Zero-Copy Part-Manifest & Algebraic `FULL_OBJECT` Checksums:** `CompleteMultipartUpload` commits ordered `object_segments` and unified `object_parts` rows referencing each part's immutable blob without re-reading, concatenating, or re-hashing part bytes. For `FULL_OBJECT` multipart checksums (`CRC32`, `CRC32C`, `CRC64NVME`), SnowyS3 computes the exact full-object digest in O(1) per part using GF(2) algebraic CRC-combine over stored `(partCRC, partLen)`—keeping `CompleteMultipartUpload` 100% zero-copy. Intra-store `CopyObject` and `UploadPartCopy` (CAS-to-CAS or memory-to-memory) clone segment slices (and multipart `object_parts` and checksums) zero-copy for both unencrypted → unencrypted and `SSE-S3` → `SSE-S3` copies, while streaming and re-encrypting transparently whenever the encryption mode or `SSE-C` customer key changes.
- **Lock-Free Range & Part Reads:** `GetObject`, HTTP `Range` GETs, and completed-object `GET`/`HEAD ?partNumber=N` resolve segments and exact part `(byte_offset, size)` boundaries via read-only SQLite queries (`object_parts` + `object_segments`) and stream directly from `BlobStore.OpenRange` with zero SQLite writes—including ranges and `UploadPartCopy` parts spanning multiple underlying blobs (both `raw` and `aes256gcm-v1`).
- **Zero-Byte Objects:** 0-byte objects (unencrypted or encrypted) reference the canonical empty SHA-256 blob (`e3b0c442...855`) with `size = 0`, `stored_size = 0` and zero ciphertext chunks, returning `200 OK` (with SSE headers when encrypted) on `GetObject` and `416 InvalidRange` on any `Range` request.
- **Reference-Counted Eager Unlink:** When deleting, overwriting, or aborting leaves a blob with zero references in `object_segments` and active multipart parts, SnowyS3 eagerly removes the `blobs` row and unlinks the file under per-digest synchronization.
- **Self-Healing Corrupted Blobs:** If a blob is flagged `corrupted_at` by the bit-rot scrubber and a client re-uploads valid bytes with the same SHA-256 digest, `CasBackend` atomically replaces the corrupted file on disk and clears `corrupted_at`.

### At-Rest Envelope Encryption (`aes256gcm-v1`)

`cas` (and `memory`) buckets support authenticated at-rest encryption for both `SSE-S3` and `SSE-C` using a seekable chunked format (`encoding = 'aes256gcm-v1'`):

- **Seekable 64 KiB `AES-256-GCM` Chunks:** Plaintext is partitioned into fixed `64 KiB` (`65536`-byte) chunks; each chunk is sealed with `AES-256-GCM`, producing `len(chunk) + 16` bytes of ciphertext plus authentication tag (`65552` bytes per full chunk).
- **Nonce & Per-Chunk AAD:** Each blob generates a fresh random 8-byte `nonce_prefix` (`crypto/rand`). Chunk `i` uses 12-byte nonce `nonce_prefix(8) || uint32_be(chunk_index)` (supporting up to 256 TiB per blob with strictly unique nonces per `(key, chunk)`) and AAD `snowy-blob-v1\x00<encoding>\x00<nonce_prefix_hex>\x00<chunk_index>\x00<is_final>`, defeating chunk reordering, prefix/suffix truncation, and cross-blob ciphertext transplantation.
- **Per-Blob Random DEK (`SSE-S3`) & Zero-Persistence `SSE-C`:**
  - For **`SSE-S3`**, every blob generates a fresh random 256-bit **DEK** (`crypto/rand`), wrapped under an HKDF-SHA256 KEK derived from `--master-key` with domain-separation label `"snowy-sse-s3-kek-v1"` (strictly separate from `"snowy-s3-credential-v1"` used for S3 access keys) and persisted in `blobs.wrapped_dek` as `encv1:<base64(nonce12 || gcm(dek32, aad="s3dek:v1:<nonce_prefix_hex>"))>`.
  - For **`SSE-C`**, the customer's 32-byte AES-256 key is **never** written to disk, SQLite, logs, errors, or metrics (`blobs.wrapped_dek IS NULL`). SnowyS3 stores only `sse_customer_key_md5` (standard base64 MD5 of the raw key) and `nonce_prefix`, verifies the caller's key in constant time (`subtle.ConstantTimeCompare`) plus GCM tag authentication on every read, and zeros all transient key/DEK slices immediately via `defer clear(...)`.
- **Ciphertext-SHA256 Blob Naming (Semantic Security):** Encrypted blobs are addressed on disk at `cas/blobs/{aa}/{ciphertext_sha256}` (`blobs.sha256 = sha256(ciphertext)`, **never** `sha256(plaintext)`). Uploading the same plaintext twice under `SSE-S3` or `SSE-C` produces distinct ciphertexts and distinct blob filenames with zero cross-upload deduplication, eliminating confirmation-of-a-file and cross-tenant plaintext hash leakage.
- **O(1) Seekable `BlobStore.OpenRange`:** To serve plaintext range `[offset, offset+length)`, SnowyS3 jumps directly to physical offset `firstChunk * (65536 + 16)` via `os.File.Seek`, decrypts and authenticates only the overlapping 64 KiB chunk(s), and trims leading/trailing bytes in constant memory with zero SQLite writes.

---

## `filetree` (Pure POSIX Directory Layout)

`filetree` stores S3 objects as plain POSIX files at `buckets/{bucket}/{key}` with no hardlinks into CAS and no per-object sidecar files.

### Layout & Safety Guarantees

- **Same-Filesystem Staging:** In-flight uploads stage inside `buckets/{bucket}/.snowy-staging/` (`put-{uuid}.tmp` and `mp-{upload_id}/{part}.part`) so individual buckets can be bind-mounted on separate volumes without cross-device `EXDEV` rename errors. `.snowy-staging` is hidden from S3 listings.
- **Path Containment (`SafePath` + `os.Root`):** Every S3 key passes through `SafePath` (rejecting `..`, null bytes, `.snowy` path segments, and invalid separators with `400 InvalidKey`) and executes through a kernel-enforced `os.Root` handle anchored at `buckets/{bucket}` to block symlink-swap TOCTOU escapes.
- **File vs. Directory Collisions:** Attempting to create key `a/b` when regular file `a` exists (or vice versa) fails with `409 Conflict` without disturbing existing data.
- **Conditional Writes & Atomic Rename:** `If-Match`, `If-None-Match`, and `RenameObject` hold a per-`(bucket, key)` lock across `os.Rename` and SQLite commit.
- **Zero-Sidecar Checksums & `object_parts`:** Persisted checksum metadata (`checksum_algorithm`, `checksum_type`, `checksum_value`) and multipart `object_parts` boundaries live exclusively in SQLite with zero on-disk sidecars. Completed-object `GET`/`HEAD ?partNumber=N` and `GetObjectAttributes` serve exact part slices and checksums directly from `buckets/{bucket}/{key}` through `os.Root`.
- **Opt-In Discovery:** On default `snowy serve` startup, untracked directories or files copied directly onto disk are **not** automatically exposed until explicitly imported via `snowy bucket scan` or `--watch`.

### Online Bucket Scan (`snowy bucket scan`)

Import files added, modified, or removed outside S3 (via rsync, SMB, NFS, or local tools) without stopping the server:

```sh
# 1. Preview differences (synchronous stat-only check, no DB writes)
snowy bucket scan photos --dry-run

# 2. Index new/modified files (durable chunked workflow; polls until complete)
snowy bucket scan photos

# 3. Also prune SQLite rows for files deleted on disk
snowy bucket scan photos --prune -y

# 4. Start asynchronously and return run_id immediately
snowy bucket scan photos --no-wait
```

- **API endpoints:** `POST /snowy/api/v1/buckets/{bucket}/scan` (`200 OK` for `dry_run: true`, `202 Accepted` with `run_id` for durable execution, `409 Conflict` including the active `run_id` if already running) and `GET /snowy/api/v1/buckets/{bucket}/scan/{run_id}`.
- **RBAC:** Allowed for `admin` and the bucket's `owner_id` (`403 Forbidden` for `auditor` and collaborators; `422 Unprocessable Entity` for `cas` or `memory` buckets).
- **Stale Metadata Invalidation on Out-of-Band Edits:** Whenever `snowy bucket scan` or `--watch` detects and re-hashes a file modified outside S3, SnowyS3 deletes its stale `object_parts` rows and clears its `checksum_algorithm`, `checksum_type`, and `checksum_value` columns so `HeadObject`, `?partNumber=N`, and `GetObjectAttributes` never serve stale part or checksum metadata.
- **Over-Quota Behavior:** If out-of-band files push a `filetree` bucket above its `max_bytes` or `max_objects` quota, they are still indexed so S3 clients can read or delete them, while new S3 writes fail with `403 QuotaExceeded` until usage drops back within limits.

### Live Filesystem Watcher (`--watch`)

Automatically index side-channel writes and prune deletes in near real time:

```sh
# Watch all filetree buckets (and auto-attach newly created filetree buckets)
snowy serve --data-dir /var/lib/snowy --watch '*'

# Watch specific filetree buckets only
snowy serve --data-dir /var/lib/snowy --watch photos,media
```

Behavior:
- Fails fast before binding the listener if any explicitly named bucket does not exist or is not a `filetree` bucket.
- Runs an initial catch-up scan on all in-scope buckets at startup.
- Recursively watches subdirectories via `fsnotify`, skipping symlinks and `.snowy*` paths, debouncing events (~500 ms per path), skipping re-hashing when `size` and `mtime` match SQLite, clearing stale `object_parts` and `checksum_*` metadata whenever an out-of-band edit is re-hashed, and automatically running a catch-up scan if the OS watch event queue overflows.

---

## `memory` (In-RAM Ephemeral Storage)

`memory` buckets use the same content-addressed Part-Manifest engine as `cas`, storing blobs (both `'raw'` and encrypted `'aes256gcm-v1'`), Object Lock per-version state, SSE metadata, persisted checksum metadata, and `object_parts` boundaries in process memory under `--memory-max-bytes` (default `512MiB`) with zero-copy algebraic `FULL_OBJECT` CRC-combine, `?partNumber=N`, and `GetObjectAttributes` support.

- Ideal for `--dev` mode, CI pipelines, and ephemeral scratch workloads.
- Object payloads are lost when the server stops; bucket definitions (including versioning status, Object Lock configuration, default encryption `default_sse_algorithm`, bucket tags, and lifecycle settings) persist in SQLite, and on `snowy restore`, `memory` bucket definitions are preserved with `logical_bytes` and `object_count` reset to `0`.

---

## Split-Volume Directory Layout

By default, all persistent state lives under `--data-dir`:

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
└── vectors/               # Lazily created on first persistent vector index
    ├── .snowy-layout-version
    └── vectors.sqlite
```

For homelab or production nodes with tiered storage (e.g., NVMe for SQLite/vectors and HDD/NAS for bulk data), override any directory independently:

```sh
snowy serve \
  --db-dir /mnt/nvme/snowy-db \
  --vectors-dir /mnt/nvme/snowy-vectors \
  --cas-dir /mnt/hdd/snowy-cas \
  --buckets-dir /mnt/hdd/snowy-buckets \
  --backup-dir /mnt/backup/snowy-backups
```

All three backends (`cas`, `filetree`, and `memory`) also support per-bucket pure-Go `sqlite-vec` vector indexes—see [Vector Indexes](../vector-indexes/).

---

## Object Versioning, Object Lock (WORM), At-Rest Encryption, Checksums, `object_parts`, Tagging & Lifecycle Matrix

- **Object Versioning (`cas` and `memory` only):** Buckets start `Unversioned` (except buckets created with Object Lock, which initialize `Enabled`) and may transition `Unversioned` → `Enabled` ↔ `Suspended` via `PutBucketVersioning` (or `snowy bucket versioning enable|suspend`). While `Enabled`, uploads generate unique, URL-safe opaque `version_id` tokens; while `Suspended`, uploads write literal `"null"` (overwriting any existing `"null"` version while keeping older noncurrent versions intact).
- **Object Lock / WORM (`cas` and `memory` only):**
  - **Dual-Path Enablement:** Enable Object Lock either at bucket creation (`CreateBucket` with `x-amz-bucket-object-lock-enabled: true` or Control-Plane `POST /snowy/api/v1/buckets` with `"object_lock_enabled": true`, auto-enabling versioning) or post-creation on an existing `Enabled` versioned `cas`/`memory` bucket via `PutObjectLockConfiguration` (`snowy bucket lock enable <bucket>`). Calling `PutObjectLockConfiguration` on an unversioned or `Suspended` bucket fails with `409 InvalidBucketState`.
  - **Irreversible Versioning Lock:** Once `object_lock_enabled` is `true`, `PutBucketVersioning(Suspended)` is permanently blocked and returns `409 InvalidBucketState` (`A bucket with Object Lock enabled cannot have versioning suspended`).
  - **Commit-Time `<DefaultRetention>` Stamping:** When a bucket configures `<DefaultRetention>` (`GOVERNANCE` or `COMPLIANCE` with mutually exclusive positive `<Days>` or `<Years>`), any upload omitting explicit `x-amz-object-lock-mode`/`retain-until-date` headers (`PutObject`, `CopyObject`, `CompleteMultipartUpload`, or browser `POST`) atomically stamps `retain_until_date` from the UTC commit timestamp (`now.AddDate(0, 0, Days)` or `now.AddDate(Years, 0, 0)`). `CopyObject` never implicitly copies source retention or legal hold; destination applies explicit headers or destination `<DefaultRetention>`.
  - **Atomic Enforcement:** Rejected permanent deletes on `COMPLIANCE`, unbypassed `GOVERNANCE`, or `LegalHold: ON` versions abort inside the metadata transaction, leaving `object_segments`, CAS blobs, and bucket quota counters untouched.
- **At-Rest Encryption (`SSE-S3` & `SSE-C` on `cas` and `memory` only):** `cas` and `memory` buckets support bucket default `AES256` encryption (`PutBucketEncryption`), explicit `SSE-S3` headers, and zero-persistence `SSE-C` customer keys using seekable 64 KiB `aes256gcm-v1` chunks and ciphertext-SHA256 blob naming.
- **Why `filetree` Rejects Versioning, Object Lock, and Server-Side Encryption:** Calling `PutBucketVersioning`, S3 `CreateBucket` with `x-amz-bucket-object-lock-enabled: true`, `PutObjectLockConfiguration`, `PutBucketEncryption`, or any upload carrying `x-amz-server-side-encryption*` headers on a `filetree` bucket intentionally returns S3 XML `400 InvalidBucketState` (and Control-Plane `POST /snowy/api/v1/buckets` with `"object_lock_enabled": true` returns `422 Unprocessable Entity`). Keeping `filetree` strictly unversioned and unencrypted preserves its human-readable plain POSIX `buckets/{bucket}/{key}` directory tree for SMB/NFS/rsync access, `--watch`, and `snowy bucket scan` with zero hidden sidecars.
- **Unified `object_parts`, Checksums, Tagging, HTTP Headers & Lifecycle Across All Backends:** Persisted Flexible S3 Checksums (`COMPOSITE` and `FULL_OBJECT`), unified `object_parts` metadata (for completed-object `GET`/`HEAD ?partNumber=N` and `GetObjectAttributes`), Object Tagging (up to 10 tags), Bucket Tagging (up to 50 tags), persisted HTTP response headers (`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`), and Bucket Lifecycle rules work uniformly across `cas`, `filetree`, and `memory`. On `filetree` buckets, all of this metadata lives exclusively in SQLite with zero sidecar files on disk (tags and HTTP headers are preserved across in-place `bucket scan` / `--watch` updates, while stale `object_parts` and `checksum_*` fields are cleared when out-of-band file modifications are re-hashed).
- **`RenameObject` Under Versioning:** Atomic `PUT /{bucket}/{dst}?renameObject` is rejected with `400 InvalidBucketState` on `Enabled` and `Suspended` buckets because renaming a key with multi-version history and delete markers breaks single-key atomic rename semantics. `snowy s3 mv` automatically falls back to `CopyObject` + `DeleteObject` when moving objects in a versioned bucket.

---

## Quotas, Reservations & Durability

- **Per-Bucket Quotas:** Optional `max_bytes` (logical bytes across current versions, noncurrent versions, and active staged multipart parts, unaffected by cross-bucket CAS dedup) and `max_objects` (committed object versions and delete markers). In-flight reservations are acquired before streaming so concurrent uploads cannot race past `max_bytes`; streaming uploads without an upfront length abort mid-stream with `403 QuotaExceeded` if they exceed remaining allowance.
  - **Version-Aware Accounting:** Noncurrent object versions count toward both `logical_bytes` and `object_count` (closing the quota-bypass loophole of repeatedly overwriting one key). Delete markers count as `0` bytes toward `logical_bytes` and **`1`** toward `object_count` (preventing unbounded delete-marker spam under `max_objects`). Overwrites and `RenameObject` succeed at the `max_objects` ceiling on unversioned buckets; creating a new version or delete marker on a versioned bucket increments `object_count`.
  - **Non-Empty Bucket Deletion:** Standard S3 `DeleteBucket` and non-force Control-Plane `DELETE` reject buckets that still contain any current version, noncurrent version, delete marker, or active multipart upload (`409 BucketNotEmpty` / `409 Conflict`). Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true` (`snowy bucket delete <bucket> --force`) atomically aborts active multipart uploads and purges unlocked versions, delete markers, and tags, returning `409 Conflict` if any version is protected by active `GOVERNANCE`, active `COMPLIANCE`, or `LegalHold: ON`. Passing `?force=true&bypass_governance=true` (`snowy bucket delete <bucket> --force --bypass-governance`, `admin`/owner only) may delete active `GOVERNANCE` versions without `LegalHold: ON`, while still strictly refusing (`409 Conflict`) if any version has active `COMPLIANCE` retention or `LegalHold: ON`.
- **Global Safety Floors:** `--memory-max-bytes` caps RAM buckets, `--disk-max-bytes` optionally caps persistent storage, and `--disk-min-free-bytes` (default `1GiB`) checks both `DBDir` and the target storage/backup volume so writes return `507 InsufficientStorage` before `ENOSPC` can starve SQLite WAL operations.
- **Multipart Upload Bounds & TTL:** Multipart uploads validate part numbers `1..10000`, reject non-final parts smaller than `5 MiB` at `CompleteMultipartUpload` (`400 EntityTooSmall`), and are automatically reaped after `--multipart-ttl` (default `168h`) or earlier via a bucket's `AbortIncompleteMultipartUpload` lifecycle rule.
- **Write Durability:** Outside `--dev` mode, every persistent file write `fsync`s both the file and its parent directory before committing metadata in SQLite.
