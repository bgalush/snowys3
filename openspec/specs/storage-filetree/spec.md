# Storage Filetree Specification

## Purpose

Defines the `filetree` bucket backend, mapping S3 keys to plain POSIX directory hierarchies under `buckets/{bucket}/` with per-bucket same-filesystem staging, path containment, online workflow scanning, and optional live watching.

## Requirements

### Requirement: Pure POSIX Layout with Per-Bucket Same-FS Staging
For `filetree` buckets, object payloads SHALL be stored as plain, unencrypted files at `buckets/{bucket}/{key}` with no hardlinks into CAS and no per-object sidecars. In-flight uploads and multipart parts MUST stage inside `buckets/{bucket}/.snowy-staging/` (`put-{uuid}.tmp` and `mp-{upload_id}/{part}.part`) to avoid cross-device `EXDEV` `rename` errors on bind-mounted buckets, and S3 keys starting with `.snowy` MUST be rejected.

#### Scenario: Bind-mounted filetree bucket stages and commits atomically
- **WHEN** `buckets/photos` is an independent bind mount and a client uploads `2026/trip.jpg`
- **THEN** bytes stage in `buckets/photos/.snowy-staging/`, atomically `rename` to `buckets/photos/2026/trip.jpg` on the same filesystem, and `.snowy-staging` never appears in S3 listings

### Requirement: SafePath Traversal and Symlink Escape Containment
Every `filetree` filesystem access MUST pass through `SafePath`, rejecting directory traversal (`..`), null bytes, `.snowy` reserved prefixes, invalid path segments, and symlinks resolving outside the bucket's root directory.

#### Scenario: Path traversal or symlink escape attempt rejected
- **WHEN** an S3 request supplies an object key containing `..` or traversing a symlink pointing outside `buckets/{bucket}/`
- **THEN** the system rejects the request before opening, reading, or modifying the target path

### Requirement: Opt-In Out-of-Band File Discovery
Default `snowy serve` startup SHALL NOT auto-register untracked directories under `buckets/` or auto-index untracked files on disk; out-of-band filesystem changes SHALL become visible only when explicitly imported via `snowy bucket scan` or `--watch`.

#### Scenario: Untracked directory ignored on default server boot
- **WHEN** an operator creates `buckets/surprise` on disk and starts `snowy serve` without `--watch`
- **THEN** `surprise` is not exposed as an S3 bucket until explicitly created or scanned

### Requirement: Online Durable Workflow Bucket Scan
The Control Plane API and `snowy bucket scan <bucket> [--dry-run] [--prune]` SHALL execute online while `snowy serve` is running, providing either a `stat`-only diff preview (`--dry-run`) or a durable workflow that hashes new/changed files, optionally prunes missing rows, and reconciles bucket quota counters.

#### Scenario: Online bucket scan indexes side-channel files without downtime
- **WHEN** files are copied via rsync into an existing `filetree` bucket while `snowy serve` is active and an operator runs `snowy bucket scan <bucket>`
- **THEN** a durable workflow indexes the changes into SQLite, updates bucket byte and object counters, and exposes the objects over S3 without server downtime

#### Scenario: Out-of-band files exceeding bucket quota remain visible and deletable
- **WHEN** a scan or `--watch` indexes side-channel files that push a `filetree` bucket's `logical_bytes` above `max_bytes`
- **THEN** the files are still indexed so S3 clients can read or delete them, and further S3 `PutObject` / `UploadPart` writes fail with `QuotaExceeded` until usage drops below `max_bytes`

### Requirement: Debounced Live Filesystem Watch
When started with `snowy serve --watch [bucket|*]`, the system SHALL run a catch-up scan on in-scope `filetree` buckets and subscribe via debounced `fsnotify` watchers to index newly written/renamed files and prune deleted files (ignoring `.snowy-staging` and skipping re-hash when `size` and `mtime` match).

#### Scenario: File dropped over SMB appears in S3 when watch is enabled
- **WHEN** `snowy serve --watch photos` is running and a file is copied into `buckets/photos/vacation.jpg`
- **THEN** after write debounce, the watcher hashes and indexes `vacation.jpg` so `GetObject` and `ListObjectsV2` return it automatically
