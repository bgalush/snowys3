# Storage Filetree Specification

## Purpose

Defines the `filetree` bucket backend, mapping S3 keys to plain POSIX directory hierarchies under `buckets/{bucket}/` with per-bucket same-filesystem staging, path containment, online workflow scanning, and optional live watching.

## Requirements

### Requirement: Pure POSIX Layout with Per-Bucket Same-FS Staging
For `filetree` buckets, object payloads SHALL be stored as plain files at `buckets/{bucket}/{key}` with no hardlinks into CAS and no per-object sidecars. In-flight `PutObject` and multipart uploads MUST stage inside `buckets/{bucket}/.snowy-staging/` (`put-{uuid}.tmp` and `mp-{upload_id}/{part}.part`) to avoid cross-device `EXDEV` `rename` errors, and keys with `.snowy` segments MUST be rejected (`400 InvalidKey`).

#### Scenario: Bind-mounted filetree bucket stages and commits atomically
- **WHEN** `buckets/photos` is an independent bind mount and a client uploads `2026/trip.jpg`
- **THEN** bytes stage in `buckets/photos/.snowy-staging/`, atomically `rename` to `buckets/photos/2026/trip.jpg` on the same filesystem, and `.snowy-staging` never appears in S3 listings

### Requirement: SafePath Traversal and Symlink Escape Containment
Every `filetree` filesystem access MUST pass through `SafePath` (rejecting `..`, null bytes, `.snowy` segments, and invalid separators with `400 InvalidKey`) AND execute through a kernel-enforced `os.Root` handle anchored at `buckets/{bucket}` to prevent symlink-swap TOCTOU escapes outside the bucket root.

#### Scenario: Path traversal or symlink escape attempt rejected
- **WHEN** an S3 request supplies an object key containing `..` or traversing a symlink pointing outside `buckets/{bucket}/`
- **THEN** the system rejects the request before opening, reading, or modifying the target path

### Requirement: Opt-In Out-of-Band File Discovery
Default `snowy serve` startup SHALL NOT auto-register untracked directories under `buckets/` or auto-index untracked files on disk; out-of-band filesystem changes SHALL become visible only when explicitly imported via `snowy bucket scan` or `--watch`.

#### Scenario: Untracked directory ignored on default server boot
- **WHEN** an operator creates `buckets/surprise` on disk and starts `snowy serve` without `--watch`
- **THEN** `surprise` is not exposed as an S3 bucket until explicitly created or scanned

### Requirement: Online Durable Workflow Bucket Scan
`POST /snowy/api/v1/buckets/{bucket}/scan` and `GET /snowy/api/v1/buckets/{bucket}/scan/{run_id}` (restricted to `admin` and bucket owner; `422` for non-`filetree`) SHALL run a synchronous `200 OK` `stat`-only `--dry-run` preview or start a chunked-batch `workflow.StartOnce` scan (`202 Accepted` with `run_id`, or `409 Conflict` with active `run_id`) that hashes changed files, optionally prunes missing rows, and reconciles quota counters.

#### Scenario: Concurrent bucket scan returns 409 Conflict with active run_id
- **WHEN** a scan workflow is already active for `filetree` bucket `photos` and an admin sends another `POST /snowy/api/v1/buckets/photos/scan`
- **THEN** the server responds with `409 Conflict` containing the active `run_id` and `GET /snowy/api/v1/buckets/photos/scan/{run_id}` reports workflow status and progress

#### Scenario: Online bucket scan indexes side-channel files without downtime
- **WHEN** files are copied via rsync into an existing `filetree` bucket while `snowy serve` is active and an operator runs `snowy bucket scan <bucket>`
- **THEN** a durable workflow indexes the changes into SQLite, updates bucket byte and object counters, and exposes the objects over S3 without server downtime

#### Scenario: Out-of-band files exceeding bucket quota remain visible and deletable
- **WHEN** a scan or `--watch` indexes side-channel files that push a `filetree` bucket's `logical_bytes` above `max_bytes`
- **THEN** the files are still indexed so S3 clients can read or delete them, and further S3 `PutObject` / `UploadPart` writes fail with `QuotaExceeded` until usage drops below `max_bytes`

### Requirement: Debounced Live Filesystem Watch
When started with `snowy serve --watch [bucket[,bucket...]|*]`, the system SHALL fail fast at startup if any explicitly named bucket is missing or not `filetree`, run a catch-up scan on in-scope `filetree` buckets, and subscribe recursively via debounced `fsnotify` watchers (skipping symlinks and `.snowy*`, auto-attaching new `filetree` buckets under `--watch *`, and running catch-up on overflow) to index changes and prune deletes.

#### Scenario: Explicit watch target fails fast when bucket is missing or non-filetree
- **WHEN** `snowy serve --watch missing-bucket` starts without a `filetree` bucket named `missing-bucket`
- **THEN** startup fails immediately before binding the listener with an error identifying the invalid watch target

#### Scenario: File dropped over SMB appears in S3 when watch is enabled
- **WHEN** `snowy serve --watch photos` is running and a file is copied into `buckets/photos/vacation.jpg`
- **THEN** after write debounce, the watcher hashes and indexes `vacation.jpg` so `GetObject` and `ListObjectsV2` return it automatically

### Requirement: Filetree Per-Key Conditional Locking and Rename Rollback
`filetree` writes using `If-Match`/`If-None-Match` or `RenameObject` MUST acquire a per-`(bucket, key)` lock before `os.Rename` and hold it until SQLite commit completes; if `os.Rename` succeeds and SQLite fails on `RenameObject`, the rename MUST be rolled back or marked dirty for reconciliation.

#### Scenario: Concurrent filetree conditional creates serialize cleanly
- **WHEN** two concurrent `PutObject` requests with `If-None-Match: *` target the same `filetree` key
- **THEN** only the winner renames into place and commits while the loser receives `412 PreconditionFailed` without overwriting the winner's file

### Requirement: Filetree Multipart Assembly and Directory Conflict Handling
On `filetree` `CompleteMultipartUpload`, the backend MUST stream-concatenate `.snowy-staging/mp-{upload_id}/*.part` into `.snowy-staging/put-{uuid}.tmp`, `fsync`, and atomically rename (`<md5-of-part-md5s>-N` ETag). POSIX file-vs-directory conflicts (`EISDIR`/`ENOTDIR`) MUST fail with `409 Conflict`.

#### Scenario: File versus directory path collision returns 409 Conflict
- **WHEN** regular file `a` exists in a `filetree` bucket and a client uploads `a/b`
- **THEN** the server rejects the upload with `409 Conflict` and leaves file `a` intact

### Requirement: Filetree Object Tags and HTTP Header Persistence
For `filetree` buckets, object tags (`tags_json`) and persisted HTTP headers (`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`) SHALL be stored exclusively in SQLite metadata rows with zero per-object sidecar files on disk, preserving the plain POSIX `buckets/{bucket}/{key}` directory tree.

#### Scenario: Tagging a filetree object creates no sidecar files on disk
- **WHEN** a client uploads `photos/trip.jpg` with `Cache-Control: max-age=60` and calls `PutObjectTagging` on a `filetree` bucket
- **THEN** `HeadObject` and `GetObjectTagging` return the persisted header and tags while `buckets/photos/` contains only `trip.jpg` and zero sidecar files

### Requirement: Filetree Unversioned POSIX Invariant and Lifecycle Support
`filetree` buckets SHALL remain strictly unversioned and MUST reject Object Lock (`PutBucketVersioning`, S3 `CreateBucket` with `x-amz-bucket-object-lock-enabled: true`, and `PutObjectLockConfiguration` return `400 InvalidBucketState`; Control-Plane `"object_lock_enabled": true` returns `422`), while supporting Tagging and Bucket Lifecycle evaluation (removing expired files via `os.Root` and aborting incomplete `.snowy-staging/` multiparts).

#### Scenario: PutBucketVersioning fails on filetree without altering files
- **WHEN** a client sends `PutBucketVersioning` with `Status=Enabled` to a `filetree` bucket
- **THEN** the server responds with `400 InvalidBucketState` explaining that `filetree` buckets do not support object versioning

#### Scenario: Object Lock creation and configuration rejected on filetree buckets
- **WHEN** a client requests Object Lock on a `filetree` bucket via S3 `CreateBucket` (`x-amz-bucket-object-lock-enabled: true`), Control-Plane `POST /snowy/api/v1/buckets` (`"object_lock_enabled": true`), or S3 `PutObjectLockConfiguration`
- **THEN** S3 requests fail with `400 InvalidBucketState` (`"filetree buckets do not support object lock"`) and the Control-Plane request fails with `422 Unprocessable Entity`, preserving pure POSIX `buckets/{bucket}/{key}` layout with zero version or lock sidecars

#### Scenario: Lifecycle expiration deletes expired filetree objects cleanly
- **WHEN** a `filetree` bucket has an enabled lifecycle `Expiration` rule matching `logs/` objects older than 7 days and the lifecycle evaluator runs
- **THEN** matching files are unlinked through `os.Root`, their SQLite metadata rows are deleted, and bucket byte/object counters decrease accordingly

### Requirement: Filetree Checksum and Object Parts Metadata Without Sidecars
For `filetree` buckets, persisted checksum metadata and `object_parts` rows SHALL live solely in SQLite with zero on-disk sidecars, serving `GET`/`HEAD ?partNumber=N` through `os.Root`. Whenever `bucket scan`, `--watch`, or offline `snowy restore` (reusing `filetreescan` in bounded batches) re-hashes an out-of-band file edit, it MUST delete stale `object_parts` rows and clear `checksum_algorithm`, `checksum_type`, and `checksum_value`.

#### Scenario: Multipart filetree upload persists object_parts in SQLite with zero sidecars
- **WHEN** a client completes a 2-part checksummed multipart upload to a `filetree` bucket
- **THEN** `buckets/{bucket}/` contains only the assembled plain file with zero sidecar files, while `GET ?partNumber=2` and `GetObjectAttributes` return part 2's exact slice, size, and checksum from SQLite metadata

#### Scenario: Out-of-band file edit clears stale filetree checksum and part metadata
- **WHEN** an operator modifies a previously multipart-uploaded checksummed file in `buckets/{bucket}/` out-of-band and runs `snowy bucket scan <bucket>`, `--watch` processes the write, or `snowy restore` reconciles the bucket
- **THEN** SnowyS3 re-hashes the file in bounded memory, deletes its stale `object_parts` rows, and clears its `checksum_algorithm`, `checksum_type`, and `checksum_value` columns so subsequent `HeadObject` and `GetObjectAttributes` calls never serve stale part or checksum metadata

### Requirement: Filetree Server-Side Encryption Rejection
`filetree` buckets MUST reject `PutBucketEncryption` and any upload request carrying `x-amz-server-side-encryption*` headers (`SSE-S3` or `SSE-C`) with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`), preserving human-readable plain POSIX files at `buckets/{bucket}/{key}` for direct local access, `--watch`, and `bucket scan`.

#### Scenario: PutBucketEncryption rejected on filetree bucket
- **WHEN** an owner or admin sends `PUT /{bucket}?encryption` targeting a `filetree` bucket
- **THEN** the server responds with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`) and leaves the bucket unencrypted

#### Scenario: SSE-S3 and SSE-C uploads rejected on filetree bucket without writing files
- **WHEN** a client sends `PutObject`, `CopyObject`, `CreateMultipartUpload`, or browser `POST` with `x-amz-server-side-encryption: AES256` or `x-amz-server-side-encryption-customer-*` headers targeting a `filetree` bucket
- **THEN** the server rejects the request with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`) and writes zero files to `buckets/{bucket}/`
