# Spec Delta

## MODIFIED Requirements

### Requirement: Pure In-RAM State for Memory Buckets
For `memory` buckets, the system SHALL persist only the `buckets` table row in SQLite (preserving ownership and `bucket_grants` foreign keys), while storing all `memory` bucket objects, segment manifests, multipart uploads, and shared deduplicated blobs exclusively in Go RAM bounded by `memory_max_bytes`, rejecting writes that exceed `memory_max_bytes` with `403 QuotaExceeded` without evicting committed objects.

#### Scenario: Memory bucket uploads perform zero disk writes and reset on restart
- **WHEN** objects are uploaded to a `memory` bucket and the server later restarts
- **THEN** uploads perform zero disk or SQLite object-row writes, and after restart the `memory` bucket row remains in SQLite with zero objects

#### Scenario: Exceeding memory_max_bytes rejects new uploads without eviction
- **WHEN** `memory_max_bytes` is reached by committed blobs, active multipart parts, and in-flight reservations
- **THEN** a subsequent upload is rejected with `403 QuotaExceeded` and all previously committed `memory` objects remain intact

### Requirement: Concrete Split-Volume Data Directory Layout
Under `SNOWY_SERVER_DATA_DIR` (with overrides `SNOWY_SERVER_DB_DIR`, `SNOWY_SERVER_CAS_DIR`, `SNOWY_SERVER_BUCKETS_DIR`, `SNOWY_SERVER_BACKUP_DIR` resolved via `filepath.Abs`), paths MUST follow:
- `db/snowy.sqlite` (plus `-wal`, `-shm`, `db/snowy.lock`)
- `cas/blobs/{aa}/{sha256}` (256 hex dirs `00`..`ff`, mode `0444`) and `cas/staging/put-{uuid}.tmp`
- `buckets/{bucket}/{key...}` and `buckets/{bucket}/.snowy-staging/`
- `backups/snowy-{YYYYMMDDTHHMMSSZ}.sqlite`

#### Scenario: Split NVMe and NAS mount layout preserves atomic renames
- **WHEN** `SNOWY_SERVER_DB_DIR` is on NVMe and `SNOWY_SERVER_CAS_DIR` and `SNOWY_SERVER_BUCKETS_DIR` are on separate HDD mounts
- **THEN** CAS staging stays inside `SNOWY_SERVER_CAS_DIR` and `filetree` staging stays inside each bucket directory so every `rename` stays on one filesystem

#### Scenario: Relative data-dir resolves cleanly without path double-joining
- **WHEN** `snowy serve` runs with a relative `--data-dir ./data`
- **THEN** the database opens at `<abs_data_dir>/db/snowy.sqlite` rather than joining relative paths twice

### Requirement: Linearizable Unversioned Conditional Writes
Unversioned `PutObject` with `If-None-Match: *` or `If-Match: "<etag>"` MUST execute as a linearizable compare-and-swap across all three bucket kinds (`cas`, `filetree`, and `memory`), normalizing quoted/unquoted ETags, and `GetObject`/`HeadObject`/`CopyObject` MUST enforce conditional `If-Match`, `If-None-Match`, `If-Modified-Since`, and `If-Unmodified-Since` preconditions (`304` or `412`).

#### Scenario: Concurrent create-only conditional writes race on same key
- **WHEN** two concurrent `PutObject` requests with `If-None-Match: *` target the same `(bucket, key)` on any bucket kind
- **THEN** at most one succeeds with `200 OK` and the loser fails with `412 PreconditionFailed`

#### Scenario: Conditional GetObject returns 304 Not Modified on matching ETag
- **WHEN** a client sends `GetObject` with `If-None-Match` matching the object's ETag
- **THEN** the server responds with `304 Not Modified` and no payload body

## ADDED Requirements

### Requirement: Canonical Storage Metadata Schema and Object Metadata Limits
SQLite storage tables (`buckets`, `objects`, `object_segments`, `blobs`, `multipart_uploads`, `multipart_parts`) SHALL enforce foreign-key integrity, default missing `Content-Type` to `application/octet-stream`, cap `x-amz-meta-*` user metadata at 2 KiB (`400 MetadataTooLarge`), and reject unrecognized `X-Snowy-Storage-Type` header values with `400 InvalidArgument`.

#### Scenario: Invalid X-Snowy-Storage-Type rejected on CreateBucket
- **WHEN** a client calls `CreateBucket` with `X-Snowy-Storage-Type: invalid`
- **THEN** the server rejects the request with `400 InvalidArgument` without creating a bucket
