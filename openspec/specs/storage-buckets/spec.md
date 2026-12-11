# Storage Buckets Specification

## Purpose

Defines the three SnowyS3 bucket storage kinds (`cas`, `filetree`, `memory`), bucket naming rules, creation type resolution, concrete on-disk directory topology, and unversioned v1 object identity with forward-compatible schema seams.

## Requirements

### Requirement: Three Immutable Bucket Kinds
The system SHALL support three bucket kinds—`cas` (persistent content-addressable storage), `filetree` (persistent plain POSIX directory tree), and `memory` (ephemeral in-RAM content-addressable storage)—and MUST reject any attempt to modify a bucket's kind after creation. There is no server-wide `--in-memory-only` lock flag.

#### Scenario: Rejecting post-creation bucket kind conversion
- **WHEN** a client or operator attempts to update an existing bucket's `storage_type`
- **THEN** the system rejects the request with a validation error and leaves `storage_type` unchanged

### Requirement: Pure In-RAM State for Memory Buckets
For `memory` buckets, the system SHALL persist only the `buckets` row in SQLite (ownership, grants, versioning, Object Lock, SSE, PAB, website, notifications, `ownership_controls`, tags, lifecycle), storing all object versions, delete markers, tags, HTTP headers, lock/SSE metadata, checksums, `object_parts`, manifests, multiparts, blobs (`raw`/`aes256gcm-v1`), and ephemeral vector indexes in Go RAM bounded by `memory_max_bytes` (`403 QuotaExceeded` without eviction).

#### Scenario: Memory bucket uploads perform zero disk writes and reset on restart
- **WHEN** versioned, Object Lock-protected, encrypted (`SSE-S3` or `SSE-C`), checksummed, or multipart objects and vector indexes are created in a `memory` bucket and the server later restarts
- **THEN** uploads and vector writes perform zero disk or SQLite object/vector-row writes, and after restart the `memory` bucket row (with its versioning, Object Lock, default encryption, bucket tags, and lifecycle settings) remains in SQLite with zero objects and zero vector indexes

#### Scenario: Exceeding memory_max_bytes rejects new uploads without eviction
- **WHEN** `memory_max_bytes` is reached by committed blobs, active multipart parts, ephemeral vector index data, and in-flight reservations
- **THEN** a subsequent object upload or vector upsert is rejected with `403 QuotaExceeded` and all previously committed `memory` objects and vectors remain intact

### Requirement: S3 Bucket Naming Rules and Sole Reserved Name
Bucket names MUST conform to AWS general-purpose bucket rules (`3–63` chars `[a-z0-9.-]`, alphanumeric start/end, no `..`, no `.-`/`-.`, not IPv4, no AWS reserved prefixes/suffixes), with `snowy` as the sole reserved bucket name in the system.

#### Scenario: Bucket named metrics succeeds while snowy is rejected
- **WHEN** a client creates a bucket named `metrics` or `my.dotted.bucket` versus a bucket named `snowy`
- **THEN** `metrics` and `my.dotted.bucket` succeed, while `snowy` is rejected as reserved

### Requirement: Universal CAS-First Creation Defaults and S3 Precedence
Across all surfaces, the server default bucket kind SHALL be `cas` (`memory` under `--dev`, unless `SNOWY_SERVER_DEFAULT_BUCKET_TYPE` is set). On S3 `CreateBucket`, kind resolution MUST follow: (1) `X-Snowy-Storage-Type` header, (2) credential `default_bucket_type`, (3) server default.

#### Scenario: Credential default overrides server default and header overrides both
- **WHEN** a credential with `default_bucket_type = filetree` calls `PUT /photos` (no header) and `PUT /cache` (`X-Snowy-Storage-Type: memory`)
- **THEN** `photos` is created as `filetree` and `cache` is created as `memory`

### Requirement: Concrete Split-Volume Data Directory Layout
Under `SNOWY_SERVER_DATA_DIR` (or `DB_DIR`/`CAS_DIR`/`BUCKETS_DIR`/`BACKUP_DIR`/`VECTORS_DIR` via `filepath.Abs`), paths MUST follow:
- `db/snowy.sqlite` (`-wal`, `-shm`, `db/snowy.lock`)
- `cas/blobs/{aa}/{sha256}` (`0400`) and `cas/staging/put-{uuid}.tmp`
- `buckets/{bucket}/{key...}` and `buckets/{bucket}/.snowy-staging/`
- `backups/snowy-{YYYYMMDDTHHMMSSZ}.sqlite`
- `vectors/vectors.sqlite` (`-wal`, `-shm`, lazily created)

#### Scenario: Split NVMe and NAS mount layout preserves atomic renames
- **WHEN** `SNOWY_SERVER_DB_DIR` and `SNOWY_SERVER_VECTORS_DIR` are on NVMe and `SNOWY_SERVER_CAS_DIR` and `SNOWY_SERVER_BUCKETS_DIR` are on separate HDD mounts
- **THEN** CAS staging stays inside `SNOWY_SERVER_CAS_DIR`, `filetree` staging stays inside each bucket directory so every `rename` stays on one filesystem, and persistent vector indexes live at `<abs_vectors_dir>/vectors.sqlite`

#### Scenario: Relative data-dir resolves cleanly without path double-joining
- **WHEN** `snowy serve` runs with a relative `--data-dir ./data`
- **THEN** the database opens at `<abs_data_dir>/db/snowy.sqlite` and persistent vector storage resolves to `<abs_data_dir>/vectors/vectors.sqlite` rather than joining relative paths twice

### Requirement: Bucket Versioning Lifecycle Across Storage Kinds
Buckets SHALL initialize as `Unversioned`, except `cas`/`memory` buckets created with Object Lock (`Enabled`). Without Object Lock, S3 `PutBucketVersioning` and Control-Plane `PUT /buckets/{bucket}/versioning` transition `Unversioned` to `Enabled` and toggle `Enabled`/`Suspended` (never back to `Unversioned`); with Object Lock enabled, suspending MUST fail (`409`). On `filetree`, versioning and Object Lock mutations MUST fail (`400` on S3; `409` on Control Plane).

#### Scenario: Enabling and suspending versioning on a CAS or memory bucket
- **WHEN** a bucket owner calls `PutBucketVersioning` or `PUT /snowy/api/v1/buckets/{bucket}/versioning` with `Enabled`/`enabled` followed by `Suspended`/`suspended` on a `cas` or `memory` bucket without Object Lock enabled
- **THEN** `GetBucketVersioning` and `GET /snowy/api/v1/buckets/{bucket}/versioning` reflect `Enabled`/`enabled` then `Suspended`/`suspended`, uploads while `Enabled` receive unique opaque `version_id`s, and uploads while `Suspended` write version `"null"` overwriting any prior `"null"` version

#### Scenario: Suspending versioning rejected on Object Lock-enabled bucket
- **WHEN** a bucket owner calls `PutBucketVersioning` or `PUT /snowy/api/v1/buckets/{bucket}/versioning` with `Suspended`/`suspended` on a `cas` or `memory` bucket with `object_lock_enabled = true`
- **THEN** the server rejects the request with `409` (`InvalidBucketState` on S3 / `409 Conflict` on Control Plane) and leaves `versioning_status = 'enabled'`

#### Scenario: PutBucketVersioning rejected on filetree buckets
- **WHEN** an owner or admin calls `PutBucketVersioning` or `PUT /snowy/api/v1/buckets/{bucket}/versioning` with `Enabled`/`enabled` or `Suspended`/`suspended` on a `filetree` bucket
- **THEN** the server rejects the request (`400 InvalidBucketState` on S3 / `409 Conflict` on Control Plane) and leaves the bucket unversioned

### Requirement: Linearizable Unversioned Conditional Writes
Unversioned `PutObject` with `If-None-Match: *` or `If-Match: "<etag>"` MUST execute as a linearizable compare-and-swap across all three bucket kinds (`cas`, `filetree`, and `memory`), normalizing quoted/unquoted ETags, and `GetObject`/`HeadObject`/`CopyObject` MUST enforce conditional `If-Match`, `If-None-Match`, `If-Modified-Since`, and `If-Unmodified-Since` preconditions (`304` or `412`).

#### Scenario: Concurrent create-only conditional writes race on same key
- **WHEN** two concurrent `PutObject` requests with `If-None-Match: *` target the same `(bucket, key)` on any bucket kind
- **THEN** at most one succeeds with `200 OK` and the loser fails with `412 PreconditionFailed`

#### Scenario: Conditional GetObject returns 304 Not Modified on matching ETag
- **WHEN** a client sends `GetObject` with `If-None-Match` matching the object's ETag
- **THEN** the server responds with `304 Not Modified` and no payload body

### Requirement: Canonical Storage Metadata Schema and Object Metadata Limits
SQLite storage tables (`buckets`, `objects`, `object_segments`, `object_parts`, `blobs`, `multipart_uploads`, `multipart_parts`) SHALL enforce foreign keys, default `Content-Type` to `application/octet-stream`, cap `x-amz-meta-*` at 2 KiB (`400 MetadataTooLarge`), reject invalid `X-Snowy-Storage-Type` (`400 InvalidArgument`), and persist versioning, Object Lock, SSE/envelope encryption, tags, lifecycle, HTTP headers, checksums, and `object_parts` via additive migrations.

#### Scenario: Invalid X-Snowy-Storage-Type rejected on CreateBucket
- **WHEN** a client calls `CreateBucket` with `X-Snowy-Storage-Type: invalid`
- **THEN** the server rejects the request with `400 InvalidArgument` without creating a bucket

#### Scenario: Forward additive migration preserves existing v0.1.0 databases
- **WHEN** an existing `v0.1.0` SQLite database upgrades through the Phase 4 storage migration
- **THEN** existing buckets default to `versioning_status = 'unversioned'`, empty `tags_json = '{}'`, and `NULL` `lifecycle_json`, and existing objects default to `is_delete_marker = false`, `tags_json = '{}'`, and `NULL` HTTP header columns without data loss

#### Scenario: Forward additive migration 0005 preserves existing v0.2.0 databases
- **WHEN** an existing `v0.2.0` SQLite database upgrades through migration `0005`
- **THEN** existing `objects`, `multipart_uploads`, and `multipart_parts` rows receive nullable `checksum_*` columns, `object_parts` (`object_id` FK `ON DELETE CASCADE`, `UNIQUE(object_id, part_number)`, bounds checks) is created, and existing data remains intact without loss

#### Scenario: Forward additive migration 0006 preserves existing v0.3.0 databases
- **WHEN** an existing `v0.3.0` SQLite database (`0001..0005`) upgrades through migration `0006`
- **THEN** `buckets` gains `object_lock_enabled` (`DEFAULT 0`) and nullable `object_lock_default_mode` (`GOVERNANCE`|`COMPLIANCE`), `object_lock_default_days` (`> 0`), and `object_lock_default_years` (`> 0`); `objects` gains nullable `retention_mode` (`GOVERNANCE`|`COMPLIANCE`), `retain_until_date`, and `legal_hold_status` (`ON`|`OFF`); and `multipart_uploads` gains nullable `retention_mode`, `retain_until_date`, and `legal_hold_status`, preserving all pre-existing rows without data loss

#### Scenario: Forward additive migration 0007 preserves existing v0.4.0 databases
- **WHEN** an existing `v0.4.0` SQLite database (`0001..0006`) upgrades through migration `0007`
- **THEN** `buckets` gains nullable `default_sse_algorithm` (`AES256`); `blobs` gains nullable `wrapped_dek`, `chunk_size` (`NOT NULL DEFAULT 0`, `>= 0`), nullable `nonce_prefix`, and nullable `sse_customer_key_md5`; `objects` and `multipart_uploads` gain nullable `sse_algorithm` (`AES256`), `sse_customer_algorithm` (`AES256`), and `sse_customer_key_md5`, preserving all pre-existing rows without data loss

#### Scenario: Forward additive migration 0008 preserves existing v0.6.0 databases
- **WHEN** an existing `v0.6.0` SQLite database (`0001..0007`) upgrades through migration `0008`
- **THEN** `buckets` gains `public_access_block_config TEXT NOT NULL DEFAULT ''`, existing bucket rows default to `''` (unset), and all pre-existing rows remain intact without data loss

#### Scenario: Forward additive migration 0009 preserves existing databases
- **WHEN** an existing SQLite database (`0001..0008`) upgrades through migration `0009`
- **THEN** `buckets` gains `website_config TEXT NOT NULL DEFAULT ''`, `objects` gains `website_redirect_location TEXT NOT NULL DEFAULT ''`, and `multipart_uploads` gains `website_redirect_location TEXT NOT NULL DEFAULT ''`, defaulting existing rows to `''` without data loss

#### Scenario: Forward additive migration 0011 preserves existing databases
- **WHEN** an existing SQLite database (`0001..0010`) upgrades through migration `0011`
- **THEN** `buckets` gains `notification_config TEXT NOT NULL DEFAULT ''`, existing bucket rows default to `''` without data loss, and `NULL` writes are rejected by `NOT NULL` enforcement

### Requirement: Uniform Public Access Block Persistence and Atomic Policy Guard
Across `cas`, `filetree`, and `memory` buckets, `buckets.public_access_block_config` SHALL persist all four flags as `true` on new buckets when `DefaultBlockPublicAccess` is enabled (`snowy serve` default, overridable via `--default-block-public-access=false`), and `''` when disabled. Storage `CreateBucket`/`UpdateBucket` MUST atomically reject `anonymous_access` `download`/`public` when `BlockPublicPolicy=true`.

#### Scenario: Storage layer enforces BlockPublicPolicy across cas, filetree, and memory
- **WHEN** a bucket on `cas`, `filetree`, or `memory` has `BlockPublicPolicy=true` and an update attempts to set `anonymous_access` to `download` or `public`
- **THEN** the storage backend rejects the update atomically with `ErrPublicPolicyBlocked` without modifying `anonymous_access`

### Requirement: Uniform Static Website Configuration and Redirect Persistence
Across `cas`, `filetree`, and `memory` buckets, `buckets.website_config` SHALL persist validated JSON website configuration (`''` when unset, `ErrNoSuchWebsiteConfiguration` on read), and `objects`/`multipart_uploads.website_redirect_location` SHALL persist validated per-object redirect targets across `PutObject`, multipart completion, and `CopyObject` (`COPY`/`REPLACE`/explicit override) without adding sidecar files to `filetree`.

#### Scenario: Website config and object redirect location round-trip across cas, filetree, and memory
- **WHEN** callers store, read, and delete `WebsiteConfig` and write, copy, and complete multipart objects with `WebsiteRedirectLocation` across `cas`, `filetree`, and `memory`
- **THEN** all three backends return identical configuration and redirect metadata, and `filetree` buckets remain pure POSIX without sidecar files

### Requirement: Uniform Bucket Notification Configuration Persistence
Across `cas`, `filetree`, and `memory` buckets, `buckets.notification_config` SHALL persist validated JSON bucket event notification rules (`''` when unset or cleared, returning an empty rule slice on read) and expose `NotificationConfig` on `storage.Bucket` returned by `GetBucket` and `ListBuckets` so hot-path mutation hooks skip unconfigured buckets with zero overhead.

#### Scenario: Bucket notification configuration persists and clears uniformly across cas, filetree, and memory
- **WHEN** callers put, read, list, clear via empty rule set, and delete `NotificationConfig` on `cas`, `filetree`, and `memory` buckets
- **THEN** all three backends persist and return identical rules, expose `NotificationConfig` on `GetBucket`/`ListBuckets`, and store `''` when cleared or deleted idempotently
