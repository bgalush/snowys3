# Spec Delta

## MODIFIED Requirements

### Requirement: Pure In-RAM State for Memory Buckets
For `memory` buckets, the system SHALL persist only the `buckets` row in SQLite (ownership, grants, `versioning_status`, `object_lock_*`, `tags_json`, `lifecycle_json`), storing all object versions, delete markers, tags, HTTP headers, Object Lock state, persisted checksums, `object_parts`, manifests, multipart uploads, and deduplicated blobs exclusively in Go RAM bounded by `memory_max_bytes`, rejecting excess writes with `403 QuotaExceeded` without eviction.

#### Scenario: Memory bucket uploads perform zero disk writes and reset on restart
- **WHEN** versioned, Object Lock-protected, checksummed, or multipart objects are uploaded to a `memory` bucket and the server later restarts
- **THEN** uploads perform zero disk or SQLite object-row writes, and after restart the `memory` bucket row (with its versioning, Object Lock configuration, bucket tags, and lifecycle settings) remains in SQLite with zero objects

#### Scenario: Exceeding memory_max_bytes rejects new uploads without eviction
- **WHEN** `memory_max_bytes` is reached by committed blobs, active multipart parts, and in-flight reservations
- **THEN** a subsequent upload is rejected with `403 QuotaExceeded` and all previously committed `memory` objects remain intact

### Requirement: Bucket Versioning Lifecycle Across Storage Kinds
Buckets SHALL initialize as `Unversioned`, except `cas`/`memory` buckets created with Object Lock which initialize `Enabled`. Without Object Lock, `PutBucketVersioning` transitions `Unversioned` to `Enabled` and toggles `Enabled`/`Suspended` (never back to `Unversioned`); once Object Lock is enabled, `PutBucketVersioning(Suspended)` MUST fail with `400 InvalidBucketState`. On `filetree`, `PutBucketVersioning` and Object Lock MUST fail with `400 InvalidBucketState`.

#### Scenario: Enabling and suspending versioning on a CAS or memory bucket
- **WHEN** a bucket owner calls `PutBucketVersioning` with `Status=Enabled` followed by `Status=Suspended` on a `cas` or `memory` bucket without Object Lock enabled
- **THEN** `GetBucketVersioning` reflects `Enabled` then `Suspended`, uploads while `Enabled` receive unique opaque `version_id`s, and uploads while `Suspended` write version `"null"` overwriting any prior `"null"` version

#### Scenario: Suspending versioning rejected on Object Lock-enabled bucket
- **WHEN** a bucket owner calls `PutBucketVersioning` with `Status=Suspended` on a `cas` or `memory` bucket with `object_lock_enabled = true`
- **THEN** the server rejects the request with `400 InvalidBucketState` and leaves `versioning_status = 'enabled'`

#### Scenario: PutBucketVersioning rejected on filetree buckets
- **WHEN** an owner or admin calls `PutBucketVersioning` with `Status=Enabled` or `Status=Suspended` on a `filetree` bucket
- **THEN** the server rejects the request with `400 InvalidBucketState` and leaves the bucket unversioned

### Requirement: Canonical Storage Metadata Schema and Object Metadata Limits
SQLite storage tables (`buckets`, `objects`, `object_segments`, `object_parts`, `blobs`, `multipart_uploads`, `multipart_parts`) SHALL enforce foreign keys, default `Content-Type` to `application/octet-stream`, cap `x-amz-meta-*` at 2 KiB (`400 MetadataTooLarge`), reject invalid `X-Snowy-Storage-Type` (`400 InvalidArgument`), and persist versioning, Object Lock columns, tags, lifecycle, HTTP headers, checksums, and `object_parts` via additive migrations.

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
