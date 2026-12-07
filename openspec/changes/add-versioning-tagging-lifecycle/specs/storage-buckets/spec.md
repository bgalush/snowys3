# Spec Delta

## MODIFIED Requirements

### Requirement: Pure In-RAM State for Memory Buckets
For `memory` buckets, the system SHALL persist only the `buckets` row in SQLite (ownership, `bucket_grants`, `versioning_status`, `tags_json`, `lifecycle_json`), storing all object versions, delete markers, object tags, HTTP headers, manifests, multipart uploads, and deduplicated blobs exclusively in Go RAM bounded by `memory_max_bytes`, rejecting excess writes with `403 QuotaExceeded` without evicting committed objects.

#### Scenario: Memory bucket uploads perform zero disk writes and reset on restart
- **WHEN** versioned or tagged objects are uploaded to a `memory` bucket and the server later restarts
- **THEN** uploads perform zero disk or SQLite object-row writes, and after restart the `memory` bucket row (with its versioning, bucket tags, and lifecycle settings) remains in SQLite with zero objects

#### Scenario: Exceeding memory_max_bytes rejects new uploads without eviction
- **WHEN** `memory_max_bytes` is reached by committed blobs, active multipart parts, and in-flight reservations
- **THEN** a subsequent upload is rejected with `403 QuotaExceeded` and all previously committed `memory` objects remain intact

### Requirement: Canonical Storage Metadata Schema and Object Metadata Limits
SQLite storage tables (`buckets`, `objects`, `object_segments`, `blobs`, `multipart_uploads`, `multipart_parts`) SHALL enforce foreign-key integrity, default `Content-Type` to `application/octet-stream`, cap `x-amz-meta-*` at 2 KiB (`400 MetadataTooLarge`), reject invalid `X-Snowy-Storage-Type` (`400 InvalidArgument`), and persist `versioning_status`, `tags_json`, `lifecycle_json`, `is_delete_marker`, `noncurrent_since`, and standard HTTP headers via additive migration.

#### Scenario: Invalid X-Snowy-Storage-Type rejected on CreateBucket
- **WHEN** a client calls `CreateBucket` with `X-Snowy-Storage-Type: invalid`
- **THEN** the server rejects the request with `400 InvalidArgument` without creating a bucket

#### Scenario: Forward additive migration preserves existing v0.1.0 databases
- **WHEN** an existing `v0.1.0` SQLite database upgrades through the Phase 4 storage migration
- **THEN** existing buckets default to `versioning_status = 'unversioned'`, empty `tags_json = '{}'`, and `NULL` `lifecycle_json`, and existing objects default to `is_delete_marker = false`, `tags_json = '{}'`, and `NULL` HTTP header columns without data loss

## REMOVED Requirements

### Requirement: Unversioned v1 Contract with Versioning Schema Seam
**Reason**: Replaced by full object versioning support on `cas` and `memory` buckets and explicit `400 InvalidBucketState` rejection on `filetree` buckets.
**Migration**: Clients using `cas` or `memory` buckets enable or suspend versioning via `PutBucketVersioning`; `filetree` buckets remain strictly unversioned and return `400 InvalidBucketState` on `PutBucketVersioning`.

## ADDED Requirements

### Requirement: Bucket Versioning Lifecycle Across Storage Kinds
Buckets SHALL initialize in `Unversioned` state (`GetBucketVersioning` returns empty `<VersioningConfiguration/>`). On `cas` and `memory` buckets, `PutBucketVersioning` SHALL transition `Unversioned` to `Enabled` and allow toggling between `Enabled` and `Suspended` (never back to `Unversioned`). On `filetree` buckets, `PutBucketVersioning` MUST fail with `400 InvalidBucketState`.

#### Scenario: Enabling and suspending versioning on a CAS or memory bucket
- **WHEN** a bucket owner calls `PutBucketVersioning` with `Status=Enabled` followed by `Status=Suspended` on a `cas` or `memory` bucket
- **THEN** `GetBucketVersioning` reflects `Enabled` then `Suspended`, uploads while `Enabled` receive unique opaque `version_id`s, and uploads while `Suspended` write version `"null"` overwriting any prior `"null"` version

#### Scenario: PutBucketVersioning rejected on filetree buckets
- **WHEN** an owner or admin calls `PutBucketVersioning` with `Status=Enabled` or `Status=Suspended` on a `filetree` bucket
- **THEN** the server rejects the request with `400 InvalidBucketState` and leaves the bucket unversioned
