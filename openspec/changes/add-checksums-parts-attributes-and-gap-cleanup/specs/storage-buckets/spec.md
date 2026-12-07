# Spec Delta

## MODIFIED Requirements

### Requirement: Pure In-RAM State for Memory Buckets
For `memory` buckets, the system SHALL persist only the `buckets` row in SQLite (ownership, `bucket_grants`, `versioning_status`, `tags_json`, `lifecycle_json`), storing all object versions, delete markers, object tags, HTTP headers, persisted checksum metadata, `object_parts` boundaries, manifests, multipart uploads, and deduplicated blobs exclusively in Go RAM bounded by `memory_max_bytes`, rejecting excess writes with `403 QuotaExceeded` without evicting committed objects.

#### Scenario: Memory bucket uploads perform zero disk writes and reset on restart
- **WHEN** versioned, checksummed, or multipart objects are uploaded to a `memory` bucket and the server later restarts
- **THEN** uploads perform zero disk or SQLite object-row writes, and after restart the `memory` bucket row (with its versioning, bucket tags, and lifecycle settings) remains in SQLite with zero objects

#### Scenario: Exceeding memory_max_bytes rejects new uploads without eviction
- **WHEN** `memory_max_bytes` is reached by committed blobs, active multipart parts, and in-flight reservations
- **THEN** a subsequent upload is rejected with `403 QuotaExceeded` and all previously committed `memory` objects remain intact

### Requirement: Canonical Storage Metadata Schema and Object Metadata Limits
SQLite storage tables (`buckets`, `objects`, `object_segments`, `object_parts`, `blobs`, `multipart_uploads`, `multipart_parts`) SHALL enforce foreign-key integrity, default `Content-Type` to `application/octet-stream`, cap `x-amz-meta-*` at 2 KiB (`400 MetadataTooLarge`), reject invalid `X-Snowy-Storage-Type` (`400 InvalidArgument`), and persist versioning, tags, lifecycle, HTTP headers, checksum columns, and `object_parts` via additive migrations.

#### Scenario: Invalid X-Snowy-Storage-Type rejected on CreateBucket
- **WHEN** a client calls `CreateBucket` with `X-Snowy-Storage-Type: invalid`
- **THEN** the server rejects the request with `400 InvalidArgument` without creating a bucket

#### Scenario: Forward additive migration preserves existing v0.1.0 databases
- **WHEN** an existing `v0.1.0` SQLite database upgrades through the Phase 4 storage migration
- **THEN** existing buckets default to `versioning_status = 'unversioned'`, empty `tags_json = '{}'`, and `NULL` `lifecycle_json`, and existing objects default to `is_delete_marker = false`, `tags_json = '{}'`, and `NULL` HTTP header columns without data loss

#### Scenario: Forward additive migration 0005 preserves existing v0.2.0 databases
- **WHEN** an existing `v0.2.0` SQLite database upgrades through migration `0005`
- **THEN** existing `objects`, `multipart_uploads`, and `multipart_parts` rows receive nullable `checksum_*` columns, `object_parts` (`object_id` FK `ON DELETE CASCADE`, `UNIQUE(object_id, part_number)`, bounds checks) is created, and existing data remains intact without loss
