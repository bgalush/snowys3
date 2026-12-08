# Delta for storage-buckets

## ADDED Requirements

### Requirement: Uniform Public Access Block Persistence and Atomic Policy Guard
Across `cas`, `filetree`, and `memory` buckets, `buckets.public_access_block_config` SHALL default to `''` (unset) unless `DefaultBlockPublicAccess` is enabled (in which case newly created buckets atomically persist all four flags as `true`). Storage `CreateBucket` and `UpdateBucket` write transactions MUST atomically reject setting `anonymous_access` to `download` or `public` when `BlockPublicPolicy=true`.

#### Scenario: Storage layer enforces BlockPublicPolicy across cas, filetree, and memory
- **WHEN** a bucket on `cas`, `filetree`, or `memory` has `BlockPublicPolicy=true` and an update attempts to set `anonymous_access` to `download` or `public`
- **THEN** the storage backend rejects the update atomically with `ErrPublicPolicyBlocked` without modifying `anonymous_access`

## MODIFIED Requirements

### Requirement: Canonical Storage Metadata Schema and Object Metadata Limits
SQLite storage tables (`buckets`, `objects`, `object_segments`, `object_parts`, `blobs`, `multipart_uploads`, `multipart_parts`) SHALL enforce foreign keys, default `Content-Type` to `application/octet-stream`, cap `x-amz-meta-*` at 2 KiB (`400 MetadataTooLarge`), reject invalid `X-Snowy-Storage-Type` (`400 InvalidArgument`), and persist versioning, Object Lock, SSE/envelope encryption, tags, lifecycle, HTTP headers, checksums, and `object_parts` via additive migrations.

#### Scenario: Forward additive migration 0008 preserves existing v0.6.0 databases
- **WHEN** an existing `v0.6.0` SQLite database (`0001..0007`) upgrades through migration `0008`
- **THEN** `buckets` gains `public_access_block_config TEXT NOT NULL DEFAULT ''`, existing bucket rows default to `''` (unset), and all pre-existing rows remain intact without data loss
