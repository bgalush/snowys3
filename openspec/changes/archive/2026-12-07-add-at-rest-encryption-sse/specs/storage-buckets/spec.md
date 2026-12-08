# Spec Delta

## MODIFIED Requirements

### Requirement: Pure In-RAM State for Memory Buckets
For `memory` buckets, the system SHALL persist only the `buckets` row in SQLite (ownership, grants, `versioning_status`, `object_lock_*`, `default_sse_algorithm`, `tags_json`, `lifecycle_json`), storing all object versions, delete markers, tags, HTTP headers, lock/SSE metadata, checksums, `object_parts`, manifests, multiparts, and blobs (`raw`/`aes256gcm-v1`) in Go RAM bounded by `memory_max_bytes` (`403 QuotaExceeded` without eviction).

#### Scenario: Memory bucket uploads perform zero disk writes and reset on restart
- **WHEN** versioned, Object Lock-protected, encrypted (`SSE-S3` or `SSE-C`), checksummed, or multipart objects are uploaded to a `memory` bucket and the server later restarts
- **THEN** uploads perform zero disk or SQLite object-row writes, and after restart the `memory` bucket row (with its versioning, Object Lock, default encryption, bucket tags, and lifecycle settings) remains in SQLite with zero objects

#### Scenario: Exceeding memory_max_bytes rejects new uploads without eviction
- **WHEN** `memory_max_bytes` is reached by committed blobs, active multipart parts, and in-flight reservations
- **THEN** a subsequent upload is rejected with `403 QuotaExceeded` and all previously committed `memory` objects remain intact

### Requirement: Concrete Split-Volume Data Directory Layout
Under `SNOWY_SERVER_DATA_DIR` (or `DB_DIR`/`CAS_DIR`/`BUCKETS_DIR`/`BACKUP_DIR` via `filepath.Abs`), paths MUST follow:
- `db/snowy.sqlite` (`-wal`, `-shm`, `db/snowy.lock`)
- `cas/blobs/{aa}/{sha256}` (`00`..`ff`, `0444`; plaintext SHA-256 for `'raw'`, ciphertext SHA-256 for `'aes256gcm-v1'`) and `cas/staging/put-{uuid}.tmp`
- `buckets/{bucket}/{key...}` and `buckets/{bucket}/.snowy-staging/`
- `backups/snowy-{YYYYMMDDTHHMMSSZ}.sqlite`

#### Scenario: Split NVMe and NAS mount layout preserves atomic renames
- **WHEN** `SNOWY_SERVER_DB_DIR` is on NVMe and `SNOWY_SERVER_CAS_DIR` and `SNOWY_SERVER_BUCKETS_DIR` are on separate HDD mounts
- **THEN** CAS staging stays inside `SNOWY_SERVER_CAS_DIR` and `filetree` staging stays inside each bucket directory so every `rename` stays on one filesystem

#### Scenario: Relative data-dir resolves cleanly without path double-joining
- **WHEN** `snowy serve` runs with a relative `--data-dir ./data`
- **THEN** the database opens at `<abs_data_dir>/db/snowy.sqlite` rather than joining relative paths twice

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
