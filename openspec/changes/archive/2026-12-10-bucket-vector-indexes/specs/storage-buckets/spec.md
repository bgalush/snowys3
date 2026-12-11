# Spec Delta: Storage Buckets

## MODIFIED Requirements

### Requirement: Pure In-RAM State for Memory Buckets
For `memory` buckets, the system SHALL persist only the `buckets` row in SQLite (ownership, grants, versioning, Object Lock, SSE, PAB, website, notifications, `ownership_controls`, tags, lifecycle), storing all object versions, delete markers, tags, HTTP headers, lock/SSE metadata, checksums, `object_parts`, manifests, multiparts, blobs (`raw`/`aes256gcm-v1`), and ephemeral vector indexes in Go RAM bounded by `memory_max_bytes` (`403 QuotaExceeded` without eviction).

#### Scenario: Memory bucket uploads perform zero disk writes and reset on restart
- **WHEN** versioned, Object Lock-protected, encrypted (`SSE-S3` or `SSE-C`), checksummed, or multipart objects and vector indexes are created in a `memory` bucket and the server later restarts
- **THEN** uploads and vector writes perform zero disk or SQLite object/vector-row writes, and after restart the `memory` bucket row (with its versioning, Object Lock, default encryption, bucket tags, and lifecycle settings) remains in SQLite with zero objects and zero vector indexes

#### Scenario: Exceeding memory_max_bytes rejects new uploads without eviction
- **WHEN** `memory_max_bytes` is reached by committed blobs, active multipart parts, ephemeral vector index data, and in-flight reservations
- **THEN** a subsequent object upload or vector upsert is rejected with `403 QuotaExceeded` and all previously committed `memory` objects and vectors remain intact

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
