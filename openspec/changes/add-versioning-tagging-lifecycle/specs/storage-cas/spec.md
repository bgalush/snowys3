# Spec Delta

## MODIFIED Requirements

### Requirement: Zero-Copy Part-Manifest Multipart Uploads and Copies
Each `UploadPart` in `cas` and `memory` buckets SHALL write its payload directly as an immutable CAS blob, and `CompleteMultipartUpload` MUST commit ordered `object_segments` rows (`seq`, `byte_offset`, `blob_offset`, `size`, `blob_id`) without re-reading, concatenating, or re-hashing part bytes. Intra-store `CopyObject` (including explicit `?versionId=` sources) and `UploadPartCopy` MUST clone segment slices zero-copy; cross-kind copies MUST stream bytes.

#### Scenario: Zero-copy CompleteMultipartUpload
- **WHEN** a client uploads three parts via `UploadPart` to a `cas` bucket and calls `CompleteMultipartUpload`
- **THEN** the system commits an `objects` row with multipart ETag (`<md5-of-part-md5s>-3`) and three `object_segments` rows referencing the existing part blobs without copying bytes

#### Scenario: Zero-copy CopyObject within same CAS store
- **WHEN** `CopyObject` copies an object (or a noncurrent `?versionId=` version) between two `cas` buckets (or between two `memory` buckets)
- **THEN** the system inserts new `objects` and `object_segments` rows referencing the same `blob_id`s without reading blob payloads

### Requirement: Reference-Counted Eager Unlink
Live references to a CAS blob SHALL be derived from committed `object_segments` rows (across both current and noncurrent object versions) and active staged multipart part rows; delete markers hold zero blob references. When any delete, overwrite, or abort leaves a blob with zero references, the system MUST eagerly delete the `blobs` row and unlink the file (clearing read-only attributes on Windows) under per-digest synchronization shared with upload commits.

#### Scenario: Deleting one tenant's copy preserves shared blob
- **WHEN** Bucket A and Bucket B both reference blob `d` and Bucket A deletes its object
- **THEN** Bucket A returns `404 NoSuchKey` while blob `d` remains intact on disk and readable from Bucket B

#### Scenario: Deleting final reference eagerly frees disk space
- **WHEN** the last object version or staged multipart part referencing blob `d` is permanently deleted or overwritten
- **THEN** the system unlinks blob `d` from `cas/blobs/` and deletes its `blobs` row immediately

#### Scenario: Overwriting a key on a versioned bucket retains noncurrent blob
- **WHEN** a key on an `Enabled` `cas` bucket is overwritten with new bytes
- **THEN** the previous version remains in `objects` with its `object_segments` referencing the original blob, so that blob is not unlinked until the noncurrent version is permanently deleted

### Requirement: CAS Object Tags and HTTP Header Preservation
In `cas` and `memory` buckets, object tags (`tags_json`) and persisted HTTP headers (`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`) SHALL be stored per object version row and updated via metadata-only transactions without reading or rewriting CAS blobs.

#### Scenario: Updating object tags does not rewrite CAS blobs
- **WHEN** a client calls `PutObjectTagging` or `DeleteObjectTagging` on a committed `cas` or `memory` object
- **THEN** only the target object row's `tags_json` updates in SQLite (or RAM for `memory`), leaving `object_segments`, `blobs`, and ETag untouched

## ADDED Requirements

### Requirement: Versioned CAS Object Rows and Delete Markers
In `cas` and `memory` buckets, `Enabled` uploads SHALL generate unique URL-safe opaque `version_id`s while `Suspended` uploads SHALL write `version_id = 'null'` (replacing any prior `'null'` version). Demoting a previous latest version MUST set `is_latest = false` and stamp `noncurrent_since`; permanently deleting the latest version or delete marker MUST promote the next newest remaining version to `is_latest = true` and clear its `noncurrent_since`.

#### Scenario: Demoted version records noncurrent_since and resumes current on rollback delete
- **WHEN** version `v1` is superseded by `v2` on an `Enabled` `cas` bucket and `v2` is later permanently deleted via `?versionId=v2`
- **THEN** `v1` receives a `noncurrent_since` timestamp upon `v2`'s commit, and upon `v2`'s permanent deletion `v1` returns to `is_latest = true` with `noncurrent_since = NULL`

#### Scenario: Suspended bucket overwrites existing null version
- **WHEN** a `cas` bucket has an existing version `v1` and a `'null'` version, and a client uploads a new object while versioning is `Suspended`
- **THEN** the new upload replaces the prior `'null'` version as latest while preserving `v1` as a noncurrent version
