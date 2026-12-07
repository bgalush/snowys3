# Storage CAS Specification

## Purpose

Defines the content-addressable storage engine backing `cas` (on-disk) and `memory` (in-RAM) buckets, including Part-Manifest object representation, lock-free byte-range reads, encryption-ready blob seams, and reference-counted garbage collection.

## Requirements

### Requirement: Single-Part PutObject Blob Deduplication
In `cas` and `memory` buckets, a single-part `PutObject` SHALL store its payload as one immutable blob keyed by the lowercase hex SHA-256 digest of the plaintext (`cas/blobs/{aa}/{sha256}` with mode `0444` on disk) and link it via a single `object_segments` row (`seq = 0`).

#### Scenario: Identical uploads deduplicate across CAS buckets
- **WHEN** identical payloads are uploaded via `PutObject` to two different `cas` buckets
- **THEN** only one physical blob file is stored in `cas/blobs/{aa}/{sha256}` and each bucket holds independent `objects` and `object_segments` rows

### Requirement: Zero-Copy Part-Manifest Multipart Uploads and Copies
Each `UploadPart` in `cas`/`memory` SHALL write an immutable blob, and `CompleteMultipartUpload` MUST commit `object_segments`, `object_parts`, and staged or `<DefaultRetention>` Object Lock metadata without copying bytes, computing `FULL_OBJECT` CRCs via GF(2) CRC-combine. Intra-store `CopyObject` (`?versionId=`) and `UploadPartCopy` MUST clone slices/parts zero-copy without inheriting source Object Lock state; cross-kind copies stream.

#### Scenario: Zero-copy CompleteMultipartUpload
- **WHEN** a client uploads three parts via `UploadPart` to a `cas` bucket and calls `CompleteMultipartUpload`
- **THEN** the system commits an `objects` row with multipart ETag (`<md5-of-part-md5s>-3`), three `object_segments` rows, and three `object_parts` rows referencing the existing part blobs without copying bytes

#### Scenario: Zero-copy CompleteMultipartUpload with FULL_OBJECT CRC checksum
- **WHEN** a client uploads three parts via `UploadPart` to a `cas` bucket under `CRC64NVME` (`FULL_OBJECT`) and calls `CompleteMultipartUpload`
- **THEN** the system computes the exact full-object `CRC64NVME` checksum via GF(2) algebraic CRC-combine and commits `objects`, `object_segments`, and `object_parts` rows without reading or copying part blob bytes

#### Scenario: Zero-copy CopyObject within same CAS store
- **WHEN** `CopyObject` copies an object (or a noncurrent `?versionId=` version) between two `cas` buckets (or between two `memory` buckets)
- **THEN** the system inserts new `objects`, `object_segments`, and applicable `object_parts` rows referencing the same `blob_id`s without reading blob payloads and without copying source Object Lock retention or legal-hold fields

### Requirement: Lock-Free Range Reads and Encryption-Ready Blob Seams
Each `blobs` record SHALL store `size` (logical plaintext bytes), `stored_size` (physical bytes), `encoding` (`'raw'` in v1), and `storage_key`. All reads (`GetObject`, HTTP `Range` GETs, `UploadPartCopy`) MUST read exclusively through `BlobStore.OpenRange(ctx, blob, offset, length)` with zero SQLite writes.

#### Scenario: Concurrent discontinuous Range GETs on a Xet xorb
- **WHEN** a client issues parallel `GET` requests with discontinuous `Range: bytes=start-end` headers against a 64 MiB single-blob object in a `cas` bucket
- **THEN** each request resolves segments via a read-only SQLite query, streams via `BlobStore.OpenRange` (`206 Partial Content`), and performs zero SQLite writes

#### Scenario: Range GET spanning multiple multipart segments
- **WHEN** a client issues `GET` with `Range: bytes=start-end` spanning the boundary between part 1 and part 2 of a multipart `cas` object
- **THEN** the system streams the exact requested byte range seamlessly across the corresponding slices of both part blobs

### Requirement: Reference-Counted Eager Unlink
Live references to a CAS blob SHALL derive from committed `object_segments` (current, noncurrent, and Object Lock-protected versions) and staged multipart parts; delete markers hold zero references. When any delete, overwrite, or abort leaves zero references, the system MUST eagerly delete the `blobs` row and unlink the file under per-digest synchronization; rejected deletes on locked versions MUST leave segments and blobs untouched.

#### Scenario: Deleting one tenant's copy preserves shared blob
- **WHEN** Bucket A and Bucket B both reference blob `d` and Bucket A deletes its object
- **THEN** Bucket A returns `404 NoSuchKey` while blob `d` remains intact on disk and readable from Bucket B

#### Scenario: Deleting final reference eagerly frees disk space
- **WHEN** the last object version or staged multipart part referencing blob `d` is permanently deleted or overwritten
- **THEN** the system unlinks blob `d` from `cas/blobs/` and deletes its `blobs` row immediately

#### Scenario: Overwriting a key on a versioned bucket retains noncurrent blob
- **WHEN** a key on an `Enabled` `cas` bucket is overwritten with new bytes
- **THEN** the previous version remains in `objects` with its `object_segments` referencing the original blob, so that blob is not unlinked until the noncurrent version is permanently deleted

### Requirement: Crash-Orphan Blob Sweeper
A periodic background sweeper SHALL identify and delete any `blobs` rows with zero references and any unreferenced files in `cas/blobs/` or `cas/staging/` left behind by an unclean process termination, acquiring per-digest synchronization for blobs and skipping in-flight staging files registered in memory or newer than the server boot watermark.

#### Scenario: Sweeper removes orphan blob after unclean crash
- **WHEN** a crash leaves an unreferenced blob file in `cas/blobs/` with no `object_segments` or active multipart references
- **THEN** the next sweeper run verifies zero references under per-digest lock and removes the orphan file

#### Scenario: Sweeper skips active in-flight staging file
- **WHEN** the sweeper runs while a concurrent `PutObject` is streaming into `cas/staging/put-{uuid}.tmp`
- **THEN** the active staging file is skipped and completes normally

### Requirement: Zero-Byte Object Representation
Single-part 0-byte `PutObject` in `cas` and `memory` buckets SHALL reference the canonical empty SHA-256 blob (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`) via a zero-length segment, returning `200 OK` on `GetObject` and `416 InvalidRange` on any `Range` header request.

#### Scenario: Range GET on 0-byte object returns 416 InvalidRange
- **WHEN** a client uploads a 0-byte object and sends `GET` with `Range: bytes=0-0`
- **THEN** the server responds with `416 Range Not Satisfiable` (`InvalidRange`)

### Requirement: Multipart Upload Part Bounds and Cleanup
Multipart uploads MUST validate `1..10000` part numbers, reject non-final parts smaller than 5 MiB at `CompleteMultipartUpload` with `400 EntityTooSmall`, compute `<md5-of-raw-part-md5s>-N` ETags, and eagerly unlink replaced or unused uploaded parts upon completion or part overwrite.

#### Scenario: Non-final part under 5 MiB rejected at CompleteMultipartUpload
- **WHEN** a client uploads a 1 MiB part 1 followed by part 2 and calls `CompleteMultipartUpload`
- **THEN** the server rejects completion with `400 EntityTooSmall`

### Requirement: Corrupted CAS Blob Healing on Re-Upload
When an upload computes digest `d` matching an existing `blobs` row flagged with `corrupted_at`, `CasBackend` MUST atomically replace the corrupted file on disk under `digestLock(d)` and clear `corrupted_at` rather than deduplicating onto the corrupt file.

#### Scenario: Re-uploading valid payload heals previously corrupted CAS blob
- **WHEN** blob `d` is flagged with `corrupted_at` and a client uploads uncorrupted bytes with digest `d`
- **THEN** the server atomically replaces the corrupted file on disk and clears `corrupted_at`

### Requirement: CAS Object Tags and HTTP Header Preservation
In `cas` and `memory` buckets, object tags (`tags_json`) and persisted HTTP headers (`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`) SHALL be stored per object version row and updated via metadata-only transactions without reading or rewriting CAS blobs.

#### Scenario: Updating object tags does not rewrite CAS blobs
- **WHEN** a client calls `PutObjectTagging` or `DeleteObjectTagging` on a committed `cas` or `memory` object
- **THEN** only the target object row's `tags_json` updates in SQLite (or RAM for `memory`), leaving `object_segments`, `blobs`, and ETag untouched

### Requirement: Versioned CAS Object Rows and Delete Markers
In `cas` and `memory` buckets, `Enabled` uploads SHALL generate unique URL-safe opaque `version_id`s while `Suspended` uploads SHALL write `version_id = 'null'` (replacing any prior `'null'` version). Demoting a previous latest version MUST set `is_latest = false` and stamp `noncurrent_since`; permanently deleting the latest version or delete marker MUST promote the next newest remaining version to `is_latest = true` and clear its `noncurrent_since`.

#### Scenario: Demoted version records noncurrent_since and resumes current on rollback delete
- **WHEN** version `v1` is superseded by `v2` on an `Enabled` `cas` bucket and `v2` is later permanently deleted via `?versionId=v2`
- **THEN** `v1` receives a `noncurrent_since` timestamp upon `v2`'s commit, and upon `v2`'s permanent deletion `v1` returns to `is_latest = true` with `noncurrent_since = NULL`

#### Scenario: Suspended bucket overwrites existing null version
- **WHEN** a `cas` bucket has an existing version `v1` and a `'null'` version, and a client uploads a new object while versioning is `Suspended`
- **THEN** the new upload replaces the prior `'null'` version as latest while preserving `v1` as a noncurrent version

### Requirement: CAS Persisted Checksums and Object Parts Retrieval
In `cas` and `memory` buckets, persisted checksum metadata (`checksum_algorithm`, `checksum_type`, `checksum_value`) and per-part metadata (`object_parts`) SHALL be stored per object version row, and completed-object `GET`/`HEAD ?partNumber=N` reads MUST resolve the requested part's `(byte_offset, size)` from `object_parts` and stream exclusively through `BlobStore.OpenRange` with zero SQLite writes.

#### Scenario: Multi-segment UploadPartCopy preserves exact logical part boundaries
- **WHEN** a client builds part 1 via `UploadPartCopy` from a multi-segment source object on a `cas` bucket and calls `GET /{bucket}/{key}?partNumber=1`
- **THEN** `object_parts` maps part 1 to its exact combined byte offset and size across its underlying `object_segments`, and `GET ?partNumber=1` streams the complete part through `BlobStore.OpenRange` without SQLite writes

### Requirement: CAS and Memory Object Lock Enforcement and Lifecycle Protection
In `cas` and `memory` buckets, the storage engine SHALL atomically enforce Object Lock inside metadata transactions: persisting bucket lock config, stamping commit-time `<DefaultRetention>` (`Days` or `Years` UTC), enforcing `COMPLIANCE`/`GOVERNANCE`/`LegalHold` on deletes, retention updates, and force bucket deletes, and skipping actively locked noncurrent versions during Lifecycle `NoncurrentVersionExpiration` while incrementing `SkippedLockedVersions`.

#### Scenario: Commit-time DefaultRetention computes RetainUntilDate from commit timestamp
- **WHEN** a client uploads an object via `PutObject` or `CompleteMultipartUpload` without explicit retention headers into a `cas` or `memory` bucket configured with `<DefaultRetention>` (`COMPLIANCE`, `365` days)
- **THEN** the storage engine stamps `retention_mode = 'COMPLIANCE'` and `retain_until_date = commitTime.UTC().AddDate(0, 0, 365)` atomically on the committed `objects` row

#### Scenario: Atomic delete rejects locked version and leaves CAS blob intact
- **WHEN** a permanent delete targets a `cas` or `memory` object version under active `COMPLIANCE` retention, active `GOVERNANCE` retention without bypass, or `LegalHold: ON`
- **THEN** the storage transaction rejects the deletion with an access-denied lock error and leaves the `objects` row, `object_segments`, quota counters, and CAS blob untouched

#### Scenario: Lifecycle NoncurrentVersionExpiration skips locked noncurrent versions and increments SkippedLockedVersions
- **WHEN** the Lifecycle evaluator runs (dry-run or live) on an Object Lock-enabled `cas` or `memory` bucket with aged noncurrent versions where one is unlocked and two are locked by active retention or `LegalHold: ON`
- **THEN** live execution permanently deletes only the unlocked noncurrent version, preserves both locked versions and their CAS blobs, completes the bucket sweep without error, and reports `SkippedLockedVersions = 2` (in both dry-run and live results)
