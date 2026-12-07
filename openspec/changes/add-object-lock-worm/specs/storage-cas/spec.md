# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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
