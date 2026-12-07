# Spec Delta

## MODIFIED Requirements

### Requirement: Zero-Copy Part-Manifest Multipart Uploads and Copies
Each `UploadPart` in `cas` and `memory` SHALL write an immutable blob, and `CompleteMultipartUpload` MUST commit ordered `object_segments` and `object_parts` rows without re-reading or copying part bytes—computing `FULL_OBJECT` CRC checksums (`CRC32`, `CRC32C`, `CRC64NVME`) via GF(2) CRC-combine over stored `(partCRC, partLen)`. Intra-store `CopyObject` (`?versionId=`) and `UploadPartCopy` MUST clone slices (and multipart `object_parts`) zero-copy; cross-kind copies stream.

#### Scenario: Zero-copy CompleteMultipartUpload
- **WHEN** a client uploads three parts via `UploadPart` to a `cas` bucket and calls `CompleteMultipartUpload`
- **THEN** the system commits an `objects` row with multipart ETag (`<md5-of-part-md5s>-3`), three `object_segments` rows, and three `object_parts` rows referencing the existing part blobs without copying bytes

#### Scenario: Zero-copy CompleteMultipartUpload with FULL_OBJECT CRC checksum
- **WHEN** a client uploads three parts via `UploadPart` to a `cas` bucket under `CRC64NVME` (`FULL_OBJECT`) and calls `CompleteMultipartUpload`
- **THEN** the system computes the exact full-object `CRC64NVME` checksum via GF(2) algebraic CRC-combine and commits `objects`, `object_segments`, and `object_parts` rows without reading or copying part blob bytes

#### Scenario: Zero-copy CopyObject within same CAS store
- **WHEN** `CopyObject` copies an object (or a noncurrent `?versionId=` version) between two `cas` buckets (or between two `memory` buckets)
- **THEN** the system inserts new `objects`, `object_segments`, and applicable `object_parts` rows referencing the same `blob_id`s without reading blob payloads

## ADDED Requirements

### Requirement: CAS Persisted Checksums and Object Parts Retrieval
In `cas` and `memory` buckets, persisted checksum metadata (`checksum_algorithm`, `checksum_type`, `checksum_value`) and per-part metadata (`object_parts`) SHALL be stored per object version row, and completed-object `GET`/`HEAD ?partNumber=N` reads MUST resolve the requested part's `(byte_offset, size)` from `object_parts` and stream exclusively through `BlobStore.OpenRange` with zero SQLite writes.

#### Scenario: Multi-segment UploadPartCopy preserves exact logical part boundaries
- **WHEN** a client builds part 1 via `UploadPartCopy` from a multi-segment source object on a `cas` bucket and calls `GET /{bucket}/{key}?partNumber=1`
- **THEN** `object_parts` maps part 1 to its exact combined byte offset and size across its underlying `object_segments`, and `GET ?partNumber=1` streams the complete part through `BlobStore.OpenRange` without SQLite writes
