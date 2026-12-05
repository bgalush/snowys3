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
Each `UploadPart` in `cas` and `memory` buckets SHALL write its payload directly as an immutable CAS blob, and `CompleteMultipartUpload` MUST commit ordered `object_segments` rows (`seq`, `byte_offset`, `size`, `blob_id`) without re-reading, concatenating, or re-hashing part bytes. Intra-store `CopyObject` MUST clone metadata rows without copying payload bytes.

#### Scenario: Zero-copy CompleteMultipartUpload
- **WHEN** a client uploads three parts via `UploadPart` to a `cas` bucket and calls `CompleteMultipartUpload`
- **THEN** the system commits an `objects` row with multipart ETag (`<md5-of-part-md5s>-3`) and three `object_segments` rows referencing the existing part blobs without copying bytes

#### Scenario: Zero-copy CopyObject within same CAS store
- **WHEN** `CopyObject` copies an object between two `cas` buckets (or between two `memory` buckets)
- **THEN** the system inserts new `objects` and `object_segments` rows referencing the same `blob_id`s without reading blob payloads

### Requirement: Lock-Free Range Reads and Encryption-Ready Blob Seams
Each `blobs` record SHALL store `size` (logical plaintext bytes), `stored_size` (physical bytes), `encoding` (`'raw'` in v1), and `storage_key`. All reads (`GetObject`, HTTP `Range` GETs, `UploadPartCopy`) MUST read exclusively through `BlobStore.OpenRange(ctx, blob, offset, length)` with zero SQLite writes.

#### Scenario: Concurrent discontinuous Range GETs on a Xet xorb
- **WHEN** a client issues parallel `GET` requests with discontinuous `Range: bytes=start-end` headers against a 64 MiB single-blob object in a `cas` bucket
- **THEN** each request resolves segments via a read-only SQLite query, streams via `BlobStore.OpenRange` (`206 Partial Content`), and performs zero SQLite writes

#### Scenario: Range GET spanning multiple multipart segments
- **WHEN** a client issues `GET` with `Range: bytes=start-end` spanning the boundary between part 1 and part 2 of a multipart `cas` object
- **THEN** the system streams the exact requested byte range seamlessly across the corresponding slices of both part blobs

### Requirement: Reference-Counted Eager Unlink
Live references to a CAS blob SHALL be derived from committed `object_segments` rows and active staged multipart part rows. When any delete, overwrite, or abort leaves a blob with zero references, the system MUST eagerly remove the blob row and unlink the file under per-digest synchronization.

#### Scenario: Deleting one tenant's copy preserves shared blob
- **WHEN** Bucket A and Bucket B both reference blob `d` and Bucket A deletes its object
- **THEN** Bucket A returns `404 NoSuchKey` while blob `d` remains intact on disk and readable from Bucket B

#### Scenario: Deleting final reference eagerly frees disk space
- **WHEN** the last object or staged multipart part referencing blob `d` is deleted or overwritten
- **THEN** the system unlinks blob `d` from `cas/blobs/` and deletes its `blobs` row immediately

### Requirement: Crash-Orphan Blob Sweeper
A periodic background sweeper SHALL identify and delete any `blobs` rows with zero references and any unreferenced files in `cas/blobs/` or `cas/staging/` left behind by an unclean process termination, acquiring the same per-digest synchronization before unlinking.

#### Scenario: Sweeper removes orphan blob after unclean crash
- **WHEN** a crash leaves an unreferenced blob file in `cas/blobs/` with no `object_segments` or active multipart references
- **THEN** the next sweeper run verifies zero references under per-digest lock and removes the orphan file
