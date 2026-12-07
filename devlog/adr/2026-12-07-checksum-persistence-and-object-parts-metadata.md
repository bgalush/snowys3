# Checksum Persistence, Unified Object Parts Metadata, and Zero-Copy Algebraic CRC-Combine

Status: Accepted

Related: [S3 Protocol](../../openspec/specs/s3-protocol/spec.md), [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Storage CAS](../../openspec/specs/storage-cas/spec.md), [Storage Filetree](../../openspec/specs/storage-filetree/spec.md), [SQLite Concurrency and Storage Locking](./2026-12-06-sqlite-concurrency-and-storage-locking.md), [Object Versioning, Quota Accounting, RenameObject, and Lifecycle Engine Boundaries](./2026-12-07-object-versioning-and-lifecycle-boundaries.md)

## Problem Statement

Supporting AWS S3's persisted Additional Checksums (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME` in `COMPOSITE` and `FULL_OBJECT` modes), completed-object `GET`/`HEAD ?partNumber=N`, and `GetObjectAttributes` (`?attributes`) across SnowyS3's three storage backends (`cas`, `filetree`, `memory`) introduces two architectural tension points:

1. **Part-boundary representation across heterogeneous backends:** Completed multipart objects must retain exact per-part byte offsets, sizes, ETags, and part checksums even though `cas` objects may hold multiple `object_segments` per logical part (after `UploadPartCopy`) and `filetree` concatenates completed uploads into a single plain POSIX file with zero on-disk sidecars.
2. **Zero-copy `FULL_OBJECT` multipart checksums on `cas`:** AWS S3 requires `FULL_OBJECT` checksums for `CRC64NVME` (and allows them for `CRC32` and `CRC32C`) on multipart uploads, where the final object checksum equals the CRC over the entire concatenated payload—yet `cas` `CompleteMultipartUpload` is architected to stay strictly zero-copy without re-reading part blobs from disk.

## Context

- SnowyS3 stores all persistent bucket/object metadata in one pure-Go SQLite database (`modernc.org/sqlite`), while `memory` mirrors the same metadata structures exclusively in Go RAM.
- `cas` already decouples logical objects from physical blobs via `object_segments(object_id, seq, byte_offset, blob_offset, size, blob_id)`. Because `UploadPartCopy` clones arbitrary byte slices from multi-segment sources, a single uploaded part (`part_number`) can map to multiple `object_segments` rows; `object_segments` therefore tracks physical read layout rather than logical S3 part boundaries.
- `filetree` enforces a strict zero-sidecar POSIX layout (`buckets/{bucket}/{key}` inside an `os.Root` jail) and supports out-of-band filesystem edits via `snowy bucket scan` and `snowy serve --watch`.
- S3's three CRC algorithms (`CRC32` IEEE, `CRC32C` Castagnoli, `CRC64NVME` reflected Rocksoft `0x9a6c9329ac4bc9b5`) are affine linear maps over GF(2), meaning the CRC of `A || B` can be computed algebraically from `(crc(A), crc(B), len(B))` in `O(log len(B))` bit-matrix multiplications without reading `A` or `B`.

## Options Considered

1. **Derive part boundaries from `object_segments` on `cas` and write `.snowy-parts` sidecars on `filetree`:** Rejected because `object_segments` is not 1:1 with S3 parts once `UploadPartCopy` copies multi-segment sources (and does not store part checksums or ETags), while sidecar files break `filetree`'s pure POSIX directory guarantee and leak hidden metadata over SMB/NFS/rsync.
2. **Re-read and stream-hash all part blobs at `CompleteMultipartUpload` for `FULL_OBJECT` CRC checksums:** Rejected because reading back multi-gigabyte uploads destroys `cas`'s zero-copy part-manifest performance profile, spikes disk I/O and completion latency, and lengthens completion paths under concurrent load.
3. **Store serialized JSON part arrays on `objects` instead of a normalized table:** Rejected because a 10,000-part multipart object would inflate every `objects` row read on `ListObjectsV2`, `HeadObject`, and `GetObject`, whereas `GetObjectAttributes` pagination (`x-amz-part-number-marker`, `x-amz-max-parts`) and `?partNumber=N` lookup naturally index `(object_id, part_number)`.
4. **Unified SQLite `object_parts` table + GF(2) algebraic CRC-combine:** Preserves zero sidecars on `filetree`, records exact logical part boundaries independent of physical `object_segments`, keeps `objects` rows compact, and keeps `cas` `CompleteMultipartUpload` 100% zero-copy for both `COMPOSITE` and `FULL_OBJECT` checksums.

## Decision

SnowyS3 adopts two core Phase 5 (`v0.3.0`) data-model and cryptographic-math decisions:

1. **Unified `object_parts` SQLite Table Across All Persistent Backends (Mirrored in RAM for `memory`):**
   - Add nullable checksum columns to `objects` (`checksum_algorithm`, `checksum_type`, `checksum_value`), `multipart_uploads` (`checksum_algorithm`, `checksum_type`), and `multipart_parts` (`checksum_value`).
   - Add a dedicated `object_parts(id, object_id FK CASCADE, part_number, byte_offset, size, etag, checksum_value)` table with `UNIQUE(object_id, part_number)` and bounds constraints (`part_number` in `1..10000`, non-negative offset/size).
   - `CompleteMultipartUpload` populates `object_parts` across `cas`, `filetree`, and `memory` (with zero on-disk sidecars on `filetree`), keeping `object_segments` strictly focused on physical CAS blob slicing and `object_parts` strictly focused on logical S3 part boundaries (including multi-segment `UploadPartCopy` parts).
   - Intra-store `CopyObject` clones `object_parts` zero-copy when preserving multipart structure and leaves `object_parts` empty on single-part copies.
   - When `filetree` `bucket scan` or `--watch` detects and re-hashes an out-of-band file modification, it deletes the object's stale `object_parts` rows and clears its `checksum_*` columns in the same metadata transaction so stale part offsets or digests are never served.

2. **Zero-Copy GF(2) Algebraic CRC-Combine for `FULL_OBJECT` Multipart Checksums:**
   - Implement GF(2) zero-shift matrix exponentiation (`CombineCRC32`, `CombineCRC32C`, `CombineCRC64NVME`) so `CompleteMultipartUpload` computes exact `FULL_OBJECT` CRC digests solely from each part's stored `(partCRC, partLen)` in `O(log partLen)` time per part and zero blob reads.
   - `COMPOSITE` multipart checksums (`CRC32`, `CRC32C`, `SHA1`, `SHA256`) continue to hash the concatenation of raw per-part digests (`<base64(alg(concat(raw_part_digests)))>-<partCount>`) strictly from metadata, and invalid combinations (`FULL_OBJECT` with `SHA1`/`SHA256`, `COMPOSITE` with `CRC64NVME`) are rejected at `CreateMultipartUpload` with `400 InvalidRequest`.

## Consequences

- `cas` `CompleteMultipartUpload` remains 100% zero-copy for every S3 checksum algorithm and type (`COMPOSITE` and `FULL_OBJECT`), with zero extra disk reads regardless of upload size.
- `filetree` buckets remain pure POSIX directory trees with zero hidden sidecar files while still supporting persisted checksums, `?partNumber=N` reads through `os.Root`, and `GetObjectAttributes`—and safely invalidate stale part/checksum metadata on out-of-band file edits.
- Completed-object `?partNumber=N` and `GetObjectAttributes` share one uniform part-metadata model across `cas`, `filetree`, and `memory`, handling multi-segment `UploadPartCopy` parts accurately without bloating `objects` rows on listing or `HeadObject` hot paths.
- Deleting or overwriting an object version cascades cleanly to `object_parts` via `ON DELETE CASCADE`, preventing orphaned part metadata in SQLite.
