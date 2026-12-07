# Spec Delta

## MODIFIED Requirements

### Requirement: Single-Part PutObject Blob Deduplication
In `cas` and `memory` buckets, an unencrypted (`encoding = 'raw'`) single-part `PutObject` SHALL store its payload as one immutable blob keyed by lowercase hex `sha256(plaintext)` (`cas/blobs/{aa}/{sha256}`, mode `0444`) linked via `object_segments` (`seq = 0`). Encrypted (`encoding = 'aes256gcm-v1'`) blobs MUST use a fresh random `nonce_prefix` (and fresh random 256-bit DEK for `SSE-S3`) and be keyed by `sha256(ciphertext)` with zero cross-upload deduplication.

#### Scenario: Identical uploads deduplicate across CAS buckets
- **WHEN** identical unencrypted payloads are uploaded via `PutObject` to two different `cas` buckets
- **THEN** only one physical blob file is stored in `cas/blobs/{aa}/{sha256}` and each bucket holds independent `objects` and `object_segments` rows

#### Scenario: Identical encrypted uploads produce distinct ciphertext blobs with zero dedup leakage
- **WHEN** identical plaintext payloads are uploaded twice with `SSE-S3` (or with `SSE-C`) to `cas` buckets
- **THEN** each upload generates a distinct random `nonce_prefix` (and distinct DEK for `SSE-S3`), writes a distinct `cas/blobs/{aa}/{ciphertext_sha256}` file whose name never equals `sha256(plaintext)`, and leaks zero plaintext equality across tenants

### Requirement: Zero-Copy Part-Manifest Multipart Uploads and Copies
Each `UploadPart` in `cas`/`memory` SHALL write an immutable blob, and `CompleteMultipartUpload` MUST commit segments, parts, SSE, and lock metadata zero-copy (using GF(2) CRC-combine for `FULL_OBJECT` CRCs). Intra-store `CopyObject` (`?versionId=`) and `UploadPartCopy` MUST clone slices/parts zero-copy for raw→raw and `SSE-S3`→`SSE-S3` (without inheriting Object Lock state) and stream/re-encrypt on encryption-mode, `SSE-C` key, or kind changes.

#### Scenario: Zero-copy CompleteMultipartUpload
- **WHEN** a client uploads three parts via `UploadPart` to a `cas` bucket and calls `CompleteMultipartUpload`
- **THEN** the system commits an `objects` row with multipart ETag (`<md5-of-part-md5s>-3`), three `object_segments` rows, and three `object_parts` rows referencing the existing part blobs without copying bytes

#### Scenario: Zero-copy CompleteMultipartUpload with FULL_OBJECT CRC checksum
- **WHEN** a client uploads three parts via `UploadPart` to a `cas` bucket under `CRC64NVME` (`FULL_OBJECT`) and calls `CompleteMultipartUpload`
- **THEN** the system computes the exact full-object `CRC64NVME` checksum via GF(2) algebraic CRC-combine and commits `objects`, `object_segments`, and `object_parts` rows without reading or copying part blob bytes

#### Scenario: Zero-copy CopyObject within same CAS store
- **WHEN** `CopyObject` copies an object (or a noncurrent `?versionId=` version) between two `cas` buckets (or between two `memory` buckets)
- **THEN** the system inserts new `objects`, `object_segments`, and applicable `object_parts` rows referencing the same `blob_id`s without reading blob payloads and without copying source Object Lock retention or legal-hold fields

#### Scenario: Intra-store SSE-S3 copy reuses encrypted blobs while mode or SSE-C key changes re-encrypt
- **WHEN** `CopyObject` copies an `SSE-S3` object to an `SSE-S3` destination in the same `cas` store versus copying between unencrypted, `SSE-S3`, and `SSE-C` (or rotating `SSE-C` keys)
- **THEN** the same-store `SSE-S3`→`SSE-S3` copy clones existing encrypted segment `blob_id`s zero-copy (preserving each blob's `wrapped_dek`), whereas any encryption-mode or `SSE-C` key change decrypts and re-encrypts into new ciphertext blobs

### Requirement: Lock-Free Range Reads and Encryption-Ready Blob Seams
Each `blobs` row SHALL store `size`, `stored_size`, `encoding` (`'raw'`|`'aes256gcm-v1'`), `storage_key`, plus `chunk_size` (`65536`), `nonce_prefix`, and `wrapped_dek`/`sse_customer_key_md5` when encrypted. `aes256gcm-v1` MUST seal 64 KiB chunks with `nonce = nonce_prefix(8) || uint32_be(chunk_index)` and per-chunk AAD `snowy-blob-v1\x00<encoding>\x00<nonce_prefix_hex>\x00<chunk_index>\x00<is_final>`. Reads MUST use O(1) `BlobStore.OpenRange` with zero SQLite writes.

#### Scenario: Concurrent discontinuous Range GETs on a Xet xorb
- **WHEN** a client issues parallel `GET` requests with discontinuous `Range: bytes=start-end` headers against a 64 MiB single-blob object in a `cas` bucket
- **THEN** each request resolves segments via a read-only SQLite query, streams via `BlobStore.OpenRange` (`206 Partial Content`), and performs zero SQLite writes

#### Scenario: Range GET spanning multiple multipart segments
- **WHEN** a client issues `GET` with `Range: bytes=start-end` spanning the boundary between part 1 and part 2 of a multipart `cas` object
- **THEN** the system streams the exact requested byte range seamlessly across the corresponding slices of both part blobs

#### Scenario: O(1) seekable Range GET decrypts only overlapping AES-256-GCM chunks
- **WHEN** a client issues `GET` with `Range: bytes=131080-196615` on an `aes256gcm-v1` encrypted `cas` object
- **THEN** `BlobStore.OpenRange` seeks directly to physical offset `firstChunk * (65536 + 16)`, decrypts and authenticates only the overlapping 64 KiB chunk(s), trims leading/trailing bytes in constant memory, and performs zero SQLite writes

#### Scenario: Tampered, reordered, truncated, or swapped ciphertext chunk fails GCM authentication
- **WHEN** ciphertext bytes on disk are flipped, two chunks are swapped, a trailing chunk is truncated, or a chunk is transplanted from another blob
- **THEN** `AES-256-GCM` decryption fails authentication against the chunk nonce and per-chunk AAD (`snowy-blob-v1\x00...`) rather than returning unauthenticated plaintext

## ADDED Requirements

### Requirement: Envelope DEK Wrapping, Zero-Persistence SSE-C, and Bounded-Batch Key Rotation
`SSE-S3` MUST wrap each blob's random 256-bit DEK under an HKDF-SHA256 KEK (`"snowy-sse-s3-kek-v1"`) as `encv1:<base64(nonce12||gcm(dek32, aad="s3dek:v1:<nonce_prefix_hex>"))>`, zeroing key slices via `defer clear(...)`. `SSE-C` MUST never persist raw keys (storing only `sse_customer_key_md5` + `nonce_prefix`, checked in constant time). Key rotation MUST re-wrap `blobs.wrapped_dek` and `s3_credentials.secret_access_key` in bounded batches without touching blob files.

#### Scenario: SSE-S3 wraps per-blob DEK with domain-separated HKDF KEK
- **WHEN** a `cas` or `memory` blob is written with `SSE-S3`
- **THEN** its random 32-byte DEK is wrapped with the `"snowy-sse-s3-kek-v1"` HKDF-SHA256 KEK bound to `s3dek:v1:<nonce_prefix_hex>`, persisted in `blobs.wrapped_dek`, and all transient key/DEK slices are zeroed immediately after cipher initialization

#### Scenario: SSE-C persists zero raw key material and verifies customer key in constant time
- **WHEN** a client uploads and reads an `SSE-C` object
- **THEN** SQLite stores only `sse_customer_key_md5` and `nonce_prefix` (with `wrapped_dek = NULL`), raw customer key bytes never appear on disk, in SQLite, or in logs, and reads verify the provided key MD5 in constant time before decrypting and zeroing the key slice

#### Scenario: Zero-byte encrypted objects require zero ciphertext chunks
- **WHEN** a client uploads a 0-byte object with `SSE-S3` or `SSE-C` to a `cas` or `memory` bucket
- **THEN** the system stores a 0-byte canonical representation with `size = 0`, `stored_size = 0`, and SSE metadata preserved, returning `200 OK` (with SSE headers) on `GetObject` and `416 InvalidRange` on any `Range` request

#### Scenario: Bounded-batch key rotation re-wraps envelopes without rewriting CAS blobs
- **WHEN** the rotation engine runs with a new `--secret-key` and `--previous-secret-keys` containing the old key
- **THEN** every `blobs.wrapped_dek` (including active multipart part blobs) and `s3_credentials.secret_access_key` encrypted under a previous key is re-wrapped under the current key in bounded batches, already-current rows are counted in `skipped_current`, and zero `cas/blobs/` files are modified on disk
