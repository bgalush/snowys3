## MODIFIED Requirements

### Requirement: Single-Part PutObject Blob Deduplication
In `cas` and `memory` buckets, unencrypted (`encoding = 'raw'`) single-part `PutObject` SHALL store an immutable blob keyed by lowercase hex `sha256(plaintext)` (`cas/blobs/{aa}/{sha256}`, mode `0400`, with scrubs tightening legacy modes to `0400`) via `object_segments` (`seq = 0`). Encrypted (`aes256gcm-v1`) blobs MUST use fresh random `nonce_prefix` (and DEK for `SSE-S3`) keyed by `sha256(ciphertext)` with zero dedup.

#### Scenario: Identical uploads deduplicate across CAS buckets
- **WHEN** identical unencrypted payloads are uploaded via `PutObject` to two different `cas` buckets
- **THEN** only one physical blob file is stored in `cas/blobs/{aa}/{sha256}` with mode `0400` and each bucket holds independent `objects` and `object_segments` rows

#### Scenario: Identical encrypted uploads produce distinct ciphertext blobs with zero dedup leakage
- **WHEN** identical plaintext payloads are uploaded twice with `SSE-S3` (or with `SSE-C`) to `cas` buckets
- **THEN** each upload generates a distinct random `nonce_prefix` (and distinct DEK for `SSE-S3`), writes a distinct `cas/blobs/{aa}/{ciphertext_sha256}` file whose name never equals `sha256(plaintext)`, and leaks zero plaintext equality across tenants
