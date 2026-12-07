# Design

## Context

See `proposal.md` for motivation. SnowyS3 `v0.4.0` stores immutable CAS blobs under `cas/blobs/{aa}/{sha256}` (keyed by plaintext SHA-256 with `encoding = 'raw'`) and serves lock-free range reads exclusively via `BlobStore.OpenRange(ctx, blob, offset, length)` with zero SQLite writes. `internal/s3auth/codec.go` already implements HKDF-SHA256 (`"snowy-s3-credential-v1"`) AES-256-GCM encryption (`encv1:`) for `s3_credentials.secret_access_key` with a `previousKeys ...string` parameter in `NewSecretCodec`, though `--previous-secret-keys` is not yet wired into `snowy serve` and there is no key-rotation endpoint or offline rotation command. Meanwhile, `filetree` buckets map S3 keys directly to human-readable POSIX files under `buckets/{bucket}/{key}` with `--watch` and `bucket scan`. Phase 7 (`v0.5.0`) delivers authenticated at-rest encryption (`SSE-S3` & `SSE-C`) and master key rotation across two vertical-slice PRs (`7A` server vertical slice, `7B` CLI + live conformance ratchet + docs + archive + `v0.5.0` release).

## Goals / Non-Goals

**Goals:**
- Provide semantically secure, authenticated at-rest encryption (`encoding = 'aes256gcm-v1'`) for `cas` and `memory` buckets using fixed 64 KiB AES-256-GCM chunks with O(1) seekable `BlobStore.OpenRange` decryption and constant memory.
- Eliminate cross-tenant ciphertext-equality leakage on encrypted blobs by generating a fresh random `nonce_prefix` (and random 256-bit DEK for `SSE-S3`) per blob and addressing encrypted blobs on disk by `sha256(ciphertext)`, while preserving 100% plaintext deduplication on unencrypted (`encoding = 'raw'`) blobs.
- Guarantee zero persistence for `SSE-C` customer keys (storing only `sse_customer_key_md5` + `nonce_prefix`, verified in constant time, with `defer clear(...)` zeroing on all key/DEK slices).
- Fail closed in production for plaintext HTTP `SSE-C` requests and unconfigured `--secret-key` `SSE-S3` operations, while keeping `--dev` zero-config for local development and conformance suites.
- Support zero-downtime master key rotation via `--previous-secret-keys` plus BOTH online Control-Plane (`POST /snowy/api/v1/encryption/rotate`) and offline host (`snowy rotate-key`) bounded-batch envelope re-wrapping without touching blob files on disk.
- Upgrade `v0.4.0` SQLite databases (`0001..0006`) via a single additive migration (`0007`) with zero downtime and full forward-upgrade + down/up round-trip test coverage.

**Non-Goals:**
- Server-side encryption on `filetree` buckets (conflicts with plain human-readable POSIX files, SMB/NFS browseability, `--watch`, and `bucket scan`).
- `SSE-KMS` (`aws:kms` / `aws:kms:dsse`) or external KMS/HSM/Vault Transit integrations (strictly rejected with `501 NotImplemented`).
- Convergent encryption / cross-tenant deduplication of encrypted blobs (rejected to avoid confirmation-of-a-file attacks and cross-tenant equality oracle leaks).
- Client-side encryption (`CSE`) or hardware enclave memory locking (`mlock`).

## Decisions

1. **Semantic Security & Ciphertext-SHA256 Blob Addressing (`cas/blobs/{aa}/{ciphertext_sha256}`):**
   - Every encrypted blob (`SSE-S3` or `SSE-C`) generates a fresh random 8-byte `nonce_prefix` (`crypto/rand`) and, for `SSE-S3`, a fresh random 32-byte DEK.
   - Encrypted blobs are stored at `cas/blobs/{aa}/{ciphertext_sha256}` where `blobs.sha256` equals `sha256(ciphertext)` (never `sha256(plaintext)`). Unencrypted (`encoding = 'raw'`) blobs continue using `sha256(plaintext)` with full cross-bucket deduplication.
   - *Alternative rejected:* Convergent encryption (deriving DEK/nonce from `HMAC(key, sha256(plaintext))`) or keying encrypted blobs by `sha256(plaintext)`. Both leak whether another tenant uploaded the same plaintext via on-disk file existence or metadata collisions.

2. **Seekable 64 KiB Chunked `AES-256-GCM` Format (`encoding = 'aes256gcm-v1'`):**
   - Plaintext is partitioned into fixed `64 KiB` (`65536` bytes) chunks; each chunk is sealed with `AES-256-GCM`, producing `len(chunk) + 16` bytes (`65552` bytes for full chunks). Zero-byte encrypted blobs store `size = 0`, `stored_size = 0` with no ciphertext chunks required.
   - **12-byte Nonce:** `nonce = nonce_prefix (8 random bytes) || uint32_be(chunk_index)`. Supports up to $2^{32} \times 64\text{ KiB} = 256\text{ TiB}$ per blob with guaranteed nonce uniqueness per `(key, chunk)`.
   - **Per-Chunk AAD:** `snowy-blob-v1\x00<encoding>\x00<nonce_prefix_hex>\x00<chunk_index>\x00<is_final>` (`is_final` is `"1"` on the final chunk and `"0"` otherwise). Authenticating position, finality, and blob nonce prefix defeats chunk reordering, prefix/suffix truncation, and cross-blob ciphertext transplantation.
   - **O(1) Seekable `BlobStore.OpenRange`:** Given logical plaintext range `[offset, offset+length)`, compute `firstChunk = offset / 65536` and `lastChunk = (offset + length - 1) / 65536`, seek directly to physical offset `firstChunk * (65536 + 16)`, decrypt and verify only chunks `[firstChunk..lastChunk]`, and trim leading/trailing bytes in constant memory with zero SQLite writes.
   - *Alternative rejected:* Single whole-blob AEAD or unauthenticated `AES-256-CTR`. Single whole-blob AEAD forces reading/authenticating an entire multi-GB xorb for a 4 KiB `Range` GET; unauthenticated CTR lacks tamper detection and allows silent bit-flip attacks.

3. **Domain-Separated HKDF-SHA256 KEK, DEK Envelope, and Zero-Persistence `SSE-C`:**
   - Derive the `SSE-S3` KEK from `--secret-key` via `HKDF-SHA256` with info label `"snowy-sse-s3-kek-v1"`, strictly separated from `internal/s3auth`'s `"snowy-s3-credential-v1"` subkey.
   - Wrap each blob's 32-byte DEK as `encv1:<base64(nonce12 || gcm(dek32, aad="s3dek:v1:<nonce_prefix_hex>"))>`.
   - Immediately zero every transient key, IKM, subkey, DEK, and decoded `SSE-C` key slice using `defer clear(...)` after cipher construction.
   - For `SSE-C`, store ONLY `sse_customer_key_md5` (standard base64 MD5 of raw 32-byte key) and `nonce_prefix` (`wrapped_dek = NULL`); verify `sse_customer_key_md5` using `subtle.ConstantTimeCompare` before GCM decryption. Never persist, log, or emit raw customer key bytes.
   - *Alternative rejected:* Reusing the credential HKDF subkey for blob DEKs (violates cryptographic domain separation) or caching decoded `SSE-C` keys in RAM across requests (violates zero-persistence expectations).

4. **Storage Backend Boundary (`cas` & `memory` Only; `filetree` Rejects SSE):**
   - `SSE-S3` and `SSE-C` are supported exclusively on `cas` and `memory` buckets.
   - `filetree` rejects `PutBucketEncryption` and any upload carrying `x-amz-server-side-encryption*` headers with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`).
   - *Alternative rejected:* Encrypting files in place under `buckets/{bucket}/{key}` or adding encryption sidecars. Encrypted POSIX files break direct SMB/NFS/rsync access, `--watch`, and `bucket scan`.

5. **Fail-Closed Production Transport & Key Guards vs `--dev` Ergonomics:**
   - **Production `SSE-C`:** Require HTTPS via `r.TLS != nil`, trusted `X-Forwarded-Proto: https` from `--trusted-proxies`, or `https://` `--public-url`; reject plaintext HTTP `SSE-C` with `400 InvalidRequest` (`"Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection."`).
   - **Production `SSE-S3`:** Require a configured persistent `--secret-key`, failing closed (`400 InvalidRequest` / `500 InternalError`) if unset so no `SSE-S3` object is ever wrapped under an unrecoverable ephemeral key.
   - **`--dev` Mode:** Allow plaintext HTTP `SSE-C` and generate an ephemeral random 32-byte KEK in memory at boot so local dev, Tigris, and Ceph `s3-tests` work out of the box against `http://127.0.0.1`.

6. **Additive Schema Migration (`0007_01_01_000000_add_at_rest_encryption.go`):**
   - `buckets`: nullable `default_sse_algorithm` (`CHECK (default_sse_algorithm IS NULL OR default_sse_algorithm IN ('AES256'))`).
   - `blobs`: nullable `wrapped_dek`, `chunk_size INTEGER NOT NULL DEFAULT 0 CHECK (chunk_size >= 0)`, nullable `nonce_prefix`, nullable `sse_customer_key_md5`.
   - `objects`: nullable `sse_algorithm` (`CHECK (... IN ('AES256'))`), nullable `sse_customer_algorithm` (`CHECK (... IN ('AES256'))`), nullable `sse_customer_key_md5`.
   - `multipart_uploads`: nullable `sse_algorithm`, nullable `sse_customer_algorithm`, nullable `sse_customer_key_md5`.
   - Mirror the exact same metadata in Go RAM for `memory` buckets while persisting `buckets.default_sse_algorithm` in SQLite.

7. **Copy Semantics, ETag, and Encryption-Aware Bit-Rot Scrubbing:**
   - **CopyObject / UploadPartCopy:** Keep unencrypted→unencrypted and same-store `SSE-S3`→`SSE-S3` zero-copy (each `SSE-S3` segment blob carries its own `wrapped_dek`); stream and re-encrypt whenever encryption mode changes (unencrypted ↔ `SSE-S3` ↔ `SSE-C`), `SSE-C` customer key changes, or storage kind changes. `SSE-C` multipart completion remains 100% zero-copy because each part is encrypted under the upload's validated customer key during `UploadPart`/`UploadPartCopy`.
   - **ETag:** Always compute ETag from plaintext bytes on upload (single-part MD5 or multipart `<md5-of-part-md5s>-N`) for S3 and conformance compatibility.
   - **Bit-Rot Scrubber (`cas/maintenance.go`):** Verify plaintext SHA-256 on `'raw'` blobs; verify ciphertext SHA-256 + DEK unwrap + every AES-256-GCM chunk tag on `SSE-S3` `'aes256gcm-v1'` blobs; verify ciphertext SHA-256 on `SSE-C` `'aes256gcm-v1'` blobs (`wrapped_dek IS NULL`) to detect disk bit-rot without needing customer keys.

8. **Zero-Downtime Master Key Rotation (Online + Offline Shared Engine):**
   - Wire `--previous-secret-keys` (`SNOWY_SERVER_PREVIOUS_SECRET_KEYS` / `*_FILE`, comma-separated, redacted) into `snowy serve` for BOTH `s3auth.SecretCodec` and `sse.KeyRing`.
   - Implement a shared bounded-batch rotation engine (`internal/sse/rotate.go`) that re-wraps `blobs.wrapped_dek` (including active multipart upload part blobs) and `s3_credentials.secret_access_key` encrypted under any previous key onto the current `--secret-key` without touching any blob file on disk, returning `{rewrapped_blobs, rewrapped_credentials, skipped_current}`.
   - Expose online via `admin`-only `POST /snowy/api/v1/encryption/rotate` (PR `7A`, OpenAPI 3.1 parity) + `snowy encryption rotate` (PR `7B`), and offline via host command `snowy rotate-key` (PR `7B`, acquiring exclusive `db/snowy.lock` just like `snowy restore`).

## Risks / Trade-offs

- **Risk:** Encrypted CAS blobs do not deduplicate across uploads, increasing physical storage consumption compared to `'raw'` blobs when identical data is uploaded repeatedly under `SSE-S3`/`SSE-C` → **Mitigation:** Document this explicit security trade-off clearly (semantic security beats cross-tenant dedup leakage); unencrypted buckets keep 100% CAS deduplication, and same-store `SSE-S3` `CopyObject` still reuses existing encrypted segment blobs zero-copy.
- **Risk:** Operator rotates `--secret-key` and immediately drops the old key from `--previous-secret-keys` before running key rotation, rendering old `SSE-S3` blobs and S3 credentials undecryptable → **Mitigation:** Provide zero-downtime `--previous-secret-keys` decryption, both online (`POST /snowy/api/v1/encryption/rotate`) and offline (`snowy rotate-key`) re-wrap tools, and clear operator documentation in PR `7B`.
- **Risk:** Subtle chunk-boundary off-by-one bugs in `OpenRange` (e.g., ranges crossing 64 KiB boundaries, final partial chunk, 0-byte objects, single-byte reads at EOF) → **Mitigation:** Cover `internal/sse` with `rapid` property tests across random payload sizes (`0` to multi-chunk) and random `(offset, length)` ranges, plus explicit AAD tamper/reorder/truncate/swap negative tests.
- **Risk:** Untrusted client spoofing `X-Forwarded-Proto: https` to bypass production `SSE-C` HTTPS enforcement → **Mitigation:** Reuse SnowyS3's existing `--trusted-proxies` / `--public-url` request-scheme resolver (`internal/server`) so `X-Forwarded-Proto` is honored strictly for trusted proxy peers.

## Migration Plan

1. Deploy `v0.5.0` binary; startup runs additive migration `0007_01_01_000000_add_at_rest_encryption.go` automatically against existing `v0.4.0` (`0001..0006`) SQLite databases.
2. Pre-existing buckets default to `default_sse_algorithm = NULL`, pre-existing blobs default to `encoding = 'raw'` and `chunk_size = 0` (`NULL` encryption columns), and pre-existing objects/multipart uploads default to `NULL` SSE columns — 100% backward-compatible with zero rewrite of existing blobs.
3. Operators adopting `SSE-S3` in production configure persistent `--secret-key` (`SNOWY_SERVER_SECRET_KEY_FILE`), optionally enable bucket default encryption (`PutBucketEncryption`), and rotate master keys with zero downtime by moving the prior key into `--previous-secret-keys`, running `POST /snowy/api/v1/encryption/rotate` (or offline `snowy rotate-key`), and then retiring the old key.
4. Rollback: Operators taking an online snapshot (`snowy backup create`) prior to upgrade can restore cleanly via `snowy restore <snapshot>`.
