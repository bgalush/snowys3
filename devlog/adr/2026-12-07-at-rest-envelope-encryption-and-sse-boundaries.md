# At-Rest Envelope Encryption (`SSE-S3` / `SSE-C`), Seekable Chunked AEAD, Filetree Exclusion, and Key Rotation Boundaries

Status: Accepted

Related: [S3 Protocol](../../openspec/specs/s3-protocol/spec.md), [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Storage CAS](../../openspec/specs/storage-cas/spec.md), [Storage Filetree](../../openspec/specs/storage-filetree/spec.md), [Storage Quotas and Integrity](../../openspec/specs/storage-quotas-and-integrity/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [Auth S3 Credentials](../../openspec/specs/auth-s3-credentials/spec.md), [CLI and Config](../../openspec/specs/cli-and-config/spec.md), [Dual Credential Storage Model and Testable CLI Entrypoint Boundary](./2026-12-06-credential-storage-and-cli-entrypoint-boundary.md), [Object Lock (WORM), Filetree Exclusion, Backup-Safe Governance RBAC, and Lock-Aware Lifecycle](./2026-12-07-object-lock-worm-and-governance-rbac.md)

## Problem Statement

Adding S3 server-side encryption at rest (`SSE-S3` with bucket default encryption and `SSE-C` with customer-provided keys) and master key rotation to SnowyS3 creates five interacting cryptographic and operational tensions that must be resolved cleanly without compromising semantic security, O(1) `Range` GET throughput, POSIX `filetree` transparency, or zero-downtime key rotation:

1. **Deduplication vs. Semantic Security:** Unencrypted CAS blobs deduplicate across tenants by plaintext SHA-256 (`cas/blobs/{aa}/{sha256}`), whereas encrypting blobs deterministically or addressing them by plaintext SHA-256 leaks whether two tenants uploaded identical plaintext.
2. **Authenticated Encryption vs. O(1) Seekable `Range` Reads:** High-concurrency workloads (such as Xet `xet-core` discontinuous `Range` GETs over 64 MiB xorbs) require lock-free, constant-memory random-access reads through `BlobStore.OpenRange`, which conflicts with monolithic whole-blob AEAD encryption.
3. **`filetree` POSIX Transparency vs. At-Rest Encryption:** `filetree` buckets intentionally expose human-readable plain files at `buckets/{bucket}/{key}` for direct SMB/NFS/rsync access, `bucket scan`, and `--watch`.
4. **Fail-Closed Production Security vs. `--dev` Ergonomics:** `SSE-C` transmits raw customer keys in HTTP headers and `SSE-S3` relies on a persistent KEK, yet local development and automated S3 conformance suites (`Tigris`, Ceph `s3-tests`) target `snowy serve --dev` over `http://127.0.0.1` with zero configuration.
5. **Zero-Downtime Master Key Rotation Without Blob Rewrites:** Operators need to rotate `--secret-key` (covering both `s3_credentials.secret_access_key` and `SSE-S3` object encryption) both online during live traffic and offline during incident recovery without re-encrypting terabytes of immutable CAS blobs on disk.

## Context

- SnowyS3's CAS engine (`cas` and in-RAM `memory`) already models blobs with `size` (logical plaintext bytes), `stored_size` (physical bytes), `encoding` (`'raw'`), and `storage_key`, and routes every object read through `BlobStore.OpenRange(ctx, blob, offset, length)` with zero SQLite writes.
- `internal/s3auth/codec.go` already encrypts `s3_credentials.secret_access_key` as `encv1:` AES-256-GCM using an HKDF-SHA256 subkey (`"snowy-s3-credential-v1"`) with row-bound AAD and a `previousKeys ...string` parameter in `NewSecretCodec`, but prior to Phase 7 `--previous-secret-keys` was not wired into `snowy serve` and no rotation workflow existed.
- SnowyS3 is a single static binary (`CGO_ENABLED=0`) with zero external runtime dependencies—there is no bundled KMS/HSM daemon—and its background CAS bit-rot scrubber verifies stored blobs periodically within a bounded I/O budget.

## Options Considered

1. **Convergent encryption or plaintext-SHA256 naming for encrypted CAS blobs:** Deriving DEKs/nonces deterministically from plaintext hashes (or storing encrypted blobs at `cas/blobs/{aa}/{plaintext_sha256}`) preserves cross-tenant deduplication. Rejected because it creates a confirmation-of-a-file oracle on disk and in metadata, violating semantic security (IND-CPA) across tenants.
2. **Whole-blob AES-256-GCM or unauthenticated AES-256-CTR:** Whole-blob GCM requires streaming and authenticating an entire multi-megabyte blob to serve a small trailing `Range` GET, destroying Xet random-access latency; unauthenticated CTR allows silent ciphertext bit-flips and lacks tamper detection. Both rejected.
3. **Encrypt `filetree` files in place or add sidecar metadata files:** Rejected because encrypted bytes under `buckets/{bucket}/{key}` break direct POSIX/SMB/NFS readability, `rsync`, `--watch`, and `bucket scan`—negating the sole reason `filetree` exists alongside `cas`.
4. **Silently allow HTTP `SSE-C` in production or auto-generate an ephemeral `SSE-S3` KEK on unkeyed production boots:** Rejected because plaintext HTTP exposes customer AES-256 keys on the wire, and an ephemeral KEK in production causes catastrophic silent data loss on the very next server restart.
5. **Re-encrypt blob ciphertext files during master key rotation, or support only offline rotation:** Re-encrypting every CAS blob file on disk turns routine KEK rotation into an expensive, failure-prone storage migration; supporting only offline rotation forces downtime for scheduled key hygiene, while supporting only online rotation blocks incident recovery when a server is stopped.
6. **Per-blob random DEK + ciphertext-SHA256 naming, 64 KiB seekable `aes256gcm-v1` chunked AEAD with per-chunk AAD, `filetree` rejection, fail-closed production guards vs. `--dev`, and shared online+offline envelope DEK rotation:** Achieves strong semantic security, O(1) authenticated range reads, honest storage boundaries, safe defaults, and fast metadata-only key rotation.

## Decision

SnowyS3 adopts five Phase 7 (`v0.5.0`) cryptographic and architectural boundaries:

1. **Semantic Security via Random Per-Blob Keys/Nonces and Ciphertext-SHA256 Addressing:**
   - Every encrypted blob (`SSE-S3` or `SSE-C`) generates a fresh random 8-byte `nonce_prefix` (and for `SSE-S3`, a fresh random 256-bit DEK from `crypto/rand`) and is stored at `cas/blobs/{aa}/{ciphertext_sha256}` with `blobs.sha256 = sha256(ciphertext)`—never `sha256(plaintext)`.
   - Encrypted blobs intentionally do not deduplicate across uploads; unencrypted (`encoding = 'raw'`) CAS blobs retain 100% cross-bucket plaintext deduplication.
   - Same-store `SSE-S3` -> `SSE-S3` `CopyObject` / `UploadPartCopy` still clones existing encrypted segment `blob_id`s zero-copy because each segment blob carries its own `wrapped_dek`, whereas any encryption-mode or `SSE-C` key change decrypts and re-encrypts into new ciphertext blobs.

2. **Seekable 64 KiB `aes256gcm-v1` Chunked AEAD, Domain-Separated HKDF KEK, and Zero-Persistence `SSE-C`:**
   - Plaintext is split into fixed `64 KiB` (`65536` bytes) chunks sealed with `AES-256-GCM` (`len(chunk) + 16` ciphertext bytes per chunk; 0-byte encrypted blobs store `size = 0`, `stored_size = 0` with zero chunks).
   - Each 12-byte GCM nonce is `nonce_prefix (8 random bytes) || uint32_be(chunk_index)`, guaranteeing unique nonces up to $2^{32} \times 64\text{ KiB} = 256\text{ TiB}$ per blob.
   - Each chunk authenticates per-chunk AAD `snowy-blob-v1\x00<encoding>\x00<nonce_prefix_hex>\x00<chunk_index>\x00<is_final>`, defeating chunk reordering, prefix/suffix truncation, and cross-blob ciphertext transplantation.
   - `BlobStore.OpenRange` seeks directly to physical byte `firstChunk * (65536 + 16)` in O(1), decrypting and authenticating only the chunks overlapping `[offset, offset+length)` in constant memory with zero SQLite writes.
   - `SSE-S3` derives its KEK from `--secret-key` via `HKDF-SHA256` with domain-separation info label `"snowy-sse-s3-kek-v1"` (strictly distinct from `internal/s3auth`'s `"snowy-s3-credential-v1"`), storing wrapped DEKs as `encv1:<base64(nonce12 || gcm(dek32, aad="s3dek:v1:<nonce_prefix_hex>"))>`.
   - `SSE-C` persists zero raw customer key bytes anywhere (disk, SQLite, logs, errors, or metrics), storing only `sse_customer_key_md5` and `nonce_prefix` (`wrapped_dek = NULL`) and checking key MD5 in constant time before GCM decryption. All transient key/DEK slices are zeroed via `defer clear(...)` immediately after cipher initialization.
   - `SSE-KMS` (`aws:kms`, `aws:kms:dsse`) is explicitly out of scope for the single-binary architecture and returns `501 NotImplemented`.

3. **Storage Backend Boundary (`cas` & `memory` Only):**
   - `SSE-S3` and `SSE-C` operate exclusively on `cas` and `memory` buckets.
   - `filetree` buckets reject `PutBucketEncryption` and any upload specifying `x-amz-server-side-encryption*` headers with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`), keeping `buckets/{bucket}/{key}` strictly plain POSIX files.

4. **Fail-Closed Production Transport and KEK Guards vs. `--dev` Ergonomics:**
   - In production (non-`--dev`), `SSE-C` requires HTTPS (`r.TLS != nil`, trusted `X-Forwarded-Proto: https` from `--trusted-proxies`, or `https://` `--public-url`), rejecting plaintext HTTP with `400 InvalidRequest`; `SSE-S3` requires a persistent `--secret-key` and fails closed when unset.
   - In `--dev`, plaintext HTTP `SSE-C` is permitted and an ephemeral random 32-byte KEK is generated in memory at boot so local workflows and automated conformance suites run without extra flags.

5. **Encryption-Aware Scrubbing and Dual Online/Offline Envelope Key Rotation:**
   - The CAS bit-rot scrubber verifies plaintext SHA-256 on `'raw'` blobs, ciphertext SHA-256 plus DEK unwrap and every AES-256-GCM chunk tag on `SSE-S3` `'aes256gcm-v1'` blobs, and ciphertext SHA-256 on `SSE-C` `'aes256gcm-v1'` blobs (`wrapped_dek IS NULL`, catching physical disk bit-rot without needing customer keys).
   - `--previous-secret-keys` (`SNOWY_SERVER_PREVIOUS_SECRET_KEYS` / `*_FILE`, redacted) enables zero-downtime decryption across both `s3auth.SecretCodec` and `sse.KeyRing`.
   - A shared bounded-batch rotation engine re-wraps `blobs.wrapped_dek` (including active multipart upload part blobs) and `s3_credentials.secret_access_key` from any previous key onto the current `--secret-key` without modifying any blob file on disk, exposed both online (`admin`-only `POST /snowy/api/v1/encryption/rotate` + `snowy encryption rotate`) and offline (`snowy rotate-key` under exclusive `db/snowy.lock`).

## Consequences

- **Strong Confidentiality & Integrity:** Encrypted `cas` and `memory` blobs achieve IND-CPA semantic security and per-chunk authenticated integrity against tampering, truncation, reordering, and cross-blob swaps, while `SSE-C` eliminates server-side key custody entirely.
- **Preserved Xet `Range` Performance & Plaintext Dedup:** Discontinuous `Range` GETs on encrypted multi-megabyte blobs remain O(1) seekable and lock-free (bounded to 64 KiB chunk granularity with 0.024% GCM tag overhead), and unencrypted buckets keep 100% cross-bucket CAS deduplication.
- **Explicit Storage Trade-off:** Uploading identical plaintext multiple times with `SSE-S3` or `SSE-C` creates distinct ciphertext blobs on disk rather than deduplicating; operators choose between plaintext CAS dedup (`encoding = 'raw'`) and per-upload semantic security (`encoding = 'aes256gcm-v1'`).
- **Clean Operational Boundaries:** `filetree` remains honest, directly inspectable POSIX storage; production deployments fail closed against insecure HTTP `SSE-C` or ephemeral `SSE-S3` keys; and master key rotation completes in seconds via SQLite metadata re-wrapping (online or offline) with zero blob rewrites.
