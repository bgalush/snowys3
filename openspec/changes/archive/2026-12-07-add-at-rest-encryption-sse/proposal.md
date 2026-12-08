# Proposal

## Why

Following SnowyS3's `v0.4.0` release (S3 Object Lock / WORM), security-sensitive deployments and S3 clients require authenticated at-rest encryption (`SSE-S3` with bucket default encryption and `SSE-C` with zero-persistence customer-provided keys) plus zero-downtime master key rotation across `cas` and `memory` buckets. Delivering Phase 7 (`v0.5.0`) implements seekable 64 KiB `aes256gcm-v1` envelope encryption with ciphertext-SHA256 blob naming, fail-closed production transport and key guards, encryption-aware bit-rot scrubbing, online and offline DEK/credential rotation, CLI controls, and live conformance verification while preserving `filetree`'s human-readable POSIX layout.

## What Changes

- **Complete Server Vertical Slice — OpenSpec, ADR, Migration `0007`, `internal/sse`, Storage/Scrubber, S3 API, Control Plane & Key Rotation (PR 7A):**
  - Add backward-compatible additive SQLite migration `0007_01_01_000000_add_at_rest_encryption.go` extending `buckets` (`default_sse_algorithm`), `blobs` (`wrapped_dek`, `chunk_size`, `nonce_prefix`, `sse_customer_key_md5`), `objects` (`sse_algorithm`, `sse_customer_algorithm`, `sse_customer_key_md5`), and `multipart_uploads` (`sse_algorithm`, `sse_customer_algorithm`, `sse_customer_key_md5`) with SQL `CHECK` constraints, mirrored in RAM for `memory` buckets.
  - Add `internal/sse/` providing HKDF-SHA256 `KeyRing` derivation (`"snowy-sse-s3-kek-v1"`, separate from `"snowy-s3-credential-v1"`), seekable 64 KiB chunked `AES-256-GCM` (`encoding = 'aes256gcm-v1'`) encryption/decryption with per-chunk nonces (`nonce_prefix(8) || uint32_be(chunk_index)`) and per-chunk AAD (`snowy-blob-v1\x00<encoding>\x00<nonce_prefix_hex>\x00<chunk_index>\x00<is_final>`), O(1) `OpenRange` byte-range decryption, explicit `defer clear(...)` key zeroing, and a shared bounded-batch master key rotation engine (`internal/sse/rotate.go`).
  - Enforce semantic security for encrypted `cas` and `memory` blobs: every `SSE-S3` or `SSE-C` blob uses a fresh random 8-byte `nonce_prefix` and (for `SSE-S3`) a fresh random 256-bit DEK, and is addressed on disk by `sha256(ciphertext)` (`cas/blobs/{aa}/{ciphertext_sha256}`)—never `sha256(plaintext)`—eliminating cross-tenant ciphertext-equality leakage while retaining 100% plaintext deduplication on unencrypted (`encoding = 'raw'`) blobs.
  - Enforce zero persistence for `SSE-C`: raw customer keys are never written to disk, SQLite, logs, errors, or metrics; only `sse_customer_key_md5` and `nonce_prefix` are stored and verified in constant time plus GCM tag authentication.
  - Scope at-rest encryption exclusively to `cas` and `memory` buckets: `filetree` buckets reject `PutBucketEncryption` and any `x-amz-server-side-encryption*` upload headers with `400 InvalidBucketState` (`"filetree buckets do not support server-side encryption"`).
  - Extend the closed S3 subresource allowlist with `encryption`; implement `GetBucketEncryption` (`404 ServerSideEncryptionConfigurationNotFoundError` when unset), `PutBucketEncryption` (`AES256`, rejecting `aws:kms`/`aws:kms:dsse` with `501 NotImplemented`), and `DeleteBucketEncryption` (`204 No Content`, `admin`/owner RBAC); wire `SSE-S3` (explicit header or bucket default) and `SSE-C` (including `x-amz-copy-source-server-side-encryption-customer-*`) across `PutObject`, `CopyObject`, `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`, browser `POST`, `GetObject`, `HeadObject`, and `GetObjectAttributes` (preserving zero-copy intra-store `SSE-S3`->`SSE-S3` copies and re-encrypting when encryption mode or customer key changes).
  - Enforce fail-closed production guards versus `--dev` ergonomics: production rejects plaintext HTTP `SSE-C` with `400 InvalidRequest` (requiring TLS, trusted `X-Forwarded-Proto: https`, or `https://` `--public-url`) and requires persistent `--secret-key` for `SSE-S3`, while `--dev` permits local HTTP `SSE-C` and boots with an ephemeral random 32-byte KEK.
  - Upgrade the CAS bit-rot scrubber (`cas/maintenance.go`) to verify ciphertext SHA-256 plus DEK unwrap and every AES-256-GCM chunk tag on `SSE-S3` blobs and ciphertext SHA-256 on `SSE-C` blobs (`wrapped_dek IS NULL`).
  - Wire `--previous-secret-keys` (`SNOWY_SERVER_PREVIOUS_SECRET_KEYS` / `*_FILE`, comma-separated, redacted) into `snowy serve` for zero-downtime decryption of both `s3_credentials.secret_access_key` and `blobs.wrapped_dek`, expose `admin`-only `POST /snowy/api/v1/encryption/rotate` with OpenAPI 3.1 parity returning `{rewrapped_blobs, rewrapped_credentials, skipped_current}`, and register bounded Prometheus `S3Op*` labels for bucket encryption operations.
- **CLI Controls, Live Conformance Ratchet, Docs, OpenSpec Archive & Release `0.5.0` (PR 7B):**
  - Add offline host command `snowy rotate-key` (honoring `--data-dir` / split-dir overrides, `--secret-key`, `--previous-secret-keys`, and exclusive DB lock verification), online `snowy encryption rotate`, `snowy bucket encryption get|enable|delete`, `snowy s3 cp` (`--sse AES256`, `--sse-c-key` / `--sse-c-key-file`), and `snowy s3 stat` (`--sse-c-key` / `--sse-c-key-file` and SSE metadata fields in `table`/`json`/`yaml`).
  - Un-exclude `sse_`, `ssec`, `sse_c`, `sse_s3`, `encryption`, and `customer_key` in Ceph `s3-tests` (keeping `sse_kms`/`kms` excluded and auto-excluding SSE on `STORAGE_BACKEND=filetree`), ratchet `tigris_passlist.txt` upward, and run live Tigris + Ceph `s3-tests` (`cas` & `filetree`).
  - Update `README.md` and Hugo documentation (`site/`), sync final `cli-and-config` and `s3-protocol` conformance canonical specs, archive `add-at-rest-encryption-sse`, and ship `v0.5.0`.

## Capabilities

### New Capabilities

### Modified Capabilities
- `s3-protocol`: Add `encryption` to the closed subresource allowlist; specify `Get/Put/DeleteBucketEncryption` (`AES256`, `aws:kms` `501 NotImplemented`), `SSE-S3` and `SSE-C` object/multipart/copy/POST protocol semantics, fail-closed production HTTPS and `--secret-key` guards vs `--dev`, and updated Tigris + Ceph `s3-tests` conformance gates.
- `storage-buckets`: Extend SQLite storage schema with additive migration `0007` (`default_sse_algorithm` on `buckets`, envelope metadata on `blobs`, SSE metadata on `objects` and `multipart_uploads`), extend `memory` in-RAM state and SQLite `buckets` metadata for default bucket encryption, and document ciphertext-SHA256 blob addressing.
- `storage-cas`: Implement seekable 64 KiB `aes256gcm-v1` envelope encryption, random per-blob DEK + `sha256(ciphertext)` naming (preserving plaintext dedup only for `'raw'`), zero-persistence `SSE-C`, O(1) seekable `BlobStore.OpenRange` decryption, zero-copy `SSE-S3`->`SSE-S3` intra-store copies vs mode-change re-encryption, and bounded-batch DEK re-wrapping.
- `storage-filetree`: Reject `PutBucketEncryption` and `x-amz-server-side-encryption*` upload headers with `400 InvalidBucketState` to preserve human-readable plain POSIX files under `buckets/{bucket}/{key}`.
- `storage-quotas-and-integrity`: Upgrade the background CAS bit-rot scrubber to verify ciphertext SHA-256 plus DEK unwrap and every AES-256-GCM chunk authentication tag on `SSE-S3` blobs and ciphertext SHA-256 on `SSE-C` blobs.
- `control-plane-and-observability`: Add `admin`-only `POST /snowy/api/v1/encryption/rotate` with OpenAPI 3.1 parity, wire `--previous-secret-keys` into zero-downtime decryption and rotation, and register bounded Prometheus `S3Op*` labels for bucket encryption operations.
- `cli-and-config`: Wire `--previous-secret-keys` (`SNOWY_SERVER_PREVIOUS_SECRET_KEYS` / `*_FILE`) on `snowy serve`; add offline host command `snowy rotate-key`, online `snowy encryption rotate`, `snowy bucket encryption get|enable|delete`, `snowy s3 cp` (`--sse`, `--sse-c-key*`), and `snowy s3 stat` (`--sse-c-key*` + SSE fields).

## Impact

- `database/migrations/` (`0007_01_01_000000_add_at_rest_encryption.go`, `migrations_test.go`), `models/`
- `internal/sse/` (`keyring.go`, `chunked.go`, `rotate.go`, `sse_test.go`, `rapid` property tests)
- `internal/storage/` (`types.go`, `backend.go`, `errors.go`, `router.go`, `cas/`, `filetree/`, `memory/`)
- `internal/s3/` (`target.go`, `handler.go`, `headers.go`, `errors.go`, `encryption_xml.go`, `encryption_handlers.go`, `bucket_handlers.go`, `object_handlers.go`, `multipart_handlers.go`, `post_handlers.go`, `encryption_xml_test.go`)
- `internal/s3auth/` (`codec.go`), `internal/metrics/metrics.go`, `bootstrap/`, `handlers/encryption/`, `routes/`, `services/openapi/`
- `internal/cli/` (`serve.go`, `rotate_key.go`, `cmd_encryption.go`, `cmd_bucket_encryption.go`, `cmd_s3.go`, `cmd_s3_transfer.go`, `s3_client.go`)
- `tests/feature/`, `tests/integration/`, `tests/cli/`, `tests/conformance/`, `site/content/docs/`, `README.md`
