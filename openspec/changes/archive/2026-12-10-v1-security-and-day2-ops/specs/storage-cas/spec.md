# Spec Delta

## MODIFIED Requirements

### Requirement: Envelope DEK Wrapping, Zero-Persistence SSE-C, and Bounded-Batch Key Rotation
`SSE-S3` MUST wrap each blob's 256-bit DEK with an HKDF-SHA256 KEK (`"snowy-sse-s3-kek-v1"`) as `encv1:` bound to `s3dek:v1:<nonce_prefix_hex>`, zeroing key slices. `SSE-C` MUST never persist raw keys (`sse_customer_key_md5` + `nonce_prefix` only). Key rotation MUST re-wrap `blobs.wrapped_dek`, `s3_credentials.secret_access_key`, and `session_token` (upgrading legacy `plain:` rows to `encv1:`) in bounded batches without touching blob files.

#### Scenario: SSE-S3 wraps per-blob DEK with domain-separated HKDF KEK
- **WHEN** a `cas` or `memory` blob is written with `SSE-S3`
- **THEN** its random 32-byte DEK is wrapped with the `"snowy-sse-s3-kek-v1"` HKDF-SHA256 KEK bound to `s3dek:v1:<nonce_prefix_hex>`, persisted in `blobs.wrapped_dek`, and all transient key/DEK slices are zeroed immediately after cipher initialization

#### Scenario: SSE-C persists zero raw key material and verifies customer key in constant time
- **WHEN** a client uploads and reads an `SSE-C` object
- **THEN** SQLite stores only `sse_customer_key_md5` and `nonce_prefix` (with `wrapped_dek = NULL`), raw customer key bytes never appear on disk, in SQLite, or in logs, and reads verify the provided key MD5 in constant time before decrypting and zeroing the key slice

#### Scenario: Zero-byte encrypted objects require zero ciphertext chunks
- **WHEN** a client uploads a 0-byte object with `SSE-S3` or `SSE-C` to a `cas` or `memory` bucket
- **THEN** the system stores a 0-byte canonical representation with `size = 0`, `stored_size = 0`, `wrapped_dek = NULL`, and SSE metadata preserved, returning `200 OK` (with SSE headers) on `GetObject` and `416 InvalidRange` on any `Range` request; 0-byte `SSE-S3` objects remain readable even when no `KeyRing` is configured because no DEK unwrap is required

#### Scenario: Bounded-batch key rotation re-wraps envelopes without rewriting CAS blobs or blocking on a single bad row
- **WHEN** the rotation engine runs with a new `--master-key` and `--previous-master-keys` containing the old key (including when legacy `plain:` credentials exist or an unrelated blob or credential row cannot be decrypted)
- **THEN** every decryptable previous-key `blobs.wrapped_dek` (including active multipart part blobs, without bumping `blobs.updated_at` so concurrent scrub passes are not invalidated) and every previous-key or `plain:` `s3_credentials.secret_access_key` and `session_token` is re-wrapped under the current key in bounded batches, already-current rows are counted in `skipped_current`, any undecryptable rows are skipped and reported with counts and IDs alongside the error, and zero `cas/blobs/` files are modified on disk
