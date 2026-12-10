# Spec Delta

## MODIFIED Requirements

### Requirement: Throttled Background Bit-Rot Scrubber
A scheduled job SHALL verify oldest `last_verified_at` items within an I/O budget: plaintext SHA-256 on `'raw'` `cas`, ciphertext SHA-256 + DEK unwrap + GCM tags on `SSE-S3`, ciphertext SHA-256 on `SSE-C`, skipping delete markers, and checking `filetree` SHA-256. Corrupted items MUST return `500` and surface in status/metrics; missing/mismatched keys MUST surface as unverifiable without setting `corrupted_at`; transient I/O errors MUST NOT mark corruption.

#### Scenario: Scrubber detects silent bit-rot in a CAS blob
- **WHEN** storage media corrupts bytes in `cas/blobs/ab/<sha256>` (whether referenced by a current or noncurrent object version) and the background scrubber checks that blob
- **THEN** the scrubber marks the blob corrupted, increments degraded-integrity metrics/status, logs an error, and prevents `GetObject` from serving corrupt bytes as `200 OK`

#### Scenario: Scrubber skips delete markers without error
- **WHEN** a versioned `cas` bucket contains delete markers with zero blob segments and the background scrubber runs
- **THEN** the scrubber skips the delete markers without flagging integrity errors

#### Scenario: Scrubber verifies ciphertext SHA-256 and GCM chunk tags on SSE-S3 blobs
- **WHEN** the background scrubber checks an `SSE-S3` `'aes256gcm-v1'` CAS blob whose ciphertext has been corrupted on disk or whose metadata is structurally invalid
- **THEN** the scrubber verifies `sha256(ciphertext)` against `blobs.sha256`, unwraps `blobs.wrapped_dek` via the active/previous `KeyRing`, authenticates every 64 KiB AES-256-GCM chunk tag, and marks the blob corrupted if any digest, structural metadata, or chunk authentication check fails (while propagating transient non-EOF I/O errors without setting `corrupted_at`)

#### Scenario: Scrubber treats unconfigured or mismatched master keys as unverifiable without durable corruption
- **WHEN** the background scrubber checks an `SSE-S3` CAS blob whose on-disk ciphertext matches `blobs.sha256` while no `--master-key` is configured or `blobs.wrapped_dek` fails decryption under `--master-key` / `--previous-master-keys` (note: an authenticated DEK unwrap failure is cryptographically indistinguishable from a mismatched master key, so corrupted `wrapped_dek` bytes with intact ciphertext follow the same unverifiable classification to avoid false-positive durable corruption during key misconfiguration)
- **THEN** the scrubber leaves `blobs.corrupted_at` NULL and `last_verified_at` unchanged, records the blob as unverifiable in `snowy_integrity_unverifiable_blobs` and `/snowy/api/v1/status` (`scrubber.unverifiable_blobs`), and allows immediate reads once the operator fixes key configuration

#### Scenario: Scrubber verifies ciphertext SHA-256 on SSE-C blobs without customer key
- **WHEN** the background scrubber checks an `SSE-C` `'aes256gcm-v1'` CAS blob (`wrapped_dek IS NULL`)
- **THEN** the scrubber hashes the ciphertext file against `blobs.sha256` without requiring the customer key, marking the blob valid when intact and corrupted when physical bit-rot alters ciphertext bytes
