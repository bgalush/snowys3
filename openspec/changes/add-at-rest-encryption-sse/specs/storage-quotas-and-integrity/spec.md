# Spec Delta

## MODIFIED Requirements

### Requirement: Throttled Background Bit-Rot Scrubber
A scheduled background job SHALL verify objects by oldest `last_verified_at` within an I/O budget: plaintext SHA-256 on `'raw'` `cas` blobs, ciphertext SHA-256 + DEK unwrap + every AES-256-GCM chunk tag on `SSE-S3` blobs, ciphertext SHA-256 on `SSE-C` blobs (`wrapped_dek IS NULL`), skipping delete markers, and checking `filetree` SHA-256 when `size`/`mtime` match. Corrupted objects MUST return `500 InternalError` and surface in `/snowy`, `/snowy/api/v1/status`, and `/snowy/metrics`.

#### Scenario: Scrubber detects silent bit-rot in a CAS blob
- **WHEN** storage media corrupts bytes in `cas/blobs/ab/<sha256>` (whether referenced by a current or noncurrent object version) and the background scrubber checks that blob
- **THEN** the scrubber marks the blob corrupted, increments degraded-integrity metrics/status, logs an error, and prevents `GetObject` from serving corrupt bytes as `200 OK`

#### Scenario: Scrubber skips delete markers without error
- **WHEN** a versioned `cas` bucket contains delete markers with zero blob segments and the background scrubber runs
- **THEN** the scrubber skips the delete markers without flagging integrity errors

#### Scenario: Scrubber verifies ciphertext SHA-256 and GCM chunk tags on SSE-S3 blobs
- **WHEN** the background scrubber checks an `SSE-S3` `'aes256gcm-v1'` CAS blob whose ciphertext or wrapped DEK has been corrupted on disk or in metadata
- **THEN** the scrubber verifies `sha256(ciphertext)` against `blobs.sha256`, unwraps `blobs.wrapped_dek` via the active/previous `KeyRing`, authenticates every 64 KiB AES-256-GCM chunk tag, and marks the blob corrupted if any digest, unwrap, or chunk authentication check fails

#### Scenario: Scrubber verifies ciphertext SHA-256 on SSE-C blobs without customer key
- **WHEN** the background scrubber checks an `SSE-C` `'aes256gcm-v1'` CAS blob (`wrapped_dek IS NULL`)
- **THEN** the scrubber hashes the ciphertext file against `blobs.sha256` without requiring the customer key, marking the blob valid when intact and corrupted when physical bit-rot alters ciphertext bytes
