---
title: Data Integrity
weight: 8
---

SnowyS3 runs background integrity workers that clean up crash leftovers and continuously verify stored bytes against SQLite metadata to detect silent disk corruption. To monitor integrity gauges and status endpoints, see [Prometheus Metrics](../metrics/).

## Crash-orphan sweeper

Runs at startup and periodically to clean up artifacts left by power loss or sudden termination:

- Removes stale staging files in `cas/staging/` and `buckets/*/.snowy-staging/` while leaving active in-flight uploads untouched.
- Removes unreferenced CAS blob files on disk after confirming zero references across current versions, noncurrent versions, and active multipart uploads.

---

## Throttled bit-rot scrubber

Verifies stored data in the background, prioritizing the oldest unchecked items first. Tune frequency and disk I/O with `--scrubber-interval` (default 24 hours; 0 disables) and `--scrubber-budget` (default `100MiB/min`; 0 for unlimited):

```sh
snowy serve \
  --data-dir /var/lib/snowy \
  --scrubber-interval 24h \
  --scrubber-budget 100MiB/min
```

Verification adapts to each storage backend and encryption mode (see [Storage Backends](../../guides/storage-backends/) and [Encryption at Rest](../../guides/encryption/)):

- **Unencrypted CAS blobs:** Verifies SHA-256 against stored metadata and flags corruption if missing or mismatched.
- **SSE-S3 CAS blobs:** Verifies ciphertext SHA-256, unwraps the blob key using configured master keys, and authenticates every 64 KiB AES-256-GCM chunk tag. If the master key is missing or mismatched while ciphertext SHA-256 is intact, the blob is counted as *unverifiable* rather than corrupted so reads recover once key configuration is fixed.
- **SSE-C CAS blobs:** Verifies ciphertext SHA-256 without needing the customer key, catching physical disk bit-rot on customer-encrypted objects.
- **Filetree objects:** Flags corruption when a file's size and modification time still match SQLite while its SHA-256 mismatches, distinguishing silent bit-rot from an intentional external edit.

---

## What happens when corruption is detected

- **Fail-closed reads:** Reading a corrupted object returns 500 InternalError instead of silently serving bad bytes.
- **Degraded status:** Corruption surfaces immediately on `GET /snowy/api/v1/status`, `snowy status`, and the `snowy_integrity_*` gauges in [Prometheus Metrics](../metrics/).

---

## Self-healing on CAS

On content-addressable storage buckets, re-uploading an intact copy of the object with the same SHA-256 atomically replaces the corrupted blob on disk and clears the corruption flag—automatically restoring every version or bucket referencing that blob.
