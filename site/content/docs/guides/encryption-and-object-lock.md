---
title: Encryption & Object Lock
weight: 3
---

SnowyS3 supports authenticated at-rest encryption, Object Versioning, S3 Object Lock (WORM), and lock-aware lifecycle expiration on `cas` and `memory` buckets.

{{< callout type="info" >}}
`filetree` buckets intentionally reject server-side encryption, versioning, and Object Lock (`400 InvalidBucketState`) so objects stay plain, readable files on disk.
{{< /callout >}}

## Server-side encryption

Encrypted objects use a seekable 64 KiB AES-256-GCM chunk format (`aes256gcm-v1`), allowing O(1) range reads without decrypting the whole object. Each chunk has a unique nonce and authenticated metadata that prevents chunk reordering, truncation, or cross-blob tampering.

Encrypted blobs are addressed on disk by the SHA-256 of their **ciphertext**, never their plaintext. Uploading the same file twice produces distinct ciphertexts and does not deduplicate across uploads, avoiding plaintext confirmation leaks.

### SSE-S3 (server-managed keys)

With SSE-S3, SnowyS3 generates a fresh random 256-bit data encryption key (DEK) per blob and wraps it under a key-encryption key derived from `--master-key` via HKDF-SHA256.

Enable default encryption on a bucket so all new uploads are encrypted automatically:

```sh
snowy bucket encryption enable vault
snowy s3 cp ./secret.bin s3://vault/secret.bin
snowy s3 stat s3://vault/secret.bin
```

You can also request SSE-S3 per object with `--sse AES256` (or `x-amz-server-side-encryption: AES256`).

### SSE-C (customer-provided keys)

With SSE-C, you supply your own 32-byte AES-256 key on every write, read, and copy. SnowyS3 **never** persists customer keys to disk, SQLite, logs, or metrics—it stores only the base64 MD5 checksum of the key to verify requests before decrypting.

Prefer `--sse-c-key-file` over inline flags so key material stays out of shell history and process listings:

```sh
# Generate a 32-byte key and upload an object
openssl rand 32 > ./customer.key
snowy s3 cp --sse-c-key-file ./customer.key ./private.bin s3://vault/private.bin

# Inspect and download with the same key
snowy s3 stat --sse-c-key-file ./customer.key s3://vault/private.bin
snowy s3 cp --sse-c-key-file ./customer.key s3://vault/private.bin ./private-out.bin

# Re-key an SSE-C object onto a new customer key via S3 CopyObject
openssl rand 32 > ./customer-new.key
snowy s3 cp \
  --sse-c-copy-source-key-file ./customer.key \
  --sse-c-key-file ./customer-new.key \
  s3://vault/private.bin s3://vault/private-rekeyed.bin
```

### Production guards

Outside `--dev` mode, SnowyS3 fails closed on unsafe encryption setups:

- **SSE-S3 requires a persistent master key:** Enabling bucket encryption or reading/writing SSE-S3 objects fails unless `--master-key` (or `--master-key-file`) is configured.
- **SSE-C requires HTTPS:** Requests carrying SSE-C headers must arrive over native TLS (`--tls-cert`/`--tls-key`) or via `X-Forwarded-Proto: https` from a `--trusted-proxies` peer; plain HTTP returns `400 InvalidRequest`.
- **In `--dev` mode:** SnowyS3 generates an ephemeral 32-byte SSE-S3 key in memory and allows SSE-C over plain HTTP for local testing.

---

## Rotating the master key

When `--master-key` is configured, SnowyS3 derives separate HKDF-SHA256 subkeys for S3 credential secrets, SSE-S3 blob DEKs, webhook credentials, and HMAC audit redaction. Because blobs use envelope encryption in SQLite, rotating the master key **never rewrites blob files on disk**.

### Zero-downtime online rotation

1. Take a safety snapshot:
   ```sh
   snowy backup create
   ```
2. Configure `--master-key` (or `SNOWY_SERVER_MASTER_KEY_FILE`) with the **new** key and `--previous-master-keys` (or `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE`) with the **old** key, then restart `snowy serve`:
   ```sh
   # Example /etc/snowy/snowy.env
   SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key-v2
   SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE=/etc/snowy/master-key-v1
   ```
   Existing objects and credentials remain readable immediately while new writes wrap under the new key.
3. Re-wrap existing envelopes online in small batches (`admin` only):
   ```sh
   snowy encryption rotate -o json
   ```
4. Run `snowy encryption rotate -o json` a second time and confirm all `rewrapped_*` counts are `0`. Remove the old key from `--previous-master-keys`, restart, and retire the old key material.

### Offline rotation

During maintenance windows or incident recovery, stop `snowy serve` and rotate SQLite directly on the host:

```sh
sudo systemctl stop snowy.service

SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key-v2 \
SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE=/etc/snowy/master-key-v1 \
snowy encryption rotate --offline --data-dir /var/lib/snowy -o json

# Point snowy.env solely at master-key-v2 before starting again
sudo systemctl start snowy.service
```

Pass `--dry-run` to preview rotation counts in read-only mode without modifying SQLite.

{{< callout type="info" >}}
**SSE-C and audit PII hashing:** SSE-C objects are unaffected by server master key rotation because SnowyS3 never stores customer keys. If you use `--audit-redact-pii=hmac`, new audit logs hash under the new master key—pass the archived key to `snowy audit hash` when searching older logs.
{{< /callout >}}

---

## Object Versioning

Buckets start unversioned unless created with Object Lock. On `cas` and `memory` buckets, you can enable and suspend versioning at any time:

```sh
snowy bucket versioning enable artifacts
snowy s3 ls --versions s3://artifacts/
snowy s3 cp s3://artifacts/model.bin ./model-old.bin --version-id <version-id>
```

- While **enabled**, every upload gets a unique version ID, and unversioned deletes insert a delete marker rather than removing historical versions.
- While **suspended**, uploads write version ID `"null"`, overwriting any existing `"null"` version while preserving older versions.
- Once Object Lock is enabled on a bucket, versioning can never be suspended (`409 InvalidBucketState`).
- Atomic `RenameObject` is disabled on versioned or suspended buckets; `snowy s3 mv` automatically falls back to copy-then-delete.

---

## Object Lock (WORM)

Object Lock prevents object versions from being deleted or overwritten until a retention date passes or a legal hold is lifted.

Enable Object Lock either when creating a bucket (which automatically enables versioning) or on an existing versioned bucket:

```sh
# Enable at bucket creation and set a 30-day default Governance retention
snowy bucket create backups --type cas --object-lock
snowy bucket lock set-default backups --mode GOVERNANCE --days 30

# Or enable on an existing versioned bucket
snowy bucket lock enable existing-bucket
```

You can also attach explicit locks per object:

```sh
snowy s3 cp ./snapshot.tar.zst s3://backups/snapshot.tar.zst \
  --lock-mode GOVERNANCE \
  --lock-retain-until 2027-01-01T00:00:00Z \
  --lock-legal-hold ON

snowy s3 lock get s3://backups/snapshot.tar.zst
```

### Retention modes and legal holds

- **Compliance mode:** Blocks permanent deletion, shortening the retention date, and downgrading to Governance for every user—including admins—until the UTC retention timestamp passes. Extending the retention date forward is allowed.
- **Governance mode:** Blocks permanent deletion, shortening, clearing, or upgrading to Compliance unless the caller is an admin or bucket owner **and** supplies a SigV4-signed `x-amz-bypass-governance-retention: true` header (`--bypass-governance` in the CLI).
- **Legal Hold (`ON` / `OFF`):** Independently blocks permanent deletion regardless of retention dates or governance bypass until lifted by an admin or bucket owner.

{{< callout type="info" >}}
**Backup-safe permissions:** SnowyS3 separates locking from unlocking. A backup key with `write` access (such as `restic` or `kopia`) can upload locked objects and extend retention dates, but even a compromised backup key with `read,write,delete` grants can never shorten Governance locks, delete locked versions, or clear a Legal Hold.
{{< /callout >}}

### Integrity headers on locked writes

Following AWS S3 rules, uploads that set explicit Object Lock headers or target a bucket with default retention require an integrity checksum (`Content-MD5`, an `x-amz-checksum-*` digest, or a verified streaming checksum trailer). The same applies to XML bodies sent to Object Lock, retention, and legal-hold endpoints.

### Managing governance bypass and force-delete

Admins and bucket owners can clear holds, adjust Governance locks, or force-delete a bucket when needed:

```sh
snowy s3 lock set-legal-hold s3://backups/snapshot.tar.zst --status OFF
snowy s3 rm s3://backups/snapshot.tar.zst --version-id <version-id> --bypass-governance

# Force-delete a non-empty bucket, overriding active Governance locks
# (Compliance locks and active Legal Holds are still refused with 409 Conflict)
snowy bucket delete backups --force --bypass-governance -y
```

---

## Bucket lifecycle rules

Lifecycle rules automatically expire objects, prune old noncurrent versions, clean up orphaned delete markers, and abort stale multipart uploads across `cas`, `filetree`, and `memory` buckets.

```sh
# Upload a lifecycle configuration (JSON or S3 XML)
snowy bucket lifecycle set artifacts --file ./lifecycle.xml

# Preview what would expire without changing anything
snowy bucket lifecycle run artifacts --dry-run

# Run lifecycle evaluation immediately
snowy bucket lifecycle run artifacts
```

- **Scheduled sweeps:** Run in the background every `--lifecycle-interval` (default `1h`; set `0` to disable).
- **Supported actions:** `Expiration` (`Days`, `Date`), `ExpiredObjectDeleteMarker`, `NoncurrentVersionExpiration` (`NoncurrentDays`, `NewerNoncurrentVersions`), and `AbortIncompleteMultipartUpload` (`DaysAfterInitiation`). Storage-class transitions return `501 NotImplemented`.
- **Dynamic `x-amz-expiration` header:** Objects matching an enabled current-object expiration rule automatically emit the AWS `x-amz-expiration` header on uploads, `HeadObject`, `GetObject`, and `snowy s3 stat`.
- **Object Lock safety:** Noncurrent versions under active retention or legal hold are skipped cleanly during lifecycle sweeps and reported in `skipped_locked_versions` without failing the run.
